use super::*;

/// Generates a non-zero 128-bit W3C trace ID encoded as 32 lowercase hexadecimal characters.
///
/// # Returns
///
/// - `String` - 32-character hex trace ID.
#[inline]
pub fn generate_trace_id() -> String {
    let buf: [u8; 32] = generate_trace_id_bytes();
    from_utf8(&buf).unwrap_or_default().to_owned()
}

/// Generates a non-zero 64-bit W3C span ID encoded as 16 lowercase hexadecimal characters.
///
/// # Returns
///
/// - `String` - 16-character hex span ID.
#[inline]
pub fn generate_span_id() -> String {
    let buf: [u8; 16] = generate_span_id_bytes();
    from_utf8(&buf).unwrap_or_default().to_owned()
}

/// Reports whether all 8 bytes in `word` are lowercase ASCII hexadecimal digits (`'0'..='9'` or `'a'..='f'`).
///
/// # Arguments
///
/// - `u64` - Eight packed ASCII bytes.
///
/// # Returns
///
/// - `bool` - `true` iff every byte is a valid lowercase hex digit.
#[inline(always)]
pub(crate) fn is_swar_lower_hex_u64(word: u64) -> bool {
    let low_bits: u64 = word & !SWAR_HI_BITS;
    let with_hi: u64 = word | SWAR_HI_BITS;
    let is_digit: u64 = (with_hi - SWAR_ASCII_ZERO) & (SWAR_HI_NINE - low_bits);
    let is_hex_alpha: u64 = (with_hi - SWAR_ASCII_LOWER_A) & (SWAR_HI_LOWER_F - low_bits);
    ((!word & (is_digit | is_hex_alpha)) & SWAR_HI_BITS) == SWAR_HI_BITS
}

/// Parses a W3C `traceparent` header (`00-<32hex>-<16hex>-<2hex>`) in a single branchless pass.
///
/// # Arguments
///
/// - `&str` - Raw `traceparent` header value.
///
/// # Returns
///
/// - `Option<(String, String, bool)>` - `(trace_id, parent_span_id, sampled)` when valid.
#[inline]
pub fn parse_traceparent(header: &str) -> Option<(String, String, bool)> {
    let trimmed: &str = header.trim();
    let bytes: &[u8; TRACEPARENT_LEN] = trimmed.as_bytes().try_into().ok()?;
    if bytes[2] != BYTE_DASH || bytes[35] != BYTE_DASH || bytes[52] != BYTE_DASH {
        return None;
    }
    let ver_hi: u8 = HEX_DECODE_TABLE[bytes[0] as usize];
    let ver_lo: u8 = HEX_DECODE_TABLE[bytes[1] as usize];
    let flags_hi: u8 = HEX_DECODE_TABLE[bytes[53] as usize];
    let flags_lo: u8 = HEX_DECODE_TABLE[bytes[54] as usize];
    let meta_invalid: u8 = (ver_hi | ver_lo) | (flags_hi | flags_lo);
    let version: u8 = ((ver_hi & 0x0F) << 4) | (ver_lo & 0x0F);
    if (meta_invalid & 0x80) != 0 || version == TRACEPARENT_INVALID_VERSION {
        return None;
    }
    let t0: u64 = u64::from_ne_bytes([
        bytes[3], bytes[4], bytes[5], bytes[6], bytes[7], bytes[8], bytes[9], bytes[10],
    ]);
    let t1: u64 = u64::from_ne_bytes([
        bytes[11], bytes[12], bytes[13], bytes[14], bytes[15], bytes[16], bytes[17], bytes[18],
    ]);
    let t2: u64 = u64::from_ne_bytes([
        bytes[19], bytes[20], bytes[21], bytes[22], bytes[23], bytes[24], bytes[25], bytes[26],
    ]);
    let t3: u64 = u64::from_ne_bytes([
        bytes[27], bytes[28], bytes[29], bytes[30], bytes[31], bytes[32], bytes[33], bytes[34],
    ]);
    let p0: u64 = u64::from_ne_bytes([
        bytes[36], bytes[37], bytes[38], bytes[39], bytes[40], bytes[41], bytes[42], bytes[43],
    ]);
    let p1: u64 = u64::from_ne_bytes([
        bytes[44], bytes[45], bytes[46], bytes[47], bytes[48], bytes[49], bytes[50], bytes[51],
    ]);
    let all_lower_hex: bool = is_swar_lower_hex_u64(t0)
        & is_swar_lower_hex_u64(t1)
        & is_swar_lower_hex_u64(t2)
        & is_swar_lower_hex_u64(t3)
        & is_swar_lower_hex_u64(p0)
        & is_swar_lower_hex_u64(p1);
    if all_lower_hex {
        let trace_diff: u64 = (t0 ^ SWAR_ASCII_ZERO)
            | (t1 ^ SWAR_ASCII_ZERO)
            | (t2 ^ SWAR_ASCII_ZERO)
            | (t3 ^ SWAR_ASCII_ZERO);
        let parent_diff: u64 = (p0 ^ SWAR_ASCII_ZERO) | (p1 ^ SWAR_ASCII_ZERO);
        if trace_diff == 0 || parent_diff == 0 {
            return None;
        }
        return Some((
            trimmed[3..35].to_owned(),
            trimmed[36..52].to_owned(),
            (flags_lo & 0x01) != 0,
        ));
    }
    let (trace_bytes, parent_bytes, sampled): ([u8; 32], [u8; 16], bool) =
        parse_traceparent_stack(trimmed)?;
    let trace_id: String = from_utf8(&trace_bytes).unwrap_or_default().to_owned();
    let parent_id: String = from_utf8(&parent_bytes).unwrap_or_default().to_owned();
    Some((trace_id, parent_id, sampled))
}

/// Formats a W3C `traceparent` header string (`00-<trace_id>-<span_id>-<flags>`).
///
/// # Arguments
///
/// - `&str` - 32-char lowercase hex trace ID.
/// - `&str` - 16-char lowercase hex span ID.
/// - `bool` - Whether the trace is sampled.
///
/// # Returns
///
/// - `String` - Canonical 55-character `traceparent` value.
#[inline]
pub fn format_traceparent(trace_id: &str, span_id: &str, sampled: bool) -> String {
    let mut stack: [u8; TRACEPARENT_LEN] = [0u8; TRACEPARENT_LEN];
    if let Some(formatted) =
        format_traceparent_stack(trace_id.as_bytes(), span_id.as_bytes(), sampled, &mut stack)
    {
        return formatted.to_owned();
    }
    let flags: &str = if sampled {
        TRACE_FLAGS_SAMPLED
    } else {
        TRACE_FLAGS_UNSAMPLED
    };
    let mut out: String = String::with_capacity(TRACEPARENT_LEN);
    out.push_str(TRACEPARENT_VERSION);
    out.push(CHAR_DASH);
    out.push_str(trace_id);
    out.push(CHAR_DASH);
    out.push_str(span_id);
    out.push(CHAR_DASH);
    out.push_str(flags);
    out
}

/// Applies one SplitMix64 avalanche mix step.
///
/// # Arguments
///
/// - `u64` - Input word.
///
/// # Returns
///
/// - `u64` - Mixed 64-bit word.
#[inline(always)]
pub(crate) fn mix64(mut x: u64) -> u64 {
    x = (x ^ (x >> 30)).wrapping_mul(SPLITMIX_MUL1);
    x = (x ^ (x >> 27)).wrapping_mul(SPLITMIX_MUL2);
    x ^ (x >> 31)
}

/// Returns a process-unique entropy seed.
///
/// # Returns
///
/// - `u64` - Initialized 64-bit seed.
#[inline]
pub(crate) fn process_trace_seed() -> u64 {
    *TRACE_SEED.get_or_init(|| {
        let nanos: u128 = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|dur: Duration| dur.as_nanos())
            .unwrap_or(0);
        let pid: u64 = process::id() as u64;
        let probe: u64 = (&nanos as *const u128) as usize as u64;
        mix64((nanos as u64) ^ pid.rotate_left(29) ^ probe)
    })
}

/// Formats a 64-bit value into 16 lowercase hexadecimal ASCII bytes without bounds checks.
///
/// # Arguments
///
/// - `u64` - 64-bit word.
/// - `&mut [u8; 16]` - Fixed-size 16-byte destination buffer.
#[inline(always)]
pub(crate) fn write_hex_u64(word: u64, dst: &mut [u8; 16]) {
    let bytes: [u8; 8] = word.to_be_bytes();
    let p0: [u8; 2] = HEX_ENCODE_PAIRS[bytes[0] as usize];
    let p1: [u8; 2] = HEX_ENCODE_PAIRS[bytes[1] as usize];
    let p2: [u8; 2] = HEX_ENCODE_PAIRS[bytes[2] as usize];
    let p3: [u8; 2] = HEX_ENCODE_PAIRS[bytes[3] as usize];
    let p4: [u8; 2] = HEX_ENCODE_PAIRS[bytes[4] as usize];
    let p5: [u8; 2] = HEX_ENCODE_PAIRS[bytes[5] as usize];
    let p6: [u8; 2] = HEX_ENCODE_PAIRS[bytes[6] as usize];
    let p7: [u8; 2] = HEX_ENCODE_PAIRS[bytes[7] as usize];
    dst[0] = p0[0];
    dst[1] = p0[1];
    dst[2] = p1[0];
    dst[3] = p1[1];
    dst[4] = p2[0];
    dst[5] = p2[1];
    dst[6] = p3[0];
    dst[7] = p3[1];
    dst[8] = p4[0];
    dst[9] = p4[1];
    dst[10] = p5[0];
    dst[11] = p5[1];
    dst[12] = p6[0];
    dst[13] = p6[1];
    dst[14] = p7[0];
    dst[15] = p7[1];
}

/// Formats two 64-bit words into 32 lowercase hexadecimal ASCII bytes without bounds checks.
///
/// # Arguments
///
/// - `u64` - Upper 64-bit word.
/// - `u64` - Lower 64-bit word.
/// - `&mut [u8; 32]` - Fixed-size 32-byte destination buffer.
#[inline(always)]
pub(crate) fn write_hex_u128(hi: u64, lo: u64, dst: &mut [u8; 32]) {
    let hi_bytes: [u8; 8] = hi.to_be_bytes();
    let lo_bytes: [u8; 8] = lo.to_be_bytes();
    let mut i: usize = 0;
    while i < 8 {
        let hp: [u8; 2] = HEX_ENCODE_PAIRS[hi_bytes[i] as usize];
        let lp: [u8; 2] = HEX_ENCODE_PAIRS[lo_bytes[i] as usize];
        dst[i * 2] = hp[0];
        dst[i * 2 + 1] = hp[1];
        dst[16 + i * 2] = lp[0];
        dst[16 + i * 2 + 1] = lp[1];
        i += 1;
    }
}

/// Seeds a thread-local xoroshiro128++ generator once per thread from process entropy and an atomic thread ID.
///
/// # Returns
///
/// - `(u64, u64)` - Non-zero 128-bit initial PRNG state.
#[cold]
#[inline(never)]
pub(crate) fn seed_local_trace_rng() -> (u64, u64) {
    let seed: u64 = process_trace_seed();
    let tid: u64 = TRACE_SEQ.fetch_add(1, Ordering::Relaxed);
    let s0: u64 = mix64(seed.wrapping_add(tid.wrapping_mul(SPLITMIX_GAMMA))) | 1;
    let s1: u64 = mix64(s0.wrapping_add(SPLITMIX_GAMMA) ^ tid.rotate_left(19));
    (s0, s1)
}

/// Advances a xoroshiro128++ state by one step and returns the next pseudorandom 64-bit word.
///
/// # Arguments
///
/// - `&mut u64` - First 64-bit state word.
/// - `&mut u64` - Second 64-bit state word.
///
/// # Returns
///
/// - `u64` - Next 64-bit pseudorandom word.
#[inline(always)]
pub(crate) fn next_rng_word(s0: &mut u64, s1: &mut u64) -> u64 {
    let res: u64 = s0.wrapping_add(*s1).rotate_left(17).wrapping_add(*s0);
    let t: u64 = *s1 ^ *s0;
    *s0 = s0.rotate_left(49) ^ t ^ (t << 21);
    *s1 = t.rotate_left(28);
    res
}

/// Generates a non-zero 128-bit W3C trace ID into a 32-byte stack ASCII lowercase hex buffer.
///
/// # Returns
///
/// - `[u8; 32]` - 32-byte lowercase hex trace ID.
#[inline]
pub(crate) fn generate_trace_id_bytes() -> [u8; 32] {
    let (hi, lo): (u64, u64) = LOCAL_TRACE_RNG.with(|cell: &Cell<(u64, u64)>| {
        let (mut s0, mut s1): (u64, u64) = cell.get();
        if (s0 | s1) == 0 {
            let seeded: (u64, u64) = seed_local_trace_rng();
            s0 = seeded.0;
            s1 = seeded.1;
        }
        let hi_word: u64 = next_rng_word(&mut s0, &mut s1);
        let lo_word: u64 = next_rng_word(&mut s0, &mut s1) | 1;
        cell.set((s0, s1));
        (hi_word, lo_word)
    });
    let mut buf: [u8; 32] = [0u8; 32];
    write_hex_u128(hi, lo, &mut buf);
    buf
}

/// Generates a non-zero 64-bit W3C span ID into a 16-byte stack ASCII lowercase hex buffer.
///
/// # Returns
///
/// - `[u8; 16]` - 16-byte lowercase hex span ID.
#[inline]
pub(crate) fn generate_span_id_bytes() -> [u8; 16] {
    let word: u64 = LOCAL_TRACE_RNG.with(|cell: &Cell<(u64, u64)>| {
        let (mut s0, mut s1): (u64, u64) = cell.get();
        if (s0 | s1) == 0 {
            let seeded: (u64, u64) = seed_local_trace_rng();
            s0 = seeded.0;
            s1 = seeded.1;
        }
        let w: u64 = next_rng_word(&mut s0, &mut s1) | 1;
        cell.set((s0, s1));
        w
    });
    let mut buf: [u8; 16] = [0u8; 16];
    write_hex_u64(word, &mut buf);
    buf
}

/// Generates both a non-zero 128-bit W3C trace ID and a non-zero 64-bit span ID in one TLS access.
///
/// # Returns
///
/// - `([u8; 32], [u8; 16])` - `(trace_id_bytes, span_id_bytes)`.
#[inline]
pub(crate) fn generate_trace_and_span_id_bytes() -> ([u8; 32], [u8; 16]) {
    let (hi, lo, span): (u64, u64, u64) = LOCAL_TRACE_RNG.with(|cell: &Cell<(u64, u64)>| {
        let (mut s0, mut s1): (u64, u64) = cell.get();
        if (s0 | s1) == 0 {
            let seeded: (u64, u64) = seed_local_trace_rng();
            s0 = seeded.0;
            s1 = seeded.1;
        }
        let hi_word: u64 = next_rng_word(&mut s0, &mut s1);
        let lo_word: u64 = next_rng_word(&mut s0, &mut s1) | 1;
        let span_word: u64 = next_rng_word(&mut s0, &mut s1) | 1;
        cell.set((s0, s1));
        (hi_word, lo_word, span_word)
    });
    let mut trace_buf: [u8; 32] = [0u8; 32];
    write_hex_u128(hi, lo, &mut trace_buf);
    let mut span_buf: [u8; 16] = [0u8; 16];
    write_hex_u64(span, &mut span_buf);
    (trace_buf, span_buf)
}

/// Parses and lowercases a W3C `traceparent` header directly on the stack without heap allocation or bounds checks.
///
/// # Arguments
///
/// - `&str` - Raw `traceparent` header value.
///
/// # Returns
///
/// - `Option<([u8; 32], [u8; 16], bool)>` - `(trace_id_bytes, parent_span_id_bytes, sampled)`.
#[inline]
pub(crate) fn parse_traceparent_stack(header: &str) -> Option<([u8; 32], [u8; 16], bool)> {
    let bytes: &[u8; TRACEPARENT_LEN] = header.trim().as_bytes().try_into().ok()?;
    if bytes[2] != BYTE_DASH || bytes[35] != BYTE_DASH || bytes[52] != BYTE_DASH {
        return None;
    }
    let ver_hi: u8 = HEX_DECODE_TABLE[bytes[0] as usize];
    let ver_lo: u8 = HEX_DECODE_TABLE[bytes[1] as usize];
    let flags_hi: u8 = HEX_DECODE_TABLE[bytes[53] as usize];
    let flags_lo: u8 = HEX_DECODE_TABLE[bytes[54] as usize];
    let mut invalid: u8 = (ver_hi | ver_lo) | (flags_hi | flags_lo);
    let version: u8 = ((ver_hi & 0x0F) << 4) | (ver_lo & 0x0F);
    if (invalid & 0x80) != 0 || version == TRACEPARENT_INVALID_VERSION {
        return None;
    }
    let mut trace_id: [u8; 32] = [0u8; 32];
    let mut trace_nonzero: u8 = 0;
    let mut idx: usize = 0;
    while idx < 32 {
        let raw: u8 = bytes[3 + idx];
        let nibble: u8 = HEX_DECODE_TABLE[raw as usize];
        invalid |= nibble;
        trace_nonzero |= nibble;
        trace_id[idx] = raw | ((raw & 0x40) >> 1);
        idx += 1;
    }
    let mut parent_id: [u8; 16] = [0u8; 16];
    let mut parent_nonzero: u8 = 0;
    let mut pidx: usize = 0;
    while pidx < 16 {
        let raw: u8 = bytes[36 + pidx];
        let nibble: u8 = HEX_DECODE_TABLE[raw as usize];
        invalid |= nibble;
        parent_nonzero |= nibble;
        parent_id[pidx] = raw | ((raw & 0x40) >> 1);
        pidx += 1;
    }
    if (invalid & 0x80) != 0 || trace_nonzero == 0 || parent_nonzero == 0 {
        return None;
    }
    Some((trace_id, parent_id, (flags_lo & 0x01) != 0))
}

/// Formats fixed-size ASCII hex trace and span identifiers into a 55-byte W3C `traceparent` stack buffer.
///
/// # Arguments
///
/// - `&[u8; 32]` - 32-byte lowercase hex trace ID.
/// - `&[u8; 16]` - 16-byte lowercase hex span ID.
/// - `bool` - Whether the trace is sampled.
/// - `&'a mut [u8; TRACEPARENT_LEN]` - Destination stack buffer.
///
/// # Returns
///
/// - `&'a str` - Borrowed 55-character `traceparent` slice.
#[inline(always)]
pub(crate) fn format_traceparent_fixed<'a>(
    trace_id: &[u8; 32],
    span_id: &[u8; 16],
    sampled: bool,
    buf: &'a mut [u8; TRACEPARENT_LEN],
) -> &'a str {
    let flags: &[u8] = if sampled {
        TRACE_FLAGS_SAMPLED.as_bytes()
    } else {
        TRACE_FLAGS_UNSAMPLED.as_bytes()
    };
    buf[0..2].copy_from_slice(TRACEPARENT_VERSION.as_bytes());
    buf[2] = BYTE_DASH;
    buf[3..35].copy_from_slice(trace_id);
    buf[35] = BYTE_DASH;
    buf[36..52].copy_from_slice(span_id);
    buf[52] = BYTE_DASH;
    buf[53..55].copy_from_slice(flags);
    from_utf8(buf).unwrap_or_default()
}

/// Formats a canonical 55-byte W3C `traceparent` header into a stack buffer without heap allocation.
///
/// # Arguments
///
/// - `&[u8]` - 32-byte lowercase hex trace ID.
/// - `&[u8]` - 16-byte lowercase hex span ID.
/// - `bool` - Whether the trace is sampled.
/// - `&'a mut [u8; TRACEPARENT_LEN]` - Destination stack buffer.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed 55-character `traceparent` slice when lengths match.
#[inline]
pub(crate) fn format_traceparent_stack<'a>(
    trace_id: &[u8],
    span_id: &[u8],
    sampled: bool,
    buf: &'a mut [u8; TRACEPARENT_LEN],
) -> Option<&'a str> {
    if trace_id.len() != 32 || span_id.len() != 16 {
        return None;
    }
    let flags: &[u8] = if sampled {
        TRACE_FLAGS_SAMPLED.as_bytes()
    } else {
        TRACE_FLAGS_UNSAMPLED.as_bytes()
    };
    buf[0..2].copy_from_slice(TRACEPARENT_VERSION.as_bytes());
    buf[2] = BYTE_DASH;
    buf[3..35].copy_from_slice(trace_id);
    buf[35] = BYTE_DASH;
    buf[36..52].copy_from_slice(span_id);
    buf[52] = BYTE_DASH;
    buf[53..55].copy_from_slice(flags);
    from_utf8(buf).ok()
}

/// Formats a `Server-Timing` header (`<label>;dur=<ms.xx>`) into a stack buffer using a 2-digit decimal LUT.
///
/// # Arguments
///
/// - `&str` - Metric label.
/// - `u64` - Request duration in microseconds.
/// - `&'a mut [u8; SERVER_TIMING_STACK_CAP]` - Stack destination buffer.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed formatted header value when it fits on the stack.
#[inline]
pub(crate) fn format_server_timing_stack<'a>(
    label: &str,
    duration_us: u64,
    buf: &'a mut [u8; SERVER_TIMING_STACK_CAP],
) -> Option<&'a str> {
    let centi_ms: u64 = duration_us.saturating_add(5) / 10;
    let whole_ms: u64 = centi_ms / 100;
    let frac: usize = (centi_ms % 100) as usize;
    let mut digits: [u8; 20] = [0u8; 20];
    let mut dpos: usize = digits.len();
    if whole_ms < 10 {
        dpos -= 1;
        digits[dpos] = BYTE_ZERO + (whole_ms as u8);
    } else if whole_ms < 100 {
        let pair: [u8; 2] = DEC_DIGITS_LUT[whole_ms as usize];
        dpos -= 2;
        digits[dpos] = pair[0];
        digits[dpos + 1] = pair[1];
    } else {
        let mut n: u64 = whole_ms;
        while n >= 100 {
            let pair: [u8; 2] = DEC_DIGITS_LUT[(n % 100) as usize];
            dpos -= 2;
            digits[dpos] = pair[0];
            digits[dpos + 1] = pair[1];
            n /= 100;
        }
        if n >= 10 {
            let pair: [u8; 2] = DEC_DIGITS_LUT[n as usize];
            dpos -= 2;
            digits[dpos] = pair[0];
            digits[dpos + 1] = pair[1];
        } else {
            dpos -= 1;
            digits[dpos] = BYTE_ZERO + (n as u8);
        }
    }
    let whole_slice: &[u8] = &digits[dpos..];
    let prefix: &[u8] = SERVER_TIMING_DUR_PREFIX.as_bytes();
    let total: usize = label.len() + prefix.len() + whole_slice.len() + 3;
    if total > SERVER_TIMING_STACK_CAP {
        return None;
    }
    let mut pos: usize = 0;
    buf[pos..pos + label.len()].copy_from_slice(label.as_bytes());
    pos += label.len();
    buf[pos..pos + prefix.len()].copy_from_slice(prefix);
    pos += prefix.len();
    buf[pos..pos + whole_slice.len()].copy_from_slice(whole_slice);
    pos += whole_slice.len();
    let frac_pair: [u8; 2] = DEC_DIGITS_LUT[frac];
    buf[pos] = BYTE_DOT;
    buf[pos + 1] = frac_pair[0];
    buf[pos + 2] = frac_pair[1];
    pos += 3;
    from_utf8(&buf[..pos]).ok()
}

/// Extracts `traceparent`, `tracestate`, and `x-request-id` headers in a single pass on small maps.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Incoming HTTP request header map.
///
/// # Returns
///
/// - `(Option<&'a str>, Option<&'a str>, Option<&'a str>)` - `(traceparent, tracestate, x_request_id)`.
#[inline(always)]
pub(crate) fn extract_trace_headers<'a>(
    headers: &'a RequestHeaders,
) -> (Option<&'a str>, Option<&'a str>, Option<&'a str>) {
    if headers.is_empty() {
        return (None, None, None);
    }
    if headers.len() <= 4 && headers.capacity() <= 8 {
        let mut traceparent: Option<&'a str> = None;
        let mut tracestate: Option<&'a str> = None;
        let mut request_id: Option<&'a str> = None;
        for (k, v) in headers.iter() {
            match k.len() {
                11 if k == HEADER_TRACEPARENT => {
                    traceparent = v.back().map(String::as_str);
                }
                10 if k == HEADER_TRACESTATE => {
                    tracestate = v.back().map(String::as_str);
                }
                12 if k == X_REQUEST_ID => {
                    request_id = v.back().map(String::as_str);
                }
                _ => {}
            }
        }
        return (traceparent, tracestate, request_id);
    }
    let traceparent: Option<&'a str> = headers
        .get(HEADER_TRACEPARENT)
        .and_then(|values: &VecDeque<String>| values.back())
        .map(String::as_str);
    let tracestate: Option<&'a str> = headers
        .get(HEADER_TRACESTATE)
        .and_then(|values: &VecDeque<String>| values.back())
        .map(String::as_str);
    let request_id: Option<&'a str> = headers
        .get(X_REQUEST_ID)
        .and_then(|values: &VecDeque<String>| values.back())
        .map(String::as_str);
    (traceparent, tracestate, request_id)
}

/// Borrows the active [`TraceContext`] from `ctx` avoiding SipHash on small attribute maps.
///
/// # Arguments
///
/// - `&Context` - Active Hyperlane request context.
///
/// # Returns
///
/// - `Option<&TraceContext>` - Borrowed trace context, if present.
#[inline(always)]
pub(crate) fn find_trace_context_ref(ctx: &Context) -> Option<&TraceContext> {
    let attrs: &HashMap<String, ArcAnySendSync> = ctx.get_attributes();
    if attrs.is_empty() {
        return None;
    }
    if attrs.len() <= 3 && attrs.capacity() <= 16 {
        for (k, v) in attrs.iter() {
            if k == ATTR_TRACE_CONTEXT_MAP_KEY {
                return v.downcast_ref::<TraceContext>();
            }
        }
        return None;
    }
    attrs
        .get(ATTR_TRACE_CONTEXT_MAP_KEY)
        .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<TraceContext>())
}

/// Retrieves both [`TraceContext`] and start `Instant` from `ctx` in a single pass on small maps.
///
/// # Arguments
///
/// - `&Context` - Active Hyperlane request context.
/// - `bool` - Whether the start `Instant` is required.
///
/// # Returns
///
/// - `(Option<&TraceContext>, Option<Instant>)` - Borrowed trace context and optional start timestamp.
#[inline(always)]
pub(crate) fn find_trace_attrs(
    ctx: &Context,
    need_started: bool,
) -> (Option<&TraceContext>, Option<Instant>) {
    let attrs: &HashMap<String, ArcAnySendSync> = ctx.get_attributes();
    if attrs.is_empty() {
        return (None, None);
    }
    if attrs.len() <= 3 && attrs.capacity() <= 16 {
        let mut trace_ctx: Option<&TraceContext> = None;
        let mut started_at: Option<Instant> = None;
        for (k, v) in attrs.iter() {
            if k == ATTR_TRACE_CONTEXT_MAP_KEY {
                trace_ctx = v.downcast_ref::<TraceContext>();
            } else if need_started && k == ATTR_TRACE_STARTED_AT_MAP_KEY {
                started_at = v.downcast_ref::<Instant>().copied();
            }
        }
        return (trace_ctx, started_at);
    }
    let trace_ctx: Option<&TraceContext> = attrs
        .get(ATTR_TRACE_CONTEXT_MAP_KEY)
        .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<TraceContext>());
    let started_at: Option<Instant> = if need_started && trace_ctx.is_some() {
        attrs
            .get(ATTR_TRACE_STARTED_AT_MAP_KEY)
            .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<Instant>())
            .copied()
    } else {
        None
    };
    (trace_ctx, started_at)
}

/// Copies `src` into `dst` reusing `dst`'s existing heap allocation whenever possible.
///
/// # Arguments
///
/// - `&mut String` - Destination string buffer.
/// - `&str` - Source string slice.
#[inline(always)]
pub(crate) fn reuse_string(dst: &mut String, src: &str) {
    dst.clear();
    dst.push_str(src);
}

/// Copies `src` into `dst` reusing any existing `Some(String)` heap buffer in place.
///
/// # Arguments
///
/// - `&mut Option<String>` - Destination optional string buffer.
/// - `Option<&str>` - Source optional string slice.
#[inline(always)]
pub(crate) fn reuse_opt_string(dst: &mut Option<String>, src: Option<&str>) {
    match src {
        Some(text) => {
            if let Some(existing) = dst {
                existing.clear();
                existing.push_str(text);
            } else {
                *dst = Some(text.to_owned());
            }
        }
        None => {
            *dst = None;
        }
    }
}
