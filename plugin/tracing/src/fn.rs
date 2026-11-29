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
    let bytes: &[u8] = trimmed.as_bytes();
    if bytes.len() != TRACEPARENT_LEN
        || bytes[2] != BYTE_DASH
        || bytes[35] != BYTE_DASH
        || bytes[52] != BYTE_DASH
    {
        return None;
    }
    let ver_hi: u8 = HEX_DECODE_TABLE[bytes[0] as usize];
    let ver_lo: u8 = HEX_DECODE_TABLE[bytes[1] as usize];
    let flags_hi: u8 = HEX_DECODE_TABLE[bytes[53] as usize];
    let flags_lo: u8 = HEX_DECODE_TABLE[bytes[54] as usize];
    let mut acc: u8 = (ver_hi | ver_lo) | (flags_hi | flags_lo);
    let version: u8 = ((ver_hi & 0x0F) << 4) | (ver_lo & 0x0F);
    if (acc & 0x80) != 0 || version == TRACEPARENT_INVALID_VERSION {
        return None;
    }
    let mut trace_acc: u8 = 0;
    for &raw in &bytes[3..35] {
        trace_acc |= HEX_DECODE_TABLE[raw as usize];
    }
    let mut parent_acc: u8 = 0;
    for &raw in &bytes[36..52] {
        parent_acc |= HEX_DECODE_TABLE[raw as usize];
    }
    acc |= trace_acc | parent_acc;
    if (acc & 0x80) != 0 || trace_acc == 0 || parent_acc == 0 {
        return None;
    }
    let sampled: bool = (flags_lo & 0x01) != 0;
    let mut trace_id: String = trimmed[3..35].to_owned();
    let mut parent_id: String = trimmed[36..52].to_owned();
    if (trace_acc & HEX_UPPER_BIT) != 0 {
        trace_id.make_ascii_lowercase();
    }
    if (parent_acc & HEX_UPPER_BIT) != 0 {
        parent_id.make_ascii_lowercase();
    }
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

/// Formats a 64-bit value into 16 lowercase hexadecimal ASCII bytes using a 2-byte LUT.
///
/// # Arguments
///
/// - `u64` - 64-bit word.
/// - `&mut [u8]` - Destination buffer of at least 16 bytes.
#[inline(always)]
pub(crate) fn write_hex_u64(word: u64, dst: &mut [u8]) {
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

/// Generates a non-zero 128-bit W3C trace ID into a 32-byte stack ASCII lowercase hex buffer.
///
/// # Returns
///
/// - `[u8; 32]` - 32-byte lowercase hex trace ID.
#[inline]
pub(crate) fn generate_trace_id_bytes() -> [u8; 32] {
    let seed: u64 = process_trace_seed();
    let seq: u64 = TRACE_SEQ.fetch_add(1, Ordering::Relaxed);
    let hi: u64 = mix64(seed.wrapping_add(seq.wrapping_mul(SPLITMIX_GAMMA)));
    let lo: u64 = mix64(hi.wrapping_add(SPLITMIX_GAMMA) ^ seq.rotate_left(17)) | 1;
    let mut buf: [u8; 32] = [0u8; 32];
    write_hex_u64(hi, &mut buf[0..16]);
    write_hex_u64(lo, &mut buf[16..32]);
    buf
}

/// Generates a non-zero 64-bit W3C span ID into a 16-byte stack ASCII lowercase hex buffer.
///
/// # Returns
///
/// - `[u8; 16]` - 16-byte lowercase hex span ID.
#[inline]
pub(crate) fn generate_span_id_bytes() -> [u8; 16] {
    let seed: u64 = process_trace_seed();
    let seq: u64 = TRACE_SEQ.fetch_add(1, Ordering::Relaxed);
    let word: u64 = mix64(seed ^ seq.wrapping_mul(SPLITMIX_GAMMA)) | 1;
    let mut buf: [u8; 16] = [0u8; 16];
    write_hex_u64(word, &mut buf);
    buf
}

/// Generates both a non-zero 128-bit W3C trace ID and a non-zero 64-bit span ID using a single atomic increment.
///
/// # Returns
///
/// - `([u8; 32], [u8; 16])` - `(trace_id_bytes, span_id_bytes)`.
#[inline]
pub(crate) fn generate_trace_and_span_id_bytes() -> ([u8; 32], [u8; 16]) {
    let seed: u64 = process_trace_seed();
    let seq: u64 = TRACE_SEQ.fetch_add(1, Ordering::Relaxed);
    let hi: u64 = mix64(seed.wrapping_add(seq.wrapping_mul(SPLITMIX_GAMMA)));
    let lo: u64 = mix64(hi.wrapping_add(SPLITMIX_GAMMA) ^ seq.rotate_left(17)) | 1;
    let span: u64 = mix64(lo.wrapping_add(SPLITMIX_GAMMA) ^ seed.rotate_left(11)) | 1;
    let mut trace_buf: [u8; 32] = [0u8; 32];
    write_hex_u64(hi, &mut trace_buf[0..16]);
    write_hex_u64(lo, &mut trace_buf[16..32]);
    let mut span_buf: [u8; 16] = [0u8; 16];
    write_hex_u64(span, &mut span_buf);
    (trace_buf, span_buf)
}

/// Parses and lowercases a W3C `traceparent` header directly on the stack without heap allocation.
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
    let bytes: &[u8] = header.trim().as_bytes();
    if bytes.len() != TRACEPARENT_LEN
        || bytes[2] != BYTE_DASH
        || bytes[35] != BYTE_DASH
        || bytes[52] != BYTE_DASH
    {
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

/// Borrows the last value of lowercase request header `name` without allocating.
///
/// # Arguments
///
/// - `&'a Request` - Incoming HTTP request.
/// - `&str` - Lowercase header key.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed last header value, if present.
#[inline(always)]
pub(crate) fn get_request_header_back_ref<'a>(request: &'a Request, name: &str) -> Option<&'a str> {
    request
        .get_headers()
        .get(name)
        .and_then(|values: &RequestHeadersValue| values.back())
        .map(String::as_str)
}

/// Reports whether `value` satisfies RFC 9110 HTTP header field-value rules (matching `Response::set_header`).
///
/// # Arguments
///
/// - `&str` - Candidate response header value.
///
/// # Returns
///
/// - `bool` - `true` iff every byte is valid in an HTTP header value.
#[inline]
pub(crate) fn is_valid_http_header_value(value: &str) -> bool {
    let (chunks, rem): (&[[u8; 8]], &[u8]) = value.as_bytes().as_chunks::<8>();
    for chunk in chunks {
        let word: u64 = u64::from_ne_bytes(*chunk);
        let mut mask: u64 = word & SWAR_HI_BITS;
        mask |= word.wrapping_sub(SWAR_SPACES) & SWAR_HI_BITS;
        mask |= word.wrapping_add(SWAR_LO_BITS) & SWAR_HI_BITS;
        if mask != 0 {
            for &byte in chunk {
                if !HTTP_HEADER_VALUE_VALID_LUT[byte as usize] {
                    return false;
                }
            }
        }
    }
    for &byte in rem {
        if !HTTP_HEADER_VALUE_VALID_LUT[byte as usize] {
            return false;
        }
    }
    true
}

/// Sets a lowercase response header using a 1-slot `VecDeque` or reuses an existing slot in place.
///
/// Rejects values failing RFC 9110 header-value validation to match [`Response::set_header`].
///
/// # Arguments
///
/// - `&mut ResponseHeaders` - Mutable response header map.
/// - `&str` - Pre-normalized lowercase header key.
/// - `&str` - Header value slice.
#[inline]
pub(crate) fn set_response_header_fast(headers: &mut ResponseHeaders, key: &str, value: &str) {
    if !is_valid_http_header_value(value) {
        return;
    }
    if let Some(slot) = headers.get_mut(key) {
        if let Some(first) = slot.front_mut() {
            first.clear();
            first.push_str(value);
            slot.truncate(1);
            return;
        }
        slot.push_back(value.to_owned());
        return;
    }
    headers.insert(key.to_owned(), VecDeque::from([value.to_owned()]));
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
