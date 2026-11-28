use super::*;

/// Applies one SplitMix64 avalanche mix step.
///
/// # Arguments
///
/// - `u64` - Input word.
///
/// # Returns
///
/// - `u64` - Mixed 64-bit word.
#[inline]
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

/// Formats a 64-bit value into 16 lowercase hexadecimal ASCII bytes.
///
/// # Arguments
///
/// - `u64` - 64-bit word.
/// - `&mut [u8]` - Destination buffer of at least 16 bytes.
#[inline]
pub(crate) fn write_hex_u64(word: u64, dst: &mut [u8]) {
    let mut idx: usize = 0;
    while idx < 16 {
        let shift: usize = (15 - idx) * 4;
        dst[idx] = HEX_DIGITS[((word >> shift) & 0x0F) as usize];
        idx += 1;
    }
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
    if bytes.len() != TRACEPARENT_LEN || bytes[2] != b'-' || bytes[35] != b'-' || bytes[52] != b'-'
    {
        return None;
    }
    let ver_hi: u8 = HEX_DECODE_TABLE[bytes[0] as usize];
    let ver_lo: u8 = HEX_DECODE_TABLE[bytes[1] as usize];
    let flags_hi: u8 = HEX_DECODE_TABLE[bytes[53] as usize];
    let flags_lo: u8 = HEX_DECODE_TABLE[bytes[54] as usize];
    let mut invalid: u8 = (ver_hi | ver_lo) | (flags_hi | flags_lo);
    let version: u8 = (ver_hi << 4) | ver_lo;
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
    let flags: u8 = (flags_hi << 4) | flags_lo;
    Some((trace_id, parent_id, (flags & 0x01) != 0))
}

/// Parses a W3C `traceparent` header (`00-<32hex>-<16hex>-<2hex>`).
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
    if bytes.len() != TRACEPARENT_LEN || bytes[2] != b'-' || bytes[35] != b'-' || bytes[52] != b'-'
    {
        return None;
    }
    let ver_hi: u8 = HEX_DECODE_TABLE[bytes[0] as usize];
    let ver_lo: u8 = HEX_DECODE_TABLE[bytes[1] as usize];
    let flags_hi: u8 = HEX_DECODE_TABLE[bytes[53] as usize];
    let flags_lo: u8 = HEX_DECODE_TABLE[bytes[54] as usize];
    let mut invalid: u8 = (ver_hi | ver_lo) | (flags_hi | flags_lo);
    let version: u8 = (ver_hi << 4) | ver_lo;
    if (invalid & 0x80) != 0 || version == TRACEPARENT_INVALID_VERSION {
        return None;
    }
    let mut trace_nonzero: u8 = 0;
    let mut upper_mask: u8 = 0;
    for &raw in &bytes[3..35] {
        let nibble: u8 = HEX_DECODE_TABLE[raw as usize];
        invalid |= nibble;
        trace_nonzero |= nibble;
        upper_mask |= raw & 0x40 & !((raw & 0x20) << 1);
    }
    let mut parent_nonzero: u8 = 0;
    for &raw in &bytes[36..52] {
        let nibble: u8 = HEX_DECODE_TABLE[raw as usize];
        invalid |= nibble;
        parent_nonzero |= nibble;
        upper_mask |= raw & 0x40 & !((raw & 0x20) << 1);
    }
    if (invalid & 0x80) != 0 || trace_nonzero == 0 || parent_nonzero == 0 {
        return None;
    }
    let sampled: bool = (((flags_hi << 4) | flags_lo) & 0x01) != 0;
    if upper_mask == 0 {
        return Some((
            trimmed[3..35].to_owned(),
            trimmed[36..52].to_owned(),
            sampled,
        ));
    }
    let (trace_bytes, parent_bytes, _): ([u8; 32], [u8; 16], bool) =
        parse_traceparent_stack(trimmed)?;
    let trace_id: String = from_utf8(&trace_bytes).ok()?.to_owned();
    let parent_id: String = from_utf8(&parent_bytes).ok()?.to_owned();
    Some((trace_id, parent_id, sampled))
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
    buf[2] = b'-';
    buf[3..35].copy_from_slice(trace_id);
    buf[35] = b'-';
    buf[36..52].copy_from_slice(span_id);
    buf[52] = b'-';
    buf[53..55].copy_from_slice(flags);
    from_utf8(buf).ok()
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
    out.push('-');
    out.push_str(trace_id);
    out.push('-');
    out.push_str(span_id);
    out.push('-');
    out.push_str(flags);
    out
}

/// Formats a `Server-Timing` header (`<label>;dur=<ms.xx>`) into a stack buffer without heap allocation.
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
    let frac: u8 = (centi_ms % 100) as u8;
    let mut digits: [u8; 20] = [0u8; 20];
    let mut dpos: usize = digits.len();
    if whole_ms == 0 {
        dpos -= 1;
        digits[dpos] = b'0';
    } else {
        let mut n: u64 = whole_ms;
        while n > 0 {
            dpos -= 1;
            digits[dpos] = b'0' + (n % 10) as u8;
            n /= 10;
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
    buf[pos] = b'.';
    buf[pos + 1] = b'0' + (frac / 10);
    buf[pos + 2] = b'0' + (frac % 10);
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
#[inline]
pub(crate) fn get_request_header_back_ref<'a>(request: &'a Request, name: &str) -> Option<&'a str> {
    request
        .get_headers()
        .get(name)
        .and_then(|values: &RequestHeadersValue| values.back())
        .map(String::as_str)
}
