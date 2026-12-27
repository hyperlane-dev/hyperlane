use super::*;

/// Returns the calling thread's dedicated telemetry stripe index (`0..TELEMETRY_STRIPE_COUNT`).
///
/// # Returns
///
/// - `usize` - Cache-line-aligned stripe index.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn current_telemetry_stripe() -> usize {
    TELEMETRY_STRIPE_INDEX.with(|idx: &usize| *idx)
}

/// Formats a `u64` into a caller-provided uninitialized stack buffer with zero heap allocation.
///
/// # Arguments
///
/// - `u64` - Unsigned integer to format.
/// - `&mut DecimalStackBuf` - Uninitialized 20-byte stack buffer.
///
/// # Returns
///
/// - `&str` - Borrowed decimal ASCII slice.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn format_u64_stack(mut value: u64, buf: &mut DecimalStackBuf) -> &str {
    if value < 100 {
        return DEC_0_99[value as usize];
    }
    let mut pos: usize = DECIMAL_STACK_CAP;
    while value >= 100 {
        let pair: usize = ((value % 100) as usize) * 2;
        value /= 100;
        pos -= 2;
        buf[pos].write(DEC_DIGITS_LUT[pair]);
        buf[pos + 1].write(DEC_DIGITS_LUT[pair + 1]);
    }
    if value < 10 {
        pos -= 1;
        buf[pos].write(BYTE_ZERO + (value as u8));
    } else {
        let pair: usize = (value as usize) * 2;
        pos -= 2;
        buf[pos].write(DEC_DIGITS_LUT[pair]);
        buf[pos + 1].write(DEC_DIGITS_LUT[pair + 1]);
    }
    // SAFETY: `buf[pos..DECIMAL_STACK_CAP]` was initialized exclusively with ASCII digits.
    unsafe {
        from_utf8_unchecked(from_raw_parts(
            buf.as_ptr().add(pos).cast::<u8>(),
            DECIMAL_STACK_CAP - pos,
        ))
    }
}

/// Formats an [`IpAddr`] into a caller-provided uninitialized stack buffer with zero heap allocation.
///
/// # Arguments
///
/// - `IpAddr` - IPv4 or IPv6 address.
/// - `&mut IpStackBuf` - Uninitialized 48-byte stack buffer.
///
/// # Returns
///
/// - `&[u8]` - Canonical ASCII IP bytes inside `buf`.
#[inline]
pub(crate) fn format_ip_stack(ip: IpAddr, buf: &mut IpStackBuf) -> &[u8] {
    match ip {
        IpAddr::V4(v4) => {
            let octets: [u8; 4] = v4.octets();
            let mut pos: usize = 0;
            let mut idx: usize = 0;
            while idx < 4 {
                if idx > 0 {
                    buf[pos].write(b'.');
                    pos += 1;
                }
                let oct: u8 = octets[idx];
                if oct >= 100 {
                    buf[pos].write(BYTE_ZERO + (oct / 100));
                    let rem: usize = ((oct % 100) as usize) * 2;
                    buf[pos + 1].write(DEC_DIGITS_LUT[rem]);
                    buf[pos + 2].write(DEC_DIGITS_LUT[rem + 1]);
                    pos += 3;
                } else {
                    let s: &[u8] = DEC_0_99[oct as usize].as_bytes();
                    let mut k: usize = 0;
                    while k < s.len() {
                        buf[pos].write(s[k]);
                        pos += 1;
                        k += 1;
                    }
                }
                idx += 1;
            }
            // SAFETY: `buf[0..pos]` was initialized with ASCII IPv4 bytes.
            unsafe { from_raw_parts(buf.as_ptr().cast::<u8>(), pos) }
        }
        IpAddr::V6(v6) => {
            let segs: [u16; 8] = v6.segments();
            let mut pos: usize = 0;
            let mut idx: usize = 0;
            while idx < 8 {
                if idx > 0 {
                    buf[pos].write(b':');
                    pos += 1;
                }
                let seg: u16 = segs[idx];
                let mut shift: u32 = 12;
                let mut started: bool = false;
                loop {
                    let nib: u8 = ((seg >> shift) & 0x0F) as u8;
                    if started || nib != 0 || shift == 0 {
                        started = true;
                        let ch: u8 = if nib < 10 {
                            BYTE_ZERO + nib
                        } else {
                            b'a' + (nib - 10)
                        };
                        buf[pos].write(ch);
                        pos += 1;
                    }
                    if shift == 0 {
                        break;
                    }
                    shift -= 4;
                }
                idx += 1;
            }
            // SAFETY: `buf[0..pos]` was initialized with ASCII hex IPv6 bytes.
            unsafe { from_raw_parts(buf.as_ptr().cast::<u8>(), pos) }
        }
    }
}

/// Finds the first index of `needle` inside `bytes` using overlapping-tail 16-byte NEON/SSE2 and 8-byte SWAR scanning.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
/// - `u8` - Target delimiter byte.
///
/// # Returns
///
/// - `Option<usize>` - Byte offset of the first occurrence, or `None`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_byte_simd(bytes: &[u8], needle: u8) -> Option<usize> {
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let vneedle: uint8x16_t = vdupq_n_u8(needle);
            let mut idx: usize = 0;
            loop {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let eq: uint8x16_t = vceqq_u8(chunk, vneedle);
                if vmaxvq_u8(eq) != 0 {
                    let nibbles: u64 = vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(eq), 4)),
                        0,
                    );
                    return Some(idx + ((nibbles.trailing_zeros() as usize) >> 2));
                }
                if idx + 16 >= len {
                    return None;
                }
                idx += 16;
                if idx + 16 > len {
                    idx = len - 16;
                }
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let vneedle: __m128i = _mm_set1_epi8(needle as i8);
            let mut idx: usize = 0;
            loop {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let mask: i32 = _mm_movemask_epi8(_mm_cmpeq_epi8(chunk, vneedle));
                if mask != 0 {
                    return Some(idx + (mask.trailing_zeros() as usize));
                }
                if idx + 16 >= len {
                    return None;
                }
                idx += 16;
                if idx + 16 > len {
                    idx = len - 16;
                }
            }
        }
    }
    let spread: u64 = SWAR_LO_ONES * u64::from(needle);
    let mut idx: usize = 0;
    while idx + 8 <= len {
        // SAFETY: `idx + 8 <= len` guarantees an 8-byte unaligned load stays inside `bytes`.
        let word: u64 = unsafe { bytes.as_ptr().add(idx).cast::<u64>().read_unaligned() };
        let xored: u64 = word ^ spread;
        let hit: u64 = xored.wrapping_sub(SWAR_LO_ONES) & !xored & SWAR_HI_BITS;
        if hit != 0 {
            return Some(idx + ((hit.trailing_zeros() as usize) >> 3));
        }
        idx += 8;
    }
    while idx < len {
        if bytes[idx] == needle {
            return Some(idx);
        }
        idx += 1;
    }
    None
}

/// Reports whether `bytes` contains any forbidden HTTP control byte (`< 0x20` except optional `HTAB`, or `0x7F`) using 16-byte SIMD and 8-byte SWAR.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
/// - `bool` - When `true`, permits horizontal tab (`0x09`); when `false`, rejects all `< 0x20`.
///
/// # Returns
///
/// - `bool` - `true` when any forbidden control byte is present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn has_ctl_bytes_simd(bytes: &[u8], allow_tab: bool) -> bool {
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let vspace: uint8x16_t = vdupq_n_u8(BYTE_SPACE);
            let vtab: uint8x16_t = vdupq_n_u8(BYTE_TAB);
            let vdel: uint8x16_t = vdupq_n_u8(BYTE_DEL);
            let mut idx: usize = 0;
            loop {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let low: uint8x16_t = vcltq_u8(chunk, vspace);
                let low_ctl: uint8x16_t = if allow_tab {
                    vbicq_u8(low, vceqq_u8(chunk, vtab))
                } else {
                    low
                };
                let bad: uint8x16_t = vorrq_u8(low_ctl, vceqq_u8(chunk, vdel));
                if vmaxvq_u8(bad) != 0 {
                    return true;
                }
                if idx + 16 >= len {
                    return false;
                }
                idx += 16;
                if idx + 16 > len {
                    idx = len - 16;
                }
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let vzero: __m128i = _mm_set1_epi8(0);
            let vspace: __m128i = _mm_set1_epi8(BYTE_SPACE as i8);
            let vtab: __m128i = _mm_set1_epi8(BYTE_TAB as i8);
            let vdel: __m128i = _mm_set1_epi8(BYTE_DEL as i8);
            let mut idx: usize = 0;
            loop {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let is_low: __m128i =
                    _mm_andnot_si128(_mm_cmplt_epi8(chunk, vzero), _mm_cmplt_epi8(chunk, vspace));
                let low_ctl: __m128i = if allow_tab {
                    _mm_andnot_si128(_mm_cmpeq_epi8(chunk, vtab), is_low)
                } else {
                    is_low
                };
                let bad: __m128i = _mm_or_si128(low_ctl, _mm_cmpeq_epi8(chunk, vdel));
                if _mm_movemask_epi8(bad) != 0 {
                    return true;
                }
                if idx + 16 >= len {
                    return false;
                }
                idx += 16;
                if idx + 16 > len {
                    idx = len - 16;
                }
            }
        }
    }
    let mut idx: usize = 0;
    while idx + 8 <= len {
        // SAFETY: `idx + 8 <= len` guarantees an 8-byte unaligned load stays inside `bytes`.
        let word: u64 = unsafe { bytes.as_ptr().add(idx).cast::<u64>().read_unaligned() };
        let mut suspect: u64 = word & SWAR_HI_BITS;
        suspect |= word.wrapping_sub(SWAR_SPACES) & !word & SWAR_HI_BITS;
        let xored_del: u64 = word ^ SWAR_DEL;
        suspect |= xored_del.wrapping_sub(SWAR_LO_ONES) & !xored_del & SWAR_HI_BITS;
        if suspect != 0 {
            break;
        }
        idx += 8;
    }
    while idx < len {
        let b: u8 = bytes[idx];
        let is_ctl: bool = if allow_tab {
            b != BYTE_TAB && (b < BYTE_SPACE || b == BYTE_DEL)
        } else {
            b < BYTE_SPACE || b == BYTE_DEL
        };
        if is_ctl {
            return true;
        }
        idx += 1;
    }
    false
}

/// Checks whether a single `Accept` header value negotiates `text/event-stream` (ignoring `;q=...` parameters).
///
/// # Arguments
///
/// - `&[u8]` - Raw `Accept` header value bytes.
///
/// # Returns
///
/// - `bool` - `true` when `text/event-stream` appears as a media range token.
#[inline]
pub(crate) fn accept_value_has_event_stream(raw: &[u8]) -> bool {
    if raw.len() < MEDIA_TYPE_EVENT_STREAM.len() {
        return false;
    }
    let mut rest: &[u8] = raw;
    loop {
        let (part, next): (&[u8], &[u8]) = match find_byte_simd(rest, BYTE_COMMA) {
            Some(pos) => (&rest[..pos], &rest[pos + 1..]),
            None => (rest, &[]),
        };
        let media: &[u8] = match find_byte_simd(part, BYTE_SEMICOLON) {
            Some(semi) => part[..semi].trim_ascii(),
            None => part.trim_ascii(),
        };
        if media.len() == MEDIA_TYPE_EVENT_STREAM.len()
            && (media[0] | ASCII_CASE_BIT) == BYTE_LOWER_T
            && media.eq_ignore_ascii_case(MEDIA_TYPE_EVENT_STREAM)
        {
            return true;
        }
        if next.is_empty() {
            return false;
        }
        rest = next;
    }
}

/// Checks whether any `Accept` request header value negotiates `text/event-stream`.
///
/// # Arguments
///
/// - `&VecDeque<String>` - All `Accept` request header lines.
///
/// # Returns
///
/// - `bool` - `true` when any value includes `text/event-stream`.
#[inline]
pub(crate) fn accept_requests_event_stream(accept_vals: &VecDeque<String>) -> bool {
    for val in accept_vals.iter() {
        if accept_value_has_event_stream(val.as_bytes()) {
            return true;
        }
    }
    false
}

/// Parses an ASCII unsigned 64-bit decimal integer without allocating.
///
/// # Arguments
///
/// - `&str` - Trimmed ASCII digit string.
///
/// # Returns
///
/// - `Option<u64>` - Parsed integer, or `None` if empty, non-digit, or overflowing.
#[inline]
pub(crate) fn parse_u64_ascii(raw: &str) -> Option<u64> {
    let bytes: &[u8] = raw.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    let mut acc: u64 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add(u64::from(b - BYTE_ZERO))?;
    }
    Some(acc)
}

/// Validates a `Last-Event-ID` header value for bounded length and control-byte safety.
///
/// # Arguments
///
/// - `&str` - Raw `Last-Event-ID` header value.
/// - `usize` - Maximum allowed byte length (`0` disables byte cap).
///
/// # Returns
///
/// - `bool` - `true` when safe and within configured byte length.
#[inline]
pub(crate) fn validate_last_event_id(raw: &str, max_bytes: usize) -> bool {
    let trimmed: &str = raw.trim_ascii();
    let bytes: &[u8] = trimmed.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    if max_bytes > 0 && bytes.len() > max_bytes {
        return false;
    }
    !has_ctl_bytes_simd(bytes, false)
}

/// Evaluates `Last-Event-ID` resume validity and optional numeric replay-window clamping.
///
/// # Arguments
///
/// - `&str` - Candidate `Last-Event-ID` value.
/// - `usize` - Maximum permitted byte length (`0` disables byte cap).
/// - `Option<u64>` - Optional latest server event cursor for numeric replay-window clamping.
/// - `u64` - Maximum permitted replay gap (`0` disables clamping).
///
/// # Returns
///
/// - `(ResumeDecision, Option<u64>)` - Resume decision paired with effective numeric cursor when numeric.
#[inline]
pub(crate) fn evaluate_last_event_id_resume(
    raw: &str,
    max_bytes: usize,
    latest_event_id: Option<u64>,
    max_replay_window: u64,
) -> (ResumeDecision, Option<u64>) {
    if !validate_last_event_id(raw, max_bytes) {
        return (ResumeDecision::Invalid, None);
    }
    let trimmed: &str = raw.trim_ascii();
    let parsed_opt: Option<u64> = parse_u64_ascii(trimmed);
    if let (Some(req_id), Some(latest_id)) = (parsed_opt, latest_event_id)
        && max_replay_window > 0
    {
        let oldest_allowed: u64 = latest_id.saturating_sub(max_replay_window);
        if req_id < oldest_allowed {
            return (ResumeDecision::Clamped, Some(oldest_allowed));
        }
    }
    (ResumeDecision::Resumed, parsed_opt)
}

/// Validates an HTTP header field name and normalizes it to lowercase ASCII.
///
/// # Arguments
///
/// - `&str` - Candidate header field name.
///
/// # Returns
///
/// - `Result<String, SseBackpressureError>` - Lowercase validated header name, or error.
pub(crate) fn normalize_header_name(raw: &str) -> Result<String, SseBackpressureError> {
    let trimmed: &str = raw.trim();
    let bytes: &[u8] = trimmed.as_bytes();
    if bytes.is_empty() {
        return Err(SseBackpressureError::InvalidHeaderName(raw.to_owned()));
    }
    let mut out: String = String::with_capacity(bytes.len());
    for &b in bytes {
        if !HTTP_TCHAR_LUT[usize::from(b)] {
            return Err(SseBackpressureError::InvalidHeaderName(raw.to_owned()));
        }
        out.push(b.to_ascii_lowercase() as char);
    }
    Ok(out)
}

/// Validates an HTTP header value or SSE comment for non-emptiness and control-byte safety.
///
/// # Arguments
///
/// - `&str` - Candidate value string.
/// - `bool` - Whether horizontal tab (`0x09`) is allowed.
///
/// # Returns
///
/// - `Result<(), SseBackpressureError>` - `Ok(())` when valid, or `InvalidHeaderValue`.
pub(crate) fn validate_header_value(
    raw: &str,
    allow_tab: bool,
) -> Result<(), SseBackpressureError> {
    if raw.trim().is_empty() || has_ctl_bytes_simd(raw.as_bytes(), allow_tab) {
        return Err(SseBackpressureError::InvalidHeaderValue(raw.to_owned()));
    }
    Ok(())
}

/// Validates and parses an exact or trailing-`*` segment-bounded path rule.
///
/// # Arguments
///
/// - `&str` - Raw path rule (for example `"/events/*"` or `"/api/stream"`).
///
/// # Returns
///
/// - `Result<(String, bool), SseBackpressureError>` - `(normalized_path, is_prefix)` or error.
pub(crate) fn parse_path_rule(raw: &str) -> Result<(String, bool), SseBackpressureError> {
    let trimmed: &str = raw.trim();
    let bytes: &[u8] = trimmed.as_bytes();
    if bytes.is_empty() || bytes[0] != BYTE_SLASH {
        return Err(SseBackpressureError::InvalidPathRule(raw.to_owned()));
    }
    for &b in bytes {
        if b <= BYTE_SPACE || b == BYTE_DEL || b == b'?' || b == b'#' {
            return Err(SseBackpressureError::InvalidPathRule(raw.to_owned()));
        }
    }
    let (body, is_prefix): (&str, bool) = match trimmed.strip_suffix('*') {
        Some(stripped) => (stripped, true),
        None => (trimmed, false),
    };
    let clean: &str = body.trim_end_matches('/');
    if clean.is_empty() {
        return Ok((ROOT_SLASH.to_owned(), is_prefix));
    }
    Ok((clean.to_owned(), is_prefix))
}

/// Computes a 256-bit mixed prefilter byte for a non-root `/`-anchored path (`len >= min_len`).
///
/// # Arguments
///
/// - `&[u8]` - Path bytes starting with `'/'`.
/// - `usize` - Minimum byte length across non-root entries (`>= 2`).
///
/// # Returns
///
/// - `u8` - Mixed prefilter byte index in `0..=255`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn path_mix_byte(bytes: &[u8], min_len: usize) -> u8 {
    if min_len >= 3 {
        bytes[1].wrapping_mul(31).wrapping_add(bytes[2])
    } else {
        bytes[1]
    }
}

/// Reports whether `path` matches non-root normalized `prefix` on a `'/'` segment boundary.
///
/// # Arguments
///
/// - `&[u8]` - Incoming request path bytes.
/// - `&[u8]` - Non-root normalized prefix bytes (`len >= 2`).
///
/// # Returns
///
/// - `bool` - `true` when matched.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn path_matches_non_root_prefix(path: &[u8], prefix: &[u8]) -> bool {
    let plen: usize = prefix.len();
    if path.len() < plen {
        return false;
    }
    if path.len() > plen && path[plen] != BYTE_SLASH {
        return false;
    }
    if path[plen - 1] != prefix[plen - 1] {
        return false;
    }
    &path[..plen] == prefix
}

/// Compiles trusted proxy CIDR rules into an O(1) DIR-16 IPv4 lookup table and merged binary-search IPv6 ranges.
///
/// # Arguments
///
/// - `&[String]` - Trusted proxy CIDR strings (for example `"10.0.0.0/8"`, `"127.0.0.1/32"`, `"::1/128"`).
///
/// # Returns
///
/// - `Result<CompiledProxyCidrs, SseBackpressureError>` - Compiled matcher or error.
pub(crate) fn compile_proxy_cidrs(
    cidrs: &[String],
) -> Result<CompiledProxyCidrs, SseBackpressureError> {
    if cidrs.is_empty() {
        return Ok(CompiledProxyCidrs {
            has_rules: false,
            v4_dir16: Box::from([]),
            v4_sub_ranges: Box::from([]),
            v6_ranges: Box::from([]),
        });
    }
    let mut v4_dir16: Vec<u16> = vec![0u16; DIR16_TABLE_LEN];
    let mut v4_sub_map: HashMap<usize, Vec<(u32, u32)>> = HashMap::new();
    let mut v6_raw: Vec<Ipv6CidrRange> = Vec::new();
    for raw in cidrs {
        let trimmed: &str = raw.trim();
        let (addr_str, prefix_opt): (&str, Option<&str>) = match trimmed.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (trimmed, None),
        };
        let ip: IpAddr = addr_str
            .parse::<IpAddr>()
            .map_err(|_: AddrParseError| SseBackpressureError::InvalidProxyCidr(raw.clone()))?;
        match ip {
            IpAddr::V4(v4) => {
                let prefix_len: u32 = match prefix_opt {
                    Some(p) => {
                        let parsed: u32 = parse_u64_ascii(p)
                            .and_then(|v: u64| u32::try_from(v).ok())
                            .ok_or_else(|| SseBackpressureError::InvalidProxyCidr(raw.clone()))?;
                        if parsed > 32 {
                            return Err(SseBackpressureError::InvalidProxyCidr(raw.clone()));
                        }
                        parsed
                    }
                    None => 32,
                };
                let bits: u32 = u32::from(v4);
                let mask: u32 = if prefix_len == 0 {
                    0
                } else {
                    !0u32 << (32 - prefix_len)
                };
                let start: u32 = bits & mask;
                let end: u32 = start | !mask;
                if prefix_len <= 16 {
                    let b_start: usize = (start >> 16) as usize;
                    let b_end: usize = (end >> 16) as usize;
                    let mut b: usize = b_start;
                    while b <= b_end {
                        v4_dir16[b] = 1;
                        b += 1;
                    }
                } else {
                    let bucket: usize = (start >> 16) as usize;
                    if v4_dir16[bucket] != 1 {
                        v4_sub_map.entry(bucket).or_default().push((start, end));
                    }
                }
            }
            IpAddr::V6(v6) => {
                let prefix_len: u32 = match prefix_opt {
                    Some(p) => {
                        let parsed: u32 = parse_u64_ascii(p)
                            .and_then(|v: u64| u32::try_from(v).ok())
                            .ok_or_else(|| SseBackpressureError::InvalidProxyCidr(raw.clone()))?;
                        if parsed > 128 {
                            return Err(SseBackpressureError::InvalidProxyCidr(raw.clone()));
                        }
                        parsed
                    }
                    None => 128,
                };
                let bits: u128 = u128::from(v6);
                let mask: u128 = if prefix_len == 0 {
                    0
                } else {
                    !0u128 << (128 - prefix_len)
                };
                let start: u128 = bits & mask;
                let end: u128 = start | !mask;
                v6_raw.push((start, end));
            }
        }
    }
    let mut v4_sub_ranges: Vec<Box<[(u32, u32)]>> = Vec::with_capacity(v4_sub_map.len());
    let mut buckets_sorted: Vec<(usize, Vec<(u32, u32)>)> = v4_sub_map.into_iter().collect();
    buckets_sorted.sort_unstable_by_key(|(b, _): &(usize, Vec<(u32, u32)>)| *b);
    for (bucket, mut ranges) in buckets_sorted {
        if v4_dir16[bucket] == 1 {
            continue;
        }
        ranges.sort_unstable();
        let mut merged: Vec<(u32, u32)> = Vec::with_capacity(ranges.len());
        for (s, e) in ranges {
            if let Some(last) = merged.last_mut()
                && s <= last.1.saturating_add(1)
            {
                if e > last.1 {
                    last.1 = e;
                }
            } else {
                merged.push((s, e));
            }
        }
        let slot_idx: u16 = (v4_sub_ranges.len() + 2) as u16;
        v4_dir16[bucket] = slot_idx;
        v4_sub_ranges.push(merged.into_boxed_slice());
    }
    v6_raw.sort_unstable();
    let mut v6_merged: Vec<Ipv6CidrRange> = Vec::with_capacity(v6_raw.len());
    for (s, e) in v6_raw {
        if let Some(last) = v6_merged.last_mut()
            && s <= last.1.saturating_add(1)
        {
            if e > last.1 {
                last.1 = e;
            }
        } else {
            v6_merged.push((s, e));
        }
    }
    Ok(CompiledProxyCidrs {
        has_rules: true,
        v4_dir16: v4_dir16.into_boxed_slice(),
        v4_sub_ranges: v4_sub_ranges.into_boxed_slice(),
        v6_ranges: v6_merged.into_boxed_slice(),
    })
}

/// Tests whether `ip` matches any compiled trusted-proxy CIDR using O(1) DIR-16 IPv4 or binary-search IPv6 lookup.
///
/// # Arguments
///
/// - `&CompiledProxyCidrs` - Compiled proxy CIDR matcher.
/// - `IpAddr` - Candidate peer or forwarded hop IP address.
///
/// # Returns
///
/// - `bool` - `true` when `ip` belongs to a trusted proxy CIDR.
#[inline]
pub(crate) fn proxy_cidr_contains(compiled: &CompiledProxyCidrs, ip: IpAddr) -> bool {
    if !compiled.has_rules {
        return false;
    }
    match ip {
        IpAddr::V4(v4) => {
            let bits: u32 = u32::from(v4);
            let tag: u16 = compiled.v4_dir16[(bits >> 16) as usize];
            if tag == 0 {
                return false;
            }
            if tag == 1 {
                return true;
            }
            let ranges: &[(u32, u32)] = &compiled.v4_sub_ranges[(tag - 2) as usize];
            let mut lo: usize = 0;
            let mut hi: usize = ranges.len();
            while lo < hi {
                let mid: usize = lo + ((hi - lo) >> 1);
                let (s, e): (u32, u32) = ranges[mid];
                if bits < s {
                    hi = mid;
                } else if bits > e {
                    lo = mid + 1;
                } else {
                    return true;
                }
            }
            false
        }
        IpAddr::V6(v6) => {
            let bits: u128 = u128::from(v6);
            let ranges: &[Ipv6CidrRange] = &compiled.v6_ranges;
            let mut lo: usize = 0;
            let mut hi: usize = ranges.len();
            while lo < hi {
                let mid: usize = lo + ((hi - lo) >> 1);
                let (s, e): Ipv6CidrRange = ranges[mid];
                if bits < s {
                    hi = mid;
                } else if bits > e {
                    lo = mid + 1;
                } else {
                    return true;
                }
            }
            false
        }
    }
}

/// Parses an RFC 7239 `Forwarded` `for=` node token (`1.2.3.4`, `"1.2.3.4:80"`, `"[::1]:443"`) into an [`IpAddr`].
///
/// # Arguments
///
/// - `&str` - Raw `for=` parameter value.
///
/// # Returns
///
/// - `Option<IpAddr>` - Parsed IP address, or `None` for obfuscated/malformed tokens.
#[inline]
pub(crate) fn parse_forwarded_node_ip(raw: &str) -> Option<IpAddr> {
    let trimmed: &str = raw.trim_ascii().trim_matches('"');
    if let Some(rest) = trimmed.strip_prefix('[') {
        let end: usize = find_byte_simd(rest.as_bytes(), b']')?;
        return rest[..end].parse::<Ipv6Addr>().ok().map(IpAddr::V6);
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(ip);
    }
    if let Some((host, _)) = trimmed.rsplit_once(':') {
        return host.parse::<Ipv4Addr>().ok().map(IpAddr::V4);
    }
    None
}

/// Resolves the effective client IP using DIR-16 trusted-proxy right-to-left peeling on `X-Forwarded-For` and `Forwarded`.
///
/// # Arguments
///
/// - `&RequestHeaders` - Incoming request headers.
/// - `Option<IpAddr>` - Direct TCP/QUIC peer IP address.
/// - `&CompiledProxyCidrs` - Compiled trusted-proxy CIDRs.
///
/// # Returns
///
/// - `Option<IpAddr>` - Effective client IP address after peeling trusted hops.
#[inline]
pub(crate) fn peel_client_ip(
    headers: &RequestHeaders,
    peer_ip: Option<IpAddr>,
    proxies: &CompiledProxyCidrs,
) -> Option<IpAddr> {
    let direct: IpAddr = peer_ip?;
    if !proxies.has_rules || !proxy_cidr_contains(proxies, direct) {
        return Some(direct);
    }
    let mut xff_vals: Option<&VecDeque<String>> = None;
    let mut fwd_vals: Option<&VecDeque<String>> = None;
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, v) in headers.iter() {
            if k.as_str() == X_FORWARDED_FOR {
                xff_vals = Some(v);
            } else if k.as_str() == FORWARDED {
                fwd_vals = Some(v);
            }
        }
    } else {
        xff_vals = headers.get(X_FORWARDED_FOR);
        fwd_vals = headers.get(FORWARDED);
    }
    if let Some(vals) = xff_vals {
        let mut last_valid: Option<IpAddr> = None;
        for line in vals.iter().rev() {
            for hop in line.rsplit(',') {
                let candidate: &str = hop.trim_ascii();
                if let Some(ip) = parse_forwarded_node_ip(candidate) {
                    last_valid = Some(ip);
                    if !proxy_cidr_contains(proxies, ip) {
                        return Some(ip);
                    }
                }
            }
        }
        if last_valid.is_some() {
            return last_valid;
        }
    }
    if let Some(vals) = fwd_vals {
        let mut last_valid: Option<IpAddr> = None;
        for line in vals.iter().rev() {
            for elem in line.rsplit(',') {
                for param in elem.split(';') {
                    let p: &str = param.trim_ascii();
                    if p.len() > FORWARDED_FOR_PREFIX.len()
                        && p.as_bytes()[..FORWARDED_FOR_PREFIX.len()]
                            .eq_ignore_ascii_case(FORWARDED_FOR_PREFIX.as_bytes())
                        && let Some(ip) = parse_forwarded_node_ip(&p[FORWARDED_FOR_PREFIX.len()..])
                    {
                        last_valid = Some(ip);
                        if !proxy_cidr_contains(proxies, ip) {
                            return Some(ip);
                        }
                    }
                }
            }
        }
        if last_valid.is_some() {
            return last_valid;
        }
    }
    Some(direct)
}

/// Extracts `Accept`, `Last-Event-ID`, and optional tenant headers in a single pass on small maps.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Incoming request header map.
/// - `Option<&str>` - Optional lowercased tenant header name.
///
/// # Returns
///
/// - `ScannedSseHeaders<'a>` - `(accept_vals, last_event_id, tenant_val)`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn scan_sse_request_headers<'a>(
    headers: &'a RequestHeaders,
    tenant_header: Option<&str>,
) -> ScannedSseHeaders<'a> {
    if headers.is_empty() {
        return (None, None, None);
    }
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        let mut acc_vals: Option<&'a VecDeque<String>> = None;
        let mut lei_val: Option<&'a str> = None;
        let mut ten_val: Option<&'a str> = None;
        for (k, vals) in headers.iter() {
            let name: &str = k.as_str();
            if name == ACCEPT {
                acc_vals = Some(vals);
            }
            if name == HEADER_LAST_EVENT_ID {
                lei_val = vals.back().map(String::as_str);
            }
            if tenant_header == Some(name) {
                ten_val = vals.back().map(String::as_str);
            }
        }
        return (acc_vals, lei_val, ten_val);
    }
    let acc_vals: Option<&'a VecDeque<String>> = headers.get(ACCEPT);
    let lei_val: Option<&'a str> = headers
        .get(HEADER_LAST_EVENT_ID)
        .and_then(|vals: &VecDeque<String>| vals.back())
        .map(String::as_str);
    let ten_val: Option<&'a str> = tenant_header
        .and_then(|name: &str| headers.get(name))
        .and_then(|vals: &VecDeque<String>| vals.back())
        .map(String::as_str);
    (acc_vals, lei_val, ten_val)
}

/// Resolves client IP bytes into `ip_buf` after trusted-proxy peeling, falling back to `anonymous`.
///
/// # Arguments
///
/// - `&RequestHeaders` - Incoming request headers.
/// - `Option<IpAddr>` - Direct transport peer IP address.
/// - `&CompiledProxyCidrs` - Compiled trusted proxy matcher.
/// - `&'a mut IpStackBuf` - Stack buffer for formatted IP text.
///
/// # Returns
///
/// - `&'a [u8]` - Borrowed IP byte slice or `anonymous`.
#[inline(always)]
pub(crate) fn resolve_ip_or_anon<'a>(
    headers: &RequestHeaders,
    peer_ip: Option<IpAddr>,
    trusted_proxies: &CompiledProxyCidrs,
    ip_buf: &'a mut IpStackBuf,
) -> &'a [u8] {
    match peel_client_ip(headers, peer_ip, trusted_proxies) {
        Some(ip) => format_ip_stack(ip, ip_buf),
        None => ANONYMOUS_KEY.as_bytes(),
    }
}

/// Attempts a lock-free bounded atomic increment of `counter`, returning the incremented value on success.
///
/// # Arguments
///
/// - `&AtomicUsize` - Active stream counter.
/// - `usize` - Inclusive maximum permitted count.
/// - `usize` - Pre-observed counter value used for read-only saturation fast path.
///
/// # Returns
///
/// - `Option<usize>` - New incremented count (`<= limit`), or `None` when saturated.
#[inline(always)]
pub(crate) fn try_increment_bounded_from(
    counter: &AtomicUsize,
    limit: usize,
    current: usize,
) -> Option<usize> {
    if current >= limit {
        return None;
    }
    let prev: usize = counter.fetch_add(1, Ordering::AcqRel);
    if prev < limit {
        return Some(prev + 1);
    }
    let _: usize = counter.fetch_sub(1, Ordering::AcqRel);
    None
}

/// Computes the 64-bit `XxHash3_64` digest over a partition key byte slice.
///
/// # Arguments
///
/// - `&[u8]` - Partition key bytes.
///
/// # Returns
///
/// - `u64` - 64-bit `XxHash3_64` digest.
#[inline(always)]
pub(crate) fn hash_partition_key(key_bytes: &[u8]) -> u64 {
    let mut hasher: XxHash3_64 = XxHash3_64::with_seed(0);
    hasher.write(key_bytes);
    hasher.finish()
}

/// Builds a frozen HTTP/1.1 rejection wire frame (full or `HEAD`) once at engine compile time.
///
/// # Arguments
///
/// - `usize` - HTTP status code (`400`, `429`, or `503`).
/// - `&str` - Validated `Content-Type` header value.
/// - `&[u8]` - Rejection body payload bytes.
/// - `Option<&str>` - Optional formatted `Retry-After` seconds string.
/// - `bool` - When `true`, omits the body payload (`HEAD` response).
///
/// # Returns
///
/// - `Box<[u8]>` - Pre-serialized HTTP/1.1 wire bytes.
pub(crate) fn build_frozen_reject_wire(
    status_code: usize,
    content_type: &str,
    body: &[u8],
    retry_after: Option<&str>,
    is_head: bool,
) -> Box<[u8]> {
    let mut status_buf: DecimalStackBuf = [const { MaybeUninit::uninit() }; DECIMAL_STACK_CAP];
    let status_str: &str = format_u64_stack(status_code as u64, &mut status_buf);
    let mut len_buf: DecimalStackBuf = [const { MaybeUninit::uninit() }; DECIMAL_STACK_CAP];
    let len_str: &str = format_u64_stack(body.len() as u64, &mut len_buf);
    let reason: &str = match status_code {
        STATUS_BAD_REQUEST => REASON_BAD_REQUEST,
        STATUS_TOO_MANY_REQUESTS => REASON_TOO_MANY_REQUESTS,
        _ => REASON_SERVICE_UNAVAILABLE,
    };
    let mut wire: Vec<u8> = Vec::with_capacity(256 + body.len());
    wire.extend_from_slice(WIRE_HTTP11_PREFIX.as_bytes());
    wire.extend_from_slice(status_str.as_bytes());
    wire.push(BYTE_SPACE);
    wire.extend_from_slice(reason.as_bytes());
    wire.extend_from_slice(WIRE_CRLF.as_bytes());
    wire.extend_from_slice(WIRE_CONTENT_TYPE_PREFIX.as_bytes());
    wire.extend_from_slice(content_type.as_bytes());
    wire.extend_from_slice(WIRE_CRLF.as_bytes());
    wire.extend_from_slice(WIRE_CONTENT_LENGTH_PREFIX.as_bytes());
    wire.extend_from_slice(len_str.as_bytes());
    wire.extend_from_slice(WIRE_CRLF.as_bytes());
    if let Some(retry) = retry_after {
        wire.extend_from_slice(WIRE_RETRY_AFTER_PREFIX.as_bytes());
        wire.extend_from_slice(retry.as_bytes());
        wire.extend_from_slice(WIRE_CRLF.as_bytes());
    }
    wire.extend_from_slice(WIRE_CACHE_CONTROL_LINE.as_bytes());
    wire.extend_from_slice(WIRE_CONNECTION_KEEP_ALIVE.as_bytes());
    wire.extend_from_slice(WIRE_CRLF.as_bytes());
    if !is_head {
        wire.extend_from_slice(body);
    }
    wire.into_boxed_slice()
}

/// Borrows an immutable attribute slot from `attrs` using linear scan on small maps.
///
/// # Arguments
///
/// - `&'a HashMap<String, ArcAnySendSync>` - Context attribute map.
/// - `&str` - Internal attribute map key.
///
/// # Returns
///
/// - `Option<&'a ArcAnySendSync>` - Borrowed attribute slot, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_attr_ref<'a>(
    attrs: &'a HashMap<String, ArcAnySendSync>,
    key: &str,
) -> Option<&'a ArcAnySendSync> {
    if attrs.is_empty() {
        return None;
    }
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, v) in attrs.iter() {
            if k.as_str() == key {
                return Some(v);
            }
        }
        return None;
    }
    attrs.get(key)
}

/// Updates [`SseBackpressureSummary`] and [`SseBackpressureReqState`] in place on `ctx` in a single pass on small maps.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `SseBackpressureSummary` - Per-request admission summary.
/// - `SseBackpressureReqState` - Request-to-response handoff state.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn store_sse_context_slots(
    ctx: &mut Context,
    summary: SseBackpressureSummary,
    state: SseBackpressureReqState,
) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if attrs.is_empty() {
        let _: Option<ArcAnySendSync> =
            attrs.insert(ATTR_SUMMARY_MAP_KEY.to_owned(), Arc::new(summary));
        let _: Option<ArcAnySendSync> =
            attrs.insert(ATTR_STATE_MAP_KEY.to_owned(), Arc::new(state));
        return;
    }
    let mut found_state: bool = false;
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        let mut summary_slot: Option<&mut ArcAnySendSync> = None;
        let mut state_slot: Option<&mut ArcAnySendSync> = None;
        for (k, slot) in attrs.iter_mut() {
            if k.as_str() == ATTR_SUMMARY_MAP_KEY {
                summary_slot = Some(slot);
            } else if k.as_str() == ATTR_STATE_MAP_KEY {
                state_slot = Some(slot);
            }
        }
        if let Some(slot) = state_slot {
            if let Some(existing) =
                Arc::get_mut(slot).and_then(|any_mut: &mut (dyn Any + Send + Sync)| {
                    any_mut.downcast_mut::<SseBackpressureReqState>()
                })
            {
                *existing = state;
            } else {
                *slot = Arc::new(state);
            }
            found_state = true;
        }
        if let Some(slot) = summary_slot {
            if let Some(existing) =
                Arc::get_mut(slot).and_then(|any_mut: &mut (dyn Any + Send + Sync)| {
                    any_mut.downcast_mut::<SseBackpressureSummary>()
                })
            {
                *existing = summary;
            } else {
                *slot = Arc::new(summary);
            }
        } else {
            let _: Option<ArcAnySendSync> =
                attrs.insert(ATTR_SUMMARY_MAP_KEY.to_owned(), Arc::new(summary));
        }
    } else {
        if let Some(slot) = attrs.get_mut(ATTR_STATE_MAP_KEY) {
            if let Some(existing) =
                Arc::get_mut(slot).and_then(|any_mut: &mut (dyn Any + Send + Sync)| {
                    any_mut.downcast_mut::<SseBackpressureReqState>()
                })
            {
                *existing = state;
            } else {
                *slot = Arc::new(state);
            }
            found_state = true;
        }
        if let Some(slot) = attrs.get_mut(ATTR_SUMMARY_MAP_KEY) {
            if let Some(existing) =
                Arc::get_mut(slot).and_then(|any_mut: &mut (dyn Any + Send + Sync)| {
                    any_mut.downcast_mut::<SseBackpressureSummary>()
                })
            {
                *existing = summary;
            } else {
                *slot = Arc::new(summary);
            }
        } else {
            let _: Option<ArcAnySendSync> =
                attrs.insert(ATTR_SUMMARY_MAP_KEY.to_owned(), Arc::new(summary));
        }
    }
    if !found_state {
        let _: Option<ArcAnySendSync> =
            attrs.insert(ATTR_STATE_MAP_KEY.to_owned(), Arc::new(state));
    }
}

/// Consumes and resets [`SseBackpressureReqState`] in place without dropping the keep-alive slot.
///
/// # Arguments
///
/// - `&mut Context` - Active request/response context.
///
/// # Returns
///
/// - `Option<SseBackpressureReqState>` - Active handoff state, or `None` when absent.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn take_req_state_in_place(ctx: &mut Context) -> Option<SseBackpressureReqState> {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if attrs.is_empty() {
        return None;
    }
    let slot: &mut ArcAnySendSync = if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| k.as_str() == ATTR_STATE_MAP_KEY)
            .map(|(_, v): (&String, &mut ArcAnySendSync)| v)?
    } else {
        attrs.get_mut(ATTR_STATE_MAP_KEY)?
    };
    if let Some(existing) = Arc::get_mut(slot).and_then(|any_mut: &mut (dyn Any + Send + Sync)| {
        any_mut.downcast_mut::<SseBackpressureReqState>()
    }) {
        let out: SseBackpressureReqState = *existing;
        *existing = SseBackpressureReqState::default();
        return Some(out);
    }
    slot.downcast_ref::<SseBackpressureReqState>().copied()
}

/// Stores an admitted [`SseStreamPermit`] in `ctx`, reusing any existing slot in place.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `SseStreamPermit` - Admitted RAII SSE stream permit.
#[inline]
pub(crate) fn store_stream_permit_in_place(ctx: &mut Context, permit: SseStreamPermit) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if !attrs.is_empty() {
        if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
            for (k, slot) in attrs.iter_mut() {
                if k.as_str() == ATTR_PERMIT_MAP_KEY {
                    *slot = Arc::new(permit);
                    return;
                }
            }
        } else if let Some(slot) = attrs.get_mut(ATTR_PERMIT_MAP_KEY) {
            *slot = Arc::new(permit);
            return;
        }
    }
    let _: Option<ArcAnySendSync> = attrs.insert(ATTR_PERMIT_MAP_KEY.to_owned(), Arc::new(permit));
}

/// Updates or inserts a single response header in place on small maps.
///
/// # Arguments
///
/// - `&mut Response` - Target HTTP response.
/// - `&str` - Lowercased header name.
/// - `&str` - Header value.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn upsert_response_header_fast(response: &mut Response, name: &str, value: &str) {
    let headers: &mut ResponseHeaders = response.get_mut_headers();
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, vals) in headers.iter_mut() {
            if k.as_str() == name {
                if let Some(slot) = vals.front_mut() {
                    if slot.as_str() != value {
                        slot.clear();
                        slot.push_str(value);
                    }
                    vals.truncate(1);
                } else {
                    vals.push_back(value.to_owned());
                }
                return;
            }
        }
    }
    response.set_header(name, value);
}

/// Stamps anti-buffering and optional diagnostic SSE headers onto `response`.
///
/// # Arguments
///
/// - `&mut Response` - Target outgoing HTTP response.
/// - `bool` - Stamp `X-Accel-Buffering: no` and `Cache-Control: no-cache, no-transform`.
/// - `bool` - Stamp diagnostic `X-SSE-*` headers.
/// - `BackpressurePolicy` - Active backpressure policy.
/// - `&str` - Preformatted `X-SSE-Heartbeat-Ms` header value (empty omits).
/// - `&str` - Preformatted `X-SSE-Retry-Ms` header value (empty omits).
/// - `usize` - Active stream count for this partition key.
#[inline]
pub(crate) fn stamp_sse_response_headers(
    response: &mut Response,
    anti_buffering: bool,
    emit_diag: bool,
    policy: BackpressurePolicy,
    heartbeat_ms_hdr: &str,
    retry_ms_hdr: &str,
    active_streams: usize,
) {
    let mut active_buf: DecimalStackBuf = [const { MaybeUninit::uninit() }; DECIMAL_STACK_CAP];
    let active_str: &str = format_u64_stack(active_streams as u64, &mut active_buf);
    if response.get_headers().is_empty() {
        let mut batch: [(&str, &str); 6] = [("", ""); 6];
        let mut len: usize = 0;
        if anti_buffering {
            batch[len] = (HEADER_X_ACCEL_BUFFERING, VALUE_ACCEL_BUFFERING_NO);
            len += 1;
            batch[len] = (CACHE_CONTROL, VALUE_SSE_CACHE_CONTROL);
            len += 1;
        }
        if emit_diag {
            batch[len] = (HEADER_SSE_BACKPRESSURE_POLICY, policy.as_str());
            len += 1;
            batch[len] = (HEADER_SSE_ACTIVE_STREAMS, active_str);
            len += 1;
            if !heartbeat_ms_hdr.is_empty() {
                batch[len] = (HEADER_SSE_HEARTBEAT_MS, heartbeat_ms_hdr);
                len += 1;
            }
            if !retry_ms_hdr.is_empty() {
                batch[len] = (HEADER_SSE_RETRY_MS, retry_ms_hdr);
                len += 1;
            }
        }
        if len > 0 {
            response.set_headers_batch(&batch[..len]);
        }
        return;
    }
    if anti_buffering {
        upsert_response_header_fast(response, HEADER_X_ACCEL_BUFFERING, VALUE_ACCEL_BUFFERING_NO);
        upsert_response_header_fast(response, CACHE_CONTROL, VALUE_SSE_CACHE_CONTROL);
    }
    if emit_diag {
        upsert_response_header_fast(response, HEADER_SSE_BACKPRESSURE_POLICY, policy.as_str());
        upsert_response_header_fast(response, HEADER_SSE_ACTIVE_STREAMS, active_str);
        if !heartbeat_ms_hdr.is_empty() {
            upsert_response_header_fast(response, HEADER_SSE_HEARTBEAT_MS, heartbeat_ms_hdr);
        }
        if !retry_ms_hdr.is_empty() {
            upsert_response_header_fast(response, HEADER_SSE_RETRY_MS, retry_ms_hdr);
        }
    }
}
