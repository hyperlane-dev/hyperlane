use super::*;

/// Returns the calling thread's assigned cache-line-isolated telemetry stripe index.
///
/// # Returns
///
/// - `usize` - Stripe index in `0..TELEMETRY_STRIPE_COUNT`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn current_telemetry_stripe() -> usize {
    THREAD_TELEMETRY_STRIPE.with(|idx: &usize| *idx)
}

/// Returns the pre-baked canonical RFC 9218 `Priority` header string for `priority` in `O(1)` time.
///
/// # Arguments
///
/// - `HttpPriority` - Validated RFC 9218 priority (`urgency <= 7`).
///
/// # Returns
///
/// - `&'static str` - Canonical static header value (`"u=0"` .. `"u=7, i"`).
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn canonical_priority_header(priority: HttpPriority) -> &'static str {
    let urgency_idx: usize = usize::from(priority.get_urgency().min(PRIORITY_MAX_URGENCY));
    let idx: usize = (urgency_idx << 1) | usize::from(priority.get_incremental());
    CANONICAL_PRIORITY_HEADERS[idx]
}

/// Validates an HTTP header name using 16-byte NEON/SSE2 overlapping-tail scanning and RFC 9110 `tchar` checks.
///
/// # Arguments
///
/// - `&str` - Candidate HTTP header name.
///
/// # Returns
///
/// - `bool` - `true` when non-empty and every byte is a legal RFC 9110 `tchar`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn is_valid_header_name_simd(name: &str) -> bool {
    let bytes: &[u8] = name.as_bytes();
    let len: usize = bytes.len();
    if len == 0 {
        return false;
    }
    let mut pos: usize = 0;
    #[cfg(target_arch = "aarch64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let vla: uint8x16_t = vdupq_n_u8(b'a');
            let vlz: uint8x16_t = vdupq_n_u8(b'z');
            let vua: uint8x16_t = vdupq_n_u8(b'A');
            let vuz: uint8x16_t = vdupq_n_u8(b'Z');
            let v0: uint8x16_t = vdupq_n_u8(b'0');
            let v9: uint8x16_t = vdupq_n_u8(b'9');
            let vdash: uint8x16_t = vdupq_n_u8(b'-');
            let vunder: uint8x16_t = vdupq_n_u8(b'_');
            while pos + 16 <= len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(pos));
                let is_lower: uint8x16_t = vandq_u8(vcgeq_u8(chunk, vla), vcleq_u8(chunk, vlz));
                let is_upper: uint8x16_t = vandq_u8(vcgeq_u8(chunk, vua), vcleq_u8(chunk, vuz));
                let is_digit: uint8x16_t = vandq_u8(vcgeq_u8(chunk, v0), vcleq_u8(chunk, v9));
                let is_punct: uint8x16_t =
                    vorrq_u8(vceqq_u8(chunk, vdash), vceqq_u8(chunk, vunder));
                let ok: uint8x16_t =
                    vorrq_u8(vorrq_u8(is_lower, is_upper), vorrq_u8(is_digit, is_punct));
                if vminvq_u8(ok) == 0 {
                    break;
                }
                pos += 16;
            }
            if pos >= 16 && pos < len {
                let tail: uint8x16_t = vld1q_u8(ptr.add(len - 16));
                let is_lower: uint8x16_t = vandq_u8(vcgeq_u8(tail, vla), vcleq_u8(tail, vlz));
                let is_upper: uint8x16_t = vandq_u8(vcgeq_u8(tail, vua), vcleq_u8(tail, vuz));
                let is_digit: uint8x16_t = vandq_u8(vcgeq_u8(tail, v0), vcleq_u8(tail, v9));
                let is_punct: uint8x16_t = vorrq_u8(vceqq_u8(tail, vdash), vceqq_u8(tail, vunder));
                let ok: uint8x16_t =
                    vorrq_u8(vorrq_u8(is_lower, is_upper), vorrq_u8(is_digit, is_punct));
                if vminvq_u8(ok) != 0 {
                    return true;
                }
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let vla: __m128i = _mm_set1_epi8((b'a' - 1) as i8);
            let vlz: __m128i = _mm_set1_epi8((b'z' + 1) as i8);
            let vua: __m128i = _mm_set1_epi8((b'A' - 1) as i8);
            let vuz: __m128i = _mm_set1_epi8((b'Z' + 1) as i8);
            let v0: __m128i = _mm_set1_epi8((b'0' - 1) as i8);
            let v9: __m128i = _mm_set1_epi8((b'9' + 1) as i8);
            let vdash: __m128i = _mm_set1_epi8(b'-' as i8);
            let vunder: __m128i = _mm_set1_epi8(b'_' as i8);
            while pos + 16 <= len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(pos).cast::<__m128i>());
                let is_lower: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(chunk, vla), _mm_cmplt_epi8(chunk, vlz));
                let is_upper: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(chunk, vua), _mm_cmplt_epi8(chunk, vuz));
                let is_digit: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(chunk, v0), _mm_cmplt_epi8(chunk, v9));
                let is_punct: __m128i =
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, vdash), _mm_cmpeq_epi8(chunk, vunder));
                let ok: __m128i = _mm_or_si128(
                    _mm_or_si128(is_lower, is_upper),
                    _mm_or_si128(is_digit, is_punct),
                );
                if _mm_movemask_epi8(ok) != 0xFFFF {
                    break;
                }
                pos += 16;
            }
            if pos >= 16 && pos < len {
                let tail: __m128i = _mm_loadu_si128(ptr.add(len - 16).cast::<__m128i>());
                let is_lower: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(tail, vla), _mm_cmplt_epi8(tail, vlz));
                let is_upper: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(tail, vua), _mm_cmplt_epi8(tail, vuz));
                let is_digit: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(tail, v0), _mm_cmplt_epi8(tail, v9));
                let is_punct: __m128i =
                    _mm_or_si128(_mm_cmpeq_epi8(tail, vdash), _mm_cmpeq_epi8(tail, vunder));
                let ok: __m128i = _mm_or_si128(
                    _mm_or_si128(is_lower, is_upper),
                    _mm_or_si128(is_digit, is_punct),
                );
                if _mm_movemask_epi8(ok) == 0xFFFF {
                    return true;
                }
            }
        }
    }
    while pos < len {
        if !TCHAR_TABLE[usize::from(bytes[pos])] {
            return false;
        }
        pos += 1;
    }
    true
}

/// Validates printable ASCII field bytes (`0x20..=0x7e` or `\t`) via 8-byte SWAR and a scalar tail.
///
/// # Arguments
///
/// - `&[u8]` - Candidate HTTP header field bytes.
///
/// # Returns
///
/// - `bool` - `true` when every byte is legal printable ASCII or horizontal tab.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn is_valid_ascii_field_swar(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    let mut pos: usize = 0;
    while pos + 8 <= len {
        let word: u64 = u64::from_ne_bytes([
            bytes[pos],
            bytes[pos + 1],
            bytes[pos + 2],
            bytes[pos + 3],
            bytes[pos + 4],
            bytes[pos + 5],
            bytes[pos + 6],
            bytes[pos + 7],
        ]);
        let mut bad_mask: u64 = word & SWAR_HIGH_BITS;
        bad_mask |= word.wrapping_sub(SWAR_SPACES) & !word & SWAR_HIGH_BITS;
        let xored_del: u64 = word ^ SWAR_DEL;
        bad_mask |= xored_del.wrapping_sub(SWAR_LO_ONES) & !xored_del & SWAR_HIGH_BITS;
        if bad_mask != 0 {
            break;
        }
        pos += 8;
    }
    while pos < len {
        let byte: u8 = bytes[pos];
        if (byte < 0x20 && byte != b'\t') || byte >= 0x7f {
            return false;
        }
        pos += 1;
    }
    true
}

/// Validates an RFC 9218 `Priority` header value using 16-byte NEON/SSE2 overlapping-tail scanning and 8-byte SWAR.
///
/// # Arguments
///
/// - `&[u8]` - Candidate header value bytes.
///
/// # Returns
///
/// - `bool` - `true` when non-empty and free of non-ASCII or control bytes.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn is_valid_ascii_field_simd(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    if len == 0 {
        return false;
    }
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        let mut pos: usize = 0;
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let vspace: uint8x16_t = vdupq_n_u8(0x20);
            let vtilde: uint8x16_t = vdupq_n_u8(0x7e);
            let vtab: uint8x16_t = vdupq_n_u8(b'\t');
            while pos + 16 <= len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(pos));
                let is_print: uint8x16_t =
                    vandq_u8(vcgeq_u8(chunk, vspace), vcleq_u8(chunk, vtilde));
                let ok: uint8x16_t = vorrq_u8(is_print, vceqq_u8(chunk, vtab));
                if vminvq_u8(ok) == 0 {
                    return false;
                }
                pos += 16;
            }
            if pos < len {
                let tail: uint8x16_t = vld1q_u8(ptr.add(len - 16));
                let is_print: uint8x16_t = vandq_u8(vcgeq_u8(tail, vspace), vcleq_u8(tail, vtilde));
                let ok: uint8x16_t = vorrq_u8(is_print, vceqq_u8(tail, vtab));
                return vminvq_u8(ok) != 0;
            }
            return true;
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        let mut pos: usize = 0;
        // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let v1f: __m128i = _mm_set1_epi8(0x1f);
            let v7f: __m128i = _mm_set1_epi8(0x7f);
            let vtab: __m128i = _mm_set1_epi8(b'\t' as i8);
            while pos + 16 <= len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(pos).cast::<__m128i>());
                let is_print: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(chunk, v1f), _mm_cmplt_epi8(chunk, v7f));
                let ok: __m128i = _mm_or_si128(is_print, _mm_cmpeq_epi8(chunk, vtab));
                if _mm_movemask_epi8(ok) != 0xFFFF {
                    return false;
                }
                pos += 16;
            }
            if pos < len {
                let tail: __m128i = _mm_loadu_si128(ptr.add(len - 16).cast::<__m128i>());
                let is_print: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(tail, v1f), _mm_cmplt_epi8(tail, v7f));
                let ok: __m128i = _mm_or_si128(is_print, _mm_cmpeq_epi8(tail, vtab));
                return _mm_movemask_epi8(ok) == 0xFFFF;
            }
            return true;
        }
    }
    is_valid_ascii_field_swar(bytes)
}

/// Finds the first byte equal to `needle` inside `bytes` using 16-byte NEON/SSE2 scanning.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
/// - `u8` - Target ASCII byte value.
///
/// # Returns
///
/// - `Option<usize>` - Byte index of the first occurrence, or `None`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_byte_simd(bytes: &[u8], needle: u8) -> Option<usize> {
    let len: usize = bytes.len();
    let mut pos: usize = 0;
    #[cfg(target_arch = "aarch64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let vneedle: uint8x16_t = vdupq_n_u8(needle);
            while pos + 16 <= len {
                let eq: uint8x16_t = vceqq_u8(vld1q_u8(ptr.add(pos)), vneedle);
                if vmaxvq_u8(eq) != 0 {
                    let nibbles: u64 = vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(eq), 4)),
                        0,
                    );
                    return Some(pos + (nibbles.trailing_zeros() as usize >> 2));
                }
                pos += 16;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let vneedle: __m128i = _mm_set1_epi8(needle as i8);
            while pos + 16 <= len {
                let eq: __m128i =
                    _mm_cmpeq_epi8(_mm_loadu_si128(ptr.add(pos).cast::<__m128i>()), vneedle);
                let mask: i32 = _mm_movemask_epi8(eq);
                if mask != 0 {
                    return Some(pos + (mask.trailing_zeros() as usize));
                }
                pos += 16;
            }
        }
    }
    while pos < len {
        if bytes[pos] == needle {
            return Some(pos);
        }
        pos += 1;
    }
    None
}

/// Trims leading and trailing HTTP linear whitespace (`' '` and `'\t'`) from `bytes`.
///
/// # Arguments
///
/// - `&[u8]` - Input ASCII byte slice.
///
/// # Returns
///
/// - `&[u8]` - Trimmed byte slice.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn trim_ows(bytes: &[u8]) -> &[u8] {
    let mut start: usize = 0;
    let mut end: usize = bytes.len();
    while start < end && (bytes[start] == b' ' || bytes[start] == b'\t') {
        start += 1;
    }
    while end > start && (bytes[end - 1] == b' ' || bytes[end - 1] == b'\t') {
        end -= 1;
    }
    &bytes[start..end]
}

/// Parses an RFC 9218 HTTP `Priority` Structured Fields Dictionary header without heap allocation.
///
/// Accepts `u=<0..=7>`, `i`, `i=?1`, `i=?0`, Structured Field member parameters (`;...`), and
/// unknown extension members per RFC 9218 §4 and RFC 8941 §4.2.2.
///
/// # Arguments
///
/// - `&str` - Raw `Priority` header value.
///
/// # Returns
///
/// - `Option<HttpPriority>` - Parsed priority when syntactically valid, or `None`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn parse_priority_header(raw: &str) -> Option<HttpPriority> {
    let bytes: &[u8] = raw.as_bytes();
    let blen: usize = bytes.len();
    if blen == 3 && bytes[0] == b'u' && bytes[1] == b'=' && bytes[2] >= b'0' && bytes[2] <= b'7' {
        return Some(HttpPriority {
            urgency: bytes[2] - b'0',
            incremental: false,
        });
    }
    if blen == 6
        && bytes[0] == b'u'
        && bytes[1] == b'='
        && bytes[2] >= b'0'
        && bytes[2] <= b'7'
        && bytes[3] == b','
        && bytes[4] == b' '
        && bytes[5] == b'i'
    {
        return Some(HttpPriority {
            urgency: bytes[2] - b'0',
            incremental: true,
        });
    }
    if blen == 1 && bytes[0] == b'i' {
        return Some(HttpPriority {
            urgency: PRIORITY_DEFAULT_URGENCY,
            incremental: true,
        });
    }
    if !is_valid_ascii_field_simd(bytes) {
        return None;
    }
    let trimmed_all: &[u8] = trim_ows(bytes);
    if trimmed_all.is_empty() {
        return None;
    }
    let mut urgency: u8 = PRIORITY_DEFAULT_URGENCY;
    let mut incremental: bool = false;
    let mut rest: &[u8] = trimmed_all;
    loop {
        let (member_raw, has_next): (&[u8], bool) = match find_byte_simd(rest, b',') {
            Some(idx) => {
                let head: &[u8] = &rest[..idx];
                rest = &rest[idx + 1..];
                (head, true)
            }
            None => (rest, false),
        };
        let member: &[u8] = trim_ows(member_raw);
        if member.is_empty() {
            return None;
        }
        let core: &[u8] = match member.iter().position(|&b: &u8| b == b';') {
            Some(semi) => trim_ows(&member[..semi]),
            None => member,
        };
        if core.is_empty() {
            return None;
        }
        if core == b"i" {
            incremental = true;
        } else if let Some(eq_idx) = core.iter().position(|&b: &u8| b == b'=') {
            let key: &[u8] = &core[..eq_idx];
            let val: &[u8] = &core[eq_idx + 1..];
            if key.is_empty() || val.is_empty() {
                return None;
            }
            if key == b"u" {
                if val.len() != 1 || !(b'0'..=b'7').contains(&val[0]) {
                    return None;
                }
                urgency = val[0] - b'0';
            } else if key == b"i" {
                if val == b"?1" {
                    incremental = true;
                } else if val == b"?0" {
                    incremental = false;
                } else {
                    return None;
                }
            }
        } else if core == b"u" {
            return None;
        }
        if !has_next {
            break;
        }
    }
    Some(HttpPriority {
        urgency,
        incremental,
    })
}

/// Validates and normalizes a route path prefix (must begin with `'/'` and contain no control characters).
///
/// # Arguments
///
/// - `&str` - Candidate route path prefix.
///
/// # Returns
///
/// - `Result<String, PriorityHintsError>` - Normalized prefix or [`PriorityHintsError::InvalidPath`].
pub(crate) fn normalize_path_prefix(raw: &str) -> Result<String, PriorityHintsError> {
    let bytes: &[u8] = raw.as_bytes();
    let has_invalid: bool = bytes.iter().any(|&b: &u8| !(0x21..0x7f).contains(&b));
    if bytes.is_empty() || bytes[0] != b'/' || has_invalid {
        return Err(PriorityHintsError::InvalidPath(raw.to_owned()));
    }
    let trimmed: &str = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        Ok(ROOT_PATH.to_owned())
    } else {
        Ok(trimmed.to_owned())
    }
}

/// Reports whether `path` matches normalized `prefix` on a segment boundary without heap allocation.
///
/// # Arguments
///
/// - `&str` - Incoming request path.
/// - `&str` - Normalized path prefix.
///
/// # Returns
///
/// - `bool` - `true` when `path` equals `prefix`, `prefix` is `"/"`, or `path` starts with `prefix/`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn matches_segment_prefix(path: &str, prefix: &str) -> bool {
    let pref_bytes: &[u8] = prefix.as_bytes();
    let plen: usize = pref_bytes.len();
    if plen == 1 {
        return true;
    }
    let path_bytes: &[u8] = path.as_bytes();
    if path_bytes.len() < plen {
        return false;
    }
    if path_bytes.len() > plen && path_bytes[plen] != b'/' {
        return false;
    }
    if path_bytes[plen - 1] != pref_bytes[plen - 1] {
        return false;
    }
    &path_bytes[..plen] == pref_bytes
}

/// Extracts the final file extension (without leading `.`) from a request path without allocating.
///
/// # Arguments
///
/// - `&str` - Incoming HTTP request path.
///
/// # Returns
///
/// - `Option<&str>` - Extension slice when present in the final path segment.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn extract_path_extension(path: &str) -> Option<&str> {
    let bytes: &[u8] = path.as_bytes();
    let mut i: usize = bytes.len();
    while i > 0 {
        i -= 1;
        let b: u8 = bytes[i];
        if b == b'/' {
            return None;
        }
        if b == b'.' {
            let ext: &str = &path[i + 1..];
            if ext.is_empty() {
                return None;
            }
            return Some(ext);
        }
    }
    None
}

/// Maps a known web file extension (case-insensitive) to its built-in RFC 9218 priority.
///
/// # Arguments
///
/// - `&str` - File extension without leading `.`.
///
/// # Returns
///
/// - `Option<HttpPriority>` - Built-in priority when the extension is recognized.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn classify_builtin_extension(ext: &str) -> Option<HttpPriority> {
    match ext.len() {
        2 => {
            if ext.eq_ignore_ascii_case(EXT_JS) {
                Some(HttpPriority {
                    urgency: 2,
                    incremental: false,
                })
            } else {
                None
            }
        }
        3 => {
            if ext.eq_ignore_ascii_case(EXT_CSS) {
                Some(HttpPriority {
                    urgency: 1,
                    incremental: false,
                })
            } else if ext.eq_ignore_ascii_case(EXT_MJS) {
                Some(HttpPriority {
                    urgency: 2,
                    incremental: false,
                })
            } else if ext.eq_ignore_ascii_case(EXT_PNG)
                || ext.eq_ignore_ascii_case(EXT_JPG)
                || ext.eq_ignore_ascii_case(EXT_SVG)
            {
                Some(HttpPriority {
                    urgency: 4,
                    incremental: true,
                })
            } else if ext.eq_ignore_ascii_case(EXT_HTM) {
                Some(HttpPriority {
                    urgency: 0,
                    incremental: true,
                })
            } else if ext.eq_ignore_ascii_case(EXT_MP4) || ext.eq_ignore_ascii_case(EXT_ZIP) {
                Some(HttpPriority {
                    urgency: 6,
                    incremental: true,
                })
            } else {
                None
            }
        }
        4 => {
            if ext.eq_ignore_ascii_case(EXT_JSON) {
                Some(HttpPriority {
                    urgency: 3,
                    incremental: false,
                })
            } else if ext.eq_ignore_ascii_case(EXT_HTML) {
                Some(HttpPriority {
                    urgency: 0,
                    incremental: true,
                })
            } else if ext.eq_ignore_ascii_case(EXT_WOFF) || ext.eq_ignore_ascii_case(EXT_WASM) {
                Some(HttpPriority {
                    urgency: 2,
                    incremental: false,
                })
            } else if ext.eq_ignore_ascii_case(EXT_JPEG)
                || ext.eq_ignore_ascii_case(EXT_WEBP)
                || ext.eq_ignore_ascii_case(EXT_AVIF)
            {
                Some(HttpPriority {
                    urgency: 4,
                    incremental: true,
                })
            } else if ext.eq_ignore_ascii_case(EXT_WEBM) {
                Some(HttpPriority {
                    urgency: 6,
                    incremental: true,
                })
            } else {
                None
            }
        }
        5 => {
            if ext.eq_ignore_ascii_case(EXT_WOFF2) {
                Some(HttpPriority {
                    urgency: 2,
                    incremental: false,
                })
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Maps a response `Content-Type` media prefix (case-insensitive) to its built-in RFC 9218 priority.
///
/// # Arguments
///
/// - `&str` - Trimmed media type without `;` parameters.
///
/// # Returns
///
/// - `Option<HttpPriority>` - Built-in priority when the media type is recognized.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn classify_builtin_content_type(media: &str) -> Option<HttpPriority> {
    let bytes: &[u8] = media.as_bytes();
    if bytes.len() < 5 {
        return None;
    }
    match bytes[0] | 0x20 {
        b't' => {
            if bytes.len() >= MIME_TEXT_HTML.len()
                && bytes[..MIME_TEXT_HTML.len()].eq_ignore_ascii_case(MIME_TEXT_HTML.as_bytes())
            {
                Some(HttpPriority {
                    urgency: 0,
                    incremental: true,
                })
            } else if bytes.len() >= MIME_TEXT_CSS.len()
                && bytes[..MIME_TEXT_CSS.len()].eq_ignore_ascii_case(MIME_TEXT_CSS.as_bytes())
            {
                Some(HttpPriority {
                    urgency: 1,
                    incremental: false,
                })
            } else if bytes.len() >= MIME_TEXT_JAVASCRIPT.len()
                && bytes[..MIME_TEXT_JAVASCRIPT.len()]
                    .eq_ignore_ascii_case(MIME_TEXT_JAVASCRIPT.as_bytes())
            {
                Some(HttpPriority {
                    urgency: 2,
                    incremental: false,
                })
            } else if bytes.len() >= MIME_TEXT_PLAIN.len()
                && bytes[..MIME_TEXT_PLAIN.len()].eq_ignore_ascii_case(MIME_TEXT_PLAIN.as_bytes())
            {
                Some(HttpPriority {
                    urgency: 3,
                    incremental: false,
                })
            } else {
                None
            }
        }
        b'a' => {
            if bytes.len() >= MIME_APP_JSON.len()
                && bytes[..MIME_APP_JSON.len()].eq_ignore_ascii_case(MIME_APP_JSON.as_bytes())
            {
                Some(HttpPriority {
                    urgency: 3,
                    incremental: false,
                })
            } else if bytes.len() >= MIME_APP_JAVASCRIPT.len()
                && bytes[..MIME_APP_JAVASCRIPT.len()]
                    .eq_ignore_ascii_case(MIME_APP_JAVASCRIPT.as_bytes())
            {
                Some(HttpPriority {
                    urgency: 2,
                    incremental: false,
                })
            } else if bytes.len() >= MIME_APP_XML.len()
                && bytes[..MIME_APP_XML.len()].eq_ignore_ascii_case(MIME_APP_XML.as_bytes())
            {
                Some(HttpPriority {
                    urgency: 3,
                    incremental: false,
                })
            } else if (bytes.len() >= MIME_AUDIO_PREFIX.len()
                && bytes[..MIME_AUDIO_PREFIX.len()]
                    .eq_ignore_ascii_case(MIME_AUDIO_PREFIX.as_bytes()))
                || (bytes.len() >= MIME_OCTET_STREAM.len()
                    && bytes[..MIME_OCTET_STREAM.len()]
                        .eq_ignore_ascii_case(MIME_OCTET_STREAM.as_bytes()))
            {
                Some(HttpPriority {
                    urgency: 6,
                    incremental: true,
                })
            } else {
                None
            }
        }
        b'i' => {
            if bytes.len() >= MIME_IMAGE_PREFIX.len()
                && bytes[..MIME_IMAGE_PREFIX.len()]
                    .eq_ignore_ascii_case(MIME_IMAGE_PREFIX.as_bytes())
            {
                Some(HttpPriority {
                    urgency: 4,
                    incremental: true,
                })
            } else {
                None
            }
        }
        b'f' => {
            if bytes[..MIME_FONT_PREFIX.len()].eq_ignore_ascii_case(MIME_FONT_PREFIX.as_bytes()) {
                Some(HttpPriority {
                    urgency: 2,
                    incremental: false,
                })
            } else {
                None
            }
        }
        b'v' => {
            if bytes.len() >= MIME_VIDEO_PREFIX.len()
                && bytes[..MIME_VIDEO_PREFIX.len()]
                    .eq_ignore_ascii_case(MIME_VIDEO_PREFIX.as_bytes())
            {
                Some(HttpPriority {
                    urgency: 6,
                    incremental: true,
                })
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Borrows the last value of a lowercased request header, avoiding hashing on small maps.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Request headers map.
/// - `&str` - Lowercase target header name.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed last header value, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_request_header_back<'a>(
    headers: &'a RequestHeaders,
    lower_name: &str,
) -> Option<&'a str> {
    if headers.is_empty() {
        return None;
    }
    let target_len: usize = lower_name.len();
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (key, vals) in headers.iter() {
            if key.len() == target_len && key.eq_ignore_ascii_case(lower_name) {
                return vals.back().map(String::as_str);
            }
        }
        return None;
    }
    if let Some(vals) = headers.get(lower_name) {
        return vals.back().map(String::as_str);
    }
    for (key, vals) in headers.iter() {
        if key.len() == target_len && key.eq_ignore_ascii_case(lower_name) {
            return vals.back().map(String::as_str);
        }
    }
    None
}

/// Extracts the trimmed base media type (before any `;`) from response `Content-Type` without allocating.
///
/// # Arguments
///
/// - `&'a ResponseHeaders` - Outgoing response headers map.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed trimmed media type slice, if `Content-Type` is present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn extract_response_content_type<'a>(headers: &'a ResponseHeaders) -> Option<&'a str> {
    if headers.is_empty() {
        return None;
    }
    let ct_len: usize = CONTENT_TYPE.len();
    let vals: &'a VecDeque<String> = if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        headers
            .iter()
            .find(|(k, _): &(&String, &VecDeque<String>)| {
                k.len() == ct_len && k.eq_ignore_ascii_case(CONTENT_TYPE)
            })
            .map(|(_, v): (&String, &VecDeque<String>)| v)?
    } else if let Some(found) = headers.get(CONTENT_TYPE) {
        found
    } else {
        headers
            .iter()
            .find(|(k, _): &(&String, &VecDeque<String>)| {
                k.len() == ct_len && k.eq_ignore_ascii_case(CONTENT_TYPE)
            })
            .map(|(_, v): (&String, &VecDeque<String>)| v)?
    };
    let raw: &'a str = vals.back()?.trim_ascii();
    let media: &'a str = match raw.as_bytes().iter().position(|&b: &u8| b == b';') {
        Some(idx) => raw[..idx].trim_ascii(),
        None => raw,
    };
    if media.is_empty() { None } else { Some(media) }
}

/// Reports whether `headers` already contains a header matching `lower_name` (case-insensitive).
///
/// # Arguments
///
/// - `&ResponseHeaders` - Outgoing response headers map.
/// - `&str` - Lowercase target header name.
///
/// # Returns
///
/// - `bool` - `true` when any matching header is already set.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn has_response_header_ci(headers: &ResponseHeaders, lower_name: &str) -> bool {
    if headers.is_empty() {
        return false;
    }
    let target_len: usize = lower_name.len();
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        return headers
            .keys()
            .any(|k: &String| k.len() == target_len && k.eq_ignore_ascii_case(lower_name));
    }
    if headers.contains_key(lower_name) {
        return true;
    }
    headers
        .keys()
        .any(|k: &String| k.len() == target_len && k.eq_ignore_ascii_case(lower_name))
}

/// Sets a single-value response header in place, reusing any existing `VecDeque<String>` slot.
///
/// # Arguments
///
/// - `&mut Response` - Outgoing HTTP response.
/// - `&str` - Lowercase header name.
/// - `&str` - Header value.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_response_header_in_place(response: &mut Response, name: &str, value: &str) {
    let headers: &mut ResponseHeaders = response.get_mut_headers();
    let existing: Option<&mut VecDeque<String>> = if headers.is_empty() {
        None
    } else if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        let target_len: usize = name.len();
        headers
            .iter_mut()
            .find(|(k, _): &(&String, &mut VecDeque<String>)| {
                k.len() == target_len && k.as_str() == name
            })
            .map(|(_, v): (&String, &mut VecDeque<String>)| v)
    } else {
        headers.get_mut(name)
    };
    if let Some(values) = existing {
        if values.len() == 1 {
            let first: &mut String = &mut values[0];
            if first.as_str() != value {
                first.clear();
                first.push_str(value);
            }
            return;
        }
        values.clear();
        values.push_back(value.to_owned());
        return;
    }
    let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
    deque.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = headers.insert(name.to_owned(), deque);
}

/// Reports whether a comma-separated `Vary` header value already contains `token` or `*` using 16-byte SIMD comma scanning.
///
/// # Arguments
///
/// - `&str` - Existing `Vary` header value.
/// - `&str` - Candidate token (for example `"Priority"`).
///
/// # Returns
///
/// - `bool` - `true` when `token` or `*` is already present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn vary_contains_token_simd(existing: &str, token: &str) -> bool {
    let token_bytes: &[u8] = token.as_bytes();
    let mut rest: &[u8] = existing.as_bytes();
    loop {
        let (part, has_next): (&[u8], bool) = match find_byte_simd(rest, b',') {
            Some(idx) => {
                let head: &[u8] = &rest[..idx];
                rest = &rest[idx + 1..];
                (head, true)
            }
            None => (rest, false),
        };
        let trimmed: &[u8] = trim_ows(part);
        if trimmed == VARY_WILDCARD.as_bytes() || trimmed.eq_ignore_ascii_case(token_bytes) {
            return true;
        }
        if !has_next {
            return false;
        }
    }
}

/// Merges `Priority` into the response `Vary` header (deduplicated) using a 512-byte stack `MaybeUninit` buffer.
///
/// # Arguments
///
/// - `&mut Response` - Outgoing HTTP response.
///
/// # Returns
///
/// - `bool` - `true` when `Vary` was inserted or extended with `Priority`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn merge_vary_priority(response: &mut Response) -> bool {
    let headers: &mut ResponseHeaders = response.get_mut_headers();
    let existing_vary: Option<&mut VecDeque<String>> = if headers.is_empty() {
        None
    } else if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        headers
            .iter_mut()
            .find(|(k, _): &(&String, &mut VecDeque<String>)| {
                k.len() == VARY.len() && k.as_str() == VARY
            })
            .map(|(_, v): (&String, &mut VecDeque<String>)| v)
    } else {
        headers.get_mut(VARY)
    };
    if let Some(values) = existing_vary
        && let Some(first) = values.front_mut()
    {
        if first.is_empty() {
            first.push_str(VARY_PRIORITY_TOKEN);
            return true;
        }
        if vary_contains_token_simd(first, VARY_PRIORITY_TOKEN) {
            return false;
        }
        let existing_bytes: &[u8] = first.as_bytes();
        let token_bytes: &[u8] = VARY_PRIORITY_TOKEN.as_bytes();
        let total_len: usize = existing_bytes.len() + VARY_SEPARATOR.len() + token_bytes.len();
        if total_len <= VARY_STACK_CAP {
            let mut buf: [MaybeUninit<u8>; VARY_STACK_CAP] =
                [MaybeUninit::uninit(); VARY_STACK_CAP];
            // SAFETY: `total_len <= VARY_STACK_CAP` and every byte copied is valid UTF-8 ASCII.
            unsafe {
                let dst: *mut u8 = buf.as_mut_ptr().cast::<u8>();
                copy_nonoverlapping(existing_bytes.as_ptr(), dst, existing_bytes.len());
                copy_nonoverlapping(
                    VARY_SEPARATOR.as_ptr(),
                    dst.add(existing_bytes.len()),
                    VARY_SEPARATOR.len(),
                );
                copy_nonoverlapping(
                    token_bytes.as_ptr(),
                    dst.add(existing_bytes.len() + VARY_SEPARATOR.len()),
                    token_bytes.len(),
                );
                let merged: &str = from_utf8_unchecked(from_raw_parts(dst, total_len));
                first.clear();
                first.push_str(merged);
            }
        } else {
            first.reserve(VARY_SEPARATOR.len() + token_bytes.len());
            first.push_str(", ");
            first.push_str(VARY_PRIORITY_TOKEN);
        }
        return true;
    }
    let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
    deque.push_back(VARY_PRIORITY_TOKEN.to_owned());
    let _: Option<VecDeque<String>> = headers.insert(VARY.to_owned(), deque);
    true
}

/// Finds a mutable attribute slot by `map_key`, avoiding SipHash on small attribute maps.
///
/// # Arguments
///
/// - `&'a mut HashMap<String, ArcAnySendSync>` - Context attribute map.
/// - `&str` - Preformatted attribute map key.
///
/// # Returns
///
/// - `Option<&'a mut ArcAnySendSync>` - Mutable attribute slot, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_attr_slot_mut<'a>(
    attrs: &'a mut HashMap<String, ArcAnySendSync>,
    map_key: &str,
) -> Option<&'a mut ArcAnySendSync> {
    if attrs.is_empty() {
        return None;
    }
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        return attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| k.as_str() == map_key)
            .map(|(_, slot): (&String, &mut ArcAnySendSync)| slot);
    }
    attrs.get_mut(map_key)
}

/// Finds an immutable attribute reference by `map_key`, avoiding SipHash on small attribute maps.
///
/// # Arguments
///
/// - `&'a HashMap<String, ArcAnySendSync>` - Context attribute map.
/// - `&str` - Preformatted attribute map key.
///
/// # Returns
///
/// - `Option<&'a ArcAnySendSync>` - Attribute reference, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_attr_ref<'a>(
    attrs: &'a HashMap<String, ArcAnySendSync>,
    map_key: &str,
) -> Option<&'a ArcAnySendSync> {
    if attrs.is_empty() {
        return None;
    }
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        return attrs
            .iter()
            .find(|(k, _): &(&String, &ArcAnySendSync)| k.as_str() == map_key)
            .map(|(_, slot): (&String, &ArcAnySendSync)| slot);
    }
    attrs.get(map_key)
}

/// Stores [`PriorityDecision`] in `ctx`, reusing any unique existing `Arc` slot in place.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `PriorityDecision` - Resolved priority decision metadata.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn put_priority_decision(ctx: &mut Context, decision: PriorityDecision) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if let Some(slot) = find_attr_slot_mut(attrs, ATTR_HTTP_PRIORITY_MAP_KEY) {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<PriorityDecision>()
        {
            *existing = decision;
            return;
        }
        *slot = Arc::new(decision);
        return;
    }
    let _: Option<ArcAnySendSync> =
        attrs.insert(ATTR_HTTP_PRIORITY_MAP_KEY.to_owned(), Arc::new(decision));
}

/// Reads any stored [`PriorityDecision`] from `ctx` without allocating.
///
/// # Arguments
///
/// - `&Context` - Active Hyperlane request context.
///
/// # Returns
///
/// - `Option<PriorityDecision>` - Stored priority decision, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn get_priority_decision(ctx: &Context) -> Option<PriorityDecision> {
    find_attr_ref(ctx.get_attributes(), ATTR_HTTP_PRIORITY_MAP_KEY)
        .and_then(|raw: &ArcAnySendSync| raw.downcast_ref::<PriorityDecision>().copied())
}
