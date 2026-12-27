use super::*;

/// Returns the calling thread's cached telemetry stripe index in `0..TELEMETRY_STRIPE_COUNT`.
///
/// # Returns
///
/// - `usize` - Stripe index assigned to the current thread.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn current_telemetry_stripe() -> usize {
    THREAD_TELEMETRY_STRIPE.with(|idx: &usize| *idx)
}

/// Maps an incoming HTTP [`Method`] to its compact `METHOD_BIT_*` flag (`0` for unknown methods).
///
/// # Arguments
///
/// - `&Method` - Incoming HTTP method.
///
/// # Returns
///
/// - `u16` - Bitflag for standard HTTP methods or `0` for `Method::Unknown`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn method_to_bit(method: &Method) -> u16 {
    match method {
        Method::Get => METHOD_BIT_GET,
        Method::Post => METHOD_BIT_POST,
        Method::Put => METHOD_BIT_PUT,
        Method::Delete => METHOD_BIT_DELETE,
        Method::Patch => METHOD_BIT_PATCH,
        Method::Head => METHOD_BIT_HEAD,
        Method::Options => METHOD_BIT_OPTIONS,
        Method::Trace => METHOD_BIT_TRACE,
        Method::Connect => METHOD_BIT_CONNECT,
        Method::Unknown(_) => 0,
    }
}

/// Returns the canonical uppercase wire string for any standard HTTP [`Method`].
///
/// # Arguments
///
/// - `&Method` - HTTP method value.
///
/// # Returns
///
/// - `&str` - Canonical uppercase method string.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn method_as_str(method: &Method) -> &str {
    match method {
        Method::Get => METHOD_STR_GET,
        Method::Post => METHOD_STR_POST,
        Method::Put => METHOD_STR_PUT,
        Method::Delete => METHOD_STR_DELETE,
        Method::Patch => METHOD_STR_PATCH,
        Method::Head => METHOD_STR_HEAD,
        Method::Options => METHOD_STR_OPTIONS,
        Method::Trace => METHOD_STR_TRACE,
        Method::Connect => METHOD_STR_CONNECT,
        Method::Unknown(raw) => raw.as_str(),
    }
}

/// Finds the first byte equal to `needle` in `bytes` using 16-byte NEON/SSE2 or 8-byte SWAR scanning.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
/// - `u8` - Target ASCII delimiter byte.
///
/// # Returns
///
/// - `Option<usize>` - Byte offset of the first match, or `None`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_byte_simd(bytes: &[u8], needle: u8) -> Option<usize> {
    let len: usize = bytes.len();
    let mut idx: usize = 0;
    #[cfg(target_arch = "aarch64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let vneedle: uint8x16_t = vdupq_n_u8(needle);
            while idx + 16 <= len {
                let eq: uint8x16_t = vceqq_u8(vld1q_u8(ptr.add(idx)), vneedle);
                if vmaxvq_u8(eq) != 0 {
                    let nibbles: u64 = vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(eq), 4)),
                        0,
                    );
                    return Some(idx + ((nibbles.trailing_zeros() as usize) >> 2));
                }
                idx += 16;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let vneedle: __m128i = _mm_set1_epi8(needle as i8);
            while idx + 16 <= len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let mask: i32 = _mm_movemask_epi8(_mm_cmpeq_epi8(chunk, vneedle));
                if mask != 0 {
                    return Some(idx + (mask.trailing_zeros() as usize));
                }
                idx += 16;
            }
        }
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let repeat: u64 = u64::from_ne_bytes([needle; 8]);
        while idx + 8 <= len {
            let word: u64 = u64::from_le_bytes([
                bytes[idx],
                bytes[idx + 1],
                bytes[idx + 2],
                bytes[idx + 3],
                bytes[idx + 4],
                bytes[idx + 5],
                bytes[idx + 6],
                bytes[idx + 7],
            ]) ^ repeat;
            let mask: u64 = (word.wrapping_sub(SWAR_LO_ONES) & !word) & SWAR_HI_BITS;
            if mask != 0 {
                return Some(idx + ((mask.trailing_zeros() as usize) >> 3));
            }
            idx += 8;
        }
    }
    while idx < len {
        if bytes[idx] == needle {
            return Some(idx);
        }
        idx += 1;
    }
    None
}

/// Validates an ASCII HTTP token (`header` name, query parameter name, or method token) via 16-byte NEON/SSE2 or 8-byte SWAR + RFC 7230 `tchar` LUT.
///
/// # Arguments
///
/// - `&[u8]` - Candidate ASCII token byte slice.
/// - `usize` - Inclusive maximum allowed byte length.
///
/// # Returns
///
/// - `bool` - `true` when non-empty, within `max_len`, and every byte is a legal RFC 7230 `tchar`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn is_valid_ascii_token_simd(bytes: &[u8], max_len: usize) -> bool {
    let len: usize = bytes.len();
    if len == 0 || len > max_len {
        return false;
    }
    let mut pos: usize = 0;
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let vla: uint8x16_t = vdupq_n_u8(BYTE_LOWER_A);
            let vlz: uint8x16_t = vdupq_n_u8(BYTE_LOWER_Z);
            let vua: uint8x16_t = vdupq_n_u8(BYTE_UPPER_A);
            let vuz: uint8x16_t = vdupq_n_u8(BYTE_UPPER_Z);
            let v0: uint8x16_t = vdupq_n_u8(BYTE_DIGIT_0);
            let v9: uint8x16_t = vdupq_n_u8(BYTE_DIGIT_9);
            let vdash: uint8x16_t = vdupq_n_u8(BYTE_DASH);
            let vunder: uint8x16_t = vdupq_n_u8(BYTE_UNDERSCORE);
            while pos + 16 <= len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(pos));
                let is_lower: uint8x16_t = vandq_u8(vcgeq_u8(chunk, vla), vcleq_u8(chunk, vlz));
                let is_upper: uint8x16_t = vandq_u8(vcgeq_u8(chunk, vua), vcleq_u8(chunk, vuz));
                let is_digit: uint8x16_t = vandq_u8(vcgeq_u8(chunk, v0), vcleq_u8(chunk, v9));
                let is_sep: uint8x16_t = vorrq_u8(vceqq_u8(chunk, vdash), vceqq_u8(chunk, vunder));
                let ok: uint8x16_t =
                    vorrq_u8(vorrq_u8(is_lower, is_upper), vorrq_u8(is_digit, is_sep));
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
                let is_sep: uint8x16_t = vorrq_u8(vceqq_u8(tail, vdash), vceqq_u8(tail, vunder));
                let ok: uint8x16_t =
                    vorrq_u8(vorrq_u8(is_lower, is_upper), vorrq_u8(is_digit, is_sep));
                if vminvq_u8(ok) != 0 {
                    return true;
                }
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let vla: __m128i = _mm_set1_epi8((BYTE_LOWER_A - 1) as i8);
            let vlz: __m128i = _mm_set1_epi8((BYTE_LOWER_Z + 1) as i8);
            let vua: __m128i = _mm_set1_epi8((BYTE_UPPER_A - 1) as i8);
            let vuz: __m128i = _mm_set1_epi8((BYTE_UPPER_Z + 1) as i8);
            let v0: __m128i = _mm_set1_epi8((BYTE_DIGIT_0 - 1) as i8);
            let v9: __m128i = _mm_set1_epi8((BYTE_DIGIT_9 + 1) as i8);
            let vdash: __m128i = _mm_set1_epi8(BYTE_DASH as i8);
            let vunder: __m128i = _mm_set1_epi8(BYTE_UNDERSCORE as i8);
            while pos + 16 <= len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(pos).cast::<__m128i>());
                let is_lower: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(chunk, vla), _mm_cmplt_epi8(chunk, vlz));
                let is_upper: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(chunk, vua), _mm_cmplt_epi8(chunk, vuz));
                let is_digit: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(chunk, v0), _mm_cmplt_epi8(chunk, v9));
                let is_sep: __m128i =
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, vdash), _mm_cmpeq_epi8(chunk, vunder));
                let ok: __m128i = _mm_or_si128(
                    _mm_or_si128(is_lower, is_upper),
                    _mm_or_si128(is_digit, is_sep),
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
                let is_sep: __m128i =
                    _mm_or_si128(_mm_cmpeq_epi8(tail, vdash), _mm_cmpeq_epi8(tail, vunder));
                let ok: __m128i = _mm_or_si128(
                    _mm_or_si128(is_lower, is_upper),
                    _mm_or_si128(is_digit, is_sep),
                );
                if _mm_movemask_epi8(ok) == 0xFFFF {
                    return true;
                }
            }
        }
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let min_b: u64 = u64::from_ne_bytes([BYTE_PRINTABLE_MIN; 8]);
        while pos + 8 <= len {
            let word: u64 = u64::from_le_bytes([
                bytes[pos],
                bytes[pos + 1],
                bytes[pos + 2],
                bytes[pos + 3],
                bytes[pos + 4],
                bytes[pos + 5],
                bytes[pos + 6],
                bytes[pos + 7],
            ]);
            let bad: u64 = ((word | word.wrapping_sub(min_b)) | word.wrapping_add(SWAR_LO_ONES))
                & SWAR_HI_BITS;
            if bad != 0 {
                return false;
            }
            for idx in pos..(pos + 8) {
                if !HTTP_TCHAR_LUT[usize::from(bytes[idx])] {
                    return false;
                }
            }
            pos += 8;
        }
    }
    while pos < len {
        if !HTTP_TCHAR_LUT[usize::from(bytes[pos])] {
            return false;
        }
        pos += 1;
    }
    true
}

/// Parses and validates a candidate override method token case-insensitively, strictly rejecting `TRACE` and `CONNECT`.
///
/// # Arguments
///
/// - `&str` - Raw override header or query parameter value.
///
/// # Returns
///
/// - `Option<(Method, u16)>` - Canonical `(Method, METHOD_BIT_*)` when valid and non-smuggling, or `None`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn parse_canonical_override_method(raw: &str) -> Option<(Method, u16)> {
    let bytes: &[u8] = raw.as_bytes().trim_ascii();
    match bytes.len() {
        3 => {
            let b0: u8 = bytes[0] | 0x20;
            let b1: u8 = bytes[1] | 0x20;
            let b2: u8 = bytes[2] | 0x20;
            if b0 == b'p' && b1 == b'u' && b2 == b't' {
                Some((Method::Put, METHOD_BIT_PUT))
            } else if b0 == b'g' && b1 == b'e' && b2 == b't' {
                Some((Method::Get, METHOD_BIT_GET))
            } else {
                None
            }
        }
        4 => {
            let word: u32 =
                u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) | SWAR_LOWER_4B;
            if word == METHOD_U32_POST {
                Some((Method::Post, METHOD_BIT_POST))
            } else if word == METHOD_U32_HEAD {
                Some((Method::Head, METHOD_BIT_HEAD))
            } else {
                None
            }
        }
        5 => {
            let word: u32 =
                u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) | SWAR_LOWER_4B;
            if word == METHOD_U32_PATC && (bytes[4] | 0x20) == b'h' {
                Some((Method::Patch, METHOD_BIT_PATCH))
            } else {
                None
            }
        }
        6 => {
            let word: u32 =
                u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) | SWAR_LOWER_4B;
            if word == METHOD_U32_DELE && (bytes[4] | 0x20) == b't' && (bytes[5] | 0x20) == b'e' {
                Some((Method::Delete, METHOD_BIT_DELETE))
            } else {
                None
            }
        }
        7 => {
            let word: u32 =
                u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) | SWAR_LOWER_4B;
            if word == METHOD_U32_OPTI
                && (bytes[4] | 0x20) == b'o'
                && (bytes[5] | 0x20) == b'n'
                && (bytes[6] | 0x20) == b's'
            {
                Some((Method::Options, METHOD_BIT_OPTIONS))
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Normalizes a runtime request path by trimming trailing slashes in O(1) on clean paths.
///
/// # Arguments
///
/// - `&'a str` - Raw incoming request path.
///
/// # Returns
///
/// - `&'a str` - Borrowed path stripped of trailing `/` (preserving `"/"`).
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn normalize_runtime_path<'a>(path: &'a str) -> &'a str {
    let bytes: &'a [u8] = path.as_bytes();
    if bytes.len() <= 1 || bytes[bytes.len() - 1] != BYTE_SLASH {
        return path;
    }
    let trimmed: &'a str = path.trim_end_matches(BYTE_SLASH as char);
    if trimmed.is_empty() {
        ROOT_PATH
    } else {
        trimmed
    }
}

/// Builds a 256-bit second-byte prefilter mask, minimum length, and root flag over normalized prefixes.
///
/// # Arguments
///
/// - `I` - Iterator yielding normalized prefix slices.
///
/// # Returns
///
/// - `SecondBytePrefixFilter` - `(mask, min_non_root_len, has_root)`.
pub(crate) fn build_second_byte_prefix_filter<'a, I>(prefixes: I) -> SecondBytePrefixFilter
where
    I: IntoIterator<Item = &'a str>,
{
    let mut mask: [u64; 4] = [0u64; 4];
    let mut min_len: usize = usize::MAX;
    let mut has_root: bool = false;
    for prefix in prefixes {
        let bytes: &[u8] = prefix.as_bytes();
        if bytes.len() <= 1 {
            has_root = true;
            continue;
        }
        let b: usize = usize::from(bytes[1]);
        mask[b >> 6] |= 1u64 << (b & 63);
        if bytes.len() < min_len {
            min_len = bytes.len();
        }
    }
    (mask, min_len, has_root)
}

/// Checks in O(1) whether `lookup` passes a 256-bit second-byte prefix prefilter.
///
/// # Arguments
///
/// - `&[u64; 4]` - 256-bit second-byte mask.
/// - `usize` - Minimum non-root prefix length.
/// - `bool` - Whether a root `"/"` prefix is present.
/// - `&str` - Normalized request path.
///
/// # Returns
///
/// - `bool` - `true` when scanning the guarded prefix list is needed.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn matches_second_byte_prefix_filter(
    mask: &[u64; 4],
    min_len: usize,
    has_root: bool,
    lookup: &str,
) -> bool {
    if has_root {
        return true;
    }
    let bytes: &[u8] = lookup.as_bytes();
    if bytes.len() < min_len {
        return false;
    }
    let b: usize = usize::from(bytes[1]);
    (mask[b >> 6] & (1u64 << (b & 63))) != 0
}

/// Validates and normalizes a path pattern (requiring leading `'/'`, printable non-whitespace ASCII, and trimming trailing slashes except `"/"`).
///
/// # Arguments
///
/// - `&str` - Raw configured path or prefix pattern.
///
/// # Returns
///
/// - `MethodOverrideResult<Box<str>>` - Normalized path pattern or [`MethodOverrideError::InvalidPath`].
pub(crate) fn normalize_path_pattern(raw: &str) -> MethodOverrideResult<Box<str>> {
    let bytes: &[u8] = raw.as_bytes();
    if bytes.is_empty()
        || bytes.len() > MAX_PATH_LEN
        || bytes[0] != BYTE_SLASH
        || bytes
            .iter()
            .any(|&b: &u8| !(BYTE_PRINTABLE_MIN..=BYTE_PRINTABLE_MAX).contains(&b))
    {
        return Err(MethodOverrideError::InvalidPath(raw.to_owned()));
    }
    let trimmed: &str = raw.trim_end_matches(BYTE_SLASH as char);
    if trimmed.is_empty() {
        Ok(Box::from(ROOT_PATH))
    } else {
        Ok(Box::from(trimmed))
    }
}

/// Reports whether normalized `path` matches normalized segment-bounded `prefix`.
///
/// # Arguments
///
/// - `&str` - Normalized request path.
/// - `&str` - Normalized rule prefix without trailing `/` (except `"/"`).
///
/// # Returns
///
/// - `bool` - `true` when `prefix == "/"` or `path` equals `prefix` or starts with `prefix/`.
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
    if path_bytes.len() > plen && path_bytes[plen] != BYTE_SLASH {
        return false;
    }
    &path_bytes[..plen] == pref_bytes
}

/// Formats an HTTP `Allow` header string listing every enabled method in `mask`.
///
/// # Arguments
///
/// - `u16` - Allowed target method bitmask.
///
/// # Returns
///
/// - `Box<str>` - Comma-space separated uppercase HTTP method list.
pub(crate) fn format_allow_header(mask: u16) -> Box<str> {
    let entries: [(u16, &str); 7] = [
        (METHOD_BIT_GET, METHOD_STR_GET),
        (METHOD_BIT_HEAD, METHOD_STR_HEAD),
        (METHOD_BIT_POST, METHOD_STR_POST),
        (METHOD_BIT_PUT, METHOD_STR_PUT),
        (METHOD_BIT_PATCH, METHOD_STR_PATCH),
        (METHOD_BIT_DELETE, METHOD_STR_DELETE),
        (METHOD_BIT_OPTIONS, METHOD_STR_OPTIONS),
    ];
    let mut out: String = String::with_capacity(48);
    for (bit, name) in entries {
        if (mask & bit) != 0 {
            if !out.is_empty() {
                out.push_str(COMMA_SPACE);
            }
            out.push_str(name);
        }
    }
    out.into_boxed_str()
}

/// Prebuilds a frozen HTTP/1.1 rejection response buffer (`405 Method Not Allowed` or `400 Bad Request`).
///
/// # Arguments
///
/// - `usize` - HTTP status code (`405` or `400`).
/// - `Option<&str>` - Optional `Allow` header value (included on `405`).
/// - `Option<&str>` - Optional frozen `Vary` header value when `emit_vary` is enabled.
/// - `&str` - Plain-text response body.
///
/// # Returns
///
/// - `Box<[u8]>` - Immutable HTTP/1.1 wire bytes ready for zero-allocation transmission.
pub(crate) fn build_reject_wire_response(
    status_code: usize,
    allow_header: Option<&str>,
    vary_header: Option<&str>,
    body: &str,
) -> Box<[u8]> {
    let reason: &'static str = HttpStatus::phrase_ref(status_code);
    let len_str: String = body.len().to_string();
    let status_str: String = status_code.to_string();
    let mut wire: Vec<u8> = Vec::with_capacity(256 + body.len());
    wire.extend_from_slice(WIRE_HTTP11_PREFIX.as_bytes());
    wire.extend_from_slice(status_str.as_bytes());
    wire.push(BYTE_SPACE);
    wire.extend_from_slice(reason.as_bytes());
    if let Some(allow) = allow_header {
        wire.extend_from_slice(WIRE_ALLOW_LINE.as_bytes());
        wire.extend_from_slice(allow.as_bytes());
    }
    wire.extend_from_slice(WIRE_CONTENT_TYPE_LINE.as_bytes());
    wire.extend_from_slice(DEFAULT_REJECT_CONTENT_TYPE.as_bytes());
    wire.extend_from_slice(WIRE_CONTENT_LENGTH_LINE.as_bytes());
    wire.extend_from_slice(len_str.as_bytes());
    if let Some(vary) = vary_header
        && !vary.is_empty()
    {
        wire.extend_from_slice(WIRE_VARY_LINE.as_bytes());
        wire.extend_from_slice(vary.as_bytes());
    }
    wire.extend_from_slice(WIRE_KEEP_ALIVE_END.as_bytes());
    wire.extend_from_slice(body.as_bytes());
    wire.into_boxed_slice()
}

/// Extracts the highest-priority override candidate from request headers or optional query parameter without allocating.
///
/// # Arguments
///
/// - `&'a Request` - Incoming HTTP request.
/// - `&[Box<str>]` - Priority-ordered lowercase header names.
/// - `u64` - 64-bit length bitmask over `header_names_lower`.
/// - `&[u64; 4]` - 256-bit case-folded first-byte mask over `header_names_lower`.
/// - `bool` - Whether query parameter extraction is enabled for this request.
/// - `&str` - Configured query parameter name.
///
/// # Returns
///
/// - `Option<ExtractedCandidate<'a>>` - Highest-priority `(raw_value, source)` if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn extract_override_candidate<'a>(
    request: &'a Request,
    header_names_lower: &[Box<str>],
    header_len_mask: u64,
    header_first_mask: &[u64; 4],
    allow_query_param: bool,
    query_param_name: &str,
) -> Option<ExtractedCandidate<'a>> {
    let headers: &'a RequestHeaders = request.get_headers();
    if !headers.is_empty() && !header_names_lower.is_empty() {
        if headers.capacity() <= REQUEST_HEADER_SCAN_LIMIT {
            let mut best_rank: usize = header_names_lower.len();
            let mut best_val: Option<&'a str> = None;
            for (key, vals) in headers.iter() {
                let ks: &str = key.as_str();
                let kb: &[u8] = ks.as_bytes();
                let klen: usize = kb.len();
                if klen == 0
                    || (header_len_mask & (1u64 << (klen.min(63) as u32))) == 0
                    || (header_first_mask[usize::from(kb[0]) >> 6]
                        & (1u64 << (usize::from(kb[0]) & 63)))
                        == 0
                {
                    continue;
                }
                for (rank, target) in header_names_lower[..best_rank].iter().enumerate() {
                    if klen == target.len() && ks.eq_ignore_ascii_case(target.as_ref()) {
                        if let Some(val) = vals.front().map(String::as_str) {
                            best_rank = rank;
                            best_val = Some(val);
                        }
                        break;
                    }
                }
                if best_rank == 0 {
                    break;
                }
            }
            if let Some(val) = best_val {
                return Some((val, MethodOverrideSource::Header));
            }
        } else {
            for target in header_names_lower {
                if let Some(val) = headers
                    .get(target.as_ref())
                    .and_then(|vals: &VecDeque<String>| vals.front())
                    .map(String::as_str)
                {
                    return Some((val, MethodOverrideSource::Header));
                }
            }
        }
    }
    if allow_query_param {
        let querys: &'a RequestQuerys = request.get_querys();
        if !querys.is_empty() {
            if querys.capacity() <= SMALL_MAP_SCAN_LIMIT {
                let qlen: usize = query_param_name.len();
                for (key, vals) in querys.iter() {
                    if key.len() == qlen
                        && key.as_str() == query_param_name
                        && let Some(val) = vals.front().map(String::as_str)
                    {
                        return Some((val, MethodOverrideSource::QueryParam));
                    }
                }
            } else if let Some(val) = querys
                .get(query_param_name)
                .and_then(|vals: &VecDeque<String>| vals.front())
                .map(String::as_str)
            {
                return Some((val, MethodOverrideSource::QueryParam));
            }
        }
    }
    None
}

/// Finds an immutable [`MethodOverrideState`] reference on `attrs`, avoiding SipHash on compact maps.
///
/// # Arguments
///
/// - `&HashMap<String, ArcAnySendSync>` - Context attribute map.
///
/// # Returns
///
/// - `Option<&MethodOverrideState>` - Borrowed per-request override state, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_state_ref(
    attrs: &HashMap<String, ArcAnySendSync>,
) -> Option<&MethodOverrideState> {
    if attrs.is_empty() {
        return None;
    }
    let slot: &ArcAnySendSync = if attrs.capacity() <= SMALL_MAP_SCAN_LIMIT {
        attrs
            .iter()
            .find(|(k, _): &(&String, &ArcAnySendSync)| {
                k.as_str() == ATTR_METHOD_OVERRIDE_STATE_MAP_KEY
            })
            .map(|(_, v): (&String, &ArcAnySendSync)| v)?
    } else {
        attrs.get(ATTR_METHOD_OVERRIDE_STATE_MAP_KEY)?
    };
    slot.downcast_ref::<MethodOverrideState>()
}

/// Updates or inserts [`MethodOverrideState`] in `ctx`, reusing any unique keep-alive `Arc` slot in place.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `MethodOverrideState` - Evaluated method-override state for this request.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn store_state_in_place(ctx: &mut Context, state: MethodOverrideState) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let existing_slot: Option<&mut ArcAnySendSync> = if attrs.is_empty() {
        None
    } else if attrs.capacity() <= SMALL_MAP_SCAN_LIMIT {
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| {
                k.as_str() == ATTR_METHOD_OVERRIDE_STATE_MAP_KEY
            })
            .map(|(_, slot): (&String, &mut ArcAnySendSync)| slot)
    } else {
        attrs.get_mut(ATTR_METHOD_OVERRIDE_STATE_MAP_KEY)
    };
    if let Some(slot) = existing_slot {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<MethodOverrideState>()
        {
            *existing = state;
            return;
        }
        *slot = Arc::new(state);
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(
        ATTR_METHOD_OVERRIDE_STATE_MAP_KEY.to_owned(),
        Arc::new(state),
    );
}

/// Stages a synchronous rejection marker on `ctx`, reusing any existing unique slot in place.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `MethodOverrideRejectPending` - Staged rejection action and `Allow` bitmask.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn stage_reject_pending(ctx: &mut Context, pending: MethodOverrideRejectPending) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let existing_slot: Option<&mut ArcAnySendSync> = if attrs.is_empty() {
        None
    } else if attrs.capacity() <= SMALL_MAP_SCAN_LIMIT {
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| {
                k.as_str() == ATTR_METHOD_OVERRIDE_REJECT_MAP_KEY
            })
            .map(|(_, slot): (&String, &mut ArcAnySendSync)| slot)
    } else {
        attrs.get_mut(ATTR_METHOD_OVERRIDE_REJECT_MAP_KEY)
    };
    if let Some(slot) = existing_slot {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<Option<MethodOverrideRejectPending>>()
        {
            *existing = Some(pending);
            return;
        }
        *slot = Arc::new(Some(pending));
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(
        ATTR_METHOD_OVERRIDE_REJECT_MAP_KEY.to_owned(),
        Arc::new(Some(pending)),
    );
}

/// Consumes any staged synchronous rejection marker from `ctx`, retaining the slot for keep-alive reuse.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
///
/// # Returns
///
/// - `Option<MethodOverrideRejectPending>` - Staged rejection descriptor when pending, or `None`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn take_reject_pending(ctx: &mut Context) -> Option<MethodOverrideRejectPending> {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if attrs.is_empty() {
        return None;
    }
    let slot: &mut ArcAnySendSync = if attrs.capacity() <= SMALL_MAP_SCAN_LIMIT {
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| {
                k.as_str() == ATTR_METHOD_OVERRIDE_REJECT_MAP_KEY
            })
            .map(|(_, s): (&String, &mut ArcAnySendSync)| s)?
    } else {
        attrs.get_mut(ATTR_METHOD_OVERRIDE_REJECT_MAP_KEY)?
    };
    if let Some(any_mut) = Arc::get_mut(slot)
        && let Some(existing) = any_mut.downcast_mut::<Option<MethodOverrideRejectPending>>()
    {
        return existing.take();
    }
    None
}

/// Checks whether a comma-separated `Vary` header value already contains `token` (case-insensitive) or `*`.
///
/// # Arguments
///
/// - `&[u8]` - Existing `Vary` header value bytes.
/// - `&[u8]` - Candidate token bytes.
///
/// # Returns
///
/// - `bool` - `true` when `token` or `*` is already present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn vary_contains_token_simd(existing: &[u8], token: &[u8]) -> bool {
    let mut rest: &[u8] = existing;
    loop {
        let (part, next): (&[u8], &[u8]) = match find_byte_simd(rest, BYTE_COMMA) {
            Some(pos) => (&rest[..pos], &rest[pos + 1..]),
            None => (rest, &[]),
        };
        let trimmed: &[u8] = part.trim_ascii();
        if trimmed == VARY_WILDCARD.as_bytes() || trimmed.eq_ignore_ascii_case(token) {
            return true;
        }
        if next.is_empty() {
            return false;
        }
        rest = next;
    }
}

/// Merges `vary_tokens` into the response `Vary` header without duplication using a 256-byte stack `MaybeUninit` fast path.
///
/// # Arguments
///
/// - `&mut Response` - Outgoing HTTP response.
/// - `&[Box<str>]` - Canonical `Vary` header tokens to ensure are present.
/// - `&str` - Pre-baked comma-space joined `Vary` value used when `Vary` is absent.
///
/// # Returns
///
/// - `bool` - `true` when `Vary` was inserted or extended.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn merge_vary_headers(
    response: &mut Response,
    vary_tokens: &[Box<str>],
    frozen_vary: &str,
) -> bool {
    if frozen_vary.is_empty() {
        return false;
    }
    let headers: &mut ResponseHeaders = response.get_mut_headers();
    if headers.is_empty() {
        let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
        deque.push_back(frozen_vary.to_owned());
        let _: Option<VecDeque<String>> = headers.insert(VARY.to_owned(), deque);
        return true;
    }
    let existing_vary: Option<&mut VecDeque<String>> = if headers.capacity() <= SMALL_MAP_SCAN_LIMIT
    {
        headers
            .iter_mut()
            .find(|(k, _): &(&String, &mut VecDeque<String>)| {
                k.len() == VARY.len() && k.as_str() == VARY
            })
            .map(|(_, v): (&String, &mut VecDeque<String>)| v)
    } else {
        headers.get_mut(VARY)
    };
    let Some(values) = existing_vary else {
        let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
        deque.push_back(frozen_vary.to_owned());
        let _: Option<VecDeque<String>> = headers.insert(VARY.to_owned(), deque);
        return true;
    };
    let Some(last) = values.back_mut() else {
        values.push_back(frozen_vary.to_owned());
        return true;
    };
    let trimmed_existing: &[u8] = last.as_bytes().trim_ascii();
    if trimmed_existing == VARY_WILDCARD.as_bytes() {
        return false;
    }
    if trimmed_existing.is_empty() {
        last.clear();
        last.push_str(frozen_vary);
        return true;
    }
    let existing_bytes: &[u8] = last.as_bytes();
    let mut stack_buf: [MaybeUninit<u8>; VARY_MERGE_STACK_CAP] =
        [MaybeUninit::uninit(); VARY_MERGE_STACK_CAP];
    let mut stack_len: usize = 0;
    let mut overflow: Option<String> = None;
    let mut appended_any: bool = false;
    for token in vary_tokens {
        let tb: &[u8] = token.as_bytes();
        if vary_contains_token_simd(existing_bytes, tb) {
            continue;
        }
        appended_any = true;
        let add_len: usize = COMMA_SPACE.len() + tb.len();
        if let Some(ref mut spill) = overflow {
            spill.push_str(COMMA_SPACE);
            spill.push_str(token.as_ref());
        } else if stack_len + add_len <= VARY_MERGE_STACK_CAP {
            // SAFETY: `stack_len + add_len <= VARY_MERGE_STACK_CAP`; copied slices are valid ASCII UTF-8.
            unsafe {
                let dst: *mut u8 = stack_buf.as_mut_ptr().cast::<u8>();
                copy_nonoverlapping(COMMA_SPACE.as_ptr(), dst.add(stack_len), COMMA_SPACE.len());
                stack_len += COMMA_SPACE.len();
                copy_nonoverlapping(tb.as_ptr(), dst.add(stack_len), tb.len());
                stack_len += tb.len();
            }
        } else {
            // SAFETY: `0..stack_len` was initialized with valid ASCII UTF-8 bytes.
            let prefix: &str = unsafe {
                from_utf8_unchecked(from_raw_parts(stack_buf.as_ptr().cast::<u8>(), stack_len))
            };
            let mut spill: String = String::with_capacity(stack_len + add_len);
            spill.push_str(prefix);
            spill.push_str(COMMA_SPACE);
            spill.push_str(token.as_ref());
            overflow = Some(spill);
        }
    }
    if !appended_any {
        return false;
    }
    if let Some(spill) = overflow {
        last.push_str(spill.as_str());
    } else {
        // SAFETY: `0..stack_len` was initialized with valid ASCII UTF-8 bytes.
        let suffix: &str = unsafe {
            from_utf8_unchecked(from_raw_parts(stack_buf.as_ptr().cast::<u8>(), stack_len))
        };
        last.push_str(suffix);
    }
    true
}

/// Sets a single-value response header in place, fast-pathing empty headers and reusing existing value storage.
///
/// # Arguments
///
/// - `&mut Response` - Outgoing HTTP response.
/// - `&str` - Response header name.
/// - `&str` - Header value to write.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_response_header_in_place(response: &mut Response, name: &str, value: &str) {
    let headers: &mut ResponseHeaders = response.get_mut_headers();
    if headers.is_empty() {
        let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
        deque.push_back(value.to_owned());
        let _: Option<VecDeque<String>> = headers.insert(name.to_owned(), deque);
        return;
    }
    let existing: Option<&mut VecDeque<String>> = if headers.capacity() <= SMALL_MAP_SCAN_LIMIT {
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
    if let Some(vals) = existing
        && let Some(first) = vals.front_mut()
    {
        if first.as_str() != value {
            first.clear();
            first.push_str(value);
        }
        vals.truncate(1);
        return;
    }
    let _: &mut Response = response.set_header(name, value);
}
