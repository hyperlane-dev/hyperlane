use super::*;

/// Returns the current thread's telemetry stripe index in `0..TELEMETRY_STRIPES`.
///
/// # Returns
///
/// - `usize` - Stripe index assigned to this thread.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn current_telemetry_stripe_index() -> usize {
    TELEMETRY_STRIPE_INDEX.with(|idx: &usize| *idx)
}

/// Maps an incoming HTTP [`Method`] to its corresponding `METHOD_BIT_*` bitflag.
///
/// # Arguments
///
/// - `&Method` - Incoming HTTP request method.
///
/// # Returns
///
/// - `u16` - Unique bitflag for standard methods or [`METHOD_BIT_OTHER`] for custom methods.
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
        Method::Unknown(_) => METHOD_BIT_OTHER,
    }
}

/// Finds the first index of `needle` inside `bytes` using compile-time 16-byte SIMD (NEON/SSE2) or 8-byte SWAR.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice to scan.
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
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let eq: uint8x16_t = vceqq_u8(chunk, vneedle);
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
            let mask: u64 = word.wrapping_sub(SWAR_LO_ONES) & !word & SWAR_HI_BITS;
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

/// Compares two byte slices for ASCII case-insensitive equality using compile-time 16-byte NEON/SSE2 or 8-byte scalar/SWAR folding.
///
/// # Arguments
///
/// - `&[u8]` - First byte slice to compare.
/// - `&[u8]` - Second byte slice to compare.
///
/// # Returns
///
/// - `bool` - `true` when both slices have identical length and ASCII case-insensitive bytes.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn eq_ignore_ascii_case_simd(left: &[u8], right: &[u8]) -> bool {
    let len: usize = left.len();
    if len != right.len() {
        return false;
    }
    let mut idx: usize = 0;
    #[cfg(target_arch = "aarch64")]
    {
        let lptr: *const u8 = left.as_ptr();
        let rptr: *const u8 = right.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let va: uint8x16_t = vdupq_n_u8(BYTE_UPPER_A);
            let vz: uint8x16_t = vdupq_n_u8(BYTE_UPPER_Z);
            let vcase: uint8x16_t = vdupq_n_u8(BYTE_ASCII_CASE_BIT);
            while idx + 16 <= len {
                let lc: uint8x16_t = vld1q_u8(lptr.add(idx));
                let rc: uint8x16_t = vld1q_u8(rptr.add(idx));
                let l_upper: uint8x16_t = vandq_u8(vcgeq_u8(lc, va), vcleq_u8(lc, vz));
                let r_upper: uint8x16_t = vandq_u8(vcgeq_u8(rc, va), vcleq_u8(rc, vz));
                let l_low: uint8x16_t = vorrq_u8(lc, vandq_u8(l_upper, vcase));
                let r_low: uint8x16_t = vorrq_u8(rc, vandq_u8(r_upper, vcase));
                if vminvq_u8(vceqq_u8(l_low, r_low)) == 0 {
                    return false;
                }
                idx += 16;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        let lptr: *const u8 = left.as_ptr();
        let rptr: *const u8 = right.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let va_m1: __m128i = _mm_set1_epi8((BYTE_UPPER_A - 1) as i8);
            let vz_p1: __m128i = _mm_set1_epi8((BYTE_UPPER_Z + 1) as i8);
            let vcase: __m128i = _mm_set1_epi8(BYTE_ASCII_CASE_BIT as i8);
            while idx + 16 <= len {
                let lc: __m128i = _mm_loadu_si128(lptr.add(idx).cast::<__m128i>());
                let rc: __m128i = _mm_loadu_si128(rptr.add(idx).cast::<__m128i>());
                let l_upper: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(lc, va_m1), _mm_cmplt_epi8(lc, vz_p1));
                let r_upper: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(rc, va_m1), _mm_cmplt_epi8(rc, vz_p1));
                let l_low: __m128i = _mm_or_si128(lc, _mm_and_si128(l_upper, vcase));
                let r_low: __m128i = _mm_or_si128(rc, _mm_and_si128(r_upper, vcase));
                if _mm_movemask_epi8(_mm_cmpeq_epi8(l_low, r_low)) != 0xFFFF {
                    return false;
                }
                idx += 16;
            }
        }
    }
    while idx < len {
        if !left[idx].eq_ignore_ascii_case(&right[idx]) {
            return false;
        }
        idx += 1;
    }
    true
}

/// Validates that `bytes` consists solely of printable ASCII bytes (`0x20..=0x7E` or `0x21..=0x7E`) using 16-byte NEON/SSE2 or 8-byte SWAR.
///
/// # Arguments
///
/// - `&[u8]` - Raw ASCII header or path pattern byte slice.
/// - `bool` - When `true`, spaces (`0x20`) are permitted; when `false`, only `0x21..=0x7E` are allowed.
///
/// # Returns
///
/// - `bool` - `true` when every byte satisfies the safe printable ASCII range.
#[inline]
pub(crate) fn is_safe_ascii_bytes(bytes: &[u8], allow_space: bool) -> bool {
    let min_byte: u8 = if allow_space {
        BYTE_SPACE
    } else {
        BYTE_PRINTABLE_MIN
    };
    let len: usize = bytes.len();
    let mut idx: usize = 0;
    #[cfg(target_arch = "aarch64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let vmin: uint8x16_t = vdupq_n_u8(min_byte);
            let vmax: uint8x16_t = vdupq_n_u8(BYTE_PRINTABLE_MAX);
            while idx + 16 <= len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let ok: uint8x16_t = vandq_u8(vcgeq_u8(chunk, vmin), vcleq_u8(chunk, vmax));
                if vminvq_u8(ok) == 0 {
                    return false;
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
            let vmin_m1: __m128i = _mm_set1_epi8((min_byte - 1) as i8);
            let vdel: __m128i = _mm_set1_epi8(BYTE_DEL as i8);
            while idx + 16 <= len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let ok: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(chunk, vmin_m1), _mm_cmplt_epi8(chunk, vdel));
                if _mm_movemask_epi8(ok) != 0xFFFF {
                    return false;
                }
                idx += 16;
            }
        }
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let lo_sub: u64 = u64::from_ne_bytes([min_byte; 8]);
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
            ]);
            let bad: u64 =
                (word | word.wrapping_sub(lo_sub) | word.wrapping_add(SWAR_LO_ONES)) & SWAR_HI_BITS;
            if bad != 0 {
                return false;
            }
            idx += 8;
        }
    }
    while idx < len {
        let byte: u8 = bytes[idx];
        if byte < min_byte || byte > BYTE_PRINTABLE_MAX {
            return false;
        }
        idx += 1;
    }
    true
}

/// Validates and normalizes an exemption path pattern (requiring a leading `/` and trimming non-root trailing slashes).
///
/// # Arguments
///
/// - `&str` - Raw path rule pattern string.
///
/// # Returns
///
/// - `FetchMetadataResult<String>` - Normalized path pattern or [`FetchMetadataError::InvalidPathRule`].
pub(crate) fn normalize_path_pattern(raw: &str) -> FetchMetadataResult<String> {
    let trimmed: &str = raw.trim();
    if trimmed.is_empty()
        || !trimmed.starts_with(ROOT_PATH)
        || !is_safe_ascii_bytes(trimmed.as_bytes(), false)
    {
        return Err(FetchMetadataError::InvalidPathRule(raw.to_owned()));
    }
    let normalized: &str = trimmed.trim_end_matches(ROOT_PATH);
    if normalized.is_empty() {
        Ok(ROOT_PATH.to_owned())
    } else {
        Ok(normalized.to_owned())
    }
}

/// Checks whether a request `path` matches a normalized segment-bounded `prefix`.
///
/// # Arguments
///
/// - `&str` - Incoming HTTP request path.
/// - `&str` - Normalized prefix without trailing `/` (except `"/"`).
///
/// # Returns
///
/// - `bool` - `true` when `path` equals `prefix` or starts with `prefix` followed by `/`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn prefix_matches_segment(path: &str, prefix: &str) -> bool {
    if prefix == ROOT_PATH {
        return path.starts_with(ROOT_PATH);
    }
    let pbytes: &[u8] = path.as_bytes();
    let pref_bytes: &[u8] = prefix.as_bytes();
    if pbytes.len() < pref_bytes.len() || &pbytes[..pref_bytes.len()] != pref_bytes {
        return false;
    }
    pbytes.len() == pref_bytes.len() || pbytes[pref_bytes.len()] == BYTE_SLASH
}

/// Borrows the last value of lowercase request header `lower_key` without allocating.
///
/// # Arguments
///
/// - `&'a Request` - Incoming HTTP request.
/// - `&str` - Canonical lowercase header name.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed last header value if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn get_request_header_last<'a>(
    request: &'a Request,
    lower_key: &str,
) -> Option<&'a str> {
    request
        .get_headers()
        .get(lower_key)
        .and_then(|values: &VecDeque<String>| values.back())
        .map(String::as_str)
}

/// Parses a trimmed `Sec-Fetch-Site` header byte slice into a typed [`FetchSite`].
///
/// # Arguments
///
/// - `&[u8]` - Raw `Sec-Fetch-Site` header bytes.
///
/// # Returns
///
/// - `FetchSite` - Parsed site classification or [`FetchSite::Unknown`].
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn parse_fetch_site_bytes(raw: &[u8]) -> FetchSite {
    let trimmed: &[u8] = raw.trim_ascii();
    match trimmed.len() {
        4 if eq_ignore_ascii_case_simd(trimmed, TOKEN_SITE_NONE.as_bytes()) => FetchSite::None,
        9 if eq_ignore_ascii_case_simd(trimmed, TOKEN_SITE_SAME_SITE.as_bytes()) => {
            FetchSite::SameSite
        }
        10 if eq_ignore_ascii_case_simd(trimmed, TOKEN_SITE_CROSS_SITE.as_bytes()) => {
            FetchSite::CrossSite
        }
        11 if eq_ignore_ascii_case_simd(trimmed, TOKEN_SITE_SAME_ORIGIN.as_bytes()) => {
            FetchSite::SameOrigin
        }
        _ => FetchSite::Unknown,
    }
}

/// Parses a trimmed `Sec-Fetch-Mode` header byte slice into a typed [`FetchMode`].
///
/// # Arguments
///
/// - `&[u8]` - Raw `Sec-Fetch-Mode` header bytes.
///
/// # Returns
///
/// - `FetchMode` - Parsed mode classification or [`FetchMode::Unknown`].
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn parse_fetch_mode_bytes(raw: &[u8]) -> FetchMode {
    let trimmed: &[u8] = raw.trim_ascii();
    match trimmed.len() {
        4 if eq_ignore_ascii_case_simd(trimmed, TOKEN_MODE_CORS.as_bytes()) => FetchMode::Cors,
        7 if eq_ignore_ascii_case_simd(trimmed, TOKEN_MODE_NO_CORS.as_bytes()) => FetchMode::NoCors,
        8 if eq_ignore_ascii_case_simd(trimmed, TOKEN_MODE_NAVIGATE.as_bytes()) => {
            FetchMode::Navigate
        }
        9 if eq_ignore_ascii_case_simd(trimmed, TOKEN_MODE_WEBSOCKET.as_bytes()) => {
            FetchMode::Websocket
        }
        11 if eq_ignore_ascii_case_simd(trimmed, TOKEN_MODE_SAME_ORIGIN.as_bytes()) => {
            FetchMode::SameOrigin
        }
        _ => FetchMode::Unknown,
    }
}

/// Parses a trimmed `Sec-Fetch-Dest` header byte slice into a typed [`FetchDest`].
///
/// # Arguments
///
/// - `&[u8]` - Raw `Sec-Fetch-Dest` header bytes.
///
/// # Returns
///
/// - `FetchDest` - Parsed destination classification or [`FetchDest::Unknown`].
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn parse_fetch_dest_bytes(raw: &[u8]) -> FetchDest {
    let trimmed: &[u8] = raw.trim_ascii();
    match trimmed.len() {
        4 if eq_ignore_ascii_case_simd(trimmed, TOKEN_DEST_FONT.as_bytes()) => FetchDest::Font,
        5 => {
            if eq_ignore_ascii_case_simd(trimmed, TOKEN_DEST_EMPTY.as_bytes()) {
                FetchDest::Empty
            } else if eq_ignore_ascii_case_simd(trimmed, TOKEN_DEST_IMAGE.as_bytes()) {
                FetchDest::Image
            } else if eq_ignore_ascii_case_simd(trimmed, TOKEN_DEST_STYLE.as_bytes()) {
                FetchDest::Style
            } else if eq_ignore_ascii_case_simd(trimmed, TOKEN_DEST_AUDIO.as_bytes()) {
                FetchDest::Audio
            } else if eq_ignore_ascii_case_simd(trimmed, TOKEN_DEST_VIDEO.as_bytes()) {
                FetchDest::Video
            } else if eq_ignore_ascii_case_simd(trimmed, TOKEN_DEST_EMBED.as_bytes()) {
                FetchDest::Embed
            } else if eq_ignore_ascii_case_simd(trimmed, TOKEN_DEST_FRAME.as_bytes()) {
                FetchDest::Frame
            } else {
                FetchDest::Unknown
            }
        }
        6 => {
            if eq_ignore_ascii_case_simd(trimmed, TOKEN_DEST_SCRIPT.as_bytes()) {
                FetchDest::Script
            } else if eq_ignore_ascii_case_simd(trimmed, TOKEN_DEST_IFRAME.as_bytes()) {
                FetchDest::Iframe
            } else if eq_ignore_ascii_case_simd(trimmed, TOKEN_DEST_OBJECT.as_bytes()) {
                FetchDest::Object
            } else if eq_ignore_ascii_case_simd(trimmed, TOKEN_DEST_WORKER.as_bytes()) {
                FetchDest::Worker
            } else if eq_ignore_ascii_case_simd(trimmed, TOKEN_DEST_REPORT.as_bytes()) {
                FetchDest::Report
            } else {
                FetchDest::Unknown
            }
        }
        8 => {
            if eq_ignore_ascii_case_simd(trimmed, TOKEN_DEST_DOCUMENT.as_bytes()) {
                FetchDest::Document
            } else if eq_ignore_ascii_case_simd(trimmed, TOKEN_DEST_MANIFEST.as_bytes()) {
                FetchDest::Manifest
            } else {
                FetchDest::Unknown
            }
        }
        12 if eq_ignore_ascii_case_simd(trimmed, TOKEN_DEST_SHARED_WORKER.as_bytes()) => {
            FetchDest::SharedWorker
        }
        13 if eq_ignore_ascii_case_simd(trimmed, TOKEN_DEST_SERVICE_WORKER.as_bytes()) => {
            FetchDest::ServiceWorker
        }
        _ => FetchDest::Unknown,
    }
}

/// Extracts all W3C Fetch Metadata headers from `request` in a single pass.
///
/// # Arguments
///
/// - `&Request` - Incoming HTTP request.
///
/// # Returns
///
/// - `FetchMetadataHeaders` - Parsed Fetch Metadata header set.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn extract_fetch_metadata_headers(request: &Request) -> FetchMetadataHeaders {
    let headers: &RequestHeaders = request.get_headers();
    if headers.is_empty() {
        return FetchMetadataHeaders::default();
    }
    let mut site: Option<FetchSite> = None;
    let mut mode: Option<FetchMode> = None;
    let mut dest: Option<FetchDest> = None;
    let mut user_activated: bool = false;
    for (key, vals) in headers.iter() {
        let kb: &[u8] = key.as_bytes();
        if kb.len() != SEC_FETCH_HEADER_LEN || &kb[..10] != SEC_FETCH_PREFIX {
            continue;
        }
        let Some(val) = vals.back().map(String::as_str) else {
            continue;
        };
        let suffix: &[u8] = &kb[10..];
        if suffix == SEC_FETCH_SUFFIX_SITE {
            site = Some(parse_fetch_site_bytes(val.as_bytes()));
        } else if suffix == SEC_FETCH_SUFFIX_MODE {
            mode = Some(parse_fetch_mode_bytes(val.as_bytes()));
        } else if suffix == SEC_FETCH_SUFFIX_DEST {
            dest = Some(parse_fetch_dest_bytes(val.as_bytes()));
        } else if suffix == SEC_FETCH_SUFFIX_USER {
            user_activated = val.trim_ascii() == TOKEN_USER_TRUE;
        }
    }
    FetchMetadataHeaders {
        site,
        mode,
        dest,
        user_activated,
    }
}

/// Checks whether `request` is a CORS preflight request (`OPTIONS` carrying non-empty `Origin` and `Access-Control-Request-Method`).
///
/// # Arguments
///
/// - `&Request` - Incoming HTTP request.
///
/// # Returns
///
/// - `bool` - `true` when the request satisfies CORS preflight criteria.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn is_cors_preflight_request(request: &Request) -> bool {
    if !request.get_method().is_options() {
        return false;
    }
    let has_origin: bool = get_request_header_last(request, REQ_HEADER_ORIGIN)
        .is_some_and(|val: &str| !val.trim_ascii().is_empty());
    let has_acrm: bool = get_request_header_last(request, REQ_HEADER_ACRM)
        .is_some_and(|val: &str| !val.trim_ascii().is_empty());
    has_origin && has_acrm
}

/// Reports whether `dest` is a forbidden embeddable navigation target (`object`, `embed`, `iframe`, or `frame`) under W3C Resource Isolation Policy.
///
/// # Arguments
///
/// - `FetchDest` - Parsed `Sec-Fetch-Dest` token.
///
/// # Returns
///
/// - `bool` - `true` when `dest` must be denied for cross-site navigations.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn is_forbidden_nav_dest(dest: FetchDest) -> bool {
    matches!(
        dest,
        FetchDest::Object | FetchDest::Embed | FetchDest::Iframe | FetchDest::Frame
    )
}

/// Prebuilds a frozen HTTP/1.1 rejection response byte buffer for zero-allocation hot-path blocks.
///
/// # Arguments
///
/// - `usize` - Validated rejection HTTP status code (`400..=599`).
/// - `&str` - Validated `Content-Type` header value.
/// - `&[u8]` - Rejection body payload bytes.
/// - `bool` - Whether to include `Vary: Sec-Fetch-Dest, Sec-Fetch-Mode, Sec-Fetch-Site`.
///
/// # Returns
///
/// - `Box<[u8]>` - Immutable HTTP/1.1 wire response bytes.
pub(crate) fn build_reject_wire_response(
    status_code: usize,
    content_type: &str,
    body: &[u8],
    inject_vary: bool,
) -> Box<[u8]> {
    let reason: &'static str = HttpStatus::phrase_ref(status_code);
    let vary_section: &str = if inject_vary { WIRE_VARY_LINE } else { "" };
    let head: String = format!(
        "{WIRE_HTTP11_PREFIX}{status_code} {reason}{WIRE_CONTENT_TYPE_LINE}{content_type}{WIRE_CONTENT_LENGTH_LINE}{}{vary_section}{WIRE_KEEP_ALIVE_END}",
        body.len()
    );
    let mut wire: Vec<u8> = Vec::with_capacity(head.len() + body.len());
    wire.extend_from_slice(head.as_bytes());
    wire.extend_from_slice(body);
    wire.into_boxed_slice()
}

/// Checks whether `vary_val` already lists `token` (ASCII case-insensitive) or wildcard `*` using SIMD comma scanning.
///
/// # Arguments
///
/// - `&[u8]` - Existing `Vary` header value bytes.
/// - `&[u8]` - Candidate `Vary` token bytes.
///
/// # Returns
///
/// - `bool` - `true` when `token` is already present or `Vary` is `*`.
#[inline]
pub(crate) fn vary_contains_token_simd(vary_val: &[u8], token: &[u8]) -> bool {
    let mut rest: &[u8] = vary_val;
    loop {
        let (part, next): (&[u8], &[u8]) = match find_byte_simd(rest, BYTE_COMMA) {
            Some(pos) => (&rest[..pos], &rest[pos + 1..]),
            None => (rest, &[]),
        };
        let trimmed: &[u8] = part.trim_ascii();
        if trimmed == VARY_WILDCARD.as_bytes() || eq_ignore_ascii_case_simd(trimmed, token) {
            return true;
        }
        if next.is_empty() {
            return false;
        }
        rest = next;
    }
}

/// Injects or deduplicates `Vary: Sec-Fetch-Dest, Sec-Fetch-Mode, Sec-Fetch-Site` on `response`.
///
/// Uses a zero-allocation frozen header insert when `Vary` is absent and a 256-byte `MaybeUninit`
/// stack merge buffer when extending an existing `Vary` value.
///
/// # Arguments
///
/// - `&mut Response` - Outgoing HTTP response.
///
/// # Returns
///
/// - `bool` - `true` when `Vary` was inserted or updated.
#[inline]
pub(crate) fn merge_fetch_metadata_vary(response: &mut Response) -> bool {
    let headers: &mut ResponseHeaders = response.get_mut_headers();
    if headers.is_empty() {
        let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
        deque.push_back(DEFAULT_FETCH_METADATA_VARY.to_owned());
        let _: Option<VecDeque<String>> = headers.insert(VARY.to_owned(), deque);
        return true;
    }
    let Some(values) = headers.get_mut(VARY) else {
        let _: &mut Response = response.set_header(VARY, DEFAULT_FETCH_METADATA_VARY);
        return true;
    };
    let Some(last) = values.back_mut() else {
        values.push_back(DEFAULT_FETCH_METADATA_VARY.to_owned());
        return true;
    };
    let existing: &[u8] = last.as_bytes();
    let trimmed_existing: &[u8] = existing.trim_ascii();
    if trimmed_existing == VARY_WILDCARD.as_bytes() {
        return false;
    }
    if trimmed_existing.is_empty() {
        last.clear();
        last.push_str(DEFAULT_FETCH_METADATA_VARY);
        return true;
    }
    let mut stack_buf: [MaybeUninit<u8>; VARY_MERGE_STACK_CAP] =
        [MaybeUninit::uninit(); VARY_MERGE_STACK_CAP];
    let mut stack_len: usize = 0;
    let mut appended_any: bool = false;
    for token in VARY_FETCH_METADATA_TOKENS {
        let tok_bytes: &[u8] = token.as_bytes();
        if vary_contains_token_simd(existing, tok_bytes) {
            continue;
        }
        appended_any = true;
        // SAFETY: `VARY_FETCH_METADATA_TOKENS` total serialized length with `", "` separators is at most 51 bytes (`<= VARY_MERGE_STACK_CAP = 256`).
        unsafe {
            let dst: *mut u8 = stack_buf.as_mut_ptr().cast::<u8>();
            copy_nonoverlapping(COMMA_SPACE.as_ptr(), dst.add(stack_len), COMMA_SPACE.len());
            stack_len += COMMA_SPACE.len();
            copy_nonoverlapping(tok_bytes.as_ptr(), dst.add(stack_len), tok_bytes.len());
            stack_len += tok_bytes.len();
        }
    }
    if !appended_any {
        return false;
    }
    // SAFETY: Every byte in `0..stack_len` was initialized with valid ASCII `COMMA_SPACE` and Fetch Metadata header tokens.
    let suffix: &str =
        unsafe { from_utf8_unchecked(from_raw_parts(stack_buf.as_ptr().cast::<u8>(), stack_len)) };
    last.push_str(suffix);
    true
}

/// Finds an immutable attribute reference by preformatted `map_key`, avoiding SipHash on small maps.
///
/// # Arguments
///
/// - `&'a HashMap<String, ArcAnySendSync>` - Context attribute map.
/// - `&str` - Preformatted `External("...")` map key.
///
/// # Returns
///
/// - `Option<&'a ArcAnySendSync>` - Stored attribute slot, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_attr_ref<'a>(
    attrs: &'a HashMap<String, ArcAnySendSync>,
    map_key: &str,
) -> Option<&'a ArcAnySendSync> {
    if attrs.is_empty() {
        return None;
    }
    if attrs.len() <= SMALL_MAP_SCAN_LIMIT {
        for (key, slot) in attrs.iter() {
            if key.as_str() == map_key {
                return Some(slot);
            }
        }
        return None;
    }
    attrs.get(map_key)
}

/// Finds a mutable attribute slot by preformatted `map_key`, avoiding SipHash on small maps.
///
/// # Arguments
///
/// - `&'a mut HashMap<String, ArcAnySendSync>` - Context attribute map.
/// - `&str` - Preformatted `External("...")` map key.
///
/// # Returns
///
/// - `Option<&'a mut ArcAnySendSync>` - Mutable attribute slot, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_attr_mut<'a>(
    attrs: &'a mut HashMap<String, ArcAnySendSync>,
    map_key: &str,
) -> Option<&'a mut ArcAnySendSync> {
    if attrs.len() <= SMALL_MAP_SCAN_LIMIT {
        for (key, slot) in attrs.iter_mut() {
            if key.as_str() == map_key {
                return Some(slot);
            }
        }
        return None;
    }
    attrs.get_mut(map_key)
}

/// Inserts or updates a `Copy` attribute value in place, reusing unique keep-alive `Arc` slots.
///
/// # Arguments
///
/// - `&mut HashMap<String, ArcAnySendSync>` - Context attribute map.
/// - `&str` - Preformatted `External("...")` map key.
/// - `T` - Value to store.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn put_attr_copy<T>(attrs: &mut HashMap<String, ArcAnySendSync>, map_key: &str, value: T)
where
    T: Copy + Send + Sync + 'static,
{
    if let Some(slot) = find_attr_mut(attrs, map_key) {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<T>()
        {
            *existing = value;
        } else {
            *slot = Arc::new(value);
        }
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(map_key.to_owned(), Arc::new(value));
}

/// Stores both [`FetchMetadataDecision`] and [`FetchMetadataHeaders`] on `ctx`, reusing keep-alive `Arc` slots in place.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `FetchMetadataDecision` - Policy decision to store.
/// - `FetchMetadataHeaders` - Parsed Fetch Metadata headers to store.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn put_fetch_metadata_attrs(
    ctx: &mut Context,
    decision: FetchMetadataDecision,
    headers: FetchMetadataHeaders,
) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    put_attr_copy(attrs, ATTR_DECISION_MAP_KEY, decision);
    put_attr_copy(attrs, ATTR_HEADERS_MAP_KEY, headers);
}

/// Marks `ctx` with a zero-sized rejection marker staged by [`FetchMetadataRequestHook::try_handle_sync`].
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn store_reject_pending(ctx: &mut Context) {
    let marker: ArcAnySendSync =
        Arc::clone(REJECT_PENDING_ARC.get_or_init(|| Arc::new(FetchMetadataRejectPending)));
    let _: Option<ArcAnySendSync> = ctx
        .get_mut_attributes()
        .insert(ATTR_REJECT_MAP_KEY.to_owned(), marker);
}

/// Consumes a staged synchronous rejection marker from `ctx`, returning whether one was present.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
///
/// # Returns
///
/// - `bool` - `true` when `try_handle_sync` previously staged a rejection.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn take_reject_pending(ctx: &mut Context) -> bool {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if attrs.is_empty() {
        return false;
    }
    attrs.remove(ATTR_REJECT_MAP_KEY).is_some()
}
