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

/// Reports whether an 11-byte slice equals `"same-origin"` ASCII case-insensitively via word ops.
///
/// # Arguments
///
/// - `&[u8]` - 11-byte slice.
///
/// # Returns
///
/// - `bool` - `true` when equal ignoring ASCII case.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn eq_same_origin_11(bytes: &[u8]) -> bool {
    let ptr: *const u8 = bytes.as_ptr();
    // SAFETY: Caller guarantees `bytes.len() == 11`, so offsets 0..8 and 7..11 are in bounds.
    let w0: u64 = unsafe { ptr.cast::<u64>().read_unaligned() } | MASK_SAME_HYPHEN_U64;
    let w1: u32 = unsafe { ptr.add(7).cast::<u32>().read_unaligned() } | ASCII_CASE_MASK_U32;
    ((w0 ^ WORD_SAME_ORI_U64) | ((w1 ^ WORD_IGIN_U32) as u64)) == 0
}

/// Reports whether a 10+ byte slice starts with `"sec-fetch-"` ASCII case-insensitively.
///
/// # Arguments
///
/// - `&[u8]` - Slice of length `>= 10`.
///
/// # Returns
///
/// - `bool` - `true` when prefix equals `"sec-fetch-"` ignoring ASCII case.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn eq_sec_fetch_prefix_ci(bytes: &[u8]) -> bool {
    let ptr: *const u8 = bytes.as_ptr();
    // SAFETY: Caller guarantees `bytes.len() >= 10`, so offsets 0..8 and 8..10 are in bounds.
    let p8: u64 = unsafe { ptr.cast::<u64>().read_unaligned() } | MASK_SEC_FETCH_PREFIX_U64;
    let p2: u16 = unsafe { ptr.add(8).cast::<u16>().read_unaligned() } | MASK_SEC_FETCH_TAIL_U16;
    ((p8 ^ SEC_FETCH_PREFIX_U64) | ((p2 ^ SEC_FETCH_PREFIX_TAIL_U16) as u64)) == 0
}

/// Reports whether a 14-byte lowercase header name starts with `"sec-fetch-"`.
///
/// # Arguments
///
/// - `&[u8]` - Slice of length `SEC_FETCH_HEADER_LEN` (14).
///
/// # Returns
///
/// - `bool` - `true` when prefix equals `"sec-fetch-"`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn eq_sec_fetch_prefix_exact(bytes: &[u8]) -> bool {
    let ptr: *const u8 = bytes.as_ptr();
    // SAFETY: Caller guarantees `bytes.len() == 14`, so offsets 0..8 and 8..10 are in bounds.
    let p8: u64 = unsafe { ptr.cast::<u64>().read_unaligned() };
    let p2: u16 = unsafe { ptr.add(8).cast::<u16>().read_unaligned() };
    ((p8 ^ SEC_FETCH_PREFIX_U64) | ((p2 ^ SEC_FETCH_PREFIX_TAIL_U16) as u64)) == 0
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

/// Records `path`'s first segment byte into a 256-bit prefilter mask or sets `has_root`.
///
/// # Arguments
///
/// - `&str` - Normalized path or prefix starting with `/`.
/// - `&mut [u64; 4]` - 256-bit first-byte prefilter mask.
/// - `&mut bool` - Root-path presence flag.
pub(crate) fn record_exempt_first_byte(path: &str, mask: &mut [u64; 4], has_root: &mut bool) {
    let bytes: &[u8] = path.as_bytes();
    if bytes.len() <= 1 {
        *has_root = true;
    } else {
        let b: u8 = bytes[1];
        mask[(b >> 6) as usize] |= 1u64 << (b & 63);
    }
}

/// Parses a trimmed `Sec-Fetch-Site` header byte slice into a typed [`FetchSite`] using O(1) word ops.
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
    let ptr: *const u8 = trimmed.as_ptr();
    match trimmed.len() {
        4 => {
            // SAFETY: Length is exactly 4.
            let w: u32 = unsafe { ptr.cast::<u32>().read_unaligned() } | ASCII_CASE_MASK_U32;
            if w == WORD_NONE_U32 {
                FetchSite::None
            } else {
                FetchSite::Unknown
            }
        }
        9 => {
            // SAFETY: Length is exactly 9.
            let w: u64 = unsafe { ptr.cast::<u64>().read_unaligned() } | MASK_SAME_HYPHEN_U64;
            if ((w ^ WORD_SAME_SIT_U64) | (((trimmed[8] | 0x20) ^ b'e') as u64)) == 0 {
                FetchSite::SameSite
            } else {
                FetchSite::Unknown
            }
        }
        10 => {
            // SAFETY: Length is exactly 10.
            let w0: u64 = unsafe { ptr.cast::<u64>().read_unaligned() } | MASK_CROSS_HYPHEN_U64;
            let w1: u16 =
                unsafe { ptr.add(8).cast::<u16>().read_unaligned() } | ASCII_CASE_MASK_U16;
            if ((w0 ^ WORD_CROSS_SI_U64) | ((w1 ^ WORD_TE_U16) as u64)) == 0 {
                FetchSite::CrossSite
            } else {
                FetchSite::Unknown
            }
        }
        11 if eq_same_origin_11(trimmed) => FetchSite::SameOrigin,
        _ => FetchSite::Unknown,
    }
}

/// Parses a trimmed `Sec-Fetch-Mode` header byte slice into a typed [`FetchMode`] using O(1) word ops.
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
    let ptr: *const u8 = trimmed.as_ptr();
    match trimmed.len() {
        4 => {
            // SAFETY: Length is exactly 4.
            let w: u32 = unsafe { ptr.cast::<u32>().read_unaligned() } | ASCII_CASE_MASK_U32;
            if w == WORD_CORS_U32 {
                FetchMode::Cors
            } else {
                FetchMode::Unknown
            }
        }
        7 => {
            // SAFETY: Length is exactly 7, so offsets 0..4 and 3..7 are in bounds.
            let w0: u32 = unsafe { ptr.cast::<u32>().read_unaligned() } | MASK_NO_HYPHEN_U32;
            let w1: u32 =
                unsafe { ptr.add(3).cast::<u32>().read_unaligned() } | ASCII_CASE_MASK_U32;
            if ((w0 ^ WORD_NO_C_U32) | (w1 ^ WORD_CORS_U32)) == 0 {
                FetchMode::NoCors
            } else {
                FetchMode::Unknown
            }
        }
        8 => {
            // SAFETY: Length is exactly 8.
            let w: u64 = unsafe { ptr.cast::<u64>().read_unaligned() } | ASCII_CASE_MASK_U64;
            if w == WORD_NAVIGATE_U64 {
                FetchMode::Navigate
            } else {
                FetchMode::Unknown
            }
        }
        9 => {
            // SAFETY: Length is exactly 9.
            let w: u64 = unsafe { ptr.cast::<u64>().read_unaligned() } | ASCII_CASE_MASK_U64;
            if ((w ^ WORD_WEBSOCKE_U64) | (((trimmed[8] | 0x20) ^ b't') as u64)) == 0 {
                FetchMode::Websocket
            } else {
                FetchMode::Unknown
            }
        }
        11 if eq_same_origin_11(trimmed) => FetchMode::SameOrigin,
        _ => FetchMode::Unknown,
    }
}

/// Parses a trimmed `Sec-Fetch-Dest` header byte slice into a typed [`FetchDest`] using O(1) word dispatch.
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
    let ptr: *const u8 = trimmed.as_ptr();
    match trimmed.len() {
        4 => {
            // SAFETY: Length is exactly 4.
            let w: u32 = unsafe { ptr.cast::<u32>().read_unaligned() } | ASCII_CASE_MASK_U32;
            if w == WORD_FONT_U32 {
                FetchDest::Font
            } else {
                FetchDest::Unknown
            }
        }
        5 => {
            // SAFETY: Length is exactly 5.
            let w: u32 = unsafe { ptr.cast::<u32>().read_unaligned() } | ASCII_CASE_MASK_U32;
            let key: u64 = (w as u64) | (((trimmed[4] | 0x20) as u64) << 32);
            match key {
                KEY_DEST_EMPTY => FetchDest::Empty,
                KEY_DEST_EMBED => FetchDest::Embed,
                KEY_DEST_IMAGE => FetchDest::Image,
                KEY_DEST_STYLE => FetchDest::Style,
                KEY_DEST_AUDIO => FetchDest::Audio,
                KEY_DEST_VIDEO => FetchDest::Video,
                KEY_DEST_FRAME => FetchDest::Frame,
                _ => FetchDest::Unknown,
            }
        }
        6 => {
            // SAFETY: Length is exactly 6.
            let w0: u32 = unsafe { ptr.cast::<u32>().read_unaligned() } | ASCII_CASE_MASK_U32;
            let w1: u16 =
                unsafe { ptr.add(4).cast::<u16>().read_unaligned() } | ASCII_CASE_MASK_U16;
            let key: u64 = (w0 as u64) | ((w1 as u64) << 32);
            match key {
                KEY_DEST_SCRIPT => FetchDest::Script,
                KEY_DEST_IFRAME => FetchDest::Iframe,
                KEY_DEST_OBJECT => FetchDest::Object,
                KEY_DEST_WORKER => FetchDest::Worker,
                KEY_DEST_REPORT => FetchDest::Report,
                _ => FetchDest::Unknown,
            }
        }
        8 => {
            // SAFETY: Length is exactly 8.
            let w: u64 = unsafe { ptr.cast::<u64>().read_unaligned() } | ASCII_CASE_MASK_U64;
            if w == WORD_DOCUMENT_U64 {
                FetchDest::Document
            } else if w == WORD_MANIFEST_U64 {
                FetchDest::Manifest
            } else {
                FetchDest::Unknown
            }
        }
        12 => {
            // SAFETY: Length is exactly 12.
            let w0: u64 = unsafe { ptr.cast::<u64>().read_unaligned() } | ASCII_CASE_MASK_U64;
            let w1: u32 =
                unsafe { ptr.add(8).cast::<u32>().read_unaligned() } | ASCII_CASE_MASK_U32;
            if ((w0 ^ WORD_SHAREDWO_U64) | ((w1 ^ WORD_RKER_U32) as u64)) == 0 {
                FetchDest::SharedWorker
            } else {
                FetchDest::Unknown
            }
        }
        13 => {
            // SAFETY: Length is exactly 13, so offsets 0..8 and 5..13 are in bounds.
            let w0: u64 = unsafe { ptr.cast::<u64>().read_unaligned() } | ASCII_CASE_MASK_U64;
            let w1: u64 =
                unsafe { ptr.add(5).cast::<u64>().read_unaligned() } | ASCII_CASE_MASK_U64;
            if ((w0 ^ WORD_SERVICEW_U64) | (w1 ^ WORD_CEWORKER_U64)) == 0 {
                FetchDest::ServiceWorker
            } else {
                FetchDest::Unknown
            }
        }
        _ => FetchDest::Unknown,
    }
}

/// Extracts all W3C Fetch Metadata headers (and optionally CORS preflight presence) in a single pass.
///
/// # Arguments
///
/// - `&Request` - Incoming HTTP request.
/// - `bool` - When `true`, also checks for non-empty `Origin` and `Access-Control-Request-Method` headers.
///
/// # Returns
///
/// - `(FetchMetadataHeaders, bool)` - Parsed headers and whether CORS preflight headers are both present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn extract_fetch_metadata_and_preflight(
    request: &Request,
    check_preflight: bool,
) -> (FetchMetadataHeaders, bool) {
    let headers: &RequestHeaders = request.get_headers();
    if headers.is_empty() {
        return (FetchMetadataHeaders::default(), false);
    }
    let mut site: Option<FetchSite> = None;
    let mut mode: Option<FetchMode> = None;
    let mut dest: Option<FetchDest> = None;
    let mut user_activated: bool = false;
    let mut has_origin: bool = false;
    let mut has_acrm: bool = false;
    for (key, vals) in headers.iter() {
        let kb: &[u8] = key.as_bytes();
        let klen: usize = kb.len();
        if klen == SEC_FETCH_HEADER_LEN {
            if !eq_sec_fetch_prefix_exact(kb) {
                continue;
            }
            let Some(val) = vals.back().map(String::as_str) else {
                continue;
            };
            // SAFETY: `kb.len() == 14`, so offset 10..14 is in bounds.
            let suffix: u32 = unsafe { kb.as_ptr().add(10).cast::<u32>().read_unaligned() };
            match suffix {
                SEC_FETCH_SUFFIX_SITE_U32 => {
                    site = Some(parse_fetch_site_bytes(val.as_bytes()));
                }
                SEC_FETCH_SUFFIX_MODE_U32 => {
                    mode = Some(parse_fetch_mode_bytes(val.as_bytes()));
                }
                SEC_FETCH_SUFFIX_DEST_U32 => {
                    dest = Some(parse_fetch_dest_bytes(val.as_bytes()));
                }
                SEC_FETCH_SUFFIX_USER_U32 => {
                    user_activated = val.trim_ascii() == TOKEN_USER_TRUE;
                }
                _ => {}
            }
        } else if check_preflight {
            if key.as_str() == REQ_HEADER_ORIGIN {
                has_origin = vals
                    .back()
                    .is_some_and(|val: &String| !val.trim_ascii().is_empty());
            } else if key.as_str() == REQ_HEADER_ACRM {
                has_acrm = vals
                    .back()
                    .is_some_and(|val: &String| !val.trim_ascii().is_empty());
            }
        }
    }
    (
        FetchMetadataHeaders {
            site,
            mode,
            dest,
            user_activated,
        },
        has_origin && has_acrm,
    )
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
    extract_fetch_metadata_and_preflight(request, false).0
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

/// Prebuilds a frozen HTTP/1.1 rejection response byte buffer (full or `HEAD`) for zero-allocation hot-path blocks.
///
/// # Arguments
///
/// - `usize` - Validated rejection HTTP status code (`400..=599`).
/// - `&str` - Validated `Content-Type` header value.
/// - `&[u8]` - Rejection body payload bytes.
/// - `bool` - Whether to include `Vary: Sec-Fetch-Dest, Sec-Fetch-Mode, Sec-Fetch-Site`.
/// - `bool` - When `true`, omits the body bytes for `HEAD` responses while preserving `Content-Length`.
///
/// # Returns
///
/// - `Box<[u8]>` - Immutable HTTP/1.1 wire response bytes.
pub(crate) fn build_reject_wire_response(
    status_code: usize,
    content_type: &str,
    body: &[u8],
    inject_vary: bool,
    is_head: bool,
) -> Box<[u8]> {
    let reason: &'static str = HttpStatus::phrase_ref(status_code);
    let vary_section: &str = if inject_vary { WIRE_VARY_LINE } else { "" };
    let head: String = format!(
        "{WIRE_HTTP11_PREFIX}{status_code} {reason}{WIRE_CONTENT_TYPE_LINE}{content_type}{WIRE_CONTENT_LENGTH_LINE}{}{vary_section}{WIRE_KEEP_ALIVE_END}",
        body.len()
    );
    let body_cap: usize = if is_head { 0 } else { body.len() };
    let mut wire: Vec<u8> = Vec::with_capacity(head.len() + body_cap);
    wire.extend_from_slice(head.as_bytes());
    if !is_head {
        wire.extend_from_slice(body);
    }
    wire.into_boxed_slice()
}

/// Scans an existing `Vary` value in a single pass, returning a 3-bit mask of present Fetch Metadata tokens or `VARY_ALL_BITS` for `*`.
///
/// # Arguments
///
/// - `&[u8]` - Existing `Vary` header value bytes.
///
/// # Returns
///
/// - `u8` - Bitmask of [`VARY_BIT_DEST`], [`VARY_BIT_MODE`], and [`VARY_BIT_SITE`].
#[inline]
pub(crate) fn scan_vary_fetch_metadata_mask(vary_val: &[u8]) -> u8 {
    let mut found: u8 = 0;
    let mut rest: &[u8] = vary_val;
    loop {
        let (part, next): (&[u8], &[u8]) = match find_byte_simd(rest, BYTE_COMMA) {
            Some(pos) => (&rest[..pos], &rest[pos + 1..]),
            None => (rest, &[]),
        };
        let trimmed: &[u8] = part.trim_ascii();
        if trimmed == VARY_WILDCARD.as_bytes() {
            return VARY_ALL_BITS;
        }
        if trimmed.len() == SEC_FETCH_HEADER_LEN && eq_sec_fetch_prefix_ci(trimmed) {
            // SAFETY: `trimmed.len() == 14`, so offset 10..14 is in bounds.
            let suffix: u32 = unsafe { trimmed.as_ptr().add(10).cast::<u32>().read_unaligned() }
                | ASCII_CASE_MASK_U32;
            match suffix {
                SEC_FETCH_SUFFIX_DEST_U32 => found |= VARY_BIT_DEST,
                SEC_FETCH_SUFFIX_MODE_U32 => found |= VARY_BIT_MODE,
                SEC_FETCH_SUFFIX_SITE_U32 => found |= VARY_BIT_SITE,
                _ => {}
            }
            if found == VARY_ALL_BITS {
                return VARY_ALL_BITS;
            }
        }
        if next.is_empty() {
            return found;
        }
        rest = next;
    }
}

/// Injects or deduplicates `Vary: Sec-Fetch-Dest, Sec-Fetch-Mode, Sec-Fetch-Site` on `response`.
///
/// Uses a zero-allocation frozen header insert when `Vary` is absent and a single-pass
/// 256-byte `MaybeUninit` stack merge buffer when extending an existing `Vary` value.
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
    let values_opt: Option<&mut VecDeque<String>> = if headers.capacity() <= SMALL_MAP_SCAN_LIMIT {
        let mut found: Option<&mut VecDeque<String>> = None;
        for (k, v) in headers.iter_mut() {
            if k.as_str() == VARY {
                found = Some(v);
                break;
            }
        }
        found
    } else {
        headers.get_mut(VARY)
    };
    let Some(values) = values_opt else {
        let _: &mut Response = response.set_header(VARY, DEFAULT_FETCH_METADATA_VARY);
        return true;
    };
    let Some(last) = values.back_mut() else {
        values.push_back(DEFAULT_FETCH_METADATA_VARY.to_owned());
        return true;
    };
    let existing: &[u8] = last.as_bytes();
    let trimmed_existing: &[u8] = existing.trim_ascii();
    if trimmed_existing.is_empty() {
        last.clear();
        last.push_str(DEFAULT_FETCH_METADATA_VARY);
        return true;
    }
    let found_mask: u8 = scan_vary_fetch_metadata_mask(existing);
    if found_mask == VARY_ALL_BITS {
        return false;
    }
    let mut stack_buf: [MaybeUninit<u8>; VARY_MERGE_STACK_CAP] =
        [MaybeUninit::uninit(); VARY_MERGE_STACK_CAP];
    let mut stack_len: usize = 0;
    let bits: [u8; 3] = [VARY_BIT_DEST, VARY_BIT_MODE, VARY_BIT_SITE];
    let mut idx: usize = 0;
    while idx < 3 {
        if (found_mask & bits[idx]) == 0 {
            let tok_bytes: &[u8] = VARY_FETCH_METADATA_TOKENS[idx].as_bytes();
            // SAFETY: Total serialized length with `", "` separators is at most 51 bytes (`<= VARY_MERGE_STACK_CAP = 256`).
            unsafe {
                let dst: *mut u8 = stack_buf.as_mut_ptr().cast::<u8>();
                copy_nonoverlapping(COMMA_SPACE.as_ptr(), dst.add(stack_len), COMMA_SPACE.len());
                stack_len += COMMA_SPACE.len();
                copy_nonoverlapping(tok_bytes.as_ptr(), dst.add(stack_len), tok_bytes.len());
                stack_len += tok_bytes.len();
            }
        }
        idx += 1;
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
    if attrs.capacity() <= SMALL_MAP_SCAN_LIMIT {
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
    if attrs.capacity() <= SMALL_MAP_SCAN_LIMIT {
        for (key, slot) in attrs.iter_mut() {
            if key.as_str() == map_key {
                return Some(slot);
            }
        }
        return None;
    }
    attrs.get_mut(map_key)
}

/// Updates an existing attribute slot in place when unique, or replaces the `Arc` otherwise.
///
/// # Arguments
///
/// - `&mut ArcAnySendSync` - Existing attribute slot.
/// - `T` - Value to store.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn assign_attr_slot<T>(slot: &mut ArcAnySendSync, value: T)
where
    T: Copy + Send + Sync + 'static,
{
    if let Some(any_mut) = Arc::get_mut(slot)
        && let Some(existing) = any_mut.downcast_mut::<T>()
    {
        *existing = value;
    } else {
        *slot = Arc::new(value);
    }
}

/// Stores both [`FetchMetadataDecision`] and [`FetchMetadataHeaders`] on `ctx` in a single small-map scan.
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
    if attrs.capacity() <= SMALL_MAP_SCAN_LIMIT {
        let mut found: u8 = 0;
        for (key, slot) in attrs.iter_mut() {
            let ks: &str = key.as_str();
            if ks == ATTR_DECISION_MAP_KEY {
                assign_attr_slot(slot, decision);
                found |= ATTR_BIT_DECISION;
            } else if ks == ATTR_HEADERS_MAP_KEY {
                assign_attr_slot(slot, headers);
                found |= ATTR_BIT_HEADERS;
            }
            if found == ATTR_BOTH_BITS {
                return;
            }
        }
        if (found & ATTR_BIT_DECISION) == 0 {
            let _: Option<ArcAnySendSync> =
                attrs.insert(ATTR_DECISION_MAP_KEY.to_owned(), Arc::new(decision));
        }
        if (found & ATTR_BIT_HEADERS) == 0 {
            let _: Option<ArcAnySendSync> =
                attrs.insert(ATTR_HEADERS_MAP_KEY.to_owned(), Arc::new(headers));
        }
        return;
    }
    if let Some(slot) = attrs.get_mut(ATTR_DECISION_MAP_KEY) {
        assign_attr_slot(slot, decision);
    } else {
        let _: Option<ArcAnySendSync> =
            attrs.insert(ATTR_DECISION_MAP_KEY.to_owned(), Arc::new(decision));
    }
    if let Some(slot) = attrs.get_mut(ATTR_HEADERS_MAP_KEY) {
        assign_attr_slot(slot, headers);
    } else {
        let _: Option<ArcAnySendSync> =
            attrs.insert(ATTR_HEADERS_MAP_KEY.to_owned(), Arc::new(headers));
    }
}

/// Marks `ctx` with a reusable rejection marker staged by [`FetchMetadataRequestHook::try_handle_sync`].
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
#[cold]
#[inline(never)]
pub(crate) fn store_reject_pending(ctx: &mut Context) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if let Some(slot) = find_attr_mut(attrs, ATTR_REJECT_MAP_KEY)
        && let Some(any_mut) = Arc::get_mut(slot)
        && let Some(existing) = any_mut.downcast_mut::<FetchMetadataRejectPending>()
    {
        existing.pending = true;
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(
        ATTR_REJECT_MAP_KEY.to_owned(),
        Arc::new(FetchMetadataRejectPending { pending: true }),
    );
}

/// Consumes a staged synchronous rejection marker from `ctx`, retaining the slot for keep-alive reuse.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
///
/// # Returns
///
/// - `bool` - `true` when `try_handle_sync` previously staged a rejection.
#[cold]
#[inline(never)]
pub(crate) fn take_reject_pending(ctx: &mut Context) -> bool {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if attrs.is_empty() {
        return false;
    }
    let Some(slot) = find_attr_mut(attrs, ATTR_REJECT_MAP_KEY) else {
        return false;
    };
    if let Some(any_mut) = Arc::get_mut(slot)
        && let Some(existing) = any_mut.downcast_mut::<FetchMetadataRejectPending>()
        && existing.pending
    {
        existing.pending = false;
        return true;
    }
    false
}
