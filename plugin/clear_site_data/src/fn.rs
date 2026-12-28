use super::*;

/// Returns the current thread's telemetry stripe index in `0..TELEMETRY_STRIPES`.
///
/// # Returns
///
/// - `usize` - Stripe index assigned to this thread.
#[inline(always)]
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
#[inline(always)]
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

/// Maps a [`ClearSiteDataDirective`] enum variant to its `DIRECTIVE_BIT_*` bitflag.
///
/// # Arguments
///
/// - `ClearSiteDataDirective` - Directive variant.
///
/// # Returns
///
/// - `u8` - Bitflag for the directive.
#[inline(always)]
pub(crate) fn directive_to_bit(directive: ClearSiteDataDirective) -> u8 {
    match directive {
        ClearSiteDataDirective::Cache => DIRECTIVE_BIT_CACHE,
        ClearSiteDataDirective::Cookies => DIRECTIVE_BIT_COOKIES,
        ClearSiteDataDirective::Storage => DIRECTIVE_BIT_STORAGE,
        ClearSiteDataDirective::ExecutionContexts => DIRECTIVE_BIT_EXECUTION_CONTEXTS,
        ClearSiteDataDirective::ClientHints => DIRECTIVE_BIT_CLIENT_HINTS,
        ClearSiteDataDirective::Wildcard => DIRECTIVE_BIT_WILDCARD,
    }
}

/// Returns the unquoted W3C directive token for a [`ClearSiteDataDirective`].
///
/// # Arguments
///
/// - `ClearSiteDataDirective` - Directive variant.
///
/// # Returns
///
/// - `&'static str` - Unquoted directive token string.
#[inline(always)]
pub(crate) fn directive_token(directive: ClearSiteDataDirective) -> &'static str {
    match directive {
        ClearSiteDataDirective::Cache => TOKEN_CACHE,
        ClearSiteDataDirective::Cookies => TOKEN_COOKIES,
        ClearSiteDataDirective::Storage => TOKEN_STORAGE,
        ClearSiteDataDirective::ExecutionContexts => TOKEN_EXECUTION_CONTEXTS,
        ClearSiteDataDirective::ClientHints => TOKEN_CLIENT_HINTS,
        ClearSiteDataDirective::Wildcard => TOKEN_WILDCARD,
    }
}

/// Finds the first index of `needle` inside `bytes` using 16-byte SIMD (NEON/SSE2) or 8-byte SWAR.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice to scan.
/// - `u8` - Target ASCII delimiter byte.
///
/// # Returns
///
/// - `Option<usize>` - Byte offset of the first match, or `None`.
#[inline(always)]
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

/// Validates a custom directive token (`[A-Za-z0-9_-]+`, bounded by [`MAX_CUSTOM_TOKEN_LEN`]) using exact 6-instruction NEON `vqtbl1q_u8` nibble LUTs, 16-byte SSE2 with overlapping tail, or scalar fallback.
///
/// # Arguments
///
/// - `&[u8]` - Unquoted directive token bytes.
///
/// # Returns
///
/// - `bool` - `true` when every byte is a safe ASCII token character.
#[inline]
pub(crate) fn is_valid_directive_token(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    if len == 0 || len > MAX_CUSTOM_TOKEN_LEN {
        return false;
    }
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let lo_lut: uint8x16_t = vld1q_u8(NEON_DIRECTIVE_LO_LUT.as_ptr());
            let hi_lut: uint8x16_t = vld1q_u8(NEON_DIRECTIVE_HI_LUT.as_ptr());
            let mask_0f: uint8x16_t = vdupq_n_u8(0x0F);
            let mut idx: usize = 0;
            loop {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let lo: uint8x16_t = vqtbl1q_u8(lo_lut, vandq_u8(chunk, mask_0f));
                let hi: uint8x16_t = vqtbl1q_u8(hi_lut, vshrq_n_u8(chunk, 4));
                if vminvq_u8(vandq_u8(lo, hi)) == 0 {
                    return false;
                }
                if idx + 16 >= len {
                    return true;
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
            let vla: __m128i = _mm_set1_epi8((BYTE_LOWER_A - 1) as i8);
            let vlz: __m128i = _mm_set1_epi8((BYTE_LOWER_Z + 1) as i8);
            let vua: __m128i = _mm_set1_epi8((BYTE_UPPER_A - 1) as i8);
            let vuz: __m128i = _mm_set1_epi8((BYTE_UPPER_Z + 1) as i8);
            let v0: __m128i = _mm_set1_epi8((BYTE_DIGIT_0 - 1) as i8);
            let v9: __m128i = _mm_set1_epi8((BYTE_DIGIT_9 + 1) as i8);
            let vdash: __m128i = _mm_set1_epi8(BYTE_DASH as i8);
            let vunder: __m128i = _mm_set1_epi8(BYTE_UNDERSCORE as i8);
            let mut idx: usize = 0;
            loop {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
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
                    return false;
                }
                if idx + 16 >= len {
                    return true;
                }
                idx += 16;
                if idx + 16 > len {
                    idx = len - 16;
                }
            }
        }
    }
    let mut idx: usize = 0;
    while idx < len {
        let byte: u8 = bytes[idx];
        if !(byte.is_ascii_alphanumeric() || byte == BYTE_DASH || byte == BYTE_UNDERSCORE) {
            return false;
        }
        idx += 1;
    }
    true
}

/// Validates that `bytes` consists solely of printable ASCII bytes (`0x20..=0x7E`, rejecting CR/LF/NUL/CTL and non-ASCII) using overlapping-tail 16-byte SIMD (NEON/SSE2) or 8-byte SWAR.
///
/// # Arguments
///
/// - `&[u8]` - Raw ASCII header or pattern byte slice.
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
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let vmin: uint8x16_t = vdupq_n_u8(min_byte);
            let vmax: uint8x16_t = vdupq_n_u8(BYTE_PRINTABLE_MAX);
            let mut idx: usize = 0;
            loop {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let ok: uint8x16_t = vandq_u8(vcgeq_u8(chunk, vmin), vcleq_u8(chunk, vmax));
                if vminvq_u8(ok) == 0 {
                    return false;
                }
                if idx + 16 >= len {
                    return true;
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
            let vmin_m1: __m128i = _mm_set1_epi8((min_byte - 1) as i8);
            let vdel: __m128i = _mm_set1_epi8(BYTE_DEL as i8);
            let mut idx: usize = 0;
            loop {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let ok: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(chunk, vmin_m1), _mm_cmplt_epi8(chunk, vdel));
                if _mm_movemask_epi8(ok) != 0xFFFF {
                    return false;
                }
                if idx + 16 >= len {
                    return true;
                }
                idx += 16;
                if idx + 16 > len {
                    idx = len - 16;
                }
            }
        }
    }
    let mut idx: usize = 0;
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let sub_mask: u64 = u64::from_ne_bytes([min_byte; 8]);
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
            let bad: u64 = (word | word.wrapping_sub(sub_mask) | word.wrapping_add(SWAR_LO_ONES))
                & SWAR_HI_BITS;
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

/// Validates and normalizes a raw W3C `Clear-Site-Data` header value into canonical quoted form.
///
/// Accepts comma-separated quoted directives such as `"cache", "cookies"` or `"*"`.
/// Rejects empty values, lengths exceeding [`MAX_RAW_HEADER_LEN`], unquoted tokens, control bytes,
/// and invalid directive names. Collapses any list containing `"*"` to `"*"`.
///
/// # Arguments
///
/// - `&str` - Raw candidate `Clear-Site-Data` header string.
///
/// # Returns
///
/// - `Result<(String, bool), ClearSiteDataError>` - Canonical header string and wildcard flag.
pub(crate) fn validate_and_normalize_raw_header(
    raw: &str,
) -> Result<(String, bool), ClearSiteDataError> {
    let trimmed: &str = raw.trim_ascii();
    if trimmed.is_empty()
        || trimmed.len() > MAX_RAW_HEADER_LEN
        || !is_safe_ascii_bytes(trimmed.as_bytes(), true)
    {
        return Err(ClearSiteDataError::InvalidHeaderValue(raw.to_owned()));
    }
    let mut tokens: Vec<&str> = Vec::new();
    let mut rest: &[u8] = trimmed.as_bytes();
    loop {
        let (part, next_opt): (&[u8], Option<&[u8]>) = match find_byte_simd(rest, BYTE_COMMA) {
            Some(pos) => (&rest[..pos], Some(&rest[pos + 1..])),
            None => (rest, None),
        };
        let item: &[u8] = part.trim_ascii();
        if item.len() < 3 || item[0] != BYTE_QUOTE || item[item.len() - 1] != BYTE_QUOTE {
            return Err(ClearSiteDataError::InvalidHeaderValue(raw.to_owned()));
        }
        let inner: &[u8] = &item[1..item.len() - 1];
        if inner == [BYTE_STAR] {
            return Ok((HEADER_VALUE_WILDCARD.to_owned(), true));
        }
        if !is_valid_directive_token(inner) {
            return Err(ClearSiteDataError::InvalidHeaderValue(raw.to_owned()));
        }
        // SAFETY: `inner` passed `is_valid_directive_token` which guarantees pure ASCII bytes.
        let tok: &str = unsafe { from_utf8_unchecked(inner) };
        if !tokens.contains(&tok) {
            tokens.push(tok);
        }
        match next_opt {
            Some(next) => rest = next,
            None => break,
        }
    }
    let mut out: String = String::with_capacity(trimmed.len());
    for (idx, tok) in tokens.iter().enumerate() {
        if idx > 0 {
            out.push_str(DIRECTIVE_JOINER);
        }
        out.push(BYTE_QUOTE as char);
        out.push_str(tok);
        out.push(BYTE_QUOTE as char);
    }
    Ok((out, false))
}

/// Normalizes and validates a path rule or exclusion pattern (must begin with `/` and contain safe printable ASCII without whitespace).
///
/// # Arguments
///
/// - `&str` - Raw configured path pattern.
///
/// # Returns
///
/// - `Result<Box<str>, ClearSiteDataError>` - Normalized path without trailing slash (except `"/"`).
pub(crate) fn normalize_path_pattern(pattern: &str) -> Result<Box<str>, ClearSiteDataError> {
    let bytes: &[u8] = pattern.as_bytes();
    if bytes.is_empty() || bytes[0] != BYTE_SLASH || !is_safe_ascii_bytes(bytes, false) {
        return Err(ClearSiteDataError::InvalidPathRule(pattern.to_owned()));
    }
    let trimmed: &str = pattern.trim_end_matches(BYTE_SLASH as char);
    if trimmed.is_empty() {
        Ok(ROOT_PATH.into())
    } else {
        Ok(trimmed.into())
    }
}

/// Checks whether normalized `path` matches a normalized segment-bounded `prefix`.
///
/// # Arguments
///
/// - `&str` - Normalized request path.
/// - `&str` - Normalized prefix pattern without trailing slash (except `"/"`).
///
/// # Returns
///
/// - `bool` - `true` when `prefix == "/"` or `path` equals `prefix` or starts with `prefix + "/"`.
#[inline(always)]
pub(crate) fn matches_segment_prefix(path: &str, prefix: &str) -> bool {
    if prefix == ROOT_PATH {
        return true;
    }
    let path_bytes: &[u8] = path.as_bytes();
    let prefix_bytes: &[u8] = prefix.as_bytes();
    if path_bytes.len() < prefix_bytes.len() || !path_bytes.starts_with(prefix_bytes) {
        return false;
    }
    path_bytes.len() == prefix_bytes.len() || path_bytes[prefix_bytes.len()] == BYTE_SLASH
}

/// Computes a 0..256 prefilter bit index from a normalized `/`-anchored path (`len >= 2`).
///
/// Uses a 2-byte mix of `(bytes[1], bytes[2])` when `min_len >= 3` to avoid single-letter collisions (e.g. `/api` vs `/auth`), or `bytes[1]` when any prefix has length 2.
///
/// # Arguments
///
/// - `&[u8]` - Normalized `/`-anchored path bytes with length `>= min_len`.
/// - `usize` - Minimum length across non-root prefixes (`>= 2`).
///
/// # Returns
///
/// - `usize` - Bit index in `0..256`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
fn prefix_filter_bit(bytes: &[u8], min_len: usize) -> usize {
    if min_len >= 3 {
        (usize::from(bytes[1])
            .wrapping_mul(31)
            .wrapping_add(usize::from(bytes[2])))
            & 0xFF
    } else {
        usize::from(bytes[1])
    }
}

/// Builds a 256-bit prefilter mask, minimum prefix length, and root-prefix flag over normalized `/`-anchored prefixes.
///
/// # Arguments
///
/// - `I` - Iterator yielding normalized prefix strings.
///
/// # Returns
///
/// - `SecondBytePrefixFilter` - `(mask, min_prefix_len, has_root_prefix)`.
pub(crate) fn build_second_byte_prefix_filter<'a, I>(prefixes: I) -> SecondBytePrefixFilter
where
    I: IntoIterator<Item = &'a str>,
{
    let mut collected: Vec<&'a [u8]> = Vec::new();
    let mut min_len: usize = usize::MAX;
    let mut has_root: bool = false;
    for prefix in prefixes {
        let bytes: &[u8] = prefix.as_bytes();
        if bytes.len() <= 1 {
            has_root = true;
            continue;
        }
        if bytes.len() < min_len {
            min_len = bytes.len();
        }
        collected.push(bytes);
    }
    let mut mask: [u64; 4] = [0u64; 4];
    for bytes in collected {
        let b: usize = prefix_filter_bit(bytes, min_len);
        mask[b >> 6] |= 1u64 << (b & 63);
    }
    (mask, min_len, has_root)
}

/// Builds a 256-bit exact-path prefilter mask, min/max non-root lengths, and root flag.
///
/// # Arguments
///
/// - `I` - Iterator yielding normalized exact path strings.
///
/// # Returns
///
/// - `ExactPathFilter` - `(mask, min_len, max_len, has_root)`.
pub(crate) fn build_exact_path_filter<'a, I>(paths: I) -> ExactPathFilter
where
    I: IntoIterator<Item = &'a str>,
{
    let mut collected: Vec<&'a [u8]> = Vec::new();
    let mut min_len: usize = usize::MAX;
    let mut max_len: usize = 0;
    let mut has_root: bool = false;
    for path in paths {
        let bytes: &[u8] = path.as_bytes();
        if bytes.len() <= 1 {
            has_root = true;
            continue;
        }
        if bytes.len() < min_len {
            min_len = bytes.len();
        }
        if bytes.len() > max_len {
            max_len = bytes.len();
        }
        collected.push(bytes);
    }
    let mut mask: [u64; 4] = [0u64; 4];
    for bytes in collected {
        let b: usize = prefix_filter_bit(bytes, min_len);
        mask[b >> 6] |= 1u64 << (b & 63);
    }
    (mask, min_len, max_len, has_root)
}

/// Checks in O(1) whether `lookup` can match any exact path guarded by a 256-bit prefilter.
///
/// # Arguments
///
/// - `&[u64; 4]` - 256-bit prefilter mask.
/// - `usize` - Minimum length across non-root exact paths.
/// - `usize` - Maximum length across non-root exact paths.
/// - `bool` - Whether root `"/"` is present.
/// - `&str` - Normalized request path.
///
/// # Returns
///
/// - `bool` - `true` when probing the exact-path table is required.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn matches_exact_path_filter(
    mask: &[u64; 4],
    min_len: usize,
    max_len: usize,
    has_root: bool,
    lookup: &str,
) -> bool {
    let bytes: &[u8] = lookup.as_bytes();
    let len: usize = bytes.len();
    if len <= 1 {
        return has_root;
    }
    if len < min_len || len > max_len {
        return false;
    }
    let b: usize = prefix_filter_bit(bytes, min_len);
    (mask[b >> 6] & (1u64 << (b & 63))) != 0
}

/// Checks in O(1) whether `lookup` can possibly match a prefix table guarded by a 256-bit prefilter.
///
/// # Arguments
///
/// - `&[u64; 4]` - 256-bit mask of valid prefix hash bits.
/// - `usize` - Minimum length across non-root prefixes.
/// - `bool` - Whether a root `"/"` prefix is present.
/// - `&str` - Normalized request path starting with `'/'`.
///
/// # Returns
///
/// - `bool` - `true` when scanning the prefix table is required.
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
    let b: usize = prefix_filter_bit(bytes, min_len);
    (mask[b >> 6] & (1u64 << (b & 63))) != 0
}

/// Returns the last stored value for `name` (compact small-map linear scan or hash fast path with ASCII case-insensitive fallback).
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Request header map.
/// - `&str` - Lowercase target header name.
///
/// # Returns
///
/// - `Option<&'a str>` - Most recent header value if present.
#[inline(always)]
pub(crate) fn request_header_back<'a>(headers: &'a RequestHeaders, name: &str) -> Option<&'a str> {
    if headers.is_empty() {
        return None;
    }
    if headers.capacity() <= SMALL_MAP_SCAN_LIMIT {
        for (key, values) in headers.iter() {
            if key.len() == name.len() && key.eq_ignore_ascii_case(name) {
                return values.back().map(String::as_str);
            }
        }
        return None;
    }
    if let Some(values) = headers.get(name) {
        return values.back().map(String::as_str);
    }
    for (key, values) in headers {
        if key.len() == name.len() && key.eq_ignore_ascii_case(name) {
            return values.back().map(String::as_str);
        }
    }
    None
}

/// Removes optional surrounding double quotes from an RFC 7239 parameter value.
///
/// # Arguments
///
/// - `&str` - Trimmed parameter value.
///
/// # Returns
///
/// - `&str` - Unquoted value slice.
#[inline(always)]
fn unquote_param(val: &str) -> &str {
    let bytes: &[u8] = val.as_bytes();
    if bytes.len() >= 2 && bytes[0] == BYTE_QUOTE && bytes[bytes.len() - 1] == BYTE_QUOTE {
        &val[1..val.len() - 1]
    } else {
        val
    }
}

/// Checks whether a `Host` header value refers to a W3C potentially trustworthy loopback origin (`localhost`, `*.localhost`, `127.0.0.1`, `[::1]`).
///
/// # Arguments
///
/// - `&str` - Raw `Host` header value (with optional `:port`).
///
/// # Returns
///
/// - `bool` - `true` when the hostname is a loopback origin.
#[inline]
pub(crate) fn is_localhost_host(host: &str) -> bool {
    let trimmed: &str = host.trim_ascii();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed == HOST_IPV6_LOOPBACK_BARE {
        return true;
    }
    let bytes: &[u8] = trimmed.as_bytes();
    let bare: &str = if bytes[0] == BYTE_LBRACKET {
        match find_byte_simd(bytes, BYTE_RBRACKET) {
            Some(end) => &trimmed[..=end],
            None => return false,
        }
    } else {
        match find_byte_simd(bytes, BYTE_COLON) {
            Some(colon) => &trimmed[..colon],
            None => trimmed,
        }
    };
    if bare.eq_ignore_ascii_case(HOST_LOCALHOST)
        || bare == HOST_IPV4_LOOPBACK
        || bare == HOST_IPV6_LOOPBACK
    {
        return true;
    }
    let suffix_len: usize = HOST_DOT_LOCALHOST.len();
    bare.len() > suffix_len
        && bare[bare.len() - suffix_len..].eq_ignore_ascii_case(HOST_DOT_LOCALHOST)
}

/// Checks whether an RFC 7239 `Forwarded` header value advertises `proto=https` on its first hop.
///
/// # Arguments
///
/// - `&str` - Raw `Forwarded` header value.
///
/// # Returns
///
/// - `bool` - `true` when the first hop specifies `proto=https`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
fn forwarded_is_https(forwarded: &str) -> bool {
    let first_hop: &str = match find_byte_simd(forwarded.as_bytes(), BYTE_COMMA) {
        Some(pos) => &forwarded[..pos],
        None => forwarded,
    };
    let mut rest: &[u8] = first_hop.as_bytes();
    loop {
        let (part, next): (&[u8], &[u8]) = match find_byte_simd(rest, BYTE_SEMICOLON) {
            Some(pos) => (&rest[..pos], &rest[pos + 1..]),
            None => (rest, &[]),
        };
        let trimmed: &[u8] = part.trim_ascii();
        if trimmed.len() >= FORWARDED_PROTO_PREFIX.len()
            && trimmed[..FORWARDED_PROTO_PREFIX.len()]
                .eq_ignore_ascii_case(FORWARDED_PROTO_PREFIX.as_bytes())
        {
            let val_bytes: &[u8] = &trimmed[FORWARDED_PROTO_PREFIX.len()..];
            // SAFETY: `first_hop` is valid UTF-8 and was split only on ASCII bytes.
            let val_str: &str = unsafe { from_utf8_unchecked(val_bytes) };
            if unquote_param(val_str).eq_ignore_ascii_case(SCHEME_HTTPS) {
                return true;
            }
        }
        if next.is_empty() {
            return false;
        }
        rest = next;
    }
}

/// Detects whether `request` arrived over a W3C §3.1 secure context (HTTPS/TLS/HTTP3, optional trusted proxy headers, or optional localhost loopback).
///
/// # Arguments
///
/// - `&Request` - Incoming HTTP request.
/// - `bool` - Whether reverse-proxy scheme headers are trusted.
/// - `bool` - Whether `localhost` / loopback origins are treated as secure.
///
/// # Returns
///
/// - `bool` - `true` when the request satisfies the secure-context requirement.
#[inline]
pub(crate) fn is_request_secure_context(
    request: &Request,
    trust_forwarded_proto: bool,
    allow_localhost_http: bool,
) -> bool {
    if request.get_version().is_http3() || request.get_upgrade_type().is_tls() {
        return true;
    }
    let headers: &RequestHeaders = request.get_headers();
    if headers.is_empty() {
        return false;
    }
    for (key, vals) in headers.iter() {
        match key.len() {
            17 if trust_forwarded_proto && key.eq_ignore_ascii_case(HEADER_X_FORWARDED_PROTO) => {
                if let Some(val) = vals.back().map(String::as_str) {
                    let first: &str = match find_byte_simd(val.as_bytes(), BYTE_COMMA) {
                        Some(pos) => &val[..pos],
                        None => val,
                    };
                    if first.trim_ascii().eq_ignore_ascii_case(SCHEME_HTTPS) {
                        return true;
                    }
                }
            }
            12 if trust_forwarded_proto && key.eq_ignore_ascii_case(HEADER_X_URL_SCHEME) => {
                if let Some(val) = vals.back().map(String::as_str)
                    && val.trim_ascii().eq_ignore_ascii_case(SCHEME_HTTPS)
                {
                    return true;
                }
            }
            15 if trust_forwarded_proto && key.eq_ignore_ascii_case(HEADER_FRONT_END_HTTPS) => {
                if let Some(val) = vals.back().map(String::as_str)
                    && val.trim_ascii().eq_ignore_ascii_case(VALUE_ON)
                {
                    return true;
                }
            }
            9 if trust_forwarded_proto && key.eq_ignore_ascii_case(HEADER_FORWARDED) => {
                if let Some(val) = vals.back().map(String::as_str)
                    && forwarded_is_https(val)
                {
                    return true;
                }
            }
            4 if allow_localhost_http && key.eq_ignore_ascii_case(HEADER_HOST) => {
                if let Some(val) = vals.back().map(String::as_str)
                    && is_localhost_host(val)
                {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

/// Finds both the matched rule decision and dynamic header attribute in a single pass on compact maps.
///
/// # Arguments
///
/// - `&'a HashMap<String, ArcAnySendSync>` - Context attribute map.
///
/// # Returns
///
/// - `ClearAttrPair<'a>` - Borrowed `(matched_decision, dynamic_header)` attribute pair.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_clear_attrs_pair<'a>(
    attrs: &'a HashMap<String, ArcAnySendSync>,
) -> ClearAttrPair<'a> {
    if attrs.capacity() <= SMALL_MAP_SCAN_LIMIT {
        let mut matched_ref: Option<&'a MatchedClearDecision> = None;
        let mut dynamic_ref: Option<&'a String> = None;
        for (key, slot) in attrs.iter() {
            let klen: usize = key.len();
            if klen == ATTR_MATCHED_MAP_KEY.len() && key.as_str() == ATTR_MATCHED_MAP_KEY {
                matched_ref = slot.downcast_ref::<MatchedClearDecision>();
            } else if klen == ATTR_DYNAMIC_MAP_KEY.len() && key.as_str() == ATTR_DYNAMIC_MAP_KEY {
                dynamic_ref = slot.downcast_ref::<String>();
            }
        }
        return (matched_ref, dynamic_ref);
    }
    let matched_ref: Option<&'a MatchedClearDecision> = attrs
        .get(ATTR_MATCHED_MAP_KEY)
        .and_then(|slot: &ArcAnySendSync| slot.downcast_ref::<MatchedClearDecision>());
    let dynamic_ref: Option<&'a String> = attrs
        .get(ATTR_DYNAMIC_MAP_KEY)
        .and_then(|slot: &ArcAnySendSync| slot.downcast_ref::<String>());
    (matched_ref, dynamic_ref)
}

/// Stores a pre-allocated [`MatchedClearDecision`] slot reference in `ctx`, skipping atomic refcount traffic when unchanged.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `&ArcAnySendSync` - Pre-allocated shared decision slot handle reference.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn put_matched_decision_ref(ctx: &mut Context, slot_arc: &ArcAnySendSync) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let existing_slot: Option<&mut ArcAnySendSync> = if attrs.is_empty() {
        None
    } else if attrs.capacity() <= SMALL_MAP_SCAN_LIMIT {
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| k.as_str() == ATTR_MATCHED_MAP_KEY)
            .map(|(_, slot): (&String, &mut ArcAnySendSync)| slot)
    } else {
        attrs.get_mut(ATTR_MATCHED_MAP_KEY)
    };
    if let Some(slot) = existing_slot {
        if !Arc::ptr_eq(slot, slot_arc) {
            *slot = Arc::clone(slot_arc);
        }
        return;
    }
    let _: Option<ArcAnySendSync> =
        attrs.insert(ATTR_MATCHED_MAP_KEY.to_owned(), Arc::clone(slot_arc));
}

/// Stores a pre-allocated [`MatchedClearDecision`] slot handle in `ctx`, reusing the keep-alive map entry in place.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `ArcAnySendSync` - Pre-allocated shared decision slot handle.
#[cfg(test)]
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn put_matched_decision_arc(ctx: &mut Context, slot_arc: ArcAnySendSync) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let existing_slot: Option<&mut ArcAnySendSync> = if attrs.is_empty() {
        None
    } else if attrs.capacity() <= SMALL_MAP_SCAN_LIMIT {
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| k.as_str() == ATTR_MATCHED_MAP_KEY)
            .map(|(_, slot): (&String, &mut ArcAnySendSync)| slot)
    } else {
        attrs.get_mut(ATTR_MATCHED_MAP_KEY)
    };
    if let Some(slot) = existing_slot {
        *slot = slot_arc;
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(ATTR_MATCHED_MAP_KEY.to_owned(), slot_arc);
}

/// Borrows any existing `Clear-Site-Data` response header value without allocating.
///
/// # Arguments
///
/// - `&ResponseHeaders` - Outgoing response header map.
///
/// # Returns
///
/// - `Option<&str>` - Borrowed existing response `Clear-Site-Data` value, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn existing_clear_site_data_header_ref(
    response_headers: &ResponseHeaders,
) -> Option<&str> {
    if response_headers.is_empty() {
        return None;
    }
    for (key, values) in response_headers.iter() {
        if key.len() == HEADER_CLEAR_SITE_DATA.len()
            && (key.as_str() == HEADER_CLEAR_SITE_DATA
                || key.eq_ignore_ascii_case(HEADER_CLEAR_SITE_DATA))
        {
            return values.back().map(String::as_str);
        }
    }
    None
}

/// Sets `Clear-Site-Data` on `response`, fast-pathing empty headers and reusing existing slots in place without SipHash on compact maps.
///
/// # Arguments
///
/// - `&mut Response` - Outgoing HTTP response.
/// - `&str` - Canonical `Clear-Site-Data` value to emit.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_clear_site_data_header_in_place(response: &mut Response, value: &str) {
    let headers: &mut ResponseHeaders = response.get_mut_headers();
    if headers.is_empty() {
        let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
        deque.push_back(value.to_owned());
        let _: Option<VecDeque<String>> = headers.insert(HEADER_CLEAR_SITE_DATA.to_owned(), deque);
        return;
    }
    let existing: Option<&mut VecDeque<String>> = if headers.capacity() <= SMALL_MAP_SCAN_LIMIT {
        headers
            .iter_mut()
            .find(|(k, _): &(&String, &mut VecDeque<String>)| k.as_str() == HEADER_CLEAR_SITE_DATA)
            .map(|(_, v): (&String, &mut VecDeque<String>)| v)
    } else {
        headers.get_mut(HEADER_CLEAR_SITE_DATA)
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
    let _: &mut Response = response.set_header(HEADER_CLEAR_SITE_DATA, value);
}

/// Merges two W3C `Clear-Site-Data` header values into a deduplicated canonical string using a 512-byte stack fast path.
///
/// Collapses immediately to `"*"` if either input contains `"*"`.
///
/// # Arguments
///
/// - `&str` - Existing `Clear-Site-Data` response header value.
/// - `&str` - Incoming `Clear-Site-Data` header value to merge.
///
/// # Returns
///
/// - `(String, bool)` - `(merged_header, is_wildcard)`.
pub(crate) fn merge_clear_site_data_headers(existing: &str, incoming: &str) -> (String, bool) {
    if existing.trim_ascii() == HEADER_VALUE_WILDCARD
        || incoming.trim_ascii() == HEADER_VALUE_WILDCARD
    {
        return (HEADER_VALUE_WILDCARD.to_owned(), true);
    }
    let mut seen: [&str; MAX_MERGED_DIRECTIVES] = [""; MAX_MERGED_DIRECTIVES];
    let mut seen_len: usize = 0;
    let mut overflow: Vec<&str> = Vec::new();
    let mut total_bytes: usize = 0;
    for source in [existing, incoming] {
        let mut rest: &[u8] = source.as_bytes();
        loop {
            let (part, next): (&[u8], &[u8]) = match find_byte_simd(rest, BYTE_COMMA) {
                Some(pos) => (&rest[..pos], &rest[pos + 1..]),
                None => (rest, &[]),
            };
            let item: &[u8] = part.trim_ascii();
            if !item.is_empty() {
                if item == HEADER_VALUE_WILDCARD.as_bytes() {
                    return (HEADER_VALUE_WILDCARD.to_owned(), true);
                }
                // SAFETY: `source` is valid UTF-8 and was split/trimmed only on ASCII bytes.
                let item_str: &str = unsafe { from_utf8_unchecked(item) };
                let dup_stack: bool = seen[..seen_len].contains(&item_str);
                let dup_over: bool = !dup_stack && overflow.contains(&item_str);
                if !dup_stack && !dup_over {
                    if total_bytes > 0 {
                        total_bytes += DIRECTIVE_JOINER.len();
                    }
                    total_bytes += item_str.len();
                    if seen_len < MAX_MERGED_DIRECTIVES {
                        seen[seen_len] = item_str;
                        seen_len += 1;
                    } else {
                        overflow.push(item_str);
                    }
                }
            }
            if next.is_empty() {
                break;
            }
            rest = next;
        }
    }
    if total_bytes <= STACK_MERGE_CAP {
        let mut stack: [MaybeUninit<u8>; STACK_MERGE_CAP] =
            [const { MaybeUninit::uninit() }; STACK_MERGE_CAP];
        let base: *mut u8 = stack.as_mut_ptr().cast::<u8>();
        let mut offset: usize = 0;
        let joiner_bytes: &[u8] = DIRECTIVE_JOINER.as_bytes();
        // SAFETY: `total_bytes <= STACK_MERGE_CAP` equals the exact sum of every fragment and joiner written below.
        let rendered: &str = unsafe {
            for (idx, item) in seen[..seen_len].iter().enumerate() {
                if idx > 0 {
                    ptr::copy_nonoverlapping(
                        joiner_bytes.as_ptr(),
                        base.add(offset),
                        joiner_bytes.len(),
                    );
                    offset += joiner_bytes.len();
                }
                ptr::copy_nonoverlapping(item.as_ptr(), base.add(offset), item.len());
                offset += item.len();
            }
            for item in &overflow {
                ptr::copy_nonoverlapping(
                    joiner_bytes.as_ptr(),
                    base.add(offset),
                    joiner_bytes.len(),
                );
                offset += joiner_bytes.len();
                ptr::copy_nonoverlapping(item.as_ptr(), base.add(offset), item.len());
                offset += item.len();
            }
            from_utf8_unchecked(slice::from_raw_parts(base, offset))
        };
        return (rendered.to_owned(), false);
    }
    let mut out: String = String::with_capacity(total_bytes);
    for (idx, item) in seen[..seen_len].iter().enumerate() {
        if idx > 0 {
            out.push_str(DIRECTIVE_JOINER);
        }
        out.push_str(item);
    }
    for item in &overflow {
        out.push_str(DIRECTIVE_JOINER);
        out.push_str(item);
    }
    (out, false)
}
