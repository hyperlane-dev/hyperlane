use super::*;

/// Scans `bytes` for ASCII control characters (`<= 0x20`, including `\r`, `\n`, `\0`, `\t`, and space)
/// or `DEL` (`0x7F`) using overlapping-tail 16-byte NEON/SSE2 SIMD (or 8-byte SWAR fallback).
///
/// # Arguments
///
/// - `&[u8]` - Candidate prefix, capability token, or surrogate key byte slice.
///
/// # Returns
///
/// - `bool` - `true` when any control or whitespace byte is present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn has_control_or_whitespace_bytes(bytes: &[u8]) -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        let len: usize = bytes.len();
        if len >= 16 {
            let mut idx: usize = 0;
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
            unsafe {
                let vspace: uint8x16_t = vdupq_n_u8(ASCII_SPACE_BYTE);
                let vdel: uint8x16_t = vdupq_n_u8(ASCII_DEL_BYTE);
                loop {
                    let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                    let bad: uint8x16_t = vorrq_u8(vcleq_u8(chunk, vspace), vceqq_u8(chunk, vdel));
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
        bytes
            .iter()
            .any(|&b: &u8| b <= ASCII_SPACE_BYTE || b == ASCII_DEL_BYTE)
    }
    #[cfg(target_arch = "x86_64")]
    {
        let len: usize = bytes.len();
        if len >= 16 {
            let mut idx: usize = 0;
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
            unsafe {
                let vspace: __m128i = _mm_set1_epi8(ASCII_SPACE_BYTE as i8);
                let vzero: __m128i = _mm_setzero_si128();
                let vdel: __m128i = _mm_set1_epi8(ASCII_DEL_BYTE as i8);
                loop {
                    let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                    let le_space: __m128i = _mm_cmpeq_epi8(_mm_subs_epu8(chunk, vspace), vzero);
                    let is_del: __m128i = _mm_cmpeq_epi8(chunk, vdel);
                    if _mm_movemask_epi8(_mm_or_si128(le_space, is_del)) != 0 {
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
        bytes
            .iter()
            .any(|&b: &u8| b <= ASCII_SPACE_BYTE || b == ASCII_DEL_BYTE)
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let (chunks, tail): (&[[u8; 8]], &[u8]) = bytes.as_chunks::<8>();
        for &block in chunks {
            let word: u64 = u64::from_le_bytes(block);
            let low: u64 = word.wrapping_sub(SWAR_LOW_BOUND) & !word & SWAR_HI_BITS;
            let del_xored: u64 = word ^ SWAR_DEL_MASK;
            let del: u64 = del_xored.wrapping_sub(SWAR_LO_ONES) & !del_xored & SWAR_HI_BITS;
            if (low | del) != 0 {
                return true;
            }
        }
        tail.iter()
            .any(|&b: &u8| b <= ASCII_SPACE_BYTE || b == ASCII_DEL_BYTE)
    }
}

/// Scans `bytes` for ASCII control characters strictly below space (`< 0x20`) or `DEL` (`0x7F`) using overlapping-tail 16-byte NEON/SSE2 SIMD.
///
/// # Arguments
///
/// - `&[u8]` - Candidate header value byte slice where ASCII spaces are allowed.
///
/// # Returns
///
/// - `bool` - `true` when any control byte is present.
#[inline(always)]
pub(crate) fn has_control_bytes(bytes: &[u8]) -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        let len: usize = bytes.len();
        if len >= 16 {
            let mut idx: usize = 0;
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
            unsafe {
                let vspace: uint8x16_t = vdupq_n_u8(ASCII_SPACE_BYTE);
                let vdel: uint8x16_t = vdupq_n_u8(ASCII_DEL_BYTE);
                loop {
                    let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                    let bad: uint8x16_t = vorrq_u8(vcltq_u8(chunk, vspace), vceqq_u8(chunk, vdel));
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
        bytes
            .iter()
            .any(|&b: &u8| b < ASCII_SPACE_BYTE || b == ASCII_DEL_BYTE)
    }
    #[cfg(target_arch = "x86_64")]
    {
        let len: usize = bytes.len();
        if len >= 16 {
            let mut idx: usize = 0;
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
            unsafe {
                let vlow_max: __m128i = _mm_set1_epi8((ASCII_SPACE_BYTE - 1) as i8);
                let vzero: __m128i = _mm_setzero_si128();
                let vdel: __m128i = _mm_set1_epi8(ASCII_DEL_BYTE as i8);
                loop {
                    let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                    let lt_space: __m128i = _mm_cmpeq_epi8(_mm_subs_epu8(chunk, vlow_max), vzero);
                    let is_del: __m128i = _mm_cmpeq_epi8(chunk, vdel);
                    if _mm_movemask_epi8(_mm_or_si128(lt_space, is_del)) != 0 {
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
        bytes
            .iter()
            .any(|&b: &u8| b < ASCII_SPACE_BYTE || b == ASCII_DEL_BYTE)
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        bytes
            .iter()
            .any(|&b: &u8| b < ASCII_SPACE_BYTE || b == ASCII_DEL_BYTE)
    }
}

/// Validates a single `Surrogate-Key` or `Cache-Tag` token in a single overlapping-tail SIMD pass.
///
/// Rejects empty, oversized, non-ASCII, control, whitespace, comma, quote, and backslash bytes.
///
/// # Arguments
///
/// - `&str` - Candidate invalidation tag.
///
/// # Returns
///
/// - `bool` - `true` when the tag is safe for `Surrogate-Key` and `Cache-Tag` headers.
#[inline(always)]
pub(crate) fn is_valid_surrogate_key(key: &str) -> bool {
    let bytes: &[u8] = key.as_bytes();
    let len: usize = bytes.len();
    if len == 0 || len > MAX_SURROGATE_KEY_LEN {
        return false;
    }
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let mut idx: usize = 0;
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let vspace: uint8x16_t = vdupq_n_u8(ASCII_SPACE_BYTE);
            let vdel: uint8x16_t = vdupq_n_u8(ASCII_DEL_BYTE);
            let vcomma: uint8x16_t = vdupq_n_u8(ASCII_COMMA_BYTE);
            let vquote: uint8x16_t = vdupq_n_u8(ASCII_QUOTE_BYTE);
            let vbs: uint8x16_t = vdupq_n_u8(ASCII_BACKSLASH_BYTE);
            loop {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let bad_range: uint8x16_t =
                    vorrq_u8(vcleq_u8(chunk, vspace), vcgeq_u8(chunk, vdel));
                let bad_punct: uint8x16_t = vorrq_u8(
                    vceqq_u8(chunk, vcomma),
                    vorrq_u8(vceqq_u8(chunk, vquote), vceqq_u8(chunk, vbs)),
                );
                if vmaxvq_u8(vorrq_u8(bad_range, bad_punct)) != 0 {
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
        let mut idx: usize = 0;
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let vspace: __m128i = _mm_set1_epi8(ASCII_SPACE_BYTE as i8);
            let vzero: __m128i = _mm_setzero_si128();
            let vdel: __m128i = _mm_set1_epi8(ASCII_DEL_BYTE as i8);
            let vcomma: __m128i = _mm_set1_epi8(ASCII_COMMA_BYTE as i8);
            let vquote: __m128i = _mm_set1_epi8(ASCII_QUOTE_BYTE as i8);
            let vbs: __m128i = _mm_set1_epi8(ASCII_BACKSLASH_BYTE as i8);
            loop {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let le_space: __m128i = _mm_cmpeq_epi8(_mm_subs_epu8(chunk, vspace), vzero);
                let is_del: __m128i = _mm_cmpeq_epi8(chunk, vdel);
                let bad_punct: __m128i = _mm_or_si128(
                    _mm_cmpeq_epi8(chunk, vcomma),
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, vquote), _mm_cmpeq_epi8(chunk, vbs)),
                );
                if _mm_movemask_epi8(chunk) != 0
                    || _mm_movemask_epi8(_mm_or_si128(_mm_or_si128(le_space, is_del), bad_punct))
                        != 0
                {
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
    !bytes.iter().any(|&b: &u8| {
        b <= ASCII_SPACE_BYTE
            || b >= ASCII_DEL_BYTE
            || b == ASCII_COMMA_BYTE
            || b == ASCII_QUOTE_BYTE
            || b == ASCII_BACKSLASH_BYTE
    })
}

/// Validates a single W3C capability token (for example `Surrogate/1.0` or `ESI/1.0`) in a single overlapping-tail SIMD pass.
///
/// # Arguments
///
/// - `&str` - Candidate capability token.
///
/// # Returns
///
/// - `bool` - `true` when the token is safe inside quoted `Surrogate-Control` / `Surrogate-Capability` values.
#[inline(always)]
pub(crate) fn is_valid_capability_token(token: &str) -> bool {
    let bytes: &[u8] = token.as_bytes();
    let len: usize = bytes.len();
    if len == 0 || len > MAX_CAPABILITY_TOKEN_LEN {
        return false;
    }
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let mut idx: usize = 0;
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let vspace: uint8x16_t = vdupq_n_u8(ASCII_SPACE_BYTE);
            let vdel: uint8x16_t = vdupq_n_u8(ASCII_DEL_BYTE);
            let vquote: uint8x16_t = vdupq_n_u8(ASCII_QUOTE_BYTE);
            let vbs: uint8x16_t = vdupq_n_u8(ASCII_BACKSLASH_BYTE);
            loop {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let bad_range: uint8x16_t =
                    vorrq_u8(vcleq_u8(chunk, vspace), vcgeq_u8(chunk, vdel));
                let bad_punct: uint8x16_t = vorrq_u8(vceqq_u8(chunk, vquote), vceqq_u8(chunk, vbs));
                if vmaxvq_u8(vorrq_u8(bad_range, bad_punct)) != 0 {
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
        let mut idx: usize = 0;
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let vspace: __m128i = _mm_set1_epi8(ASCII_SPACE_BYTE as i8);
            let vzero: __m128i = _mm_setzero_si128();
            let vdel: __m128i = _mm_set1_epi8(ASCII_DEL_BYTE as i8);
            let vquote: __m128i = _mm_set1_epi8(ASCII_QUOTE_BYTE as i8);
            let vbs: __m128i = _mm_set1_epi8(ASCII_BACKSLASH_BYTE as i8);
            loop {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let le_space: __m128i = _mm_cmpeq_epi8(_mm_subs_epu8(chunk, vspace), vzero);
                let is_del: __m128i = _mm_cmpeq_epi8(chunk, vdel);
                let bad_punct: __m128i =
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, vquote), _mm_cmpeq_epi8(chunk, vbs));
                if _mm_movemask_epi8(chunk) != 0
                    || _mm_movemask_epi8(_mm_or_si128(_mm_or_si128(le_space, is_del), bad_punct))
                        != 0
                {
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
    !bytes.iter().any(|&b: &u8| {
        b <= ASCII_SPACE_BYTE
            || b >= ASCII_DEL_BYTE
            || b == ASCII_QUOTE_BYTE
            || b == ASCII_BACKSLASH_BYTE
    })
}

/// Normalizes and validates a segment-bounded path rule prefix starting with `/`.
///
/// # Arguments
///
/// - `&str` - Raw configured prefix.
///
/// # Returns
///
/// - `Result<String, SurrogateConfigError>` - Normalized prefix without redundant trailing slashes.
pub(crate) fn normalize_prefix(raw: &str) -> Result<String, SurrogateConfigError> {
    if raw.is_empty()
        || raw.len() > MAX_PREFIX_LEN
        || !raw.starts_with(SLASH_STR)
        || has_control_or_whitespace_bytes(raw.as_bytes())
    {
        return Err(SurrogateConfigError::InvalidPrefix);
    }
    let trimmed: &str = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        return Ok(SLASH_STR.to_owned());
    }
    Ok(trimmed.to_owned())
}

/// Validates and trims an explicit `CDN-Cache-Control` or browser `Cache-Control` header value.
///
/// # Arguments
///
/// - `&str` - Raw configured header value.
///
/// # Returns
///
/// - `Result<String, SurrogateConfigError>` - Validated header value free of control bytes.
pub(crate) fn validate_header_value(raw: &str) -> Result<String, SurrogateConfigError> {
    let trimmed: &str = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_HEADER_VALUE_LEN
        || has_control_bytes(trimmed.as_bytes())
    {
        return Err(SurrogateConfigError::InvalidHeaderValue);
    }
    Ok(trimmed.to_owned())
}

/// Sanitizes and deduplicates a list of `Surrogate-Key` / `Cache-Tag` tokens preserving wire order.
///
/// Switches from linear scanning to an `XxHash3_64` set once input length exceeds [`DEDUP_SET_THRESHOLD`].
///
/// # Arguments
///
/// - `&[String]` - Raw configured invalidation keys.
///
/// # Returns
///
/// - `Result<Vec<String>, SurrogateConfigError>` - Validated, deduplicated keys bounded by [`MAX_SURROGATE_KEYS_HEADER_LEN`].
pub(crate) fn sanitize_and_dedup_keys(
    keys: &[String],
) -> Result<Vec<String>, SurrogateConfigError> {
    let mut deduped: Vec<String> = Vec::with_capacity(keys.len());
    if keys.len() > DEDUP_SET_THRESHOLD {
        let mut total_bytes: usize = 0;
        let mut seen: HashSetXxHash3_64<String> = HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
        for raw in keys {
            let trimmed: &str = raw.trim();
            if !is_valid_surrogate_key(trimmed) {
                return Err(SurrogateConfigError::InvalidSurrogateKey);
            }
            if seen.insert(trimmed.to_owned()) {
                let extra: usize = if deduped.is_empty() {
                    trimmed.len()
                } else {
                    trimmed.len() + 1
                };
                total_bytes += extra;
                if total_bytes > MAX_SURROGATE_KEYS_HEADER_LEN {
                    return Err(SurrogateConfigError::InvalidSurrogateKey);
                }
                deduped.push(trimmed.to_owned());
            }
        }
    } else {
        for raw in keys {
            let trimmed: &str = raw.trim();
            if !is_valid_surrogate_key(trimmed) {
                return Err(SurrogateConfigError::InvalidSurrogateKey);
            }
            if !deduped.iter().any(|existing: &String| existing == trimmed) {
                deduped.push(trimmed.to_owned());
            }
        }
    }
    Ok(deduped)
}

/// Joins sanitized keys into a space-separated `Surrogate-Key` header value and optional comma-separated `Cache-Tag` value.
///
/// # Arguments
///
/// - `&[String]` - Validated deduplicated keys.
/// - `bool` - Whether to also compile a comma-separated `Cache-Tag` value.
///
/// # Returns
///
/// - `(Option<String>, Option<String>)` - `(surrogate_key, cache_tag)` header values.
pub(crate) fn join_surrogate_key_headers(
    keys: &[String],
    emit_cache_tag: bool,
) -> (Option<String>, Option<String>) {
    if keys.is_empty() {
        return (None, None);
    }
    let total_len: usize = keys.iter().map(String::len).sum::<usize>() + keys.len() - 1;
    let mut space_joined: String = String::with_capacity(total_len);
    for (idx, key) in keys.iter().enumerate() {
        if idx > 0 {
            space_joined.push(' ');
        }
        space_joined.push_str(key);
    }
    let cache_tag: Option<String> = if emit_cache_tag {
        let mut comma_joined: String = String::with_capacity(total_len);
        for (idx, key) in keys.iter().enumerate() {
            if idx > 0 {
                comma_joined.push(',');
            }
            comma_joined.push_str(key);
        }
        Some(comma_joined)
    } else {
        None
    };
    (Some(space_joined), cache_tag)
}

/// Merges handler-supplied dynamic keys with static rule keys, sanitizing and deduplicating in wire order.
///
/// Invalid dynamic keys and entries exceeding [`MAX_SURROGATE_KEYS_HEADER_LEN`] are ignored without failing the response.
///
/// # Arguments
///
/// - `&[String]` - Precompiled static keys for the matched rule.
/// - `&[String]` - Handler-injected dynamic keys from request attributes.
/// - `bool` - Whether to also build a comma-separated `Cache-Tag` value.
///
/// # Returns
///
/// - `(Option<String>, Option<String>)` - Merged `(surrogate_key, cache_tag)` values.
#[cold]
#[inline(never)]
pub(crate) fn merge_dynamic_keys(
    static_keys: &[String],
    dynamic_keys: &[String],
    emit_cache_tag: bool,
) -> (Option<String>, Option<String>) {
    let mut merged: Vec<String> = static_keys.to_vec();
    let mut total_bytes: usize = if merged.is_empty() {
        0
    } else {
        merged.iter().map(String::len).sum::<usize>() + merged.len() - 1
    };
    for raw in dynamic_keys {
        let trimmed: &str = raw.trim();
        if !is_valid_surrogate_key(trimmed) {
            continue;
        }
        if merged.iter().any(|existing: &String| existing == trimmed) {
            continue;
        }
        let extra: usize = if merged.is_empty() {
            trimmed.len()
        } else {
            trimmed.len() + 1
        };
        if total_bytes + extra > MAX_SURROGATE_KEYS_HEADER_LEN {
            break;
        }
        total_bytes += extra;
        merged.push(trimmed.to_owned());
    }
    join_surrogate_key_headers(&merged, emit_cache_tag)
}

/// Appends an unsigned `u64` in ASCII decimal onto `out` using a 2-digit pair LUT without `format!`.
///
/// # Arguments
///
/// - `u64` - Unsigned integer to append.
/// - `&mut String` - Destination string buffer.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
fn push_u64_decimal(mut val: u64, out: &mut String) {
    let mut digits: [u8; 20] = [0; 20];
    let mut pos: usize = digits.len();
    while val >= 100 {
        let pair: usize = ((val % 100) as usize) * 2;
        val /= 100;
        pos -= 2;
        digits[pos] = DEC_PAIR_LUT[pair];
        digits[pos + 1] = DEC_PAIR_LUT[pair + 1];
    }
    if val >= 10 {
        let pair: usize = (val as usize) * 2;
        pos -= 2;
        digits[pos] = DEC_PAIR_LUT[pair];
        digits[pos + 1] = DEC_PAIR_LUT[pair + 1];
    } else {
        pos -= 1;
        digits[pos] = b'0' + (val as u8);
    }
    // SAFETY: `digits[pos..]` contains exclusively ASCII digits `'0'..='9'`.
    let text: &str = unsafe { from_utf8_unchecked(&digits[pos..]) };
    out.push_str(text);
}

/// Compiles a [`SurrogatePolicy`] into a precompiled frozen `Surrogate-Control` header value.
///
/// # Arguments
///
/// - `&SurrogatePolicy` - Declarative surrogate policy directives.
///
/// # Returns
///
/// - `Result<Option<String>, SurrogateConfigError>` - Frozen header string, or `None` when no directives are set.
pub(crate) fn compile_surrogate_control(
    policy: &SurrogatePolicy,
) -> Result<Option<String>, SurrogateConfigError> {
    let mut out: String = String::with_capacity(64);
    if policy.get_no_store() {
        out.push_str(DIR_NO_STORE);
    } else if let Some(max_age) = policy.get_max_age_secs() {
        out.push_str(DIR_MAX_AGE_PREFIX);
        push_u64_decimal(max_age, &mut out);
    }
    if policy.get_no_store_remote() {
        if !out.is_empty() {
            out.push_str(DIRECTIVE_SEP);
        }
        out.push_str(DIR_NO_STORE_REMOTE);
    }
    if let Some(swr) = policy.get_stale_while_revalidate_secs() {
        if !out.is_empty() {
            out.push_str(DIRECTIVE_SEP);
        }
        out.push_str(DIR_SWR_PREFIX);
        push_u64_decimal(swr, &mut out);
    }
    if let Some(sie) = policy.get_stale_if_error_secs() {
        if !out.is_empty() {
            out.push_str(DIRECTIVE_SEP);
        }
        out.push_str(DIR_SIE_PREFIX);
        push_u64_decimal(sie, &mut out);
    }
    let content_caps: &Vec<String> = policy.get_content_capabilities();
    if !content_caps.is_empty() {
        let mut unique_caps: Vec<&str> = Vec::with_capacity(content_caps.len());
        for raw in content_caps {
            let trimmed: &str = raw.trim();
            if !is_valid_capability_token(trimmed) {
                return Err(SurrogateConfigError::InvalidCapabilityToken);
            }
            if !unique_caps.contains(&trimmed) {
                unique_caps.push(trimmed);
            }
        }
        if !out.is_empty() {
            out.push_str(DIRECTIVE_SEP);
        }
        out.push_str(DIR_CONTENT_PREFIX);
        for (idx, cap) in unique_caps.iter().enumerate() {
            if idx > 0 {
                out.push(' ');
            }
            out.push_str(cap);
        }
        out.push('"');
    }
    if out.is_empty() {
        return Ok(None);
    }
    Ok(Some(out))
}

/// Checks whether `path` matches `prefix` on an exact path-segment boundary.
///
/// # Arguments
///
/// - `&str` - Incoming request path.
/// - `&str` - Normalized rule prefix starting with `/`.
///
/// # Returns
///
/// - `bool` - `true` when `path` equals `prefix` or begins with `prefix` followed by `/`.
#[inline(always)]
pub(crate) fn matches_segment_prefix(path: &str, prefix: &str) -> bool {
    if prefix == SLASH_STR {
        return path.starts_with(SLASH_STR);
    }
    let path_bytes: &[u8] = path.as_bytes();
    let prefix_bytes: &[u8] = prefix.as_bytes();
    if path_bytes.len() < prefix_bytes.len() || &path_bytes[..prefix_bytes.len()] != prefix_bytes {
        return false;
    }
    path_bytes.len() == prefix_bytes.len() || path_bytes[prefix_bytes.len()] == b'/'
}

/// Checks whether an HTTP status code is in the default RFC 9110 cacheable status set.
///
/// # Arguments
///
/// - `usize` - Response HTTP status code.
///
/// # Returns
///
/// - `bool` - `true` for `200`, `203`, `204`, `206`, `300`, `301`, `404`, and `410`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn is_cacheable_status(status_code: usize) -> bool {
    status_code < CACHEABLE_STATUS_LUT.len() && CACHEABLE_STATUS_LUT[status_code]
}

/// Borrows the value queue for `lower_name` from `headers` without cloning, avoiding SipHash on small maps.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Incoming request header map.
/// - `&str` - Canonical lowercase header name.
///
/// # Returns
///
/// - `Option<&'a VecDeque<String>>` - Borrowed header values when present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_request_header_values<'a>(
    headers: &'a RequestHeaders,
    lower_name: &str,
) -> Option<&'a VecDeque<String>> {
    if headers.is_empty() {
        return None;
    }
    if headers.capacity() <= SMALL_MAP_SCAN_LIMIT {
        for (key, vals) in headers.iter() {
            if key.as_str() == lower_name {
                return Some(vals);
            }
        }
        return None;
    }
    headers.get(lower_name)
}

/// Finds an immutable attribute reference by preformatted `map_key`, avoiding SipHash on empty or small maps.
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

/// Stores parsed [`SurrogateCapabilities`] in `ctx`, reusing any unique keep-alive `Arc` slot in place.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `SurrogateCapabilities` - Parsed capabilities to attach.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn put_capabilities_slot(ctx: &mut Context, capabilities: SurrogateCapabilities) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let existing_slot: Option<&mut ArcAnySendSync> = if attrs.is_empty() {
        None
    } else if attrs.capacity() <= SMALL_MAP_SCAN_LIMIT {
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| {
                k.as_str() == SURROGATE_CAPABILITIES_ATTR_MAP_KEY
            })
            .map(|(_, slot): (&String, &mut ArcAnySendSync)| slot)
    } else {
        attrs.get_mut(SURROGATE_CAPABILITIES_ATTR_MAP_KEY)
    };
    if let Some(slot) = existing_slot {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<SurrogateCapabilities>()
        {
            *existing = capabilities;
            return;
        }
        *slot = Arc::new(capabilities);
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(
        SURROGATE_CAPABILITIES_ATTR_MAP_KEY.to_owned(),
        Arc::new(capabilities),
    );
}

/// Inserts a pre-validated `(name, value)` header batch directly into `headers` after confirming no key collision.
///
/// # Arguments
///
/// - `&mut ResponseHeaders` - Target outgoing response headers map.
/// - `&[(&str, &str)]` - Pre-validated `(lowercase_name, value)` pairs known to be absent from `headers`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn insert_headers_batch_unchecked_absent(
    headers: &mut ResponseHeaders,
    pairs: &[(&str, &str)],
) {
    headers.reserve(pairs.len());
    for &(name, val) in pairs {
        let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
        deque.push_back(val.to_owned());
        let _: Option<VecDeque<String>> = headers.insert(name.to_owned(), deque);
    }
}

/// Helper determining whether any header key in `headers` could collide with one of the five
/// managed surrogate/cache headers (`surrogate-control`, `surrogate-key`, `cache-tag`,
/// `cdn-cache-control`, `cache-control`) by length and ASCII case-insensitive match.
///
/// # Arguments
///
/// - `&ResponseHeaders` - Outgoing response headers map.
///
/// # Returns
///
/// - `bool` - `true` when at least one managed header key is already present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn has_any_managed_surrogate_header(headers: &ResponseHeaders) -> bool {
    for name in headers.keys() {
        let len: usize = name.len();
        if len == 9 && name.eq_ignore_ascii_case(CACHE_TAG_HEADER) {
            return true;
        }
        if len == 13
            && (name.eq_ignore_ascii_case(SURROGATE_KEY_HEADER)
                || name.eq_ignore_ascii_case(CACHE_CONTROL_HEADER))
        {
            return true;
        }
        if len == 17
            && (name.eq_ignore_ascii_case(SURROGATE_CONTROL_HEADER)
                || name.eq_ignore_ascii_case(CDN_CACHE_CONTROL_HEADER))
        {
            return true;
        }
    }
    false
}

/// Checks whether `headers` already contains a header matching `target` (ASCII case-insensitive).
///
/// # Arguments
///
/// - `&ResponseHeaders` - Outgoing response header map.
/// - `&str` - Canonical lowercase header name.
///
/// # Returns
///
/// - `bool` - `true` when any key matches `target` case-insensitively with at least one value.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn has_response_header_ci(headers: &ResponseHeaders, target: &str) -> bool {
    if headers.is_empty() {
        return false;
    }
    let target_len: usize = target.len();
    headers
        .iter()
        .any(|(name, vals): (&String, &VecDeque<String>)| {
            name.len() == target_len && name.eq_ignore_ascii_case(target) && !vals.is_empty()
        })
}

/// Sets a single response header in place, reusing existing storage without SipHash on compact maps and removing case-insensitive duplicates cleanly.
///
/// # Arguments
///
/// - `&mut Response` - Outgoing HTTP response.
/// - `&str` - Canonical lowercase header name.
/// - `&str` - Validated header value.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_response_header_single(response: &mut Response, name: &str, value: &str) {
    let headers: &mut ResponseHeaders = response.get_mut_headers();
    let target_len: usize = name.len();
    let mut exact_updated: bool = false;
    let mut has_ci_dup: bool = false;
    for (key, vals) in headers.iter_mut() {
        if key.len() != target_len {
            continue;
        }
        if key.as_str() == name {
            if let Some(first) = vals.front_mut() {
                if first.as_str() != value {
                    first.clear();
                    first.push_str(value);
                }
                vals.truncate(1);
            } else {
                vals.push_back(value.to_owned());
            }
            exact_updated = true;
        } else if key.eq_ignore_ascii_case(name) {
            has_ci_dup = true;
        }
    }
    if has_ci_dup {
        headers.retain(|k: &String, _: &mut VecDeque<String>| {
            !(k.len() == target_len && k.as_str() != name && k.eq_ignore_ascii_case(name))
        });
    }
    if !exact_updated {
        let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
        deque.push_back(value.to_owned());
        let _: Option<VecDeque<String>> = headers.insert(name.to_owned(), deque);
    }
}

/// Reports whether `name` matches one of the four strippable internal surrogate headers.
///
/// # Arguments
///
/// - `&str` - Candidate response header name.
///
/// # Returns
///
/// - `bool` - `true` when `name` is `Surrogate-Control`, `Surrogate-Key`, `CDN-Cache-Control`, or `Cache-Tag` (ASCII case-insensitive).
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
fn is_strippable_surrogate_header(name: &str) -> bool {
    match name.len() {
        9 => name.eq_ignore_ascii_case(CACHE_TAG_HEADER),
        13 => name.eq_ignore_ascii_case(SURROGATE_KEY_HEADER),
        17 => {
            name.eq_ignore_ascii_case(SURROGATE_CONTROL_HEADER)
                || name.eq_ignore_ascii_case(CDN_CACHE_CONTROL_HEADER)
        }
        _ => false,
    }
}

/// Strips all internal surrogate response headers (`Surrogate-Control`, `Surrogate-Key`,
/// `CDN-Cache-Control`, `Cache-Tag`) from `response` in a single pass.
///
/// # Arguments
///
/// - `&mut Response` - Outgoing HTTP response.
///
/// # Returns
///
/// - `bool` - `true` when at least one surrogate header was stripped.
#[cold]
#[inline(never)]
pub(crate) fn strip_surrogate_response_headers(response: &mut Response) -> bool {
    let headers: &mut ResponseHeaders = response.get_mut_headers();
    if headers.is_empty() {
        return false;
    }
    let before: usize = headers.len();
    headers.retain(|name: &String, _: &mut VecDeque<String>| !is_strippable_surrogate_header(name));
    headers.len() < before
}

/// Parses one W3C `Surrogate-Capability` member (`device="tok1 tok2"`) into a [`SurrogateCapabilityEntry`].
///
/// # Arguments
///
/// - `&str` - Trimmed comma-separated member string.
///
/// # Returns
///
/// - `Option<SurrogateCapabilityEntry>` - Parsed entry when device and at least one capability token are valid.
fn parse_capability_member(member: &str) -> Option<SurrogateCapabilityEntry> {
    let (raw_device, raw_value): (&str, &str) = member.split_once('=')?;
    let device: &str = raw_device.trim();
    if !is_valid_capability_token(device) {
        return None;
    }
    let value: &str = raw_value.trim();
    let inner: &str = value.strip_prefix('"')?.strip_suffix('"')?;
    let mut tokens: Vec<String> = Vec::new();
    for raw_token in inner.split_ascii_whitespace() {
        if is_valid_capability_token(raw_token) {
            tokens.push(raw_token.to_owned());
        }
    }
    if tokens.is_empty() {
        return None;
    }
    Some(SurrogateCapabilityEntry {
        device: device.to_owned(),
        tokens,
    })
}

/// Parses all incoming `Surrogate-Capability` request header values into [`SurrogateCapabilities`].
///
/// Supports multiple comma-separated device entries per header and multiple header values while
/// bounding total scanned bytes by [`MAX_CAPABILITY_HEADER_LEN`] and entry count by [`MAX_CAPABILITY_ENTRIES`].
///
/// # Arguments
///
/// - `&VecDeque<String>` - Incoming `Surrogate-Capability` request header values.
///
/// # Returns
///
/// - `Option<SurrogateCapabilities>` - Parsed capabilities when at least one valid device entry was found.
pub(crate) fn parse_surrogate_capability_values(
    values: &VecDeque<String>,
) -> Option<SurrogateCapabilities> {
    let mut entries: Vec<SurrogateCapabilityEntry> = Vec::new();
    let mut supports_surrogate_1_0: bool = false;
    let mut supports_esi: bool = false;
    for raw_header in values {
        let bounded: &str = if raw_header.len() > MAX_CAPABILITY_HEADER_LEN {
            &raw_header[..MAX_CAPABILITY_HEADER_LEN]
        } else {
            raw_header.as_str()
        };
        if has_control_bytes(bounded.as_bytes()) {
            continue;
        }
        for member in bounded.split(',') {
            if entries.len() >= MAX_CAPABILITY_ENTRIES {
                break;
            }
            let trimmed: &str = member.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(entry) = parse_capability_member(trimmed) {
                for tok in entry.get_tokens() {
                    if tok.eq_ignore_ascii_case(CAPABILITY_SURROGATE_1_0) {
                        supports_surrogate_1_0 = true;
                    } else if tok.eq_ignore_ascii_case(CAPABILITY_ESI_1_0) {
                        supports_esi = true;
                    }
                }
                entries.push(entry);
            }
        }
        if entries.len() >= MAX_CAPABILITY_ENTRIES {
            break;
        }
    }
    if entries.is_empty() {
        return None;
    }
    Some(SurrogateCapabilities {
        entries,
        supports_surrogate_1_0,
        supports_esi,
    })
}

/// Resolves the current worker thread's telemetry stripe index in `0..TELEMETRY_STRIPE_COUNT`.
///
/// # Returns
///
/// - `usize` - Thread-local stripe slot index.
#[inline(always)]
pub(crate) fn current_stripe_index() -> usize {
    TELEMETRY_STRIPE_INDEX.with(|idx: &usize| *idx)
}
