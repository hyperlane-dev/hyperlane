use super::*;

/// Scans `bytes` for non-printable ASCII bytes (`< 0x20` or `>= 0x7F`) using overlapping-tail 16-byte NEON/SSE2
/// SIMD (or 8-byte SWAR fallback).
///
/// # Arguments
///
/// - `&[u8]` - Candidate RFC 8941 string or cache-name byte slice.
///
/// # Returns
///
/// - `bool` - `true` when any byte outside printable ASCII `0x20..=0x7E` is present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn has_non_printable_ascii(bytes: &[u8]) -> bool {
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
                    let low: uint8x16_t = vcltq_u8(chunk, vspace);
                    let high: uint8x16_t = vcltq_u8(vdel, chunk);
                    let eq_del: uint8x16_t = vceqq_u8(chunk, vdel);
                    let bad: uint8x16_t = vorrq_u8(low, vorrq_u8(high, eq_del));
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
            .any(|&b: &u8| !(ASCII_SPACE_BYTE..=ASCII_TILDE_BYTE).contains(&b))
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
                let vdel: __m128i = _mm_set1_epi8(ASCII_DEL_BYTE as i8);
                let vzero: __m128i = _mm_setzero_si128();
                loop {
                    let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                    let lt_space: __m128i = _mm_cmpeq_epi8(_mm_subs_epu8(chunk, vlow_max), vzero);
                    let is_del: __m128i = _mm_cmpeq_epi8(chunk, vdel);
                    if _mm_movemask_epi8(chunk) != 0
                        || _mm_movemask_epi8(_mm_or_si128(lt_space, is_del)) != 0
                    {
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
            .any(|&b: &u8| !(ASCII_SPACE_BYTE..=ASCII_TILDE_BYTE).contains(&b))
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let (chunks, tail): (&[[u8; 8]], &[u8]) = bytes.as_chunks::<8>();
        for &block in chunks {
            let word: u64 = u64::from_le_bytes(block);
            let hi: u64 = word & SWAR_HI_BITS;
            let low: u64 = word.wrapping_sub(SWAR_SPACE_BOUND) & !word & SWAR_HI_BITS;
            let del_xored: u64 = word ^ SWAR_DEL_MASK;
            let del: u64 = del_xored.wrapping_sub(SWAR_LO_ONES) & !del_xored & SWAR_HI_BITS;
            let mask: u64 = hi | low;
            if (mask | del) != 0 {
                return true;
            }
        }
        tail.iter()
            .any(|&b: &u8| !(ASCII_SPACE_BYTE..=ASCII_TILDE_BYTE).contains(&b))
    }
}

/// Scans `bytes` for ASCII control/whitespace bytes (`<= 0x20` or `>= 0x7F`) using overlapping-tail 16-byte
/// NEON/SSE2 SIMD (or 8-byte SWAR fallback).
///
/// # Arguments
///
/// - `&[u8]` - Candidate path prefix byte slice.
///
/// # Returns
///
/// - `bool` - `true` when any control, whitespace, or non-ASCII byte is present.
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
                let vspace_plus: uint8x16_t = vdupq_n_u8(ASCII_SPACE_BYTE + 1);
                let vdel: uint8x16_t = vdupq_n_u8(ASCII_DEL_BYTE);
                loop {
                    let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                    let low: uint8x16_t = vcltq_u8(chunk, vspace_plus);
                    let high: uint8x16_t = vcltq_u8(vdel, chunk);
                    let eq_del: uint8x16_t = vceqq_u8(chunk, vdel);
                    let bad: uint8x16_t = vorrq_u8(low, vorrq_u8(high, eq_del));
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
            .any(|&b: &u8| b <= ASCII_SPACE_BYTE || b >= ASCII_DEL_BYTE)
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
                let vdel: __m128i = _mm_set1_epi8(ASCII_DEL_BYTE as i8);
                let vzero: __m128i = _mm_setzero_si128();
                loop {
                    let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                    let le_space: __m128i = _mm_cmpeq_epi8(_mm_subs_epu8(chunk, vspace), vzero);
                    let is_del: __m128i = _mm_cmpeq_epi8(chunk, vdel);
                    if _mm_movemask_epi8(chunk) != 0
                        || _mm_movemask_epi8(_mm_or_si128(le_space, is_del)) != 0
                    {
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
            .any(|&b: &u8| b <= ASCII_SPACE_BYTE || b >= ASCII_DEL_BYTE)
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let (chunks, tail): (&[[u8; 8]], &[u8]) = bytes.as_chunks::<8>();
        for &block in chunks {
            let word: u64 = u64::from_le_bytes(block);
            let hi: u64 = word & SWAR_HI_BITS;
            let low: u64 = word.wrapping_sub(SWAR_LOW_BOUND) & !word & SWAR_HI_BITS;
            let del_xored: u64 = word ^ SWAR_DEL_MASK;
            let del: u64 = del_xored.wrapping_sub(SWAR_LO_ONES) & !del_xored & SWAR_HI_BITS;
            let mask: u64 = hi | low;
            if (mask | del) != 0 {
                return true;
            }
        }
        tail.iter()
            .any(|&b: &u8| b <= ASCII_SPACE_BYTE || b >= ASCII_DEL_BYTE)
    }
}

/// Scans printable ASCII `bytes` for RFC 8941 string characters requiring escaping (`"` or `\`)
/// using overlapping-tail 16-byte NEON/SSE2 SIMD (or 8-byte SWAR fallback).
///
/// # Arguments
///
/// - `&[u8]` - Validated printable ASCII byte slice.
///
/// # Returns
///
/// - `bool` - `true` when any `"` or `\` byte is present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn needs_sf_string_escape(bytes: &[u8]) -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        let len: usize = bytes.len();
        if len >= 16 {
            let mut idx: usize = 0;
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
            unsafe {
                let vquote: uint8x16_t = vdupq_n_u8(ASCII_QUOTE_BYTE);
                let vslash: uint8x16_t = vdupq_n_u8(ASCII_BACKSLASH_BYTE);
                loop {
                    let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                    let hit: uint8x16_t =
                        vorrq_u8(vceqq_u8(chunk, vquote), vceqq_u8(chunk, vslash));
                    if vmaxvq_u8(hit) != 0 {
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
            .any(|&b: &u8| b == ASCII_QUOTE_BYTE || b == ASCII_BACKSLASH_BYTE)
    }
    #[cfg(target_arch = "x86_64")]
    {
        let len: usize = bytes.len();
        if len >= 16 {
            let mut idx: usize = 0;
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
            unsafe {
                let vquote: __m128i = _mm_set1_epi8(ASCII_QUOTE_BYTE as i8);
                let vslash: __m128i = _mm_set1_epi8(ASCII_BACKSLASH_BYTE as i8);
                loop {
                    let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                    let hit: __m128i =
                        _mm_or_si128(_mm_cmpeq_epi8(chunk, vquote), _mm_cmpeq_epi8(chunk, vslash));
                    if _mm_movemask_epi8(hit) != 0 {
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
            .any(|&b: &u8| b == ASCII_QUOTE_BYTE || b == ASCII_BACKSLASH_BYTE)
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let (chunks, tail): (&[[u8; 8]], &[u8]) = bytes.as_chunks::<8>();
        for &block in chunks {
            let word: u64 = u64::from_le_bytes(block);
            let qx: u64 = word ^ SWAR_QUOTE_MASK;
            let sx: u64 = word ^ SWAR_BACKSLASH_MASK;
            let qhit: u64 = qx.wrapping_sub(SWAR_LO_ONES) & !qx & SWAR_HI_BITS;
            let shit: u64 = sx.wrapping_sub(SWAR_LO_ONES) & !sx & SWAR_HI_BITS;
            if (qhit | shit) != 0 {
                return true;
            }
        }
        tail.iter()
            .any(|&b: &u8| b == ASCII_QUOTE_BYTE || b == ASCII_BACKSLASH_BYTE)
    }
}

/// Reports whether `value` is a valid RFC 8941 §3.3.4 Structured Fields Token using exact 6-instruction NEON `vqtbl1q_u8` LUT or `SF_TOKEN_TABLE`.
///
/// Must start with an ASCII letter or `*`, and every subsequent byte must belong to `SF_TOKEN_TABLE`.
///
/// # Arguments
///
/// - `&str` - Candidate RFC 8941 token string.
///
/// # Returns
///
/// - `bool` - `true` when `value` can be emitted as an unquoted RFC 8941 token.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn is_valid_sf_token(value: &str) -> bool {
    let bytes: &[u8] = value.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    if !first.is_ascii_alphabetic() && first != b'*' {
        return false;
    }
    let tail: &[u8] = &bytes[1..];
    #[cfg(target_arch = "aarch64")]
    if tail.len() >= 16 {
        let len: usize = tail.len();
        let ptr: *const u8 = tail.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let lo_lut: uint8x16_t = vld1q_u8(NEON_SF_TOKEN_LO_LUT.as_ptr());
            let hi_lut: uint8x16_t = vld1q_u8(NEON_SF_TOKEN_HI_LUT.as_ptr());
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
    tail.iter().all(|&b: &u8| SF_TOKEN_TABLE[b as usize])
}

/// Validates and encodes a cache identifier as an RFC 8941 token or quoted string.
///
/// # Arguments
///
/// - `&str` - Raw configured cache name.
/// - `bool` - When `true`, forces RFC 8941 quoted-string encoding even for valid tokens.
///
/// # Returns
///
/// - `Result<String, CacheStatusConfigError>` - Encoded RFC 8941 cache identifier.
pub(crate) fn compile_cache_name(
    raw: &str,
    force_quote: bool,
) -> Result<String, CacheStatusConfigError> {
    let trimmed: &str = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_CACHE_NAME_LEN
        || has_non_printable_ascii(trimmed.as_bytes())
    {
        return Err(CacheStatusConfigError::InvalidCacheName);
    }
    if !force_quote && is_valid_sf_token(trimmed) {
        return Ok(trimmed.to_owned());
    }
    let mut out: String = String::with_capacity(trimmed.len() + 4);
    out.push('"');
    append_escaped_sf_string_to_string(trimmed, &mut out);
    out.push('"');
    Ok(out)
}

/// Appends printable ASCII `value` to `out`, escaping `"` and `\` per RFC 8941 §3.3.3.
///
/// # Arguments
///
/// - `&str` - Printable ASCII string slice.
/// - `&mut String` - Destination string buffer.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn append_escaped_sf_string_to_string(value: &str, out: &mut String) {
    if !needs_sf_string_escape(value.as_bytes()) {
        out.push_str(value);
        return;
    }
    for byte in value.bytes() {
        if byte == ASCII_QUOTE_BYTE || byte == ASCII_BACKSLASH_BYTE {
            out.push('\\');
        }
        out.push(byte as char);
    }
}

/// Normalizes and validates a segment-bounded path rule prefix starting with `/`.
///
/// # Arguments
///
/// - `&str` - Raw configured prefix.
///
/// # Returns
///
/// - `Result<String, CacheStatusConfigError>` - Normalized prefix without redundant trailing slashes.
pub(crate) fn normalize_prefix(raw: &str) -> Result<String, CacheStatusConfigError> {
    if raw.is_empty()
        || raw.len() > MAX_PREFIX_LEN
        || !raw.starts_with(SLASH_STR)
        || has_control_or_whitespace_bytes(raw.as_bytes())
    {
        return Err(CacheStatusConfigError::InvalidPrefix);
    }
    let trimmed: &str = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        return Ok(SLASH_STR.to_owned());
    }
    Ok(trimmed.to_owned())
}

/// Reports whether `path` matches `prefix` on a URL segment boundary.
///
/// # Arguments
///
/// - `&str` - Request path.
/// - `&str` - Normalized rule prefix.
///
/// # Returns
///
/// - `bool` - `true` when `path` equals `prefix` or continues with `/` after `prefix`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn matches_segment_prefix(path: &str, prefix: &str) -> bool {
    if prefix == SLASH_STR {
        return path.starts_with(SLASH_STR);
    }
    let Some(rest) = path.strip_prefix(prefix) else {
        return false;
    };
    rest.is_empty() || rest.starts_with(SLASH_STR)
}

/// Computes a 0..256 prefilter bit index for a normalized `/`-anchored path (`len >= min_len`).
///
/// # Arguments
///
/// - `&[u8]` - Normalized path bytes.
/// - `usize` - Minimum non-root prefix length (`>= 2`).
///
/// # Returns
///
/// - `usize` - Bit index in `0..256`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn path_filter_bit(bytes: &[u8], min_len: usize) -> usize {
    if min_len >= 3 {
        (usize::from(bytes[1])
            .wrapping_mul(31)
            .wrapping_add(usize::from(bytes[2])))
            & 0xFF
    } else {
        usize::from(bytes[1])
    }
}

/// Reports whether `status_code` is one of the RFC 9110 heuristically cacheable status codes.
///
/// # Arguments
///
/// - `usize` - HTTP response status code.
///
/// # Returns
///
/// - `bool` - `true` when `status_code` is cacheable by default.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn is_cacheable_status(status_code: usize) -> bool {
    status_code < CACHEABLE_STATUS_LUT.len() && CACHEABLE_STATUS_LUT[status_code]
}

/// Finds an immutable attribute reference for [`CACHE_STATUS_ATTR`], avoiding SipHash on compact maps.
///
/// # Arguments
///
/// - `&'a HashMap<String, ArcAnySendSync>` - Context attribute map.
///
/// # Returns
///
/// - `Option<&'a CacheStatusContext>` - Borrowed context slot, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_cache_status_ref(
    attrs: &HashMap<String, ArcAnySendSync>,
) -> Option<&CacheStatusContext> {
    if attrs.is_empty() {
        return None;
    }
    let slot: &ArcAnySendSync = if attrs.capacity() <= SMALL_MAP_SCAN_LIMIT {
        attrs
            .iter()
            .find(|(k, _): &(&String, &ArcAnySendSync)| k.as_str() == CACHE_STATUS_ATTR_MAP_KEY)
            .map(|(_, v): (&String, &ArcAnySendSync)| v)?
    } else {
        attrs.get(CACHE_STATUS_ATTR_MAP_KEY)?
    };
    slot.downcast_ref::<CacheStatusContext>()
}

/// Mutates or initializes the per-request [`CacheStatusContext`] slot on `ctx` in place, reusing keep-alive `Arc` storage.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `&mut dyn FnMut(&mut CacheStatusContext)` - Callback mutating the reused or newly allocated [`CacheStatusContext`].
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn mutate_cache_status_slot(
    ctx: &mut Context,
    f: &mut dyn FnMut(&mut CacheStatusContext),
) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let existing_slot: Option<&mut ArcAnySendSync> = if attrs.is_empty() {
        None
    } else if attrs.capacity() <= SMALL_MAP_SCAN_LIMIT {
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| k.as_str() == CACHE_STATUS_ATTR_MAP_KEY)
            .map(|(_, slot): (&String, &mut ArcAnySendSync)| slot)
    } else {
        attrs.get_mut(CACHE_STATUS_ATTR_MAP_KEY)
    };
    if let Some(slot) = existing_slot {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<CacheStatusContext>()
        {
            f(existing);
            return;
        }
        let mut next: CacheStatusContext = slot
            .downcast_ref::<CacheStatusContext>()
            .cloned()
            .unwrap_or_default();
        f(&mut next);
        *slot = Arc::new(next);
        return;
    }
    let mut fresh: CacheStatusContext = CacheStatusContext::default();
    f(&mut fresh);
    let _: Option<ArcAnySendSync> =
        attrs.insert(CACHE_STATUS_ATTR_MAP_KEY.to_owned(), Arc::new(fresh));
}

/// Scans `headers` in a single pass for `X-Cache`, `Age`, `Cache-Control`, and upstream `Cache-Status`.
///
/// # Arguments
///
/// - `&ResponseHeaders` - Outgoing response header map.
/// - `bool` - Whether automatic status derivation from `X-Cache`/`Age`/`Cache-Control` is requested.
/// - `bool` - Whether upstream `Cache-Status` preservation is requested.
///
/// # Returns
///
/// - `(Option<CacheStatusContext>, bool)` - Derived status context (if any) and whether a non-empty upstream `Cache-Status` exists.
#[cfg(test)]
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn inspect_response_headers_single_pass(
    headers: &ResponseHeaders,
    want_derive: bool,
    want_upstream: bool,
) -> (Option<CacheStatusContext>, bool) {
    if headers.is_empty() || (!want_derive && !want_upstream) {
        return (None, false);
    }
    let mut x_cache_raw: Option<&str> = None;
    let mut age_raw: Option<&str> = None;
    let mut cc_raw: Option<&str> = None;
    let mut has_upstream: bool = false;
    for (name, vals) in headers.iter() {
        let Some(first) = vals.front().map(String::as_str) else {
            continue;
        };
        match name.len() {
            3 if want_derive && age_raw.is_none() && name.eq_ignore_ascii_case(AGE_HEADER) => {
                age_raw = Some(first);
            }
            7 if want_derive
                && x_cache_raw.is_none()
                && name.eq_ignore_ascii_case(X_CACHE_HEADER) =>
            {
                x_cache_raw = Some(first);
            }
            12 if want_upstream
                && !has_upstream
                && name.eq_ignore_ascii_case(CACHE_STATUS_HEADER) =>
            {
                if !first.trim().is_empty() {
                    has_upstream = true;
                }
            }
            13 if want_derive
                && cc_raw.is_none()
                && name.eq_ignore_ascii_case(CACHE_CONTROL_HEADER) =>
            {
                cc_raw = Some(first);
            }
            _ => {}
        }
    }
    if !want_derive {
        return (None, has_upstream);
    }
    let derived: Option<CacheStatusContext> =
        derive_status_from_extracted(x_cache_raw, age_raw, cc_raw);
    (derived, has_upstream)
}

/// Parses a non-negative ASCII decimal `i64` without `str::parse` overhead.
///
/// # Arguments
///
/// - `&str` - Trimmed ASCII integer string.
///
/// # Returns
///
/// - `Option<i64>` - Parsed non-negative integer, or `None` if invalid or overflowing.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn parse_nonneg_i64_ascii(raw: &str) -> Option<i64> {
    let bytes: &[u8] = raw.trim_ascii().as_bytes();
    if bytes.is_empty() {
        return None;
    }
    let mut acc: i64 = 0;
    for &b in bytes {
        let d: u8 = b.wrapping_sub(b'0');
        if d >= 10 {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add(i64::from(d))?;
    }
    Some(acc)
}

/// Derives a [`CacheStatusContext`] from pre-extracted `X-Cache`, `Age`, and `Cache-Control` slices.
///
/// # Arguments
///
/// - `Option<&str>` - Extracted `X-Cache` header value.
/// - `Option<&str>` - Extracted `Age` header value.
/// - `Option<&str>` - Extracted `Cache-Control` header value.
///
/// # Returns
///
/// - `Option<CacheStatusContext>` - Derived RFC 9211 parameters when recognizable headers are present.
pub(crate) fn derive_status_from_extracted(
    x_cache_raw: Option<&str>,
    age_raw: Option<&str>,
    cc_raw: Option<&str>,
) -> Option<CacheStatusContext> {
    let age_secs: Option<i64> = age_raw.and_then(parse_nonneg_i64_ascii);
    let (cc_max_age, cc_no_store): (Option<i64>, bool) = cc_raw
        .map(parse_cache_control_hints)
        .unwrap_or((None, false));
    if let Some(x_cache) = x_cache_raw {
        let token: &str = x_cache.split_whitespace().next().unwrap_or(x_cache).trim();
        if token.eq_ignore_ascii_case(X_CACHE_HIT) {
            let mut derived: CacheStatusContext = CacheStatusContext::hit();
            if let Some(max_age) = cc_max_age {
                let age: i64 = age_secs.unwrap_or(0);
                derived.set_ttl(Some(max_age.saturating_sub(age)));
            }
            return Some(derived);
        }
        if token.eq_ignore_ascii_case(X_CACHE_MISS) {
            let mut derived: CacheStatusContext =
                CacheStatusContext::forward(CacheForwardReason::Miss);
            if !cc_no_store && cc_max_age.is_some_and(|secs: i64| secs > 0) {
                derived.set_stored(true);
            }
            return Some(derived);
        }
        if token.eq_ignore_ascii_case(X_CACHE_BYPASS) {
            return Some(CacheStatusContext::forward(CacheForwardReason::Bypass));
        }
        if token.eq_ignore_ascii_case(X_CACHE_STALE)
            || token.eq_ignore_ascii_case(X_CACHE_EXPIRED)
            || token.eq_ignore_ascii_case(X_CACHE_REVALIDATED)
        {
            return Some(CacheStatusContext::forward(CacheForwardReason::Stale));
        }
    }
    if let Some(age) = age_secs
        && age > 0
    {
        let mut derived: CacheStatusContext = CacheStatusContext::hit();
        if let Some(max_age) = cc_max_age {
            derived.set_ttl(Some(max_age.saturating_sub(age)));
        }
        return Some(derived);
    }
    if cc_no_store {
        return Some(CacheStatusContext::forward(CacheForwardReason::Bypass));
    }
    None
}

/// Validates an optional `key`, `detail`, and `fwd_status` inside a [`CacheStatusContext`].
///
/// # Arguments
///
/// - `&CacheStatusContext` - Candidate status context to validate.
///
/// # Returns
///
/// - `Result<(), CacheStatusConfigError>` - `Ok(())` when all fields conform to RFC 9211 limits.
pub(crate) fn validate_status_context(
    status: &CacheStatusContext,
) -> Result<(), CacheStatusConfigError> {
    if let Some(code) = status.try_get_fwd_status()
        && !(MIN_HTTP_STATUS_CODE..=MAX_HTTP_STATUS_CODE).contains(&code)
    {
        return Err(CacheStatusConfigError::InvalidForwardStatus);
    }
    if let Some(key) = status.try_get_key()
        && (key.len() > MAX_PARAM_STR_LEN || has_non_printable_ascii(key.as_bytes()))
    {
        return Err(CacheStatusConfigError::InvalidKey);
    }
    if let Some(detail) = status.try_get_detail()
        && (detail.len() > MAX_PARAM_STR_LEN || has_non_printable_ascii(detail.as_bytes()))
    {
        return Err(CacheStatusConfigError::InvalidDetail);
    }
    Ok(())
}

/// Formats an unsigned `u16` decimal integer into `out` using a 2-digit pair LUT without heap allocation.
///
/// # Arguments
///
/// - `u16` - Integer value to format.
/// - `&mut StackCacheStatusBuf` - Destination stack serializer.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn push_u16_decimal(mut val: u16, out: &mut StackCacheStatusBuf) {
    let mut digits: [u8; 5] = [0; 5];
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

/// Formats a signed `i64` decimal integer into `out` using a 2-digit pair LUT without heap allocation.
///
/// # Arguments
///
/// - `i64` - Signed TTL value in seconds.
/// - `&mut StackCacheStatusBuf` - Destination stack serializer.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn push_i64_decimal(val: i64, out: &mut StackCacheStatusBuf) {
    let mut mag: u64 = val.unsigned_abs();
    if val < 0 {
        out.push_byte(b'-');
    }
    let mut digits: [u8; 20] = [0; 20];
    let mut pos: usize = digits.len();
    while mag >= 100 {
        let pair: usize = ((mag % 100) as usize) * 2;
        mag /= 100;
        pos -= 2;
        digits[pos] = DEC_PAIR_LUT[pair];
        digits[pos + 1] = DEC_PAIR_LUT[pair + 1];
    }
    if mag >= 10 {
        let pair: usize = (mag as usize) * 2;
        pos -= 2;
        digits[pos] = DEC_PAIR_LUT[pair];
        digits[pos + 1] = DEC_PAIR_LUT[pair + 1];
    } else {
        pos -= 1;
        digits[pos] = b'0' + (mag as u8);
    }
    // SAFETY: `digits[pos..]` contains exclusively ASCII digits `'0'..='9'`.
    let text: &str = unsafe { from_utf8_unchecked(&digits[pos..]) };
    out.push_str(text);
}

/// Serializes one RFC 9211 `Cache-Status` member into `out`, sanitizing runtime `key`/`detail`.
///
/// # Arguments
///
/// - `&str` - Pre-encoded RFC 8941 cache identifier (token or quoted string).
/// - `&CacheStatusContext` - Parameters to serialize.
/// - `&mut StackCacheStatusBuf` - Destination stack serializer.
pub(crate) fn serialize_cache_status_entry(
    formatted_name: &str,
    status: &CacheStatusContext,
    out: &mut StackCacheStatusBuf,
) {
    out.push_str(formatted_name);
    if status.get_hit() {
        out.push_str(PARAM_HIT);
    }
    if let Some(reason) = status.try_get_fwd() {
        out.push_str(PARAM_FWD_PREFIX);
        out.push_str(reason.as_str());
        if let Some(code) = status.try_get_fwd_status()
            && (MIN_HTTP_STATUS_CODE..=MAX_HTTP_STATUS_CODE).contains(&code)
        {
            out.push_str(PARAM_FWD_STATUS_PREFIX);
            push_u16_decimal(code, out);
        }
    }
    if let Some(ttl) = status.try_get_ttl() {
        out.push_str(PARAM_TTL_PREFIX);
        push_i64_decimal(ttl, out);
    }
    if status.get_stored() {
        out.push_str(PARAM_STORED);
    }
    if status.get_collapsed() {
        out.push_str(PARAM_COLLAPSED);
    }
    if let Some(key) = status.try_get_key()
        && key.len() <= MAX_PARAM_STR_LEN
        && !has_non_printable_ascii(key.as_bytes())
    {
        out.push_str(PARAM_KEY_PREFIX);
        out.push_escaped_sf_string(key);
        out.push_byte(ASCII_QUOTE_BYTE);
    }
    if let Some(detail) = status.try_get_detail()
        && detail.len() <= MAX_PARAM_STR_LEN
        && !has_non_printable_ascii(detail.as_bytes())
    {
        out.push_str(PARAM_DETAIL_PREFIX);
        out.push_escaped_sf_string(detail);
        out.push_byte(ASCII_QUOTE_BYTE);
    }
}

/// Parses a `Cache-Control` header value for `(s_maxage_or_max_age, has_no_store)`.
///
/// # Arguments
///
/// - `&str` - Raw `Cache-Control` response header value.
///
/// # Returns
///
/// - `(Option<i64>, bool)` - Effective freshness max-age in seconds (preferring `s-maxage`) and `no-store` flag.
pub(crate) fn parse_cache_control_hints(value: &str) -> (Option<i64>, bool) {
    let mut s_maxage: Option<i64> = None;
    let mut max_age: Option<i64> = None;
    let mut no_store: bool = false;
    for raw_part in value.split(',') {
        let part: &str = raw_part.trim();
        if part.eq_ignore_ascii_case(CC_NO_STORE) {
            no_store = true;
        } else if part.len() > CC_S_MAXAGE_PREFIX.len()
            && part[..CC_S_MAXAGE_PREFIX.len()].eq_ignore_ascii_case(CC_S_MAXAGE_PREFIX)
        {
            if let Some(secs) = parse_nonneg_i64_ascii(&part[CC_S_MAXAGE_PREFIX.len()..]) {
                s_maxage = Some(secs);
            }
        } else if part.len() > CC_MAXAGE_PREFIX.len()
            && part[..CC_MAXAGE_PREFIX.len()].eq_ignore_ascii_case(CC_MAXAGE_PREFIX)
            && let Some(secs) = parse_nonneg_i64_ascii(&part[CC_MAXAGE_PREFIX.len()..])
        {
            max_age = Some(secs);
        }
    }
    (s_maxage.or(max_age), no_store)
}

/// Replaces or inserts a single lowercase response header value in place, reusing existing storage without SipHash on compact maps.
///
/// # Arguments
///
/// - `&mut Response` - Outgoing HTTP response.
/// - `&str` - Lowercase ASCII header name.
/// - `&str` - Serialized header value.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_response_header_single(response: &mut Response, name: &str, value: &str) {
    let headers: &mut ResponseHeaders = response.get_mut_headers();
    if headers.is_empty() {
        let mut list: VecDeque<String> = VecDeque::with_capacity(1);
        list.push_back(value.to_owned());
        let _: Option<VecDeque<String>> = headers.insert(name.to_owned(), list);
        return;
    }
    if headers.capacity() <= SMALL_MAP_SCAN_LIMIT {
        let mut ci_key: Option<String> = None;
        for (key, vals) in headers.iter_mut() {
            if key.as_str() == name {
                if let Some(first) = vals.front_mut() {
                    if first.as_str() != value {
                        first.clear();
                        first.push_str(value);
                    }
                    vals.truncate(1);
                    return;
                }
                vals.push_back(value.to_owned());
                return;
            }
            if ci_key.is_none() && key.len() == name.len() && key.eq_ignore_ascii_case(name) {
                ci_key = Some(key.clone());
            }
        }
        if let Some(old_key) = ci_key {
            let _: Option<VecDeque<String>> = headers.remove(&old_key);
        }
        let mut list: VecDeque<String> = VecDeque::with_capacity(1);
        list.push_back(value.to_owned());
        let _: Option<VecDeque<String>> = headers.insert(name.to_owned(), list);
        return;
    }
    if let Some(vals) = headers.get_mut(name) {
        if let Some(first) = vals.front_mut() {
            if first.as_str() != value {
                first.clear();
                first.push_str(value);
            }
            vals.truncate(1);
            return;
        }
        vals.push_back(value.to_owned());
        return;
    }
    let mut existing_key: Option<String> = None;
    for key in headers.keys() {
        if key.len() == name.len() && key.eq_ignore_ascii_case(name) {
            existing_key = Some(key.clone());
            break;
        }
    }
    if let Some(old_key) = existing_key {
        let _: Option<VecDeque<String>> = headers.remove(&old_key);
    }
    let mut list: VecDeque<String> = VecDeque::with_capacity(1);
    list.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = headers.insert(name.to_owned(), list);
}

/// Reads and concatenates any existing upstream `Cache-Status` header values into `out`.
///
/// # Arguments
///
/// - `&ResponseHeaders` - Outgoing response headers.
/// - `&mut StackCacheStatusBuf` - Destination stack serializer.
///
/// # Returns
///
/// - `bool` - `true` when at least one non-empty upstream `Cache-Status` value was written.
pub(crate) fn write_upstream_cache_status(
    headers: &ResponseHeaders,
    out: &mut StackCacheStatusBuf,
) -> bool {
    let mut wrote_any: bool = false;
    for (name, vals) in headers.iter() {
        if !name.eq_ignore_ascii_case(CACHE_STATUS_HEADER) {
            continue;
        }
        for val in vals {
            let trimmed: &str = val.trim();
            if trimmed.is_empty() {
                continue;
            }
            if wrote_any {
                out.push_str(LIST_MEMBER_SEP);
            }
            out.push_str(trimmed);
            wrote_any = true;
        }
    }
    wrote_any
}

/// Returns the calling thread's telemetry stripe index in `0..TELEMETRY_STRIPE_COUNT`.
///
/// # Returns
///
/// - `usize` - Thread-local stripe index.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn current_telemetry_stripe() -> usize {
    TELEMETRY_STRIPE_INDEX.with(|&idx: &usize| idx)
}
