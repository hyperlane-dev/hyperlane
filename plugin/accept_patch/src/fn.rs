use super::*;

/// Returns the calling thread's cache-line-isolated telemetry stripe index in `0..TELEMETRY_STRIPES`.
///
/// # Returns
///
/// - `usize` - Thread-local stripe index.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn current_telemetry_stripe() -> usize {
    TELEMETRY_STRIPE_INDEX.with(|idx: &usize| *idx)
}

/// Finds the first occurrence of `needle` inside `bytes` using 16-byte NEON/SSE2 SIMD or 8-byte SWAR.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice to scan.
/// - `u8` - Target ASCII delimiter byte.
///
/// # Returns
///
/// - `Option<usize>` - Byte index of the first matching byte, or `None`.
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

/// Validates that `bytes` is a non-empty RFC 9110 `tchar` token using 6-instruction NEON `vqtbl1q_u8` LUTs or [`TCHAR_LUT`].
///
/// # Arguments
///
/// - `&[u8]` - Candidate HTTP token bytes.
///
/// # Returns
///
/// - `bool` - `true` when non-empty and every byte is a valid RFC 9110 `tchar`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn is_valid_tchar_token(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    if len == 0 {
        return false;
    }
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let lo_lut: uint8x16_t = vld1q_u8(NEON_TCHAR_LO_LUT.as_ptr());
            let hi_lut: uint8x16_t = vld1q_u8(NEON_TCHAR_HI_LUT.as_ptr());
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
    bytes.iter().all(|&b: &u8| TCHAR_LUT[usize::from(b)])
}

/// Checks whether `bytes` contains ASCII control bytes (`< 0x20` or `0x7F`) using overlapping-tail 16-byte NEON/SSE2 SIMD.
///
/// # Arguments
///
/// - `&[u8]` - Candidate HTTP header value bytes.
///
/// # Returns
///
/// - `bool` - `true` when any control byte is present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn has_ctl_bytes(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let vspace: uint8x16_t = vdupq_n_u8(BYTE_SPACE);
            let vdel: uint8x16_t = vdupq_n_u8(BYTE_DEL);
            let mut idx: usize = 0;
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
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let vlow_max: __m128i = _mm_set1_epi8((BYTE_SPACE - 1) as i8);
            let vzero: __m128i = _mm_setzero_si128();
            let vdel: __m128i = _mm_set1_epi8(BYTE_DEL as i8);
            let mut idx: usize = 0;
            loop {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let lt_sp: __m128i = _mm_cmpeq_epi8(_mm_subs_epu8(chunk, vlow_max), vzero);
                let is_del: __m128i = _mm_cmpeq_epi8(chunk, vdel);
                if _mm_movemask_epi8(_mm_or_si128(lt_sp, is_del)) != 0 {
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
    let _: usize = len;
    bytes.iter().any(|&b: &u8| b < BYTE_SPACE || b == BYTE_DEL)
}

/// Validates and normalizes an RFC 9110 `type/subtype` media type to lowercase ASCII.
///
/// Rejects parameters (`;`), whitespace, control bytes, missing slash, or invalid token characters.
///
/// # Arguments
///
/// - `&str` - Raw configured media type string.
///
/// # Returns
///
/// - `AcceptPatchResult<Box<str>>` - Lowercase normalized `type/subtype` or [`AcceptPatchError::InvalidMediaType`].
pub(crate) fn normalize_media_type(raw: &str) -> AcceptPatchResult<Box<str>> {
    let trimmed: &str = raw.trim_ascii();
    let bytes: &[u8] = trimmed.as_bytes();
    let Some(slash_pos) = find_byte_simd(bytes, BYTE_SLASH) else {
        return Err(AcceptPatchError::InvalidMediaType(raw.to_owned()));
    };
    let main_type: &[u8] = &bytes[..slash_pos];
    let sub_type: &[u8] = &bytes[slash_pos + 1..];
    if !is_valid_tchar_token(main_type) || !is_valid_tchar_token(sub_type) {
        return Err(AcceptPatchError::InvalidMediaType(raw.to_owned()));
    }
    Ok(trimmed.to_ascii_lowercase().into_boxed_str())
}

/// Validates and normalizes an HTTP method token for the `Allow` header into uppercase ASCII.
///
/// # Arguments
///
/// - `&str` - Raw configured HTTP method string.
///
/// # Returns
///
/// - `AcceptPatchResult<Box<str>>` - Uppercase normalized method token or [`AcceptPatchError::InvalidMethodName`].
pub(crate) fn normalize_method_name(raw: &str) -> AcceptPatchResult<Box<str>> {
    let trimmed: &str = raw.trim_ascii();
    if !is_valid_tchar_token(trimmed.as_bytes()) {
        return Err(AcceptPatchError::InvalidMethodName(raw.to_owned()));
    }
    Ok(trimmed.to_ascii_uppercase().into_boxed_str())
}

/// Validates and normalizes a `/`-anchored path pattern, stripping trailing slashes (preserving `"/"`).
///
/// # Arguments
///
/// - `&str` - Raw configured path or prefix string.
///
/// # Returns
///
/// - `AcceptPatchResult<Box<str>>` - Normalized path or [`AcceptPatchError::InvalidPath`].
pub(crate) fn normalize_path_pattern(raw: &str) -> AcceptPatchResult<Box<str>> {
    let bytes: &[u8] = raw.as_bytes();
    if bytes.is_empty()
        || bytes[0] != BYTE_SLASH
        || has_ctl_bytes(bytes)
        || find_byte_simd(bytes, BYTE_SPACE).is_some()
    {
        return Err(AcceptPatchError::InvalidPath(raw.to_owned()));
    }
    let trimmed: &str = raw.trim_end_matches(BYTE_SLASH as char);
    if trimmed.is_empty() {
        Ok(ROOT_PATH.into())
    } else {
        Ok(trimmed.into())
    }
}

/// Normalizes an incoming request path into a borrowed slice without allocating.
///
/// # Arguments
///
/// - `&'a str` - Raw incoming HTTP request path.
///
/// # Returns
///
/// - `&'a str` - Borrowed normalized path without trailing slashes (preserving `"/"`).
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn normalize_request_path<'a>(path: &'a str) -> &'a str {
    if path.len() <= 1 {
        return path;
    }
    let trimmed: &'a str = path.trim_end_matches(BYTE_SLASH as char);
    if trimmed.is_empty() {
        ROOT_PATH
    } else {
        trimmed
    }
}

/// Extracts the trimmed `type/subtype` media-type essence from a `Content-Type` header using 16-byte SIMD semicolon scanning.
///
/// # Arguments
///
/// - `&'a str` - Raw `Content-Type` header value (e.g. `"application/merge-patch+json; charset=utf-8"`).
///
/// # Returns
///
/// - `&'a str` - Trimmed media-type essence slice without parameters.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn extract_media_type_essence_simd<'a>(raw: &'a str) -> &'a str {
    let head: &'a str = match find_byte_simd(raw.as_bytes(), BYTE_SEMICOLON) {
        Some(pos) => &raw[..pos],
        None => raw,
    };
    head.trim_ascii()
}

/// Computes a 64-bit length bitmask across normalized media types (`bit 63` covers lengths `>= 63`).
///
/// # Arguments
///
/// - `&[Box<str>]` - Compiled lowercase media types.
///
/// # Returns
///
/// - `u64` - Bitmask of present byte lengths.
pub(crate) fn build_media_type_len_mask(allowed: &[Box<str>]) -> u64 {
    let mut mask: u64 = 0;
    for entry in allowed {
        let bit: usize = entry.len().min(63);
        mask |= 1u64 << bit;
    }
    mask
}

/// Checks whether a normalized request `Content-Type` header matches any allowed lowercase media type (case-insensitive)
/// using a 64-bit length prefilter mask to reject length mismatches in a single branch.
///
/// # Arguments
///
/// - `&str` - Raw `Content-Type` header value.
/// - `&[Box<str>]` - Compiled lowercase allowed `type/subtype` slice.
/// - `u64` - Precomputed 64-bit length mask from [`build_media_type_len_mask`].
///
/// # Returns
///
/// - `bool` - `true` when the stripped media-type essence matches an allowed entry.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn content_type_matches_allowed_masked(
    raw_ct: &str,
    allowed: &[Box<str>],
    len_mask: u64,
) -> bool {
    let essence: &str = extract_media_type_essence_simd(raw_ct);
    let essence_len: usize = essence.len();
    let bit: usize = essence_len.min(63);
    if (len_mask & (1u64 << bit)) == 0 {
        return false;
    }
    for entry in allowed {
        if entry.len() == essence_len && essence.eq_ignore_ascii_case(entry.as_ref()) {
            return true;
        }
    }
    false
}

/// Builds a 256-bit exact-path prefilter mask, min/max non-root lengths, and root flag.
///
/// # Arguments
///
/// - `I` - Iterator yielding normalized exact path strings.
///
/// # Returns
///
/// - `ExactFilterMeta` - `(mask, min_len, max_len, has_root)`.
pub(crate) fn build_exact_filter<'a, I>(paths: I) -> ExactFilterMeta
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
pub(crate) fn matches_exact_filter(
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

/// Computes a 0..256 prefilter bit index for a normalized `/`-anchored path (`len >= min_len`).
///
/// # Arguments
///
/// - `&[u8]` - Normalized path bytes.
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

/// Builds a 256-bit prefix prefilter mask, minimum non-root prefix length, and root-prefix flag.
///
/// # Arguments
///
/// - `I` - Iterator yielding normalized prefix strings.
///
/// # Returns
///
/// - `PrefixFilterMeta` - `(mask, min_prefix_len, has_root_prefix)`.
pub(crate) fn build_prefix_filter<'a, I>(prefixes: I) -> PrefixFilterMeta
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

/// Checks in O(1) whether `lookup` can match any prefix guarded by a 256-bit prefilter.
///
/// # Arguments
///
/// - `&[u64; 4]` - 256-bit prefilter mask.
/// - `usize` - Minimum length across non-root prefixes.
/// - `bool` - Whether a root `"/"` prefix is present.
/// - `&str` - Normalized request path.
///
/// # Returns
///
/// - `bool` - `true` when scanning the prefix table is required.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn matches_prefix_filter(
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

/// Reports whether normalized `path` matches a normalized segment-bounded `prefix`.
///
/// # Arguments
///
/// - `&str` - Normalized request path.
/// - `&str` - Normalized prefix without trailing slash (except `"/"`).
///
/// # Returns
///
/// - `bool` - `true` when `prefix == "/"` or `path` equals `prefix` or continues with `'/'`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn matches_segment_prefix(path: &str, prefix: &str) -> bool {
    if prefix == ROOT_PATH {
        return true;
    }
    let path_bytes: &[u8] = path.as_bytes();
    let pref_bytes: &[u8] = prefix.as_bytes();
    if path_bytes.len() < pref_bytes.len() || !path_bytes.starts_with(pref_bytes) {
        return false;
    }
    path_bytes.len() == pref_bytes.len() || path_bytes[pref_bytes.len()] == BYTE_SLASH
}

/// Formats a decimal `usize` into an uninitialized 20-byte stack buffer without heap allocation.
///
/// # Arguments
///
/// - `usize` - Non-negative integer length.
/// - `&mut [MaybeUninit<u8>; USIZE_STACK_CAP]` - Uninitialized stack output buffer.
///
/// # Returns
///
/// - `&[u8]` - Borrowed ASCII decimal byte slice backed by `buf`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn format_usize_stack(
    mut value: usize,
    buf: &mut [MaybeUninit<u8>; USIZE_STACK_CAP],
) -> &[u8] {
    let mut pos: usize = USIZE_STACK_CAP;
    while value >= 100 {
        let pair: usize = (value % 100) * 2;
        value /= 100;
        pos -= 2;
        buf[pos].write(DEC_PAIR_LUT[pair]);
        buf[pos + 1].write(DEC_PAIR_LUT[pair + 1]);
    }
    if value >= 10 {
        let pair: usize = value * 2;
        pos -= 2;
        buf[pos].write(DEC_PAIR_LUT[pair]);
        buf[pos + 1].write(DEC_PAIR_LUT[pair + 1]);
    } else {
        pos -= 1;
        buf[pos].write(BYTE_ZERO + (value as u8));
    }
    // SAFETY: All bytes in `pos..USIZE_STACK_CAP` were initialized with ASCII digits above.
    unsafe { from_raw_parts(buf.as_ptr().add(pos).cast::<u8>(), USIZE_STACK_CAP - pos) }
}

/// Compiles and deduplicates a list of media types into a boxed slice and joined comma-space header value.
///
/// # Arguments
///
/// - `&[String]` - Raw configured media types.
///
/// # Returns
///
/// - `AcceptPatchResult<CompiledMediaTypes>` - Deduplicated lowercase media types and pre-joined header string.
pub(crate) fn compile_media_type_list(
    raw_list: &[String],
) -> AcceptPatchResult<CompiledMediaTypes> {
    let mut unique: Vec<Box<str>> = Vec::with_capacity(raw_list.len());
    for raw in raw_list {
        let norm: Box<str> = normalize_media_type(raw)?;
        if !unique.contains(&norm) {
            unique.push(norm);
        }
    }
    if unique.is_empty() {
        return Ok((Box::from([]), None));
    }
    let total_len: usize = unique.iter().map(Box::as_ref).map(str::len).sum::<usize>()
        + (unique.len() - 1) * COMMA_SPACE.len();
    let mut joined: String = String::with_capacity(total_len);
    for (idx, item) in unique.iter().enumerate() {
        if idx > 0 {
            joined.push_str(COMMA_SPACE);
        }
        joined.push_str(item.as_ref());
    }
    Ok((unique.into_boxed_slice(), Some(joined.into_boxed_str())))
}

/// Compiles and deduplicates a list of `Allow` HTTP method tokens into a frozen comma-space header value.
///
/// # Arguments
///
/// - `&[String]` - Raw configured HTTP method names.
///
/// # Returns
///
/// - `AcceptPatchResult<Option<Box<str>>>` - Pre-joined `Allow` header string, or `None` when empty.
pub(crate) fn compile_allow_header(raw_list: &[String]) -> AcceptPatchResult<Option<Box<str>>> {
    let mut unique: Vec<Box<str>> = Vec::with_capacity(raw_list.len());
    for raw in raw_list {
        let norm: Box<str> = normalize_method_name(raw)?;
        if !unique.contains(&norm) {
            unique.push(norm);
        }
    }
    if unique.is_empty() {
        return Ok(None);
    }
    let total_len: usize = unique.iter().map(Box::as_ref).map(str::len).sum::<usize>()
        + (unique.len() - 1) * COMMA_SPACE.len();
    let mut joined: String = String::with_capacity(total_len);
    for (idx, item) in unique.iter().enumerate() {
        if idx > 0 {
            joined.push_str(COMMA_SPACE);
        }
        joined.push_str(item.as_ref());
    }
    Ok(Some(joined.into_boxed_str()))
}

/// Builds pre-frozen HTTP/1.1 `415 Unsupported Media Type` (full + `HEAD`) and `204 No Content` `OPTIONS` wire frames for a compiled policy.
///
/// # Arguments
///
/// - `&str` - Frozen rejection `Content-Type` header value.
/// - `&[u8]` - Frozen rejection body bytes.
/// - `Option<&str>` - Pre-frozen `Accept-Patch` header value.
/// - `Option<&str>` - Pre-frozen `Accept-Post` header value.
/// - `Option<&str>` - Pre-frozen `Allow` header value.
/// - `bool` - Whether diagnostic `X-Accept-Patch-Action` header is included.
///
/// # Returns
///
/// - `CompiledWireFrames` - `(wire_415_full, wire_415_head, wire_204_options)`.
pub(crate) fn build_policy_wire_frames(
    reject_content_type: &str,
    reject_body: &[u8],
    accept_patch: Option<&str>,
    accept_post: Option<&str>,
    allow_header: Option<&str>,
    emit_diagnostic: bool,
) -> CompiledWireFrames {
    let mut cl_buf: [MaybeUninit<u8>; USIZE_STACK_CAP] =
        [const { MaybeUninit::uninit() }; USIZE_STACK_CAP];
    let cl_bytes: &[u8] = format_usize_stack(reject_body.len(), &mut cl_buf);
    let mut head_415: Vec<u8> = Vec::with_capacity(256);
    head_415.extend_from_slice(WIRE_415_STATUS_LINE.as_bytes());
    head_415.extend_from_slice(WIRE_HDR_CONTENT_TYPE.as_bytes());
    head_415.extend_from_slice(reject_content_type.as_bytes());
    head_415.extend_from_slice(CRLF.as_bytes());
    head_415.extend_from_slice(WIRE_HDR_CONTENT_LENGTH.as_bytes());
    head_415.extend_from_slice(cl_bytes);
    head_415.extend_from_slice(CRLF.as_bytes());
    head_415.extend_from_slice(WIRE_HDR_KEEP_ALIVE.as_bytes());
    if let Some(ap) = accept_patch {
        head_415.extend_from_slice(WIRE_HDR_ACCEPT_PATCH.as_bytes());
        head_415.extend_from_slice(ap.as_bytes());
        head_415.extend_from_slice(CRLF.as_bytes());
    }
    if let Some(apost) = accept_post {
        head_415.extend_from_slice(WIRE_HDR_ACCEPT_POST.as_bytes());
        head_415.extend_from_slice(apost.as_bytes());
        head_415.extend_from_slice(CRLF.as_bytes());
    }
    if let Some(al) = allow_header {
        head_415.extend_from_slice(WIRE_HDR_ALLOW.as_bytes());
        head_415.extend_from_slice(al.as_bytes());
        head_415.extend_from_slice(CRLF.as_bytes());
    }
    if emit_diagnostic {
        head_415.extend_from_slice(WIRE_HDR_ACTION.as_bytes());
        head_415.extend_from_slice(ACTION_REJECT_415.as_bytes());
        head_415.extend_from_slice(CRLF.as_bytes());
    }
    head_415.extend_from_slice(CRLF.as_bytes());
    let mut full_415: Vec<u8> = Vec::with_capacity(head_415.len() + reject_body.len());
    full_415.extend_from_slice(&head_415);
    full_415.extend_from_slice(reject_body);

    let mut wire_204: Vec<u8> = Vec::with_capacity(192);
    wire_204.extend_from_slice(WIRE_204_STATUS_LINE.as_bytes());
    wire_204.extend_from_slice(WIRE_HDR_CONTENT_LENGTH_ZERO.as_bytes());
    wire_204.extend_from_slice(WIRE_HDR_KEEP_ALIVE.as_bytes());
    if let Some(al) = allow_header {
        wire_204.extend_from_slice(WIRE_HDR_ALLOW.as_bytes());
        wire_204.extend_from_slice(al.as_bytes());
        wire_204.extend_from_slice(CRLF.as_bytes());
    }
    if let Some(ap) = accept_patch {
        wire_204.extend_from_slice(WIRE_HDR_ACCEPT_PATCH.as_bytes());
        wire_204.extend_from_slice(ap.as_bytes());
        wire_204.extend_from_slice(CRLF.as_bytes());
    }
    if let Some(apost) = accept_post {
        wire_204.extend_from_slice(WIRE_HDR_ACCEPT_POST.as_bytes());
        wire_204.extend_from_slice(apost.as_bytes());
        wire_204.extend_from_slice(CRLF.as_bytes());
    }
    if emit_diagnostic {
        wire_204.extend_from_slice(WIRE_HDR_ACTION.as_bytes());
        wire_204.extend_from_slice(ACTION_OPTIONS.as_bytes());
        wire_204.extend_from_slice(CRLF.as_bytes());
    }
    wire_204.extend_from_slice(CRLF.as_bytes());
    (
        Arc::from(full_415),
        Arc::from(head_415),
        Arc::from(wire_204),
    )
}

/// Borrows the last value of `Content-Type` from `headers` using linear scan on compact maps to avoid SipHash.
///
/// # Arguments
///
/// - `&RequestHeaders` - Incoming HTTP request header map.
///
/// # Returns
///
/// - `Option<&str>` - Borrowed `Content-Type` header value, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_request_content_type(headers: &RequestHeaders) -> Option<&str> {
    if headers.is_empty() {
        return None;
    }
    if headers.capacity() <= SMALL_MAP_SCAN_LIMIT {
        for (k, v) in headers.iter() {
            if k.len() == CONTENT_TYPE.len() && k.eq_ignore_ascii_case(CONTENT_TYPE) {
                return v.back().map(String::as_str);
            }
        }
        return None;
    }
    if let Some(vals) = headers.get(CONTENT_TYPE) {
        return vals.back().map(String::as_str);
    }
    for (k, v) in headers.iter() {
        if k.len() == CONTENT_TYPE.len() && k.eq_ignore_ascii_case(CONTENT_TYPE) {
            return v.back().map(String::as_str);
        }
    }
    None
}

/// Sets a lowercase response header in place (respecting `overwrite_existing`) without SipHash on compact maps.
///
/// # Arguments
///
/// - `&mut Response` - Outgoing HTTP response.
/// - `&str` - Lowercase ASCII header name.
/// - `&str` - Pre-frozen header value.
/// - `bool` - When `true`, overwrites any existing value; when `false`, preserves existing headers.
///
/// # Returns
///
/// - `bool` - `true` when the header was inserted or updated.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn stamp_response_header_in_place(
    response: &mut Response,
    lower_name: &str,
    value: &str,
    overwrite_existing: bool,
) -> bool {
    let headers: &mut ResponseHeaders = response.get_mut_headers();
    if headers.is_empty() {
        let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
        deque.push_back(value.to_owned());
        let _: Option<VecDeque<String>> = headers.insert(lower_name.to_owned(), deque);
        return true;
    }
    let target_len: usize = lower_name.len();
    if headers.capacity() <= SMALL_MAP_SCAN_LIMIT {
        let mut exact_slot: Option<&mut VecDeque<String>> = None;
        let mut ci_exists: bool = false;
        for (k, v) in headers.iter_mut() {
            if k.len() != target_len {
                continue;
            }
            if k.as_str() == lower_name {
                exact_slot = Some(v);
                break;
            }
            if k.eq_ignore_ascii_case(lower_name) {
                ci_exists = true;
            }
        }
        if !overwrite_existing && (exact_slot.is_some() || ci_exists) {
            return false;
        }
        if let Some(vals) = exact_slot {
            if let Some(first) = vals.front_mut() {
                if first.as_str() != value {
                    first.clear();
                    first.push_str(value);
                }
                vals.truncate(1);
                return true;
            }
            vals.push_back(value.to_owned());
            return true;
        }
        if ci_exists {
            headers.retain(|k: &String, _: &mut VecDeque<String>| {
                !(k.len() == target_len && k.eq_ignore_ascii_case(lower_name))
            });
        }
        let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
        deque.push_back(value.to_owned());
        let _: Option<VecDeque<String>> = headers.insert(lower_name.to_owned(), deque);
        return true;
    }
    if !overwrite_existing
        && (headers.contains_key(lower_name)
            || headers
                .keys()
                .any(|k: &String| k.len() == target_len && k.eq_ignore_ascii_case(lower_name)))
    {
        return false;
    }
    if let Some(vals) = headers.get_mut(lower_name)
        && let Some(first) = vals.front_mut()
    {
        if first.as_str() != value {
            first.clear();
            first.push_str(value);
        }
        vals.truncate(1);
        return true;
    }
    headers.retain(|k: &String, _: &mut VecDeque<String>| {
        !(k.len() == target_len && k.eq_ignore_ascii_case(lower_name))
    });
    let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
    deque.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = headers.insert(lower_name.to_owned(), deque);
    true
}

/// Stores [`AcceptPatchSummary`] in `ctx`, reusing any unique keep-alive `Arc` slot in place without SipHash on compact maps.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `AcceptPatchSummary` - Summary snapshot to record.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn put_summary_slot(ctx: &mut Context, summary: AcceptPatchSummary) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let existing_slot: Option<&mut ArcAnySendSync> = if attrs.is_empty() {
        None
    } else if attrs.capacity() <= SMALL_MAP_SCAN_LIMIT {
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| k.as_str() == ATTR_SUMMARY_MAP_KEY)
            .map(|(_, s): (&String, &mut ArcAnySendSync)| s)
    } else {
        attrs.get_mut(ATTR_SUMMARY_MAP_KEY)
    };
    if let Some(slot) = existing_slot {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<AcceptPatchSummary>()
        {
            *existing = summary;
            return;
        }
        *slot = Arc::new(summary);
        return;
    }
    let _: Option<ArcAnySendSync> =
        attrs.insert(ATTR_SUMMARY_MAP_KEY.to_owned(), Arc::new(summary));
}

/// Updates the response-phase `advertised_accept_patch` flag in place and returns the active outcome
/// in a single attribute map lookup (avoiding separate read + write scans).
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `bool` - Whether `Accept-Patch` was stamped onto the response.
/// - `bool` - Whether a per-path override rule matched when creating a fresh summary.
///
/// # Returns
///
/// - `AcceptPatchOutcome` - Active request outcome for optional diagnostic header emission.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn update_summary_for_response(
    ctx: &mut Context,
    advertised_patch: bool,
    matched_override: bool,
) -> AcceptPatchOutcome {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let existing_slot: Option<&mut ArcAnySendSync> = if attrs.is_empty() {
        None
    } else if attrs.capacity() <= SMALL_MAP_SCAN_LIMIT {
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| k.as_str() == ATTR_SUMMARY_MAP_KEY)
            .map(|(_, s): (&String, &mut ArcAnySendSync)| s)
    } else {
        attrs.get_mut(ATTR_SUMMARY_MAP_KEY)
    };
    if let Some(slot) = existing_slot {
        if advertised_patch {
            if let Some(any_mut) = Arc::get_mut(slot)
                && let Some(existing) = any_mut.downcast_mut::<AcceptPatchSummary>()
            {
                existing.advertised_accept_patch = true;
                return existing.outcome;
            }
            let prev: AcceptPatchSummary = slot
                .downcast_ref::<AcceptPatchSummary>()
                .copied()
                .unwrap_or_default();
            let outcome: AcceptPatchOutcome = prev.get_outcome();
            *slot = Arc::new(AcceptPatchSummary {
                outcome,
                matched_override: prev.get_matched_override(),
                method_enforced: prev.get_method_enforced(),
                media_type_valid: prev.get_media_type_valid(),
                advertised_accept_patch: true,
            });
            return outcome;
        }
        return slot
            .downcast_ref::<AcceptPatchSummary>()
            .map(|s: &AcceptPatchSummary| s.get_outcome())
            .unwrap_or(AcceptPatchOutcome::Allowed);
    }
    if advertised_patch {
        let _: Option<ArcAnySendSync> = attrs.insert(
            ATTR_SUMMARY_MAP_KEY.to_owned(),
            Arc::new(AcceptPatchSummary {
                outcome: AcceptPatchOutcome::Allowed,
                matched_override,
                method_enforced: false,
                media_type_valid: true,
                advertised_accept_patch: true,
            }),
        );
    }
    AcceptPatchOutcome::Allowed
}

/// Reads the stored [`AcceptPatchSummary`] from `ctx` without SipHash on compact attribute maps.
///
/// # Arguments
///
/// - `&Context` - Active Hyperlane request context.
///
/// # Returns
///
/// - `Option<AcceptPatchSummary>` - Copied summary snapshot, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn get_summary_slot(ctx: &Context) -> Option<AcceptPatchSummary> {
    let attrs: &HashMap<String, ArcAnySendSync> = ctx.get_attributes();
    if attrs.is_empty() {
        return None;
    }
    let slot: &ArcAnySendSync = if attrs.capacity() <= SMALL_MAP_SCAN_LIMIT {
        attrs
            .iter()
            .find(|(k, _): &(&String, &ArcAnySendSync)| k.as_str() == ATTR_SUMMARY_MAP_KEY)
            .map(|(_, s): (&String, &ArcAnySendSync)| s)?
    } else {
        attrs.get(ATTR_SUMMARY_MAP_KEY)?
    };
    slot.downcast_ref::<AcceptPatchSummary>().copied()
}

/// Stashes a pending wire short-circuit action in `ctx` for handoff from `try_handle_sync` to async `handle`.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `PendingWireKind` - Pending wire response kind.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn store_pending_wire(ctx: &mut Context, kind: PendingWireKind) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let existing_slot: Option<&mut ArcAnySendSync> = if attrs.is_empty() {
        None
    } else if attrs.capacity() <= SMALL_MAP_SCAN_LIMIT {
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| k.as_str() == ATTR_PENDING_WIRE_MAP_KEY)
            .map(|(_, s): (&String, &mut ArcAnySendSync)| s)
    } else {
        attrs.get_mut(ATTR_PENDING_WIRE_MAP_KEY)
    };
    if let Some(slot) = existing_slot {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<PendingWireSlot>()
        {
            existing.pending = Some(kind);
            return;
        }
        *slot = Arc::new(PendingWireSlot {
            pending: Some(kind),
        });
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(
        ATTR_PENDING_WIRE_MAP_KEY.to_owned(),
        Arc::new(PendingWireSlot {
            pending: Some(kind),
        }),
    );
}

/// Consumes any staged [`PendingWireKind`] from `ctx`, retaining the slot for keep-alive reuse.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
///
/// # Returns
///
/// - `Option<PendingWireKind>` - Pending wire response kind when present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn take_pending_wire(ctx: &mut Context) -> Option<PendingWireKind> {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if attrs.is_empty() {
        return None;
    }
    let slot: &mut ArcAnySendSync = if attrs.capacity() <= SMALL_MAP_SCAN_LIMIT {
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| k.as_str() == ATTR_PENDING_WIRE_MAP_KEY)
            .map(|(_, s): (&String, &mut ArcAnySendSync)| s)?
    } else {
        attrs.get_mut(ATTR_PENDING_WIRE_MAP_KEY)?
    };
    if let Some(any_mut) = Arc::get_mut(slot)
        && let Some(existing) = any_mut.downcast_mut::<PendingWireSlot>()
    {
        return existing.pending.take();
    }
    None
}
