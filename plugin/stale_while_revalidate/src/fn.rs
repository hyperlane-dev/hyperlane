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
            while idx + 16 <= len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let lo: uint8x16_t = vqtbl1q_u8(lo_lut, vandq_u8(chunk, mask_0f));
                let hi: uint8x16_t = vqtbl1q_u8(hi_lut, vshrq_n_u8(chunk, 4));
                if vminvq_u8(vandq_u8(lo, hi)) == 0 {
                    return false;
                }
                idx += 16;
            }
            if idx < len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(len - 16));
                let lo: uint8x16_t = vqtbl1q_u8(lo_lut, vandq_u8(chunk, mask_0f));
                let hi: uint8x16_t = vqtbl1q_u8(hi_lut, vshrq_n_u8(chunk, 4));
                if vminvq_u8(vandq_u8(lo, hi)) == 0 {
                    return false;
                }
            }
            return true;
        }
    }
    bytes.iter().all(|&b: &u8| TCHAR_LUT[usize::from(b)])
}

/// Checks whether `bytes` contains ASCII control bytes (`< 0x20` or `0x7F`) using 16-byte NEON/SSE2 SIMD.
///
/// # Arguments
///
/// - `&[u8]` - Candidate path or header bytes.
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
            while idx + 16 <= len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let bad: uint8x16_t = vorrq_u8(vcltq_u8(chunk, vspace), vceqq_u8(chunk, vdel));
                if vmaxvq_u8(bad) != 0 {
                    return true;
                }
                idx += 16;
            }
            if idx < len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(len - 16));
                let bad: uint8x16_t = vorrq_u8(vcltq_u8(chunk, vspace), vceqq_u8(chunk, vdel));
                if vmaxvq_u8(bad) != 0 {
                    return true;
                }
            }
            return false;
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
            while idx + 16 <= len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let lt_sp: __m128i = _mm_cmpeq_epi8(_mm_subs_epu8(chunk, vlow_max), vzero);
                let is_del: __m128i = _mm_cmpeq_epi8(chunk, vdel);
                if _mm_movemask_epi8(_mm_or_si128(lt_sp, is_del)) != 0 {
                    return true;
                }
                idx += 16;
            }
            if idx < len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(len - 16).cast::<__m128i>());
                let lt_sp: __m128i = _mm_cmpeq_epi8(_mm_subs_epu8(chunk, vlow_max), vzero);
                let is_del: __m128i = _mm_cmpeq_epi8(chunk, vdel);
                if _mm_movemask_epi8(_mm_or_si128(lt_sp, is_del)) != 0 {
                    return true;
                }
            }
            return false;
        }
    }
    let _: usize = len;
    bytes.iter().any(|&b: &u8| b < BYTE_SPACE || b == BYTE_DEL)
}

/// Validates and normalizes a `/`-anchored path pattern, stripping trailing slashes (preserving `"/"`).
///
/// # Arguments
///
/// - `&str` - Raw configured path or prefix string.
///
/// # Returns
///
/// - `SwrResult<Box<str>>` - Normalized path or [`SwrError::InvalidPath`].
pub(crate) fn normalize_path_pattern(raw: &str) -> SwrResult<Box<str>> {
    let bytes: &[u8] = raw.as_bytes();
    if bytes.is_empty()
        || bytes[0] != BYTE_SLASH
        || has_ctl_bytes(bytes)
        || find_byte_simd(bytes, BYTE_SPACE).is_some()
    {
        return Err(SwrError::InvalidPath(raw.to_owned()));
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

/// Validates and normalizes a configured file extension to lowercase ASCII without any leading dot.
///
/// # Arguments
///
/// - `&str` - Raw configured extension (e.g. `"js"` or `".WOFF2"`).
///
/// # Returns
///
/// - `SwrResult<Box<str>>` - Normalized lowercase extension or [`SwrError::InvalidExtension`].
pub(crate) fn normalize_extension(raw: &str) -> SwrResult<Box<str>> {
    let trimmed: &str = raw.trim_ascii();
    let stripped: &str = trimmed.strip_prefix('.').unwrap_or(trimmed);
    let bytes: &[u8] = stripped.as_bytes();
    if bytes.is_empty() || find_byte_simd(bytes, BYTE_DOT).is_some() || !is_valid_tchar_token(bytes)
    {
        return Err(SwrError::InvalidExtension(raw.to_owned()));
    }
    Ok(stripped.to_ascii_lowercase().into_boxed_str())
}

/// Validates a diagnostic rule name as a non-empty RFC 9110 `tchar` token.
///
/// # Arguments
///
/// - `&str` - Raw configured rule name.
///
/// # Returns
///
/// - `SwrResult<Box<str>>` - Trimmed validated rule name or [`SwrError::InvalidRuleName`].
pub(crate) fn normalize_rule_name(raw: &str) -> SwrResult<Box<str>> {
    let trimmed: &str = raw.trim_ascii();
    if !is_valid_tchar_token(trimmed.as_bytes()) {
        return Err(SwrError::InvalidRuleName(raw.to_owned()));
    }
    Ok(trimmed.into())
}

/// Extracts the file extension after the final `'.'` inside the last path segment without allocating.
///
/// # Arguments
///
/// - `&'a str` - Normalized request path.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed extension slice without `'.'`, or `None` when absent.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn extract_extension<'a>(path: &'a str) -> Option<&'a str> {
    let bytes: &[u8] = path.as_bytes();
    let mut idx: usize = bytes.len();
    while idx > 0 {
        idx -= 1;
        let b: u8 = bytes[idx];
        if b == BYTE_DOT {
            let ext: &'a str = &path[idx + 1..];
            if ext.is_empty() || idx == 0 || bytes[idx - 1] == BYTE_SLASH {
                return None;
            }
            return Some(ext);
        }
        if b == BYTE_SLASH {
            return None;
        }
    }
    None
}

/// Maps a Hyperlane [`Method`] onto its bitmask bit (`0` for non-standard custom methods).
///
/// # Arguments
///
/// - `&Method` - Incoming HTTP method.
///
/// # Returns
///
/// - `u16` - Single-bit method flag or `0`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn method_to_bit(method: &Method) -> u16 {
    match method {
        Method::Get => SWR_METHOD_GET,
        Method::Head => SWR_METHOD_HEAD,
        Method::Options => SWR_METHOD_OPTIONS,
        Method::Post => SWR_METHOD_POST,
        Method::Put => SWR_METHOD_PUT,
        Method::Patch => SWR_METHOD_PATCH,
        Method::Delete => SWR_METHOD_DELETE,
        _ => 0,
    }
}

/// Compiles a list of HTTP status codes (`100..=599`) into an O(1) 500-bit lookup bitmask.
///
/// # Arguments
///
/// - `&[usize]` - Allowed HTTP status codes.
///
/// # Returns
///
/// - `SwrResult<[u64; STATUS_MASK_WORDS]>` - Compiled status bitmask or [`SwrError::InvalidStatusCode`].
pub(crate) fn build_status_mask(codes: &[usize]) -> SwrResult<[u64; STATUS_MASK_WORDS]> {
    let mut mask: [u64; STATUS_MASK_WORDS] = [0u64; STATUS_MASK_WORDS];
    for &code in codes {
        if !(STATUS_CODE_MIN..=STATUS_CODE_MAX).contains(&code) {
            return Err(SwrError::InvalidStatusCode(code));
        }
        let bit: usize = code - STATUS_CODE_MIN;
        mask[bit >> 6] |= 1u64 << (bit & 63);
    }
    Ok(mask)
}

/// Tests in O(1) whether `status` is enabled in the compiled status-code bitmask.
///
/// # Arguments
///
/// - `&[u64; STATUS_MASK_WORDS]` - Compiled status bitmask.
/// - `usize` - HTTP response status code.
///
/// # Returns
///
/// - `bool` - `true` when `status` is eligible.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn status_mask_contains(mask: &[u64; STATUS_MASK_WORDS], status: usize) -> bool {
    if !(STATUS_CODE_MIN..=STATUS_CODE_MAX).contains(&status) {
        return false;
    }
    let bit: usize = status - STATUS_CODE_MIN;
    (mask[bit >> 6] & (1u64 << (bit & 63))) != 0
}

/// Computes the 64-bit length mask bit for `len` (bit 0 marks lengths `>= 64`).
///
/// # Arguments
///
/// - `usize` - Normalized path byte length.
///
/// # Returns
///
/// - `u64` - Single-bit length mask.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn length_mask_bit(len: usize) -> u64 {
    if len < 64 { 1u64 << len } else { 1u64 }
}

/// Computes a 0..256 mixed prefilter bit index for a normalized `/`-anchored path (`len >= min_len`).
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
pub(crate) fn prefix_filter_bit(bytes: &[u8], min_len: usize) -> usize {
    if min_len >= 3 {
        (usize::from(bytes[1])
            .wrapping_mul(31)
            .wrapping_add(usize::from(bytes[2])))
            & 0xFF
    } else {
        usize::from(bytes[1])
    }
}

/// Builds a 256-bit mixed prefilter mask, minimum non-root prefix length, and root-prefix flag.
///
/// # Arguments
///
/// - `&[&str]` - Slice of normalized path/prefix strings.
///
/// # Returns
///
/// - `PrefixFilterMeta` - `(mask, min_prefix_len, has_root_prefix)`.
pub(crate) fn build_prefix_filter(prefixes: &[&str]) -> PrefixFilterMeta {
    let mut min_len: usize = usize::MAX;
    let mut has_root: bool = false;
    for &prefix in prefixes {
        let bytes: &[u8] = prefix.as_bytes();
        if bytes.len() <= 1 {
            has_root = true;
            continue;
        }
        if bytes.len() < min_len {
            min_len = bytes.len();
        }
    }
    let mut mask: [u64; 4] = [0u64; 4];
    for &prefix in prefixes {
        let bytes: &[u8] = prefix.as_bytes();
        if bytes.len() > 1 {
            let b: usize = prefix_filter_bit(bytes, min_len);
            mask[b >> 6] |= 1u64 << (b & 63);
        }
    }
    (mask, min_len, has_root)
}

/// Checks in O(1) whether `lookup` can match any entry guarded by a 256-bit mixed prefilter.
///
/// # Arguments
///
/// - `&[u64; 4]` - 256-bit prefilter mask.
/// - `usize` - Minimum length across non-root entries.
/// - `bool` - Whether a root `"/"` entry is present.
/// - `&str` - Normalized request path.
///
/// # Returns
///
/// - `bool` - `true` when scanning the guarded table is required.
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
/// - `&[u8]` - Normalized request path bytes.
/// - `&[u8]` - Normalized prefix bytes without trailing slash (except `"/"`).
///
/// # Returns
///
/// - `bool` - `true` when `prefix == b"/"` or `path` equals `prefix` or continues with `'/'`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn matches_segment_prefix(path: &[u8], prefix: &[u8]) -> bool {
    let plen: usize = prefix.len();
    if plen == 1 {
        return true;
    }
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

/// Formats an unsigned 64-bit integer into an uninitialized 20-byte stack buffer with reciprocal `/100`.
///
/// # Arguments
///
/// - `u64` - Duration seconds value.
/// - `&mut [MaybeUninit<u8>; U64_STACK_CAP]` - Uninitialized stack output buffer.
///
/// # Returns
///
/// - `&str` - Borrowed ASCII decimal string slice backed by `buf`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn format_u64_stack(mut value: u64, buf: &mut [MaybeUninit<u8>; U64_STACK_CAP]) -> &str {
    let mut pos: usize = U64_STACK_CAP;
    while value >= 100 {
        let q: u64 = if value <= FAST_DIV100_MAX {
            value.wrapping_mul(RECIP_DIV100_MUL) >> RECIP_DIV100_SHIFT
        } else {
            value / 100
        };
        let pair: usize = ((value - q * 100) as usize) * 2;
        value = q;
        pos -= 2;
        buf[pos].write(DEC_PAIR_LUT[pair]);
        buf[pos + 1].write(DEC_PAIR_LUT[pair + 1]);
    }
    if value >= 10 {
        let pair: usize = (value as usize) * 2;
        pos -= 2;
        buf[pos].write(DEC_PAIR_LUT[pair]);
        buf[pos + 1].write(DEC_PAIR_LUT[pair + 1]);
    } else {
        pos -= 1;
        buf[pos].write(BYTE_ZERO + (value as u8));
    }
    // SAFETY: All bytes in `pos..U64_STACK_CAP` were initialized with ASCII decimal digits.
    unsafe {
        from_utf8_unchecked(from_raw_parts(
            buf.as_ptr().add(pos).cast::<u8>(),
            U64_STACK_CAP - pos,
        ))
    }
}

/// Appends `part` to `dst` prefixed by `", "` when `dst` is already non-empty.
///
/// # Arguments
///
/// - `&mut String` - Destination `Cache-Control` buffer.
/// - `&str` - Directive token to append.
pub(crate) fn push_directive_part(dst: &mut String, part: &str) {
    if !dst.is_empty() {
        dst.push_str(COMMA_SPACE);
    }
    dst.push_str(part);
}

/// Compiles a declarative [`SwrDirectiveSpec`] into prebuilt zero-allocation header strings.
///
/// # Arguments
///
/// - `SwrDirectiveSpec` - Structured RFC 5861 + RFC 9111 directive spec.
/// - `Box<str>` - Validated diagnostic rule name.
/// - `SwrHeaderPolicy` - Effective existing-header interaction policy.
/// - `bool` - When `true`, compiles a bypass policy without validating directives.
///
/// # Returns
///
/// - `SwrResult<CompiledSwrPolicy>` - Precompiled policy bundle or [`SwrError::EmptyDirectives`].
pub(crate) fn compile_swr_policy(
    spec: SwrDirectiveSpec,
    name: Box<str>,
    header_policy: SwrHeaderPolicy,
    bypass: bool,
) -> SwrResult<CompiledSwrPolicy> {
    if bypass {
        return Ok(CompiledSwrPolicy {
            name,
            bypass: true,
            header_policy,
            visibility: spec.get_visibility(),
            full_header: Box::from(""),
            swr_directive: None,
            sie_directive: None,
            combined_suffix: None,
        });
    }
    let mut full: String = String::with_capacity(96);
    let mut num_buf: [MaybeUninit<u8>; U64_STACK_CAP] =
        [const { MaybeUninit::uninit() }; U64_STACK_CAP];
    match spec.get_visibility() {
        SwrCacheVisibility::Public => push_directive_part(&mut full, DIR_PUBLIC),
        SwrCacheVisibility::Private => push_directive_part(&mut full, DIR_PRIVATE),
        SwrCacheVisibility::None => {}
    }
    if let Some(secs) = spec.get_max_age_secs() {
        let mut token: String = String::with_capacity(DIR_MAX_AGE_EQ.len() + U64_STACK_CAP);
        token.push_str(DIR_MAX_AGE_EQ);
        token.push_str(format_u64_stack(secs, &mut num_buf));
        push_directive_part(&mut full, &token);
    }
    if let Some(secs) = spec.get_s_maxage_secs() {
        let mut token: String = String::with_capacity(DIR_S_MAXAGE_EQ.len() + U64_STACK_CAP);
        token.push_str(DIR_S_MAXAGE_EQ);
        token.push_str(format_u64_stack(secs, &mut num_buf));
        push_directive_part(&mut full, &token);
    }
    let swr_directive: Option<Box<str>> =
        spec.get_stale_while_revalidate_secs().map(|secs: u64| {
            let mut token: String = String::with_capacity(DIR_SWR_EQ.len() + U64_STACK_CAP);
            token.push_str(DIR_SWR_EQ);
            token.push_str(format_u64_stack(secs, &mut num_buf));
            push_directive_part(&mut full, &token);
            token.into_boxed_str()
        });
    let sie_directive: Option<Box<str>> = spec.get_stale_if_error_secs().map(|secs: u64| {
        let mut token: String = String::with_capacity(DIR_SIE_EQ.len() + U64_STACK_CAP);
        token.push_str(DIR_SIE_EQ);
        token.push_str(format_u64_stack(secs, &mut num_buf));
        push_directive_part(&mut full, &token);
        token.into_boxed_str()
    });
    if spec.get_immutable() {
        push_directive_part(&mut full, DIR_IMMUTABLE);
    }
    if spec.get_must_revalidate() {
        push_directive_part(&mut full, DIR_MUST_REVALIDATE);
    }
    if spec.get_no_transform() {
        push_directive_part(&mut full, DIR_NO_TRANSFORM);
    }
    if full.is_empty() {
        return Err(SwrError::EmptyDirectives);
    }
    let combined_suffix: Option<Box<str>> = match (&swr_directive, &sie_directive) {
        (Some(swr), Some(sie)) => {
            let mut merged: String =
                String::with_capacity(swr.len() + COMMA_SPACE.len() + sie.len());
            merged.push_str(swr);
            merged.push_str(COMMA_SPACE);
            merged.push_str(sie);
            Some(merged.into_boxed_str())
        }
        (Some(swr), None) => Some(swr.clone()),
        (None, Some(sie)) => Some(sie.clone()),
        (None, None) => None,
    };
    Ok(CompiledSwrPolicy {
        name,
        bypass: false,
        header_policy,
        visibility: spec.get_visibility(),
        full_header: full.into_boxed_str(),
        swr_directive,
        sie_directive,
        combined_suffix,
    })
}

/// Inspects an existing `Cache-Control` response header in one SIMD/SWAR pass for sensitivity and RFC 5861 tokens.
///
/// # Arguments
///
/// - `&str` - Raw existing `Cache-Control` header value.
///
/// # Returns
///
/// - `CacheControlFlags` - Extracted presence flags (`no-store`, `no-cache`, `private`, `stale-while-revalidate`, `stale-if-error`).
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn inspect_cache_control_simd(raw: &str) -> CacheControlFlags {
    let mut flags: CacheControlFlags = CacheControlFlags::default();
    let mut rest: &[u8] = raw.as_bytes();
    loop {
        let (part, next_rest): (&[u8], &[u8]) = match find_byte_simd(rest, BYTE_COMMA) {
            Some(pos) => (&rest[..pos], &rest[pos + 1..]),
            None => (rest, &[]),
        };
        let trimmed: &[u8] = part.trim_ascii();
        if !trimmed.is_empty() {
            let name_bytes: &[u8] = match find_byte_simd(trimmed, BYTE_EQUALS) {
                Some(eq_pos) => trimmed[..eq_pos].trim_ascii(),
                None => trimmed,
            };
            match name_bytes.len() {
                7 if name_bytes.eq_ignore_ascii_case(DIR_PRIVATE.as_bytes()) => {
                    flags.has_private = true;
                }
                8 => {
                    if name_bytes.eq_ignore_ascii_case(DIR_NO_STORE.as_bytes()) {
                        flags.has_no_store = true;
                    } else if name_bytes.eq_ignore_ascii_case(DIR_NO_CACHE.as_bytes()) {
                        flags.has_no_cache = true;
                    }
                }
                14 if name_bytes.eq_ignore_ascii_case(DIR_SIE_NAME.as_bytes()) => {
                    flags.has_sie = true;
                }
                22 if name_bytes.eq_ignore_ascii_case(DIR_SWR_NAME.as_bytes()) => {
                    flags.has_swr = true;
                }
                _ => {}
            }
        }
        if next_rest.is_empty() {
            return flags;
        }
        rest = next_rest;
    }
}

/// Merges `suffix` onto `existing` inside a 512-byte stack buffer with zero intermediate heap allocation.
///
/// # Arguments
///
/// - `&str` - Trimmed existing `Cache-Control` header value.
/// - `&str` - Precompiled RFC 5861 suffix to append.
/// - `&'a mut [MaybeUninit<u8>; MERGE_STACK_CAP]` - Uninitialized stack buffer.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed merged string when within [`MERGE_STACK_CAP`], or `None` when heap fallback is needed.
#[cfg(test)]
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn merge_cache_control_stack<'a>(
    existing: &str,
    suffix: &str,
    buf: &'a mut [MaybeUninit<u8>; MERGE_STACK_CAP],
) -> Option<&'a str> {
    let eb: &[u8] = existing.as_bytes();
    let sb: &[u8] = suffix.as_bytes();
    let total: usize = eb.len() + COMMA_SPACE.len() + sb.len();
    if total > MERGE_STACK_CAP {
        return None;
    }
    let dst: *mut u8 = buf.as_mut_ptr().cast::<u8>();
    // SAFETY: `total <= MERGE_STACK_CAP` and all copied slices are valid UTF-8.
    unsafe {
        copy_nonoverlapping(eb.as_ptr(), dst, eb.len());
        copy_nonoverlapping(COMMA_SPACE.as_ptr(), dst.add(eb.len()), COMMA_SPACE.len());
        copy_nonoverlapping(sb.as_ptr(), dst.add(eb.len() + COMMA_SPACE.len()), sb.len());
        Some(from_utf8_unchecked(from_raw_parts(dst.cast_const(), total)))
    }
}

/// Reports whether `headers` carries an `Authorization` header without SipHash on compact header maps.
///
/// # Arguments
///
/// - `&RequestHeaders` - Incoming HTTP request header map.
///
/// # Returns
///
/// - `bool` - `true` when `Authorization` is present with at least one non-empty value.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn has_authorization_header(headers: &RequestHeaders) -> bool {
    if headers.is_empty() {
        return false;
    }
    let target_len: usize = AUTHORIZATION.len();
    if headers.capacity() <= SMALL_MAP_SCAN_LIMIT {
        for (k, vals) in headers.iter() {
            if k.len() == target_len && k.eq_ignore_ascii_case(AUTHORIZATION) {
                return vals.iter().any(|v: &String| !v.trim_ascii().is_empty());
            }
        }
        return false;
    }
    if let Some(vals) = headers.get(AUTHORIZATION) {
        return vals.iter().any(|v: &String| !v.trim_ascii().is_empty());
    }
    for (k, vals) in headers.iter() {
        if k.len() == target_len && k.eq_ignore_ascii_case(AUTHORIZATION) {
            return vals.iter().any(|v: &String| !v.trim_ascii().is_empty());
        }
    }
    false
}

/// Extracts existing `Cache-Control` value and `Set-Cookie` presence in a single pass over response headers.
///
/// # Arguments
///
/// - `&ResponseHeaders` - Outgoing HTTP response header map.
///
/// # Returns
///
/// - `ResponseHeaderInspection<'_>` - `(existing_cache_control, has_set_cookie)`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn inspect_response_headers(headers: &ResponseHeaders) -> ResponseHeaderInspection<'_> {
    if headers.is_empty() {
        return (None, false);
    }
    let cc_len: usize = CACHE_CONTROL.len();
    let sc_len: usize = SET_COOKIE.len();
    if headers.capacity() <= SMALL_MAP_SCAN_LIMIT {
        let mut cc_val: Option<&str> = None;
        let mut has_sc: bool = false;
        for (k, vals) in headers.iter() {
            let klen: usize = k.len();
            if klen == cc_len && k.eq_ignore_ascii_case(CACHE_CONTROL) {
                cc_val = vals.back().map(String::as_str);
            } else if klen == sc_len && k.eq_ignore_ascii_case(SET_COOKIE) && !vals.is_empty() {
                has_sc = true;
            }
        }
        return (cc_val, has_sc);
    }
    let mut cc_val: Option<&str> = headers
        .get(CACHE_CONTROL)
        .and_then(|vals: &VecDeque<String>| vals.back())
        .map(String::as_str);
    let mut has_sc: bool = headers
        .get(SET_COOKIE)
        .is_some_and(|vals: &VecDeque<String>| !vals.is_empty());
    if cc_val.is_none() || !has_sc {
        for (k, vals) in headers.iter() {
            let klen: usize = k.len();
            if cc_val.is_none() && klen == cc_len && k.eq_ignore_ascii_case(CACHE_CONTROL) {
                cc_val = vals.back().map(String::as_str);
            } else if !has_sc
                && klen == sc_len
                && k.eq_ignore_ascii_case(SET_COOKIE)
                && !vals.is_empty()
            {
                has_sc = true;
            }
        }
    }
    (cc_val, has_sc)
}

/// Overwrites the first entry of a header value deque in place without reallocating when unchanged.
///
/// # Arguments
///
/// - `&mut VecDeque<String>` - Target header value queue.
/// - `&str` - Canonical value to write.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn overwrite_header_deque(vals: &mut VecDeque<String>, value: &str) {
    if let Some(first) = vals.front_mut() {
        if first.as_str() != value {
            first.clear();
            first.push_str(value);
        }
        vals.truncate(1);
    } else {
        vals.push_back(value.to_owned());
    }
}

/// Appends `, <suffix>` to the last `Cache-Control` entry in `vals` in place with single-allocation reservation.
///
/// # Arguments
///
/// - `&mut VecDeque<String>` - Target `Cache-Control` header value queue.
/// - `&str` - Precompiled directive suffix to append.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn append_suffix_to_deque(vals: &mut VecDeque<String>, suffix: &str) {
    if let Some(last) = vals.back_mut() {
        if last.as_bytes().last().is_some_and(u8::is_ascii_whitespace) {
            let end_trimmed: usize = last.trim_ascii_end().len();
            last.truncate(end_trimmed);
        }
        if last.as_bytes().first().is_some_and(u8::is_ascii_whitespace) {
            let lead_ws: usize = last.len() - last.trim_ascii_start().len();
            let _: Drain<'_> = last.drain(..lead_ws);
        }
        last.reserve(COMMA_SPACE.len() + suffix.len());
        last.push_str(COMMA_SPACE);
        last.push_str(suffix);
        if vals.len() > 1 {
            let final_val: String = vals.pop_back().unwrap_or_default();
            vals.clear();
            vals.push_back(final_val);
        }
    }
}

/// Appends `, <suffix>` directly onto an existing `Cache-Control` response header in place without allocating an intermediate `String`.
///
/// # Arguments
///
/// - `&mut Response` - Outgoing HTTP response carrying an existing non-empty `Cache-Control` header.
/// - `&str` - Precompiled RFC 5861 suffix to append (e.g. `"stale-while-revalidate=120"`).
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn append_cache_control_in_place(response: &mut Response, suffix: &str) {
    let headers: &mut ResponseHeaders = response.get_mut_headers();
    let target_len: usize = HEADER_CACHE_CONTROL.len();
    if headers.capacity() <= SMALL_MAP_SCAN_LIMIT {
        let mut exact_slot: Option<&mut VecDeque<String>> = None;
        let mut ci_val: Option<String> = None;
        for (k, v) in headers.iter_mut() {
            if k.len() != target_len {
                continue;
            }
            if k.as_str() == HEADER_CACHE_CONTROL {
                exact_slot = Some(v);
                break;
            }
            if k.eq_ignore_ascii_case(HEADER_CACHE_CONTROL)
                && let Some(last) = v.back()
            {
                let trimmed: &str = last.trim_ascii();
                let mut merged: String =
                    String::with_capacity(trimmed.len() + COMMA_SPACE.len() + suffix.len());
                merged.push_str(trimmed);
                merged.push_str(COMMA_SPACE);
                merged.push_str(suffix);
                ci_val = Some(merged);
            }
        }
        if let Some(vals) = exact_slot {
            append_suffix_to_deque(vals, suffix);
            return;
        }
        if let Some(merged) = ci_val {
            headers.retain(|k: &String, _: &mut VecDeque<String>| {
                !(k.len() == target_len && k.eq_ignore_ascii_case(HEADER_CACHE_CONTROL))
            });
            let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
            deque.push_back(merged);
            let _: Option<VecDeque<String>> =
                headers.insert(HEADER_CACHE_CONTROL.to_owned(), deque);
        }
        return;
    }
    if let Some(vals) = headers.get_mut(HEADER_CACHE_CONTROL) {
        append_suffix_to_deque(vals, suffix);
        return;
    }
    let mut ci_val: Option<String> = None;
    for (k, v) in headers.iter() {
        if k.len() == target_len
            && k.eq_ignore_ascii_case(HEADER_CACHE_CONTROL)
            && let Some(last) = v.back()
        {
            let trimmed: &str = last.trim_ascii();
            let mut merged: String =
                String::with_capacity(trimmed.len() + COMMA_SPACE.len() + suffix.len());
            merged.push_str(trimmed);
            merged.push_str(COMMA_SPACE);
            merged.push_str(suffix);
            ci_val = Some(merged);
            break;
        }
    }
    if let Some(merged) = ci_val {
        headers.retain(|k: &String, _: &mut VecDeque<String>| {
            !(k.len() == target_len && k.eq_ignore_ascii_case(HEADER_CACHE_CONTROL))
        });
        let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
        deque.push_back(merged);
        let _: Option<VecDeque<String>> = headers.insert(HEADER_CACHE_CONTROL.to_owned(), deque);
    }
}

/// Appends `, <suffix>` to `Cache-Control` and optionally stamps `X-SWR-Action` / `X-SWR-Rule` in one compact-map pass.
///
/// # Arguments
///
/// - `&mut Response` - Outgoing HTTP response.
/// - `&str` - Precompiled directive suffix to append.
/// - `bool` - Whether to also stamp diagnostic headers.
/// - `&str` - Action token (`"merged"`).
/// - `&str` - Matched rule name.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn append_cc_and_diagnostics_in_place(
    response: &mut Response,
    suffix: &str,
    emit_diag: bool,
    action: &str,
    rule_name: &str,
) {
    if !emit_diag || response.get_headers().capacity() > SMALL_MAP_SCAN_LIMIT {
        append_cache_control_in_place(response, suffix);
        if emit_diag {
            stamp_diagnostic_headers_in_place(response, action, rule_name);
        }
        return;
    }
    let headers: &mut ResponseHeaders = response.get_mut_headers();
    let target_len: usize = HEADER_CACHE_CONTROL.len();
    let want_rule: bool = !rule_name.is_empty();
    let mut found_cc: bool = false;
    let mut ci_val: Option<String> = None;
    let mut found_action: bool = false;
    let mut found_rule: bool = !want_rule;
    for (k, vals) in headers.iter_mut() {
        let ks: &str = k.as_str();
        let klen: usize = ks.len();
        if !found_cc && klen == target_len {
            if ks == HEADER_CACHE_CONTROL {
                append_suffix_to_deque(vals, suffix);
                found_cc = true;
            } else if k.eq_ignore_ascii_case(HEADER_CACHE_CONTROL)
                && let Some(last) = vals.back()
            {
                let trimmed: &str = last.trim_ascii();
                let mut merged: String =
                    String::with_capacity(trimmed.len() + COMMA_SPACE.len() + suffix.len());
                merged.push_str(trimmed);
                merged.push_str(COMMA_SPACE);
                merged.push_str(suffix);
                ci_val = Some(merged);
            }
        } else if !found_action && klen == HEADER_X_SWR_ACTION.len() && ks == HEADER_X_SWR_ACTION {
            overwrite_header_deque(vals, action);
            found_action = true;
        } else if !found_rule && klen == HEADER_X_SWR_RULE.len() && ks == HEADER_X_SWR_RULE {
            overwrite_header_deque(vals, rule_name);
            found_rule = true;
        }
        if found_cc && found_action && found_rule {
            return;
        }
    }
    if !found_cc && let Some(merged) = ci_val {
        headers.retain(|k: &String, _: &mut VecDeque<String>| {
            !(k.len() == target_len && k.eq_ignore_ascii_case(HEADER_CACHE_CONTROL))
        });
        let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
        deque.push_back(merged);
        let _: Option<VecDeque<String>> = headers.insert(HEADER_CACHE_CONTROL.to_owned(), deque);
    }
    if !found_action {
        let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
        deque.push_back(action.to_owned());
        let _: Option<VecDeque<String>> = headers.insert(HEADER_X_SWR_ACTION.to_owned(), deque);
    }
    if !found_rule {
        let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
        deque.push_back(rule_name.to_owned());
        let _: Option<VecDeque<String>> = headers.insert(HEADER_X_SWR_RULE.to_owned(), deque);
    }
}

/// Stamps `X-SWR-Action` and optional `X-SWR-Rule` response headers in a single pass on compact maps.
///
/// # Arguments
///
/// - `&mut Response` - Outgoing HTTP response.
/// - `&str` - Lowercase `X-SWR-Action` token.
/// - `&str` - Matched rule name (omitted when empty).
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn stamp_diagnostic_headers_in_place(
    response: &mut Response,
    action: &str,
    rule_name: &str,
) {
    let headers: &mut ResponseHeaders = response.get_mut_headers();
    if headers.capacity() > SMALL_MAP_SCAN_LIMIT {
        stamp_response_header_in_place(response, HEADER_X_SWR_ACTION, action);
        if !rule_name.is_empty() {
            stamp_response_header_in_place(response, HEADER_X_SWR_RULE, rule_name);
        }
        return;
    }
    let want_rule: bool = !rule_name.is_empty();
    let mut found_action: bool = false;
    let mut found_rule: bool = !want_rule;
    for (k, vals) in headers.iter_mut() {
        let ks: &str = k.as_str();
        if !found_action && ks == HEADER_X_SWR_ACTION {
            overwrite_header_deque(vals, action);
            found_action = true;
        } else if !found_rule && ks == HEADER_X_SWR_RULE {
            overwrite_header_deque(vals, rule_name);
            found_rule = true;
        }
        if found_action && found_rule {
            return;
        }
    }
    if !found_action {
        let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
        deque.push_back(action.to_owned());
        let _: Option<VecDeque<String>> = headers.insert(HEADER_X_SWR_ACTION.to_owned(), deque);
    }
    if !found_rule {
        let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
        deque.push_back(rule_name.to_owned());
        let _: Option<VecDeque<String>> = headers.insert(HEADER_X_SWR_RULE.to_owned(), deque);
    }
}

/// Sets or updates a lowercase response header in place without SipHash on compact response header maps.
///
/// # Arguments
///
/// - `&mut Response` - Outgoing HTTP response.
/// - `&str` - Lowercase ASCII header name.
/// - `&str` - Header value to set.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn stamp_response_header_in_place(
    response: &mut Response,
    lower_name: &str,
    value: &str,
) {
    let headers: &mut ResponseHeaders = response.get_mut_headers();
    if headers.is_empty() {
        let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
        deque.push_back(value.to_owned());
        let _: Option<VecDeque<String>> = headers.insert(lower_name.to_owned(), deque);
        return;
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
        if let Some(vals) = exact_slot {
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
        if ci_exists {
            headers.retain(|k: &String, _: &mut VecDeque<String>| {
                !(k.len() == target_len && k.eq_ignore_ascii_case(lower_name))
            });
        }
        let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
        deque.push_back(value.to_owned());
        let _: Option<VecDeque<String>> = headers.insert(lower_name.to_owned(), deque);
        return;
    }
    if let Some(vals) = headers.get_mut(lower_name)
        && let Some(first) = vals.front_mut()
    {
        if first.as_str() != value {
            first.clear();
            first.push_str(value);
        }
        vals.truncate(1);
        return;
    }
    headers.retain(|k: &String, _: &mut VecDeque<String>| {
        !(k.len() == target_len && k.eq_ignore_ascii_case(lower_name))
    });
    let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
    deque.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = headers.insert(lower_name.to_owned(), deque);
}

/// Stores request-phase [`SwrRequestState`] in `ctx`, reusing any unique keep-alive slot in place.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `SwrRequestState` - Captured request metadata.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn put_request_state(ctx: &mut Context, state: SwrRequestState) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let existing_slot: Option<&mut ArcAnySendSync> = if attrs.is_empty() {
        None
    } else if attrs.capacity() <= SMALL_MAP_SCAN_LIMIT {
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| {
                k.as_str() == ATTR_REQUEST_STATE_MAP_KEY
            })
            .map(|(_, s): (&String, &mut ArcAnySendSync)| s)
    } else {
        attrs.get_mut(ATTR_REQUEST_STATE_MAP_KEY)
    };
    if let Some(slot) = existing_slot {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<SwrRequestState>()
        {
            *existing = state;
            return;
        }
        *slot = Arc::new(state);
        return;
    }
    let _: Option<ArcAnySendSync> =
        attrs.insert(ATTR_REQUEST_STATE_MAP_KEY.to_owned(), Arc::new(state));
}

/// Consumes any populated [`SwrRequestState`] from `ctx`, retaining the slot for keep-alive reuse.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
///
/// # Returns
///
/// - `Option<SwrRequestState>` - Captured request metadata if populated by the request hook.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn take_request_state(ctx: &mut Context) -> Option<SwrRequestState> {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if attrs.is_empty() {
        return None;
    }
    let slot: &mut ArcAnySendSync = if attrs.capacity() <= SMALL_MAP_SCAN_LIMIT {
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| {
                k.as_str() == ATTR_REQUEST_STATE_MAP_KEY
            })
            .map(|(_, s): (&String, &mut ArcAnySendSync)| s)?
    } else {
        attrs.get_mut(ATTR_REQUEST_STATE_MAP_KEY)?
    };
    if let Some(any_mut) = Arc::get_mut(slot)
        && let Some(existing) = any_mut.downcast_mut::<SwrRequestState>()
        && existing.populated
    {
        let snapshot: SwrRequestState = *existing;
        existing.populated = false;
        return Some(snapshot);
    }
    None
}

/// Stores [`StaleWhileRevalidateSummary`] in `ctx`, reusing any unique keep-alive `Arc` and `String` buffer in place.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `SwrOutcome` - Final evaluation outcome.
/// - `&str` - Matched rule name.
/// - `bool` - Whether `Cache-Control` was modified.
/// - `bool` - Whether request carried `Authorization`.
/// - `bool` - Whether response carried `Set-Cookie`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn put_summary_slot(
    ctx: &mut Context,
    outcome: SwrOutcome,
    rule_name: &str,
    header_modified: bool,
    had_authorization: bool,
    had_set_cookie: bool,
) {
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
            && let Some(existing) = any_mut.downcast_mut::<StaleWhileRevalidateSummary>()
        {
            existing.outcome = outcome;
            if existing.rule_name.as_str() != rule_name {
                existing.rule_name.clear();
                existing.rule_name.push_str(rule_name);
            }
            existing.header_modified = header_modified;
            existing.had_authorization = had_authorization;
            existing.had_set_cookie = had_set_cookie;
            return;
        }
        *slot = Arc::new(StaleWhileRevalidateSummary {
            outcome,
            rule_name: rule_name.to_owned(),
            header_modified,
            had_authorization,
            had_set_cookie,
        });
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(
        ATTR_SUMMARY_MAP_KEY.to_owned(),
        Arc::new(StaleWhileRevalidateSummary {
            outcome,
            rule_name: rule_name.to_owned(),
            header_modified,
            had_authorization,
            had_set_cookie,
        }),
    );
}

/// Reads the stored [`StaleWhileRevalidateSummary`] from `ctx` without SipHash on compact attribute maps.
///
/// # Arguments
///
/// - `&Context` - Active Hyperlane request context.
///
/// # Returns
///
/// - `Option<StaleWhileRevalidateSummary>` - Cloned summary snapshot, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn get_summary_slot(ctx: &Context) -> Option<StaleWhileRevalidateSummary> {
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
    slot.downcast_ref::<StaleWhileRevalidateSummary>().cloned()
}
