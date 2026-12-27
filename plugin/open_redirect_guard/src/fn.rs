use super::*;

/// Returns the calling thread's dedicated telemetry stripe index in `0..TELEMETRY_STRIPE_COUNT`.
///
/// # Returns
///
/// - `usize` - Cache-line-isolated telemetry stripe index.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn current_telemetry_stripe() -> usize {
    THREAD_TELEMETRY_STRIPE.with(|idx: &usize| *idx)
}

/// Scans `bytes` in 16-byte NEON/SSE2 chunks returning a bitmask of special redirect-smuggling byte classes.
///
/// # Arguments
///
/// - `&[u8]` - Raw redirect target byte slice.
///
/// # Returns
///
/// - `u8` - Bitmask combining `FLAG_CTL_OR_SPACE`, `FLAG_PERCENT`, `FLAG_BACKSLASH`, `FLAG_COLON`, and `FLAG_AT`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn scan_target_flags_simd(bytes: &[u8]) -> u8 {
    let len: usize = bytes.len();
    let mut flags: u8 = 0;
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let ptr: *const u8 = bytes.as_ptr();
            let vspace: uint8x16_t = vdupq_n_u8(BYTE_SPACE);
            let vdel: uint8x16_t = vdupq_n_u8(BYTE_DEL);
            let vpct: uint8x16_t = vdupq_n_u8(BYTE_PERCENT);
            let vbs: uint8x16_t = vdupq_n_u8(BYTE_BACKSLASH);
            let vcolon: uint8x16_t = vdupq_n_u8(BYTE_COLON);
            let vat: uint8x16_t = vdupq_n_u8(BYTE_AT);
            let mut acc_ctl: uint8x16_t = vdupq_n_u8(0);
            let mut acc_pct: uint8x16_t = vdupq_n_u8(0);
            let mut acc_bs: uint8x16_t = vdupq_n_u8(0);
            let mut acc_colon: uint8x16_t = vdupq_n_u8(0);
            let mut acc_at: uint8x16_t = vdupq_n_u8(0);
            let mut idx: usize = 0;
            loop {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let ctl: uint8x16_t = vorrq_u8(vcleq_u8(chunk, vspace), vceqq_u8(chunk, vdel));
                acc_ctl = vorrq_u8(acc_ctl, ctl);
                acc_pct = vorrq_u8(acc_pct, vceqq_u8(chunk, vpct));
                acc_bs = vorrq_u8(acc_bs, vceqq_u8(chunk, vbs));
                acc_colon = vorrq_u8(acc_colon, vceqq_u8(chunk, vcolon));
                acc_at = vorrq_u8(acc_at, vceqq_u8(chunk, vat));
                if idx + 16 >= len {
                    break;
                }
                idx += 16;
                if idx + 16 > len {
                    idx = len - 16;
                }
            }
            let any: uint8x16_t = vorrq_u8(
                vorrq_u8(acc_ctl, acc_pct),
                vorrq_u8(acc_bs, vorrq_u8(acc_colon, acc_at)),
            );
            if vmaxvq_u8(any) != 0 {
                if vmaxvq_u8(acc_ctl) != 0 {
                    flags |= FLAG_CTL_OR_SPACE;
                }
                if vmaxvq_u8(acc_pct) != 0 {
                    flags |= FLAG_PERCENT;
                }
                if vmaxvq_u8(acc_bs) != 0 {
                    flags |= FLAG_BACKSLASH;
                }
                if vmaxvq_u8(acc_colon) != 0 {
                    flags |= FLAG_COLON;
                }
                if vmaxvq_u8(acc_at) != 0 {
                    flags |= FLAG_AT;
                }
            }
            return flags;
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let ptr: *const u8 = bytes.as_ptr();
            let vzero: __m128i = _mm_set1_epi8(0);
            let vafter_space: __m128i = _mm_set1_epi8(BYTE_AFTER_SPACE_I8);
            let vdel: __m128i = _mm_set1_epi8(BYTE_DEL as i8);
            let vpct: __m128i = _mm_set1_epi8(BYTE_PERCENT as i8);
            let vbs: __m128i = _mm_set1_epi8(BYTE_BACKSLASH as i8);
            let vcolon: __m128i = _mm_set1_epi8(BYTE_COLON as i8);
            let vat: __m128i = _mm_set1_epi8(BYTE_AT as i8);
            let mut acc_ctl: __m128i = vzero;
            let mut acc_pct: __m128i = vzero;
            let mut acc_bs: __m128i = vzero;
            let mut acc_colon: __m128i = vzero;
            let mut acc_at: __m128i = vzero;
            let mut idx: usize = 0;
            loop {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let is_low_or_sp: __m128i = _mm_andnot_si128(
                    _mm_cmplt_epi8(chunk, vzero),
                    _mm_cmplt_epi8(chunk, vafter_space),
                );
                acc_ctl = _mm_or_si128(
                    acc_ctl,
                    _mm_or_si128(is_low_or_sp, _mm_cmpeq_epi8(chunk, vdel)),
                );
                acc_pct = _mm_or_si128(acc_pct, _mm_cmpeq_epi8(chunk, vpct));
                acc_bs = _mm_or_si128(acc_bs, _mm_cmpeq_epi8(chunk, vbs));
                acc_colon = _mm_or_si128(acc_colon, _mm_cmpeq_epi8(chunk, vcolon));
                acc_at = _mm_or_si128(acc_at, _mm_cmpeq_epi8(chunk, vat));
                if idx + 16 >= len {
                    break;
                }
                idx += 16;
                if idx + 16 > len {
                    idx = len - 16;
                }
            }
            let any: __m128i = _mm_or_si128(
                _mm_or_si128(acc_ctl, acc_pct),
                _mm_or_si128(acc_bs, _mm_or_si128(acc_colon, acc_at)),
            );
            if _mm_movemask_epi8(any) != 0 {
                if _mm_movemask_epi8(acc_ctl) != 0 {
                    flags |= FLAG_CTL_OR_SPACE;
                }
                if _mm_movemask_epi8(acc_pct) != 0 {
                    flags |= FLAG_PERCENT;
                }
                if _mm_movemask_epi8(acc_bs) != 0 {
                    flags |= FLAG_BACKSLASH;
                }
                if _mm_movemask_epi8(acc_colon) != 0 {
                    flags |= FLAG_COLON;
                }
                if _mm_movemask_epi8(acc_at) != 0 {
                    flags |= FLAG_AT;
                }
            }
            return flags;
        }
    }
    let mut idx: usize = 0;
    while idx < len {
        let b: u8 = bytes[idx];
        if b <= BYTE_SPACE || b == BYTE_DEL {
            flags |= FLAG_CTL_OR_SPACE;
        } else if b == BYTE_PERCENT {
            flags |= FLAG_PERCENT;
        } else if b == BYTE_BACKSLASH {
            flags |= FLAG_BACKSLASH;
        } else if b == BYTE_COLON {
            flags |= FLAG_COLON;
        } else if b == BYTE_AT {
            flags |= FLAG_AT;
        }
        idx += 1;
    }
    flags
}

/// Checks whether any percent-encoded byte in `bytes` decodes to a control character (`< 0x20` or `0x7F`).
///
/// # Arguments
///
/// - `&[u8]` - Raw target bytes containing at least one `'%'`.
///
/// # Returns
///
/// - `bool` - `true` when percent-encoded NUL, CR, LF, TAB, C0, or DEL is present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn has_percent_encoded_ctl(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    let mut idx: usize = 0;
    while idx + 2 < len {
        if bytes[idx] == BYTE_PERCENT {
            let hi: u8 = HEX_DECODE_LUT[bytes[idx + 1] as usize];
            let lo: u8 = HEX_DECODE_LUT[bytes[idx + 2] as usize];
            if hi != HEX_INVALID && lo != HEX_INVALID {
                let decoded: u8 = (hi << 4) | lo;
                if decoded < BYTE_SPACE || decoded == BYTE_DEL {
                    return true;
                }
                idx += 3;
                continue;
            }
        }
        idx += 1;
    }
    false
}

/// Decodes one pass of `%XX` escape sequences from `src` into `dst`, reporting `(written_len, changed)`.
///
/// # Arguments
///
/// - `&[u8]` - Input prefix slice (up to `DECODE_STACK_CAP` bytes).
/// - `&mut [u8; DECODE_STACK_CAP]` - Destination stack buffer.
///
/// # Returns
///
/// - `(usize, bool)` - `(written_bytes, did_decode_any)`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn percent_decode_pass(src: &[u8], dst: &mut [u8; DECODE_STACK_CAP]) -> (usize, bool) {
    let len: usize = src.len();
    let mut src_idx: usize = 0;
    let mut dst_idx: usize = 0;
    let mut changed: bool = false;
    while src_idx < len {
        if src[src_idx] == BYTE_PERCENT && src_idx + 2 < len {
            let hi: u8 = HEX_DECODE_LUT[src[src_idx + 1] as usize];
            let lo: u8 = HEX_DECODE_LUT[src[src_idx + 2] as usize];
            if hi != HEX_INVALID && lo != HEX_INVALID {
                dst[dst_idx] = (hi << 4) | lo;
                dst_idx += 1;
                src_idx += 3;
                changed = true;
                continue;
            }
        }
        dst[dst_idx] = src[src_idx];
        dst_idx += 1;
        src_idx += 1;
    }
    (dst_idx, changed)
}

/// Splits `bytes` at the first unencoded `'?'` or `'#'` returning the structural prefix slice.
///
/// # Arguments
///
/// - `&[u8]` - Redirect target byte slice.
///
/// # Returns
///
/// - `&[u8]` - Prefix before query or fragment delimiter.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn target_structural_prefix(bytes: &[u8]) -> &[u8] {
    let mut idx: usize = 0;
    while idx < bytes.len() {
        let b: u8 = bytes[idx];
        if b == BYTE_QUESTION || b == BYTE_HASH {
            return &bytes[..idx];
        }
        idx += 1;
    }
    bytes
}

/// Extracts a normalized hostname (lowercased, port stripped, trailing dot removed) from an authority or `Host` header.
///
/// # Arguments
///
/// - `&[u8]` - Raw authority or `Host` header bytes.
///
/// # Returns
///
/// - `Option<&[u8]>` - Hostname bytes without port, or `None` when empty or malformed.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn extract_host_from_authority(authority: &[u8]) -> Option<&[u8]> {
    if authority.is_empty() {
        return None;
    }
    let host_raw: &[u8] = if authority[0] == BYTE_LBRACKET {
        let close_pos: usize = authority.iter().position(|&b: &u8| b == BYTE_RBRACKET)?;
        let rest: &[u8] = &authority[close_pos + 1..];
        if !rest.is_empty() && (rest[0] != BYTE_COLON || rest.len() == 1) {
            return None;
        }
        if rest.len() > 1 && !rest[1..].iter().all(|b: &u8| b.is_ascii_digit()) {
            return None;
        }
        &authority[..=close_pos]
    } else if let Some(colon_pos) = authority.iter().position(|&b: &u8| b == BYTE_COLON) {
        let port: &[u8] = &authority[colon_pos + 1..];
        if port.is_empty() || !port.iter().all(|b: &u8| b.is_ascii_digit()) {
            return None;
        }
        &authority[..colon_pos]
    } else {
        authority
    };
    let mut end: usize = host_raw.len();
    while end > 0 && host_raw[end - 1] == BYTE_DOT {
        end -= 1;
    }
    let trimmed: &[u8] = &host_raw[..end];
    if trimmed.is_empty() || trimmed.len() > MAX_HOST_LEN {
        return None;
    }
    if !trimmed.iter().all(|&b: &u8| HOST_CHAR_LUT[b as usize]) {
        return None;
    }
    Some(trimmed)
}

/// Validates and normalizes a configured path or prefix pattern starting with `/`.
///
/// # Arguments
///
/// - `&str` - Raw configured path or prefix pattern.
///
/// # Returns
///
/// - `OpenRedirectGuardResult<String>` - Normalized path string or [`OpenRedirectGuardError::InvalidPath`].
pub(crate) fn normalize_config_path(raw: &str) -> OpenRedirectGuardResult<String> {
    let trimmed: &str = raw.trim();
    let bytes: &[u8] = trimmed.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_PATH_LEN || bytes[0] != BYTE_SLASH {
        return Err(OpenRedirectGuardError::InvalidPath(raw.to_owned()));
    }
    for &b in bytes.iter() {
        if !(BYTE_PRINTABLE_MIN..=BYTE_PRINTABLE_MAX).contains(&b) {
            return Err(OpenRedirectGuardError::InvalidPath(raw.to_owned()));
        }
    }
    let clean: &str = trimmed.trim_end_matches('/');
    if clean.is_empty() {
        Ok(ROOT_PATH.to_owned())
    } else {
        Ok(clean.to_owned())
    }
}

/// Validates a configured safe fallback path (`"/"` or single-slash relative path without control/backslash bytes).
///
/// # Arguments
///
/// - `&str` - Raw configured fallback path.
///
/// # Returns
///
/// - `OpenRedirectGuardResult<String>` - Validated fallback path or [`OpenRedirectGuardError::InvalidFallbackPath`].
pub(crate) fn validate_fallback_path(raw: &str) -> OpenRedirectGuardResult<String> {
    let trimmed: &str = raw.trim();
    let bytes: &[u8] = trimmed.as_bytes();
    if bytes.is_empty()
        || bytes.len() > MAX_PATH_LEN
        || bytes[0] != BYTE_SLASH
        || (bytes.len() >= 2 && (bytes[1] == BYTE_SLASH || bytes[1] == BYTE_BACKSLASH))
    {
        return Err(OpenRedirectGuardError::InvalidFallbackPath(raw.to_owned()));
    }
    for &b in bytes.iter() {
        if !(BYTE_PRINTABLE_MIN..=BYTE_PRINTABLE_MAX).contains(&b) || b == BYTE_BACKSLASH {
            return Err(OpenRedirectGuardError::InvalidFallbackPath(raw.to_owned()));
        }
    }
    Ok(trimmed.to_owned())
}

/// Validates and normalizes an allowed host pattern (`"app.example.com"` or `"*.example.com"`).
///
/// # Arguments
///
/// - `&str` - Raw configured host pattern.
///
/// # Returns
///
/// - `OpenRedirectGuardResult<NormalizedHostPattern>` - `(normalized_lower_host_or_dot_suffix, is_wildcard)`.
pub(crate) fn normalize_allowed_host(raw: &str) -> OpenRedirectGuardResult<NormalizedHostPattern> {
    let trimmed: &str = raw.trim();
    let (body, is_wildcard): (&str, bool) =
        if let Some(rest) = trimmed.strip_prefix(WILDCARD_HOST_PREFIX) {
            (rest, true)
        } else {
            (trimmed, false)
        };
    let clean: &str = body.trim_end_matches('.');
    let bytes: &[u8] = clean.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_HOST_LEN || bytes[0] == BYTE_DOT {
        return Err(OpenRedirectGuardError::InvalidHost(raw.to_owned()));
    }
    for &b in bytes.iter() {
        if !HOST_CHAR_LUT[b as usize] {
            return Err(OpenRedirectGuardError::InvalidHost(raw.to_owned()));
        }
    }
    let lower: String = clean.to_ascii_lowercase();
    if is_wildcard {
        let mut suffix: String = String::with_capacity(lower.len() + 1);
        suffix.push('.');
        suffix.push_str(&lower);
        Ok((suffix, true))
    } else {
        Ok((lower, false))
    }
}

/// Validates and lowercases a redirect query parameter name.
///
/// # Arguments
///
/// - `&str` - Raw query parameter name.
///
/// # Returns
///
/// - `OpenRedirectGuardResult<String>` - Lowercased parameter name or [`OpenRedirectGuardError::InvalidParamName`].
pub(crate) fn normalize_param_name(raw: &str) -> OpenRedirectGuardResult<String> {
    let trimmed: &str = raw.trim();
    let bytes: &[u8] = trimmed.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_NAME_LEN {
        return Err(OpenRedirectGuardError::InvalidParamName(raw.to_owned()));
    }
    for &b in bytes.iter() {
        if !(BYTE_PRINTABLE_MIN..=BYTE_PRINTABLE_MAX).contains(&b) {
            return Err(OpenRedirectGuardError::InvalidParamName(raw.to_owned()));
        }
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Validates and lowercases an HTTP header name per RFC 9110 `tchar` syntax.
///
/// # Arguments
///
/// - `&str` - Raw configured header name.
///
/// # Returns
///
/// - `OpenRedirectGuardResult<String>` - Lowercased header name or [`OpenRedirectGuardError::InvalidHeaderName`].
pub(crate) fn normalize_header_name(raw: &str) -> OpenRedirectGuardResult<String> {
    let trimmed: &str = raw.trim();
    let bytes: &[u8] = trimmed.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_NAME_LEN {
        return Err(OpenRedirectGuardError::InvalidHeaderName(raw.to_owned()));
    }
    for &b in bytes.iter() {
        if !HTTP_TCHAR_LUT[b as usize] {
            return Err(OpenRedirectGuardError::InvalidHeaderName(raw.to_owned()));
        }
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Compiles a deduplicated string list into either a linear small slice or an `XxHash3_64` set.
///
/// # Arguments
///
/// - `Vec<String>` - Normalized unique strings.
/// - `usize` - Maximum count retained in the flat linear slice.
///
/// # Returns
///
/// - `CompiledStringSet` - `(linear_small, hash_set_opt)`.
pub(crate) fn compile_string_set(items: Vec<String>, threshold: usize) -> CompiledStringSet {
    if items.len() <= threshold {
        let small: Box<[Box<str>]> = items
            .into_iter()
            .map(String::into_boxed_str)
            .collect::<Vec<Box<str>>>()
            .into_boxed_slice();
        (small, None)
    } else {
        let mut set: HashSetXxHash3_64<String> = HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
        for item in items {
            let _: bool = set.insert(item);
        }
        (Box::new([]), Some(set))
    }
}

/// Builds a 256-bit first-segment byte prefilter mask and root-slash flag over normalized paths/prefixes.
///
/// # Arguments
///
/// - `&[&str]` - Normalized paths or prefixes starting with `/`.
///
/// # Returns
///
/// - `PrefixFilterMask` - `(first_byte_mask, has_root_entry)`.
pub(crate) fn build_prefix_filter_mask(entries: &[&str]) -> PrefixFilterMask {
    let mut mask: [u64; 4] = [0u64; 4];
    let mut has_root: bool = false;
    for &entry in entries {
        let bytes: &[u8] = entry.as_bytes();
        if bytes.len() <= 1 {
            has_root = true;
        } else {
            let b: u8 = bytes[1];
            mask[(b >> 6) as usize] |= 1u64 << (b & 63);
        }
    }
    (mask, has_root)
}

/// Builds a 256-bit case-insensitive first-byte prefilter mask over lowercased parameter names.
///
/// # Arguments
///
/// - `&[String]` - Lowercased non-empty query parameter names.
///
/// # Returns
///
/// - `[u64; 4]` - 256-bit mask with both lowercase and uppercase ASCII first-byte bits set.
pub(crate) fn build_ci_first_byte_mask(names: &[String]) -> [u64; 4] {
    let mut mask: [u64; 4] = [0u64; 4];
    for name in names {
        let b: u8 = name.as_bytes()[0];
        mask[(b >> 6) as usize] |= 1u64 << (b & 63);
        let upper: u8 = b.to_ascii_uppercase();
        mask[(upper >> 6) as usize] |= 1u64 << (upper & 63);
    }
    mask
}

/// Reports whether `path` passes the 256-bit first-segment byte prefilter mask.
///
/// # Arguments
///
/// - `&str` - Incoming request path.
/// - `&[u64; 4]` - 256-bit prefilter mask over byte 1.
/// - `bool` - Whether a root `"/"` entry is present.
///
/// # Returns
///
/// - `bool` - `true` when `path` may match one of the guarded entries.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn filter_mask_may_match(path: &str, mask: &[u64; 4], has_root: bool) -> bool {
    if has_root {
        return true;
    }
    let bytes: &[u8] = path.as_bytes();
    bytes.len() >= 2 && (mask[(bytes[1] >> 6) as usize] & (1u64 << (bytes[1] & 63))) != 0
}

/// Reports whether `path` matches `prefix` on a clean `/` segment boundary.
///
/// # Arguments
///
/// - `&str` - Incoming request path.
/// - `&str` - Normalized path prefix.
///
/// # Returns
///
/// - `bool` - `true` when `path` equals `prefix` or starts with `prefix/`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    let pre_bytes: &[u8] = prefix.as_bytes();
    let pre_len: usize = pre_bytes.len();
    if pre_len == 1 {
        return true;
    }
    let p_bytes: &[u8] = path.as_bytes();
    let p_len: usize = p_bytes.len();
    if p_len < pre_len || (p_len > pre_len && p_bytes[pre_len] != BYTE_SLASH) {
        return false;
    }
    p_bytes[pre_len - 1] == pre_bytes[pre_len - 1] && &p_bytes[..pre_len] == pre_bytes
}

/// Reports whether `status` is an HTTP `3xx` redirect status carrying a `Location` target (`301`/`302`/`303`/`307`/`308`).
///
/// # Arguments
///
/// - `usize` - HTTP response status code.
///
/// # Returns
///
/// - `bool` - `true` for redirect statuses `301`, `302`, `303`, `307`, or `308`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn is_redirect_status(status: usize) -> bool {
    status == STATUS_301_CODE
        || status == STATUS_302_CODE
        || status == STATUS_303_CODE
        || status == STATUS_307_CODE
        || status == STATUS_308_CODE
}

/// Formats `value` as ASCII decimal into an uninitialized stack buffer using a 2-digit lookup table.
///
/// # Arguments
///
/// - `usize` - Non-negative integer value.
/// - `&mut MaybeUninit<[u8; USIZE_STACK_BUF_LEN]>` - Uninitialized stack buffer.
///
/// # Returns
///
/// - `&str` - Borrowed decimal string slice inside `buf`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn format_usize_stack(
    mut value: usize,
    buf: &mut MaybeUninit<[u8; USIZE_STACK_BUF_LEN]>,
) -> &str {
    let base: *mut u8 = buf.as_mut_ptr().cast::<u8>();
    let mut pos: usize = USIZE_STACK_BUF_LEN;
    unsafe {
        while value >= 100 {
            let pair: usize = (value % 100) * 2;
            value /= 100;
            pos -= 2;
            base.add(pos).write(DEC_DIGITS_LUT[pair]);
            base.add(pos + 1).write(DEC_DIGITS_LUT[pair + 1]);
        }
        if value < 10 {
            pos -= 1;
            base.add(pos).write(BYTE_ZERO + (value as u8));
        } else {
            let pair: usize = value * 2;
            pos -= 2;
            base.add(pos).write(DEC_DIGITS_LUT[pair]);
            base.add(pos + 1).write(DEC_DIGITS_LUT[pair + 1]);
        }
        from_utf8_unchecked(from_raw_parts(
            base.add(pos).cast_const(),
            USIZE_STACK_BUF_LEN - pos,
        ))
    }
}

/// Prebuilds a frozen HTTP/1.1 rejection wire frame (full or `HEAD`) once at engine compile time.
///
/// # Arguments
///
/// - `&str` - Status line (`"400 Bad Request"` or `"403 Forbidden"`).
/// - `&str` - Plain-text response body string.
/// - `bool` - `true` to omit the body bytes for `HEAD` responses while keeping `Content-Length`.
///
/// # Returns
///
/// - `Box<[u8]>` - Immutable pre-serialized HTTP/1.1 wire frame.
pub(crate) fn build_frozen_wire(status_line: &str, body: &str, is_head: bool) -> Box<[u8]> {
    let mut len_buf: MaybeUninit<[u8; USIZE_STACK_BUF_LEN]> = MaybeUninit::uninit();
    let len_str: &str = format_usize_stack(body.len(), &mut len_buf);
    let cap: usize = WIRE_HTTP11_PREFIX.len()
        + status_line.len()
        + WIRE_CONTENT_TYPE_LINE.len()
        + DEFAULT_REJECT_CONTENT_TYPE.len()
        + WIRE_CONTENT_LENGTH_LINE.len()
        + len_str.len()
        + WIRE_KEEP_ALIVE_END.len()
        + if is_head { 0 } else { body.len() };
    let mut wire: Vec<u8> = Vec::with_capacity(cap);
    wire.extend_from_slice(WIRE_HTTP11_PREFIX.as_bytes());
    wire.extend_from_slice(status_line.as_bytes());
    wire.extend_from_slice(WIRE_CONTENT_TYPE_LINE.as_bytes());
    wire.extend_from_slice(DEFAULT_REJECT_CONTENT_TYPE.as_bytes());
    wire.extend_from_slice(WIRE_CONTENT_LENGTH_LINE.as_bytes());
    wire.extend_from_slice(len_str.as_bytes());
    wire.extend_from_slice(WIRE_KEEP_ALIVE_END.as_bytes());
    if !is_head {
        wire.extend_from_slice(body.as_bytes());
    }
    wire.into_boxed_slice()
}

/// Maps `reject_status_code` to `(status_code, reason_body)`.
///
/// # Arguments
///
/// - `usize` - Configured rejection status code (`400` or `403`).
///
/// # Returns
///
/// - `RejectionMeta` - `(status_code, body)`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn rejection_meta_for_status(status_code: usize) -> RejectionMeta {
    if status_code == STATUS_403_CODE {
        (STATUS_403_CODE, DEFAULT_REJECT_403_BODY)
    } else {
        (STATUS_400_CODE, DEFAULT_REJECT_400_BODY)
    }
}

/// Formats `X-Open-Redirect-Guard` diagnostic header value into a stack `MaybeUninit` buffer.
///
/// # Arguments
///
/// - `OpenRedirectOutcome` - Evaluated enforcement outcome.
/// - `Option<OpenRedirectViolation>` - Optional detected violation reason.
/// - `&mut MaybeUninit<[u8; DIAG_HEADER_STACK_CAP]>` - Uninitialized stack buffer.
///
/// # Returns
///
/// - `&str` - Borrowed diagnostic header value slice inside `buf`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn format_diagnostic_header_stack(
    outcome: OpenRedirectOutcome,
    violation: Option<OpenRedirectViolation>,
    buf: &mut MaybeUninit<[u8; DIAG_HEADER_STACK_CAP]>,
) -> &str {
    let outcome_label: &'static str = match outcome {
        OpenRedirectOutcome::Allowed => OUTCOME_LABEL_ALLOW,
        OpenRedirectOutcome::BlockedRequest => OUTCOME_LABEL_BLOCK_REQUEST,
        OpenRedirectOutcome::BlockedResponse => OUTCOME_LABEL_BLOCK_RESPONSE,
        OpenRedirectOutcome::SanitizedResponse => OUTCOME_LABEL_SANITIZE,
        OpenRedirectOutcome::Monitored => OUTCOME_LABEL_MONITOR,
        OpenRedirectOutcome::Bypassed => OUTCOME_LABEL_BYPASS,
    };
    let Some(v) = violation else {
        return outcome_label;
    };
    let reason_label: &'static str = match v {
        OpenRedirectViolation::ControlCharOrCrlf => VIOLATION_LABEL_CTL,
        OpenRedirectViolation::ProtocolRelative => VIOLATION_LABEL_PROTOCOL_RELATIVE,
        OpenRedirectViolation::DangerousScheme => VIOLATION_LABEL_DANGEROUS_SCHEME,
        OpenRedirectViolation::UserinfoSpoofing => VIOLATION_LABEL_USERINFO,
        OpenRedirectViolation::InsecureScheme => VIOLATION_LABEL_INSECURE_SCHEME,
        OpenRedirectViolation::UntrustedHost => VIOLATION_LABEL_UNTRUSTED_HOST,
        OpenRedirectViolation::RelativePathDisallowed => VIOLATION_LABEL_RELATIVE_DISALLOWED,
    };
    let base: *mut u8 = buf.as_mut_ptr().cast::<u8>();
    let mut len: usize = 0;
    unsafe {
        let ob: &[u8] = outcome_label.as_bytes();
        base.add(len)
            .copy_from_nonoverlapping(ob.as_ptr(), ob.len());
        len += ob.len();
        let sb: &[u8] = DIAG_REASON_SEP.as_bytes();
        base.add(len)
            .copy_from_nonoverlapping(sb.as_ptr(), sb.len());
        len += sb.len();
        let rb: &[u8] = reason_label.as_bytes();
        base.add(len)
            .copy_from_nonoverlapping(rb.as_ptr(), rb.len());
        len += rb.len();
        from_utf8_unchecked(from_raw_parts(base.cast_const(), len))
    }
}

/// Borrows the last value of a lowercased request header using linear scan on small header maps.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Request headers map.
/// - `&str` - Lowercased header key name.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed last header value, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_request_header_back<'a>(
    headers: &'a RequestHeaders,
    lower_key: &str,
) -> Option<&'a str> {
    if headers.is_empty() {
        return None;
    }
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        let target_len: usize = lower_key.len();
        for (k, vals) in headers.iter() {
            if k.len() == target_len && k.as_str() == lower_key {
                return vals.back().map(String::as_str);
            }
        }
        return None;
    }
    headers
        .get(lower_key)
        .and_then(|vals: &VecDeque<String>| vals.back().map(String::as_str))
}

/// Borrows the last value of a lowercased response header using linear scan on small header maps.
///
/// # Arguments
///
/// - `&'a ResponseHeaders` - Response headers map.
/// - `&str` - Lowercased header key name.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed last header value, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_response_header_back<'a>(
    headers: &'a ResponseHeaders,
    lower_key: &str,
) -> Option<&'a str> {
    if headers.is_empty() {
        return None;
    }
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        let target_len: usize = lower_key.len();
        for (k, vals) in headers.iter() {
            if k.len() == target_len && k.as_str() == lower_key {
                return vals.back().map(String::as_str);
            }
        }
        return None;
    }
    headers
        .get(lower_key)
        .and_then(|vals: &VecDeque<String>| vals.back().map(String::as_str))
}

/// Borrows a mutable attribute slot from `attrs`, avoiding SipHash on small maps.
///
/// # Arguments
///
/// - `&'a mut HashMap<String, ArcAnySendSync>` - Mutable request context attributes.
/// - `&str` - Preformatted internal attribute map key.
///
/// # Returns
///
/// - `Option<&'a mut ArcAnySendSync>` - Mutable attribute slot, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_attr_mut<'a>(
    attrs: &'a mut HashMap<String, ArcAnySendSync>,
    key: &str,
) -> Option<&'a mut ArcAnySendSync> {
    if attrs.is_empty() {
        return None;
    }
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, v) in attrs.iter_mut() {
            if k.as_str() == key {
                return Some(v);
            }
        }
        return None;
    }
    attrs.get_mut(key)
}

/// Borrows an immutable attribute slot from `attrs`, avoiding SipHash on small maps.
///
/// # Arguments
///
/// - `&'a HashMap<String, ArcAnySendSync>` - Request context attributes.
/// - `&str` - Preformatted internal attribute map key.
///
/// # Returns
///
/// - `Option<&'a ArcAnySendSync>` - Attribute slot reference, if present.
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

/// Stores `summary` under [`ATTR_OPEN_REDIRECT_GUARD_SUMMARY`], reusing any unique slot in place on keep-alive.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `OpenRedirectGuardSummary` - Evaluated redirect guard summary.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn store_guard_summary(ctx: &mut Context, summary: OpenRedirectGuardSummary) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if let Some(slot) = find_attr_mut(attrs, ATTR_OPEN_REDIRECT_SUMMARY_MAP_KEY) {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<OpenRedirectGuardSummary>()
        {
            *existing = summary;
            return;
        }
        *slot = Arc::new(summary);
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(
        ATTR_OPEN_REDIRECT_SUMMARY_MAP_KEY.to_owned(),
        Arc::new(summary),
    );
}

/// Reads the evaluated [`OpenRedirectGuardSummary`] from `ctx` with zero allocation.
///
/// # Arguments
///
/// - `&Context` - Active request context.
///
/// # Returns
///
/// - `Option<OpenRedirectGuardSummary>` - Stored summary, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn read_guard_summary(ctx: &Context) -> Option<OpenRedirectGuardSummary> {
    find_attr_ref(ctx.get_attributes(), ATTR_OPEN_REDIRECT_SUMMARY_MAP_KEY)
        .and_then(|slot: &ArcAnySendSync| slot.downcast_ref::<OpenRedirectGuardSummary>().copied())
}

/// Stashes a synchronous rejection flag in `ctx`, reusing any unique slot in place on keep-alive.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn stash_guard_reject(ctx: &mut Context) {
    if let Some(slot) = find_attr_mut(ctx.get_mut_attributes(), ATTR_OPEN_REDIRECT_REJECT_MAP_KEY)
        && let Some(any_mut) = Arc::get_mut(slot)
        && let Some(existing) = any_mut.downcast_mut::<OpenRedirectRejectPending>()
    {
        existing.pending = true;
        return;
    }
    let _: Option<ArcAnySendSync> = ctx.get_mut_attributes().insert(
        ATTR_OPEN_REDIRECT_REJECT_MAP_KEY.to_owned(),
        Arc::new(OpenRedirectRejectPending { pending: true }),
    );
}

/// Consumes any staged synchronous rejection flag from `ctx`, retaining the slot for keep-alive reuse.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
///
/// # Returns
///
/// - `bool` - `true` when a synchronous rejection was staged.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn take_guard_reject(ctx: &mut Context) -> bool {
    let Some(slot) = find_attr_mut(ctx.get_mut_attributes(), ATTR_OPEN_REDIRECT_REJECT_MAP_KEY)
    else {
        return false;
    };
    if let Some(any_mut) = Arc::get_mut(slot)
        && let Some(existing) = any_mut.downcast_mut::<OpenRedirectRejectPending>()
        && existing.pending
    {
        existing.pending = false;
        return true;
    }
    false
}

/// Sets or updates a single response header in place on small response maps, avoiding SipHash and reallocation.
///
/// # Arguments
///
/// - `&mut Response` - Target HTTP response.
/// - `&str` - Lowercased response header name.
/// - `&str` - Header value string to assign.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn upsert_response_header_fast(response: &mut Response, name: &str, value: &str) {
    let headers: &mut ResponseHeaders = response.get_mut_headers();
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, vals) in headers.iter_mut() {
            if k.as_str() == name {
                if let Some(slot) = vals.back_mut() {
                    slot.clear();
                    slot.push_str(value);
                } else {
                    vals.push_back(value.to_owned());
                }
                return;
            }
        }
    }
    response.set_header(name, value);
}
