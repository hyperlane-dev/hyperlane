use super::*;

/// Returns the calling thread's stable telemetry stripe index in `0..TELEMETRY_STRIPES`.
///
/// # Returns
///
/// - `usize` - Calling thread's telemetry stripe index.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn current_stripe_idx() -> usize {
    TELEMETRY_STRIPE_INDEX.with(|idx: &usize| *idx)
}

/// Maps an HTTP [`Method`] to its bitmask flag (`METHOD_BIT_*`).
///
/// # Arguments
///
/// - `&Method` - Incoming HTTP request method.
///
/// # Returns
///
/// - `u16` - Single-bit method flag.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn method_to_bit(method: &Method) -> u16 {
    match method {
        Method::Post => METHOD_BIT_POST,
        Method::Put => METHOD_BIT_PUT,
        Method::Patch => METHOD_BIT_PATCH,
        Method::Delete => METHOD_BIT_DELETE,
        Method::Get => METHOD_BIT_GET,
        Method::Head => METHOD_BIT_HEAD,
        Method::Options => METHOD_BIT_OPTIONS,
        _ => METHOD_BIT_OTHER,
    }
}

/// Validates and normalizes an exact or prefix rule path (`/`-prefixed, no trailing `/` except root).
///
/// # Arguments
///
/// - `&str` - Raw configured path string.
///
/// # Returns
///
/// - `ContentTypeGuardResult<Box<str>>` - Normalized path or [`ContentTypeGuardError::InvalidPath`].
pub(crate) fn normalize_rule_path(raw: &str) -> ContentTypeGuardResult<Box<str>> {
    let bytes: &[u8] = raw.as_bytes();
    if bytes.is_empty()
        || bytes[0] != BYTE_SLASH
        || bytes
            .iter()
            .any(|b: &u8| *b <= BYTE_SPACE || *b == BYTE_DEL)
    {
        return Err(ContentTypeGuardError::InvalidPath(raw.to_owned()));
    }
    let trimmed: &str = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        Ok(Box::from(ROOT_PATH))
    } else {
        Ok(Box::from(trimmed))
    }
}

/// Normalizes an incoming request path for exact/prefix matching without allocating.
///
/// # Arguments
///
/// - `&str` - Raw HTTP request path.
///
/// # Returns
///
/// - `&str` - Path stripped of trailing slashes (preserving `"/"` for root).
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn normalize_request_path(path: &str) -> &str {
    if path.len() <= 1 {
        return path;
    }
    let trimmed: &str = path.trim_end_matches('/');
    if trimmed.is_empty() {
        ROOT_PATH
    } else {
        trimmed
    }
}

/// Reports whether normalized `path` matches normalized `prefix` on a `/` segment boundary.
///
/// # Arguments
///
/// - `&str` - Normalized incoming request path.
/// - `&str` - Normalized rule prefix (no trailing slash except `"/"`).
///
/// # Returns
///
/// - `bool` - `true` when `path` equals `prefix` or begins with `prefix/` (or `prefix == "/"`).
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn matches_segment_prefix(path: &str, prefix: &str) -> bool {
    if prefix == ROOT_PATH {
        return true;
    }
    let path_bytes: &[u8] = path.as_bytes();
    let prefix_bytes: &[u8] = prefix.as_bytes();
    path_bytes.len() >= prefix_bytes.len()
        && path_bytes[..prefix_bytes.len()] == *prefix_bytes
        && (path_bytes.len() == prefix_bytes.len() || path_bytes[prefix_bytes.len()] == BYTE_SLASH)
}

/// Trims leading and trailing HTTP optional whitespace (`' '` and `'\t'`) from `bytes`.
///
/// # Arguments
///
/// - `&[u8]` - Raw input byte slice.
///
/// # Returns
///
/// - `&[u8]` - Trimmed byte slice.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn trim_ows(mut bytes: &[u8]) -> &[u8] {
    while let Some(&first) = bytes.first() {
        if first == BYTE_SPACE || first == BYTE_TAB {
            bytes = &bytes[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = bytes.last() {
        if last == BYTE_SPACE || last == BYTE_TAB {
            bytes = &bytes[..bytes.len() - 1];
        } else {
            break;
        }
    }
    bytes
}

/// Finds the first occurrence of `needle` inside `bytes` using 16-byte NEON/SSE2 scanning.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
/// - `u8` - Target byte.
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
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64` and every 16-byte load stays within `0..len`.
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
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64` and every unaligned 16-byte load stays within `0..len`.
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
    while idx < len {
        if bytes[idx] == needle {
            return Some(idx);
        }
        idx += 1;
    }
    None
}

/// Validates that `bytes` is a non-empty RFC 9110 `token` (`1*tchar`) using 16-byte NEON/SSE2 or 8-byte SWAR.
///
/// # Arguments
///
/// - `&[u8]` - Candidate token bytes.
///
/// # Returns
///
/// - `bool` - `true` when non-empty and every byte is a valid RFC 9110 `tchar`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn is_valid_tchar_simd(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    if len == 0 {
        return false;
    }
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64` and every 16-byte load stays within `0..len`.
        unsafe {
            let v_hi: uint8x16_t = vld1q_u8(TCHAR_NIBBLE_HI.as_ptr());
            let v_lo: uint8x16_t = vld1q_u8(TCHAR_NIBBLE_LO.as_ptr());
            let v_0f: uint8x16_t = vdupq_n_u8(0x0F);
            let mut i: usize = 0;
            while i + 16 < len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(i));
                let hi: uint8x16_t = vqtbl1q_u8(v_hi, vshrq_n_u8::<4>(chunk));
                let lo: uint8x16_t = vqtbl1q_u8(v_lo, vandq_u8(chunk, v_0f));
                if vminvq_u8(vtstq_u8(hi, lo)) == 0 {
                    return false;
                }
                i += 16;
            }
            let tail: uint8x16_t = vld1q_u8(ptr.add(len - 16));
            let hi: uint8x16_t = vqtbl1q_u8(v_hi, vshrq_n_u8::<4>(tail));
            let lo: uint8x16_t = vqtbl1q_u8(v_lo, vandq_u8(tail, v_0f));
            return vminvq_u8(vtstq_u8(hi, lo)) != 0;
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64` and every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let v_case: __m128i = _mm_set1_epi8(BYTE_CASE_BIT as i8);
            let v_a_m1: __m128i = _mm_set1_epi8((b'a' - 1) as i8);
            let v_z_p1: __m128i = _mm_set1_epi8((b'z' + 1) as i8);
            let v_0_m1: __m128i = _mm_set1_epi8((b'0' - 1) as i8);
            let v_9_p1: __m128i = _mm_set1_epi8((b'9' + 1) as i8);
            let v_dash: __m128i = _mm_set1_epi8(b'-' as i8);
            let v_plus: __m128i = _mm_set1_epi8(b'+' as i8);
            let v_dot: __m128i = _mm_set1_epi8(b'.' as i8);
            let mut i: usize = 0;
            loop {
                let offset: usize = if i + 16 < len { i } else { len - 16 };
                let chunk: __m128i = _mm_loadu_si128(ptr.add(offset).cast::<__m128i>());
                let folded: __m128i = _mm_or_si128(chunk, v_case);
                let is_alpha: __m128i = _mm_and_si128(
                    _mm_cmpgt_epi8(folded, v_a_m1),
                    _mm_cmplt_epi8(folded, v_z_p1),
                );
                let is_digit: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(chunk, v_0_m1), _mm_cmplt_epi8(chunk, v_9_p1));
                let is_punct: __m128i = _mm_or_si128(
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, v_dash), _mm_cmpeq_epi8(chunk, v_plus)),
                    _mm_cmpeq_epi8(chunk, v_dot),
                );
                let fast_ok: __m128i = _mm_or_si128(is_alpha, _mm_or_si128(is_digit, is_punct));
                if _mm_movemask_epi8(fast_ok) != 0xFFFF {
                    let mut k: usize = 0;
                    while k < 16 {
                        if TCHAR_LUT[bytes[offset + k] as usize] == 0 {
                            return false;
                        }
                        k += 1;
                    }
                }
                if i + 16 >= len {
                    return true;
                }
                i += 16;
            }
        }
    }
    let mut i: usize = 0;
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        while i + 8 <= len {
            let mut acc: u8 = 1;
            let mut k: usize = 0;
            while k < 8 {
                acc &= TCHAR_LUT[bytes[i + k] as usize];
                k += 1;
            }
            if acc == 0 {
                return false;
            }
            i += 8;
        }
    }
    while i < len {
        if TCHAR_LUT[bytes[i] as usize] == 0 {
            return false;
        }
        i += 1;
    }
    true
}

/// Copies `src` into `dst` while lowercasing ASCII uppercase letters using 16-byte NEON/SSE2.
///
/// # Safety
///
/// - `dst` must be valid for `src.len()` writable bytes.
///
/// # Arguments
///
/// - `&[u8]` - Source ASCII bytes.
/// - `*mut u8` - Destination pointer inside a stack buffer.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
unsafe fn copy_ascii_lower_simd(src: &[u8], dst: *mut u8) {
    let len: usize = src.len();
    let src_ptr: *const u8 = src.as_ptr();
    unsafe {
        #[cfg(target_arch = "aarch64")]
        if len >= 16 {
            let va: uint8x16_t = vdupq_n_u8(b'A');
            let vz: uint8x16_t = vdupq_n_u8(b'Z');
            let vbit: uint8x16_t = vdupq_n_u8(BYTE_CASE_BIT);
            let mut idx: usize = 0;
            while idx + 16 < len {
                let chunk: uint8x16_t = vld1q_u8(src_ptr.add(idx));
                let is_upper: uint8x16_t = vandq_u8(vcgeq_u8(chunk, va), vcleq_u8(chunk, vz));
                let lowered: uint8x16_t = vorrq_u8(chunk, vandq_u8(is_upper, vbit));
                vst1q_u8(dst.add(idx), lowered);
                idx += 16;
            }
            let tail_start: usize = len - 16;
            let tail: uint8x16_t = vld1q_u8(src_ptr.add(tail_start));
            let is_upper: uint8x16_t = vandq_u8(vcgeq_u8(tail, va), vcleq_u8(tail, vz));
            let lowered: uint8x16_t = vorrq_u8(tail, vandq_u8(is_upper, vbit));
            vst1q_u8(dst.add(tail_start), lowered);
            return;
        }
        #[cfg(target_arch = "x86_64")]
        if len >= 16 {
            let va_m1: __m128i = _mm_set1_epi8((b'A' - 1) as i8);
            let vz_p1: __m128i = _mm_set1_epi8((b'Z' + 1) as i8);
            let vbit: __m128i = _mm_set1_epi8(BYTE_CASE_BIT as i8);
            let mut idx: usize = 0;
            while idx + 16 < len {
                let chunk: __m128i = _mm_loadu_si128(src_ptr.add(idx).cast::<__m128i>());
                let is_upper: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(chunk, va_m1), _mm_cmplt_epi8(chunk, vz_p1));
                let lowered: __m128i = _mm_or_si128(chunk, _mm_and_si128(is_upper, vbit));
                _mm_storeu_si128(dst.add(idx).cast::<__m128i>(), lowered);
                idx += 16;
            }
            let tail_start: usize = len - 16;
            let tail: __m128i = _mm_loadu_si128(src_ptr.add(tail_start).cast::<__m128i>());
            let is_upper: __m128i =
                _mm_and_si128(_mm_cmpgt_epi8(tail, va_m1), _mm_cmplt_epi8(tail, vz_p1));
            let lowered: __m128i = _mm_or_si128(tail, _mm_and_si128(is_upper, vbit));
            _mm_storeu_si128(dst.add(tail_start).cast::<__m128i>(), lowered);
            return;
        }
        let mut idx: usize = 0;
        while idx < len {
            dst.add(idx).write((*src_ptr.add(idx)).to_ascii_lowercase());
            idx += 1;
        }
    }
}

/// Parses an RFC 9110 parameter value (quoted-string or token) into `dst` and returns bytes written.
///
/// # Safety
///
/// - `dst` must be valid for at least `raw_val.len()` writable bytes.
///
/// # Arguments
///
/// - `&[u8]` - Trimmed parameter value bytes after `=`.
/// - `*mut u8` - Destination write cursor inside the stack buffer.
/// - `bool` - When `true`, lowercases ASCII uppercase letters while copying.
///
/// # Returns
///
/// - `Option<usize>` - Number of normalized value bytes written, or `None` when syntactically invalid.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
unsafe fn parse_param_value_into(raw_val: &[u8], dst: *mut u8, lowercase: bool) -> Option<usize> {
    if raw_val.is_empty() {
        return None;
    }
    if raw_val[0] == BYTE_QUOTE {
        if raw_val.len() < 2 || raw_val[raw_val.len() - 1] != BYTE_QUOTE {
            return None;
        }
        let inner: &[u8] = &raw_val[1..raw_val.len() - 1];
        let mut i: usize = 0;
        let mut out_len: usize = 0;
        while i < inner.len() {
            let b: u8 = inner[i];
            if b == BYTE_BACKSLASH {
                i += 1;
                if i >= inner.len() {
                    return None;
                }
                let esc: u8 = inner[i];
                if (esc < BYTE_SPACE && esc != BYTE_TAB) || esc == BYTE_DEL {
                    return None;
                }
                let ch: u8 = if lowercase {
                    esc.to_ascii_lowercase()
                } else {
                    esc
                };
                unsafe { dst.add(out_len).write(ch) };
                out_len += 1;
                i += 1;
            } else {
                if b == BYTE_QUOTE || (b < BYTE_SPACE && b != BYTE_TAB) || b == BYTE_DEL {
                    return None;
                }
                let ch: u8 = if lowercase { b.to_ascii_lowercase() } else { b };
                unsafe { dst.add(out_len).write(ch) };
                out_len += 1;
                i += 1;
            }
        }
        return Some(out_len);
    }
    if !is_valid_tchar_simd(raw_val) {
        return None;
    }
    if lowercase {
        unsafe { copy_ascii_lower_simd(raw_val, dst) };
    } else {
        unsafe { copy_nonoverlapping(raw_val.as_ptr(), dst, raw_val.len()) };
    }
    Some(raw_val.len())
}

/// Scans to the next unquoted `;` parameter separator inside `rest` using a 16-byte SIMD fast path.
///
/// # Arguments
///
/// - `&[u8]` - Remaining parameter byte slice.
///
/// # Returns
///
/// - `Option<usize>` - Byte offset of the next unquoted `;`, or `None` if this is the final parameter.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
fn find_unquoted_semicolon(rest: &[u8]) -> Option<usize> {
    let len: usize = rest.len();
    let mut start: usize = 0;
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = rest.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64` and every 16-byte load stays within `0..len`.
        unsafe {
            let vsemi: uint8x16_t = vdupq_n_u8(BYTE_SEMICOLON);
            let vquote: uint8x16_t = vdupq_n_u8(BYTE_QUOTE);
            while start + 16 <= len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(start));
                let hit: uint8x16_t = vorrq_u8(vceqq_u8(chunk, vsemi), vceqq_u8(chunk, vquote));
                if vmaxvq_u8(hit) != 0 {
                    let nibbles: u64 = vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(hit), 4)),
                        0,
                    );
                    let pos: usize = start + ((nibbles.trailing_zeros() as usize) >> 2);
                    if rest[pos] == BYTE_SEMICOLON {
                        return Some(pos);
                    }
                    start = pos;
                    break;
                }
                start += 16;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let ptr: *const u8 = rest.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64` and every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let vsemi: __m128i = _mm_set1_epi8(BYTE_SEMICOLON as i8);
            let vquote: __m128i = _mm_set1_epi8(BYTE_QUOTE as i8);
            while start + 16 <= len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(start).cast::<__m128i>());
                let hit: __m128i =
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, vsemi), _mm_cmpeq_epi8(chunk, vquote));
                let mask: i32 = _mm_movemask_epi8(hit);
                if mask != 0 {
                    let pos: usize = start + (mask.trailing_zeros() as usize);
                    if rest[pos] == BYTE_SEMICOLON {
                        return Some(pos);
                    }
                    start = pos;
                    break;
                }
                start += 16;
            }
        }
    }
    let mut in_quotes: bool = false;
    let mut escaped: bool = false;
    let mut idx: usize = start;
    while idx < len {
        let b: u8 = rest[idx];
        if in_quotes {
            if escaped {
                escaped = false;
            } else if b == BYTE_BACKSLASH {
                escaped = true;
            } else if b == BYTE_QUOTE {
                in_quotes = false;
            }
        } else if b == BYTE_QUOTE {
            in_quotes = true;
        } else if b == BYTE_SEMICOLON {
            return Some(idx);
        }
        idx += 1;
    }
    None
}

/// Parses an RFC 9110 `Content-Type` header (`type/subtype; charset=...; boundary=...`) on a 256-byte stack buffer.
///
/// Normalizes `type`, `subtype`, and `charset` to lowercase ASCII using 16-byte SIMD with zero heap allocation.
///
/// # Arguments
///
/// - `&'a str` - Raw `Content-Type` header value.
/// - `&'a mut [MaybeUninit<u8>; MAX_CONTENT_TYPE_HEADER_LEN]` - Uninitialized 256-byte stack scratch buffer.
///
/// # Returns
///
/// - `Option<BorrowedMediaType<'a>>` - Borrowed normalized media type and parameters, or `None` if malformed/oversized.
pub(crate) fn parse_media_type_stack<'a>(
    raw: &'a str,
    buf: &'a mut [MaybeUninit<u8>; MAX_CONTENT_TYPE_HEADER_LEN],
) -> Option<BorrowedMediaType<'a>> {
    let bytes: &[u8] = trim_ows(raw.as_bytes());
    if bytes.is_empty() || bytes.len() > MAX_CONTENT_TYPE_HEADER_LEN {
        return None;
    }
    let (essence_raw, mut params_rest): (&[u8], &[u8]) = match find_byte_simd(bytes, BYTE_SEMICOLON)
    {
        Some(semi) => {
            let rest: &[u8] = &bytes[semi + 1..];
            if rest.is_empty() {
                return None;
            }
            (&bytes[..semi], rest)
        }
        None => (bytes, &[]),
    };
    let essence: &[u8] = trim_ows(essence_raw);
    let slash: usize = find_byte_simd(essence, BYTE_SLASH)?;
    let kind_raw: &[u8] = &essence[..slash];
    let sub_raw: &[u8] = &essence[slash + 1..];
    if !is_valid_tchar_simd(kind_raw) || !is_valid_tchar_simd(sub_raw) {
        return None;
    }
    let base: *mut u8 = buf.as_mut_ptr().cast::<u8>();
    let media_len: usize = essence.len();
    // SAFETY: `media_len <= bytes.len() <= MAX_CONTENT_TYPE_HEADER_LEN`, and every byte in `kind_raw`
    // and `sub_raw` passed `is_valid_tchar_simd` (strictly ASCII).
    let (media_type, kind, subtype): (&'a str, &'a str, &'a str) = unsafe {
        copy_ascii_lower_simd(kind_raw, base);
        base.add(slash).write(BYTE_SLASH);
        copy_ascii_lower_simd(sub_raw, base.add(slash + 1));
        let full_slice: &'a [u8] = from_raw_parts(base.cast_const(), media_len);
        (
            from_utf8_unchecked(full_slice),
            from_utf8_unchecked(&full_slice[..slash]),
            from_utf8_unchecked(&full_slice[slash + 1..]),
        )
    };
    let mut cursor: usize = media_len;
    let mut charset: Option<&'a str> = None;
    let mut boundary: Option<&'a str> = None;
    while !params_rest.is_empty() {
        let (seg_raw, next_rest): (&[u8], &[u8]) = match find_unquoted_semicolon(params_rest) {
            Some(pos) => {
                let next: &[u8] = &params_rest[pos + 1..];
                if next.is_empty() {
                    return None;
                }
                (&params_rest[..pos], next)
            }
            None => (params_rest, &[]),
        };
        let seg: &[u8] = trim_ows(seg_raw);
        if seg.is_empty() {
            return None;
        }
        let eq_pos: usize = find_byte_simd(seg, BYTE_EQUALS)?;
        let param_name: &[u8] = &seg[..eq_pos];
        let param_val_raw: &[u8] = &seg[eq_pos + 1..];
        if !is_valid_tchar_simd(param_name) {
            return None;
        }
        let is_charset: bool = param_name.len() == PARAM_CHARSET.len()
            && unsafe {
                let p: *const u8 = param_name.as_ptr();
                let head: u32 = read_unaligned(p.cast::<u32>()) | CASE_FOLD_U32;
                let tail: u32 = read_unaligned(p.add(3).cast::<u32>()) | CASE_FOLD_U32;
                ((head ^ PACKED_CHARSET_HEAD) | (tail ^ PACKED_CHARSET_TAIL)) == 0
            };
        let is_boundary: bool = param_name.len() == PARAM_BOUNDARY.len()
            && unsafe {
                (read_unaligned(param_name.as_ptr().cast::<u64>()) | CASE_FOLD_U64)
                    == PACKED_BOUNDARY_U64
            };
        // SAFETY: `cursor + param_val_raw.len() <= bytes.len() <= MAX_CONTENT_TYPE_HEADER_LEN`
        // because each parameter consumes at least `;` + `name` + `=`.
        let written: usize =
            unsafe { parse_param_value_into(param_val_raw, base.add(cursor), is_charset)? };
        if is_charset {
            let val_slice: &'a str = unsafe {
                from_utf8_unchecked(from_raw_parts(base.add(cursor).cast_const(), written))
            };
            if val_slice.is_empty() {
                return None;
            }
            charset = Some(val_slice);
            cursor += written;
        } else if is_boundary {
            let val_slice: &'a str = unsafe {
                from_utf8_unchecked(from_raw_parts(base.add(cursor).cast_const(), written))
            };
            boundary = Some(val_slice);
            cursor += written;
        }
        params_rest = next_rest;
    }
    Some(BorrowedMediaType {
        media_type,
        kind,
        subtype,
        charset,
        boundary,
    })
}

/// Validates and compiles one media-type pattern (`type/subtype` or `type/*`) into lowercase form.
///
/// # Arguments
///
/// - `&str` - Raw configured media-type pattern.
///
/// # Returns
///
/// - `ContentTypeGuardResult<CompiledMediaPattern>` - Compiled matcher or [`ContentTypeGuardError::InvalidMediaType`].
pub(crate) fn compile_media_pattern(raw: &str) -> ContentTypeGuardResult<CompiledMediaPattern> {
    let trimmed: &str = raw.trim();
    let bytes: &[u8] = trimmed.as_bytes();
    let Some(slash) = find_byte_simd(bytes, BYTE_SLASH) else {
        return Err(ContentTypeGuardError::InvalidMediaType(raw.to_owned()));
    };
    let kind_raw: &[u8] = &bytes[..slash];
    let sub_raw: &[u8] = &bytes[slash + 1..];
    if !is_valid_tchar_simd(kind_raw) || kind_raw == WILDCARD_SUBTYPE.as_bytes() {
        return Err(ContentTypeGuardError::InvalidMediaType(raw.to_owned()));
    }
    if sub_raw != WILDCARD_SUBTYPE.as_bytes() && !is_valid_tchar_simd(sub_raw) {
        return Err(ContentTypeGuardError::InvalidMediaType(raw.to_owned()));
    }
    let kind: String = trimmed[..slash].to_ascii_lowercase();
    let is_wild: bool = sub_raw == WILDCARD_SUBTYPE.as_bytes();
    let subtype: Option<Box<str>> = if is_wild {
        None
    } else {
        Some(trimmed[slash + 1..].to_ascii_lowercase().into_boxed_str())
    };
    let full: String = trimmed.to_ascii_lowercase();
    Ok(CompiledMediaPattern {
        full: full.into_boxed_str(),
        kind: kind.into_boxed_str(),
        subtype,
    })
}

/// Reports whether `parsed` matches `pattern` (`type/subtype` exact or `type/*` wildcard).
///
/// # Arguments
///
/// - `&CompiledMediaPattern` - Compiled lowercase media-type pattern.
/// - `&BorrowedMediaType<'_>` - Parsed incoming lowercase media type.
///
/// # Returns
///
/// - `bool` - `true` when matched.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn matches_media_pattern(
    pattern: &CompiledMediaPattern,
    parsed: &BorrowedMediaType<'_>,
) -> bool {
    if pattern.kind.as_ref() != parsed.kind {
        return false;
    }
    match pattern.subtype.as_deref() {
        Some(sub) => sub == parsed.subtype,
        None => true,
    }
}

/// Pre-serializes frozen HTTP/1.1 `415 Unsupported Media Type` full and `HEAD` wire frames at compile time.
///
/// # Arguments
///
/// - `bool` - Whether to include `x-content-type-options: nosniff`.
/// - `Option<&str>` - Optional comma-separated allowed media-type list for `Accept-Post` / `Accept-Patch`.
/// - `bool` - Whether to also emit `Accept-Patch`.
///
/// # Returns
///
/// - `(Arc<[u8]>, Arc<[u8]>)` - `(wire_415_full, wire_415_head)`.
pub(crate) fn build_wire_415(
    emit_nosniff: bool,
    accept_hint: Option<&str>,
    include_accept_patch: bool,
) -> (Arc<[u8]>, Arc<[u8]>) {
    let mut head: Vec<u8> = Vec::with_capacity(256);
    head.extend_from_slice(WIRE_415_STATUS_LINE.as_bytes());
    head.extend_from_slice(WIRE_CONTENT_TYPE_LINE.as_bytes());
    if emit_nosniff {
        head.extend_from_slice(WIRE_NOSNIFF_LINE.as_bytes());
    }
    if let Some(hint) = accept_hint {
        head.extend_from_slice(WIRE_ACCEPT_POST_PREFIX.as_bytes());
        head.extend_from_slice(hint.as_bytes());
        head.extend_from_slice(WIRE_CRLF.as_bytes());
        if include_accept_patch {
            head.extend_from_slice(WIRE_ACCEPT_PATCH_PREFIX.as_bytes());
            head.extend_from_slice(hint.as_bytes());
            head.extend_from_slice(WIRE_CRLF.as_bytes());
        }
    }
    head.extend_from_slice(WIRE_415_TAIL_HEADERS.as_bytes());
    let wire_head: Arc<[u8]> = Arc::from(head.as_slice());
    head.extend_from_slice(REJECT_415_BODY);
    let wire_full: Arc<[u8]> = Arc::from(head.as_slice());
    (wire_full, wire_head)
}

/// Validates and compiles a [`ContentTypeGuardPolicy`] into a frozen zero-alloc [`CompiledPolicy`].
///
/// # Arguments
///
/// - `&ContentTypeGuardPolicy` - Declarative policy configuration.
/// - `usize` - Policy slot index inside `ContentTypeGuardEngineInner::policies`.
/// - `bool` - Whether this policy belongs to a path override rule.
///
/// # Returns
///
/// - `ContentTypeGuardResult<CompiledPolicy>` - Compiled policy or validation error.
pub(crate) fn compile_policy(
    policy: &ContentTypeGuardPolicy,
    policy_idx: usize,
    matched_override: bool,
) -> ContentTypeGuardResult<CompiledPolicy> {
    let mut allowed: Vec<CompiledMediaPattern> =
        Vec::with_capacity(policy.get_allowed_types().len());
    for raw in policy.get_allowed_types() {
        allowed.push(compile_media_pattern(raw.as_str())?);
    }
    let mut denied: Vec<CompiledMediaPattern> = Vec::with_capacity(policy.get_denied_types().len());
    for raw in policy.get_denied_types() {
        denied.push(compile_media_pattern(raw.as_str())?);
    }
    let required_charset: Option<Box<str>> = match policy.try_get_required_charset() {
        Some(raw) => {
            let trimmed: &str = raw.trim();
            if !is_valid_tchar_simd(trimmed.as_bytes()) {
                return Err(ContentTypeGuardError::InvalidCharset(raw.to_owned()));
            }
            Some(trimmed.to_ascii_lowercase().into_boxed_str())
        }
        None => None,
    };
    let default_response_content_type: Option<Box<str>> =
        match policy.try_get_default_response_content_type() {
            Some(raw) => {
                let mut scratch: [MaybeUninit<u8>; MAX_CONTENT_TYPE_HEADER_LEN] =
                    [const { MaybeUninit::uninit() }; MAX_CONTENT_TYPE_HEADER_LEN];
                if parse_media_type_stack(raw.as_str(), &mut scratch).is_none() {
                    return Err(ContentTypeGuardError::InvalidDefaultResponseContentType(
                        raw.to_owned(),
                    ));
                }
                Some(raw.trim().to_owned().into_boxed_str())
            }
            None => None,
        };
    let emit_accept_post: bool = policy.get_emit_accept_post();
    let accept_hint_value: Option<Box<str>> = if emit_accept_post && !allowed.is_empty() {
        let mut joined: String = String::new();
        for (idx, pat) in allowed.iter().enumerate() {
            if idx > 0 {
                joined.push_str(HEADER_LIST_SEP);
            }
            joined.push_str(pat.full.as_ref());
        }
        Some(joined.into_boxed_str())
    } else {
        None
    };
    let enforced_methods: u16 = policy.get_enforced_methods();
    let include_accept_patch: bool = (enforced_methods & METHOD_BIT_PATCH) != 0;
    let emit_nosniff: bool = policy.get_emit_nosniff();
    let (wire_415_full, wire_415_head): (Arc<[u8]>, Arc<[u8]>) = build_wire_415(
        emit_nosniff,
        accept_hint_value.as_deref(),
        include_accept_patch,
    );
    let bypassed_slot_attr: ArcAnySendSync = Arc::new(GuardContextSlot {
        policy_idx,
        matched_override,
        outcome: ContentTypeGuardOutcome::Bypassed,
        allowed_type_idx: None,
        owned_media_type: None,
        owned_charset: None,
        matched_required_charset: false,
    });
    let missing_slot_attr: ArcAnySendSync = Arc::new(GuardContextSlot {
        policy_idx,
        matched_override,
        outcome: ContentTypeGuardOutcome::RejectedMissing,
        allowed_type_idx: None,
        owned_media_type: None,
        owned_charset: None,
        matched_required_charset: false,
    });
    let malformed_slot_attr: ArcAnySendSync = Arc::new(GuardContextSlot {
        policy_idx,
        matched_override,
        outcome: ContentTypeGuardOutcome::RejectedMalformed,
        allowed_type_idx: None,
        owned_media_type: None,
        owned_charset: None,
        matched_required_charset: false,
    });
    let mut allowed_slot_attrs: Vec<ArcAnySendSync> = Vec::with_capacity(allowed.len());
    let mut allowed_charset_slot_attrs: Vec<ArcAnySendSync> = Vec::with_capacity(allowed.len());
    let mut allowed_utf8_slot_attrs: Vec<ArcAnySendSync> = Vec::with_capacity(allowed.len());
    let mut allowed_charset_fast: Vec<Box<str>> = Vec::with_capacity(allowed.len());
    let mut allowed_charset_compact_fast: Vec<Box<str>> = Vec::with_capacity(allowed.len());
    let fast_cs: &str = required_charset.as_deref().unwrap_or(CHARSET_UTF8);
    for (idx, pat) in allowed.iter().enumerate() {
        allowed_slot_attrs.push(Arc::new(GuardContextSlot {
            policy_idx,
            matched_override,
            outcome: ContentTypeGuardOutcome::Allowed,
            allowed_type_idx: Some(idx),
            owned_media_type: None,
            owned_charset: None,
            matched_required_charset: false,
        }));
        allowed_charset_slot_attrs.push(Arc::new(GuardContextSlot {
            policy_idx,
            matched_override,
            outcome: ContentTypeGuardOutcome::Allowed,
            allowed_type_idx: Some(idx),
            owned_media_type: None,
            owned_charset: None,
            matched_required_charset: true,
        }));
        allowed_utf8_slot_attrs.push(Arc::new(GuardContextSlot {
            policy_idx,
            matched_override,
            outcome: ContentTypeGuardOutcome::Allowed,
            allowed_type_idx: Some(idx),
            owned_media_type: None,
            owned_charset: Some(Box::from(CHARSET_UTF8)),
            matched_required_charset: false,
        }));
        let mut spaced: String =
            String::with_capacity(pat.full.len() + CHARSET_SUFFIX_SPACED.len() + fast_cs.len());
        spaced.push_str(pat.full.as_ref());
        spaced.push_str(CHARSET_SUFFIX_SPACED);
        spaced.push_str(fast_cs);
        allowed_charset_fast.push(spaced.into_boxed_str());
        let mut compact: String =
            String::with_capacity(pat.full.len() + CHARSET_SUFFIX_COMPACT.len() + fast_cs.len());
        compact.push_str(pat.full.as_ref());
        compact.push_str(CHARSET_SUFFIX_COMPACT);
        compact.push_str(fast_cs);
        allowed_charset_compact_fast.push(compact.into_boxed_str());
    }
    Ok(CompiledPolicy {
        allowed_types: allowed.into_boxed_slice(),
        denied_types: denied.into_boxed_slice(),
        required_charset,
        enforced_methods,
        allow_empty_body: policy.get_allow_empty_body(),
        reject_malformed: policy.get_reject_malformed(),
        emit_nosniff,
        default_response_content_type,
        accept_hint_value,
        include_accept_patch,
        wire_415_full,
        wire_415_head,
        bypassed_slot_attr,
        missing_slot_attr,
        malformed_slot_attr,
        allowed_slot_attrs: allowed_slot_attrs.into_boxed_slice(),
        allowed_charset_slot_attrs: allowed_charset_slot_attrs.into_boxed_slice(),
        allowed_utf8_slot_attrs: allowed_utf8_slot_attrs.into_boxed_slice(),
        allowed_charset_fast: allowed_charset_fast.into_boxed_slice(),
        allowed_charset_compact_fast: allowed_charset_compact_fast.into_boxed_slice(),
    })
}

/// Sets the bit for `byte` in a 256-bit prefilter mask.
///
/// # Arguments
///
/// - `&mut [u64; 4]` - Destination 256-bit bitset.
/// - `u8` - Byte value to insert.
#[inline(always)]
pub(crate) fn bitset256_set(mask: &mut [u64; 4], byte: u8) {
    mask[usize::from(byte >> 6)] |= 1u64 << u32::from(byte & 63);
}

/// Tests whether `byte` is present in a 256-bit prefilter mask.
///
/// # Arguments
///
/// - `&[u64; 4]` - Prefilter bitset.
/// - `u8` - Byte value to query.
///
/// # Returns
///
/// - `bool` - `true` when the bit is set.
#[inline(always)]
pub(crate) fn bitset256_contains(mask: &[u64; 4], byte: u8) -> bool {
    ((mask[usize::from(byte >> 6)] >> u32::from(byte & 63)) & 1) != 0
}

/// Reports whether `request` carries an empty body and an absent or zero `Content-Length` header.
///
/// # Arguments
///
/// - `&Request` - Incoming HTTP request.
///
/// # Returns
///
/// - `bool` - `true` when the request has no payload bytes.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn request_has_empty_body(request: &Request) -> bool {
    if !request.get_body().is_empty() {
        return false;
    }
    let headers: &RequestHeaders = request.get_headers();
    if headers.is_empty() {
        return true;
    }
    let values_opt: Option<&VecDeque<String>> = if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        let mut found: Option<&VecDeque<String>> = None;
        for (k, v) in headers.iter() {
            if k.len() == CONTENT_LENGTH.len() && k.as_str() == CONTENT_LENGTH {
                found = Some(v);
                break;
            }
        }
        found
    } else {
        headers.get(CONTENT_LENGTH)
    };
    let Some(values) = values_opt else {
        return true;
    };
    let Some(raw) = values.back() else {
        return true;
    };
    let trimmed: &[u8] = trim_ows(raw.as_bytes());
    !trimmed.is_empty() && trimmed.iter().all(|&b: &u8| b == BYTE_ZERO)
}

/// Borrows the last `Content-Type` header value on `request` without allocating or small-map SipHash.
///
/// # Arguments
///
/// - `&Request` - Incoming HTTP request.
///
/// # Returns
///
/// - `Option<&str>` - Borrowed `Content-Type` value, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn request_content_type(request: &Request) -> Option<&str> {
    let headers: &RequestHeaders = request.get_headers();
    if headers.is_empty() {
        return None;
    }
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, vals) in headers.iter() {
            if k.len() == CONTENT_TYPE.len() && k.as_str() == CONTENT_TYPE {
                return vals.back().map(String::as_str);
            }
        }
        return None;
    }
    headers
        .get(CONTENT_TYPE)
        .and_then(|vals: &VecDeque<String>| vals.back())
        .map(String::as_str)
}

/// Overwrites an existing `VecDeque<String>` response header slot while respecting `skip_if_present`.
///
/// # Arguments
///
/// - `&mut VecDeque<String>` - Existing response header value queue.
/// - `&str` - Header value to write.
/// - `bool` - When `true`, preserves any non-empty existing value.
///
/// # Returns
///
/// - `bool` - `true` when the header was updated.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn update_response_deque(
    existing: &mut VecDeque<String>,
    value: &str,
    skip_if_present: bool,
) -> bool {
    if skip_if_present && !existing.is_empty() {
        return false;
    }
    if let Some(slot) = existing.front_mut() {
        if slot.as_str() != value {
            slot.clear();
            slot.push_str(value);
        }
        existing.truncate(1);
    } else {
        existing.push_back(value.to_owned());
    }
    true
}

/// Writes or updates a single response header while respecting `skip_if_present` and reusing slot capacity.
///
/// # Arguments
///
/// - `&mut ResponseHeaders` - Target response header map.
/// - `&str` - Lowercase static header name.
/// - `&str` - Header value to write.
/// - `bool` - When `true`, skips writing if `name` already has a non-empty entry.
///
/// # Returns
///
/// - `bool` - `true` when the header was written.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn write_response_header(
    headers: &mut ResponseHeaders,
    name: &str,
    value: &str,
    skip_if_present: bool,
) -> bool {
    if let Some(existing) = headers.get_mut(name) {
        return update_response_deque(existing, value, skip_if_present);
    }
    let mut values: VecDeque<String> = VecDeque::with_capacity(1);
    values.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = headers.insert(name.to_owned(), values);
    true
}

/// Borrows the stored [`GuardContextSlot`] from `ctx` avoiding SipHash on compact attribute maps.
///
/// # Arguments
///
/// - `&'a Context` - Active Hyperlane context.
///
/// # Returns
///
/// - `Option<&'a GuardContextSlot>` - Stored guard decision slot, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_guard_slot_ref<'a>(ctx: &'a Context) -> Option<&'a GuardContextSlot> {
    let attrs: &'a HashMap<String, ArcAnySendSync> = ctx.get_attributes();
    if attrs.is_empty() {
        return None;
    }
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, v) in attrs.iter() {
            if k.as_str() == ATTR_MAP_KEY_DECISION {
                return v.downcast_ref::<GuardContextSlot>();
            }
        }
        return None;
    }
    attrs
        .get(ATTR_MAP_KEY_DECISION)
        .and_then(|any: &ArcAnySendSync| any.downcast_ref::<GuardContextSlot>())
}

/// Stores an [`ArcAnySendSync`] attribute inside `ctx`, reusing an existing slot and skipping
/// atomic refcount churn when `Arc::ptr_eq` matches on keep-alive connections.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `&str` - Preformatted `Context` attributes map key.
/// - `&ArcAnySendSync` - Attribute value handle reference.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_context_attr_reusing_slot_ref(
    ctx: &mut Context,
    map_key: &str,
    value: &ArcAnySendSync,
) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let existing: Option<&mut ArcAnySendSync> = if attrs.is_empty() {
        None
    } else if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| k.as_str() == map_key)
            .map(|(_, v): (&String, &mut ArcAnySendSync)| v)
    } else {
        attrs.get_mut(map_key)
    };
    if let Some(slot) = existing {
        if !Arc::ptr_eq(slot, value) {
            *slot = Arc::clone(value);
        }
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(map_key.to_owned(), Arc::clone(value));
}

/// Stores an owned [`ArcAnySendSync`] attribute inside `ctx`, reusing the existing keep-alive key slot when present.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `&str` - Preformatted `Context` attributes map key.
/// - `ArcAnySendSync` - Attribute value handle.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_context_attr_reusing_slot(
    ctx: &mut Context,
    map_key: &str,
    value: ArcAnySendSync,
) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let existing: Option<&mut ArcAnySendSync> = if attrs.is_empty() {
        None
    } else if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| k.as_str() == map_key)
            .map(|(_, v): (&String, &mut ArcAnySendSync)| v)
    } else {
        attrs.get_mut(map_key)
    };
    if let Some(slot) = existing {
        *slot = value;
    } else {
        let _: Option<ArcAnySendSync> = attrs.insert(map_key.to_owned(), value);
    }
}
