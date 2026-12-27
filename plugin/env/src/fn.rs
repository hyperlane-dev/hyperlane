use super::*;

/// Parses a human-friendly ASCII boolean (`true/false/1/0/yes/no/on/off`) without allocations.
///
/// # Arguments
///
/// - `&str` - Raw boolean value string.
///
/// # Returns
///
/// - `Option<bool>` - Parsed boolean value, or `None` when unrecognized.
#[inline(always)]
pub(crate) fn parse_bool_ascii(raw: &str) -> Option<bool> {
    let bytes: &[u8] = raw.trim_ascii().as_bytes();
    match bytes.len() {
        1 => match bytes[0] {
            b'1' => Some(true),
            b'0' => Some(false),
            _ => None,
        },
        2 => {
            let w: u16 = u16::from_ne_bytes([bytes[0], bytes[1]]) | ASCII_LOWER_MASK_U16;
            if w == BOOL_ON_U16 {
                Some(true)
            } else if w == BOOL_NO_U16 {
                Some(false)
            } else {
                None
            }
        }
        3 => {
            let w: u16 = u16::from_ne_bytes([bytes[0], bytes[1]]) | ASCII_LOWER_MASK_U16;
            let last: u8 = bytes[2] | 0x20;
            if w == BOOL_YE_U16 && last == b's' {
                Some(true)
            } else if w == BOOL_OF_U16 && last == b'f' {
                Some(false)
            } else {
                None
            }
        }
        4 => {
            let w: u32 =
                u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) | ASCII_LOWER_MASK_U32;
            if w == BOOL_TRUE_U32 { Some(true) } else { None }
        }
        5 => {
            let w: u32 =
                u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) | ASCII_LOWER_MASK_U32;
            if w == BOOL_FALS_U32 && (bytes[4] | 0x20) == b'e' {
                Some(false)
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Parses an ASCII unsigned base-10 integer using a branchless unchecked fast path for up to 19 digits.
///
/// # Arguments
///
/// - `&str` - Trimmed ASCII decimal digit slice.
///
/// # Returns
///
/// - `Option<u64>` - Parsed `u64`, or `None` on empty/non-digit/overflow input.
#[inline(always)]
pub(crate) fn parse_u64_ascii(raw: &str) -> Option<u64> {
    let bytes: &[u8] = raw.as_bytes();
    let len: usize = bytes.len();
    if len == 0 {
        return None;
    }
    let mut acc: u64 = 0;
    if len <= 19 {
        let mut i: usize = 0;
        while i < len {
            let d: u8 = bytes[i].wrapping_sub(ASCII_ZERO);
            if d > 9 {
                return None;
            }
            acc = acc * 10 + u64::from(d);
            i += 1;
        }
        return Some(acc);
    }
    for &b in bytes {
        let d: u8 = b.wrapping_sub(ASCII_ZERO);
        if d > 9 {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add(u64::from(d))?;
    }
    Some(acc)
}

/// Finds the first occurrence of `needle` in `bytes` using 16-byte NEON/SSE2 SIMD scanning.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
/// - `u8` - Target byte to search for.
///
/// # Returns
///
/// - `Option<usize>` - Byte index of the first match, or `None`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_byte_simd(bytes: &[u8], needle: u8) -> Option<usize> {
    let len: usize = bytes.len();
    let mut i: usize = 0;
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        let v_needle: uint8x16_t = unsafe { vdupq_n_u8(needle) };
        loop {
            let chunk: uint8x16_t = unsafe { vld1q_u8(ptr.add(i)) };
            let eq: uint8x16_t = unsafe { vceqq_u8(chunk, v_needle) };
            if unsafe { vmaxvq_u8(eq) } != 0 {
                let nibbles: u64 = unsafe {
                    vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(eq), 4)),
                        0,
                    )
                };
                return Some(i + ((nibbles.trailing_zeros() as usize) >> 2));
            }
            if i + 16 >= len {
                return None;
            }
            i += 16;
            if i + 16 > len {
                i = len - 16;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        let v_needle: __m128i = unsafe { _mm_set1_epi8(needle as i8) };
        loop {
            let chunk: __m128i = unsafe { _mm_loadu_si128(ptr.add(i).cast::<__m128i>()) };
            let mask: i32 = unsafe { _mm_movemask_epi8(_mm_cmpeq_epi8(chunk, v_needle)) };
            if mask != 0 {
                return Some(i + (mask.trailing_zeros() as usize));
            }
            if i + 16 >= len {
                return None;
            }
            i += 16;
            if i + 16 > len {
                i = len - 16;
            }
        }
    }
    while i < len {
        if bytes[i] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Finds the first occurrence of either `a` or `b` in `bytes` using 16-byte NEON/SSE2 SIMD scanning.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
/// - `u8` - First target byte.
/// - `u8` - Second target byte.
///
/// # Returns
///
/// - `Option<usize>` - Byte index of the first matching byte, or `None`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_two_bytes_simd(bytes: &[u8], a: u8, b: u8) -> Option<usize> {
    let len: usize = bytes.len();
    let mut i: usize = 0;
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        let va: uint8x16_t = unsafe { vdupq_n_u8(a) };
        let vb: uint8x16_t = unsafe { vdupq_n_u8(b) };
        loop {
            let chunk: uint8x16_t = unsafe { vld1q_u8(ptr.add(i)) };
            let hit: uint8x16_t = unsafe { vorrq_u8(vceqq_u8(chunk, va), vceqq_u8(chunk, vb)) };
            if unsafe { vmaxvq_u8(hit) } != 0 {
                let nibbles: u64 = unsafe {
                    vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(hit), 4)),
                        0,
                    )
                };
                return Some(i + ((nibbles.trailing_zeros() as usize) >> 2));
            }
            if i + 16 >= len {
                return None;
            }
            i += 16;
            if i + 16 > len {
                i = len - 16;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        let va: __m128i = unsafe { _mm_set1_epi8(a as i8) };
        let vb: __m128i = unsafe { _mm_set1_epi8(b as i8) };
        loop {
            let chunk: __m128i = unsafe { _mm_loadu_si128(ptr.add(i).cast::<__m128i>()) };
            let hit: __m128i =
                unsafe { _mm_or_si128(_mm_cmpeq_epi8(chunk, va), _mm_cmpeq_epi8(chunk, vb)) };
            let mask: i32 = unsafe { _mm_movemask_epi8(hit) };
            if mask != 0 {
                return Some(i + (mask.trailing_zeros() as usize));
            }
            if i + 16 >= len {
                return None;
            }
            i += 16;
            if i + 16 > len {
                i = len - 16;
            }
        }
    }
    while i < len {
        let byte: u8 = bytes[i];
        if byte == a || byte == b {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Finds the first occurrence of `a`, `b`, or `c` in `bytes` using 16-byte NEON/SSE2 SIMD scanning.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
/// - `u8` - First target byte.
/// - `u8` - Second target byte.
/// - `u8` - Third target byte.
///
/// # Returns
///
/// - `Option<usize>` - Byte index of the first matching byte, or `None`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_three_bytes_simd(bytes: &[u8], a: u8, b: u8, c: u8) -> Option<usize> {
    let len: usize = bytes.len();
    let mut i: usize = 0;
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        let va: uint8x16_t = unsafe { vdupq_n_u8(a) };
        let vb: uint8x16_t = unsafe { vdupq_n_u8(b) };
        let vc: uint8x16_t = unsafe { vdupq_n_u8(c) };
        loop {
            let chunk: uint8x16_t = unsafe { vld1q_u8(ptr.add(i)) };
            let hit: uint8x16_t = unsafe {
                vorrq_u8(
                    vorrq_u8(vceqq_u8(chunk, va), vceqq_u8(chunk, vb)),
                    vceqq_u8(chunk, vc),
                )
            };
            if unsafe { vmaxvq_u8(hit) } != 0 {
                let nibbles: u64 = unsafe {
                    vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(hit), 4)),
                        0,
                    )
                };
                return Some(i + ((nibbles.trailing_zeros() as usize) >> 2));
            }
            if i + 16 >= len {
                return None;
            }
            i += 16;
            if i + 16 > len {
                i = len - 16;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        let va: __m128i = unsafe { _mm_set1_epi8(a as i8) };
        let vb: __m128i = unsafe { _mm_set1_epi8(b as i8) };
        let vc: __m128i = unsafe { _mm_set1_epi8(c as i8) };
        loop {
            let chunk: __m128i = unsafe { _mm_loadu_si128(ptr.add(i).cast::<__m128i>()) };
            let hit: __m128i = unsafe {
                _mm_or_si128(
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, va), _mm_cmpeq_epi8(chunk, vb)),
                    _mm_cmpeq_epi8(chunk, vc),
                )
            };
            let mask: i32 = unsafe { _mm_movemask_epi8(hit) };
            if mask != 0 {
                return Some(i + (mask.trailing_zeros() as usize));
            }
            if i + 16 >= len {
                return None;
            }
            i += 16;
            if i + 16 > len {
                i = len - 16;
            }
        }
    }
    while i < len {
        let byte: u8 = bytes[i];
        if byte == a || byte == b || byte == c {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Validates an environment variable key (`[A-Za-z_][A-Za-z0-9_]*`) using 16-byte overlapping-tail SIMD.
///
/// # Arguments
///
/// - `&str` - Candidate key name.
///
/// # Returns
///
/// - `bool` - `true` when valid.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn is_valid_key(key: &str) -> bool {
    let bytes: &[u8] = key.as_bytes();
    let len: usize = bytes.len();
    if len == 0 || !KEY_START_LUT[bytes[0] as usize] {
        return false;
    }
    let tail: &[u8] = &bytes[1..];
    let tlen: usize = tail.len();
    let mut i: usize = 0;
    #[cfg(target_arch = "aarch64")]
    if tlen >= 16 {
        let ptr: *const u8 = tail.as_ptr();
        unsafe {
            let lo_lut: uint8x16_t = vld1q_u8(NEON_ENV_KEY_LO_LUT.as_ptr());
            let hi_lut: uint8x16_t = vld1q_u8(NEON_ENV_KEY_HI_LUT.as_ptr());
            let mask_0f: uint8x16_t = vdupq_n_u8(0x0F);
            loop {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(i));
                let ok: uint8x16_t = vandq_u8(
                    vqtbl1q_u8(lo_lut, vandq_u8(chunk, mask_0f)),
                    vqtbl1q_u8(hi_lut, vshrq_n_u8::<4>(chunk)),
                );
                if vminvq_u8(ok) == 0 {
                    return false;
                }
                if i + 16 >= tlen {
                    return true;
                }
                i += 16;
                if i + 16 > tlen {
                    i = tlen - 16;
                }
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    if tlen >= 16 {
        let ptr: *const u8 = tail.as_ptr();
        unsafe {
            let vua: __m128i = _mm_set1_epi8((b'A' - 1) as i8);
            let vuz: __m128i = _mm_set1_epi8((b'Z' + 1) as i8);
            let vla: __m128i = _mm_set1_epi8((b'a' - 1) as i8);
            let vlz: __m128i = _mm_set1_epi8((b'z' + 1) as i8);
            let v0: __m128i = _mm_set1_epi8((b'0' - 1) as i8);
            let v9: __m128i = _mm_set1_epi8((b'9' + 1) as i8);
            let vunder: __m128i = _mm_set1_epi8(b'_' as i8);
            loop {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(i).cast::<__m128i>());
                let is_upper: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(chunk, vua), _mm_cmplt_epi8(chunk, vuz));
                let is_lower: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(chunk, vla), _mm_cmplt_epi8(chunk, vlz));
                let is_digit: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(chunk, v0), _mm_cmplt_epi8(chunk, v9));
                let ok: __m128i = _mm_or_si128(
                    _mm_or_si128(is_upper, is_lower),
                    _mm_or_si128(is_digit, _mm_cmpeq_epi8(chunk, vunder)),
                );
                if _mm_movemask_epi8(ok) != 0xFFFF {
                    return false;
                }
                if i + 16 >= tlen {
                    return true;
                }
                i += 16;
                if i + 16 > tlen {
                    i = tlen - 16;
                }
            }
        }
    }
    while i + 4 <= tlen {
        if !(KEY_CONT_LUT[tail[i] as usize]
            & KEY_CONT_LUT[tail[i + 1] as usize]
            & KEY_CONT_LUT[tail[i + 2] as usize]
            & KEY_CONT_LUT[tail[i + 3] as usize])
        {
            return false;
        }
        i += 4;
    }
    while i < tlen {
        if !KEY_CONT_LUT[tail[i] as usize] {
            return false;
        }
        i += 1;
    }
    true
}

/// Strips an inline `" #..."` comment from an unquoted `.env` value starting from byte offset `start_offset`.
///
/// # Arguments
///
/// - `&str` - Trimmed unquoted value slice.
/// - `usize` - First candidate byte offset (`>= 1`) where `'#'` may appear.
///
/// # Returns
///
/// - `&str` - Value slice with any trailing `" #..."` comment removed.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn strip_inline_comment_from(val: &str, start_offset: usize) -> &str {
    let bytes: &[u8] = val.as_bytes();
    let mut offset: usize = start_offset.max(1);
    while offset < bytes.len() {
        let Some(rel) = find_byte_simd(&bytes[offset..], b'#') else {
            break;
        };
        let pos: usize = offset + rel;
        if bytes[pos - 1] == b' ' {
            return val[..pos - 1].trim_ascii_end();
        }
        offset = pos + 1;
    }
    val
}

/// Strips an inline `" #..."` comment from an unquoted `.env` value using 16-byte SIMD `#` scanning.
///
/// # Arguments
///
/// - `&str` - Trimmed unquoted value slice.
///
/// # Returns
///
/// - `&str` - Value slice with any trailing `" #..."` comment removed.
#[cfg(test)]
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn strip_inline_comment(val: &str) -> &str {
    strip_inline_comment_from(val, 1)
}

/// Finds the first `${` interpolation opener inside `bytes` using 16-byte SIMD `$` scanning.
///
/// # Arguments
///
/// - `&[u8]` - Input UTF-8 byte slice.
///
/// # Returns
///
/// - `Option<usize>` - Byte index of the `$` in `${`, or `None`.
#[inline(always)]
pub(crate) fn find_interp_open_simd(bytes: &[u8]) -> Option<usize> {
    let mut offset: usize = 0;
    let len: usize = bytes.len();
    while offset + 1 < len {
        let rel: usize = find_byte_simd(&bytes[offset..], ASCII_DOLLAR)?;
        let pos: usize = offset + rel;
        if pos + 1 < len && bytes[pos + 1] == b'{' {
            return Some(pos);
        }
        offset = pos + 1;
    }
    None
}

/// Expands `${VAR}` placeholders using `lookup` and OS environment variables in a single SIMD scan.
///
/// # Arguments
///
/// - `&str` - Raw value text.
/// - `&dyn Fn(&str) -> Option<&'a str>` - Lookup callback returning already-parsed values by key.
///
/// # Returns
///
/// - `String` - Interpolated string.
#[inline]
pub(crate) fn interp_dyn<'a>(raw: &str, f: &dyn Fn(&str) -> Option<&'a str>) -> String {
    let Some(first_idx) = find_interp_open_simd(raw.as_bytes()) else {
        return raw.to_owned();
    };
    let mut out: String = String::with_capacity(raw.len());
    out.push_str(&raw[..first_idx]);
    let mut rest: &str = &raw[first_idx + 2..];
    loop {
        if let Some(close) = find_byte_simd(rest.as_bytes(), b'}') {
            let key: &str = rest[..close].trim_ascii();
            if let Some(val) = f(key) {
                out.push_str(val);
            } else if let Ok(val) = env::var(key) {
                out.push_str(&val);
            }
            rest = &rest[close + 1..];
        } else {
            out.push_str(INTERP_OPEN);
            break;
        }
        let Some(next_idx) = find_interp_open_simd(rest.as_bytes()) else {
            break;
        };
        out.push_str(&rest[..next_idx]);
        rest = &rest[next_idx + 2..];
    }
    out.push_str(rest);
    out
}

/// Expands `${VAR}` placeholders on a `Cow<str>` without re-allocating owned strings that have no `$`.
///
/// # Arguments
///
/// - `Cow<'_, str>` - Borrowed or owned unescaped value.
/// - `&dyn Fn(&str) -> Option<&'a str>` - Lookup function returning already-parsed values by key.
///
/// # Returns
///
/// - `String` - Final interpolated value.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn interp_cow<'a>(raw: Cow<'_, str>, f: &dyn Fn(&str) -> Option<&'a str>) -> String {
    if find_byte_simd(raw.as_bytes(), ASCII_DOLLAR).is_none() {
        return raw.into_owned();
    }
    interp_dyn(raw.as_ref(), f)
}

/// Parses a double-quoted `.env` value returning a zero-copy borrow when no escapes appear using 16-byte SIMD.
///
/// # Arguments
///
/// - `&'a str` - Slice starting immediately after the opening `"`.
/// - `usize` - 1-based line number for error reporting.
///
/// # Returns
///
/// - `Result<Cow<'a, str>, EnvError>` - Borrowed or unescaped value, or syntax error.
#[inline]
pub(crate) fn parse_double_quoted(raw: &str, line: usize) -> Result<Cow<'_, str>, EnvError> {
    let bytes: &[u8] = raw.as_bytes();
    let Some(i) = find_two_bytes_simd(bytes, b'"', ASCII_BACKSLASH) else {
        return Err(EnvError::Syntax {
            line,
            reason: ERR_UNCLOSED_QUOTE.to_owned(),
        });
    };
    if bytes[i] == b'"' {
        return Ok(Cow::Borrowed(&raw[..i]));
    }
    let mut out: String = String::with_capacity(raw.len());
    let mut cursor: usize = 0;
    let mut hit: usize = i;
    loop {
        out.push_str(&raw[cursor..hit]);
        if bytes[hit] == b'"' {
            return Ok(Cow::Owned(out));
        }
        let esc_pos: usize = hit + 1;
        if esc_pos >= bytes.len() {
            return Err(EnvError::Syntax {
                line,
                reason: ERR_UNCLOSED_QUOTE.to_owned(),
            });
        }
        let esc_byte: u8 = bytes[esc_pos];
        match esc_byte {
            b'n' => {
                out.push('\n');
                cursor = esc_pos + 1;
            }
            b'r' => {
                out.push('\r');
                cursor = esc_pos + 1;
            }
            b't' => {
                out.push('\t');
                cursor = esc_pos + 1;
            }
            b'"' => {
                out.push('"');
                cursor = esc_pos + 1;
            }
            b'\\' => {
                out.push('\\');
                cursor = esc_pos + 1;
            }
            _ => {
                for other in raw[esc_pos..].chars().take(1) {
                    out.push('\\');
                    out.push(other);
                    cursor = esc_pos + other.len_utf8();
                }
            }
        }
        let Some(rel) = find_two_bytes_simd(&bytes[cursor..], b'"', ASCII_BACKSLASH) else {
            return Err(EnvError::Syntax {
                line,
                reason: ERR_UNCLOSED_QUOTE.to_owned(),
            });
        };
        hit = cursor + rel;
    }
}

/// Splits and validates one non-empty, non-comment `.env` line into `(key, trimmed_raw_value)`.
///
/// # Arguments
///
/// - `&str` - Raw trimmed non-empty line.
/// - `usize` - 1-based line number for error reporting.
///
/// # Returns
///
/// - `Result<(&str, &str), EnvError>` - Validated key slice and trimmed raw value slice.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn split_env_key_value(trimmed: &str, line_no: usize) -> Result<(&str, &str), EnvError> {
    let body: &str = match trimmed.strip_prefix(EXPORT_PREFIX) {
        Some(rest) => rest.trim_ascii_start(),
        None => trimmed,
    };
    let Some(eq_idx) = find_byte_simd(body.as_bytes(), b'=') else {
        return Err(EnvError::Syntax {
            line: line_no,
            reason: ERR_MISSING_EQ.to_owned(),
        });
    };
    let key: &str = body[..eq_idx].trim_ascii();
    if !is_valid_key(key) {
        return Err(EnvError::Syntax {
            line: line_no,
            reason: ERR_INVALID_KEY.to_owned(),
        });
    }
    Ok((key, body[eq_idx + 1..].trim_ascii()))
}

/// Copies `src` into `dst` reusing existing heap capacity whenever possible.
///
/// # Arguments
///
/// - `&mut String` - Destination string slot.
/// - `&str` - New value slice.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn assign_str_reusing(dst: &mut String, src: &str) {
    if dst.as_str() != src {
        dst.clear();
        dst.push_str(src);
    }
}

/// Parses one trimmed raw `.env` value slice into a zero-copy [`Cow`] when no escape or `${VAR}` expansion occurs.
///
/// # Arguments
///
/// - `&'a str` - Trimmed raw value slice after `=`.
/// - `&EnvLookup<'b>` - Lookup function returning already-parsed values by key.
/// - `usize` - 1-based line number for error reporting.
///
/// # Returns
///
/// - `EnvValueResult<'a>` - Borrowed or owned final parsed value, or syntax error.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn parse_env_value_cow<'a, 'b>(
    val_trim: &'a str,
    lookup: &EnvLookup<'b>,
    line_no: usize,
) -> EnvValueResult<'a> {
    match val_trim.as_bytes().first().copied() {
        Some(b'\'') => {
            let after_sq: &'a str = &val_trim[1..];
            let Some(end) = find_byte_simd(after_sq.as_bytes(), b'\'') else {
                return Err(EnvError::Syntax {
                    line: line_no,
                    reason: ERR_UNCLOSED_QUOTE.to_owned(),
                });
            };
            Ok(Cow::Borrowed(&after_sq[..end]))
        }
        Some(b'"') => {
            let inner: &'a str = &val_trim[1..];
            let ibytes: &[u8] = inner.as_bytes();
            let Some(pos) = find_three_bytes_simd(ibytes, b'"', ASCII_BACKSLASH, ASCII_DOLLAR)
            else {
                return Err(EnvError::Syntax {
                    line: line_no,
                    reason: ERR_UNCLOSED_QUOTE.to_owned(),
                });
            };
            if ibytes[pos] == b'"' {
                return Ok(Cow::Borrowed(&inner[..pos]));
            }
            let unescaped: Cow<'a, str> = parse_double_quoted(inner, line_no)?;
            Ok(Cow::Owned(interp_cow(unescaped, lookup)))
        }
        _ => {
            let vbytes: &[u8] = val_trim.as_bytes();
            let Some(first_special) = find_two_bytes_simd(vbytes, b'#', ASCII_DOLLAR) else {
                return Ok(Cow::Borrowed(val_trim));
            };
            if vbytes[first_special] == b'#' {
                let no_comment: &'a str = strip_inline_comment_from(val_trim, first_special);
                if no_comment.len() <= first_special {
                    return Ok(Cow::Borrowed(no_comment));
                }
                return Ok(Cow::Owned(interp_cow(Cow::Borrowed(no_comment), lookup)));
            }
            let no_comment: &'a str = strip_inline_comment_from(val_trim, first_special + 1);
            Ok(Cow::Owned(interp_dyn(no_comment, lookup)))
        }
    }
}

/// Iterates `.env` lines using 16-byte SIMD `'\n'` scanning instead of scalar `str::lines()`.
///
/// # Arguments
///
/// - `&str` - `.env` document text.
/// - `F` - Callback invoked with `(1_based_line_no, trimmed_non_empty_non_comment_line)`.
///
/// # Returns
///
/// - `Result<(), EnvError>` - `Ok(())` or first syntax error from `on_line`.
#[inline]
pub(crate) fn for_each_dotenv_line<F>(content: &str, mut on_line: F) -> Result<(), EnvError>
where
    F: FnMut(usize, &str) -> Result<(), EnvError>,
{
    let bytes: &[u8] = content.as_bytes();
    let len: usize = bytes.len();
    let mut pos: usize = 0;
    let mut line_no: usize = 0;
    while pos < len {
        line_no += 1;
        let line_end: usize = match find_byte_simd(&bytes[pos..], b'\n') {
            Some(rel) => pos + rel,
            None => len,
        };
        let trimmed: &str = content[pos..line_end].trim_ascii();
        pos = if line_end < len { line_end + 1 } else { len };
        if trimmed.is_empty() || trimmed.as_bytes()[0] == b'#' {
            continue;
        }
        on_line(line_no, trimmed)?;
    }
    Ok(())
}

/// Parses `.env` text directly into `out` without allocating an intermediate `BTreeMap`.
///
/// # Arguments
///
/// - `&str` - `.env` document content.
/// - `&mut HashMapXxHash3_64<String, String>` - Destination O(1) map updated in place.
///
/// # Returns
///
/// - `Result<(), EnvError>` - `Ok(())` on success or syntax error.
pub(crate) fn parse_dotenv_into_map(
    content: &str,
    out: &mut HashMapXxHash3_64<String, String>,
) -> Result<(), EnvError> {
    let was_empty: bool = out.is_empty();
    let est_entries: usize = content.len() / 20;
    if est_entries > out.capacity() {
        out.reserve(est_entries - out.len());
    }
    if was_empty {
        return for_each_dotenv_line(content, |line_no: usize, trimmed: &str| {
            let (key, val_trim): (&str, &str) = split_env_key_value(trimmed, line_no)?;
            let value: Cow<'_, str> =
                parse_env_value_cow(val_trim, &|k: &str| out.get(k).map(String::as_str), line_no)?;
            let _: Option<String> = out.insert(key.to_owned(), value.into_owned());
            Ok(())
        });
    }
    for_each_dotenv_line(content, |line_no: usize, trimmed: &str| {
        let (key, val_trim): (&str, &str) = split_env_key_value(trimmed, line_no)?;
        let value: Cow<'_, str> =
            parse_env_value_cow(val_trim, &|k: &str| out.get(k).map(String::as_str), line_no)?;
        if let Some(slot) = out.get_mut(key) {
            assign_str_reusing(slot, value.as_ref());
        } else {
            let _: Option<String> = out.insert(key.to_owned(), value.into_owned());
        }
        Ok(())
    })
}
