use super::*;

/// Parses an ASCII unsigned base-10 integer without generic radix parsing overhead.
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
    if bytes.is_empty() {
        return None;
    }
    let mut acc: u64 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc
            .checked_mul(10)?
            .checked_add(u64::from(b - ASCII_ZERO))?;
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
            let vua: uint8x16_t = vdupq_n_u8(b'A');
            let vuz: uint8x16_t = vdupq_n_u8(b'Z');
            let vla: uint8x16_t = vdupq_n_u8(b'a');
            let vlz: uint8x16_t = vdupq_n_u8(b'z');
            let v0: uint8x16_t = vdupq_n_u8(b'0');
            let v9: uint8x16_t = vdupq_n_u8(b'9');
            let vunder: uint8x16_t = vdupq_n_u8(b'_');
            loop {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(i));
                let is_upper: uint8x16_t = vandq_u8(vcgeq_u8(chunk, vua), vcleq_u8(chunk, vuz));
                let is_lower: uint8x16_t = vandq_u8(vcgeq_u8(chunk, vla), vcleq_u8(chunk, vlz));
                let is_digit: uint8x16_t = vandq_u8(vcgeq_u8(chunk, v0), vcleq_u8(chunk, v9));
                let ok: uint8x16_t = vorrq_u8(
                    vorrq_u8(is_upper, is_lower),
                    vorrq_u8(is_digit, vceqq_u8(chunk, vunder)),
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
    while i < tlen {
        if !KEY_CONT_LUT[tail[i] as usize] {
            return false;
        }
        i += 1;
    }
    true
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
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn strip_inline_comment(val: &str) -> &str {
    let bytes: &[u8] = val.as_bytes();
    let mut offset: usize = 1;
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
    let Some(first_dollar) = find_byte_simd(raw.as_bytes(), ASCII_DOLLAR) else {
        return raw.to_owned();
    };
    let Some(rel_open) = raw[first_dollar..].find(INTERP_OPEN) else {
        return raw.to_owned();
    };
    let first_idx: usize = first_dollar + rel_open;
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
        let Some(next_idx) = rest.find(INTERP_OPEN) else {
            break;
        };
        out.push_str(&rest[..next_idx]);
        rest = &rest[next_idx + 2..];
    }
    out.push_str(rest);
    out
}

/// Expands `${VAR}` placeholders using `lookup` and OS environment variables in a single SIMD scan.
///
/// # Arguments
///
/// - `&str` - Raw value text.
/// - `F` - Lookup function returning already-parsed values by key.
///
/// # Returns
///
/// - `String` - Interpolated string.
#[inline]
pub(crate) fn interpolate_with<'a, F>(raw: &str, lookup: F) -> String
where
    F: Fn(&str) -> Option<&'a str>,
{
    interp_dyn(raw, &lookup)
}

/// Expands `${VAR}` placeholders on a `Cow<str>` without re-allocating owned strings that have no `$`.
///
/// # Arguments
///
/// - `Cow<'b, str>` - Borrowed or owned unescaped value.
/// - `F` - Lookup function returning already-parsed values by key.
///
/// # Returns
///
/// - `String` - Final interpolated value.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn interpolate_cow<'a, 'b, F>(raw: Cow<'b, str>, lookup: F) -> String
where
    F: Fn(&str) -> Option<&'a str>,
{
    if find_byte_simd(raw.as_bytes(), ASCII_DOLLAR).is_none() {
        return raw.into_owned();
    }
    interpolate_with(raw.as_ref(), lookup)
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
    out.push_str(&raw[..i]);
    let mut chars: Chars<'_> = raw[i..].chars();
    while let Some(ch) = chars.next() {
        if ch == '"' {
            return Ok(Cow::Owned(out));
        }
        if ch == '\\' {
            let Some(esc) = chars.next() else {
                return Err(EnvError::Syntax {
                    line,
                    reason: ERR_UNCLOSED_QUOTE.to_owned(),
                });
            };
            match esc {
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                other => {
                    out.push('\\');
                    out.push(other);
                }
            }
        } else {
            out.push(ch);
        }
    }
    Err(EnvError::Syntax {
        line,
        reason: ERR_UNCLOSED_QUOTE.to_owned(),
    })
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
    let body: &str = trimmed
        .strip_prefix(EXPORT_PREFIX)
        .unwrap_or(trimmed)
        .trim_ascii_start();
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

/// Parses one trimmed raw `.env` value slice into an owned `String` with quote, comment, and `${VAR}` handling.
///
/// # Arguments
///
/// - `&str` - Trimmed raw value slice after `=`.
/// - `usize` - 1-based line number for error reporting.
/// - `F` - Lookup function returning already-parsed values by key.
///
/// # Returns
///
/// - `Result<String, EnvError>` - Final parsed value string or syntax error.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn parse_env_value<'a, F>(
    val_trim: &str,
    line_no: usize,
    lookup: F,
) -> Result<String, EnvError>
where
    F: Fn(&str) -> Option<&'a str>,
{
    match val_trim.as_bytes().first().copied() {
        Some(b'\'') => {
            let after_sq: &str = &val_trim[1..];
            let Some(end) = find_byte_simd(after_sq.as_bytes(), b'\'') else {
                return Err(EnvError::Syntax {
                    line: line_no,
                    reason: ERR_UNCLOSED_QUOTE.to_owned(),
                });
            };
            Ok(after_sq[..end].to_owned())
        }
        Some(b'"') => {
            let unescaped: Cow<'_, str> = parse_double_quoted(&val_trim[1..], line_no)?;
            Ok(interpolate_cow(unescaped, lookup))
        }
        _ => {
            let no_comment: &str = strip_inline_comment(val_trim);
            Ok(interpolate_cow(Cow::Borrowed(no_comment), lookup))
        }
    }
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
    let est_entries: usize = content.len() / 32;
    if est_entries > out.capacity() {
        out.reserve(est_entries - out.len());
    }
    for (idx, raw_line) in content.lines().enumerate() {
        let trimmed: &str = raw_line.trim_ascii();
        if trimmed.is_empty() || trimmed.as_bytes()[0] == b'#' {
            continue;
        }
        let line_no: usize = idx + 1;
        let (key, val_trim): (&str, &str) = split_env_key_value(trimmed, line_no)?;
        let value: String =
            parse_env_value(val_trim, line_no, |k: &str| out.get(k).map(String::as_str))?;
        let _: Option<String> = out.insert(key.to_owned(), value);
    }
    Ok(())
}
