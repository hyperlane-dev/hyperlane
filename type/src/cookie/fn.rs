use super::*;

/// Trims leading and trailing whitespace using an ASCII fast path with Unicode fallback.
///
/// # Arguments
///
/// - `&str` - Input string slice.
///
/// # Returns
///
/// - `&str` - Trimmed slice matching `str::trim`.
#[inline(always)]
pub(crate) fn trim_cookie_slice(input: &str) -> &str {
    let bytes: &[u8] = input.as_bytes();
    let mut start: usize = 0;
    let mut end: usize = bytes.len();
    while start < end && bytes[start].is_ascii_whitespace() {
        start += 1;
    }
    while end > start && bytes[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    if start < end && (bytes[start] >= 0x80 || bytes[end - 1] >= 0x80) {
        return input[start..end].trim();
    }
    // SAFETY: `start` and `end` only advance past single-byte ASCII characters.
    unsafe { from_utf8_unchecked(&bytes[start..end]) }
}

/// Reports whether `bytes` contains any RFC 6265 control byte (`<= 0x1F` or `0x7F`) using 16-byte SIMD.
///
/// # Arguments
///
/// - `&[u8]` - Byte slice to inspect.
///
/// # Returns
///
/// - `bool` - `true` when at least one control byte is present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn has_control_byte(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let vspace: uint8x16_t = vdupq_n_u8(0x20);
            let vdel: uint8x16_t = vdupq_n_u8(COOKIE_DELETE);
            let mut pos: usize = 0;
            while pos + 16 < len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(pos));
                let bad: uint8x16_t = vorrq_u8(vcltq_u8(chunk, vspace), vceqq_u8(chunk, vdel));
                if vmaxvq_u8(bad) != 0 {
                    return true;
                }
                pos += 16;
            }
            let tail: uint8x16_t = vld1q_u8(ptr.add(len - 16));
            let bad: uint8x16_t = vorrq_u8(vcltq_u8(tail, vspace), vceqq_u8(tail, vdel));
            return vmaxvq_u8(bad) != 0;
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let vneg1: __m128i = _mm_set1_epi8(-1);
            let vspace: __m128i = _mm_set1_epi8(0x20);
            let vdel: __m128i = _mm_set1_epi8(COOKIE_DELETE as i8);
            let mut pos: usize = 0;
            while pos + 16 < len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(pos).cast::<__m128i>());
                let lt_sp: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(chunk, vneg1), _mm_cmplt_epi8(chunk, vspace));
                let bad: __m128i = _mm_or_si128(lt_sp, _mm_cmpeq_epi8(chunk, vdel));
                if _mm_movemask_epi8(bad) != 0 {
                    return true;
                }
                pos += 16;
            }
            let tail: __m128i = _mm_loadu_si128(ptr.add(len - 16).cast::<__m128i>());
            let lt_sp: __m128i =
                _mm_and_si128(_mm_cmpgt_epi8(tail, vneg1), _mm_cmplt_epi8(tail, vspace));
            let bad: __m128i = _mm_or_si128(lt_sp, _mm_cmpeq_epi8(tail, vdel));
            return _mm_movemask_epi8(bad) != 0;
        }
    }
    let mut pos: usize = 0;
    while pos < len {
        if is_control_byte(bytes[pos]) {
            return true;
        }
        pos += 1;
    }
    false
}

/// Reports whether a cookie name may appear in a `Set-Cookie` header.
///
/// RFC 6265 Section 4.1.1 takes the name from the token production of
/// RFC 2616 Section 2.2, which admits the letters, the digits and a fixed
/// set of punctuation, and refuses the controls, the whitespace and the
/// separators. A name that carries a separator would end the name early
/// and turn the rest of it into an attribute.
///
/// # Arguments
///
/// - `&str` - The cookie name.
///
/// # Returns
///
/// - `bool` - `true` when the name is a token.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn is_cookie_name_valid(name: &str) -> bool {
    let bytes: &[u8] = name.as_bytes();
    let len: usize = bytes.len();
    if len == 0 {
        return false;
    }
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let v_hi: uint8x16_t = vld1q_u8(COOKIE_TOKEN_NIBBLE_HI.as_ptr());
            let v_lo: uint8x16_t = vld1q_u8(COOKIE_TOKEN_NIBBLE_LO.as_ptr());
            let v_0f: uint8x16_t = vdupq_n_u8(0x0F);
            let mut pos: usize = 0;
            while pos + 16 < len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(pos));
                let hi: uint8x16_t = vqtbl1q_u8(v_hi, vshrq_n_u8::<4>(chunk));
                let lo: uint8x16_t = vqtbl1q_u8(v_lo, vandq_u8(chunk, v_0f));
                if vminvq_u8(vtstq_u8(hi, lo)) == 0 {
                    return false;
                }
                pos += 16;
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
        // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let v_case: __m128i = _mm_set1_epi8(COOKIE_CASE_BIT as i8);
            let vla: __m128i = _mm_set1_epi8((b'a' - 1) as i8);
            let vlz: __m128i = _mm_set1_epi8((b'z' + 1) as i8);
            let v0: __m128i = _mm_set1_epi8((b'0' - 1) as i8);
            let v9: __m128i = _mm_set1_epi8((b'9' + 1) as i8);
            let vdash: __m128i = _mm_set1_epi8(b'-' as i8);
            let vunder: __m128i = _mm_set1_epi8(b'_' as i8);
            let mut pos: usize = 0;
            loop {
                let offset: usize = if pos + 16 < len { pos } else { len - 16 };
                let chunk: __m128i = _mm_loadu_si128(ptr.add(offset).cast::<__m128i>());
                let folded: __m128i = _mm_or_si128(chunk, v_case);
                let is_alpha: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(folded, vla), _mm_cmplt_epi8(folded, vlz));
                let is_digit: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(chunk, v0), _mm_cmplt_epi8(chunk, v9));
                let is_sep: __m128i =
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, vdash), _mm_cmpeq_epi8(chunk, vunder));
                let ok: __m128i = _mm_or_si128(is_alpha, _mm_or_si128(is_digit, is_sep));
                if _mm_movemask_epi8(ok) != 0xFFFF {
                    let mut k: usize = 0;
                    while k < 16 {
                        if !is_token_byte(bytes[offset + k]) {
                            return false;
                        }
                        k += 1;
                    }
                }
                if pos + 16 >= len {
                    return true;
                }
                pos += 16;
            }
        }
    }
    let mut pos: usize = 0;
    while pos < len {
        if !is_token_byte(bytes[pos]) {
            return false;
        }
        pos += 1;
    }
    true
}

/// Reports whether a cookie value may appear in a `Set-Cookie` header.
///
/// The value sits between the name and the end of the cookie pair, so it may
/// not carry a byte that would end the pair or the header line: a control
/// byte would end the header line and turn the rest of the cookie into a
/// second header, a semicolon would start another attribute, a comma would
/// make the header ambiguous when several cookies are folded into one field
/// as RFC 6265 Section 3 warns, and the double quote and the backslash
/// would make the value ambiguous against the quoted form of the grammar in
/// RFC 6265 Section 4.1.1.
///
/// # Arguments
///
/// - `&str` - The cookie value.
///
/// # Returns
///
/// - `bool` - `true` when the value may appear in a header.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn is_cookie_value_valid(value: &str) -> bool {
    let bytes: &[u8] = value.as_bytes();
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let vspace: uint8x16_t = vdupq_n_u8(0x20);
            let vdel: uint8x16_t = vdupq_n_u8(COOKIE_DELETE);
            let vquote: uint8x16_t = vdupq_n_u8(COOKIE_VALUE_FORBIDDEN_QUOTE);
            let vcomma: uint8x16_t = vdupq_n_u8(COOKIE_VALUE_FORBIDDEN_COMMA);
            let vsemi: uint8x16_t = vdupq_n_u8(COOKIE_VALUE_FORBIDDEN_SEMICOLON);
            let vbslash: uint8x16_t = vdupq_n_u8(COOKIE_VALUE_FORBIDDEN_BACKSLASH);
            let mut pos: usize = 0;
            while pos + 16 < len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(pos));
                let bad_ctl: uint8x16_t = vorrq_u8(vcltq_u8(chunk, vspace), vceqq_u8(chunk, vdel));
                let bad_sep: uint8x16_t = vorrq_u8(
                    vorrq_u8(vceqq_u8(chunk, vquote), vceqq_u8(chunk, vcomma)),
                    vorrq_u8(vceqq_u8(chunk, vsemi), vceqq_u8(chunk, vbslash)),
                );
                if vmaxvq_u8(vorrq_u8(bad_ctl, bad_sep)) != 0 {
                    return false;
                }
                pos += 16;
            }
            let tail: uint8x16_t = vld1q_u8(ptr.add(len - 16));
            let bad_ctl: uint8x16_t = vorrq_u8(vcltq_u8(tail, vspace), vceqq_u8(tail, vdel));
            let bad_sep: uint8x16_t = vorrq_u8(
                vorrq_u8(vceqq_u8(tail, vquote), vceqq_u8(tail, vcomma)),
                vorrq_u8(vceqq_u8(tail, vsemi), vceqq_u8(tail, vbslash)),
            );
            return vmaxvq_u8(vorrq_u8(bad_ctl, bad_sep)) == 0;
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let vneg1: __m128i = _mm_set1_epi8(-1);
            let vspace: __m128i = _mm_set1_epi8(0x20);
            let vdel: __m128i = _mm_set1_epi8(COOKIE_DELETE as i8);
            let vquote: __m128i = _mm_set1_epi8(COOKIE_VALUE_FORBIDDEN_QUOTE as i8);
            let vcomma: __m128i = _mm_set1_epi8(COOKIE_VALUE_FORBIDDEN_COMMA as i8);
            let vsemi: __m128i = _mm_set1_epi8(COOKIE_VALUE_FORBIDDEN_SEMICOLON as i8);
            let vbslash: __m128i = _mm_set1_epi8(COOKIE_VALUE_FORBIDDEN_BACKSLASH as i8);
            let mut pos: usize = 0;
            while pos + 16 < len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(pos).cast::<__m128i>());
                let lt_sp: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(chunk, vneg1), _mm_cmplt_epi8(chunk, vspace));
                let bad_ctl: __m128i = _mm_or_si128(lt_sp, _mm_cmpeq_epi8(chunk, vdel));
                let bad_sep: __m128i = _mm_or_si128(
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, vquote), _mm_cmpeq_epi8(chunk, vcomma)),
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, vsemi), _mm_cmpeq_epi8(chunk, vbslash)),
                );
                if _mm_movemask_epi8(_mm_or_si128(bad_ctl, bad_sep)) != 0 {
                    return false;
                }
                pos += 16;
            }
            let tail: __m128i = _mm_loadu_si128(ptr.add(len - 16).cast::<__m128i>());
            let lt_sp: __m128i =
                _mm_and_si128(_mm_cmpgt_epi8(tail, vneg1), _mm_cmplt_epi8(tail, vspace));
            let bad_ctl: __m128i = _mm_or_si128(lt_sp, _mm_cmpeq_epi8(tail, vdel));
            let bad_sep: __m128i = _mm_or_si128(
                _mm_or_si128(_mm_cmpeq_epi8(tail, vquote), _mm_cmpeq_epi8(tail, vcomma)),
                _mm_or_si128(_mm_cmpeq_epi8(tail, vsemi), _mm_cmpeq_epi8(tail, vbslash)),
            );
            return _mm_movemask_epi8(_mm_or_si128(bad_ctl, bad_sep)) == 0;
        }
    }
    let mut pos: usize = 0;
    while pos < len {
        if COOKIE_VALUE_FORBIDDEN_LUT[bytes[pos] as usize] {
            return false;
        }
        pos += 1;
    }
    true
}

/// Reports whether a cookie attribute value may appear in a `Set-Cookie`
/// header.
///
/// An attribute carries a date, a domain, a path or a policy, and a date
/// legitimately carries a comma and spaces, so the only bytes refused are
/// the ones that would end the header line or start another attribute.
///
/// # Arguments
///
/// - `&str` - The attribute value.
///
/// # Returns
///
/// - `bool` - `true` when the attribute value may appear in a header.
#[inline(always)]
pub(crate) fn is_cookie_attribute_valid(attribute: &str) -> bool {
    let bytes: &[u8] = attribute.as_bytes();
    let len: usize = bytes.len();
    let mut pos: usize = 0;
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let vspace: uint8x16_t = vdupq_n_u8(0x20);
            let vdel: uint8x16_t = vdupq_n_u8(COOKIE_DELETE);
            let vsemi: uint8x16_t = vdupq_n_u8(SEMICOLON_U8);
            while pos + 16 <= len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(pos));
                let bad: uint8x16_t = vorrq_u8(
                    vorrq_u8(vcltq_u8(chunk, vspace), vceqq_u8(chunk, vdel)),
                    vceqq_u8(chunk, vsemi),
                );
                if vmaxvq_u8(bad) != 0 {
                    return false;
                }
                pos += 16;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let vspace: __m128i = _mm_set1_epi8(0x20);
            let vdel: __m128i = _mm_set1_epi8(COOKIE_DELETE as i8);
            let vsemi: __m128i = _mm_set1_epi8(SEMICOLON_U8 as i8);
            while pos + 16 <= len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(pos).cast::<__m128i>());
                let bad: __m128i = _mm_or_si128(
                    _mm_or_si128(_mm_cmpgt_epi8(vspace, chunk), _mm_cmpeq_epi8(chunk, vdel)),
                    _mm_cmpeq_epi8(chunk, vsemi),
                );
                if _mm_movemask_epi8(bad) != 0 {
                    break;
                }
                pos += 16;
            }
        }
    }
    while pos < len {
        let byte: u8 = bytes[pos];
        if is_control_byte(byte) || byte == SEMICOLON_U8 {
            return false;
        }
        pos += 1;
    }
    true
}

/// Reports whether a byte is a control byte.
///
/// # Arguments
///
/// - `u8` - The byte to check.
///
/// # Returns
///
/// - `bool` - `true` when the byte is a control byte.
#[inline(always)]
pub(crate) fn is_control_byte(byte: u8) -> bool {
    byte <= COOKIE_CTL_LAST || byte == COOKIE_DELETE
}

/// Finds the first `;` or `=` byte inside `bytes` in a single 16-byte SIMD (NEON/SSE2) or scalar scan.
///
/// # Arguments
///
/// - `&[u8]` - Cookie header bytes to scan.
///
/// # Returns
///
/// - `Option<(usize, u8)>` - Relative byte offset and matched delimiter (`;` or `=`), or `None`.
#[inline(always)]
pub(crate) fn find_semi_or_eq(bytes: &[u8]) -> Option<(usize, u8)> {
    let len: usize = bytes.len();
    let mut idx: usize = 0;
    #[cfg(target_arch = "aarch64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let vsemi: uint8x16_t = vdupq_n_u8(SEMICOLON_U8);
            let veq: uint8x16_t = vdupq_n_u8(EQUAL_U8);
            while idx + 16 <= len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let hit: uint8x16_t = vorrq_u8(vceqq_u8(chunk, vsemi), vceqq_u8(chunk, veq));
                if vmaxvq_u8(hit) != 0 {
                    let nibbles: u64 = vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(hit), 4)),
                        0,
                    );
                    let pos: usize = idx + ((nibbles.trailing_zeros() as usize) >> 2);
                    return Some((pos, bytes[pos]));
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
            let vsemi: __m128i = _mm_set1_epi8(SEMICOLON_U8 as i8);
            let veq: __m128i = _mm_set1_epi8(EQUAL_U8 as i8);
            while idx + 16 <= len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let hit: __m128i =
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, vsemi), _mm_cmpeq_epi8(chunk, veq));
                let mask: i32 = _mm_movemask_epi8(hit);
                if mask != 0 {
                    let pos: usize = idx + (mask.trailing_zeros() as usize);
                    return Some((pos, bytes[pos]));
                }
                idx += 16;
            }
        }
    }
    while idx < len {
        let byte: u8 = bytes[idx];
        if byte == SEMICOLON_U8 || byte == EQUAL_U8 {
            return Some((idx, byte));
        }
        idx += 1;
    }
    None
}

/// Reports whether a byte may appear in a token.
///
/// # Arguments
///
/// - `u8` - The byte to check.
///
/// # Returns
///
/// - `bool` - `true` when the byte may appear in a token.
#[inline(always)]
pub(crate) fn is_token_byte(byte: u8) -> bool {
    COOKIE_TOKEN_LUT[byte as usize]
}
