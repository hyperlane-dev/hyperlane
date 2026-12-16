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
#[inline(always)]
pub(crate) fn is_cookie_name_valid(name: &str) -> bool {
    let bytes: &[u8] = name.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    for &byte in bytes {
        if !is_token_byte(byte) {
            return false;
        }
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
#[inline(always)]
pub(crate) fn is_cookie_value_valid(value: &str) -> bool {
    for &byte in value.as_bytes() {
        if COOKIE_VALUE_FORBIDDEN_LUT[byte as usize] {
            return false;
        }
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
    for &byte in attribute.as_bytes() {
        if is_control_byte(byte) || byte == SEMICOLON_U8 {
            return false;
        }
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
