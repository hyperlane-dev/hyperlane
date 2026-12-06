/// The last byte of the control range, which may not appear in a cookie.
pub(crate) const COOKIE_CTL_LAST: u8 = 0x1F;

/// The delete byte, which may not appear in a cookie.
pub(crate) const COOKIE_DELETE: u8 = 0x7F;

/// The quote byte, which may not appear in a cookie value.
pub(crate) const COOKIE_VALUE_FORBIDDEN_QUOTE: u8 = 0x22;

/// The comma byte, which may not appear in a cookie value.
pub(crate) const COOKIE_VALUE_FORBIDDEN_COMMA: u8 = 0x2C;

/// The semicolon byte, which may not appear in a cookie value.
pub(crate) const COOKIE_VALUE_FORBIDDEN_SEMICOLON: u8 = 0x3B;

/// The backslash byte, which may not appear in a cookie value.
pub(crate) const COOKIE_VALUE_FORBIDDEN_BACKSLASH: u8 = 0x5C;

/// Minus sign byte prefixed onto negative `Max-Age` cookie attribute values.
pub(crate) const COOKIE_MINUS_SIGN: u8 = b'-';

/// 256-entry lookup table identifying valid RFC 2616 / RFC 6265 token bytes in O(1).
pub(crate) const COOKIE_TOKEN_LUT: [bool; 256] = {
    let mut table: [bool; 256] = [false; 256];
    let mut b: usize = 0;
    while b < 256 {
        let byte: u8 = b as u8;
        let is_alnum: bool = byte.is_ascii_alphanumeric();
        let is_punct: bool = matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        );
        table[b] = is_alnum || is_punct;
        b += 1;
    }
    table
};

/// 256-entry lookup table identifying forbidden bytes in a `Set-Cookie` value in O(1).
pub(crate) const COOKIE_VALUE_FORBIDDEN_LUT: [bool; 256] = {
    let mut table: [bool; 256] = [false; 256];
    let mut b: usize = 0;
    while b < 256 {
        let byte: u8 = b as u8;
        table[b] = byte <= COOKIE_CTL_LAST
            || byte == COOKIE_DELETE
            || byte == COOKIE_VALUE_FORBIDDEN_SEMICOLON
            || byte == COOKIE_VALUE_FORBIDDEN_COMMA
            || byte == COOKIE_VALUE_FORBIDDEN_QUOTE
            || byte == COOKIE_VALUE_FORBIDDEN_BACKSLASH;
        b += 1;
    }
    table
};
