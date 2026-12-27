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

/// ASCII case-folding bit (`0x20`).
#[cfg(target_arch = "x86_64")]
pub(crate) const COOKIE_CASE_BIT: u8 = 0x20;

/// NEON high-nibble bit selector table mapping `0..8` to `1 << h` and `8..16` to `0`.
#[cfg(target_arch = "aarch64")]
pub(crate) const COOKIE_TOKEN_NIBBLE_HI: [u8; 16] = [
    1 << 0,
    1 << 1,
    1 << 2,
    1 << 3,
    1 << 4,
    1 << 5,
    1 << 6,
    1 << 7,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
];

/// NEON low-nibble bitmask table derived at compile time from [`COOKIE_TOKEN_LUT`].
#[cfg(target_arch = "aarch64")]
pub(crate) const COOKIE_TOKEN_NIBBLE_LO: [u8; 16] = {
    let mut lut: [u8; 16] = [0u8; 16];
    let mut b: usize = 0;
    while b < 128 {
        if COOKIE_TOKEN_LUT[b] {
            lut[b & 0x0F] |= 1u8 << (b >> 4);
        }
        b += 1;
    }
    lut
};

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
