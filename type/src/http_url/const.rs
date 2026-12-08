/// Fast-path URL scheme prefix for plaintext HTTP.
pub(crate) const URL_PREFIX_HTTP: &str = "http://";

/// Fast-path URL scheme prefix for HTTPS.
pub(crate) const URL_PREFIX_HTTPS: &str = "https://";

/// Default TCP port omitted from `HttpUrlComponents::port` for `http` URLs.
pub(crate) const URL_DEFAULT_PORT_HTTP: u16 = 80;

/// Default TCP port omitted from `HttpUrlComponents::port` for `https` URLs.
pub(crate) const URL_DEFAULT_PORT_HTTPS: u16 = 443;

/// Punycode label prefix deferred to the full WHATWG URL parser.
pub(crate) const URL_PUNYCODE_PREFIX: &[u8] = b"xn--";

/// ASCII hyphen byte allowed inside hostname labels.
pub(crate) const URL_HYPHEN_U8: u8 = b'-';

/// Bitflag marking ASCII bytes valid in a fast-path lowercase hostname.
pub(crate) const URL_MASK_HOST: u8 = 0x01;

/// Bitflag marking ASCII bytes valid in a fast-path URL path without percent-encoding.
pub(crate) const URL_MASK_PATH: u8 = 0x02;

/// Bitflag marking ASCII bytes valid in a fast-path URL query without percent-encoding.
pub(crate) const URL_MASK_QUERY: u8 = 0x04;

/// Bitflag marking ASCII bytes valid in a fast-path URL fragment without percent-encoding.
pub(crate) const URL_MASK_FRAGMENT: u8 = 0x08;

/// Compile-time lookup table of fast-path safe ASCII URL bytes by component bitmask.
pub(crate) const URL_FAST_CHAR_MASK: [u8; 256] = {
    let mut table: [u8; 256] = [0; 256];
    let mut idx: usize = 0;
    while idx < 256 {
        let byte: u8 = idx as u8;
        let mut mask: u8 = 0;
        if byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'.' || byte == b'-' {
            mask |= URL_MASK_HOST;
        }
        if matches!(byte, 0x21..=0x7e) {
            let bad_common: bool = byte == b'"' || byte == b'<' || byte == b'>';
            let bad_path_extra: bool = byte == b'#'
                || byte == b'%'
                || byte == b'?'
                || byte == b'\\'
                || byte == b'^'
                || byte == b'`'
                || byte == b'{'
                || byte == b'}';
            if !bad_common && !bad_path_extra {
                mask |= URL_MASK_PATH;
            }
            if !bad_common && byte != b'#' {
                mask |= URL_MASK_QUERY;
            }
            if !bad_common && byte != b'`' {
                mask |= URL_MASK_FRAGMENT;
            }
        }
        table[idx] = mask;
        idx += 1;
    }
    table
};
