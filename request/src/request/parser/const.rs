/// The URL query separator.
pub(crate) const URL_QUERY: char = '?';

/// The URL authority and path separator.
pub(crate) const URL_SLASH: char = '/';

/// The last ASCII decimal digit.
pub(crate) const ASCII_NINE: u8 = b'9';

/// The first ASCII decimal digit.
pub(crate) const ASCII_ZERO: u8 = b'0';

/// The supported cleartext HTTP URL scheme.
pub(crate) const HTTP_SCHEME: &str = "http";

/// The URL fragment separator.
pub(crate) const URL_FRAGMENT: char = '#';

/// An ambiguous special-scheme authority separator.
pub(crate) const URL_BACKSLASH: char = '\\';

/// The required HTTP URL scheme and authority delimiter.
pub(crate) const SCHEME_SEPARATOR: &str = "://";

/// The prefix identifying the response status line.
pub(crate) const HTTP_STATUS_PREFIX: &[u8] = b"HTTP/";

/// The status code offset after the HTTP-version token and its space.
pub(crate) const HTTP_STATUS_CODE_OFFSET: usize = 9;

/// 256-byte lookup table marking valid RFC 9110 HTTP field-name token bytes.
pub(crate) const HEADER_NAME_TOKEN_TABLE: [bool; 256] = {
    let mut table: [bool; 256] = [false; 256];
    let mut i: usize = 0;
    while i < 256 {
        let b: u8 = i as u8;
        table[i] = b.is_ascii_alphanumeric()
            || matches!(
                b,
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
        i += 1;
    }
    table
};

/// 256-byte lookup table mapping valid RFC 9110 field-name token bytes to lowercase ASCII (or `0` when invalid).
pub(crate) const HEADER_NAME_LOWER_TABLE: [u8; 256] = {
    let mut table: [u8; 256] = [0; 256];
    let mut i: usize = 0;
    while i < 256 {
        if HEADER_NAME_TOKEN_TABLE[i] {
            table[i] = (i as u8).to_ascii_lowercase();
        }
        i += 1;
    }
    table
};

/// Maximum response header name length lowercased on the stack without heap allocation.
pub(crate) const STACK_RESP_HEADER_KEY_LIMIT: usize = 64;

/// ASCII case-folding bit (`0x20`).
#[cfg(target_arch = "x86_64")]
pub(crate) const PARSER_CASE_BIT: u8 = 0x20;

/// NEON high-nibble bit selector table mapping `0..8` to `1 << h` and `8..16` to `0`.
#[cfg(target_arch = "aarch64")]
pub(crate) const HEADER_TCHAR_NIBBLE_HI: [u8; 16] = [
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

/// NEON low-nibble bitmask table derived at compile time from [`HEADER_NAME_TOKEN_TABLE`].
#[cfg(target_arch = "aarch64")]
pub(crate) const HEADER_TCHAR_NIBBLE_LO: [u8; 16] = {
    let mut lut: [u8; 16] = [0u8; 16];
    let mut b: usize = 0;
    while b < 128 {
        if HEADER_NAME_TOKEN_TABLE[b] {
            lut[b & 0x0F] |= 1u8 << (b >> 4);
        }
        b += 1;
    }
    lut
};

/// The error for a malformed outgoing header.
pub(crate) const INVALID_REQUEST_HEADER: &str = "Invalid HTTP request header";

/// The maximum accepted size of one buffered response chunk.
pub(crate) const MAX_RESPONSE_CHUNK_SIZE: usize = 64 * 1024 * 1024;

/// The maximum accepted size of an HTTP response header block.
pub(crate) const MAX_RESPONSE_HEAD_BYTES: usize = 64 * 1024;

/// The maximum accepted total size of a buffered HTTP response body.
pub(crate) const MAX_RESPONSE_BODY_BYTES: usize = 64 * 1024 * 1024;

/// The maximum number of consecutive 1xx interim responses accepted before failing.
pub(crate) const MAX_INTERIM_RESPONSES: usize = 16;

/// The error for invalid or conflicting response framing.
pub(crate) const INVALID_RESPONSE_FRAMING: &str = "Invalid or ambiguous HTTP response framing";

/// The error for an HTTP response that exceeds the configured head or body cap.
pub(crate) const RESPONSE_TOO_LARGE: &str = "HTTP response exceeds maximum allowed size";

/// The error for an excessive sequence of 1xx interim responses.
pub(crate) const TOO_MANY_INTERIM_RESPONSES: &str = "Too many interim HTTP responses";

/// ASCII `'0'` byte boundary for chunk-size hex parsing.
pub(crate) const PARSER_HEX_ZERO: u8 = b'0';

/// ASCII `'9'` byte boundary for chunk-size hex parsing.
pub(crate) const PARSER_HEX_NINE: u8 = b'9';

/// ASCII `'a'` byte boundary for chunk-size hex parsing.
pub(crate) const PARSER_HEX_LOWER_A: u8 = b'a';

/// ASCII `'f'` byte boundary for chunk-size hex parsing.
pub(crate) const PARSER_HEX_LOWER_F: u8 = b'f';

/// ASCII `'A'` byte boundary for chunk-size hex parsing.
pub(crate) const PARSER_HEX_UPPER_A: u8 = b'A';

/// ASCII `'F'` byte boundary for chunk-size hex parsing.
pub(crate) const PARSER_HEX_UPPER_F: u8 = b'F';

/// Sentinel byte in [`PARSER_HEX_LUT`] indicating an invalid hexadecimal character.
pub(crate) const PARSER_HEX_INVALID: u8 = 0xFF;

/// Maximum ASCII decimal digit count guaranteed not to overflow `u64` without checked arithmetic.
pub(crate) const FAST_DECIMAL_MAX_DIGITS: usize = 18;

/// 256-entry lookup table mapping ASCII hexadecimal bytes to `0..=15` (or [`PARSER_HEX_INVALID`]).
pub(crate) const PARSER_HEX_LUT: [u8; 256] = {
    let mut table: [u8; 256] = [PARSER_HEX_INVALID; 256];
    let mut idx: usize = 0;
    while idx < 256 {
        let byte: u8 = idx as u8;
        if byte >= PARSER_HEX_ZERO && byte <= PARSER_HEX_NINE {
            table[idx] = byte - PARSER_HEX_ZERO;
        } else if byte >= PARSER_HEX_LOWER_A && byte <= PARSER_HEX_LOWER_F {
            table[idx] = byte - PARSER_HEX_LOWER_A + 10;
        } else if byte >= PARSER_HEX_UPPER_A && byte <= PARSER_HEX_UPPER_F {
            table[idx] = byte - PARSER_HEX_UPPER_A + 10;
        }
        idx += 1;
    }
    table
};

/// Canonical ASCII reason phrase bytes for HTTP `200 OK`.
pub(crate) const REASON_OK_BYTES: &[u8] = b"OK";

/// Canonical reason phrase string for HTTP `200 OK`.
pub(crate) const REASON_OK_STR: &str = "OK";

/// Fast-path HTTP/1.1 `200 OK` status line with CRLF terminator.
pub(crate) const FAST_HTTP11_200_OK_CRLF: &[u8] = b"HTTP/1.1 200 OK\r\n";

/// Canonical `Content-Type:` response header prefix bytes.
pub(crate) const RESP_HDR_CONTENT_TYPE: &[u8] = b"Content-Type:";

/// Canonical `Content-Length:` response header prefix bytes.
pub(crate) const RESP_HDR_CONTENT_LENGTH: &[u8] = b"Content-Length:";

/// Canonical `Connection:` response header prefix bytes.
pub(crate) const RESP_HDR_CONNECTION: &[u8] = b"Connection:";

/// Canonical `Cache-Control:` response header prefix bytes.
pub(crate) const RESP_HDR_CACHE_CONTROL: &[u8] = b"Cache-Control:";

/// Canonical `Content-Encoding:` response header prefix bytes.
pub(crate) const RESP_HDR_CONTENT_ENCODING: &[u8] = b"Content-Encoding:";

/// Canonical `Date:` response header prefix bytes.
pub(crate) const RESP_HDR_DATE: &[u8] = b"Date:";

/// Canonical `Server:` response header prefix bytes.
pub(crate) const RESP_HDR_SERVER: &[u8] = b"Server:";

/// Canonical `Set-Cookie:` response header prefix bytes.
pub(crate) const RESP_HDR_SET_COOKIE: &[u8] = b"Set-Cookie:";

/// Canonical `Transfer-Encoding:` response header prefix bytes.
pub(crate) const RESP_HDR_TRANSFER_ENCODING: &[u8] = b"Transfer-Encoding:";

/// Canonical `Location:` response header prefix bytes.
pub(crate) const RESP_HDR_LOCATION: &[u8] = b"Location:";

/// Canonical `Vary:` response header prefix bytes.
pub(crate) const RESP_HDR_VARY: &[u8] = b"Vary:";

/// Canonical `ETag:` response header prefix bytes.
pub(crate) const RESP_HDR_ETAG: &[u8] = b"ETag:";

/// Canonical `Expires:` response header prefix bytes.
pub(crate) const RESP_HDR_EXPIRES: &[u8] = b"Expires:";

/// Canonical `Last-Modified:` response header prefix bytes.
pub(crate) const RESP_HDR_LAST_MODIFIED: &[u8] = b"Last-Modified:";

/// Canonical `Strict-Transport-Security:` response header prefix bytes.
pub(crate) const RESP_HDR_STS: &[u8] = b"Strict-Transport-Security:";

/// Canonical `X-Request-Id:` response header prefix bytes.
pub(crate) const RESP_HDR_X_REQUEST_ID: &[u8] = b"X-Request-Id:";

/// Canonical `X-Content-Type-Options:` response header prefix bytes.
pub(crate) const RESP_HDR_X_CONTENT_TYPE_OPTIONS: &[u8] = b"X-Content-Type-Options:";

/// Canonical `Access-Control-Allow-Origin:` response header prefix bytes.
pub(crate) const RESP_HDR_ACAO: &[u8] = b"Access-Control-Allow-Origin:";

/// Lowercase `content-type:` response header prefix bytes.
pub(crate) const RESP_HDR_CONTENT_TYPE_LOWER: &[u8] = b"content-type:";

/// Lowercase `content-length:` response header prefix bytes.
pub(crate) const RESP_HDR_CONTENT_LENGTH_LOWER: &[u8] = b"content-length:";

/// Lowercase `connection:` response header prefix bytes.
pub(crate) const RESP_HDR_CONNECTION_LOWER: &[u8] = b"connection:";

/// Lowercase `cache-control:` response header prefix bytes.
pub(crate) const RESP_HDR_CACHE_CONTROL_LOWER: &[u8] = b"cache-control:";

/// Lowercase `content-encoding:` response header prefix bytes.
pub(crate) const RESP_HDR_CONTENT_ENCODING_LOWER: &[u8] = b"content-encoding:";

/// Lowercase `date:` response header prefix bytes.
pub(crate) const RESP_HDR_DATE_LOWER: &[u8] = b"date:";

/// Lowercase `server:` response header prefix bytes.
pub(crate) const RESP_HDR_SERVER_LOWER: &[u8] = b"server:";

/// Lowercase `set-cookie:` response header prefix bytes.
pub(crate) const RESP_HDR_SET_COOKIE_LOWER: &[u8] = b"set-cookie:";

/// Lowercase `transfer-encoding:` response header prefix bytes.
pub(crate) const RESP_HDR_TRANSFER_ENCODING_LOWER: &[u8] = b"transfer-encoding:";

/// Lowercase `location:` response header prefix bytes.
pub(crate) const RESP_HDR_LOCATION_LOWER: &[u8] = b"location:";

/// Lowercase `vary:` response header prefix bytes.
pub(crate) const RESP_HDR_VARY_LOWER: &[u8] = b"vary:";

/// Lowercase `etag:` response header prefix bytes.
pub(crate) const RESP_HDR_ETAG_LOWER: &[u8] = b"etag:";

/// Lowercase `expires:` response header prefix bytes.
pub(crate) const RESP_HDR_EXPIRES_LOWER: &[u8] = b"expires:";

/// Lowercase `last-modified:` response header prefix bytes.
pub(crate) const RESP_HDR_LAST_MODIFIED_LOWER: &[u8] = b"last-modified:";

/// Lowercase `strict-transport-security:` response header prefix bytes.
pub(crate) const RESP_HDR_STS_LOWER: &[u8] = b"strict-transport-security:";

/// Lowercase `x-request-id:` response header prefix bytes.
pub(crate) const RESP_HDR_X_REQUEST_ID_LOWER: &[u8] = b"x-request-id:";

/// Lowercase `x-content-type-options:` response header prefix bytes.
pub(crate) const RESP_HDR_X_CONTENT_TYPE_OPTIONS_LOWER: &[u8] = b"x-content-type-options:";

/// Lowercase `access-control-allow-origin:` response header prefix bytes.
pub(crate) const RESP_HDR_ACAO_LOWER: &[u8] = b"access-control-allow-origin:";

/// ASCII `'a'` first-byte dispatch tag for lowercase response headers.
pub(crate) const RESP_TAG_LOWER_A: u8 = b'a';

/// ASCII `'A'` first-byte dispatch tag for title-case response headers.
pub(crate) const RESP_TAG_UPPER_A: u8 = b'A';

/// ASCII `'x'` first-byte dispatch tag for lowercase response headers.
pub(crate) const RESP_TAG_LOWER_X: u8 = b'x';

/// ASCII `'X'` first-byte dispatch tag for title-case response headers.
pub(crate) const RESP_TAG_UPPER_X: u8 = b'X';

/// ASCII `'c'` first-byte dispatch tag for lowercase response headers.
pub(crate) const RESP_TAG_LOWER_C: u8 = b'c';

/// ASCII `'C'` first-byte dispatch tag for title-case response headers.
pub(crate) const RESP_TAG_UPPER_C: u8 = b'C';

/// ASCII `'s'` first-byte dispatch tag for lowercase response headers.
pub(crate) const RESP_TAG_LOWER_S: u8 = b's';

/// ASCII `'S'` first-byte dispatch tag for title-case response headers.
pub(crate) const RESP_TAG_UPPER_S: u8 = b'S';

/// ASCII `'d'` first-byte dispatch tag for lowercase response headers.
pub(crate) const RESP_TAG_LOWER_D: u8 = b'd';

/// ASCII `'D'` first-byte dispatch tag for title-case response headers.
pub(crate) const RESP_TAG_UPPER_D: u8 = b'D';

/// ASCII `'t'` first-byte dispatch tag for lowercase response headers.
pub(crate) const RESP_TAG_LOWER_T: u8 = b't';

/// ASCII `'T'` first-byte dispatch tag for title-case response headers.
pub(crate) const RESP_TAG_UPPER_T: u8 = b'T';

/// ASCII `'l'` first-byte dispatch tag for lowercase response headers.
pub(crate) const RESP_TAG_LOWER_L: u8 = b'l';

/// ASCII `'L'` first-byte dispatch tag for title-case response headers.
pub(crate) const RESP_TAG_UPPER_L: u8 = b'L';

/// ASCII `'v'` first-byte dispatch tag for lowercase response headers.
pub(crate) const RESP_TAG_LOWER_V: u8 = b'v';

/// ASCII `'V'` first-byte dispatch tag for title-case response headers.
pub(crate) const RESP_TAG_UPPER_V: u8 = b'V';

/// ASCII `'e'` first-byte dispatch tag for lowercase response headers.
pub(crate) const RESP_TAG_LOWER_E: u8 = b'e';

/// ASCII `'E'` first-byte dispatch tag for title-case response headers.
pub(crate) const RESP_TAG_UPPER_E: u8 = b'E';

/// Lowercase `content-encoding` response header name.
pub(crate) const RESP_KEY_CONTENT_ENCODING: &str = "content-encoding";

/// Lowercase `date` response header name.
pub(crate) const RESP_KEY_DATE: &str = "date";

/// Lowercase `server` response header name.
pub(crate) const RESP_KEY_SERVER: &str = "server";

/// Lowercase `transfer-encoding` response header name.
pub(crate) const RESP_KEY_TRANSFER_ENCODING: &str = "transfer-encoding";

/// Lowercase `vary` response header name.
pub(crate) const RESP_KEY_VARY: &str = "vary";

/// Lowercase `etag` response header name.
pub(crate) const RESP_KEY_ETAG: &str = "etag";

/// Lowercase `expires` response header name.
pub(crate) const RESP_KEY_EXPIRES: &str = "expires";

/// Lowercase `last-modified` response header name.
pub(crate) const RESP_KEY_LAST_MODIFIED: &str = "last-modified";

/// Lowercase `strict-transport-security` response header name.
pub(crate) const RESP_KEY_STS: &str = "strict-transport-security";

/// Lowercase `x-content-type-options` response header name.
pub(crate) const RESP_KEY_X_CONTENT_TYPE_OPTIONS: &str = "x-content-type-options";

/// Lowercase `access-control-allow-origin` response header name.
pub(crate) const RESP_KEY_ACAO: &str = "access-control-allow-origin";

/// Response head byte length threshold above which the header map pre-reserves 16 slots.
pub(crate) const RESP_HEADER_LARGE_HEAD_THRESHOLD: usize = 256;

/// Terminating zero-size chunk sequence (`0\r\n\r\n`) without trailers.
pub(crate) const CHUNKED_ZERO_END: &[u8] = b"0\r\n\r\n";

/// The separator before a chunk extension.
pub(crate) const CHUNK_EXTENSION_SEPARATOR: u8 = b';';

/// SWAR constant with the lowest bit set in every byte lane of a `u64`.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const REQ_SWAR_LO_ONES: u64 = 0x0101_0101_0101_0101;

/// SWAR constant with the highest bit set in every byte lane of a `u64`.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const REQ_SWAR_HI_BITS: u64 = 0x8080_8080_8080_8080;

/// SWAR constant repeating `\n` across all 8 lanes of a `u64`.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const REQ_SWAR_LF_MASK: u64 = REQ_SWAR_LO_ONES * (b'\n' as u64);
