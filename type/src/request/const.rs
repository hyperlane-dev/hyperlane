use super::*;

/// Wire bytes for the canonical `GET / HTTP/1.1` request line.
pub(crate) const WIRE_GET_ROOT_H11: &[u8] = b"GET / HTTP/1.1";

/// Wire bytes for the canonical `GET / HTTP/1.1\r\n` request line including CRLF terminator.
pub(crate) const WIRE_GET_ROOT_H11_CRLF: &[u8] = b"GET / HTTP/1.1\r\n";

/// Wire bytes for the canonical `Host:` header prefix.
pub(crate) const WIRE_HDR_HOST: &[u8] = b"Host:";

/// Wire bytes for the canonical `Accept:` header prefix.
pub(crate) const WIRE_HDR_ACCEPT: &[u8] = b"Accept:";

/// Wire bytes for the canonical `User-Agent:` header prefix.
pub(crate) const WIRE_HDR_USER_AGENT: &[u8] = b"User-Agent:";

/// Wire bytes for the canonical `Content-Length:` header prefix.
pub(crate) const WIRE_HDR_CONTENT_LENGTH: &[u8] = b"Content-Length:";

/// Wire bytes for the canonical `Connection:` header prefix.
pub(crate) const WIRE_HDR_CONNECTION: &[u8] = b"Connection:";

/// Wire bytes for the canonical `Accept-Encoding:` header prefix.
pub(crate) const WIRE_HDR_ACCEPT_ENCODING: &[u8] = b"Accept-Encoding:";

/// Wire bytes for the canonical `Content-Type:` header prefix.
pub(crate) const WIRE_HDR_CONTENT_TYPE: &[u8] = b"Content-Type:";

/// Wire bytes for the canonical `Cookie:` header prefix.
pub(crate) const WIRE_HDR_COOKIE: &[u8] = b"Cookie:";

/// Wire bytes for the canonical `Authorization:` header prefix.
pub(crate) const WIRE_HDR_AUTHORIZATION: &[u8] = b"Authorization:";

/// Wire suffix for the canonical ` HTTP/1.1` request-line terminator.
pub(crate) const WIRE_SP_VERSION_1_1: &[u8] = b" HTTP/1.1";

/// Wire bytes for the GET request method followed by its space delimiter.
pub(crate) const WIRE_METHOD_GET_SP: &[u8; 4] = b"GET ";

/// Wire bytes for the POST request method followed by its space delimiter.
pub(crate) const WIRE_METHOD_POST_SP: &[u8; 5] = b"POST ";

/// Wire bytes for the PUT request method.
pub(crate) const WIRE_METHOD_PUT: &[u8] = PUT.as_bytes();

/// Wire bytes for the DELETE request method.
pub(crate) const WIRE_METHOD_DELETE: &[u8] = DELETE.as_bytes();

/// Wire bytes for the HEAD request method.
pub(crate) const WIRE_METHOD_HEAD: &[u8] = HEAD.as_bytes();

/// Wire bytes for the OPTIONS request method.
pub(crate) const WIRE_METHOD_OPTIONS: &[u8] = OPTIONS.as_bytes();

/// Wire bytes for the PATCH request method.
pub(crate) const WIRE_METHOD_PATCH: &[u8] = PATCH.as_bytes();

/// Wire bytes for the CONNECT request method.
pub(crate) const WIRE_METHOD_CONNECT: &[u8] = CONNECT.as_bytes();

/// Wire bytes for the TRACE request method.
pub(crate) const WIRE_METHOD_TRACE: &[u8] = TRACE.as_bytes();

/// Wire bytes for the HTTP version 1.0.
pub(crate) const WIRE_VERSION_1_0: &[u8] = HTTP_VERSION_1_0.as_bytes();

/// The horizontal tab allowed within a field value.
pub(crate) const HTTP_HEADER_TAB: u8 = b'\t';

/// The quote delimiting an entity-tag opaque value.
pub(crate) const ENTITY_TAG_QUOTE: u8 = b'"';

/// The ASCII delete control byte.
pub(crate) const HTTP_HEADER_DELETE: u8 = 0x7f;

/// The wildcard matching an existing representation.
pub(crate) const ENTITY_TAG_WILDCARD: &[u8] = b"*";

/// The separator between entity-tags in an HTTP list.
pub(crate) const ENTITY_TAG_SEPARATOR: u8 = b',';

/// The line feed terminating a header line.
pub(crate) const HTTP_HEADER_LINE_FEED: char = '\n';

/// The case-sensitive prefix marking a weak entity-tag.
pub(crate) const ENTITY_TAG_WEAK_PREFIX: &[u8] = b"W/";

/// The whitespace and empty list members ignored before an entity-tag.
pub(crate) const ENTITY_TAG_LIST_PADDING: &[u8] = b" \t,";

/// The first byte outside the ASCII control range.
pub(crate) const HTTP_HEADER_CONTROL_LIMIT: u8 = 0x20;

/// The request version that requires a Host field.
pub(crate) const HTTP_HOST_REQUIRED_VERSION: HttpVersion = HttpVersion::Http1_1;

/// The carriage return preceding a line feed.
pub(crate) const HTTP_HEADER_CARRIAGE_RETURN: char = '\r';

/// The punctuation allowed within an HTTP field name.
pub(crate) const HTTP_HEADER_TOKEN_PUNCTUATION: &[u8] = b"!#$%&'*+-.^_`|~";

/// The request transfer coding field.
pub(crate) const HTTP_HEADER_TRANSFER_ENCODING: &str = "transfer-encoding";

/// The field announcing names that might appear as trailers.
pub(super) const HTTP_HEADER_TRAILER: &str = "trailer";

/// The whitespace allowed around an entity-tag list member.
pub(crate) const ENTITY_TAG_OPTIONAL_WHITESPACE: &[u8] = b" \t";

/// The only whitespace allowed around a field value.
pub(crate) const HTTP_HEADER_OPTIONAL_WHITESPACE: [char; 2] = [' ', '\t'];

/// Maximum header name length lowercased on the stack without heap allocation.
pub(crate) const STACK_HEADER_KEY_LIMIT: usize = B_64;

/// Additional byte budget beyond `max_path_size` for the HTTP request line framing.
pub(crate) const HTTP_REQUEST_LINE_OVERHEAD: usize = 1024;

/// Additional byte budget beyond key and value limits for one HTTP header line.
pub(crate) const HTTP_HEADER_LINE_OVERHEAD: usize = 1024;

/// Maximum chunk size pre-allocated per incremental body read.
pub(crate) const HTTP_BODY_READ_CHUNK_SIZE: usize = 64 * 1024;

/// Maximum number of query parameters accepted per request unless limits are disabled.
pub(crate) const HTTP_MAX_QUERY_PARAM_COUNT: usize = 1024;

/// Maximum existing header count reused in place across consecutive keep-alive requests.
pub(crate) const MAX_REUSED_HEADERS: usize = 16;

/// Leading uppercase `'H'` byte for fast-path wire header matching.
pub(crate) const WIRE_HDR_FIRST_H: u8 = b'H';

/// Leading uppercase `'A'` byte for fast-path wire header matching.
pub(crate) const WIRE_HDR_FIRST_A: u8 = b'A';

/// Leading uppercase `'U'` byte for fast-path wire header matching.
pub(crate) const WIRE_HDR_FIRST_U: u8 = b'U';

/// Leading uppercase `'C'` byte for fast-path wire header matching.
pub(crate) const WIRE_HDR_FIRST_C: u8 = b'C';

/// Compile-time lookup table of valid RFC 9110 HTTP header token bytes.
pub(crate) const HTTP_HEADER_TOKEN_TABLE: [bool; 256] = {
    let mut table: [bool; 256] = [false; 256];
    let mut idx: usize = 0;
    while idx < 256 {
        let byte: u8 = idx as u8;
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
        table[idx] = is_alnum || is_punct;
        idx += 1;
    }
    table
};

/// Compile-time lookup table mapping valid RFC 9110 header token bytes to lowercase ASCII (or `0` when invalid).
pub(crate) const HTTP_HEADER_TOKEN_LOWER_TABLE: [u8; 256] = {
    let mut table: [u8; 256] = [0; 256];
    let mut idx: usize = 0;
    while idx < 256 {
        if HTTP_HEADER_TOKEN_TABLE[idx] {
            table[idx] = (idx as u8).to_ascii_lowercase();
        }
        idx += 1;
    }
    table
};

/// Compile-time lookup table of bytes allowed inside an HTTP header field value.
pub(crate) const HTTP_HEADER_VALUE_VALID_TABLE: [bool; 256] = {
    let mut table: [bool; 256] = [false; 256];
    let mut idx: usize = 0;
    while idx < 256 {
        let byte: u8 = idx as u8;
        let is_invalid: bool = (byte < HTTP_HEADER_CONTROL_LIMIT && byte != HTTP_HEADER_TAB)
            || byte == HTTP_HEADER_DELETE;
        table[idx] = !is_invalid;
        idx += 1;
    }
    table
};

/// Compile-time lookup table of bytes allowed inside an HTTP `Host` reg-name (RFC 9110 §7.2).
pub(crate) const HTTP_HOST_REG_NAME_TABLE: [bool; 256] = {
    let mut table: [bool; 256] = [false; 256];
    let mut idx: usize = 0;
    while idx < 256 {
        let byte: u8 = idx as u8;
        let is_alnum: bool = byte.is_ascii_alphanumeric();
        let is_sub_delim: bool = matches!(
            byte,
            b'-' | b'.'
                | b'_'
                | b'~'
                | b'%'
                | b'!'
                | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
        );
        table[idx] = is_alnum || is_sub_delim;
        idx += 1;
    }
    table
};

/// NEON high-nibble bit selector table mapping `0..8` to `1 << h` and `8..16` to `0`.
#[cfg(target_arch = "aarch64")]
pub(crate) const HOST_REGNAME_NIBBLE_HI: [u8; 16] = [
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

/// NEON low-nibble bitmask table derived at compile time from [`HTTP_HOST_REG_NAME_TABLE`].
#[cfg(target_arch = "aarch64")]
pub(crate) const HOST_REGNAME_NIBBLE_LO: [u8; 16] = {
    let mut lut: [u8; 16] = [0u8; 16];
    let mut b: usize = 0;
    while b < 128 {
        if HTTP_HOST_REG_NAME_TABLE[b] {
            lut[b & 0x0F] |= 1u8 << (b >> 4);
        }
        b += 1;
    }
    lut
};

/// Broadcast `0x01` byte pattern used for 8-byte SWAR zero-byte detection.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_LO_ONES: u64 = 0x0101_0101_0101_0101;

/// Broadcast `0x80` byte pattern used for 8-byte SWAR high-bit masks.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_HI_BITS: u64 = 0x8080_8080_8080_8080;

/// Broadcast `0x20` byte pattern used for 8-byte SWAR printable-ASCII lower-bound checks.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_SPACES: u64 = 0x2020_2020_2020_2020;
