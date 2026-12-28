/// Default HTTP endpoint path handled by [`GraphqlHook`].
pub const DEFAULT_GRAPHQL_ENDPOINT: &str = "/graphql";

/// Default maximum query nesting depth allowed before rejection (`16`).
pub const DEFAULT_MAX_DEPTH: usize = 16;

/// Default maximum total field selections per operation (`64`).
pub const DEFAULT_MAX_FIELDS: usize = 64;

/// Default maximum query document length in bytes (`64 KiB`).
pub const DEFAULT_MAX_QUERY_BYTES: usize = 64 * 1024;

/// GraphQL JSON response media type.
pub const GRAPHQL_JSON_CONTENT_TYPE: &str = "application/json; charset=utf-8";

/// Query string parameter name for HTTP GET GraphQL queries.
pub(crate) const QUERY_PARAM_KEY: &str = "query";

/// GraphQL keyword for query operations.
pub(crate) const KW_QUERY: &str = "query";

/// GraphQL keyword for mutation operations.
pub(crate) const KW_MUTATION: &str = "mutation";

/// GraphQL boolean literal `true`.
pub(crate) const KW_TRUE: &str = "true";

/// GraphQL boolean literal `false`.
pub(crate) const KW_FALSE: &str = "false";

/// GraphQL null literal.
pub(crate) const KW_NULL: &str = "null";

/// Error message for missing query text.
pub(crate) const ERR_MISSING_QUERY: &str = "missing GraphQL query string";

/// Error message for HTTP GET attempting a mutation.
pub(crate) const ERR_GET_MUTATION: &str = "mutations are not allowed over HTTP GET";

/// Error message when query exceeds configured max byte length.
pub(crate) const ERR_QUERY_TOO_LARGE: &str = "GraphQL query exceeds maximum byte size";

/// Error message when query exceeds configured max nesting depth.
pub(crate) const ERR_DEPTH_EXCEEDED: &str = "GraphQL query exceeds maximum nesting depth";

/// Error message when query exceeds configured max field complexity.
pub(crate) const ERR_COMPLEXITY_EXCEEDED: &str = "GraphQL query exceeds maximum field count";

/// Error message for unexpected end of GraphQL value.
pub(crate) const ERR_UNEXPECTED_EOF_VALUE: &str = "unexpected end of GraphQL value";

/// Error message for missing variable identifier after `$`.
pub(crate) const ERR_EXPECTED_VAR_NAME: &str = "expected variable name after '$'";

/// Error message for unterminated GraphQL string literal.
pub(crate) const ERR_UNTERMINATED_STRING: &str = "unterminated string literal in GraphQL query";

/// Error message for missing input object key.
pub(crate) const ERR_EXPECTED_OBJ_KEY: &str = "expected input object key";

/// Error message for missing colon inside input object.
pub(crate) const ERR_EXPECTED_OBJ_COLON: &str = "expected ':' in input object";

/// Error message for invalid number literal.
pub(crate) const ERR_INVALID_NUMBER: &str = "invalid number literal";

/// Error message for invalid floating-point literal.
pub(crate) const ERR_INVALID_FLOAT: &str = "invalid float literal";

/// Error message for non-finite float literal.
pub(crate) const ERR_NON_FINITE_FLOAT: &str = "non-finite float literal";

/// Error message for invalid integer literal.
pub(crate) const ERR_INVALID_INT: &str = "invalid integer literal";

/// Error message for unexpected GraphQL token.
pub(crate) const ERR_UNEXPECTED_TOKEN: &str = "unexpected GraphQL token";

/// Error message for missing opening brace on selection set.
pub(crate) const ERR_EXPECTED_LBRACE: &str = "expected '{' to start selection set";

/// Error message for unclosed selection set.
pub(crate) const ERR_UNCLOSED_SELECTION: &str = "unclosed selection set";

/// Error message for missing field name in selection set.
pub(crate) const ERR_EXPECTED_FIELD_NAME: &str = "expected field name in selection set";

/// Error message for missing field name after alias colon.
pub(crate) const ERR_EXPECTED_ALIAS_TARGET: &str = "expected field name after alias ':'";

/// Error message for missing argument identifier.
pub(crate) const ERR_EXPECTED_ARG_NAME: &str = "expected argument name";

/// Error message for missing colon after argument name.
pub(crate) const ERR_EXPECTED_ARG_COLON: &str = "expected ':' after argument name";

/// Error message for missing operation keyword or brace.
pub(crate) const ERR_EXPECTED_OPERATION: &str = "expected operation keyword or '{'";

/// Number of lock-striped shards in [`crate::GraphqlAstCache`] (power of two).
pub(crate) const GRAPHQL_AST_CACHE_SHARDS: usize = 16;

/// Maximum cached parsed query templates per shard (`16 * 64 = 1024` total).
pub(crate) const GRAPHQL_AST_SHARD_MAX_ENTRIES: usize = 64;

/// Initial capacity in bytes pre-allocated for GraphQL JSON response serialization.
pub(crate) const GRAPHQL_JSON_INITIAL_CAP: usize = 256;

/// Pre-serialized JSON response bytes for malformed HTTP POST JSON payloads.
pub(crate) const JSON_ERR_INVALID_JSON: &[u8] =
    br#"{"errors":[{"message":"invalid GraphQL JSON payload"}]}"#;

/// Pre-serialized JSON response bytes for missing HTTP GET `query` parameter.
pub(crate) const JSON_ERR_MISSING_QUERY: &[u8] =
    br#"{"errors":[{"message":"missing GraphQL query string"}]}"#;

/// Pre-serialized JSON response bytes for disallowed HTTP methods on the GraphQL endpoint.
pub(crate) const JSON_ERR_METHOD_NOT_ALLOWED: &[u8] =
    br#"{"errors":[{"message":"only GET and POST are supported on GraphQL endpoint"}]}"#;

/// JSON field key for GraphQL query text inside HTTP POST envelopes.
pub(crate) const JSON_KEY_QUERY: &[u8] = b"query";

/// JSON field key for GraphQL operation name inside HTTP POST envelopes.
pub(crate) const JSON_KEY_OPERATION_NAME: &[u8] = b"operationName";

/// JSON field key for GraphQL variables map inside HTTP POST envelopes.
pub(crate) const JSON_KEY_VARIABLES: &[u8] = b"variables";

/// JSON null literal bytes for fast envelope extraction.
pub(crate) const JSON_LITERAL_NULL: &[u8] = b"null";

/// JSON boolean `true` literal bytes for fast envelope and scalar writing.
pub(crate) const JSON_LITERAL_TRUE: &[u8] = b"true";

/// JSON boolean `false` literal bytes for fast envelope and scalar writing.
pub(crate) const JSON_LITERAL_FALSE: &[u8] = b"false";

/// JSON escaped double-quote sequence (`\"`).
pub(crate) const JSON_ESC_QUOTE: &[u8] = b"\\\"";

/// JSON escaped backslash sequence (`\\`).
pub(crate) const JSON_ESC_BACKSLASH: &[u8] = b"\\\\";

/// JSON escaped backspace sequence (`\b`).
pub(crate) const JSON_ESC_BS: &[u8] = b"\\b";

/// JSON escaped form-feed sequence (`\f`).
pub(crate) const JSON_ESC_FF: &[u8] = b"\\f";

/// JSON escaped newline sequence (`\n`).
pub(crate) const JSON_ESC_LF: &[u8] = b"\\n";

/// JSON escaped carriage-return sequence (`\r`).
pub(crate) const JSON_ESC_CR: &[u8] = b"\\r";

/// JSON escaped tab sequence (`\t`).
pub(crate) const JSON_ESC_TAB: &[u8] = b"\\t";

/// JSON Unicode control-escape prefix (`\u00`).
pub(crate) const JSON_ESC_UNICODE_PREFIX: &[u8] = b"\\u00";

/// Lowercase ASCII hexadecimal digits for JSON `\u00XX` control escaping.
pub(crate) const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

/// Pre-serialized prefix for GraphQL `{"data":{` direct JSON streaming responses.
pub(crate) const GRAPHQL_DATA_OPEN: &[u8] = br#"{"data":{"#;

/// Separator between a field response key and its serialized JSON value.
pub(crate) const GRAPHQL_KEY_COLON: &[u8] = br#"":"#;

/// Field prefix for optional GraphQL errors array (`,"errors":`).
pub(crate) const GRAPHQL_ERRORS_KEY: &[u8] = br#","errors":"#;

/// JSON null literal written when a GraphQL resolver fails or a field is unknown.
pub(crate) const GRAPHQL_VALUE_NULL: &[u8] = b"null";

/// Closing braces terminating a successful GraphQL `{"data":{...}}` JSON response.
pub(crate) const GRAPHQL_SINGLE_DATA_SUFFIX: &[u8] = b"}}";

/// HTTP/1.1 `200 OK` GraphQL JSON response prefix up to the `content-length` value.
pub(crate) const WIRE_HTTP11_200_JSON_PREFIX: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-type: application/json; charset=utf-8\r\nconnection: keep-alive\r\ncontent-length: ";

/// HTTP/1.1 `400 Bad Request` GraphQL JSON response prefix up to the `content-length` value.
pub(crate) const WIRE_HTTP11_400_JSON_PREFIX: &[u8] = b"HTTP/1.1 400 Bad Request\r\ncontent-type: application/json; charset=utf-8\r\nconnection: keep-alive\r\ncontent-length: ";

/// HTTP/1.1 `405 Method Not Allowed` GraphQL JSON response prefix up to the `content-length` value.
pub(crate) const WIRE_HTTP11_405_JSON_PREFIX: &[u8] = b"HTTP/1.1 405 Method Not Allowed\r\ncontent-type: application/json; charset=utf-8\r\nconnection: keep-alive\r\ncontent-length: ";

/// HTTP/1.1 header block terminator (`\r\n\r\n`).
pub(crate) const WIRE_HEADER_END: &[u8] = b"\r\n\r\n";

/// Maximum HTTP/1.1 response header headroom reserved at the front of pooled GraphQL wire buffers.
pub(crate) const GRAPHQL_WIRE_HEADER_RESERVE: usize =
    WIRE_HTTP11_405_JSON_PREFIX.len() + 20 + WIRE_HEADER_END.len();

/// Maximum number of reusable HTTP/1.1 wire buffers cached per worker thread.
pub(crate) const GRAPHQL_WIRE_POOL_MAX_BUFS: usize = 8;

/// Maximum buffer capacity retained in the per-thread GraphQL wire buffer pool (`16 KiB`).
pub(crate) const GRAPHQL_WIRE_POOL_MAX_CAP: usize = 16 * 1024;

/// ASCII digit zero byte (`'0'`).
pub(crate) const BYTE_ZERO: u8 = b'0';

/// Two-digit ASCII decimal lookup pairs for `00..=99`.
pub(crate) const DEC_DIGITS_LUT: &[u8; 200] = b"00010203040506070809\
10111213141516171819\
20212223242526272829\
30313233343536373839\
40414243444546474849\
50515253545556575859\
60616263646566676869\
70717273747576777879\
80818283848586878889\
90919293949596979899";

/// Small-map linear scan capacity threshold for compact HTTP query maps.
pub(crate) const GRAPHQL_SMALL_QUERY_MAP_CAP: usize = 16;

/// Maximum root query/mutation resolvers scanned linearly before hashing.
pub(crate) const GRAPHQL_SMALL_RESOLVER_LIMIT: usize = 16;

/// Number of thread-local L1 cached GraphQL AST slots checked before touching sharded RwLocks.
pub(crate) const GRAPHQL_AST_L1_SLOTS: usize = 2;

/// Reciprocal multiplier for branchless `u32` division by `100` (`ceil(2^37 / 100)`).
pub(crate) const GRAPHQL_RECIP_DIV100_MUL: u64 = 0x51EB_851F;

/// Right-shift applied after [`GRAPHQL_RECIP_DIV100_MUL`] multiplication.
pub(crate) const GRAPHQL_RECIP_DIV100_SHIFT: u32 = 37;

/// Upper bound below which 32-bit reciprocal division by `100` is exact.
pub(crate) const GRAPHQL_FAST_DIV100_MAX: u64 = u32::MAX as u64;

/// SIMD nibble low-nibble lookup table for GraphQL whitespace and comma bytes (`' '`, `'\t'`, `'\n'`, `'\r'`, `0x0C`, `','`).
#[cfg(any(
    target_arch = "aarch64",
    all(target_arch = "x86_64", target_feature = "ssse3")
))]
pub(crate) const NEON_GQL_WS_LO_LUT: [u8; 16] = [
    0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0x00, 0x03, 0x01, 0x00, 0x00,
];

/// SIMD nibble high-nibble lookup table for GraphQL whitespace and comma bytes.
#[cfg(any(
    target_arch = "aarch64",
    all(target_arch = "x86_64", target_feature = "ssse3")
))]
pub(crate) const NEON_GQL_WS_HI_LUT: [u8; 16] = [
    0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// SIMD nibble low-nibble lookup table for GraphQL identifier continuation bytes (`[_0-9A-Za-z]`).
#[cfg(any(
    target_arch = "aarch64",
    all(target_arch = "x86_64", target_feature = "ssse3")
))]
pub(crate) const NEON_GQL_IDENT_LO_LUT: [u8; 16] = [
    0x0D, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0E, 0x02, 0x02, 0x02, 0x02, 0x06,
];

/// SIMD nibble high-nibble lookup table for GraphQL identifier continuation bytes (`[_0-9A-Za-z]`).
#[cfg(any(
    target_arch = "aarch64",
    all(target_arch = "x86_64", target_feature = "ssse3")
))]
pub(crate) const NEON_GQL_IDENT_HI_LUT: [u8; 16] = [
    0x00, 0x00, 0x00, 0x01, 0x02, 0x04, 0x02, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Lookup table classifying GraphQL trivia bytes (`0` = token, `1` = ASCII whitespace or comma, `2` = `#` comment).
pub(crate) const GRAPHQL_TRIVIA_LUT: [u8; 256] = {
    let mut lut: [u8; 256] = [0u8; 256];
    lut[b' ' as usize] = 1;
    lut[b'\t' as usize] = 1;
    lut[b'\n' as usize] = 1;
    lut[b'\r' as usize] = 1;
    lut[0x0C] = 1;
    lut[b',' as usize] = 1;
    lut[b'#' as usize] = 2;
    lut
};

/// Lookup table marking valid leading bytes of a GraphQL identifier (`[_A-Za-z]`).
pub(crate) const GRAPHQL_IDENT_START_LUT: [bool; 256] = {
    let mut lut: [bool; 256] = [false; 256];
    let mut i: usize = b'A' as usize;
    while i <= b'Z' as usize {
        lut[i] = true;
        i += 1;
    }
    i = b'a' as usize;
    while i <= b'z' as usize {
        lut[i] = true;
        i += 1;
    }
    lut[b'_' as usize] = true;
    lut
};

/// Lookup table marking valid continuation bytes of a GraphQL identifier (`[_0-9A-Za-z]`).
pub(crate) const GRAPHQL_IDENT_CONT_LUT: [bool; 256] = {
    let mut lut: [bool; 256] = GRAPHQL_IDENT_START_LUT;
    let mut i: usize = b'0' as usize;
    while i <= b'9' as usize {
        lut[i] = true;
        i += 1;
    }
    lut
};
