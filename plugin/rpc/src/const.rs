/// JSON-RPC 2.0 protocol version literal.
pub const JSONRPC_VERSION: &str = "2.0";

/// Default HTTP endpoint path handled by [`crate::RpcHook`].
pub const DEFAULT_RPC_ENDPOINT: &str = "/rpc";

/// Default maximum request body size accepted by [`crate::RpcHook`] (1 MiB).
pub const DEFAULT_RPC_MAX_BODY_SIZE: usize = 1024 * 1024;

/// Default maximum number of items permitted in one JSON-RPC batch array.
pub const DEFAULT_RPC_MAX_BATCH_SIZE: usize = 64;

/// JSON-RPC 2.0 Parse Error code.
pub const RPC_PARSE_ERROR: i64 = -32700;

/// JSON-RPC 2.0 Invalid Request code.
pub const RPC_INVALID_REQUEST: i64 = -32600;

/// JSON-RPC 2.0 Method Not Found code.
pub const RPC_METHOD_NOT_FOUND: i64 = -32601;

/// JSON-RPC 2.0 Invalid Params code.
pub const RPC_INVALID_PARAMS: i64 = -32602;

/// JSON-RPC 2.0 Internal Error code.
pub const RPC_INTERNAL_ERROR: i64 = -32603;

/// Standard Parse Error message.
pub(crate) const MSG_PARSE_ERROR: &str = "Parse error";

/// Standard Invalid Request message.
pub(crate) const MSG_INVALID_REQUEST: &str = "Invalid Request";

/// Standard Method Not Found message.
pub(crate) const MSG_METHOD_NOT_FOUND: &str = "Method not found";

/// Standard Invalid Params message.
pub(crate) const MSG_INVALID_PARAMS: &str = "Invalid params";

/// Standard Internal Error message.
pub(crate) const MSG_INTERNAL_ERROR: &str = "Internal error";

/// Prebuilt JSON-RPC 2.0 Parse Error response bytes avoiding per-error serialization.
pub(crate) const PREBUILT_PARSE_ERROR: &[u8] =
    br#"{"jsonrpc":"2.0","error":{"code":-32700,"message":"Parse error"},"id":null}"#;

/// Prebuilt JSON-RPC 2.0 Invalid Request response bytes avoiding per-error serialization.
pub(crate) const PREBUILT_INVALID_REQUEST: &[u8] =
    br#"{"jsonrpc":"2.0","error":{"code":-32600,"message":"Invalid Request"},"id":null}"#;

/// Prebuilt JSON-RPC 2.0 batch-limit-exceeded error response bytes.
pub(crate) const PREBUILT_BATCH_TOO_LARGE: &[u8] = br#"{"jsonrpc":"2.0","error":{"code":-32600,"message":"Batch size exceeds configured limit"},"id":null}"#;

/// Initial buffer capacity in bytes when serializing a single JSON-RPC 2.0 response.
pub(crate) const RPC_SINGLE_RESPONSE_CAP: usize = 128;

/// JSON-RPC 2.0 request field name `"jsonrpc"`.
pub(crate) const FIELD_JSONRPC: &str = "jsonrpc";

/// JSON-RPC 2.0 request field name `"method"`.
pub(crate) const FIELD_METHOD: &str = "method";

/// JSON-RPC 2.0 request field name `"params"`.
pub(crate) const FIELD_PARAMS: &str = "params";

/// JSON-RPC 2.0 request field name `"id"`.
pub(crate) const FIELD_ID: &str = "id";

/// Serde visitor expectation message for JSON-RPC field keys.
pub(crate) const EXPECT_FIELD_KEY: &str = "JSON-RPC field key";

/// Serde visitor expectation message for lenient JSON strings.
pub(crate) const EXPECT_LENIENT_STR: &str = "JSON value";

/// Serde visitor expectation message for JSON-RPC correlation identifiers.
pub(crate) const EXPECT_RPC_ID: &str = "JSON-RPC id";

/// Serde visitor expectation message for JSON-RPC request or batch elements.
pub(crate) const EXPECT_BATCH_ITEM: &str = "JSON-RPC request item";

/// Static JSON prefix for compact JSON-RPC 2.0 response objects.
pub(crate) const RPC_JSON_PREFIX: &[u8] = br#"{"jsonrpc":"2.0","id":"#;

/// Static JSON field separator before the `"result"` payload.
pub(crate) const RPC_JSON_RESULT_KEY: &[u8] = br#","result":"#;

/// Static JSON field separator before the `"error"` payload.
pub(crate) const RPC_JSON_ERROR_KEY: &[u8] = br#","error":"#;

/// Static JSON prefix for dynamic [`crate::RpcError`] objects.
pub(crate) const RPC_ERR_CODE_PREFIX: &[u8] = br#"{"code":"#;

/// Static JSON separator before [`crate::RpcError::message`].
pub(crate) const RPC_ERR_MSG_KEY: &[u8] = br#","message":"#;

/// Static JSON separator before optional [`crate::RpcError::data`].
pub(crate) const RPC_ERR_DATA_KEY: &[u8] = br#","data":"#;

/// Pre-serialized JSON error object for `Invalid Request` (`-32600`).
pub(crate) const STATIC_ERR_INVALID_REQUEST: &[u8] =
    br#"{"code":-32600,"message":"Invalid Request"}"#;

/// Pre-serialized JSON error object for `Method not found` (`-32601`).
pub(crate) const STATIC_ERR_METHOD_NOT_FOUND: &[u8] =
    br#"{"code":-32601,"message":"Method not found"}"#;

/// Static JSON literal for `null`.
pub(crate) const JSON_NULL: &[u8] = b"null";

/// Static JSON literal for `true`.
pub(crate) const JSON_TRUE: &[u8] = b"true";

/// Static JSON literal for `false`.
pub(crate) const JSON_FALSE: &[u8] = b"false";

/// HTTP/1.1 `200 OK` JSON response prefix up to the `content-length` value.
pub(crate) const WIRE_HTTP11_200_JSON_PREFIX: &[u8] =
    b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\nconnection: keep-alive\r\ncontent-length: ";

/// HTTP/1.1 header block terminator (`\r\n\r\n`).
pub(crate) const WIRE_HEADER_END: &[u8] = b"\r\n\r\n";

/// Maximum HTTP/1.1 response header headroom reserved at the front of pooled wire buffers.
pub(crate) const RPC_WIRE_HEADER_RESERVE: usize =
    WIRE_HTTP11_200_JSON_PREFIX.len() + 20 + WIRE_HEADER_END.len();

/// Maximum number of reusable HTTP/1.1 wire buffers cached per worker thread.
pub(crate) const RPC_WIRE_POOL_MAX_BUFS: usize = 8;

/// Maximum buffer capacity retained in the per-thread wire buffer pool (`16 KiB`).
pub(crate) const RPC_WIRE_POOL_MAX_CAP: usize = 16 * 1024;

/// Estimated bytes per serialized item when pre-sizing JSON-RPC batch output buffers.
pub(crate) const RPC_BATCH_ITEM_EST_CAP: usize = 64;

/// SWAR broadcast low-bit mask across 8 bytes (`0x01` repeated).
pub(crate) const SWAR_LO_BITS: u64 = 0x0101_0101_0101_0101;

/// SWAR broadcast high-bit mask across 8 bytes (`0x80` repeated).
pub(crate) const SWAR_HI_BITS: u64 = 0x8080_8080_8080_8080;

/// SWAR broadcast ASCII space mask (`0x20` repeated) for control-byte detection.
pub(crate) const SWAR_SPACES: u64 = 0x2020_2020_2020_2020;

/// SWAR broadcast ASCII double-quote mask (`0x22` repeated).
pub(crate) const SWAR_QUOTE_MASK: u64 = 0x2222_2222_2222_2222;

/// SWAR broadcast ASCII backslash mask (`0x5C` repeated).
pub(crate) const SWAR_BSLASH_MASK: u64 = 0x5c5c_5c5c_5c5c_5c5c;

/// Quoted JSON key token `"jsonrpc"` for fast byte-prefix field matching.
pub(crate) const QUOTED_KEY_JSONRPC: &[u8] = b"\"jsonrpc\"";

/// Quoted JSON key token `"method"` for fast byte-prefix field matching.
pub(crate) const QUOTED_KEY_METHOD: &[u8] = b"\"method\"";

/// Quoted JSON key token `"params"` for fast byte-prefix field matching.
pub(crate) const QUOTED_KEY_PARAMS: &[u8] = b"\"params\"";

/// Quoted JSON key token `"id"` for fast byte-prefix field matching.
pub(crate) const QUOTED_KEY_ID: &[u8] = b"\"id\"";

/// Quoted JSON version literal `"2.0"` for fast single-comparison version matching.
pub(crate) const QUOTED_JSONRPC_VERSION: &[u8] = b"\"2.0\"";

/// Serde visitor expectation message for JSON-RPC batch arrays.
pub(crate) const EXPECT_BATCH_SEQ: &str = "JSON-RPC batch array";

/// Multiplicative 64-bit mixing constant for zero-allocation [`FxHasher`].
pub(crate) const FX_HASH_K: u64 = 0x517c_c1b7_2722_0a95;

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

/// ASCII opening brace byte (`'{'`).
pub(crate) const BYTE_LBRACE: u8 = b'{';

/// ASCII closing brace byte (`'}'`).
pub(crate) const BYTE_RBRACE: u8 = b'}';

/// ASCII opening bracket byte (`'['`).
pub(crate) const BYTE_LBRACKET: u8 = b'[';

/// ASCII closing bracket byte (`']'`).
pub(crate) const BYTE_RBRACKET: u8 = b']';

/// ASCII comma byte (`','`).
pub(crate) const BYTE_COMMA: u8 = b',';

/// ASCII double quote byte (`'"'`).
pub(crate) const BYTE_QUOTE: u8 = b'"';

/// ASCII backslash byte (`'\\'`).
pub(crate) const BYTE_BACKSLASH: u8 = b'\\';

/// ASCII hyphen byte (`'-'`).
pub(crate) const BYTE_DASH: u8 = b'-';

/// ASCII zero digit byte (`'0'`).
pub(crate) const BYTE_ZERO: u8 = b'0';

/// ASCII space byte.
pub(crate) const BYTE_SPACE: u8 = b' ';

/// ASCII horizontal tab byte.
pub(crate) const BYTE_TAB: u8 = b'\t';

/// ASCII carriage return byte.
pub(crate) const BYTE_CR: u8 = b'\r';

/// ASCII line feed byte.
pub(crate) const BYTE_LF: u8 = b'\n';

/// ASCII colon byte (`':'`).
pub(crate) const BYTE_COLON: u8 = b':';

/// ASCII decimal point byte (`'.'`).
pub(crate) const BYTE_DOT: u8 = b'.';

/// ASCII lowercase exponent byte (`'e'`).
pub(crate) const BYTE_LOWER_E: u8 = b'e';

/// ASCII uppercase exponent byte (`'E'`).
pub(crate) const BYTE_UPPER_E: u8 = b'E';

/// Inline storage size in 8-byte words (`128` bytes) for [`crate::InlineRpcFuture`].
pub(crate) const INLINE_FUT_WORDS: usize = 16;

/// Maximum registered RPC methods scanned linearly before hashing.
pub(crate) const RPC_SMALL_METHODS_LIMIT: usize = 16;

/// Reciprocal multiplier for branchless `u32` division by `100` (`ceil(2^37 / 100)`).
pub(crate) const RPC_RECIP_DIV100_MUL: u64 = 0x51EB_851F;

/// Right-shift applied after [`RPC_RECIP_DIV100_MUL`] multiplication.
pub(crate) const RPC_RECIP_DIV100_SHIFT: u32 = 37;

/// Upper bound below which 32-bit reciprocal division by `100` is exact.
pub(crate) const RPC_FAST_DIV100_MAX: u64 = u32::MAX as u64;
