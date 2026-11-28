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
pub(crate) const RPC_SINGLE_RESPONSE_CAP: usize = 64;

/// Static JSON prefix for compact JSON-RPC 2.0 response objects.
pub(crate) const RPC_JSON_PREFIX: &[u8] = br#"{"jsonrpc":"2.0","id":"#;

/// Static JSON field separator before the `"result"` payload.
pub(crate) const RPC_JSON_RESULT_KEY: &[u8] = br#","result":"#;

/// Static JSON field separator before the `"error"` payload.
pub(crate) const RPC_JSON_ERROR_KEY: &[u8] = br#","error":"#;
