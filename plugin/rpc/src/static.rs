use super::*;

/// Global initialized [`RpcPlugin`] instance.
pub(crate) static RPC_PLUGIN: OnceLock<RpcPlugin> = OnceLock::new();

/// Lazily prebuilt HTTP/1.1 `405 Method Not Allowed` wire bytes.
pub(crate) static WIRE_405_CACHE: OnceLock<Vec<u8>> = OnceLock::new();

/// Lazily prebuilt HTTP/1.1 `413 Payload Too Large` wire bytes.
pub(crate) static WIRE_413_CACHE: OnceLock<Vec<u8>> = OnceLock::new();

/// Lazily prebuilt HTTP/1.1 `204 No Content` wire bytes.
pub(crate) static WIRE_204_CACHE: OnceLock<Vec<u8>> = OnceLock::new();

/// Lazily prebuilt HTTP/1.1 `200 OK` wire bytes carrying [`PREBUILT_PARSE_ERROR`].
pub(crate) static WIRE_PARSE_ERROR_CACHE: OnceLock<Vec<u8>> = OnceLock::new();

/// Lazily prebuilt HTTP/1.1 `200 OK` wire bytes carrying [`PREBUILT_INVALID_REQUEST`].
pub(crate) static WIRE_INVALID_REQUEST_CACHE: OnceLock<Vec<u8>> = OnceLock::new();

/// Lazily prebuilt HTTP/1.1 `200 OK` wire bytes carrying [`PREBUILT_BATCH_TOO_LARGE`].
pub(crate) static WIRE_BATCH_TOO_LARGE_CACHE: OnceLock<Vec<u8>> = OnceLock::new();

thread_local! {
    /// Per-thread reusable HTTP/1.1 JSON wire buffers avoiding allocations and large stack frames across `.await`.
    pub(crate) static RPC_WIRE_BUF_POOL: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
}
