use super::*;

/// Global initialized [`RpcPlugin`] instance.
pub(crate) static RPC_PLUGIN: OnceLock<RpcPlugin> = OnceLock::new();

/// Lazily prebuilt HTTP/1.1 `405 Method Not Allowed` wire bytes.
pub(crate) static WIRE_405_CACHE: OnceLock<ResponseData> = OnceLock::new();

/// Lazily prebuilt HTTP/1.1 `413 Payload Too Large` wire bytes.
pub(crate) static WIRE_413_CACHE: OnceLock<ResponseData> = OnceLock::new();

/// Lazily prebuilt HTTP/1.1 `204 No Content` wire bytes.
pub(crate) static WIRE_204_CACHE: OnceLock<ResponseData> = OnceLock::new();
