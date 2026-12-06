use super::*;

/// Global process-wide [`CompressionPlugin`] singleton.
pub(crate) static COMPRESSION_PLUGIN: OnceLock<CompressionPlugin> = OnceLock::new();

/// Preallocated `415 Unsupported Media Type` marker avoiding per-reject `Arc::new`.
pub(crate) static COMPRESSION_REJECT_415_TOKEN: OnceLock<ArcAnySendSync> = OnceLock::new();

/// Preallocated `413 Payload Too Large` marker avoiding per-reject `Arc::new`.
pub(crate) static COMPRESSION_REJECT_413_TOKEN: OnceLock<ArcAnySendSync> = OnceLock::new();
