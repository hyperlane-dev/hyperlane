use super::*;

/// Global process-wide [`CompressionPlugin`] singleton.
pub(crate) static COMPRESSION_PLUGIN: OnceLock<CompressionPlugin> = OnceLock::new();
