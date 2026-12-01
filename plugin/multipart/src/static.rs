use super::*;

/// Global process-wide [`MultipartPlugin`] singleton.
pub(crate) static MULTIPART_PLUGIN: OnceLock<MultipartPlugin> = OnceLock::new();
