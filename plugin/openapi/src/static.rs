use super::*;

/// Global process-wide [`OpenApiPlugin`] singleton.
pub(crate) static OPENAPI_PLUGIN: OnceLock<OpenApiPlugin> = OnceLock::new();
