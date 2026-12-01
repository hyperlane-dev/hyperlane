use super::*;

/// Global process-wide [`BodyLimitPlugin`] singleton.
pub(crate) static BODY_LIMIT_PLUGIN: OnceLock<BodyLimitPlugin> = OnceLock::new();
