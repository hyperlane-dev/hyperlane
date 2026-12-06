use super::*;

/// Global process-wide [`BodyLimitPlugin`] singleton.
pub(crate) static BODY_LIMIT_PLUGIN: OnceLock<BodyLimitPlugin> = OnceLock::new();

/// Preallocated rejection marker token avoiding per-reject `Arc::new` allocation.
pub(crate) static BODY_LIMIT_REJECT_TOKEN: OnceLock<ArcAnySendSync> = OnceLock::new();
