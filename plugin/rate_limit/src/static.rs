use super::*;

/// Global process-wide [`RateLimitPlugin`] singleton initialized via [`RateLimitPlugin::init`].
pub(crate) static RATE_LIMIT_PLUGIN: OnceLock<RateLimitPlugin> = OnceLock::new();

/// Shared static attribute marker stamped when a `429` response is staged synchronously.
pub(crate) static RATE_LIMIT_REJECTED_MARKER: OnceLock<ArcAnySendSync> = OnceLock::new();
