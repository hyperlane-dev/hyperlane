use super::*;

/// Global process-wide [`IdempotencyPlugin`] singleton initialized via [`IdempotencyPlugin::init`].
pub(crate) static IDEMPOTENCY_PLUGIN: OnceLock<IdempotencyPlugin> = OnceLock::new();
