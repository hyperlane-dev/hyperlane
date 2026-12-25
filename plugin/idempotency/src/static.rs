use super::*;

/// Global process-wide [`IdempotencyPlugin`] singleton initialized via [`IdempotencyPlugin::init`].
pub(crate) static IDEMPOTENCY_PLUGIN: OnceLock<IdempotencyPlugin> = OnceLock::new();

/// Process-wide monotonic clock anchor for fast idempotency TTL evaluation.
pub(crate) static IDEMPOTENCY_CLOCK_ANCHOR: OnceLock<IdempotencyClockAnchor> = OnceLock::new();
