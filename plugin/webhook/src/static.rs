use super::*;

/// Global process-wide [`WebhookPlugin`] singleton initialized via [`WebhookPlugin::init`].
pub(crate) static WEBHOOK_PLUGIN: OnceLock<WebhookPlugin> = OnceLock::new();

/// Static zero-allocation reject marker for `401 Unauthorized` webhook rejections.
pub(crate) static WEBHOOK_REJECT_UNAUTH: OnceLock<ArcAnySendSync> = OnceLock::new();

/// Static zero-allocation reject marker for `409 Conflict` replayed webhook rejections.
pub(crate) static WEBHOOK_REJECT_REPLAY: OnceLock<ArcAnySendSync> = OnceLock::new();

/// Static zero-allocation reject marker for `413 Payload Too Large` webhook rejections.
pub(crate) static WEBHOOK_REJECT_TOO_LARGE: OnceLock<ArcAnySendSync> = OnceLock::new();
