use super::*;

/// Global process-wide [`WebhookPlugin`] singleton initialized via [`WebhookPlugin::init`].
pub(crate) static WEBHOOK_PLUGIN: OnceLock<WebhookPlugin> = OnceLock::new();
