use super::*;

/// Global process-wide [`ConcurrencyPlugin`] singleton initialized via [`ConcurrencyPlugin::init`].
pub(crate) static CONCURRENCY_PLUGIN: OnceLock<ConcurrencyPlugin> = OnceLock::new();
