use super::*;

/// Global process-wide [`TimeoutPlugin`] singleton.
pub(crate) static TIMEOUT_PLUGIN: OnceLock<TimeoutPlugin> = OnceLock::new();
