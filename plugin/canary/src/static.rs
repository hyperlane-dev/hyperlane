use super::*;

/// Global process-wide [`CanaryPlugin`] singleton.
pub(crate) static CANARY_PLUGIN: OnceLock<CanaryPlugin> = OnceLock::new();
