use super::*;

/// Global process-wide [`EnvPlugin`] singleton.
pub(crate) static ENV_PLUGIN: OnceLock<EnvPlugin> = OnceLock::new();
