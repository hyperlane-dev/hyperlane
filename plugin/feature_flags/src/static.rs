use super::*;

/// Process-wide singleton holding the active [`FeatureFlagsPlugin`] instance.
pub(crate) static FEATURE_FLAGS_PLUGIN: OnceLock<FeatureFlagsPlugin> = OnceLock::new();
