use super::*;

/// Global process-wide [`CircuitBreakerPlugin`] singleton initialized via [`CircuitBreakerPlugin::init`].
pub(crate) static CIRCUIT_BREAKER_PLUGIN: OnceLock<CircuitBreakerPlugin> = OnceLock::new();
