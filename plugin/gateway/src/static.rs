use super::*;

/// Global initialized [`GatewayPlugin`] instance.
pub(crate) static GATEWAY_PLUGIN: OnceLock<GatewayPlugin> = OnceLock::new();

/// Process-wide monotonic clock anchor avoiding repeated `SystemTime::now()` syscalls.
pub(crate) static GATEWAY_CLOCK_ANCHOR: OnceLock<GatewayClockAnchor> = OnceLock::new();
