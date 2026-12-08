use super::*;

/// Global initialized [`MqPlugin`] instance.
pub(crate) static MQ_PLUGIN: OnceLock<MqPlugin> = OnceLock::new();

/// Process-wide `(unix_epoch_ms, monotonic_instant)` anchor avoiding `SystemTime::now()` per message.
pub(crate) static MQ_TIME_ANCHOR: OnceLock<(u64, Instant)> = OnceLock::new();
