use super::*;

/// Global process-wide [`CachePlugin`] singleton initialized via [`CachePlugin::init`].
pub(crate) static CACHE_PLUGIN: OnceLock<CachePlugin> = OnceLock::new();

/// Process-wide monotonic clock anchor avoiding per-lookup `SystemTime::now()` syscalls.
pub(crate) static CACHE_CLOCK_ANCHOR: OnceLock<CacheClockAnchor> = OnceLock::new();
