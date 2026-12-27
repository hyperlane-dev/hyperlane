use super::*;

/// Global process-wide [`AuthPlugin`] singleton initialized via [`AuthPlugin::init`].
pub(crate) static AUTH_PLUGIN: OnceLock<AuthPlugin> = OnceLock::new();

/// Shared preallocated `401 Unauthorized` stashed rejection marker avoiding per-reject `Arc::new`.
#[cfg(test)]
pub(crate) static AUTH_REJECT_401_TOKEN: OnceLock<ArcAnySendSync> = OnceLock::new();

/// Shared preallocated `403 Forbidden` stashed rejection marker avoiding per-reject `Arc::new`.
#[cfg(test)]
pub(crate) static AUTH_REJECT_403_TOKEN: OnceLock<ArcAnySendSync> = OnceLock::new();

/// Process-wide monotonic clock anchor for fast `auth_now_secs` timestamps.
pub(crate) static AUTH_CLOCK_ANCHOR: OnceLock<AuthClockAnchor> = OnceLock::new();
