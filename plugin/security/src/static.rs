use super::*;

/// Global process-wide [`SecurityPlugin`] singleton initialized via [`SecurityPlugin::init`].
pub(crate) static SECURITY_PLUGIN: OnceLock<SecurityPlugin> = OnceLock::new();

/// Shared zero-allocation attribute marker indicating a staged security rejection.
pub(crate) static SECURITY_REJECT_MARKER: OnceLock<ArcAnySendSync> = OnceLock::new();
