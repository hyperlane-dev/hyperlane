use super::*;

/// Global process-wide [`IpFilterPlugin`] singleton initialized via [`IpFilterPlugin::init`].
pub(crate) static IP_FILTER_PLUGIN: OnceLock<IpFilterPlugin> = OnceLock::new();

/// Shared static attribute marker stamped when an IP rejection is staged synchronously.
pub(crate) static IP_FILTER_REJECTED_MARKER: OnceLock<ArcAnySendSync> = OnceLock::new();
