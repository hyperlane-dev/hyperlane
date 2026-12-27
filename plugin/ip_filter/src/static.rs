use super::*;

/// Global process-wide [`IpFilterPlugin`] singleton initialized via [`IpFilterPlugin::init`].
pub(crate) static IP_FILTER_PLUGIN: OnceLock<IpFilterPlugin> = OnceLock::new();
