use super::*;

/// Global process-wide [`EtagPlugin`] singleton.
pub(crate) static ETAG_PLUGIN: OnceLock<EtagPlugin> = OnceLock::new();
