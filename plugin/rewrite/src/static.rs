use super::*;

/// Global process-wide [`RewritePlugin`] singleton initialized via [`RewritePlugin::init`].
pub(crate) static REWRITE_PLUGIN: OnceLock<RewritePlugin> = OnceLock::new();
