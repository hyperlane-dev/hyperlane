use super::*;

/// Process-wide [`DedupPlugin`] singleton initialized once before server startup.
pub(crate) static GLOBAL_DEDUP_PLUGIN: OnceLock<DedupPlugin> = OnceLock::new();
