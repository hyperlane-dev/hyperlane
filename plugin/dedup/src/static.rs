use super::*;

/// Process-wide [`DedupPlugin`] singleton initialized once before server startup.
pub(crate) static GLOBAL_DEDUP_PLUGIN: OnceLock<DedupPlugin> = OnceLock::new();

/// Shared static attribute marker stamped on requests that bypassed coalescing.
pub(crate) static DEDUP_BYPASSED_MARKER: OnceLock<ArcAnySendSync> = OnceLock::new();
