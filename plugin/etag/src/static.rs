use super::*;

/// Global process-wide [`EtagPlugin`] singleton.
pub(crate) static ETAG_PLUGIN: OnceLock<EtagPlugin> = OnceLock::new();

/// Pre-cached `Arc<bool>` marker for zero-alloc `If-Match` precondition rejection handoff.
pub(crate) static ETAG_REJECT_MARKER: OnceLock<ArcAnySendSync> = OnceLock::new();
