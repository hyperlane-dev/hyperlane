use super::*;

/// Process-wide singleton holding the initialized [`WafPlugin`].
pub(crate) static GLOBAL_WAF_PLUGIN: OnceLock<WafPlugin> = OnceLock::new();

/// Shared static attribute marker stamped when a WAF rejection is staged synchronously.
pub(crate) static WAF_REJECTED_MARKER: OnceLock<ArcAnySendSync> = OnceLock::new();
