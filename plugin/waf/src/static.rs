use super::*;

/// Process-wide singleton holding the initialized [`WafPlugin`].
pub(crate) static GLOBAL_WAF_PLUGIN: OnceLock<WafPlugin> = OnceLock::new();
