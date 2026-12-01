use super::*;

/// Global process-wide [`AuditPlugin`] singleton.
pub(crate) static AUDIT_PLUGIN: OnceLock<AuditPlugin> = OnceLock::new();
