use super::*;

/// Global process-wide [`AuditPlugin`] singleton.
pub(crate) static AUDIT_PLUGIN: OnceLock<AuditPlugin> = OnceLock::new();

/// Process-wide monotonic wall-clock anchor eliminating per-event `SystemTime::now()` syscalls.
pub(crate) static AUDIT_CLOCK_ANCHOR: OnceLock<AuditClockAnchor> = OnceLock::new();
