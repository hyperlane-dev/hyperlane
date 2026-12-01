use super::*;

/// Pluggable sink receiving tamper-evident [`AuditRecord`] events.
pub trait AuditSink: Send + Sync + 'static {
    /// Records one finalized hash-chained [`AuditRecord`].
    ///
    /// # Arguments
    ///
    /// - `AuditRecord` - Finalized audit trail event.
    fn record(&self, event: AuditRecord);
}
