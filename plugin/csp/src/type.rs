use super::*;

/// Pluggable callback invoked for each normalized [`CspViolationReport`] received by the collector.
pub(crate) type ViolationHandler = Arc<dyn Fn(&CspViolationReport) + Send + Sync>;
