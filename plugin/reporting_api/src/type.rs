use super::*;

/// Thread-safe shared reference to a custom [`ReportSink`] callback.
pub(crate) type ReportSinkArc = Arc<dyn ReportSink>;
