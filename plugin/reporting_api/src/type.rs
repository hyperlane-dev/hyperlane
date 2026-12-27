use super::*;

/// Thread-safe shared reference to a custom [`ReportSink`] callback.
pub(crate) type ReportSinkArc = Arc<dyn ReportSink>;

/// Single-pass extracted `(content_length, content_type)` request header pair for report ingestion.
pub(crate) type IngestHeaderPair<'a> = (Option<&'a str>, Option<&'a str>);
