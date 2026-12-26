use super::*;

/// Callback sink invoked synchronously whenever a valid browser report batch is ingested.
pub trait ReportSink: Send + Sync + 'static {
    /// Receives one or more validated [`BrowserReport`] summaries for SIEM, logging, or metrics export.
    ///
    /// # Arguments
    ///
    /// - `&[BrowserReport]` - Non-empty slice of ingested browser reports.
    fn on_reports(&self, reports: &[BrowserReport]);
}
