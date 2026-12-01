use super::*;

/// Async background job handler trait executed by [`Scheduler`].
pub trait JobHandler: Send + Sync + 'static {
    /// Executes one scheduled invocation of the job.
    ///
    /// # Returns
    ///
    /// - `Pin<Box<dyn Future<Output = Result<(), String>> + Send>>` - Async execution future.
    fn run(&self) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send>>;
}
