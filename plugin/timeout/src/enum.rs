/// Error returned by [`TimeoutPlugin::timeout_future`] when the request deadline elapses.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TimeoutError {
    /// Remaining request deadline expired before the future completed.
    DeadlineExceeded,
}
