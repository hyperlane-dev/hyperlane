use super::*;

/// Thread-safe custom request ID generator closure type used by [`crate::RequestIdStrategy::Custom`].
pub type RequestIdGenerator = Arc<dyn Fn() -> String + Send + Sync>;
