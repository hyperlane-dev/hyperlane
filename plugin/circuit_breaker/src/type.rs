use super::*;

/// Thread-safe predicate deciding whether an HTTP response status code counts as a circuit failure.
pub type FailureStatusPredicate = Arc<dyn Fn(usize) -> bool + Send + Sync>;
