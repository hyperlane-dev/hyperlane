use super::*;

/// Boxed `Send` future returned by an async [`HealthCheck`].
pub type HealthFuture<'a> = Pin<Box<dyn Future<Output = CheckOutcome> + Send + 'a>>;
