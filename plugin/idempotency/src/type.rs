use super::*;

/// Boxed `Send` future returned by asynchronous [`IdempotencyStore`] trait methods.
pub type IdempotencyFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
