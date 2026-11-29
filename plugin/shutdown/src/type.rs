use super::*;

/// Boxed `Send` future returned by [`ShutdownCallback::on_shutdown`].
pub type ShutdownFuture<'a> = Pin<Box<dyn Future<Output = ()> + Send + 'a>>;
