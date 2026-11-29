use super::*;

/// Boxed `Send` future returned by [`ShutdownCallback::on_shutdown`].
pub type ShutdownFuture<'a> = Pin<Box<dyn Future<Output = ()> + Send + 'a>>;

/// Thread-safe shared reference to a registered [`ShutdownCallback`].
pub type SharedShutdownCallback = Arc<dyn ShutdownCallback>;

/// Fixed-size array of cache-line-isolated [`ShutdownShard`] handles.
pub(crate) type ShutdownShardArray = Box<[Arc<ShutdownShard>; SHUTDOWN_SHARD_COUNT]>;
