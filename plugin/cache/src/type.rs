use super::*;

/// Boxed `Send` future returned by async [`CacheStore`] trait methods.
pub type CacheFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Fixed-size 64-way sharded single-flight inflight table.
pub(crate) type InFlightShardArray =
    Box<[Mutex<HashMapXxHash3_64<String, Arc<InFlightSlot>>>; CACHE_SHARD_COUNT]>;
