use super::*;

/// Boxed `Send` future returned by asynchronous [`IdempotencyStore`] trait methods.
pub type IdempotencyFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Thread-safe shared reference to a pluggable [`IdempotencyStore`].
pub type SharedIdempotencyStore = Arc<dyn IdempotencyStore>;

/// 64-way sharded hash table array backing [`InMemoryIdempotencyStore`].
pub(crate) type IdempotencyShardArray =
    Box<[RwLock<HashMapXxHash3_64<String, IdempotencySlot>>; IDEMPOTENCY_SHARD_COUNT]>;
