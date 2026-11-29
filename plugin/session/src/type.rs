use super::*;

/// Boxed `Send` future returned by async [`SessionStore`] trait methods.
pub type SessionFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Thread-safe shared reference to a pluggable [`SessionStore`].
pub type SharedSessionStore = Arc<dyn SessionStore>;

/// Fast internal hash map backed by [`SessionFxBuildHasher`].
pub(crate) type SessionFxHashMap<K, V> = HashMap<K, V, SessionFxBuildHasher>;

/// Fixed-size 64-way cache-aligned sharded session storage array.
pub(crate) type SessionShardArray = Box<[SessionShard; SESSION_SHARD_COUNT]>;
