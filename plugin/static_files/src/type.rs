use super::*;

/// Fixed-size 64-way sharded hot-file cache array keyed by normalized relative URL path.
pub(crate) type StaticCacheShardArray =
    Box<[RwLock<HashMapXxHash3_64<String, Arc<CachedRouteEntry>>>; STATIC_CACHE_SHARDS]>;
