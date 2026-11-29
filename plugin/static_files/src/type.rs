use super::*;

/// Zero-allocation hash map used inside each hot-file cache shard.
pub(crate) type StaticCacheShardMap =
    HashMap<String, Arc<CachedRouteEntry>, BuildHasherDefault<FxHasher>>;

/// Fixed-size 64-way cache-aligned sharded hot-file cache array keyed by normalized relative URL path.
pub(crate) type StaticCacheShardArray = Box<[StaticCacheShard; STATIC_CACHE_SHARDS]>;
