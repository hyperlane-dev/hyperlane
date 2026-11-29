use super::*;

/// Zero-allocation hash map used inside each hot-file cache shard.
pub(crate) type StaticCacheShardMap =
    HashMap<String, Arc<CachedRouteEntry>, BuildHasherDefault<FxHasher>>;
