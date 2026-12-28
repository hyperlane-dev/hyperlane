use super::*;

/// Zero-allocation hash map used inside each hot-file cache shard.
pub(crate) type StaticCacheShardMap =
    HashMap<String, Arc<CachedRouteEntry>, BuildHasherDefault<FxHasher>>;

/// Bounded negative-miss map storing expiration deadlines for unmatched static URL paths.
pub(crate) type StaticMissShardMap = HashMap<String, Instant, BuildHasherDefault<FxHasher>>;

/// Single-flight deduplication map tracking in-progress disk loads per cache shard.
pub(crate) type StaticInFlightMap = HashMap<String, Arc<Notify>, BuildHasherDefault<FxHasher>>;

/// Single-pass extracted request headers `(accept_encoding, if_none_match, range)`.
pub(crate) type ScannedStaticHeaders<'a> = (Option<&'a str>, Option<&'a str>, Option<&'a str>);

/// Synchronous hot-cache hit payload `(cached_file, is_head, is_not_modified, evaluated_range)`.
pub(crate) type SyncStaticHit = (Arc<CachedFile>, bool, bool, Option<Option<(usize, usize)>>);

/// Deferred cold-miss descriptor `(cache_key, has_special, shard_idx, enc_mask, is_head)`.
pub(crate) type StaticCacheMiss = (String, bool, usize, u8, bool);
