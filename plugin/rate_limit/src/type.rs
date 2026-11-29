use super::*;

/// Thread-safe shared reference to a pluggable [`KeyExtractor`].
pub type SharedKeyExtractor = Arc<dyn KeyExtractor>;

/// Thread-safe shared reference to a pluggable [`RateLimitStore`].
pub type SharedRateLimitStore = Arc<dyn RateLimitStore>;

/// Zero-allocation hash map used inside each rate-limiter shard.
pub(crate) type RateLimitShardMap = HashMap<String, BucketEntry, BuildHasherDefault<FxHasher>>;

/// Fixed-size 64-way cache-aligned sharded rate-limiter entry map.
pub(crate) type RateLimitShardArray = Box<[RateLimitShard; RATE_LIMIT_SHARD_COUNT]>;
