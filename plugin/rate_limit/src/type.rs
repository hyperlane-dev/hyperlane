use super::*;

/// Zero-allocation hash map used inside each rate-limiter shard.
pub(crate) type RateLimitShardMap = HashMap<String, BucketEntry, BuildHasherDefault<FxHasher>>;
