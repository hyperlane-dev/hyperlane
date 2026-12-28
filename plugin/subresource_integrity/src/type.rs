use super::*;

/// Composite cache key `(xxh3_64_content_hash, body_len, algorithm_bitmask)` for 64-shard SRI digest lookup.
pub(crate) type DigestCacheKey = (u64, usize, u8);

/// Per-shard LRU/bounded map storing cached formatted `X-Content-SRI` values.
pub(crate) type DigestCacheShardMap = HashMap<DigestCacheKey, Arc<str>>;

/// 256-bit ASCII byte prefilter mask stored as four `u64` words.
pub(crate) type PrefilterMask256 = [u64; 4];

/// Parsed SRI token slice `(algorithm, base64_digest_bytes)`.
pub(crate) type ParsedSriToken<'a> = (SriAlgorithm, &'a [u8]);
