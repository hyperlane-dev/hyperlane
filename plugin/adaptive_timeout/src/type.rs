use super::*;

/// Compiled exact excluded paths represented as either a compact slice or an `XxHash3_64` hash set.
pub(crate) type CompiledExcludedPaths = (Box<[Box<str>]>, Option<HashSetXxHash3_64<String>>);

/// Prefilter metadata for exact excluded paths: `(first_byte_mask, len_mask, min_len, max_len)`.
pub(crate) type ExactExclusionMeta = ([u64; 4], u64, usize, usize);

/// Prefilter metadata for segment-bounded prefixes: `(first_byte_mask, has_root, min_non_root_len)`.
pub(crate) type PrefixFilterMeta = ([u64; 4], bool, usize);

/// Compiled excluded prefixes paired with their 256-bit prefilter metadata.
pub(crate) type CompiledExcludedPrefixes = (Box<[Box<str>]>, PrefixFilterMeta);

/// Compact `(effective_timeout_ms, p99_ms, ewma_ms, is_cold_start)` snapshot read lock-free from a tracker.
pub(crate) type TrackerSnapshot = (u64, u64, u64, bool);

/// Borrowed client timeout headers extracted in a single small-map header pass: `(primary_or_custom, grpc_timeout)`.
pub(crate) type ScannedTimeoutHeaders<'a> = (Option<&'a str>, Option<&'a str>);
