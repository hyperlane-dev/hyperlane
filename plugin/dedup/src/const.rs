/// Diagnostic response header naming the singleflight coalescing status (`LEADER`, `COALESCED`, `BYPASS`).
pub const HEADER_X_DEDUP_STATUS: &str = "x-dedup-status";

/// Diagnostic `X-Dedup-Status` value emitted on the request that executed upstream/handler logic.
pub const DEDUP_STATUS_LEADER: &str = "LEADER";

/// Diagnostic `X-Dedup-Status` value emitted on follower requests served from the leader's response.
pub const DEDUP_STATUS_COALESCED: &str = "COALESCED";

/// Diagnostic `X-Dedup-Status` value emitted when a request bypassed coalescing.
pub const DEDUP_STATUS_BYPASS: &str = "BYPASS";

/// Default maximum number of concurrent tracked singleflight keys across all shards (`16_384`).
pub const DEFAULT_MAX_INFLIGHT_FLIGHTS: usize = 16_384;

/// Default maximum response body size in bytes eligible to broadcast to coalesced followers (`1 MiB`).
pub const DEFAULT_MAX_COALESCED_BODY_BYTES: usize = 1024 * 1024;

/// Default maximum duration in milliseconds a follower waits for the leader before falling back (`30_000` ms).
pub const DEFAULT_WAIT_TIMEOUT_MS: u64 = 30_000;

/// Number of cache-line-aligned singleflight shards (power of two).
pub(crate) const DEDUP_SHARD_COUNT: usize = 64;

/// Number of cache-line-aligned telemetry stripes eliminating cross-core counter false sharing.
pub(crate) const DEDUP_METRIC_STRIPES: usize = 32;

/// Bitmask mapping a 64-bit hash to one of `DEDUP_SHARD_COUNT` shards.
pub(crate) const DEDUP_SHARD_MASK: usize = DEDUP_SHARD_COUNT - 1;

/// FNV-1a 64-bit offset basis used by inline shard hashing.
pub(crate) const DEDUP_FNV1A_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;

/// Primary odd mixing multiplier for 8-byte key chunks in inline shard hashing.
pub(crate) const DEDUP_SHARD_MUL1: u64 = 0x9e37_79b9_7f4a_7c15;

/// Tail mixing multiplier for trailing bytes in inline shard hashing.
pub(crate) const DEDUP_SHARD_MUL2: u64 = 0x517c_c1b7_2722_0a95;

/// Maximum number of exact bypass paths scanned linearly before switching to an `O(1)` hash set.
pub(crate) const BYPASS_HASH_THRESHOLD: usize = 4;

/// Maximum query parameter count sorted on the stack before falling back to heap `Vec`.
pub(crate) const DEDUP_QUERY_STACK_SORT_CAP: usize = 8;

/// Internal [`hyperlane::Context`] attribute key storing the active [`crate::DedupLeaderGuard`].
pub(crate) const ATTR_DEDUP_LEADER_GUARD: &str = "hyperlane.dedup.leader_guard";

/// Internal [`hyperlane::Context`] attribute key marking a request that bypassed coalescing.
pub(crate) const ATTR_DEDUP_BYPASSED: &str = "hyperlane.dedup.bypassed";

/// Path root slash used during prefix normalization.
pub(crate) const PATH_SLASH: &str = "/";

/// Trailing slash character trimmed during prefix normalization.
pub(crate) const PATH_SLASH_CHAR: char = '/';

/// Path separator byte checked for segment-bounded prefix matching.
pub(crate) const PATH_SLASH_BYTE: u8 = b'/';

/// Field delimiter byte separating key components (`method`, `path`, `query`, `vary` headers).
pub(crate) const KEY_DELIM: char = '\x1f';

/// Separator byte between `vary` header name and value inside derived flight keys.
pub(crate) const KEY_KV_SEP: char = '=';

/// Query string separator placed between path and query parameters in derived flight keys.
pub(crate) const QUERY_SEP: char = '?';

/// Query pair separator used when deriving canonical query key components.
pub(crate) const QUERY_PAIR_SEP: char = '&';

/// Value separator used when multiple header values appear for one vary header.
pub(crate) const VALUE_JOIN_SEP: char = ',';
