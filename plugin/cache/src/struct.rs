use super::*;

/// Cached HTTP response or arbitrary byte payload with headers and timestamp metadata.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct CachedValue {
    /// Cached HTTP status code (for example `200`).
    #[get(type(copy))]
    pub(crate) status_code: usize,
    /// Cached response headers `(name, value)`.
    pub(crate) headers: Vec<(String, String)>,
    /// Cached payload bytes.
    pub(crate) body: Vec<u8>,
    /// Unix epoch millisecond when this entry was stored.
    #[get(type(copy))]
    pub(crate) stored_at_ms: u64,
}

/// Prebuilt HTTP/1.1 wire fragments for zero-allocation cache-hit and `304 Not Modified` transmission.
pub(crate) struct CachedHttp11Wire {
    /// Complete HTTP/1.1 `GET` response bytes without diagnostic `X-Cache`/`Age` headers.
    pub(crate) without_diag: Vec<u8>,
    /// HTTP/1.1 `GET` response bytes up to and including `x-cache: HIT\r\nage: `.
    pub(crate) with_diag_prefix: Vec<u8>,
    /// Remaining HTTP/1.1 `GET` bytes starting with `\r\n\r\n` followed by the body.
    pub(crate) with_diag_suffix: Vec<u8>,
    /// Complete HTTP/1.1 `HEAD` response bytes without diagnostic `X-Cache`/`Age` headers.
    pub(crate) without_diag_head: Vec<u8>,
    /// HTTP/1.1 `HEAD` response bytes up to and including `x-cache: HIT\r\nage: `.
    pub(crate) with_diag_head_prefix: Vec<u8>,
    /// Cached `ETag` header value for conditional `If-None-Match` evaluation, if present.
    pub(crate) etag: Option<Box<str>>,
    /// Complete HTTP/1.1 `304 Not Modified` wire bytes without diagnostic headers (empty when `etag` is `None`).
    pub(crate) wire_304_without_diag: Box<[u8]>,
    /// HTTP/1.1 `304 Not Modified` wire prefix ending with `x-cache: HIT\r\nage: ` (empty when `etag` is `None`).
    pub(crate) wire_304_with_diag_prefix: Box<[u8]>,
}

/// Internal cache record pairing a [`CachedValue`] with expiration, footprint, and lazy wire cache.
pub(crate) struct CacheEntry {
    /// Cached payload.
    pub(crate) value: CachedValue,
    /// Unix epoch millisecond at which this entry expires.
    pub(crate) expires_at_ms: u64,
    /// Approximate memory footprint in bytes for budget enforcement.
    pub(crate) footprint_bytes: usize,
    /// Lazily initialized HTTP/1.1 wire bytes shared across concurrent cache hits.
    pub(crate) wire_cache: OnceLock<Option<Box<CachedHttp11Wire>>>,
}

/// Single-flight coordination slot coalescing concurrent cache misses for one key.
pub(crate) struct InFlightSlot {
    /// Notifier woken once the leader finishes loading.
    pub(crate) notify: Notify,
    /// Completed result shared with all waiting followers.
    pub(crate) result: Mutex<Option<Option<CachedValue>>>,
}

/// Cancellation- and panic-safe guard releasing an in-flight cache slot on early drop.
pub(crate) struct CacheInFlightGuard<'a> {
    /// Owning shard's in-flight registry.
    pub(crate) inflight: &'a Mutex<HashMapXxHash3_64<String, Arc<InFlightSlot>>>,
    /// Shared single-flight slot.
    pub(crate) slot: &'a Arc<InFlightSlot>,
    /// Key being loaded.
    pub(crate) key: &'a str,
    /// Set to `true` once the leader published its outcome normally.
    pub(crate) completed: bool,
}

/// Configuration for [`ShardedMemoryCache`] and [`CachePlugin`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct CacheConfig {
    /// Default entry TTL in milliseconds when no `Cache-Control: max-age` override is present.
    #[get(type(copy))]
    pub(crate) default_ttl_ms: u64,
    /// Maximum cached entries across all 64 shards.
    #[get(type(copy))]
    pub(crate) max_entries: usize,
    /// Maximum aggregate memory footprint across all 64 shards in bytes.
    #[get(type(copy))]
    pub(crate) max_bytes: usize,
    /// Maximum single response body length eligible for automatic HTTP response caching.
    #[get(type(copy))]
    pub(crate) max_entry_bytes: usize,
    /// Bypasses HTTP response caching when `Authorization` or `Cookie` is present when `true`.
    #[get(type(copy))]
    pub(crate) bypass_authenticated: bool,
    /// Emits diagnostic `X-Cache` and `Age` headers when `true`.
    #[get(type(copy))]
    pub(crate) emit_diagnostic_headers: bool,
}

/// Monotonic epoch anchor pairing an [`Instant`] with its initial Unix epoch millisecond timestamp.
pub(crate) struct CacheClockAnchor {
    /// Monotonic origin instant.
    pub(crate) instant: Instant,
    /// Unix epoch milliseconds captured at `instant`.
    pub(crate) unix_ms: u64,
}

/// Stashed synchronous cache-hit lookup handed from `try_handle_sync` to `handle` without re-probing.
pub(crate) struct StashedCacheHit {
    /// Matched shared cache entry.
    pub(crate) entry: Arc<CacheEntry>,
    /// Monotonic Unix millisecond timestamp observed during the hit check.
    pub(crate) now_ms: u64,
    /// `true` when the incoming request method was `HEAD`.
    pub(crate) is_head: bool,
}

/// Keep-alive reusable attribute slot holding the active HTTP cache key across request and response hooks.
pub(crate) struct CacheKeySlot {
    /// `true` while a cacheable request miss is awaiting response-hook storage.
    pub(crate) active: bool,
    /// Reusable heap string buffer preserving capacity across keep-alive requests.
    pub(crate) key: String,
}

/// Cache-line-aligned mutable cache metrics isolated from read-only shard pointers and configuration.
#[repr(align(128))]
pub(crate) struct CacheCounters {
    /// Lock-free count of live entries across all shards.
    pub(crate) entry_count: AtomicUsize,
    /// Lock-free estimated total byte usage across all shards.
    pub(crate) total_bytes: AtomicUsize,
    /// Lower bound on the earliest `expires_at_ms` across all live entries (`u64::MAX` when empty).
    pub(crate) min_expires_at_ms: AtomicU64,
    /// 64-bit bitmap marking shards that currently hold at least one entry.
    pub(crate) non_empty_shards: AtomicU64,
}

/// Hybrid small-slice / hash-map shard table eliminating hashbrown bucket overhead on sparse shards.
pub(crate) struct ShardTable {
    /// Contiguous `(hash, key, entry)` list used while `len <= SHARD_SMALL_VEC_LIMIT` (empty once promoted).
    pub(crate) small: Vec<(u64, String, Arc<CacheEntry>)>,
    /// Promoted boxed `XxHash3_64` hash map used when a shard holds more than [`SHARD_SMALL_VEC_LIMIT`] keys.
    pub(crate) large: Option<Box<HashMapXxHash3_64<String, Arc<CacheEntry>>>>,
}

/// Cache-line padded shard container preventing false sharing between adjacent shard locks.
#[repr(align(128))]
pub(crate) struct CacheShard {
    /// Read-write guarded per-shard table of cached entries.
    pub(crate) map: RwLock<ShardTable>,
}

/// Shared interior state of [`ShardedMemoryCache`].
pub(crate) struct ShardedMemoryCacheInner {
    /// Cache capacity and TTL configuration.
    pub(crate) config: CacheConfig,
    /// 64-way sharded entry tables.
    pub(crate) shards: Box<[CacheShard; CACHE_SHARD_COUNT]>,
    /// 64-way sharded single-flight stampede-coalescing map.
    pub(crate) inflight: InFlightShardArray,
    /// Cache-line-isolated mutable entry/byte/expiration counters.
    pub(crate) counters: CacheCounters,
}

/// High-concurrency 64-way sharded bounded in-memory [`CacheStore`] with single-flight coalescing.
#[derive(Clone)]
pub struct ShardedMemoryCache {
    /// Shared sharded cache state.
    pub(crate) inner: Arc<ShardedMemoryCacheInner>,
}

/// Process-wide [`CachePlugin`] singleton storing [`CacheConfig`] and a pluggable [`CacheStore`].
#[derive(Clone)]
pub struct CachePlugin {
    /// Active HTTP caching policy.
    pub(crate) config: CacheConfig,
    /// Backing cache store (default [`ShardedMemoryCache`] or custom distributed store).
    pub(crate) store: Arc<dyn CacheStore>,
    /// Direct zero-boxing handle when initialized with the built-in [`ShardedMemoryCache`].
    pub(crate) local_store: Option<ShardedMemoryCache>,
}

/// Opt-in request middleware serving cached `GET`/`HEAD` responses with `X-Cache: HIT` and `Age`.
#[derive(Clone, Copy, Debug, Default)]
#[hyperlane::request_middleware(-80)]
pub struct CacheRequestHook;

/// Opt-in response middleware storing eligible `200 OK` responses according to `Cache-Control` and `Vary`.
#[derive(Clone, Copy, Debug, Default)]
#[hyperlane::response_middleware(-65)]
pub struct CacheResponseHook;
