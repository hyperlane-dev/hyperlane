use super::*;

/// User-facing configuration governing singleflight request coalescing in [`DedupEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct DedupConfig {
    /// Maximum concurrent distinct in-flight keys tracked across all 64 shards (`>= 1`).
    #[get(type(copy))]
    pub(crate) max_inflight_flights: usize,
    /// Maximum response body size in bytes eligible to broadcast to followers.
    #[get(type(copy))]
    pub(crate) max_body_bytes: usize,
    /// Maximum milliseconds a follower awaits the leader (`0` disables timeout).
    #[get(type(copy))]
    pub(crate) wait_timeout_ms: u64,
    /// Includes request query parameters in the flight key when `true`.
    #[get(type(copy))]
    pub(crate) include_query: bool,
    /// Bypasses requests carrying `Authorization` or `Cookie` headers when `true`.
    #[get(type(copy))]
    pub(crate) bypass_authenticated: bool,
    /// Coalesces `4xx`/`5xx` error responses when `true`; otherwise only `2xx`/`3xx` responses broadcast.
    #[get(type(copy))]
    pub(crate) coalesce_error_statuses: bool,
    /// Emits diagnostic `X-Dedup-Status` (`LEADER`/`COALESCED`/`BYPASS`) response headers when `true`.
    #[get(type(copy))]
    pub(crate) emit_status_header: bool,
    /// Request header names (case-insensitive) included in the flight key (for example `accept-encoding`).
    pub(crate) vary_headers: Vec<String>,
    /// Exact request paths excluded from coalescing.
    pub(crate) bypass_paths: Vec<String>,
    /// Segment-bounded request path prefixes excluded from coalescing.
    pub(crate) bypass_prefixes: Vec<String>,
}

/// Captured HTTP response shared zero-copy across all coalesced followers of a flight.
#[derive(Clone, Debug, Eq, Getter, PartialEq)]
pub struct CoalescedResponse {
    /// Captured HTTP status code.
    #[get(type(copy))]
    pub(crate) status_code: usize,
    /// Captured response headers `(name, value)` excluding diagnostic `X-Dedup-Status`.
    pub(crate) headers: Vec<(String, String)>,
    /// Captured response body bytes.
    pub(crate) body: Vec<u8>,
}

/// Internal shared payload pairing [`CoalescedResponse`] with lazily prebuilt HTTP/1.1 wire bytes.
#[derive(Debug)]
pub struct CoalescedPayload {
    /// Structured response fields for HTTP/2, HTTP/3, and fallback transmission.
    pub(crate) response: CoalescedResponse,
    /// Lazily serialized HTTP/1.1 `GET` wire response bytes (with optional `X-Dedup-Status: COALESCED`).
    pub(crate) wire_h11: OnceLock<Vec<u8>>,
    /// Lazily serialized HTTP/1.1 `HEAD` wire response bytes (with optional `X-Dedup-Status: COALESCED`).
    pub(crate) wire_h11_head: OnceLock<Vec<u8>>,
}

/// Point-in-time snapshot of [`DedupEngine`] lock-free atomic telemetry counters.
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct DedupMetricsSnapshot {
    /// Total requests elected as singleflight leaders.
    #[get(type(copy))]
    pub(crate) leaders_total: u64,
    /// Total follower requests satisfied from a leader's captured response.
    #[get(type(copy))]
    pub(crate) coalesced_total: u64,
    /// Total requests that bypassed coalescing or fell back after an aborted flight.
    #[get(type(copy))]
    pub(crate) bypassed_total: u64,
    /// Total follower requests that timed out waiting for their leader and fell back.
    #[get(type(copy))]
    pub(crate) timed_out_total: u64,
    /// Total leader flights aborted before producing a coalescable response.
    #[get(type(copy))]
    pub(crate) aborted_total: u64,
    /// Current number of active in-flight leader entries tracked across all shards.
    #[get(type(copy))]
    pub(crate) active_flights: usize,
}

/// Single cache-line-aligned per-thread telemetry stripe for [`DedupMetrics`].
#[repr(align(128))]
#[derive(Debug, Default)]
pub(crate) struct DedupMetricStripe {
    /// Total leader executions started on this stripe.
    pub(crate) leaders_total: AtomicU64,
    /// Total follower requests coalesced on this stripe.
    pub(crate) coalesced_total: AtomicU64,
    /// Total bypassed requests recorded on this stripe.
    pub(crate) bypassed_total: AtomicU64,
    /// Total timed-out followers recorded on this stripe.
    pub(crate) timed_out_total: AtomicU64,
    /// Total aborted leader flights recorded on this stripe.
    pub(crate) aborted_total: AtomicU64,
}

/// 32-way sharded cache-line-aligned lock-free atomic telemetry counters for [`DedupEngine`].
#[repr(align(128))]
#[derive(Debug)]
pub(crate) struct DedupMetrics {
    /// Current active leader flights across all shards (isolated on its own 128B cache line).
    pub(crate) active_flights: AtomicUsize,
    /// Per-thread monotonic counter stripes summed lazily during [`DedupEngine::metrics`].
    pub(crate) stripes: Box<[DedupMetricStripe; DEDUP_METRIC_STRIPES]>,
}

/// Single-flight coordination cell shared between one leader and all concurrent followers.
#[derive(Debug)]
pub(crate) struct DedupFlight {
    /// Asynchronous notifier waking all followers once `outcome` is published.
    pub(crate) notify: Notify,
    /// Lock-free single-assignment terminal outcome read by all waking followers.
    pub(crate) outcome: OnceLock<DedupOutcome>,
}

/// Cache-line-padded shard protecting one partition of the in-flight key table.
#[repr(align(128))]
#[derive(Debug)]
pub(crate) struct DedupShard {
    /// Active in-flight entries mapped by derived flight key.
    pub(crate) flights: Mutex<HashMapXxHash3_64<Arc<str>, Arc<DedupFlight>>>,
}

/// Shared interior state of [`DedupEngine`] referenced by RAII leader guards and hooks.
#[derive(Debug)]
pub(crate) struct DedupEngineInner {
    /// Active singleflight policy configuration.
    pub(crate) config: DedupConfig,
    /// Precompiled lowercase vary header names.
    pub(crate) vary_headers_lower: Box<[String]>,
    /// Optional `O(1)` lookup set for exact bypass paths when count exceeds [`BYPASS_HASH_THRESHOLD`].
    pub(crate) bypass_path_set: Option<HashSetXxHash3_64<String>>,
    /// Small linear list of exact bypass paths when hash set is not used.
    pub(crate) bypass_paths_small: Box<[String]>,
    /// 256-bit mixed prefilter mask over non-root exact bypass paths.
    pub(crate) bypass_exact_mask: [u64; 4],
    /// 64-bit length mask over non-root exact bypass paths (`len < 64`, bit 0 marks `len >= 64`).
    pub(crate) bypass_exact_len_mask: u64,
    /// Minimum byte length across non-root exact bypass paths (`usize::MAX` when none).
    pub(crate) bypass_exact_min_len: usize,
    /// Whether a root `"/"` exact bypass path is configured.
    pub(crate) has_root_bypass_exact: bool,
    /// Normalized segment-bounded bypass path prefixes.
    pub(crate) bypass_prefixes: Box<[String]>,
    /// 256-bit mixed prefilter mask over non-root bypass prefixes.
    pub(crate) bypass_prefix_mask: [u64; 4],
    /// Minimum byte length across non-root bypass prefixes (`usize::MAX` when none).
    pub(crate) bypass_prefix_min_len: usize,
    /// Whether a root `"/"` bypass prefix is configured.
    pub(crate) has_root_bypass_prefix: bool,
    /// Fast boolean skipping all path bypass checks when none are configured.
    pub(crate) has_path_bypasses: bool,
    /// 64-way cache-line-aligned in-flight shard array.
    pub(crate) shards: Box<[DedupShard; DEDUP_SHARD_COUNT]>,
    /// Cache-line-aligned lock-free atomic telemetry counters.
    pub(crate) metrics: DedupMetrics,
}

/// Panic- and cancellation-safe RAII guard ensuring every leader flight resolves even on early drop.
#[derive(Debug)]
pub(crate) struct DedupLeaderGuard {
    /// Shared engine state used to unregister the flight on completion or drop.
    pub(crate) engine: Arc<DedupEngineInner>,
    /// Shard index owning `key`.
    pub(crate) shard_idx: usize,
    /// Derived singleflight key shared with the shard table.
    pub(crate) key: Arc<str>,
    /// Active flight cell shared with waiting followers.
    pub(crate) flight: Arc<DedupFlight>,
    /// Set to `true` once [`DedupLeaderGuard::complete`] has published the outcome.
    pub(crate) finished: bool,
}

/// Lock-free 64-way sharded singleflight HTTP request coalescing engine.
#[derive(Clone, Debug)]
pub struct DedupEngine {
    /// Shared interior state.
    pub(crate) inner: Arc<DedupEngineInner>,
}

/// Opt-in process-wide singleflight plugin singleton holding a shared [`DedupEngine`].
#[derive(Clone, Debug)]
pub struct DedupPlugin {
    /// Shared compiled deduplication engine.
    pub(crate) engine: Arc<DedupEngine>,
}

/// Opt-in request middleware automatically registered at priority `-79` (immediately after cache).
#[derive(Clone, Copy, Debug, Default)]
#[hyperlane::request_middleware(-79)]
pub struct DedupRequestHook;

/// Opt-in response middleware automatically registered at priority `-64` (publishing leader responses).
#[derive(Clone, Copy, Debug, Default)]
#[hyperlane::response_middleware(-64)]
pub struct DedupResponseHook;
