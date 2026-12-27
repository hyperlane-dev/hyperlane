use super::*;

/// Optional AIMD / Vegas-style adaptive concurrency ceiling parameters for one bulkhead partition.
#[derive(Clone, Copy, Data, Debug, Eq, PartialEq)]
pub struct BulkheadAdaptiveConfig {
    /// Minimum effective concurrency floor (`>= 1`).
    #[get(type(copy))]
    pub(crate) min_limit: usize,
    /// Maximum effective concurrency ceiling (`>= min_limit`).
    #[get(type(copy))]
    pub(crate) max_limit: usize,
    /// Target request latency in milliseconds above which concurrency backs off.
    #[get(type(copy))]
    pub(crate) target_latency_ms: u64,
    /// Additive concurrency increase applied on low-latency completions (`>= 1`).
    #[get(type(copy))]
    pub(crate) additive_increase: usize,
    /// Multiplicative backoff retention percentage (`1..=99`).
    #[get(type(copy))]
    pub(crate) decrease_percent: usize,
}

/// Configuration for a single isolated bulkhead partition.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct BulkheadPartitionConfig {
    /// Stable partition identifier reported in telemetry and `X-Bulkhead-Partition`.
    pub(crate) name: String,
    /// Maximum concurrent active permits in this partition (`>= 1`).
    #[get(type(copy))]
    pub(crate) max_concurrent: usize,
    /// Bounded FIFO wait queue capacity (`0` fails fast immediately without queuing).
    #[get(type(copy))]
    pub(crate) max_wait_queue: usize,
    /// Maximum wait deadline in milliseconds before evicting queued waiters (`0` fails fast).
    #[get(type(copy))]
    pub(crate) max_wait_ms: u64,
    /// Optional AIMD adaptive concurrency ceiling controlling effective permits within `[min_limit, max_limit]`.
    #[get(type(copy))]
    pub(crate) adaptive: Option<BulkheadAdaptiveConfig>,
    /// Segment-bounded route prefixes routed to this partition.
    pub(crate) path_prefixes: Vec<String>,
    /// Exact tenant header values routed to this partition in `O(1)`.
    pub(crate) tenant_values: Vec<String>,
}

/// Top-level configuration for [`BulkheadEngine`] and [`BulkheadPlugin`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct BulkheadConfig {
    /// Fallback partition serving requests that match no explicit tenant or prefix rule.
    pub(crate) default_partition: BulkheadPartitionConfig,
    /// Named isolated bulkhead partitions evaluated by tenant header first, then longest path prefix.
    pub(crate) partitions: Vec<BulkheadPartitionConfig>,
    /// Optional request header name (case-insensitive) selecting per-tenant bulkhead partitions.
    #[get(type(clone))]
    pub(crate) tenant_header: Option<String>,
    /// Exact request paths bypassing bulkhead isolation (for example `"/healthz"`).
    pub(crate) exempt_paths: Vec<String>,
    /// Emits `X-Bulkhead-Partition` and `X-Bulkhead-Inflight` response headers when `true`.
    #[get(type(copy))]
    pub(crate) emit_headers: bool,
    /// `Retry-After` header delay in seconds emitted on `503 Service Unavailable` rejections.
    #[get(type(copy))]
    pub(crate) retry_after_secs: u64,
    /// `Content-Type` header emitted on `503 Service Unavailable` rejections.
    pub(crate) reject_content_type: String,
    /// Response body bytes emitted on `503 Service Unavailable` rejections.
    pub(crate) reject_body: Vec<u8>,
}

/// Point-in-time snapshot of [`BulkheadEngine`] sharded atomic telemetry counters.
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct BulkheadMetricsSnapshot {
    /// Total permits acquired immediately via the wait-free CAS fast path.
    #[get(type(copy))]
    pub(crate) acquired_immediate: u64,
    /// Total permits acquired after waiting in a bounded FIFO queue.
    #[get(type(copy))]
    pub(crate) acquired_queued: u64,
    /// Total requests immediately rejected because active permits and wait queue were saturated.
    #[get(type(copy))]
    pub(crate) rejected_full: u64,
    /// Total queued requests evicted after exceeding `max_wait_ms`.
    #[get(type(copy))]
    pub(crate) rejected_timeout: u64,
    /// Total permits released across explicit `BulkheadResponseHook` and RAII drops.
    #[get(type(copy))]
    pub(crate) released: u64,
}

/// Point-in-time operational snapshot of a single compiled bulkhead partition.
#[derive(Clone, Debug, Eq, Getter, PartialEq)]
pub struct BulkheadPartitionSnapshot {
    /// Stable partition identifier.
    pub(crate) name: String,
    /// Current active in-flight permits inside this partition.
    #[get(type(copy))]
    pub(crate) active_permits: usize,
    /// Current requests waiting in this partition's bounded FIFO queue.
    #[get(type(copy))]
    pub(crate) queued_waiters: usize,
    /// Current effective concurrency ceiling (dynamic when adaptive mode is enabled).
    #[get(type(copy))]
    pub(crate) effective_limit: usize,
    /// Configured static maximum concurrent permits.
    #[get(type(copy))]
    pub(crate) max_concurrent: usize,
    /// Configured bounded wait queue capacity.
    #[get(type(copy))]
    pub(crate) max_wait_queue: usize,
    /// Exponentially weighted moving average request latency in microseconds.
    #[get(type(copy))]
    pub(crate) ewma_latency_us: u64,
}

/// Single cache-line-aligned per-thread telemetry counter stripe for [`BulkheadMetrics`].
#[repr(align(128))]
#[derive(Debug, Default)]
pub(crate) struct BulkheadMetricStripe {
    /// Immediate wait-free acquisitions recorded on this stripe.
    pub(crate) acquired_immediate: AtomicU64,
    /// Queued FIFO acquisitions recorded on this stripe.
    pub(crate) acquired_queued: AtomicU64,
    /// Queue-full fast rejections recorded on this stripe.
    pub(crate) rejected_full: AtomicU64,
    /// Wait-timeout rejections recorded on this stripe.
    pub(crate) rejected_timeout: AtomicU64,
    /// Released permits recorded on this stripe.
    pub(crate) released: AtomicU64,
}

/// 32-way sharded cache-line-aligned lock-free atomic telemetry counters for [`BulkheadEngine`].
#[derive(Debug)]
pub(crate) struct BulkheadMetrics {
    /// Per-thread counter stripes summed lazily during [`BulkheadEngine::metrics`].
    pub(crate) stripes: Box<[BulkheadMetricStripe; BULKHEAD_METRIC_STRIPES]>,
}

/// Cache-line-isolated runtime state for one compiled bulkhead partition.
/// Cache-line-isolated active permit counter eliminating false sharing with read-mostly partition limits.
#[repr(align(128))]
#[derive(Debug, Default)]
pub(crate) struct PaddedActivePermits {
    /// Wait-free CAS active permit counter.
    pub(crate) count: AtomicUsize,
}

/// Keep-alive reusable attribute slot tracking whether a synchronous immediate rejection was staged.
pub(crate) struct PendingRejectFlag {
    /// `true` when `try_handle_sync` staged an immediate rejection pending `handle` wire flush.
    pub(crate) pending: AtomicBool,
}

#[derive(Debug)]
pub(crate) struct CompiledPartition {
    /// Stable partition identifier.
    pub(crate) name: String,
    /// Configured static maximum concurrent permits.
    pub(crate) max_concurrent: usize,
    /// Bounded FIFO wait queue capacity.
    pub(crate) max_wait_queue: usize,
    /// Bounded wait timeout duration (`Duration::ZERO` disables queuing).
    pub(crate) max_wait_duration: Duration,
    /// Optional AIMD adaptive concurrency parameters.
    pub(crate) adaptive: Option<BulkheadAdaptiveConfig>,
    /// Cache-line-isolated wait-free CAS active permit counter.
    pub(crate) active_permits: PaddedActivePermits,
    /// Wait-free CAS bounded queue occupancy counter.
    pub(crate) queued_waiters: AtomicUsize,
    /// Effective concurrency ceiling adjusted atomically in adaptive mode.
    pub(crate) effective_limit: AtomicUsize,
    /// EWMA latency estimate in microseconds.
    pub(crate) ewma_latency_us: AtomicU64,
    /// Bounded FIFO queue of waiting notifications popped one-by-one on permit release.
    pub(crate) wait_queue: Mutex<VecDeque<Arc<Notify>>>,
}

/// Compiled longest-prefix routing entry pointing to a partition slot index.
#[derive(Debug)]
pub(crate) struct CompiledPrefixRoute {
    /// Normalized segment-bounded path prefix.
    pub(crate) prefix: String,
    /// Index into `BulkheadEngineInner::partitions`.
    pub(crate) partition_idx: usize,
}

/// Shared interior state of [`BulkheadEngine`] referenced by RAII permits and hooks.
#[derive(Debug)]
pub(crate) struct BulkheadEngineInner {
    /// Retained configuration snapshot.
    pub(crate) config: BulkheadConfig,
    /// Monotonic time origin for compact microsecond latency timestamps.
    pub(crate) epoch: Instant,
    /// Compiled partitions (`index 0` is always the default fallback partition).
    pub(crate) partitions: Box<[CompiledPartition]>,
    /// `O(1)` partition lookup by stable name.
    pub(crate) partition_by_name: HashMapXxHash3_64<String, usize>,
    /// Lowercased tenant header key when per-tenant routing is enabled.
    pub(crate) tenant_header_lower: Option<String>,
    /// Flat linear tenant lookup table when configured tenant routes `<= TENANT_LINEAR_THRESHOLD`.
    pub(crate) tenant_small: Box<[(Box<str>, usize)]>,
    /// 256-bit first-byte prefilter mask over all configured tenant header values.
    pub(crate) tenant_first_mask: [u64; 4],
    /// `O(1)` tenant header value to partition index table when tenant routes exceed [`TENANT_LINEAR_THRESHOLD`].
    pub(crate) tenant_routes: HashMapXxHash3_64<String, usize>,
    /// Segment-bounded prefix routes sorted from longest prefix to shortest prefix.
    pub(crate) prefix_routes: Box<[CompiledPrefixRoute]>,
    /// 256-bit mixed prefilter mask over non-root prefix routes.
    pub(crate) prefix_first_mask: [u64; 4],
    /// Minimum normalized byte length across non-root prefix routes (`usize::MAX` when none).
    pub(crate) prefix_min_len: usize,
    /// Whether a root `"/"` prefix route is configured.
    pub(crate) has_root_prefix: bool,
    /// Small inline exempt path list when `len <= EXEMPT_HASH_THRESHOLD`.
    pub(crate) exempt_small: Box<[String]>,
    /// `O(1)` exempt path hash set when `len > EXEMPT_HASH_THRESHOLD`.
    pub(crate) exempt_set: Option<HashSetXxHash3_64<String>>,
    /// 256-bit mixed prefilter mask over non-root exempt paths.
    pub(crate) exempt_first_mask: [u64; 4],
    /// 64-bit length bitmask over configured exact exempt paths (`len < 64`).
    pub(crate) exempt_len_mask: u64,
    /// Maximum byte length among configured exact exempt paths.
    pub(crate) exempt_max_len: usize,
    /// Minimum byte length across non-root exempt paths (`usize::MAX` when none).
    pub(crate) exempt_min_len: usize,
    /// Whether a root `"/"` exempt path is configured.
    pub(crate) has_root_exempt: bool,
    /// Prebuilt HTTP/1.1 `503 Service Unavailable` + `Retry-After` wire bytes.
    pub(crate) prebuilt_reject_wire: Vec<u8>,
    /// Prebuilt HTTP/1.1 `503 Service Unavailable` `HEAD` wire bytes (headers only).
    pub(crate) prebuilt_reject_head_wire: Box<[u8]>,
    /// Preformatted `Retry-After` decimal string for HTTP/2 and HTTP/3 fallback responses.
    pub(crate) retry_after_header: String,
    /// Fast flag indicating whether any exempt paths are configured.
    pub(crate) has_exempt_paths: bool,
    /// Fast flag indicating that only the default partition is active with no tenant or prefix routes.
    pub(crate) single_default: bool,
    /// Sharded lock-free atomic telemetry counters.
    pub(crate) metrics: BulkheadMetrics,
}

/// High-throughput partitioned adaptive semaphore and bounded-queue bulkhead engine.
#[derive(Clone, Debug)]
pub struct BulkheadEngine {
    /// Shared compiled engine state.
    pub(crate) inner: Arc<BulkheadEngineInner>,
}

/// Single-release interior state backing [`BulkheadPermit`].
#[derive(Debug)]
pub(crate) struct BulkheadPermitInner {
    /// Owning engine state.
    pub(crate) engine: Arc<BulkheadEngineInner>,
    /// Index of the partition holding this permit.
    pub(crate) partition_idx: usize,
    /// Acquisition timestamp (`elapsed_us`) when adaptive control is active, else `0`.
    pub(crate) acquired_at_us: u64,
    /// Active in-flight count observed immediately after acquisition.
    pub(crate) observed_inflight: usize,
    /// Atomic single-release guard preventing double release across hooks and `Drop`.
    pub(crate) released: AtomicBool,
    /// Tracks whether this permit slot currently represents an active in-flight request in `Context`.
    pub(crate) active_in_ctx: AtomicBool,
}

/// Panic- and cancellation-safe RAII permit proving admission into a bulkhead partition.
///
/// Cloning shares the same underlying permit handle; calling [`BulkheadPermit::release`] or
/// dropping the final reference releases the partition slot exactly once and wakes at most one
/// queued FIFO waiter.
#[derive(Clone, Debug)]
pub struct BulkheadPermit {
    /// Shared single-release permit state.
    pub(crate) inner: Arc<BulkheadPermitInner>,
}

/// Cancellation-safe RAII guard ensuring queued waiter accounting and FIFO entry cleanup on exit.
pub(crate) struct QueueWaitGuard<'a> {
    /// Target partition being awaited.
    pub(crate) partition: &'a CompiledPartition,
    /// Waiter notification handle enqueued in `partition.wait_queue`.
    pub(crate) waiter: Arc<Notify>,
    /// Whether this guard is still armed for cleanup.
    pub(crate) active: bool,
}

/// Opt-in process-wide bulkhead plugin facade owning a shared [`BulkheadEngine`].
#[derive(Clone, Debug)]
pub struct BulkheadPlugin {
    /// Shared compiled bulkhead engine.
    pub(crate) engine: BulkheadEngine,
}

/// Opt-in request middleware automatically registered at priority `-93`.
#[derive(Clone, Copy, Debug, Default)]
#[hyperlane::request_middleware(-93)]
pub struct BulkheadRequestHook;

/// Opt-in response middleware automatically registered at priority `86`.
#[derive(Clone, Copy, Debug, Default)]
#[hyperlane::response_middleware(86)]
pub struct BulkheadResponseHook;
