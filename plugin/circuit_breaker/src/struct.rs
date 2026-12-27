use super::*;

/// Per-route-prefix HTTP circuit-breaker policy.
#[derive(Clone, Data)]
pub struct BreakerRule {
    /// Route path prefix matched on segment boundaries (`"/"` acts as global catch-all).
    pub(crate) prefix: String,
    /// Failure ratio in `(0.0, 1.0]` at or above which the circuit trips open.
    #[get(type(copy))]
    pub(crate) failure_rate_threshold: f64,
    /// Minimum completed requests within the sliding window required before tripping.
    #[get(type(copy))]
    pub(crate) minimum_requests: u64,
    /// Sliding-window length in milliseconds.
    #[get(type(copy))]
    pub(crate) window_ms: u64,
    /// Number of atomic ring buckets dividing `window_ms` (`>= 1`).
    #[get(type(copy))]
    pub(crate) bucket_count: usize,
    /// Cooldown duration in milliseconds before an `Open` circuit transitions to `HalfOpen`.
    #[get(type(copy))]
    pub(crate) open_duration_ms: u64,
    /// Maximum concurrent probe requests permitted while `HalfOpen`.
    #[get(type(copy))]
    pub(crate) half_open_max_probes: u32,
    /// Consecutive probe successes required to transition `HalfOpen -> Closed`.
    #[get(type(copy))]
    pub(crate) half_open_success_threshold: u32,
    /// `Retry-After` header value in seconds on open-circuit `503` responses.
    #[get(type(copy))]
    pub(crate) retry_after_secs: u64,
    /// `Content-Type` header emitted on open-circuit `503` responses.
    pub(crate) reject_content_type: String,
    /// Body bytes emitted on open-circuit `503` responses.
    pub(crate) reject_body: Vec<u8>,
    /// Optional custom predicate deciding which response status codes count as failures (default `>= 500`).
    #[get(type(clone))]
    pub(crate) failure_predicate: Option<FailureStatusPredicate>,
}

/// Top-level configuration collecting route-scoped [`BreakerRule`] definitions.
#[derive(Clone, Data, Debug)]
pub struct CircuitBreakerConfig {
    /// Configured circuit breaker rules (matched longest-prefix first).
    pub(crate) rules: Vec<BreakerRule>,
}

/// Precomputed unsigned 64-bit invariant-divisor multiplier avoiding hardware `udiv` on hot paths.
#[derive(Clone, Copy)]
pub(crate) struct FastDiv64 {
    /// Original divisor (`>= 1`).
    pub(crate) divisor: u64,
    /// Precomputed 64-bit reciprocal multiplier (`0` when `divisor` is a power of two or `>= 2^62`).
    pub(crate) magic: u64,
    /// Right-shift amount applied after `mulhi` (or direct right-shift for power-of-two divisors).
    pub(crate) shift: u32,
}

/// One compact 32-byte-aligned lock-free time-slice bucket packed inside 128-byte-aligned stripes.
#[repr(align(32))]
pub(crate) struct WindowBucket {
    /// Monotonic time-slice identifier (`(now_ms / bucket_ms) + 1`, `0` = empty).
    pub(crate) epoch_slot: AtomicU64,
    /// Total requests recorded in this time slice.
    pub(crate) total: AtomicU64,
    /// Failure requests recorded in this time slice.
    pub(crate) failures: AtomicU64,
}

/// Single cache-line-aligned per-thread rejection counter stripe preventing open-circuit false sharing.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct BreakerRejectStripe {
    /// Short-circuited `503` rejections recorded on this stripe.
    pub(crate) rejected_count: AtomicU64,
}

/// Cache-line-isolated mutable state-machine and rejection counters preventing false sharing with read-only rule metadata.
#[repr(align(128))]
pub(crate) struct AlignedBreakerCounters {
    /// Monotonic timestamp (ms since `epoch`) when the breaker last opened.
    pub(crate) opened_at_ms: AtomicU64,
    /// Bitmask of sliding-window stripes touched since compilation or last reset.
    pub(crate) active_window_stripes: AtomicU64,
    /// Bitmask of rejection counter stripes touched since compilation.
    pub(crate) active_reject_stripes: AtomicU64,
    /// Currently active in-flight probe requests in `HalfOpen`.
    pub(crate) half_open_in_flight: AtomicU32,
    /// Consecutive successful probe completions in `HalfOpen`.
    pub(crate) half_open_successes: AtomicU32,
    /// 32-way sharded cumulative short-circuited `503` rejection counters.
    pub(crate) rejected_stripes: Box<[BreakerRejectStripe; WINDOW_MAX_STRIPES]>,
    /// Cumulative count of transitions into `Open`.
    pub(crate) tripped_count: AtomicU64,
}

/// Lock-free runtime state for one compiled route-prefix circuit breaker.
pub(crate) struct CompiledBreaker {
    /// Atomic state machine (`STATE_CLOSED` / `STATE_OPEN` / `STATE_HALF_OPEN`).
    pub(crate) state: AtomicU8,
    /// `true` when this rule is the `"/"` catch-all prefix.
    pub(crate) is_catch_all: bool,
    /// `true` when `bucket_ms == 1000` so `elapsed.as_secs()` yields the slot without division.
    pub(crate) is_one_sec_bucket: bool,
    /// Number of time-slice buckets per stripe (`>= 1`).
    pub(crate) bucket_count: usize,
    /// Per-stripe stride in [`WindowBucket`] elements rounded up to a 128-byte cache-line boundary (`multiple of 4`).
    pub(crate) stripe_stride: usize,
    /// Bitmask `bucket_count - 1` when `bucket_count` is a power of two, or `usize::MAX` otherwise.
    pub(crate) bucket_mask: usize,
    /// Power-of-two bitmask (`stripe_count - 1`) mapping thread IDs into sharded window stripes.
    pub(crate) stripe_mask: usize,
    /// Precomputed fast divider for `now_ms / bucket_ms`.
    pub(crate) bucket_ms_div: FastDiv64,
    /// Precomputed fast divider for `current_slot % bucket_count`.
    pub(crate) bucket_len_div: FastDiv64,
    /// Monotonic time origin for lock-free millisecond timestamps.
    pub(crate) epoch: Instant,
    /// Cache-line-isolated mutable open/half-open/rejection counters.
    pub(crate) counters: AlignedBreakerCounters,
    /// Sharded lock-free atomic ring buffer (`stripe_count * bucket_count` cache-line-aligned buckets).
    pub(crate) buckets: Box<[WindowBucket]>,
    /// Normalized prefix string (without trailing slash except `"/"`).
    pub(crate) prefix: String,
    /// Source rule parameters.
    pub(crate) rule: BreakerRule,
    /// Preformatted `Retry-After` header value eliminating per-rejection integer formatting.
    pub(crate) retry_after_header: String,
    /// Pre-serialized `503 Service Unavailable` + `Retry-After` wire bytes.
    pub(crate) prebuilt_reject_wire: Vec<u8>,
    /// Pre-serialized `503 Service Unavailable` + `Retry-After` `HEAD` wire bytes.
    pub(crate) prebuilt_reject_head_wire: Box<[u8]>,
}

/// Compact SoA prefix entry keeping multi-rule path matching inside a single L1 cache line.
pub(crate) struct CompactPrefixEntry {
    /// Normalized non-root prefix bytes.
    pub(crate) prefix: Box<[u8]>,
    /// Index of the owning [`CompiledBreaker`] in `CircuitBreakerEngine::breakers`.
    pub(crate) slot_idx: usize,
}

/// Cache-line-isolated engine-wide active `HalfOpen` probe counter enabling O(1) steady-state checks.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct PaddedHalfOpenProbes {
    /// Total in-flight `HalfOpen` probes across all breakers in the engine.
    pub(crate) count: AtomicU32,
}

/// Interior RAII guard releasing a `HalfOpen` probe slot if the handler exits early or panics.
pub(crate) struct HalfOpenProbeGuardInner {
    /// Single-release atomic guard preventing double decrements.
    pub(crate) completed: AtomicBool,
    /// Owning compiled breaker array reference.
    pub(crate) breakers: Arc<[CompiledBreaker]>,
    /// Engine-wide active `HalfOpen` probe counter decremented once on completion or drop.
    pub(crate) active_probes: Arc<PaddedHalfOpenProbes>,
    /// Index of this breaker in [`CircuitBreakerEngine`].
    pub(crate) slot_idx: usize,
}

/// Leak-proof RAII probe handle carried by [`BreakerPermit::HalfOpenProbe`].
#[derive(Clone)]
pub struct HalfOpenProbeGuard {
    /// Shared single-release probe guard state.
    pub(crate) inner: Arc<HalfOpenProbeGuardInner>,
}

/// Diagnostic point-in-time snapshot of one route-scoped circuit breaker.
#[derive(Clone, Copy, Data, Debug, Eq, PartialEq)]
pub struct BreakerSnapshot {
    /// Current circuit breaker state (`Closed`, `Open`, or `HalfOpen`).
    #[get(type(copy))]
    pub(crate) state: CircuitState,
    /// Active requests counted inside the live sliding window.
    #[get(type(copy))]
    pub(crate) window_total: u64,
    /// Active failures counted inside the live sliding window.
    #[get(type(copy))]
    pub(crate) window_failures: u64,
    /// Cumulative short-circuited `503` rejections.
    #[get(type(copy))]
    pub(crate) rejected_count: u64,
    /// Cumulative transitions into `Open`.
    #[get(type(copy))]
    pub(crate) tripped_count: u64,
    /// Currently executing probe requests while `HalfOpen`.
    #[get(type(copy))]
    pub(crate) half_open_in_flight: u32,
}

/// Compiled thread-safe HTTP circuit breaker engine backing [`CircuitBreakerPlugin`].
#[derive(Clone)]
pub struct CircuitBreakerEngine {
    /// Compiled route breakers sorted from longest prefix to shortest prefix in a single allocation.
    pub(crate) breakers: Arc<[CompiledBreaker]>,
    /// Compact SoA non-root prefix matching table avoiding 512B struct strides during route lookup.
    pub(crate) prefix_entries: Arc<[CompactPrefixEntry]>,
    /// Optional 256-bucket CSR boundary offsets partitioning `prefix_entries` by `prefix[1]`.
    pub(crate) prefix_csr_offsets: Option<Arc<[u16; PREFIX_CSR_OFFSETS_LEN]>>,
    /// Engine-wide active `HalfOpen` probe count eliminating per-response loops over all breakers.
    pub(crate) active_probes: Arc<PaddedHalfOpenProbes>,
    /// Fast flag set when the engine contains a single `"/"` catch-all breaker at slot `0`.
    pub(crate) single_catch_all: bool,
    /// 256-bit mixed 2-byte prefilter mask over non-root prefixes.
    pub(crate) prefix_first_mask: [u64; 4],
    /// Minimum normalized byte length across all non-root prefixes (`usize::MAX` when none).
    pub(crate) prefix_min_len: usize,
    /// Number of leading non-root prefix breakers in `breakers`.
    pub(crate) non_root_count: usize,
    /// Index of the first `"/"` catch-all breaker, if configured.
    pub(crate) catch_all_slot: Option<usize>,
}

/// Process-wide [`CircuitBreakerPlugin`] singleton holding a [`CircuitBreakerEngine`].
#[derive(Clone)]
pub struct CircuitBreakerPlugin {
    /// Compiled lock-free circuit breaker engine.
    pub(crate) engine: CircuitBreakerEngine,
}

/// Opt-in request middleware short-circuiting open circuits with prebuilt `503` wire responses.
#[derive(Clone, Copy, Debug, Default)]
#[hyperlane::request_middleware(-92)]
pub struct CircuitBreakerRequestHook;

/// Opt-in response middleware recording final HTTP status codes into the matched circuit breaker.
#[derive(Clone, Copy, Debug, Default)]
#[hyperlane::response_middleware(88)]
pub struct CircuitBreakerResponseHook;
