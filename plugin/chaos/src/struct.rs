use super::*;

/// Immutable decision metadata stored in [`Context`] under [`ATTR_CHAOS_DECISION`].
#[derive(Clone, Copy, Debug, Eq, Getter, PartialEq)]
pub struct ChaosDecisionRecord {
    /// Final decision produced by [`ChaosEngine`].
    #[get(type(copy))]
    pub(crate) decision: ChaosDecision,
    /// Configured fault probability in basis points (`0..=10_000`) when evaluated.
    #[get(type(copy))]
    pub(crate) fault_bps: u16,
}

/// Non-blocking fault event delivered to an optional [`ChaosObserver`].
#[derive(Clone, Debug, Eq, Getter, PartialEq)]
pub struct ChaosEvent {
    /// Decision produced for the request.
    #[get(type(copy))]
    pub(crate) decision: ChaosDecision,
    /// Request path observed when the event occurred.
    pub(crate) path: String,
    /// HTTP method of the request.
    pub(crate) method: Method,
}

/// Top-level configuration for [`ChaosEngine`] and [`ChaosPlugin`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct ChaosConfig {
    /// Operating mode (`Active`, `DryRun`, or `Monitor`).
    #[get(type(copy))]
    pub(crate) mode: ChaosMode,
    /// Initial state of the lock-free runtime kill-switch (`true` = armed, `false` = bypassed).
    #[get(type(copy))]
    pub(crate) initially_enabled: bool,
    /// Fault probability in integer basis points (`0..=10_000`, zero float).
    #[get(type(copy))]
    pub(crate) fault_bps: u16,
    /// Sampling strategy (`Random`, `DeterministicHeader`, or `DeterministicPath`).
    pub(crate) sampling_strategy: ChaosSamplingStrategy,
    /// Fault injected when a request triggers.
    #[get(type(copy))]
    pub(crate) fault: ChaosFault,
    /// Bitmask of HTTP methods eligible for fault injection (default [`METHOD_MASK_ALL`]).
    #[get(type(copy))]
    pub(crate) allowed_methods: u16,
    /// Optional opt-in activation header `(name, optional_exact_value)` guarding fault injection.
    pub(crate) activation_header: Option<(String, Option<String>)>,
    /// Segment-bounded path prefixes included in fault injection (empty includes all paths).
    pub(crate) include_prefixes: Vec<String>,
    /// Exact request paths excluded from fault injection.
    pub(crate) exclude_paths: Vec<String>,
    /// Segment-bounded path prefixes excluded from fault injection.
    pub(crate) exclude_prefixes: Vec<String>,
    /// `Content-Type` header emitted on injected abort responses.
    pub(crate) abort_content_type: String,
    /// Response body emitted on injected abort responses.
    pub(crate) abort_body: String,
    /// Optional diagnostic header name stamped on injected responses (empty disables stamping).
    pub(crate) diagnostic_header: String,
    /// Additional `(name, value)` headers injected onto chaos-affected responses.
    pub(crate) inject_headers: Vec<(String, String)>,
}

/// Point-in-time aggregated telemetry snapshot reported by [`ChaosEngine::metrics`] and [`ChaosPlugin::metrics`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct ChaosMetricsSnapshot {
    /// Total requests inspected by the chaos engine.
    #[get(type(copy))]
    pub(crate) evaluated: u64,
    /// Requests that triggered an abort fault.
    #[get(type(copy))]
    pub(crate) injected_abort: u64,
    /// Requests that triggered a latency delay fault.
    #[get(type(copy))]
    pub(crate) injected_delay: u64,
    /// Responses that triggered body truncation or corruption.
    #[get(type(copy))]
    pub(crate) injected_corrupt: u64,
    /// Responses that triggered header-only injection.
    #[get(type(copy))]
    pub(crate) injected_headers: u64,
    /// Requests bypassed immediately because the kill-switch was disabled.
    #[get(type(copy))]
    pub(crate) bypassed_killswitch: u64,
    /// Requests skipped due to route, method, activation-header, or probability filtering.
    #[get(type(copy))]
    pub(crate) skipped: u64,
}

/// Per-thread `xoroshiro128++` PRNG state used for zero-lock basis-point sampling and jitter delays.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Xoroshiro128PlusPlus {
    /// First 64-bit state word.
    pub(crate) s0: u64,
    /// Second 64-bit state word.
    pub(crate) s1: u64,
}

/// Cache-line-aligned atomic telemetry stripe eliminating false sharing across worker threads.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct ChaosTelemetryStripe {
    /// Total inspected requests.
    pub(crate) evaluated: AtomicU64,
    /// Triggered abort faults.
    pub(crate) injected_abort: AtomicU64,
    /// Triggered latency delay faults.
    pub(crate) injected_delay: AtomicU64,
    /// Triggered body corruption/truncation faults.
    pub(crate) injected_corrupt: AtomicU64,
    /// Triggered header-only faults.
    pub(crate) injected_headers: AtomicU64,
    /// Requests bypassed by the kill-switch.
    pub(crate) bypassed_killswitch: AtomicU64,
    /// Requests skipped by scoping or probability.
    pub(crate) skipped: AtomicU64,
}

/// Shared compiled state backing [`ChaosEngine`].
pub(crate) struct ChaosEngineInner {
    /// Operating mode.
    pub(crate) mode: ChaosMode,
    /// Lock-free runtime kill-switch (`true` = enabled, `false` = immediate bypass).
    pub(crate) enabled: AtomicBool,
    /// Fault probability in integer basis points (`0..=10_000`).
    pub(crate) fault_bps: u16,
    /// Sampling strategy (header name normalized to lowercase when deterministic).
    pub(crate) sampling_strategy: ChaosSamplingStrategy,
    /// Configured fault action.
    pub(crate) fault: ChaosFault,
    /// Active HTTP method bitmask.
    pub(crate) allowed_methods: u16,
    /// Optional compiled activation header guard `(lowercase_name, optional_exact_value)`.
    pub(crate) activation_header: Option<CompiledHeaderGuard>,
    /// Segment-bounded included path prefixes.
    pub(crate) include_prefixes: Box<[String]>,
    /// 256-bit prefilter mask over byte 1 of non-root included prefixes.
    pub(crate) include_first_mask: [u64; 4],
    /// Whether a root `"/"` include prefix is configured.
    pub(crate) has_root_include: bool,
    /// Minimum byte length among configured include prefixes.
    pub(crate) include_min_len: usize,
    /// Linear small exact excluded path table.
    pub(crate) exclude_small: Box<[String]>,
    /// Optional `XxHash3_64` exact excluded path set when count exceeds [`EXCLUDE_SET_THRESHOLD`].
    pub(crate) exclude_set: Option<HashSetXxHash3_64<String>>,
    /// Segment-bounded excluded path prefixes.
    pub(crate) exclude_prefixes: Box<[String]>,
    /// 256-bit mixed prefilter mask over excluded paths and prefixes.
    pub(crate) exclude_first_mask: [u64; 4],
    /// Minimum byte length among excluded paths and prefixes.
    pub(crate) exclude_min_len: usize,
    /// 64-bit length prefilter mask over exact excluded paths (`1 << len.min(63)`).
    pub(crate) exclude_exact_len_mask: u64,
    /// Whether a root `"/"` exclusion exists.
    pub(crate) has_root_exclude: bool,
    /// Fast flag skipping exclusion checks when no exclusions exist.
    pub(crate) has_exclusions: bool,
    /// `true` when `fault_bps == MAX_FAULT_BPS` still requires a sampled value (variable-jitter delay).
    pub(crate) needs_sample_at_full_bps: bool,
    /// Validated `Content-Type` header for abort responses.
    pub(crate) abort_content_type: String,
    /// Response body bytes for abort responses.
    pub(crate) abort_body: Box<[u8]>,
    /// Optional diagnostic header name stamped on injected responses.
    pub(crate) diagnostic_header: String,
    /// Validated `(name, value)` headers injected onto chaos-affected responses.
    pub(crate) inject_headers: Box<[(String, String)]>,
    /// Pre-built frozen HTTP/1.1 wire response (headers + body) for abort injection.
    pub(crate) prebuilt_abort_wire: Box<[u8]>,
    /// Pre-built frozen HTTP/1.1 `HEAD` wire response (headers only) for abort injection.
    pub(crate) prebuilt_abort_head_wire: Box<[u8]>,
    /// Optional non-blocking observer notified when faults trigger.
    pub(crate) observer: Option<Arc<dyn ChaosObserver>>,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry: Box<[ChaosTelemetryStripe; TELEMETRY_STRIPE_COUNT]>,
}

/// Thread-safe cloneable handle to a compiled zero-allocation chaos fault-injection engine.
#[derive(Clone)]
pub struct ChaosEngine {
    /// Shared compiled chaos engine state.
    pub(crate) inner: Arc<ChaosEngineInner>,
}

/// Process-wide lifecycle controller for the opt-in [`ChaosRequestHook`] and [`ChaosResponseHook`] middleware.
pub struct ChaosPlugin;

/// Opt-in request [`ServerHook`] automatically registered at priority `-44`.
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-44)]
pub struct ChaosRequestHook;

/// Opt-in response [`ServerHook`] automatically registered at priority `-53`.
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-53)]
pub struct ChaosResponseHook;
