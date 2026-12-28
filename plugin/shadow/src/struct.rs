use super::*;

/// Immutable decision metadata stored in [`Context`] under [`ATTR_SHADOW_DECISION`].
#[derive(Clone, Copy, Debug, Eq, Getter, PartialEq)]
pub struct ShadowDecisionRecord {
    /// Final decision produced by [`ShadowEngine::evaluate`].
    #[get(type(copy))]
    pub(crate) decision: ShadowDecision,
    /// Active sampling rate in basis points (`0..=10_000`) when evaluated.
    #[get(type(copy))]
    pub(crate) sample_bps: u16,
}

/// Top-level configuration for [`ShadowEngine`] and [`ShadowPlugin`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct ShadowConfig {
    /// Operating mode (`Active`, `DryRun`, or `Monitor`).
    #[get(type(copy))]
    pub(crate) mode: ShadowMode,
    /// Target upstream URI or label identifying the dark-launch destination.
    pub(crate) target: String,
    /// Sampling percentage expressed in integer basis points (`0..=10_000`, zero float).
    #[get(type(copy))]
    pub(crate) sample_bps: u16,
    /// Sampling strategy (`Random`, `DeterministicHeader`, or `DeterministicPath`).
    pub(crate) sampling_strategy: ShadowSamplingStrategy,
    /// Strictly bounded non-blocking dispatch queue capacity (`>= 1`).
    #[get(type(copy))]
    pub(crate) queue_capacity: usize,
    /// Maximum request body byte length eligible for shadowing (`body.len() > max_body_bytes` skips).
    #[get(type(copy))]
    pub(crate) max_body_bytes: usize,
    /// Bitmask of HTTP methods eligible for shadowing (default [`METHOD_MASK_ALL`]).
    #[get(type(copy))]
    pub(crate) allowed_methods: u16,
    /// Segment-bounded path prefixes included in shadowing (empty includes all paths).
    pub(crate) include_prefixes: Vec<String>,
    /// Exact request paths excluded from shadowing.
    pub(crate) exclude_paths: Vec<String>,
    /// Segment-bounded path prefixes excluded from shadowing.
    pub(crate) exclude_prefixes: Vec<String>,
    /// Required request headers `(name, optional_exact_value)` that must match to mirror a request.
    pub(crate) required_headers: Vec<(String, Option<String>)>,
    /// Case-insensitive request header names stripped before mirroring (e.g. `Authorization`, `Cookie`).
    pub(crate) strip_headers: Vec<String>,
    /// Additional `(name, value)` headers injected onto every mirrored request.
    pub(crate) inject_headers: Vec<(String, String)>,
    /// Marker header stamped onto mirrored requests and checked for loop prevention.
    pub(crate) marker_header: String,
    /// Header stamped with `target` on mirrored requests.
    pub(crate) target_header: String,
    /// Header stamped with the correlation ID on mirrored requests.
    pub(crate) correlation_header: String,
    /// Incoming request header reused as correlation ID when present.
    pub(crate) source_correlation_header: String,
}

/// Transformed request snapshot enqueued into the lock-free bounded shadow dispatch queue.
#[derive(Clone, Debug, Eq, Getter, PartialEq)]
pub struct ShadowRequest {
    /// Configured shadow target URI or label.
    pub(crate) target: String,
    /// Original HTTP request method.
    pub(crate) method: Method,
    /// Original HTTP request path.
    pub(crate) path: String,
    /// Reconstructed query string without leading `?` (empty when no query parameters exist).
    pub(crate) query: String,
    /// Sanitized and transformed headers ready for upstream dark-launch replay.
    pub(crate) headers: Vec<(String, String)>,
    /// Cloned request body bytes (bounded by `max_body_bytes`).
    pub(crate) body: Vec<u8>,
    /// Correlation identifier linking the mirrored request to the primary request.
    pub(crate) correlation_id: String,
}

/// Point-in-time aggregated telemetry snapshot reported by [`ShadowEngine::metrics`] and [`ShadowPlugin::metrics`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct ShadowMetricsSnapshot {
    /// Total requests inspected by the shadow engine.
    #[get(type(copy))]
    pub(crate) evaluated: u64,
    /// Requests selected for mirroring (enqueued in `Active`, counted in `DryRun`/`Monitor`).
    #[get(type(copy))]
    pub(crate) mirrored: u64,
    /// Sampled requests dropped immediately because the bounded dispatch queue was full.
    #[get(type(copy))]
    pub(crate) dropped_full: u64,
    /// Requests bypassed because sampling fell outside `sample_bps`.
    #[get(type(copy))]
    pub(crate) skipped_sample: u64,
    /// Requests bypassed by route inclusion or exclusion scoping.
    #[get(type(copy))]
    pub(crate) skipped_route: u64,
    /// Requests bypassed by HTTP method bitmask scoping.
    #[get(type(copy))]
    pub(crate) skipped_method: u64,
    /// Requests bypassed because one or more `required_headers` did not match.
    #[get(type(copy))]
    pub(crate) skipped_header: u64,
    /// Requests bypassed because body length exceeded `max_body_bytes`.
    #[get(type(copy))]
    pub(crate) skipped_body_too_large: u64,
    /// Requests bypassed because the shadow marker header was already present.
    #[get(type(copy))]
    pub(crate) skipped_loop: u64,
}

/// Per-thread `xoroshiro128++` PRNG state used for zero-lock basis-point sampling and correlation IDs.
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
pub(crate) struct ShadowTelemetryStripe {
    /// Total inspected requests.
    pub(crate) evaluated: AtomicU64,
    /// Mirrored requests.
    pub(crate) mirrored: AtomicU64,
    /// Requests dropped on full queue.
    pub(crate) dropped_full: AtomicU64,
    /// Requests skipped by sampling.
    pub(crate) skipped_sample: AtomicU64,
    /// Requests skipped by route scoping.
    pub(crate) skipped_route: AtomicU64,
    /// Requests skipped by method scoping.
    pub(crate) skipped_method: AtomicU64,
    /// Requests skipped by required-header filter.
    pub(crate) skipped_header: AtomicU64,
    /// Requests skipped because body exceeded cap.
    pub(crate) skipped_body_too_large: AtomicU64,
    /// Requests skipped by loop prevention.
    pub(crate) skipped_loop: AtomicU64,
}

/// Shared immutable state backing [`ShadowEngine`].
pub(crate) struct ShadowEngineInner {
    /// Operating mode.
    pub(crate) mode: ShadowMode,
    /// Validated shadow target label.
    pub(crate) target: String,
    /// Sampling rate in integer basis points (`0..=10_000`).
    pub(crate) sample_bps: u16,
    /// Sampling strategy (header name normalized to lowercase when deterministic).
    pub(crate) sampling_strategy: ShadowSamplingStrategy,
    /// Configured bounded queue capacity.
    pub(crate) queue_capacity: usize,
    /// Maximum mirrored body length in bytes.
    pub(crate) max_body_bytes: usize,
    /// Active HTTP method bitmask.
    pub(crate) allowed_methods: u16,
    /// Segment-bounded included path prefixes.
    pub(crate) include_prefixes: Box<[String]>,
    /// 256-bit prefilter mask over byte 1 of non-root include prefixes.
    pub(crate) include_mask: [u64; 4],
    /// Whether root `"/"` is present in `include_prefixes`.
    pub(crate) include_has_root: bool,
    /// Minimum byte length among `include_prefixes` (`usize::MAX` when empty).
    pub(crate) include_min_len: usize,
    /// Linear small exact excluded path table.
    pub(crate) exclude_small: Box<[String]>,
    /// Optional `XxHash3_64` exact excluded path set when count exceeds [`EXCLUDE_SET_THRESHOLD`].
    pub(crate) exclude_set: Option<HashSetXxHash3_64<String>>,
    /// 256-bit prefilter mask over byte 1 of exact excluded paths.
    pub(crate) exclude_exact_mask: [u64; 4],
    /// Minimum byte length among exact excluded paths (`usize::MAX` when empty).
    pub(crate) exclude_exact_min_len: usize,
    /// Maximum byte length among exact excluded paths (`0` when empty).
    pub(crate) exclude_exact_max_len: usize,
    /// Segment-bounded excluded path prefixes.
    pub(crate) exclude_prefixes: Box<[String]>,
    /// 256-bit prefilter mask over byte 1 of non-root excluded prefixes.
    pub(crate) exclude_prefix_mask: [u64; 4],
    /// Whether root `"/"` is present in `exclude_prefixes`.
    pub(crate) exclude_prefix_has_root: bool,
    /// Minimum byte length among `exclude_prefixes` (`usize::MAX` when empty).
    pub(crate) exclude_prefix_min_len: usize,
    /// Required header filter rules `(lowercase_name, optional_exact_value)`.
    pub(crate) required_headers: Box<[CompiledHeaderFilter]>,
    /// Lowercase header names stripped before mirroring.
    pub(crate) strip_headers: Box<[String]>,
    /// 64-bit length prefilter mask covering `strip_headers`, `target_header`, and `correlation_header`.
    pub(crate) strip_len_mask: u64,
    /// 64-bit folded first-byte mask covering `strip_headers`, `target_header`, and `correlation_header`.
    pub(crate) strip_first_mask: u64,
    /// 64-bit length mask covering `marker_header`, optional sampling header, `source_correlation_header`, and single required header.
    pub(crate) hot_hdr_len_mask: u64,
    /// Custom `(name, value)` headers injected onto mirrored requests.
    pub(crate) inject_headers: Box<[(String, String)]>,
    /// Lowercase marker header name for loop prevention and stamping.
    pub(crate) marker_header: String,
    /// Target header name stamped onto mirrored requests.
    pub(crate) target_header: String,
    /// Correlation header name stamped onto mirrored requests.
    pub(crate) correlation_header: String,
    /// Lowercase incoming header name checked for existing correlation IDs.
    pub(crate) source_correlation_header: String,
    /// Lock-free bounded non-blocking dispatch sender.
    pub(crate) queue_tx: Sender<ShadowRequest>,
    /// Consumer receiver protected only for consumer-side draining (never touched on request hot path).
    pub(crate) queue_rx: Mutex<Receiver<ShadowRequest>>,
    /// Optional non-blocking observer invoked before enqueueing mirrored requests.
    pub(crate) sink: Option<Arc<dyn ShadowSink>>,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry: Box<[ShadowTelemetryStripe; TELEMETRY_STRIPE_COUNT]>,
}

/// Thread-safe cloneable handle to a compiled zero-allocation traffic shadowing engine.
#[derive(Clone)]
pub struct ShadowEngine {
    /// Shared immutable compiled shadow engine state.
    pub(crate) inner: Arc<ShadowEngineInner>,
}

/// Process-wide lifecycle controller for the opt-in [`ShadowHook`] middleware.
pub struct ShadowPlugin;

/// Opt-in [`ServerHook`] automatically registered at request middleware priority `-45`.
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-45)]
pub struct ShadowHook;
