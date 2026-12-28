use super::*;

/// Single recorded W3C Server Timing stage metric attached to a request.
#[derive(Clone, Data, Debug, Eq, Hash, PartialEq)]
pub struct ServerTimingMetric {
    /// Validated RFC 7230 metric token name (for example `"db"` or `"cache"`).
    pub(crate) name: String,
    /// Optional stage duration in microseconds (`None` emits a durationless marker such as `cache-hit`).
    #[get(type(copy))]
    pub(crate) duration_micros: Option<u64>,
    /// Optional validated human-readable description (for example `"Postgres Primary"`).
    pub(crate) description: Option<String>,
}

/// Reusable per-request W3C Server Timing state stored inside [`Context`] under [`ATTR_SERVER_TIMING_STATE`].
#[derive(Clone, Debug, Getter)]
pub struct ServerTimingState {
    /// Monotonic request entry timestamp captured by [`ServerTimingRequestHook`].
    #[get(type(copy))]
    pub(crate) started_at: Instant,
    /// Whether this request satisfied path rules and optional client opt-in gating for emission.
    #[get(type(copy))]
    pub(crate) allowed: bool,
    /// Maximum number of custom stage metrics accepted on this request.
    #[get(type(copy))]
    pub(crate) max_metrics: usize,
    /// Custom stage metrics recorded during request handling (reused in place across keep-alive requests).
    pub(crate) metrics: Vec<ServerTimingMetric>,
    /// Count of custom metrics dropped because `max_metrics` was reached or validation failed.
    #[get(type(copy))]
    pub(crate) dropped_metrics: usize,
}

/// Declarative W3C Server Timing middleware configuration compiled into an immutable [`ServerTimingEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct ServerTimingConfig {
    /// Enables timing capture and header emission when `true`; transparent no-op when `false`.
    #[get(type(copy))]
    pub(crate) enabled: bool,
    /// Emits automatic total request duration metric (`total;dur=...`) when `true`.
    #[get(type(copy))]
    pub(crate) include_total: bool,
    /// RFC 7230 token name used for the automatic total request metric (defaults to `"total"`).
    pub(crate) total_metric_name: String,
    /// Optional description attached to the automatic total request metric.
    pub(crate) total_description: Option<String>,
    /// Fractional decimal digits (`0..=3`) emitted for millisecond durations.
    #[get(type(copy))]
    pub(crate) precision_digits: u8,
    /// Maximum number of custom stage metrics retained per request (`0..=64`).
    #[get(type(copy))]
    pub(crate) max_metrics: usize,
    /// Header merging policy when a `Server-Timing` header is already present on the response.
    #[get(type(copy))]
    pub(crate) header_mode: ServerTimingHeaderMode,
    /// Optional frozen `Timing-Allow-Origin` response header value (for example `"*"` or `"https://app.example.com"`).
    pub(crate) timing_allow_origin: Option<String>,
    /// Emits `Timing-Allow-Origin` only when `Server-Timing` emission is allowed for the request.
    #[get(type(copy))]
    pub(crate) only_when_allowed: bool,
    /// Skips emitting `Timing-Allow-Origin` if the response already contains that header.
    #[get(type(copy))]
    pub(crate) skip_tao_if_present: bool,
    /// Optional lowercase request header name required for client opt-in (for example `"x-server-timing-debug"`).
    pub(crate) opt_in_header: Option<String>,
    /// Optional exact (ASCII case-insensitive) header value required when `opt_in_header` is set.
    pub(crate) opt_in_value: Option<String>,
    /// Segment-bounded path prefixes included for timing (empty list includes all non-excluded paths).
    pub(crate) included_prefixes: Vec<String>,
    /// Exact normalized request paths excluded from timing capture and header emission.
    pub(crate) excluded_paths: Vec<String>,
    /// Segment-bounded request path prefixes excluded from timing capture and header emission.
    pub(crate) excluded_prefixes: Vec<String>,
}

/// Point-in-time aggregated telemetry snapshot across all 32 cache-line-aligned atomic stripes.
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct ServerTimingMetricsSnapshot {
    /// Total requests observed by [`ServerTimingEngine::apply_request`].
    #[get(type(copy))]
    pub(crate) total_requests: u64,
    /// Total requests admitted for timing capture and `Server-Timing` emission.
    #[get(type(copy))]
    pub(crate) allowed_requests: u64,
    /// Total requests skipped because the engine is disabled or the path matched an exclusion/include filter.
    #[get(type(copy))]
    pub(crate) skipped_path: u64,
    /// Total requests skipped because the required client opt-in header was absent or mismatched.
    #[get(type(copy))]
    pub(crate) skipped_opt_in: u64,
    /// Total responses on which a `Server-Timing` header was written or appended.
    #[get(type(copy))]
    pub(crate) headers_emitted: u64,
    /// Total responses on which `Timing-Allow-Origin` was emitted.
    #[get(type(copy))]
    pub(crate) tao_headers_emitted: u64,
    /// Total custom stage metrics successfully emitted across all responses.
    #[get(type(copy))]
    pub(crate) custom_metrics_emitted: u64,
    /// Total custom stage metrics dropped due to `max_metrics` cap or invalid token/description validation.
    #[get(type(copy))]
    pub(crate) custom_metrics_dropped: u64,
}

/// Cache-line-aligned atomic telemetry stripe eliminating cross-core false sharing.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct ServerTimingTelemetryStripe {
    /// Total requests observed.
    pub(crate) total_requests: AtomicU64,
    /// Total requests admitted for emission.
    pub(crate) allowed_requests: AtomicU64,
    /// Total requests skipped due to disabled mode or path filtering.
    pub(crate) skipped_path: AtomicU64,
    /// Total requests skipped due to missing/mismatched opt-in header.
    pub(crate) skipped_opt_in: AtomicU64,
    /// Total responses emitting `Server-Timing`.
    pub(crate) headers_emitted: AtomicU64,
    /// Total responses emitting `Timing-Allow-Origin`.
    pub(crate) tao_headers_emitted: AtomicU64,
    /// Total custom stage metrics emitted.
    pub(crate) custom_metrics_emitted: AtomicU64,
    /// Total custom stage metrics dropped.
    pub(crate) custom_metrics_dropped: AtomicU64,
}

/// Shared immutable compiled state backing [`ServerTimingEngine`].
pub(crate) struct ServerTimingEngineInner {
    /// Whether timing capture and emission are active.
    pub(crate) enabled: bool,
    /// Whether automatic total request duration is emitted.
    pub(crate) include_total: bool,
    /// Preformatted `"{total_metric_name};dur="` prefix bytes copied in a single memcpy.
    pub(crate) total_dur_prefix: Box<[u8]>,
    /// Optional pre-formatted `;desc=...` suffix for the total metric.
    pub(crate) total_desc_suffix: Option<Box<str>>,
    /// Fractional decimal digits (`0..=3`) for millisecond durations.
    pub(crate) precision_digits: u8,
    /// Maximum custom metrics retained per request.
    pub(crate) max_metrics: usize,
    /// Merging behavior when `Server-Timing` already exists on the response.
    pub(crate) header_mode: ServerTimingHeaderMode,
    /// Optional frozen `Timing-Allow-Origin` header value.
    pub(crate) timing_allow_origin: Option<Box<str>>,
    /// Whether `Timing-Allow-Origin` is gated on request allowance.
    pub(crate) only_when_allowed: bool,
    /// Whether existing `Timing-Allow-Origin` response headers are preserved.
    pub(crate) skip_tao_if_present: bool,
    /// Optional lowercased client opt-in request header name.
    pub(crate) opt_in_header: Option<Box<str>>,
    /// Optional required opt-in header value.
    pub(crate) opt_in_value: Option<Box<str>>,
    /// Normalized segment-bounded included path prefixes.
    pub(crate) included_prefixes: Box<[Box<str>]>,
    /// 256-bit first-segment byte prefilter mask over byte 1 of `included_prefixes`.
    pub(crate) included_first_mask: [u64; 4],
    /// Whether a root `"/"` entry exists in `included_prefixes`.
    pub(crate) has_root_included: bool,
    /// Small linear list of normalized exact excluded paths (`<= 8` entries).
    pub(crate) excluded_small: Box<[Box<str>]>,
    /// `XxHash3_64` hash set of normalized exact excluded paths (`> 8` entries).
    pub(crate) excluded_set: Option<HashSetXxHash3_64<String>>,
    /// Normalized segment-bounded excluded path prefixes.
    pub(crate) excluded_prefixes: Box<[Box<str>]>,
    /// 256-bit first-segment byte prefilter mask over byte 1 of excluded paths and prefixes.
    pub(crate) excluded_first_mask: [u64; 4],
    /// Whether a root `"/"` entry exists in excluded paths or prefixes.
    pub(crate) has_root_excluded: bool,
    /// Fast-path flag indicating whether any path filter is configured.
    pub(crate) has_path_filters: bool,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry: Box<[ServerTimingTelemetryStripe; TELEMETRY_STRIPE_COUNT]>,
}

/// Thread-safe cloneable handle to a compiled zero-allocation W3C Server Timing engine.
#[derive(Clone)]
pub struct ServerTimingEngine {
    /// Shared immutable compiled engine state.
    pub(crate) inner: Arc<ServerTimingEngineInner>,
}

/// Process-wide lifecycle controller and per-request [`Context`] helper facade for `hyperlane-plugin-server-timing`.
pub struct ServerTimingPlugin;

/// Opt-in request [`ServerHook`] automatically registered at priority `-134`.
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-134)]
pub struct ServerTimingRequestHook;

/// Opt-in response [`ServerHook`] automatically registered at priority `-32`.
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-32)]
pub struct ServerTimingResponseHook;
