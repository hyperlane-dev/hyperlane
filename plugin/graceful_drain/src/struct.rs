use super::*;

/// Declarative configuration compiled into a lock-free [`GracefulDrainEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct GracefulDrainConfig {
    /// Enables graceful drain inspection and response header emission when `true`.
    #[get(type(copy))]
    pub(crate) enabled: bool,
    /// Audits drain rejections without blocking requests when `true`.
    #[get(type(copy))]
    pub(crate) monitor_only: bool,
    /// `Retry-After` header value in seconds emitted on `503` rejections.
    #[get(type(copy))]
    pub(crate) retry_after_secs: u64,
    /// Optional soft-drain duration in milliseconds before automatic escalation to [`DrainPhase::HardDraining`] (`0` disables auto-escalation).
    #[get(type(copy))]
    pub(crate) soft_drain_duration_ms: u64,
    /// Emits `Connection: close` on HTTP/1.1 responses during soft and hard drain to recycle upstream keep-alive pools cleanly.
    #[get(type(copy))]
    pub(crate) soft_drain_add_connection_close: bool,
    /// HTTP status code emitted on hard-drain and drained rejections (default `503`).
    #[get(type(copy))]
    pub(crate) hard_drain_status: usize,
    /// `Content-Type` header emitted on hard-drain and drained rejections.
    pub(crate) reject_content_type: String,
    /// Response body bytes emitted on hard-drain and drained rejections.
    pub(crate) reject_body: Vec<u8>,
    /// Emits `X-Drain-State` response header advertising the active [`DrainPhase`] when `true`.
    #[get(type(copy))]
    pub(crate) emit_drain_state_header: bool,
    /// Emits `X-Graceful-Drain` diagnostic response header advertising the [`DrainOutcome`] when `true`.
    #[get(type(copy))]
    pub(crate) emit_diagnostic_header: bool,
    /// Exact normalized request paths exempt from drain rejection (for example `"/healthz"`, `"/readyz"`).
    pub(crate) exempt_paths: Vec<String>,
    /// Segment-bounded request path prefixes exempt from drain rejection (for example `"/internal"`).
    pub(crate) exempt_prefixes: Vec<String>,
    /// HTTP methods exempt from drain rejection (for example `Method::Options`).
    pub(crate) exempt_methods: Vec<Method>,
    /// Optional request header name carrying a drain bypass token (for example `"x-drain-bypass"`).
    #[get(type(clone))]
    pub(crate) bypass_header_name: Option<String>,
    /// Optional secret token matched in constant time against `bypass_header_name` to admit in-flight or operator traffic.
    #[get(type(clone))]
    pub(crate) bypass_header_token: Option<String>,
}

/// Reusable per-request evaluation summary stored in [`Context`] under [`ATTR_GRACEFUL_DRAIN_SUMMARY`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct GracefulDrainSummary {
    /// Drain lifecycle phase observed for this request.
    #[get(type(copy))]
    pub(crate) phase: DrainPhase,
    /// Final drain enforcement outcome recorded for this request.
    #[get(type(copy))]
    pub(crate) outcome: DrainOutcome,
    /// Whether `Connection: close` was emitted on the HTTP/1.1 response.
    #[get(type(copy))]
    pub(crate) connection_close_applied: bool,
    /// Whether this request was tracked as in-flight across request and response hooks.
    #[get(type(copy))]
    pub(crate) in_flight_tracked: bool,
    /// Monotonic drain lifecycle epoch observed when the request entered the engine.
    #[get(type(copy))]
    pub(crate) epoch: u64,
}

/// Point-in-time aggregated telemetry snapshot across all 32 cache-line-aligned atomic stripes.
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct GracefulDrainMetricsSnapshot {
    /// Total requests admitted while in [`DrainPhase::Serving`].
    #[get(type(copy))]
    pub(crate) requests_serving: u64,
    /// Total requests admitted during [`DrainPhase::SoftDraining`].
    #[get(type(copy))]
    pub(crate) requests_soft_draining: u64,
    /// Total requests rejected during [`DrainPhase::HardDraining`] or [`DrainPhase::Drained`].
    #[get(type(copy))]
    pub(crate) requests_rejected: u64,
    /// Total requests audited under `monitor_only` that would otherwise have been rejected.
    #[get(type(copy))]
    pub(crate) requests_monitored: u64,
    /// Total requests bypassed via exempt paths, prefixes, or methods during draining.
    #[get(type(copy))]
    pub(crate) requests_exempt: u64,
    /// Total requests admitted via a valid constant-time bypass token during draining.
    #[get(type(copy))]
    pub(crate) requests_bypass_token: u64,
    /// Total HTTP/1.1 responses stamped with `Connection: close` during draining.
    #[get(type(copy))]
    pub(crate) connection_close_emitted: u64,
    /// Active in-flight requests currently executing between request and response hooks.
    #[get(type(copy))]
    pub(crate) current_in_flight: u64,
    /// Active drain lifecycle phase at snapshot time.
    #[get(type(copy))]
    pub(crate) current_phase: DrainPhase,
    /// Current monotonic drain lifecycle epoch.
    #[get(type(copy))]
    pub(crate) current_epoch: u64,
}

/// Cache-line-aligned atomic lifecycle state eliminating false sharing with immutable config and telemetry.
#[repr(align(128))]
pub(crate) struct DrainLifecycleState {
    /// Atomic [`DrainPhase`] discriminant (`0..=3`).
    pub(crate) phase: AtomicU8,
    /// Monotonic transition epoch incremented on every phase change.
    pub(crate) epoch: AtomicU64,
    /// Monotonic escalation deadline in nanoseconds since `origin` (`0` = no auto-escalation).
    pub(crate) deadline_ns: AtomicU64,
}

/// Cache-line-aligned per-thread atomic telemetry and lock-free in-flight counter stripe.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct GracefulDrainTelemetryStripe {
    /// Requests admitted while serving.
    pub(crate) requests_serving: AtomicU64,
    /// Requests admitted during soft drain.
    pub(crate) requests_soft_draining: AtomicU64,
    /// Requests rejected during hard drain or drained phases.
    pub(crate) requests_rejected: AtomicU64,
    /// Requests audited under `monitor_only`.
    pub(crate) requests_monitored: AtomicU64,
    /// Requests bypassed via exempt path/prefix/method.
    pub(crate) requests_exempt: AtomicU64,
    /// Requests bypassed via constant-time bypass header token.
    pub(crate) requests_bypass_token: AtomicU64,
    /// Responses stamped with HTTP/1.1 `Connection: close`.
    pub(crate) connection_close_emitted: AtomicU64,
    /// Total requests entering the in-flight window on this stripe.
    pub(crate) in_flight_entered: AtomicU64,
    /// Total requests exiting the in-flight window on this stripe.
    pub(crate) in_flight_exited: AtomicU64,
}

/// Keep-alive reusable attribute slot staging pending hard/drained rejections across sync and async hooks.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct GracefulDrainSlot {
    /// Drain phase that triggered the staged rejection.
    pub(crate) reject_phase: DrainPhase,
    /// Whether `try_handle_sync` staged a hard/drained rejection for async wire flush.
    pub(crate) reject_pending: bool,
}

/// Shared immutable compiled state and lock-free lifecycle atomics backing [`GracefulDrainEngine`].
pub(crate) struct GracefulDrainEngineInner {
    /// Lock-free atomic drain phase, epoch, and monotonic deadline on its own cache line.
    pub(crate) lifecycle: DrainLifecycleState,
    /// Monotonic clock origin for zero-syscall auto-escalation deadline checks.
    pub(crate) origin: Instant,
    /// Whether drain enforcement is enabled.
    pub(crate) enabled: bool,
    /// Whether hard/drained rejections are audited instead of blocked.
    pub(crate) monitor_only: bool,
    /// Whether HTTP/1.1 responses receive `Connection: close` during soft/hard drain.
    pub(crate) soft_drain_add_connection_close: bool,
    /// Whether `X-Drain-State` response header is emitted.
    pub(crate) emit_drain_state_header: bool,
    /// Whether `X-Graceful-Drain` diagnostic response header is emitted.
    pub(crate) emit_diagnostic_header: bool,
    /// Fast flag indicating whether any exempt path or prefix exists.
    pub(crate) has_exemptions: bool,
    /// Whether a root `"/"` exempt path or prefix exists.
    pub(crate) has_root_exempt: bool,
    /// 1-cycle bitmask of exempt HTTP methods.
    pub(crate) exempt_methods_mask: u16,
    /// Default soft-drain auto-escalation window in nanoseconds (`0` disables auto-escalation).
    pub(crate) default_soft_drain_ns: u64,
    /// Rejection HTTP status code (`400..=599`).
    pub(crate) hard_drain_status: usize,
    /// Preformatted `Retry-After` decimal string.
    pub(crate) retry_after_str: Box<str>,
    /// 256-bit first-byte prefilter mask over byte 1 of exempt paths and prefixes.
    pub(crate) exempt_first_mask: [u64; 4],
    /// Linear small-set exact exempt paths (`<= LINEAR_SET_THRESHOLD`).
    pub(crate) exempt_small: Box<[Box<str>]>,
    /// `XxHash3_64` set of exact exempt paths (`> LINEAR_SET_THRESHOLD`).
    pub(crate) exempt_set: Option<HashSetXxHash3_64<String>>,
    /// Segment-bounded exempt path prefixes.
    pub(crate) exempt_prefixes: Box<[Box<str>]>,
    /// Optional pre-lowercased bypass header name and secret token bytes matched in constant time.
    pub(crate) bypass_header_token: Option<BypassHeaderToken>,
    /// Rejection `Content-Type` header for H2/H3 fallback.
    pub(crate) reject_content_type: Box<str>,
    /// Rejection body bytes for H2/H3 fallback.
    pub(crate) reject_body: Box<[u8]>,
    /// Frozen HTTP/1.1 `503` wire frame for [`DrainPhase::HardDraining`] (full body).
    pub(crate) wire_hard_reject: Box<[u8]>,
    /// Frozen HTTP/1.1 `503` wire frame for [`DrainPhase::HardDraining`] (`HEAD` empty body).
    pub(crate) wire_hard_reject_head: Box<[u8]>,
    /// Frozen HTTP/1.1 `503` wire frame for [`DrainPhase::Drained`] (full body).
    pub(crate) wire_drained_reject: Box<[u8]>,
    /// Frozen HTTP/1.1 `503` wire frame for [`DrainPhase::Drained`] (`HEAD` empty body).
    pub(crate) wire_drained_reject_head: Box<[u8]>,
    /// 32 cache-line-aligned atomic telemetry and in-flight tracking stripes.
    pub(crate) telemetry: Box<[GracefulDrainTelemetryStripe; TELEMETRY_STRIPE_COUNT]>,
}

/// Thread-safe cloneable handle to a compiled zero-allocation graceful drain engine.
#[derive(Clone)]
pub struct GracefulDrainEngine {
    /// Shared compiled state and lock-free lifecycle atomics.
    pub(crate) inner: Arc<GracefulDrainEngineInner>,
}

/// Global lock-free lifecycle controller for the process-wide [`GracefulDrainEngine`].
pub struct GracefulDrainController;

/// Process-wide initialization and per-request [`Context`] helper facade for `hyperlane-plugin-graceful-drain`.
pub struct GracefulDrainPlugin;

/// Opt-in request [`ServerHook`] automatically registered at priority `-150`.
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-150)]
pub struct GracefulDrainRequestHook;

/// Opt-in response [`ServerHook`] automatically registered at priority `-16`.
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-16)]
pub struct GracefulDrainResponseHook;
