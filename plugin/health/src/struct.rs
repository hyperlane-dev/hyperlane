use super::*;

/// Result returned by a single [`HealthCheck::check`] invocation.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct CheckOutcome {
    /// Health state reported by the probe.
    #[get(type(copy))]
    pub(crate) status: HealthStatus,
    /// Optional human-readable diagnostic detail.
    #[get(type(clone))]
    pub(crate) detail: Option<String>,
}

/// Serialized report for one executed probe in a [`HealthReport`].
#[derive(Clone, Data, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct CheckReport {
    /// Registered probe name.
    pub(crate) name: String,
    /// Outcome status of this probe.
    #[get(type(copy))]
    pub(crate) status: HealthStatus,
    /// Optional diagnostic detail.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[get(type(clone))]
    pub(crate) detail: Option<String>,
    /// Execution time in milliseconds.
    #[get(type(copy))]
    pub(crate) latency_ms: u64,
}

/// Top-level JSON health report emitted on `/healthz`, `/livez`, and `/readyz`.
#[derive(Clone, Data, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct HealthReport {
    /// Overall status derived from draining flag and individual checks.
    #[get(type(copy))]
    pub(crate) status: HealthStatus,
    /// `true` when the server has been marked draining for graceful shutdown.
    #[get(type(copy))]
    pub(crate) draining: bool,
    /// Individual probe results.
    pub(crate) checks: Vec<CheckReport>,
}

/// Pre-serialized cached snapshot of a health evaluation paired with HTTP wire bytes.
pub(crate) struct CachedHealthSnapshot {
    /// Capture timestamp in milliseconds since [`HealthRegistry::epoch`] for coarse TTL enforcement.
    pub(crate) captured_ms: u64,
    /// Structured health report for [`HealthRegistry::evaluate`].
    pub(crate) report: HealthReport,
    /// Pre-serialized JSON payload bytes.
    pub(crate) json_bytes: Arc<[u8]>,
    /// HTTP status code (`200` or `503`).
    pub(crate) status_code: usize,
    /// Prebuilt HTTP/1.1 GET response bytes for zero-allocation probe serving.
    pub(crate) http11_wire: Arc<[u8]>,
    /// Prebuilt HTTP/1.1 HEAD response bytes for zero-allocation probe serving.
    pub(crate) http11_head_wire: &'static [u8],
}

/// Endpoint paths, timeout, and snapshot cache configuration for [`HealthPlugin`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct HealthConfig {
    /// Combined health endpoint path (default `"/healthz"`).
    pub(crate) health_path: String,
    /// Process liveness endpoint path (default `"/livez"`).
    pub(crate) live_path: String,
    /// Traffic readiness endpoint path (default `"/readyz"`).
    pub(crate) ready_path: String,
    /// Per-probe execution timeout in milliseconds.
    #[get(type(copy))]
    pub(crate) check_timeout_ms: u64,
    /// Optional cached report TTL in milliseconds (`0` disables caching).
    #[get(type(copy))]
    pub(crate) cache_ttl_ms: u64,
}

/// Concurrent in-task future joining all [`HealthCheck`] probes with panic isolation and lazy timeout.
pub(crate) struct HealthChecksJoin<'a> {
    /// Registered probes being evaluated.
    pub(crate) checks: &'a [Arc<dyn HealthCheck>],
    /// Pending boxed probe futures (`None` once completed or panicked).
    pub(crate) pending: Vec<Option<HealthFuture<'a>>>,
    /// Collected per-check reports indexed to preserve registration order.
    pub(crate) reports: Vec<Option<CheckReport>>,
    /// Number of probes not yet finished.
    pub(crate) remaining: usize,
    /// Per-probe timeout budget.
    pub(crate) timeout_dur: Duration,
    /// Shared drain flag sampled when constructing the final [`HealthReport`].
    pub(crate) draining: &'a AtomicBool,
    /// Lazily captured start timestamp (initialized only if at least one probe yields `Poll::Pending`).
    pub(crate) started: Option<Instant>,
    /// Lazily created deadline sleep (allocated only if at least one probe yields `Poll::Pending`).
    pub(crate) deadline: Option<Pin<Box<Sleep>>>,
}

/// Thread-safe registry of async [`HealthCheck`] probes with lock-free drain state and snapshot cache.
#[derive(Clone)]
pub struct HealthRegistry {
    /// Registered dependency health checks executed concurrently.
    pub(crate) checks: Arc<[Arc<dyn HealthCheck>]>,
    /// Lock-free flag flipped during graceful shutdown to fail readiness probes immediately.
    pub(crate) draining: Arc<AtomicBool>,
    /// Monotonic origin timestamp for coarse millisecond TTL checks.
    pub(crate) epoch: Instant,
    /// Coarse cache expiration deadline in milliseconds since `epoch` (`0` = empty/invalidated).
    pub(crate) cached_expires_ms: Arc<AtomicU64>,
    /// Pre-serialized cached readiness/health snapshot paired with capture timestamp.
    pub(crate) cache: Arc<RwLock<Option<Arc<CachedHealthSnapshot>>>>,
    /// Single-flight mutex coalescing concurrent snapshot refreshes on cache expiration.
    pub(crate) refresh_lock: Arc<Mutex<()>>,
}

/// Process-wide [`HealthPlugin`] singleton storing [`HealthConfig`] and [`HealthRegistry`].
#[derive(Clone)]
pub struct HealthPlugin {
    /// Active probe endpoint and caching configuration.
    pub(crate) config: HealthConfig,
    /// Registered probes and drain state.
    pub(crate) registry: HealthRegistry,
    /// 64-bit length prefilter mask covering configured probe paths (`len < 64`).
    pub(crate) probe_len_mask: u64,
    /// Whether any configured probe path has byte length `>= 64`.
    pub(crate) probe_has_long: bool,
    /// 256-bit prefilter mask over byte 1 of configured probe paths.
    pub(crate) probe_byte1_mask: [u64; 4],
    /// Whether any configured probe path has byte length `<= 1`.
    pub(crate) probe_has_short: bool,
    /// Prebuilt HTTP/1.1 GET wire bytes for healthy non-draining empty probes.
    pub(crate) wire_up: Arc<[u8]>,
    /// Prebuilt HTTP/1.1 HEAD wire bytes for healthy non-draining empty probes.
    pub(crate) wire_up_head: Arc<[u8]>,
    /// Prebuilt HTTP/1.1 GET wire bytes for liveness probes while draining.
    pub(crate) wire_live_draining: Arc<[u8]>,
    /// Prebuilt HTTP/1.1 HEAD wire bytes for liveness probes while draining.
    pub(crate) wire_live_draining_head: Arc<[u8]>,
    /// Prebuilt HTTP/1.1 GET wire bytes for readiness/health probes while draining.
    pub(crate) wire_ready_draining: Arc<[u8]>,
    /// Prebuilt HTTP/1.1 HEAD wire bytes for readiness/health probes while draining.
    pub(crate) wire_ready_draining_head: Arc<[u8]>,
}

/// Opt-in [`ServerHook`] answering `/healthz`, `/livez`, and `/readyz` probes.
#[derive(Clone, Copy, Debug, Default)]
#[hyperlane::request_middleware(-110)]
pub struct HealthHook;
