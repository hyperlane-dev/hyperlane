use super::*;

/// Token-bucket rate-limit parameters attached to a [`GatewayRoute`].
#[derive(Clone, Copy, Data, Debug, Eq, PartialEq)]
pub struct RateLimitConfig {
    /// Sustained refill rate in requests per second.
    #[get(type(copy))]
    pub(crate) requests_per_second: u64,
    /// Maximum burst capacity in tokens.
    #[get(type(copy))]
    pub(crate) burst: u64,
}

/// One upstream backend endpoint participating in a [`GatewayRoute`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct UpstreamTarget {
    /// Base upstream URL (for example `"http://127.0.0.1:8081"`).
    pub(crate) url: String,
    /// Relative load-balancing weight (`>= 1`).
    #[get(type(copy))]
    pub(crate) weight: u32,
}

/// Routing, load-balancing, retry, and rate-limit definition for one gateway prefix.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct GatewayRoute {
    /// Path prefix matched on segment boundaries (for example `"/api"` matches `"/api"` and `"/api/v1"`).
    pub(crate) prefix: String,
    /// Whether to strip `prefix` before forwarding the request path upstream.
    #[get(type(copy))]
    pub(crate) strip_prefix: bool,
    /// Optional exact case-insensitive `Host` matcher.
    #[get(type(clone))]
    pub(crate) host: Option<String>,
    /// Upstream targets eligible to serve matched traffic.
    pub(crate) upstreams: Vec<UpstreamTarget>,
    /// Upstream selection strategy.
    #[get(type(copy))]
    pub(crate) strategy: LoadBalanceStrategy,
    /// Per-attempt upstream timeout in milliseconds.
    #[get(type(copy))]
    pub(crate) timeout_ms: u64,
    /// Maximum automatic retry attempts on idempotent transient upstream errors.
    #[get(type(copy))]
    pub(crate) max_retries: usize,
    /// Optional per-route token-bucket rate limiter.
    #[get(type(copy))]
    pub(crate) rate_limit: Option<RateLimitConfig>,
    /// Whether to forward upstream using multiplexed HTTP/2 (`h2`/`h2c`).
    #[get(type(copy))]
    pub(crate) use_http2: bool,
}

/// Top-level configuration for [`GatewayRuntime`] and [`GatewayPlugin`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct GatewayConfig {
    /// Configured reverse-proxy routes (matched longest-prefix first).
    pub(crate) routes: Vec<GatewayRoute>,
    /// Maximum forwarded request body length in bytes.
    #[get(type(copy))]
    pub(crate) max_body_size: usize,
    /// Consecutive failures before opening an upstream's circuit breaker.
    #[get(type(copy))]
    pub(crate) circuit_failure_threshold: u32,
    /// Cooldown duration in milliseconds before an open circuit allows a probe request.
    #[get(type(copy))]
    pub(crate) circuit_reset_ms: u64,
}

/// Live atomic health and concurrency state for one upstream node.
pub(crate) struct UpstreamRuntime {
    /// Normalized upstream base URL (without trailing slash).
    pub(crate) base_url: String,
    /// Load-balancing weight (`>= 1`).
    pub(crate) weight: u32,
    /// Current number of active in-flight requests to this node.
    pub(crate) active_conns: AtomicUsize,
    /// Consecutive failure count since last success.
    pub(crate) consecutive_failures: AtomicU32,
    /// Unix epoch millisecond until which this circuit remains open (`0` = closed).
    pub(crate) open_until_ms: AtomicU64,
}

/// Lock-free GCRA token-bucket rate limiter using a single atomic timestamp.
pub(crate) struct TokenBucket {
    /// Nanoseconds required to regenerate one request token.
    pub(crate) emission_interval_ns: u64,
    /// Burst window in nanoseconds (`emission_interval_ns * burst`).
    pub(crate) burst_tolerance_ns: u64,
    /// Monotonic origin timestamp for nanosecond arithmetic.
    pub(crate) epoch: Instant,
    /// Theoretical Arrival Time (TAT) in nanoseconds since `epoch`.
    pub(crate) tat_ns: AtomicU64,
}

/// Precomputed divisor state for division-free `n % divisor` remainder calculation.
#[derive(Clone, Copy, Debug)]
pub(crate) struct FastModU64 {
    /// Divisor (`>= 1`).
    pub(crate) divisor: u64,
    /// Power-of-two bitmask (`divisor - 1`) when `is_pow2` is true.
    pub(crate) pow2_mask: u64,
    /// Granlund-Montgomery reciprocal multiplier (`ceil(2^(64 + shift) / divisor) - 2^64`).
    pub(crate) mult: u64,
    /// Post-multiply right shift (`ceil(log2(divisor)) - 1`).
    pub(crate) shift: u32,
    /// `true` when `divisor` is a power of two (enables single-instruction bitmask).
    pub(crate) is_pow2: bool,
}

/// Compiled route entry carrying live upstream nodes, selector cursor, and optional limiter.
pub(crate) struct CompiledRoute {
    /// Original route definition.
    pub(crate) route: GatewayRoute,
    /// Normalized prefix (without trailing slash except `"/"`).
    pub(crate) normalized_prefix: String,
    /// `true` when `normalized_prefix` is a single non-root segment (`"/<seg>"`) so first-segment map hit suffices.
    pub(crate) is_single_segment: bool,
    /// Pre-trimmed optional `Host` matcher stored for zero-allocation matching.
    pub(crate) normalized_host: Option<String>,
    /// Contiguous inline live upstream runtime nodes (no per-upstream `Arc` indirection).
    pub(crate) upstreams: Box<[UpstreamRuntime]>,
    /// Division-free modulo helper for `upstreams.len()`.
    pub(crate) upstreams_mod: FastModU64,
    /// Division-free modulo helper for `(upstreams.len() - 1).max(1)` used by P2C.
    pub(crate) upstreams_minus1_mod: FastModU64,
    /// Precomputed `O(1)` weighted selection ring when total weight is bounded.
    pub(crate) weighted_ring: Box<[u16]>,
    /// Division-free modulo helper for `weighted_ring.len()`.
    pub(crate) weighted_ring_mod: FastModU64,
    /// Round-robin / weighted selection cursor.
    pub(crate) cursor: AtomicUsize,
    /// Optional compiled lock-free GCRA limiter.
    pub(crate) limiter: Option<TokenBucket>,
    /// `true` when load-balancing strategy reads `active_conns` (`LeastConnections`/`PowerOfTwoChoices`).
    pub(crate) tracks_active_conns: bool,
}

/// Cancel-safe RAII guard decrementing an upstream's active connection count on drop.
pub(crate) struct ActiveConnGuard<'a> {
    /// Target upstream counter, or `None` when strategy does not track active connections.
    pub(crate) counter: Option<&'a AtomicUsize>,
}

/// Stack-allocated UTF-8 formatter for IPv4/IPv6 peer addresses avoiding heap `String` allocations.
pub(crate) struct StackIpFmt {
    /// Uninitialized fixed stack byte storage holding formatted ASCII IP text.
    pub(crate) buf: MaybeUninit<[u8; GATEWAY_PEER_IP_STACK_CAP]>,
    /// Number of valid UTF-8 bytes written into `buf`.
    pub(crate) len: usize,
}

/// Compiled thread-safe reverse-proxy engine backing [`GatewayPlugin`] and [`GatewayHook`].
#[derive(Clone)]
pub struct GatewayRuntime {
    /// Top-level limits and circuit-breaker thresholds.
    pub(crate) config: GatewayConfig,
    /// Compiled routes sorted from longest prefix to shortest prefix.
    pub(crate) routes: Arc<[CompiledRoute]>,
    /// Optional first-segment index mapping leading path segment to candidate route indices.
    pub(crate) segment_routes: Option<Arc<HashMapXxHash3_64<String, Box<[usize]>>>>,
    /// Indices of catch-all `"/"` routes consulted when `segment_routes` is enabled.
    pub(crate) root_routes: Arc<[usize]>,
    /// 256-bit prefilter mask over byte 1 of every non-root route prefix.
    pub(crate) route_first_mask: [u64; 4],
    /// `true` when at least one catch-all `"/"` route is configured.
    pub(crate) has_root_route: bool,
    /// Minimum normalized prefix length across all non-root routes (`usize::MAX` when empty).
    pub(crate) min_prefix_len: usize,
    /// Pluggable interceptors invoked around upstream forwarding.
    pub(crate) interceptors: Arc<[Arc<dyn GatewayInterceptor>]>,
    /// `true` when at least one route carries a `Host` matcher.
    pub(crate) any_host_route: bool,
}

/// Process-wide [`GatewayPlugin`] registry storing [`GatewayRuntime`].
#[derive(Clone)]
pub struct GatewayPlugin {
    /// Compiled gateway runtime engine.
    pub(crate) runtime: GatewayRuntime,
}

/// Monotonic clock anchor pairing process start [`Instant`] with Unix epoch milliseconds.
#[derive(Clone, Copy, Debug)]
pub(crate) struct GatewayClockAnchor {
    /// Monotonic baseline instant captured once at startup.
    pub(crate) instant: Instant,
    /// Unix epoch milliseconds captured alongside `instant`.
    pub(crate) unix_ms: u64,
}

/// Opt-in [`ServerHook`] forwarding matched requests through [`GatewayPlugin`].
#[derive(Clone, Copy, Debug, Default)]
#[hyperlane::request_middleware(-50)]
pub struct GatewayHook;
