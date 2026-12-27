use super::*;

/// Declarative configuration compiled into a lock-free [`SlowlorisGuardEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct SlowlorisGuardConfig {
    /// Enables Slowloris and Slow-POST inspection when `true`; transparent no-op when `false`.
    #[get(type(copy))]
    pub(crate) enabled: bool,
    /// Audits violations without rejecting requests or installing IP bans when `true`.
    #[get(type(copy))]
    pub(crate) monitor_only: bool,
    /// Maximum active concurrent in-flight requests permitted per client IP (`0` disables concurrency limit).
    #[get(type(copy))]
    pub(crate) max_concurrent_per_ip: u32,
    /// Maximum HTTP request header field count permitted per request (`0` disables header count limit).
    #[get(type(copy))]
    pub(crate) max_header_count: usize,
    /// Maximum cumulative HTTP request header name and value bytes permitted (`0` disables total byte limit).
    #[get(type(copy))]
    pub(crate) max_total_header_bytes: usize,
    /// Maximum declared `Content-Length` permitted when request body is empty or incomplete (`0` disables check).
    #[get(type(copy))]
    pub(crate) max_content_length_without_body: u64,
    /// Minimum body upload throughput in bytes per second enforced on declared `Content-Length` (`0` disables check).
    #[get(type(copy))]
    pub(crate) min_body_throughput_bps: u64,
    /// Number of violations within `strike_window_secs` triggering a temporary per-IP cooldown ban (`0` disables bans).
    #[get(type(copy))]
    pub(crate) strike_threshold: u32,
    /// Temporary cooldown ban duration in seconds for repeat offenders once `strike_threshold` is reached.
    #[get(type(copy))]
    pub(crate) ban_duration_secs: u64,
    /// Sliding strike window in seconds after which idle strikes decay back to zero.
    #[get(type(copy))]
    pub(crate) strike_window_secs: u64,
    /// Emits `X-Slowloris-Action` diagnostic header on responses when `true`.
    #[get(type(copy))]
    pub(crate) emit_diagnostic_header: bool,
    /// Trusted proxy IPs or CIDR blocks permitted to supply `X-Forwarded-For`, `Forwarded`, or `X-Real-IP`.
    pub(crate) trusted_proxies: Vec<String>,
    /// Exact normalized request paths excluded from Slowloris enforcement (for example `"/healthz"`).
    pub(crate) excluded_paths: Vec<String>,
    /// Segment-bounded request path prefixes excluded from Slowloris enforcement (for example `"/internal"`).
    pub(crate) excluded_prefixes: Vec<String>,
    /// `Content-Type` header emitted on `408` and `429` rejection responses.
    pub(crate) reject_content_type: String,
    /// Response body bytes emitted on `408 Request Timeout` rejections.
    pub(crate) timeout_reject_body: Vec<u8>,
    /// Response body bytes emitted on `429 Too Many Requests` rejections.
    pub(crate) rate_reject_body: Vec<u8>,
}

/// Reusable per-request evaluation summary stored in [`Context`] under [`ATTR_SLOWLORIS_GUARD_SUMMARY`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct SlowlorisGuardSummary {
    /// Final enforcement action recorded for this request.
    #[get(type(copy))]
    pub(crate) action: SlowlorisAction,
    /// Specific Slowloris violation detected, or [`SlowlorisViolation::None`].
    #[get(type(copy))]
    pub(crate) violation: SlowlorisViolation,
    /// Active concurrent request count observed for the client IP at admission/rejection time.
    #[get(type(copy))]
    pub(crate) active_for_ip: u32,
    /// Current violation strike count for the client IP.
    #[get(type(copy))]
    pub(crate) strikes_for_ip: u32,
    /// Whether this request currently holds an active per-IP concurrency slot until response completion.
    #[get(type(copy))]
    pub(crate) in_flight_tracked: bool,
}

/// Point-in-time aggregated telemetry snapshot across all 32 cache-line-aligned atomic stripes.
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct SlowlorisGuardMetricsSnapshot {
    /// Total requests admitted after passing all Slowloris checks.
    #[get(type(copy))]
    pub(crate) requests_allowed: u64,
    /// Total requests bypassed via excluded exact paths or prefixes.
    #[get(type(copy))]
    pub(crate) requests_exempt: u64,
    /// Total violations audited without blocking under `monitor_only` mode.
    #[get(type(copy))]
    pub(crate) requests_monitored: u64,
    /// Total requests rejected with `408 Request Timeout` (headers, incomplete Slow-POST, or low throughput).
    #[get(type(copy))]
    pub(crate) rejected_timeout_408: u64,
    /// Total requests rejected with `429 Too Many Requests` (concurrency cap or active IP cooldown ban).
    #[get(type(copy))]
    pub(crate) rejected_rate_429: u64,
    /// Total temporary per-IP cooldown bans triggered upon reaching `strike_threshold`.
    #[get(type(copy))]
    pub(crate) bans_triggered: u64,
    /// Total header count or total header byte violations observed.
    #[get(type(copy))]
    pub(crate) header_violations: u64,
    /// Total incomplete Slow-POST or low body throughput violations observed.
    #[get(type(copy))]
    pub(crate) slow_post_violations: u64,
    /// Active in-flight requests currently tracked across all shards.
    #[get(type(copy))]
    pub(crate) current_in_flight: u64,
}

/// Lock-free atomic tracking slot for a single hashed client IP inside a [`SlowlorisShard`].
#[derive(Default)]
pub(crate) struct SlowlorisIpSlot {
    /// Non-zero 64-bit IP fingerprint (`0` denotes an empty slot).
    pub(crate) key: AtomicU64,
    /// Active concurrent in-flight requests currently held by this client IP.
    pub(crate) in_flight: AtomicU32,
    /// Accumulated violation strikes within the current strike window.
    pub(crate) strikes: AtomicU32,
    /// Monotonic millisecond timestamp of last activity for O(1) idle eviction and strike decay.
    pub(crate) last_seen_ms: AtomicU64,
    /// Monotonic millisecond deadline until temporary cooldown ban expires (`0` = not banned).
    pub(crate) ban_until_ms: AtomicU64,
}

/// Cache-line-aligned lock-free per-IP shard containing [`SHARD_SLOT_COUNT`] atomic slots.
#[repr(align(128))]
pub(crate) struct SlowlorisShard {
    /// Fixed open-addressed atomic slot table with O(1) idle/expired eviction.
    pub(crate) slots: [SlowlorisIpSlot; SHARD_SLOT_COUNT],
}

/// Cache-line-aligned per-thread atomic telemetry and in-flight tracking stripe.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct SlowlorisTelemetryStripe {
    /// Admitted requests counter.
    pub(crate) requests_allowed: AtomicU64,
    /// Exempt path requests counter.
    pub(crate) requests_exempt: AtomicU64,
    /// Monitor-only violations counter.
    pub(crate) requests_monitored: AtomicU64,
    /// `408 Request Timeout` rejections counter.
    pub(crate) rejected_timeout_408: AtomicU64,
    /// `429 Too Many Requests` rejections counter.
    pub(crate) rejected_rate_429: AtomicU64,
    /// Temporary bans triggered counter.
    pub(crate) bans_triggered: AtomicU64,
    /// Header budget violations counter.
    pub(crate) header_violations: AtomicU64,
    /// Slow-POST / low-throughput violations counter.
    pub(crate) slow_post_violations: AtomicU64,
    /// Requests entering the tracked in-flight window.
    pub(crate) in_flight_entered: AtomicU64,
    /// Requests exiting the tracked in-flight window.
    pub(crate) in_flight_exited: AtomicU64,
}

/// Keep-alive reusable attribute slot staging pending rejections and in-flight IP tracking across hooks.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct SlowlorisGuardSlot {
    /// Staged rejection wire kind (`None` when admitted).
    pub(crate) reject_kind: StagedRejectKind,
    /// Whether this request currently holds a per-IP concurrency permit.
    pub(crate) permit_held: bool,
    /// Shard index holding the active per-IP permit.
    pub(crate) shard_idx: usize,
    /// Slot index inside `shard_idx` holding the active per-IP permit.
    pub(crate) slot_idx: usize,
    /// Non-zero 64-bit client IP fingerprint validating permit ownership on release.
    pub(crate) ip_key: u64,
    /// Monotonic millisecond timestamp captured at request entry for response-phase throughput checks.
    pub(crate) started_ms: u64,
    /// Declared `Content-Length` captured at request entry.
    pub(crate) declared_content_length: u64,
    /// Diagnostic action label to emit on response when `emit_diagnostic_header` is enabled.
    pub(crate) action: SlowlorisAction,
}

/// Shared immutable compiled state, 64 lock-free IP shards, and 32 telemetry stripes backing [`SlowlorisGuardEngine`].
pub(crate) struct SlowlorisGuardEngineInner {
    /// Monotonic clock origin for zero-syscall millisecond timestamps.
    pub(crate) origin: Instant,
    /// Whether Slowloris enforcement is active.
    pub(crate) enabled: bool,
    /// Whether violations are audited without blocking or banning.
    pub(crate) monitor_only: bool,
    /// Maximum concurrent active requests permitted per client IP (`0` disables check).
    pub(crate) max_concurrent_per_ip: u32,
    /// Maximum HTTP request header count (`0` disables check).
    pub(crate) max_header_count: usize,
    /// Maximum cumulative header name and value bytes (`0` disables check).
    pub(crate) max_total_header_bytes: usize,
    /// Maximum declared `Content-Length` permitted when body is empty or incomplete (`0` disables check).
    pub(crate) max_content_length_without_body: u64,
    /// Minimum body upload throughput in bytes per second (`0` disables check).
    pub(crate) min_body_throughput_bps: u64,
    /// Violation strikes required to install a temporary cooldown ban (`0` disables bans).
    pub(crate) strike_threshold: u32,
    /// Temporary cooldown ban duration in milliseconds.
    pub(crate) ban_duration_ms: u64,
    /// Sliding strike expiry window in milliseconds.
    pub(crate) strike_window_ms: u64,
    /// Preformatted `Retry-After` decimal string for `429` responses.
    pub(crate) retry_after_str: Box<str>,
    /// Whether `X-Slowloris-Action` response header is emitted.
    pub(crate) emit_diagnostic_header: bool,
    /// Whether any trusted proxy CIDR is configured.
    pub(crate) has_trusted_proxies: bool,
    /// Compiled trusted proxy IPv4 CIDR entries.
    pub(crate) trusted_v4: Box<[Ipv4Cidr]>,
    /// Compiled trusted proxy IPv6 CIDR entries.
    pub(crate) trusted_v6: Box<[Ipv6Cidr]>,
    /// Fast flag indicating whether any excluded path or prefix exists.
    pub(crate) has_exclusions: bool,
    /// Whether a root `"/"` exact excluded path exists.
    pub(crate) has_root_excluded_exact: bool,
    /// Whether a root `"/"` excluded prefix exists.
    pub(crate) has_root_excluded_prefix: bool,
    /// 64-bit length mask prefiltering exact excluded path lengths (`len < 64`, bit 0 for `>= 64`).
    pub(crate) excluded_exact_len_mask: u64,
    /// 256-bit first-byte prefilter mask over byte 1 of excluded exact paths.
    pub(crate) excluded_exact_mask: [u64; 4],
    /// 256-bit first-byte prefilter mask over byte 1 of excluded prefixes.
    pub(crate) excluded_prefix_mask: [u64; 4],
    /// Minimum byte length across non-root `excluded_prefixes`.
    pub(crate) excluded_prefix_min_len: usize,
    /// Flat linear small-set of exact excluded paths (`<= LINEAR_SET_THRESHOLD`).
    pub(crate) excluded_small: Box<[Box<str>]>,
    /// `XxHash3_64` hash set of exact excluded paths (`> LINEAR_SET_THRESHOLD`).
    pub(crate) excluded_set: Option<HashSetXxHash3_64<String>>,
    /// Segment-bounded excluded path prefixes.
    pub(crate) excluded_prefixes: Box<[Box<str>]>,
    /// Rejection `Content-Type` header value for HTTP/2 and HTTP/3 fallback.
    pub(crate) reject_content_type: Box<str>,
    /// Rejection body bytes for `408 Request Timeout` H2/H3 fallback.
    pub(crate) timeout_reject_body: Box<[u8]>,
    /// Rejection body bytes for `429 Too Many Requests` H2/H3 fallback.
    pub(crate) rate_reject_body: Box<[u8]>,
    /// Frozen HTTP/1.1 `408 Request Timeout` wire frame with `Connection: close` (full body).
    pub(crate) wire_408: Box<[u8]>,
    /// Frozen HTTP/1.1 `408 Request Timeout` wire frame with `Connection: close` (`HEAD`).
    pub(crate) wire_408_head: Box<[u8]>,
    /// Frozen HTTP/1.1 `429 Too Many Requests` wire frame with `Connection: close` and `Retry-After` (full body).
    pub(crate) wire_429: Box<[u8]>,
    /// Frozen HTTP/1.1 `429 Too Many Requests` wire frame with `Connection: close` and `Retry-After` (`HEAD`).
    pub(crate) wire_429_head: Box<[u8]>,
    /// 64 cache-line-aligned lock-free per-IP tracking shards.
    pub(crate) shards: Box<[SlowlorisShard; IP_SHARD_COUNT]>,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry: Box<[SlowlorisTelemetryStripe; TELEMETRY_STRIPE_COUNT]>,
}

/// Thread-safe cloneable handle to a compiled zero-allocation Slowloris guard engine.
#[derive(Clone)]
pub struct SlowlorisGuardEngine {
    /// Shared compiled state, 64 lock-free IP shards, and 32 telemetry stripes.
    pub(crate) inner: Arc<SlowlorisGuardEngineInner>,
}

/// Process-wide initialization, per-request [`Context`] helper, and telemetry facade for `hyperlane-plugin-slowloris-guard`.
pub struct SlowlorisGuardPlugin;

/// Opt-in request [`ServerHook`] automatically registered at priority `-156`.
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-156)]
pub struct SlowlorisGuardRequestHook;

/// Opt-in response [`ServerHook`] automatically registered at priority `-10`.
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-10)]
pub struct SlowlorisGuardResponseHook;
