use super::*;

/// Declarative configuration compiled into an immutable zero-allocation [`ReplayGuardEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct ReplayGuardConfig {
    /// Global enable toggle; when `false`, hooks act as zero-work pass-throughs.
    #[get(type(copy))]
    pub(crate) enabled: bool,
    /// When `true`, records violations in summary/telemetry/diagnostic header without rejecting requests.
    #[get(type(copy))]
    pub(crate) monitor_only: bool,
    /// Bitmask of HTTP methods subject to anti-replay enforcement (default [`METHOD_MASK_MUTATIONS`]).
    #[get(type(copy))]
    pub(crate) protected_methods: u16,
    /// Request header name supplying the cryptographic nonce (default `"x-nonce"`).
    pub(crate) nonce_header: String,
    /// Request header name supplying the Unix timestamp (default `"x-timestamp"`).
    pub(crate) timestamp_header: String,
    /// Permitted ASCII character class for nonces (`PrintableToken`, `Hex`, or `Base64Url`).
    #[get(type(copy))]
    pub(crate) nonce_format: NonceFormat,
    /// Minimum required nonce length in bytes (`>= 1`).
    #[get(type(copy))]
    pub(crate) min_nonce_len: usize,
    /// Maximum permitted nonce length in bytes (`<= MAX_ALLOWED_NONCE_LEN`).
    #[get(type(copy))]
    pub(crate) max_nonce_len: usize,
    /// Unit interpretation for incoming Unix timestamps (`Auto`, `Seconds`, or `Milliseconds`).
    #[get(type(copy))]
    pub(crate) timestamp_unit: TimestampUnit,
    /// Maximum permitted age of a request timestamp in seconds (`>= 1`).
    #[get(type(copy))]
    pub(crate) max_age_secs: u64,
    /// Maximum tolerated client clock skew into the future in seconds.
    #[get(type(copy))]
    pub(crate) max_future_skew_secs: u64,
    /// Maximum tracked nonces across all 64 cache-line-aligned shards (`>= 1`).
    #[get(type(copy))]
    pub(crate) max_tracked_nonces: usize,
    /// Optional scoping key partitioned into the nonce hash (`None`, `ClientIp`, or `Header(name)`).
    pub(crate) scope: ReplayScope,
    /// Exact request paths excluded from anti-replay checks.
    pub(crate) excluded_paths: Vec<String>,
    /// Segment-bounded path prefixes excluded from anti-replay checks.
    pub(crate) excluded_prefixes: Vec<String>,
    /// Whether to stamp the diagnostic response header (default `false`).
    #[get(type(copy))]
    pub(crate) emit_diagnostic_header: bool,
    /// Diagnostic response header name (default `"x-replay-guard-action"`).
    pub(crate) diagnostic_header: String,
    /// `Content-Type` header emitted on `400`/`401`/`409` rejections.
    pub(crate) reject_content_type: String,
    /// Response body emitted on `400 Bad Request` rejections.
    pub(crate) bad_request_body: Vec<u8>,
    /// Response body emitted on `401 Unauthorized` timestamp window rejections.
    pub(crate) timestamp_body: Vec<u8>,
    /// Response body emitted on `409 Conflict` nonce replay rejections.
    pub(crate) replay_body: Vec<u8>,
}

/// Per-request anti-replay evaluation summary stashed in [`Context`] under [`REPLAY_GUARD_ATTR`].
#[derive(Clone, Copy, Data, Debug, Default, Eq, PartialEq)]
pub struct ReplayGuardSummary {
    /// Final enforcement or diagnostic action taken for this request.
    #[get(type(copy))]
    pub(crate) action: ReplayGuardAction,
    /// Specific failure reason when a violation occurred (`ReplayRejectReason::None` otherwise).
    #[get(type(copy))]
    pub(crate) reason: ReplayRejectReason,
    /// Normalized request timestamp in Unix milliseconds, when parsed successfully.
    #[get(type(copy))]
    pub(crate) timestamp_ms: Option<u64>,
    /// 64-bit WYHASH scoped nonce digest when computed (`0` when bypassed or rejected prior to hashing).
    #[get(type(copy))]
    pub(crate) nonce_digest: u64,
    /// Whether `monitor_only` suppressed active rejection.
    #[get(type(copy))]
    pub(crate) monitor_only: bool,
}

/// Point-in-time aggregated telemetry snapshot reported by [`ReplayGuardEngine::metrics`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct ReplayGuardMetricsSnapshot {
    /// Total requests inspected by the request phase.
    #[get(type(copy))]
    pub(crate) total_requests: u64,
    /// Requests allowed after passing timestamp and nonce replay validation.
    #[get(type(copy))]
    pub(crate) allowed: u64,
    /// Requests bypassed due to disabled config, excluded paths, or unscoped methods.
    #[get(type(copy))]
    pub(crate) bypassed: u64,
    /// Violations observed in `monitor_only` mode without blocking.
    #[get(type(copy))]
    pub(crate) monitored_violations: u64,
    /// Requests rejected (or flagged) for missing or malformed nonce/timestamp (`400`).
    #[get(type(copy))]
    pub(crate) rejected_bad_request: u64,
    /// Requests rejected (or flagged) for expired or future-skewed timestamps (`401`).
    #[get(type(copy))]
    pub(crate) rejected_timestamp: u64,
    /// Requests rejected (or flagged) for replayed nonces (`409`).
    #[get(type(copy))]
    pub(crate) rejected_replay: u64,
    /// Active non-expired entries evicted due to per-shard capacity saturation.
    #[get(type(copy))]
    pub(crate) cache_evictions: u64,
    /// Responses stamped with the optional diagnostic header.
    #[get(type(copy))]
    pub(crate) diagnostic_headers_emitted: u64,
}

/// Single nonce replay record stored inside one [`ReplayShard`].
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct ReplayNonceEntry {
    /// Non-zero 64-bit WYHASH scoped nonce digest.
    pub(crate) key_hash: u64,
    /// Unix millisecond timestamp when this entry expires and may be reused.
    pub(crate) expires_at_ms: u64,
    /// Unix millisecond timestamp when this entry was recorded (used for oldest-slot eviction).
    pub(crate) inserted_at_ms: u64,
}

/// Open-addressed O(1) hash-indexed shard table storing bounded nonce replay windows.
pub(crate) struct ReplayShardTable {
    /// Contiguous slot array of tracked nonce entries (`len <= per_shard_cap`).
    pub(crate) entries: Vec<ReplayNonceEntry>,
    /// Power-of-two open-addressed index (`0` = empty, `slot + 1` = occupied slot index).
    pub(crate) index: Vec<u32>,
    /// Minimum `expires_at_ms` across all entries in `entries` (`u64::MAX` when empty).
    pub(crate) min_expires_at_ms: u64,
    /// Last inserted timestamp used to maintain O(1) FIFO eviction under monotonic timestamps.
    pub(crate) last_inserted_ms: u64,
    /// Last inserted TTL used to maintain O(1) `min_expires_at_ms` under constant TTL.
    pub(crate) last_ttl_ms: u64,
    /// Next FIFO ring slot index when `is_monotonic` is `true`.
    pub(crate) fifo_head: usize,
    /// `true` while `entries` matches FIFO insertion order with non-decreasing timestamps and constant TTL.
    pub(crate) is_monotonic: bool,
}

/// Cache-line-aligned replay shard protecting a bounded O(1) nonce table.
#[repr(align(128))]
pub(crate) struct ReplayShard {
    /// Bounded O(1) hash-indexed table of active nonce windows protected by an uncontended shard mutex.
    pub(crate) entries: Mutex<ReplayShardTable>,
}

/// Cache-line-aligned atomic telemetry stripe eliminating false sharing across workers.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct ReplayTelemetryStripe {
    /// Total inspected requests.
    pub(crate) total_requests: AtomicU64,
    /// Allowed requests.
    pub(crate) allowed: AtomicU64,
    /// Bypassed requests.
    pub(crate) bypassed: AtomicU64,
    /// Monitored violations.
    pub(crate) monitored_violations: AtomicU64,
    /// `400` bad-request violations.
    pub(crate) rejected_bad_request: AtomicU64,
    /// `401` timestamp window violations.
    pub(crate) rejected_timestamp: AtomicU64,
    /// `409` replay violations.
    pub(crate) rejected_replay: AtomicU64,
    /// Per-shard oldest-entry evictions.
    pub(crate) cache_evictions: AtomicU64,
    /// Diagnostic response headers stamped.
    pub(crate) diagnostic_headers_emitted: AtomicU64,
}

/// Keep-alive reusable attribute slot staging a synchronous rejection code across `try_handle_sync -> handle`.
pub(crate) struct PendingReplayRejectSlot {
    /// Atomic rejection code (`0` = none, `1` = 400, `2` = 401, `3` = 409).
    pub(crate) code: AtomicU8,
}

/// Borrowed anti-replay headers extracted in a single pass over incoming request headers.
#[derive(Clone, Copy, Default)]
pub(crate) struct ScannedReplayHeaders<'a> {
    /// Borrowed last nonce header value, if present.
    pub(crate) nonce: Option<&'a str>,
    /// Borrowed last timestamp header value, if present.
    pub(crate) timestamp: Option<&'a str>,
    /// Borrowed last custom scope header value when `ReplayScope::Header` is active.
    pub(crate) scope_header: Option<&'a str>,
}

/// Shared immutable state backing [`ReplayGuardEngine`].
pub(crate) struct ReplayGuardEngineInner {
    /// Global enable toggle.
    pub(crate) enabled: bool,
    /// Monitor-only toggle.
    pub(crate) monitor_only: bool,
    /// Protected HTTP method bitmask.
    pub(crate) protected_methods: u16,
    /// Lowercased nonce request header name.
    pub(crate) nonce_header_lower: String,
    /// Lowercased timestamp request header name.
    pub(crate) timestamp_header_lower: String,
    /// Allowed ASCII character class for nonces.
    pub(crate) nonce_format: NonceFormat,
    /// Minimum nonce byte length.
    pub(crate) min_nonce_len: usize,
    /// Maximum nonce byte length.
    pub(crate) max_nonce_len: usize,
    /// Timestamp unit mode.
    pub(crate) timestamp_unit: TimestampUnit,
    /// Maximum accepted request age in milliseconds.
    pub(crate) max_age_ms: u64,
    /// Maximum tolerated future clock skew in milliseconds.
    pub(crate) max_future_skew_ms: u64,
    /// Retention TTL in milliseconds (`max_age_ms + max_future_skew_ms`).
    pub(crate) retention_ttl_ms: u64,
    /// Maximum tracked nonces per shard.
    pub(crate) per_shard_cap: usize,
    /// Compiled scoping strategy.
    pub(crate) scope: CompiledReplayScope,
    /// 64 cache-line-aligned replay table shards.
    pub(crate) shards: Box<[ReplayShard; REPLAY_SHARD_COUNT]>,
    /// Fast flag indicating whether any path exclusion rules exist.
    pub(crate) has_exclusions: bool,
    /// Small linear exact excluded path list (`len <= EXCLUDED_SMALL_MAX`).
    pub(crate) excluded_small: Box<[Box<str>]>,
    /// Exact excluded path hash set (`len > EXCLUDED_SMALL_MAX`).
    pub(crate) excluded_set: Option<HashSetXxHash3_64<String>>,
    /// 256-bit prefilter mask over byte 1 of exact excluded paths.
    pub(crate) excluded_first_mask: [u64; 4],
    /// Minimum exact excluded path byte length.
    pub(crate) min_excluded_len: usize,
    /// Maximum exact excluded path byte length.
    pub(crate) max_excluded_len: usize,
    /// Normalized segment-bounded excluded path prefixes.
    pub(crate) excluded_prefixes: Box<[Box<str>]>,
    /// 256-bit prefilter mask over byte 1 of non-root excluded prefixes.
    pub(crate) excluded_prefix_mask: [u64; 4],
    /// Whether a root `"/"` excluded prefix exists.
    pub(crate) has_root_excluded_prefix: bool,
    /// Minimum excluded prefix byte length.
    pub(crate) min_excluded_prefix_len: usize,
    /// Whether to emit the diagnostic response header.
    pub(crate) emit_diagnostic_header: bool,
    /// Diagnostic response header name.
    pub(crate) diagnostic_header: String,
    /// Rejection `Content-Type` header value.
    pub(crate) reject_content_type: String,
    /// Rejection body for `400 Bad Request`.
    pub(crate) bad_request_body: Vec<u8>,
    /// Rejection body for `401 Unauthorized`.
    pub(crate) timestamp_body: Vec<u8>,
    /// Rejection body for `409 Conflict`.
    pub(crate) replay_body: Vec<u8>,
    /// Frozen HTTP/1.1 `400 Bad Request` full wire bytes.
    pub(crate) wire_400_full: Vec<u8>,
    /// Frozen HTTP/1.1 `400 Bad Request` `HEAD` wire bytes.
    pub(crate) wire_400_head: Vec<u8>,
    /// Frozen HTTP/1.1 `401 Unauthorized` full wire bytes.
    pub(crate) wire_401_full: Vec<u8>,
    /// Frozen HTTP/1.1 `401 Unauthorized` `HEAD` wire bytes.
    pub(crate) wire_401_head: Vec<u8>,
    /// Frozen HTTP/1.1 `409 Conflict` full wire bytes.
    pub(crate) wire_409_full: Vec<u8>,
    /// Frozen HTTP/1.1 `409 Conflict` `HEAD` wire bytes.
    pub(crate) wire_409_head: Vec<u8>,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry: Box<[ReplayTelemetryStripe; TELEMETRY_STRIPES]>,
}

/// Thread-safe cloneable handle to a compiled zero-allocation anti-replay engine.
#[derive(Clone)]
pub struct ReplayGuardEngine {
    /// Shared immutable compiled engine state.
    pub(crate) inner: Arc<ReplayGuardEngineInner>,
}

/// Zero-sized namespace exposing [`ReplayGuardPlugin`] lifecycle, context access, and telemetry APIs.
pub struct ReplayGuardPlugin;

/// Auto-registered request middleware (`order = -157`) enforcing cryptographic nonce and timestamp anti-replay defense.
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-157)]
pub struct ReplayGuardRequestHook;

/// Auto-registered response middleware (`order = -9`) emitting the optional `X-Replay-Guard-Action` diagnostic header.
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-9)]
pub struct ReplayGuardResponseHook;
