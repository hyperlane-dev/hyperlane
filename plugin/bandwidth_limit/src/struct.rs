use super::*;

/// Per-prefix bandwidth limit override rule compiled with segment-bounded matching.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct BandwidthPathRule {
    /// Segment-bounded normalized path prefix (for example `"/downloads"` or `"/media"`).
    pub(crate) prefix: String,
    /// Sustained bandwidth refill rate in bytes per second for matching routes.
    #[get(type(copy))]
    pub(crate) bytes_per_sec: u64,
    /// Maximum token-bucket burst allowance in bytes for matching routes.
    #[get(type(copy))]
    pub(crate) burst_bytes: u64,
    /// Optional single-request payload cap in bytes overriding the global `max_request_bytes`.
    #[get(type(copy))]
    pub(crate) max_request_bytes: Option<u64>,
    /// Optional enforcement action overriding the global `action`.
    #[get(type(copy))]
    pub(crate) action: Option<BandwidthAction>,
}

/// Declarative configuration compiled into an immutable lock-free [`BandwidthLimitEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct BandwidthLimitConfig {
    /// Global enable toggle; when `false`, both hooks act as zero-work pass-throughs.
    #[get(type(copy))]
    pub(crate) enabled: bool,
    /// Default sustained bandwidth limit in bytes per second.
    #[get(type(copy))]
    pub(crate) bytes_per_sec: u64,
    /// Default token-bucket burst capacity in bytes.
    #[get(type(copy))]
    pub(crate) burst_bytes: u64,
    /// Optional hard cap on individual request payload size (`Content-Length` or body bytes).
    #[get(type(copy))]
    pub(crate) max_request_bytes: Option<u64>,
    /// Minimum response byte size metered; smaller responses bypass response token consumption.
    #[get(type(copy))]
    pub(crate) min_response_bytes: u64,
    /// Whether incoming request body bytes are metered against the token bucket.
    #[get(type(copy))]
    pub(crate) meter_request_body: bool,
    /// Whether outgoing response body bytes are metered against the token bucket.
    #[get(type(copy))]
    pub(crate) meter_response_body: bool,
    /// Enforcement action when bandwidth is exceeded (`Reject` or `Throttle`).
    #[get(type(copy))]
    pub(crate) action: BandwidthAction,
    /// Maximum asynchronous pacing delay in milliseconds allowed under [`BandwidthAction::Throttle`].
    #[get(type(copy))]
    pub(crate) max_throttle_delay_ms: u64,
    /// Client bucket partitioning strategy (`Global`, `RemoteIp`, `XForwardedFor`, or custom header).
    pub(crate) client_key_source: ClientKeySource,
    /// Exact normalized paths bypassed from bandwidth shaping.
    pub(crate) excluded_paths: Vec<String>,
    /// Segment-bounded normalized path prefixes bypassed from bandwidth shaping.
    pub(crate) excluded_prefixes: Vec<String>,
    /// Per-prefix custom bandwidth override rules.
    pub(crate) path_rules: Vec<BandwidthPathRule>,
    /// Optional ASCII case-insensitive response `Content-Type` prefixes targeted for shaping (empty = all non-excluded MIME types).
    pub(crate) target_content_types: Vec<String>,
    /// ASCII case-insensitive response `Content-Type` prefixes bypassed from response shaping.
    pub(crate) excluded_content_types: Vec<String>,
    /// When `true`, evaluates all rules and updates summary/telemetry without rejecting or delaying traffic.
    #[get(type(copy))]
    pub(crate) monitor_only: bool,
    /// When `true`, stamps `X-Bandwidth-Limit` and `X-Bandwidth-Remaining` headers on responses.
    #[get(type(copy))]
    pub(crate) emit_headers: bool,
    /// When `true`, stamps the diagnostic `X-Bandwidth-Action` header on responses.
    #[get(type(copy))]
    pub(crate) emit_action_header: bool,
    /// HTTP status code emitted on enforced rejections (`400..=599`, default `429` or `509`).
    #[get(type(copy))]
    pub(crate) reject_status: usize,
    /// `Content-Type` header emitted on rejection responses.
    pub(crate) reject_content_type: String,
    /// Response body payload emitted on rejection responses.
    pub(crate) reject_body: String,
}

/// Per-request bandwidth shaping summary stashed in [`Context`] under [`BANDWIDTH_LIMIT_ATTR`].
#[derive(Clone, Data, Debug, Default, Eq, PartialEq)]
pub struct BandwidthLimitSummary {
    /// Final policy evaluation decision for the request/response lifecycle.
    #[get(type(copy))]
    pub(crate) decision: BandwidthLimitDecision,
    /// Effective sustained bandwidth limit in bytes per second applied to this request.
    #[get(type(copy))]
    pub(crate) limit_bytes_per_sec: u64,
    /// Effective burst capacity in bytes applied to this request.
    #[get(type(copy))]
    pub(crate) burst_bytes: u64,
    /// Remaining burst byte allowance reported after the most recent consumption.
    #[get(type(copy))]
    pub(crate) remaining_bytes: u64,
    /// Accounted incoming request bytes.
    #[get(type(copy))]
    pub(crate) request_bytes: u64,
    /// Accounted outgoing response bytes.
    #[get(type(copy))]
    pub(crate) response_bytes: u64,
    /// Asynchronous throttle pacing delay applied in milliseconds (`0` when not throttled).
    #[get(type(copy))]
    pub(crate) throttled_ms: u64,
    /// Suggested `Retry-After` interval in seconds when rejected (`0` when allowed/throttled).
    #[get(type(copy))]
    pub(crate) retry_after_secs: u64,
    /// Whether `monitor_only` mode observed an over-limit condition without enforcing.
    #[get(type(copy))]
    pub(crate) monitor_only: bool,
    /// Whether enforcement actively rejected this request or response.
    #[get(type(copy))]
    pub(crate) blocked: bool,
    /// Whether the request was manually bypassed via [`BandwidthLimitPlugin::bypass_request`].
    #[get(type(copy))]
    pub(crate) bypassed: bool,
    /// Resolved client bucket key string recorded for observability.
    pub(crate) client_key: String,
}

/// Point-in-time aggregated lock-free telemetry snapshot reported by [`BandwidthLimitEngine::stats`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct BandwidthLimitStats {
    /// Total requests evaluated by [`BandwidthLimitEngine`].
    #[get(type(copy))]
    pub(crate) total_requests: u64,
    /// Total responses evaluated by [`BandwidthLimitEngine`].
    #[get(type(copy))]
    pub(crate) total_responses: u64,
    /// Requests passed through because the engine was disabled.
    #[get(type(copy))]
    pub(crate) allowed_disabled: u64,
    /// Requests allowed via manual bypass or excluded path/prefix.
    #[get(type(copy))]
    pub(crate) allowed_excluded: u64,
    /// Responses bypassed because `Content-Type` was excluded or unmatched.
    #[get(type(copy))]
    pub(crate) allowed_excluded_mime: u64,
    /// Responses bypassed because body byte size was below `min_response_bytes`.
    #[get(type(copy))]
    pub(crate) allowed_below_min_bytes: u64,
    /// Requests and responses allowed immediately within token-bucket capacity.
    #[get(type(copy))]
    pub(crate) allowed_within_limit: u64,
    /// Requests or responses paced via asynchronous throttle delay.
    #[get(type(copy))]
    pub(crate) throttled_count: u64,
    /// Cumulative asynchronous throttle delay applied in milliseconds.
    #[get(type(copy))]
    pub(crate) throttled_delay_ms_total: u64,
    /// Requests blocked because payload exceeded `max_request_bytes`.
    #[get(type(copy))]
    pub(crate) rejected_request_too_large: u64,
    /// Requests blocked due to exceeding request bandwidth rate.
    #[get(type(copy))]
    pub(crate) rejected_request_rate: u64,
    /// Responses blocked due to exceeding response bandwidth rate.
    #[get(type(copy))]
    pub(crate) rejected_response_rate: u64,
    /// Over-limit events observed under `monitor_only` mode without blocking or delaying.
    #[get(type(copy))]
    pub(crate) monitor_only_violations: u64,
    /// Total incoming request bytes accounted across all requests.
    #[get(type(copy))]
    pub(crate) total_request_bytes: u64,
    /// Total outgoing response bytes accounted across all responses.
    #[get(type(copy))]
    pub(crate) total_response_bytes: u64,
    /// Responses stamped with `X-Bandwidth-Limit` / `X-Bandwidth-Remaining` headers.
    #[get(type(copy))]
    pub(crate) headers_written: u64,
}

/// Thread-safe cloneable handle to a compiled lock-free [`BandwidthLimitEngine`].
#[derive(Clone)]
pub struct BandwidthLimitEngine {
    /// Shared immutable compiled policy and lock-free atomic bucket tables.
    pub(crate) inner: Arc<BandwidthLimitEngineInner>,
}

/// Process-wide lifecycle controller and per-request [`Context`] helper namespace for `hyperlane-plugin-bandwidth-limit`.
pub struct BandwidthLimitPlugin;

/// Opt-in request middleware [`ServerHook`] registered at priority `-158`.
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-158)]
pub struct BandwidthLimitRequestHook;

/// Opt-in response middleware [`ServerHook`] registered at priority `-8`.
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-8)]
pub struct BandwidthLimitResponseHook;

/// Cache-line-aligned atomic telemetry stripe eliminating cross-core false sharing.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct BandwidthLimitTelemetryStripe {
    /// Total requests evaluated.
    pub(crate) total_requests: AtomicU64,
    /// Total responses evaluated.
    pub(crate) total_responses: AtomicU64,
    /// Allowed because disabled.
    pub(crate) allowed_disabled: AtomicU64,
    /// Allowed excluded or bypassed.
    pub(crate) allowed_excluded: AtomicU64,
    /// Allowed excluded MIME.
    pub(crate) allowed_excluded_mime: AtomicU64,
    /// Allowed below minimum response byte size.
    pub(crate) allowed_below_min_bytes: AtomicU64,
    /// Allowed within token-bucket limit.
    pub(crate) allowed_within_limit: AtomicU64,
    /// Throttled request/response count.
    pub(crate) throttled_count: AtomicU64,
    /// Total throttle delay in milliseconds.
    pub(crate) throttled_delay_ms_total: AtomicU64,
    /// Rejected request too large.
    pub(crate) rejected_request_too_large: AtomicU64,
    /// Rejected request rate exceeded.
    pub(crate) rejected_request_rate: AtomicU64,
    /// Rejected response rate exceeded.
    pub(crate) rejected_response_rate: AtomicU64,
    /// Monitor-only violation count.
    pub(crate) monitor_only_violations: AtomicU64,
    /// Accounted request bytes.
    pub(crate) total_request_bytes: AtomicU64,
    /// Accounted response bytes.
    pub(crate) total_response_bytes: AtomicU64,
    /// Bandwidth headers written count.
    pub(crate) headers_written: AtomicU64,
}

/// Single lock-free atomic GCRA token-bucket cell storing the virtual theoretical arrival time in nanoseconds.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct AtomicTokenBucket {
    /// Virtual theoretical arrival time (nanoseconds since monotonic epoch).
    pub(crate) tat_ns: AtomicU64,
}

/// Fixed lock-free client token-bucket slot inside a [`BucketStripe`].
#[derive(Default)]
pub(crate) struct BucketSlot {
    /// Non-zero 64-bit hash identifying `(rule_idx, client_key)`.
    pub(crate) key_hash: AtomicU64,
    /// Virtual theoretical arrival time in nanoseconds since monotonic epoch.
    pub(crate) tat_ns: AtomicU64,
}

/// Cache-line-aligned stripe holding 64 lock-free client token-bucket slots.
#[repr(align(128))]
pub(crate) struct BucketStripe {
    /// Direct-mapped client token-bucket slots indexed by hash bits.
    pub(crate) slots: BucketSlotArray,
}

/// 256-bit first-byte prefix prefilter mask rejecting non-matching path prefixes in O(1).
#[derive(Clone, Copy, Default)]
pub(crate) struct PrefixMask256 {
    /// Four 64-bit lanes covering all 256 byte values.
    pub(crate) bits: [u64; 4],
}

/// Precompiled segment-bounded per-prefix bandwidth override rule.
pub(crate) struct CompiledPathRule {
    /// Normalized prefix (for example `"/downloads"`).
    pub(crate) prefix: Box<str>,
    /// Sustained bandwidth rate in bytes per second.
    pub(crate) bytes_per_sec: u64,
    /// Burst allowance in bytes.
    pub(crate) burst_bytes: u64,
    /// Precomputed burst tolerance window in nanoseconds (`burst_bytes * 1e9 / bytes_per_sec`).
    pub(crate) burst_ns: u64,
    /// Optional single-request payload cap override.
    pub(crate) max_request_bytes: Option<u64>,
    /// Optional enforcement action override.
    pub(crate) action: Option<BandwidthAction>,
}

/// Stack-allocated [`fmt::Write`] cursor formatting IPv6 addresses into [`ClientKeyStackBuf`] without heap allocation.
pub(crate) struct ClientIpStackCursor<'a> {
    /// Destination uninitialized stack buffer.
    pub(crate) dst: &'a mut ClientKeyStackBuf,
    /// Number of valid bytes written into `dst`.
    pub(crate) len: usize,
}

/// Keep-alive reusable attribute slot bridging synchronous pending async actions without map removal.
pub(crate) struct PendingActionSlot {
    /// Staged pending action (`None` when idle).
    pub(crate) action: Option<PendingAsyncAction>,
}

/// Result of attempting atomic GCRA token-bucket byte consumption.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct BucketConsumeResult {
    /// Whether the bytes were accepted immediately without waiting.
    pub(crate) allowed: bool,
    /// Required pacing wait in nanoseconds (`0` when immediately allowed).
    pub(crate) wait_ns: u64,
    /// Whether a throttle slot was reserved under [`BandwidthAction::Throttle`].
    pub(crate) throttled: bool,
    /// Remaining burst allowance in bytes after this operation.
    pub(crate) remaining_bytes: u64,
    /// Suggested `Retry-After` seconds (`>= 1` when rejected, `0` otherwise).
    pub(crate) retry_after_secs: u64,
}

/// Immutable compiled state and lock-free atomic bucket tables shared inside [`BandwidthLimitEngine`].
pub(crate) struct BandwidthLimitEngineInner {
    /// Global enable toggle.
    pub(crate) enabled: bool,
    /// Default sustained bandwidth limit in bytes per second.
    pub(crate) bytes_per_sec: u64,
    /// Default burst capacity in bytes.
    pub(crate) burst_bytes: u64,
    /// Precomputed default burst tolerance window in nanoseconds.
    pub(crate) burst_ns: u64,
    /// Optional global single-request payload cap in bytes.
    pub(crate) max_request_bytes: Option<u64>,
    /// Minimum response body size metered.
    pub(crate) min_response_bytes: u64,
    /// Whether incoming request bodies are metered.
    pub(crate) meter_request_body: bool,
    /// Whether outgoing response bodies are metered.
    pub(crate) meter_response_body: bool,
    /// Default enforcement action.
    pub(crate) action: BandwidthAction,
    /// Maximum async throttle delay in nanoseconds.
    pub(crate) max_throttle_delay_ns: u64,
    /// Client bucket partitioning strategy.
    pub(crate) client_key_source: ClientKeySource,
    /// Lowercase custom header name when `client_key_source` is [`ClientKeySource::Header`].
    pub(crate) custom_header_lower: Box<str>,
    /// Whether any exact or prefix path exclusion is configured.
    pub(crate) has_exclusions: bool,
    /// 64-bit length mask prefiltering exact excluded path lengths in O(1).
    pub(crate) excluded_exact_len_mask: u64,
    /// Flat linear table of normalized exact excluded paths when count `<= EXACT_LINEAR_THRESHOLD`.
    pub(crate) excluded_exact_small: Box<[Box<str>]>,
    /// HashSet fallback for large exact excluded path lists.
    pub(crate) excluded_exact_set: HashSet<Box<str>>,
    /// 256-bit first-byte mask prefiltering prefix exclusions after the leading `/`.
    pub(crate) excluded_prefix_mask: PrefixMask256,
    /// Whether `"/"` itself is in `excluded_prefixes`.
    pub(crate) excluded_root_prefix: bool,
    /// Normalized segment-bounded excluded path prefixes sorted longest-first.
    pub(crate) excluded_prefixes: Box<[Box<str>]>,
    /// 256-bit first-byte mask prefiltering `path_rules` after the leading `/`.
    pub(crate) rule_prefix_mask: PrefixMask256,
    /// Optional index in `path_rules` matching `"/"`.
    pub(crate) root_rule_index: Option<usize>,
    /// Compiled segment-bounded path rules sorted longest-first.
    pub(crate) path_rules: Box<[CompiledPathRule]>,
    /// Lowercase targeted MIME `Content-Type` prefixes (empty = target all non-excluded types).
    pub(crate) target_content_types: Box<[Box<str>]>,
    /// Lowercase excluded MIME `Content-Type` prefixes.
    pub(crate) excluded_content_types: Box<[Box<str>]>,
    /// Audit-only flag suppressing rejection and throttle delays.
    pub(crate) monitor_only: bool,
    /// Whether to emit `X-Bandwidth-Limit` and `X-Bandwidth-Remaining`.
    pub(crate) emit_headers: bool,
    /// Whether to emit `X-Bandwidth-Action`.
    pub(crate) emit_action_header: bool,
    /// Configured rejection HTTP status code (`429`, `509`, etc.).
    pub(crate) reject_status: usize,
    /// Configured rejection `Content-Type`.
    pub(crate) reject_content_type: Box<str>,
    /// Configured rejection body payload.
    pub(crate) reject_body: Box<str>,
    /// Frozen HTTP/1.1 full rejection wire frame (`Retry-After: 1` + default limit).
    pub(crate) prebuilt_reject_wire: Box<[u8]>,
    /// Frozen HTTP/1.1 `HEAD` rejection wire frame (`Retry-After: 1` + default limit, zero body).
    pub(crate) prebuilt_reject_head_wire: Box<[u8]>,
    /// Preformatted default `bytes_per_sec` decimal header string avoiding per-response formatting.
    pub(crate) default_limit_str: Box<str>,
    /// Lock-free atomic global token bucket used when `client_key_source == ClientKeySource::Global`.
    pub(crate) global_buckets: Box<[AtomicTokenBucket]>,
    /// 32 cache-line-aligned atomic client bucket stripes (`32 * 64 = 2048` lock-free slots).
    pub(crate) client_stripes: Box<BucketStripeArray>,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry_stripes: Box<TelemetryStripeArray>,
}
