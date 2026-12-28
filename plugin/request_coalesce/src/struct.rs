use super::*;

/// Declarative configuration compiled into an immutable 64-shard [`RequestCoalesceEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct RequestCoalesceConfig {
    /// Global enable toggle; when `false`, both hooks act as zero-work pass-throughs.
    #[get(type(copy))]
    pub(crate) enabled: bool,
    /// Bitmask of HTTP methods eligible for coalescing (`METHOD_MASK_GET | METHOD_MASK_HEAD` by default).
    #[get(type(copy))]
    pub(crate) allowed_methods_mask: u8,
    /// When `true`, sorted query parameters are included in the singleflight composite key.
    #[get(type(copy))]
    pub(crate) include_query: bool,
    /// Request header names (normalized lowercase) whose values partition the singleflight key.
    pub(crate) vary_headers: Vec<String>,
    /// Optional tenant isolation header name included in the singleflight key.
    pub(crate) tenant_header: Option<String>,
    /// Maximum concurrent follower requests permitted per active singleflight key.
    #[get(type(copy))]
    pub(crate) max_waiters_per_key: usize,
    /// Action taken when concurrent followers for a key exceed `max_waiters_per_key`.
    #[get(type(copy))]
    pub(crate) overflow_policy: OverflowPolicy,
    /// Maximum total concurrent in-flight keys across all 64 shards before new keys bypass.
    #[get(type(copy))]
    pub(crate) max_inflight_keys: usize,
    /// Maximum response body byte size eligible for sharing with followers (`0` = empty bodies only).
    #[get(type(copy))]
    pub(crate) max_body_bytes: usize,
    /// Maximum milliseconds a follower waits for its leader before timing out and falling through (`0` = unbounded).
    #[get(type(copy))]
    pub(crate) wait_timeout_ms: u64,
    /// Optional micro-TTL response share window in milliseconds (`0` disables post-completion sharing).
    #[get(type(copy))]
    pub(crate) share_window_ms: u64,
    /// Exact normalized paths bypassed from coalescing.
    pub(crate) excluded_paths: Vec<String>,
    /// Segment-bounded normalized path prefixes bypassed from coalescing.
    pub(crate) excluded_prefixes: Vec<String>,
    /// When `true`, requests carrying an `Authorization` header bypass coalescing.
    #[get(type(copy))]
    pub(crate) skip_on_authorization: bool,
    /// When `true`, requests carrying a `Cookie` header bypass coalescing.
    #[get(type(copy))]
    pub(crate) skip_on_cookie: bool,
    /// When `true`, requests carrying `Cache-Control: no-cache` or `no-store` bypass coalescing.
    #[get(type(copy))]
    pub(crate) skip_on_no_cache: bool,
    /// Policy governing which leader response status codes may be shared with followers.
    #[get(type(copy))]
    pub(crate) status_policy: CoalesceStatusPolicy,
    /// When `true`, stamps `X-Coalesce-Status` and `X-Coalesce-Waiters` diagnostic headers on responses.
    #[get(type(copy))]
    pub(crate) emit_headers: bool,
    /// When `true`, evaluates eligibility and records telemetry without holding followers or rejecting traffic.
    #[get(type(copy))]
    pub(crate) monitor_only: bool,
    /// HTTP status code emitted on frozen overflow rejections (`400..=599`, default `503`).
    #[get(type(copy))]
    pub(crate) overflow_status: usize,
    /// `Content-Type` header emitted on frozen overflow rejection responses.
    pub(crate) overflow_content_type: String,
    /// Response body payload emitted on frozen overflow rejection responses.
    pub(crate) overflow_body: String,
    /// Optional `Retry-After` seconds header emitted on frozen overflow rejections.
    #[get(type(copy))]
    pub(crate) overflow_retry_after_secs: Option<u64>,
}

/// Per-request coalescing summary stashed in [`Context`] under [`REQUEST_COALESCE_ATTR`].
#[derive(Clone, Data, Debug, Default, Eq, PartialEq)]
pub struct RequestCoalesceSummary {
    /// Final coalescing policy decision for this request.
    #[get(type(copy))]
    pub(crate) decision: RequestCoalesceDecision,
    /// Canonical diagnostic status label (`leader|follower|bypass|timeout|overflow`).
    pub(crate) status_label: String,
    /// 64-bit `XxHash3_64` composite singleflight key digest (`0` when key computation was skipped).
    #[get(type(copy))]
    pub(crate) key_hash: u64,
    /// Number of follower waiters coalesced onto this leader execution (`0` for non-leaders or uncontested leaders).
    #[get(type(copy))]
    pub(crate) waiters: usize,
    /// `true` when this request received a shared response as a follower or micro-TTL hit.
    #[get(type(copy))]
    pub(crate) coalesced: bool,
    /// `true` when this request was answered from the micro-TTL response share window.
    #[get(type(copy))]
    pub(crate) shared_window: bool,
    /// `true` when evaluated in `monitor_only` dry-run mode.
    #[get(type(copy))]
    pub(crate) monitor_only: bool,
    /// `true` when rejected with an overflow wire frame under `OverflowPolicy::Reject`.
    #[get(type(copy))]
    pub(crate) blocked: bool,
    /// `true` when bypassed via manual bypass, disabled config, excluded path, method, or private headers.
    #[get(type(copy))]
    pub(crate) bypassed: bool,
}

/// Point-in-time aggregated lock-free telemetry snapshot reported by [`RequestCoalesceEngine::stats`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct RequestCoalesceStats {
    /// Total requests evaluated by [`RequestCoalesceEngine`].
    #[get(type(copy))]
    pub(crate) total_requests: u64,
    /// Total responses finalized by [`RequestCoalesceEngine`].
    #[get(type(copy))]
    pub(crate) total_responses: u64,
    /// Requests that acquired a singleflight slot as leader.
    #[get(type(copy))]
    pub(crate) leader_requests: u64,
    /// Concurrent follower requests answered from a leader's shared response.
    #[get(type(copy))]
    pub(crate) follower_coalesced: u64,
    /// Requests answered directly from the post-completion micro-TTL share window.
    #[get(type(copy))]
    pub(crate) shared_window_hits: u64,
    /// Requests bypassed because the engine was disabled.
    #[get(type(copy))]
    pub(crate) bypass_disabled: u64,
    /// Requests bypassed via manual bypass or excluded path/prefix rules.
    #[get(type(copy))]
    pub(crate) bypass_excluded: u64,
    /// Requests bypassed due to HTTP method not enabled in `allowed_methods_mask`.
    #[get(type(copy))]
    pub(crate) bypass_method: u64,
    /// Requests bypassed due to `Authorization` or `Cookie` headers.
    #[get(type(copy))]
    pub(crate) bypass_private_header: u64,
    /// Requests bypassed due to `Cache-Control: no-cache` or `no-store`.
    #[get(type(copy))]
    pub(crate) bypass_cache_control: u64,
    /// Requests bypassed because active in-flight keys reached `max_inflight_keys`.
    #[get(type(copy))]
    pub(crate) bypass_inflight_cap: u64,
    /// Excess waiters bypassed independently under `OverflowPolicy::Bypass`.
    #[get(type(copy))]
    pub(crate) waiter_overflow_bypass: u64,
    /// Excess waiters rejected with a frozen wire frame under `OverflowPolicy::Reject`.
    #[get(type(copy))]
    pub(crate) waiter_overflow_rejected: u64,
    /// Followers that timed out waiting for the leader and fell through to execute independently.
    #[get(type(copy))]
    pub(crate) follower_timeouts: u64,
    /// Leaders dropped or aborted before reaching the response hook (waking followers cleanly).
    #[get(type(copy))]
    pub(crate) leader_aborted: u64,
    /// Leader responses skipped from sharing because body length exceeded `max_body_bytes`.
    #[get(type(copy))]
    pub(crate) body_too_large_skips: u64,
    /// Leader responses skipped from sharing because status code was excluded by `status_policy`.
    #[get(type(copy))]
    pub(crate) status_ineligible_skips: u64,
    /// Eligible requests observed in `monitor_only` dry-run mode.
    #[get(type(copy))]
    pub(crate) monitor_only_observed: u64,
    /// Current live count of active in-flight singleflight keys across all 64 shards.
    #[get(type(copy))]
    pub(crate) active_inflight_keys: usize,
}

/// Thread-safe cloneable handle to a compiled 64-shard [`RequestCoalesceEngine`].
#[derive(Clone)]
pub struct RequestCoalesceEngine {
    /// Shared immutable compiled configuration, 64-shard singleflight table, and 32-stripe telemetry.
    pub(crate) inner: Arc<RequestCoalesceEngineInner>,
}

/// Process-wide lifecycle controller and per-request [`Context`] helper namespace for `hyperlane-plugin-request-coalesce`.
pub struct RequestCoalescePlugin;

/// Opt-in request middleware [`ServerHook`] registered at priority `-165`.
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-165)]
pub struct RequestCoalesceRequestHook;

/// Opt-in response middleware [`ServerHook`] registered at priority `-1`.
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-1)]
pub struct RequestCoalesceResponseHook;

/// Cache-line-aligned atomic telemetry stripe eliminating cross-core false sharing.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct RequestCoalesceTelemetryStripe {
    /// Total evaluated requests.
    pub(crate) total_requests: AtomicU64,
    /// Total finalized responses.
    pub(crate) total_responses: AtomicU64,
    /// Leader requests.
    pub(crate) leader_requests: AtomicU64,
    /// Coalesced follower requests.
    pub(crate) follower_coalesced: AtomicU64,
    /// Micro-TTL shared window hits.
    pub(crate) shared_window_hits: AtomicU64,
    /// Disabled bypass count.
    pub(crate) bypass_disabled: AtomicU64,
    /// Manual or path-excluded bypass count.
    pub(crate) bypass_excluded: AtomicU64,
    /// Disallowed method bypass count.
    pub(crate) bypass_method: AtomicU64,
    /// Authorization/Cookie bypass count.
    pub(crate) bypass_private_header: AtomicU64,
    /// Cache-Control no-cache/no-store bypass count.
    pub(crate) bypass_cache_control: AtomicU64,
    /// In-flight key cap bypass count.
    pub(crate) bypass_inflight_cap: AtomicU64,
    /// Waiter overflow bypass count.
    pub(crate) waiter_overflow_bypass: AtomicU64,
    /// Waiter overflow rejection count.
    pub(crate) waiter_overflow_rejected: AtomicU64,
    /// Follower wait timeout count.
    pub(crate) follower_timeouts: AtomicU64,
    /// Aborted/dropped leader count.
    pub(crate) leader_aborted: AtomicU64,
    /// Body-too-large skip count.
    pub(crate) body_too_large_skips: AtomicU64,
    /// Status-ineligible skip count.
    pub(crate) status_ineligible_skips: AtomicU64,
    /// Monitor-only observed count.
    pub(crate) monitor_only_observed: AtomicU64,
}

/// Immutable snapshot of a leader HTTP response shared across coalesced followers.
pub(crate) struct CoalescedResponse {
    /// HTTP status code captured from the leader response.
    pub(crate) status_code: usize,
    /// HTTP reason phrase captured from the leader response.
    pub(crate) reason_phrase: String,
    /// Response headers captured from the leader response (excluding coalescing diagnostic headers).
    pub(crate) headers: SharedHeaderPairs,
    /// Response body bytes captured from the leader response.
    pub(crate) body: Vec<u8>,
}

/// Single active in-flight singleflight slot coordinating one leader and zero or more followers.
pub(crate) struct InflightEntry {
    /// Full composite key bytes used for collision-proof verification.
    pub(crate) key_bytes: Vec<u8>,
    /// Broadcast notification waking all attached followers once `outcome` is published.
    pub(crate) notify: Notify,
    /// Published response outcome (`None` while the leader is still executing).
    pub(crate) outcome: Mutex<Option<SharedResponseOutcome>>,
    /// Number of followers currently attached to this leader slot.
    pub(crate) waiters: AtomicUsize,
}

/// Cached post-completion response retained for `share_window_ms` inside a shard.
pub(crate) struct SharedWindowEntry {
    /// Exact composite key bytes for collision-proof lookup.
    pub(crate) key_bytes: Vec<u8>,
    /// Monotonic expiry deadline for this shared entry.
    pub(crate) expires_at: Instant,
    /// Shared response snapshot served to burst arrivals before `expires_at`.
    pub(crate) response: Arc<CoalescedResponse>,
}

/// Mutable state owned by one cache-line-aligned singleflight shard.
#[derive(Default)]
pub(crate) struct SingleflightShardState {
    /// Active in-flight entries indexed by 64-bit `XxHash3_64` digest.
    pub(crate) inflight: InflightShardMap,
    /// Optional micro-TTL shared response window entries indexed by 64-bit `XxHash3_64` digest.
    pub(crate) shared_window: SharedWindowMap,
}

/// Cache-line-aligned singleflight shard isolating lock contention across 64 independent stripes.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct SingleflightShard {
    /// Per-shard mutex protecting active in-flight and micro-TTL shared entries.
    pub(crate) state: Mutex<SingleflightShardState>,
}

/// 256-bit first-byte prefilter mask skipping prefix scans in O(1) when the leading byte cannot match.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct PrefixMask256 {
    /// Four 64-bit bitmask lanes covering all 256 byte values.
    pub(crate) bits: [u64; 4],
}

/// Compiled exact excluded-path lookup table switching from linear scan to `HashSet` above 16 entries.
pub(crate) struct ExactPathTable {
    /// 64-bit length bitmask over excluded exact paths for 1-cycle rejection.
    pub(crate) len_mask: u64,
    /// 256-bit prefilter mask over byte 1 of non-root exact paths.
    pub(crate) first_byte_mask: PrefixMask256,
    /// Linear scan list used when `<= 16` exact paths are configured.
    pub(crate) flat: Vec<String>,
    /// Hash set used when `> 16` exact paths are configured.
    pub(crate) hashed: Option<HashSet<String>>,
}

/// Compiled segment-bounded prefix exclusion table guarded by a 256-bit first-byte mask.
pub(crate) struct PrefixExclusionTable {
    /// 256-bit first-byte mask for the byte immediately following the leading `/`.
    pub(crate) first_byte_mask: PrefixMask256,
    /// Normalized prefix entries sorted by descending byte length.
    pub(crate) prefixes: Vec<String>,
    /// `true` when `"/"` is configured as an excluded prefix (matching every path).
    pub(crate) matches_root: bool,
}

/// RAII leader slot guard stored in [`Context`] attributes to ensure panic/abort cleanup wakes all followers.
pub(crate) struct LeaderSlotGuard {
    /// Engine reference for shard removal, active-key decrement, and abort telemetry.
    pub(crate) engine: Arc<RequestCoalesceEngineInner>,
    /// 64-bit composite key digest identifying the shard and bucket.
    pub(crate) key_hash: u64,
    /// Active in-flight entry owned by this leader.
    pub(crate) entry: Arc<InflightEntry>,
    /// Disarmed to `true` once the response hook completes publication cleanly.
    pub(crate) completed: AtomicBool,
}

/// Per-request bridge state stored in [`Context`] under [`REQUEST_STATE_ATTR_MAP_KEY`].
pub(crate) struct RequestCoalesceState {
    /// Active leader guard when this request owns a singleflight slot.
    pub(crate) leader_guard: Option<LeaderSlotGuard>,
    /// Diagnostic `X-Coalesce-Status` token for non-leader responses when `emit_headers` is enabled.
    pub(crate) status_label: &'static str,
    /// Whether this request should stamp diagnostic response headers in the response hook.
    pub(crate) stamp_response: bool,
}

/// Keep-alive reusable attribute slot holding an optional per-request [`RequestCoalesceState`].
pub(crate) struct CoalesceStateSlot {
    /// Active per-request bridge state, or `None` after consumption by the response hook.
    pub(crate) state: Option<RequestCoalesceState>,
}

/// Keep-alive reusable attribute slot bridging an async [`RequestIngressAction`] from `try_handle_sync` to `handle`.
pub(crate) struct PendingActionSlot {
    /// Pending async action staged by `try_handle_sync`, or `None`.
    pub(crate) action: Option<RequestIngressAction>,
}

/// Immutable compiled policy, 64-shard singleflight table, and 32-stripe telemetry shared by [`RequestCoalesceEngine`].
pub(crate) struct RequestCoalesceEngineInner {
    /// Global enable toggle.
    pub(crate) enabled: bool,
    /// Allowed HTTP methods bitmask.
    pub(crate) allowed_methods_mask: u8,
    /// Whether sorted query parameters are hashed into the composite key.
    pub(crate) include_query: bool,
    /// Lowercase normalized Vary header names partitioned into the composite key.
    pub(crate) vary_headers: Vec<String>,
    /// Optional lowercase normalized tenant header name partitioned into the composite key.
    pub(crate) tenant_header: Option<String>,
    /// Maximum concurrent follower waiters per singleflight key.
    pub(crate) max_waiters_per_key: usize,
    /// Overflow action (`Bypass` or `Reject`).
    pub(crate) overflow_policy: OverflowPolicy,
    /// Maximum concurrent active in-flight keys across all 64 shards.
    pub(crate) max_inflight_keys: usize,
    /// Maximum response body byte size eligible for sharing.
    pub(crate) max_body_bytes: usize,
    /// Follower wait timeout duration (`None` when `wait_timeout_ms == 0`).
    pub(crate) wait_timeout: Option<Duration>,
    /// Micro-TTL share window duration (`None` when `share_window_ms == 0`).
    pub(crate) share_window: Option<Duration>,
    /// Compiled exact excluded-path lookup table.
    pub(crate) excluded_paths: ExactPathTable,
    /// Compiled segment-bounded prefix exclusion table.
    pub(crate) excluded_prefixes: PrefixExclusionTable,
    /// Skip coalescing when `Authorization` header is present.
    pub(crate) skip_on_authorization: bool,
    /// Skip coalescing when `Cookie` header is present.
    pub(crate) skip_on_cookie: bool,
    /// Skip coalescing when `Cache-Control` includes `no-cache` or `no-store`.
    pub(crate) skip_on_no_cache: bool,
    /// Status-code eligibility policy.
    pub(crate) status_policy: CoalesceStatusPolicy,
    /// Whether to emit `X-Coalesce-Status` and `X-Coalesce-Waiters` headers.
    pub(crate) emit_headers: bool,
    /// Dry-run monitor-only toggle.
    pub(crate) monitor_only: bool,
    /// Overflow rejection HTTP status code.
    pub(crate) overflow_status: usize,
    /// Overflow rejection `Content-Type` header value.
    pub(crate) overflow_content_type: String,
    /// Overflow rejection response body bytes.
    pub(crate) overflow_body: Vec<u8>,
    /// Optional `Retry-After` header value string for H2/H3 fallback rejections.
    pub(crate) overflow_retry_after: Option<String>,
    /// Precompiled frozen HTTP/1.1 full overflow rejection wire frame.
    pub(crate) frozen_overflow_h1_full: Vec<u8>,
    /// Precompiled frozen HTTP/1.1 `HEAD` overflow rejection wire frame.
    pub(crate) frozen_overflow_h1_head: Vec<u8>,
    /// Current live count of active in-flight singleflight keys across all 64 shards.
    pub(crate) active_inflight_keys: AtomicUsize,
    /// 64 cache-line-aligned singleflight table shards.
    pub(crate) shards: Box<SingleflightShardArray>,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry: TelemetryStripeArray,
}
