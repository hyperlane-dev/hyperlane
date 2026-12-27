use super::*;

/// Declarative configuration compiled into an immutable 64-shard [`SseBackpressureEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct SseBackpressureConfig {
    /// Global enable toggle; when `false`, both hooks act as zero-work pass-throughs.
    #[get(type(copy))]
    pub(crate) enabled: bool,
    /// Partition key strategy governing per-client / per-tenant / per-topic stream caps.
    #[get(type(copy))]
    pub(crate) partition_key: SsePartitionKey,
    /// Lowercase request header name used when `partition_key` includes tenant isolation.
    pub(crate) tenant_header: String,
    /// Trusted proxy CIDRs (`IPv4/prefix` or `IPv6/prefix`) authorized to supply `X-Forwarded-For` / `Forwarded`.
    pub(crate) trusted_proxy_cidrs: Vec<String>,
    /// Maximum concurrent active SSE streams allowed across the entire server.
    #[get(type(copy))]
    pub(crate) max_global_streams: usize,
    /// Maximum concurrent active SSE streams allowed per partition key.
    #[get(type(copy))]
    pub(crate) max_streams_per_key: usize,
    /// Default bounded event queue capacity for [`SseBackpressureQueue`] consumers created from this engine.
    #[get(type(copy))]
    pub(crate) queue_capacity: usize,
    /// Queue fill percentage (`1..=100`) triggering [`WatermarkState::High`].
    #[get(type(copy))]
    pub(crate) high_watermark_pct: u8,
    /// Queue fill percentage (`0..high_watermark_pct`) recovering to [`WatermarkState::Normal`].
    #[get(type(copy))]
    pub(crate) low_watermark_pct: u8,
    /// Overflow policy enforced when a slow consumer queue reaches `queue_capacity`.
    #[get(type(copy))]
    pub(crate) backpressure_policy: BackpressurePolicy,
    /// Maximum consecutive dropped events before a slow consumer is marked disconnected (`0` = unlimited unless `DisconnectSlow`).
    #[get(type(copy))]
    pub(crate) max_consecutive_drops: usize,
    /// When `true`, only requests carrying `Accept: text/event-stream` (or matching `include_paths` when `force_include_paths_sse` is `true`) are governed.
    #[get(type(copy))]
    pub(crate) require_accept_event_stream: bool,
    /// Optional include path rules (exact or trailing `*` prefix; empty governs all SSE paths).
    pub(crate) include_paths: Vec<String>,
    /// Excluded path rules (exact or trailing `*` prefix) bypassed from SSE admission control.
    pub(crate) exclude_paths: Vec<String>,
    /// Maximum allowed byte length of incoming `Last-Event-ID` headers (`0` disables length cap).
    #[get(type(copy))]
    pub(crate) max_last_event_id_bytes: usize,
    /// Maximum numeric replay gap allowed when validating `Last-Event-ID` against a latest event cursor (`0` = unclamped).
    #[get(type(copy))]
    pub(crate) max_replay_window: u64,
    /// When `true`, invalid `Last-Event-ID` headers are rejected with frozen `400 Bad Request`.
    #[get(type(copy))]
    pub(crate) strict_last_event_id: bool,
    /// Heartbeat keep-alive comment interval in milliseconds (`0` disables heartbeat metadata).
    #[get(type(copy))]
    pub(crate) heartbeat_interval_ms: u64,
    /// Heartbeat comment text formatted as `: <comment>\n\n`.
    pub(crate) heartbeat_comment: String,
    /// Client reconnect `retry:` directive in milliseconds (`0` disables retry directive).
    #[get(type(copy))]
    pub(crate) retry_directive_ms: u64,
    /// When `true`, stamps `X-Accel-Buffering: no` and `Cache-Control: no-cache, no-transform` on SSE responses.
    #[get(type(copy))]
    pub(crate) stamp_anti_buffering_headers: bool,
    /// When `true`, stamps diagnostic `X-SSE-*` headers on SSE responses.
    #[get(type(copy))]
    pub(crate) emit_diagnostic_headers: bool,
    /// When `true`, evaluates admission and records telemetry without rejecting traffic.
    #[get(type(copy))]
    pub(crate) monitor_only: bool,
    /// `Retry-After` delay in seconds emitted on `429`/`503` SSE rejections.
    #[get(type(copy))]
    pub(crate) retry_after_secs: u64,
    /// `Content-Type` header emitted on frozen rejection wire frames.
    pub(crate) reject_content_type: String,
    /// Response body emitted on per-key cap (`429`) rejections.
    pub(crate) per_key_reject_body: String,
    /// Response body emitted on global cap (`503`) rejections.
    pub(crate) global_reject_body: String,
    /// Response body emitted on invalid `Last-Event-ID` (`400`) rejections.
    pub(crate) invalid_resume_body: String,
}

/// Per-request SSE admission summary stored in [`Context`] under [`ATTR_SSE_BACKPRESSURE_SUMMARY`].
#[derive(Clone, Data, Debug, Default, Eq, PartialEq)]
pub struct SseBackpressureSummary {
    /// Final admission decision for this request.
    #[get(type(copy))]
    pub(crate) decision: SseAdmissionDecision,
    /// Resume validation outcome for any `Last-Event-ID` header.
    #[get(type(copy))]
    pub(crate) resume_decision: ResumeDecision,
    /// Resolved partition key string (empty when bypassed before keying).
    pub(crate) partition_key: String,
    /// 64-bit `XxHash3_64` partition digest (`0` when bypassed).
    #[get(type(copy))]
    pub(crate) key_hash: u64,
    /// Active concurrent SSE streams observed for this partition key after admission.
    #[get(type(copy))]
    pub(crate) active_key_streams: usize,
    /// Active concurrent SSE streams observed globally after admission.
    #[get(type(copy))]
    pub(crate) active_global_streams: usize,
    /// Sanitized `Last-Event-ID` value when present and valid.
    pub(crate) last_event_id: Option<String>,
    /// `true` when evaluated in `monitor_only` dry-run mode.
    #[get(type(copy))]
    pub(crate) monitor_only: bool,
    /// `true` when rejected with a frozen wire frame (`429`, `503`, or `400`).
    #[get(type(copy))]
    pub(crate) blocked: bool,
}

/// Single queued SSE event frame stored inside [`SseBackpressureQueue`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct SseQueuedEvent {
    /// Optional coalescing key used by [`BackpressurePolicy::CoalesceLatest`].
    pub(crate) coalesce_key: Option<String>,
    /// Encoded SSE event payload bytes.
    pub(crate) payload: Vec<u8>,
}

/// Bounded ring-buffer backpressure queue with high/low watermark hysteresis and slow-consumer tracking.
#[derive(Debug)]
pub struct SseBackpressureQueue {
    /// Bounded FIFO ring storage of queued SSE events.
    pub(crate) ring: VecDeque<SseQueuedEvent>,
    /// Maximum number of queued events permitted (`>= 1`).
    pub(crate) capacity: usize,
    /// Computed high-watermark threshold in event count (`1..=capacity`).
    pub(crate) high_watermark_count: usize,
    /// Computed low-watermark recovery threshold in event count (`0..high_watermark_count`).
    pub(crate) low_watermark_count: usize,
    /// Overflow policy enforced when `ring.len() == capacity`.
    pub(crate) policy: BackpressurePolicy,
    /// Maximum consecutive drop events before flagging slow disconnect (`0` = disabled).
    pub(crate) max_consecutive_drops: usize,
    /// Current watermark hysteresis state.
    pub(crate) watermark_state: WatermarkState,
    /// Consecutive drops observed without a clean enqueue or dequeue.
    pub(crate) consecutive_drops: usize,
    /// Total dropped or coalesced events on this consumer queue.
    pub(crate) total_dropped: u64,
    /// `true` once the consumer has been flagged for slow disconnect.
    pub(crate) disconnected: bool,
    /// Optional shared engine reference for lock-free 32-stripe telemetry updates.
    pub(crate) engine: Option<Arc<SseBackpressureEngineInner>>,
}

/// Point-in-time aggregated telemetry snapshot reported by [`SseBackpressureEngine::stats`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct SseBackpressureStatsSnapshot {
    /// Total requests inspected by the engine.
    #[get(type(copy))]
    pub(crate) total_requests: u64,
    /// Requests bypassed because they did not negotiate `Accept: text/event-stream`.
    #[get(type(copy))]
    pub(crate) non_sse_bypassed: u64,
    /// Requests bypassed because the engine was disabled or path rules excluded them.
    #[get(type(copy))]
    pub(crate) path_bypassed: u64,
    /// SSE streams admitted within per-key and global caps.
    #[get(type(copy))]
    pub(crate) admitted_streams: u64,
    /// SSE streams rejected (`429`) due to `max_streams_per_key`.
    #[get(type(copy))]
    pub(crate) rejected_per_key: u64,
    /// SSE streams rejected (`503`) due to `max_global_streams`.
    #[get(type(copy))]
    pub(crate) rejected_global: u64,
    /// SSE streams rejected (`400`) due to invalid `Last-Event-ID`.
    #[get(type(copy))]
    pub(crate) rejected_invalid_resume: u64,
    /// Over-cap or invalid-resume SSE requests observed in `monitor_only` mode.
    #[get(type(copy))]
    pub(crate) monitor_only_observed: u64,
    /// Valid `Last-Event-ID` headers accepted within replay window.
    #[get(type(copy))]
    pub(crate) resume_accepted: u64,
    /// Numeric `Last-Event-ID` headers clamped to `max_replay_window`.
    #[get(type(copy))]
    pub(crate) resume_clamped: u64,
    /// SSE responses stamped with anti-buffering or diagnostic headers.
    #[get(type(copy))]
    pub(crate) responses_stamped: u64,
    /// Total events enqueued into [`SseBackpressureQueue`] instances attached to this engine.
    #[get(type(copy))]
    pub(crate) events_enqueued: u64,
    /// Total events dropped via `DropOldest`.
    #[get(type(copy))]
    pub(crate) events_dropped_oldest: u64,
    /// Total events dropped via `DropNewest`.
    #[get(type(copy))]
    pub(crate) events_dropped_newest: u64,
    /// Total events replaced in place via `CoalesceLatest`.
    #[get(type(copy))]
    pub(crate) events_coalesced: u64,
    /// Total slow consumers flagged for disconnect.
    #[get(type(copy))]
    pub(crate) slow_consumers_disconnected: u64,
    /// Total transitions into [`WatermarkState::High`].
    #[get(type(copy))]
    pub(crate) high_watermark_events: u64,
    /// Current live active SSE streams across all 64 shards.
    #[get(type(copy))]
    pub(crate) active_global_streams: usize,
}

/// Leak-proof RAII SSE stream admission permit decrementing per-key and global caps on drop or release.
#[derive(Clone)]
pub struct SseStreamPermit {
    /// Shared single-release permit interior.
    pub(crate) inner: Arc<SseStreamPermitInner>,
}

/// Thread-safe cloneable handle to a compiled 64-shard [`SseBackpressureEngine`].
#[derive(Clone)]
pub struct SseBackpressureEngine {
    /// Shared immutable compiled policy, 64-shard table, and 32-stripe telemetry.
    pub(crate) inner: Arc<SseBackpressureEngineInner>,
}

/// Process-wide lifecycle controller and [`Context`] helper namespace for `hyperlane-plugin-sse-backpressure`.
pub struct SseBackpressurePlugin;

/// Opt-in request middleware [`ServerHook`] registered at priority `-173`.
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-173)]
pub struct SseBackpressureRequestHook;

/// Opt-in response middleware [`ServerHook`] registered at priority `-81`.
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-81)]
pub struct SseBackpressureResponseHook;

/// Shared single-release interior backing [`SseStreamPermit`].
pub(crate) struct SseStreamPermitInner {
    /// Owning engine reference.
    pub(crate) engine: Arc<SseBackpressureEngineInner>,
    /// 64-bit `XxHash3_64` partition key hash.
    pub(crate) key_hash: u64,
    /// Exact partition key bytes for collision-proof shard decrement.
    pub(crate) key_bytes: Vec<u8>,
    /// Single-release guard ensuring exactly-once decrement.
    pub(crate) released: AtomicBool,
}

/// Cache-line-aligned atomic telemetry stripe eliminating cross-core false sharing.
#[repr(align(128))]
#[derive(Debug, Default)]
pub(crate) struct SseBackpressureTelemetryStripe {
    /// Total evaluated requests.
    pub(crate) total_requests: AtomicU64,
    /// Non-SSE requests bypassed.
    pub(crate) non_sse_bypassed: AtomicU64,
    /// Disabled or path-excluded requests bypassed.
    pub(crate) path_bypassed: AtomicU64,
    /// Admitted SSE streams.
    pub(crate) admitted_streams: AtomicU64,
    /// Per-key cap rejections (`429`).
    pub(crate) rejected_per_key: AtomicU64,
    /// Global cap rejections (`503`).
    pub(crate) rejected_global: AtomicU64,
    /// Invalid `Last-Event-ID` rejections (`400`).
    pub(crate) rejected_invalid_resume: AtomicU64,
    /// Monitor-only observed rejections.
    pub(crate) monitor_only_observed: AtomicU64,
    /// Valid `Last-Event-ID` resumes.
    pub(crate) resume_accepted: AtomicU64,
    /// Clamped numeric `Last-Event-ID` resumes.
    pub(crate) resume_clamped: AtomicU64,
    /// Stamped SSE responses.
    pub(crate) responses_stamped: AtomicU64,
    /// Enqueued queue events.
    pub(crate) events_enqueued: AtomicU64,
    /// `DropOldest` overflow count.
    pub(crate) events_dropped_oldest: AtomicU64,
    /// `DropNewest` overflow count.
    pub(crate) events_dropped_newest: AtomicU64,
    /// `CoalesceLatest` overflow count.
    pub(crate) events_coalesced: AtomicU64,
    /// Slow-consumer disconnect count.
    pub(crate) slow_consumers_disconnected: AtomicU64,
    /// High-watermark entry count.
    pub(crate) high_watermark_events: AtomicU64,
}

/// Cache-line-aligned shard protecting per-key active SSE stream counts.
#[repr(align(128))]
#[derive(Debug, Default)]
pub(crate) struct StreamPartitionShard {
    /// Per-shard active count buckets indexed by `XxHash3_64` digest.
    pub(crate) counts: Mutex<ShardCountMap>,
}

/// 256-bit mixed prefilter mask over path rules.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct PrefixMask256 {
    /// Four 64-bit lanes covering 256 mixed byte buckets.
    pub(crate) bits: [u64; 4],
}

/// Compiled exact and segment-bounded prefix path scope with 256-bit prefilter masks.
#[derive(Debug)]
pub(crate) struct CompiledPathScope {
    /// `true` when at least one exact or prefix rule is configured.
    pub(crate) has_rules: bool,
    /// Small linear exact path table (`<= EXACT_PATH_LINEAR_LIMIT`).
    pub(crate) exact_small: Box<[Box<str>]>,
    /// Hash set for larger exact path lists.
    pub(crate) exact_set: Option<HashSet<String>>,
    /// 256-bit prefilter mask over non-root exact paths.
    pub(crate) exact_mask: PrefixMask256,
    /// Minimum non-root exact path byte length.
    pub(crate) exact_min_len: usize,
    /// Maximum exact path byte length.
    pub(crate) exact_max_len: usize,
    /// `true` when exact `"/"` is included.
    pub(crate) has_root_exact: bool,
    /// Segment-bounded non-root prefix entries sorted longest-first.
    pub(crate) prefixes: Box<[Box<str>]>,
    /// 256-bit prefilter mask over non-root prefixes.
    pub(crate) prefix_mask: PrefixMask256,
    /// Minimum non-root prefix byte length.
    pub(crate) prefix_min_len: usize,
    /// `true` when catch-all prefix `"/"` is configured.
    pub(crate) has_root_prefix: bool,
}

/// Compiled DIR-16 IPv4 lookup table and merged binary-search IPv6 CIDR matcher for trusted proxies.
#[derive(Debug)]
pub(crate) struct CompiledProxyCidrs {
    /// `true` when at least one trusted proxy CIDR is configured.
    pub(crate) has_rules: bool,
    /// DIR-16 `/16` IPv4 table (`0` = none, `1` = full `/16` match, `>= 2` = index into `v4_sub_ranges` + 2).
    pub(crate) v4_dir16: Box<[u16]>,
    /// Fine-grained `/17..=/32` IPv4 `(start, end)` inclusive ranges grouped per `/16` bucket.
    pub(crate) v4_sub_ranges: Ipv4SubRangesTable,
    /// Sorted merged non-overlapping IPv6 `(start, end)` inclusive ranges.
    pub(crate) v6_ranges: Box<[Ipv6CidrRange]>,
}

/// Keep-alive reusable handoff state stored between [`SseBackpressureRequestHook`] and [`SseBackpressureResponseHook`].
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct SseBackpressureReqState {
    /// `true` when the request hook admitted or observed an SSE request needing response stamping.
    pub(crate) stamp_response: bool,
    /// Active per-key stream count observed at admission for diagnostic header stamping.
    pub(crate) active_key_streams: usize,
    /// Pending async wire rejection kind staged by `try_handle_sync`.
    pub(crate) pending_reject: PendingRejectionKind,
}

/// Immutable compiled policy, 64-shard stream table, frozen wire frames, and 32-stripe telemetry.
#[derive(Debug)]
pub(crate) struct SseBackpressureEngineInner {
    /// Global enable flag.
    pub(crate) enabled: bool,
    /// Partition key mode.
    pub(crate) partition_key: SsePartitionKey,
    /// Lowercase normalized tenant header name.
    pub(crate) tenant_header: Box<str>,
    /// Compiled DIR-16 IPv4 + binary-search IPv6 trusted proxy matcher.
    pub(crate) trusted_proxies: CompiledProxyCidrs,
    /// Global concurrent SSE stream cap.
    pub(crate) max_global_streams: usize,
    /// Per-key concurrent SSE stream cap.
    pub(crate) max_streams_per_key: usize,
    /// Default bounded consumer queue capacity.
    pub(crate) queue_capacity: usize,
    /// Computed high-watermark event threshold (`1..=queue_capacity`).
    pub(crate) high_watermark_count: usize,
    /// Computed low-watermark event threshold (`0..high_watermark_count`).
    pub(crate) low_watermark_count: usize,
    /// Active overflow backpressure policy.
    pub(crate) backpressure_policy: BackpressurePolicy,
    /// Max consecutive drop threshold before slow disconnect.
    pub(crate) max_consecutive_drops: usize,
    /// Require `Accept: text/event-stream` header before governing a request.
    pub(crate) require_accept_event_stream: bool,
    /// Optional include path scope.
    pub(crate) include_scope: CompiledPathScope,
    /// Optional exclude path scope.
    pub(crate) exclude_scope: CompiledPathScope,
    /// Maximum `Last-Event-ID` header length in bytes.
    pub(crate) max_last_event_id_bytes: usize,
    /// Maximum numeric `Last-Event-ID` replay window gap.
    pub(crate) max_replay_window: u64,
    /// Strictly reject invalid `Last-Event-ID` with `400 Bad Request`.
    pub(crate) strict_last_event_id: bool,
    /// Heartbeat interval in milliseconds.
    pub(crate) heartbeat_interval_ms: u64,
    /// Preformatted decimal string for `X-SSE-Heartbeat-Ms`.
    pub(crate) heartbeat_ms_header: Box<str>,
    /// Pre-encoded SSE heartbeat comment wire frame (`: <comment>\n\n`).
    pub(crate) heartbeat_frame: Box<[u8]>,
    /// Client reconnect `retry:` interval in milliseconds.
    pub(crate) retry_directive_ms: u64,
    /// Preformatted decimal string for `X-SSE-Retry-Ms`.
    pub(crate) retry_ms_header: Box<str>,
    /// Pre-encoded SSE `retry: <ms>\n\n` directive wire frame (empty when `retry_directive_ms == 0`).
    pub(crate) retry_directive_frame: Box<[u8]>,
    /// Stamp `X-Accel-Buffering: no` and `Cache-Control: no-cache, no-transform` on SSE responses.
    pub(crate) stamp_anti_buffering_headers: bool,
    /// Stamp diagnostic `X-SSE-*` response headers.
    pub(crate) emit_diagnostic_headers: bool,
    /// Monitor-only audit mode flag.
    pub(crate) monitor_only: bool,
    /// Preformatted `Retry-After` header string for H2/H3 fallback rejections.
    pub(crate) retry_after_header: Box<str>,
    /// Validated rejection `Content-Type` header value.
    pub(crate) reject_content_type: Box<str>,
    /// Per-key rejection (`429`) body bytes.
    pub(crate) per_key_reject_body: Box<[u8]>,
    /// Global rejection (`503`) body bytes.
    pub(crate) global_reject_body: Box<[u8]>,
    /// Invalid resume (`400`) body bytes.
    pub(crate) invalid_resume_body: Box<[u8]>,
    /// Precompiled frozen HTTP/1.1 full `429` wire frame.
    pub(crate) frozen_429_h1_full: Box<[u8]>,
    /// Precompiled frozen HTTP/1.1 `HEAD` `429` wire frame.
    pub(crate) frozen_429_h1_head: Box<[u8]>,
    /// Precompiled frozen HTTP/1.1 full `503` wire frame.
    pub(crate) frozen_503_h1_full: Box<[u8]>,
    /// Precompiled frozen HTTP/1.1 `HEAD` `503` wire frame.
    pub(crate) frozen_503_h1_head: Box<[u8]>,
    /// Precompiled frozen HTTP/1.1 full `400` wire frame.
    pub(crate) frozen_400_h1_full: Box<[u8]>,
    /// Precompiled frozen HTTP/1.1 `HEAD` `400` wire frame.
    pub(crate) frozen_400_h1_head: Box<[u8]>,
    /// Live active global SSE stream count across all 64 shards.
    pub(crate) active_global_streams: AtomicUsize,
    /// 64 cache-line-aligned stream partition shards.
    pub(crate) shards: Box<StreamShardArray>,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry: Box<TelemetryStripeArray>,
}
