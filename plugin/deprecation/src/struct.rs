use super::*;

/// Route-scoped RFC 9745 / RFC 8594 / RFC 8288 API lifecycle deprecation and sunset rule.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct DeprecationRule {
    /// Normalized exact path or segment-bounded path prefix starting with `/`.
    pub(crate) pattern: String,
    /// Path matching mode (`Exact` or segment-bounded `Prefix`).
    #[get(type(copy))]
    pub(crate) match_kind: DeprecationPathMatch,
    /// HTTP method bitmask eligible for this rule (`METHOD_BIT_*`, default [`METHOD_MASK_ALL`]).
    #[get(type(copy))]
    pub(crate) methods: u16,
    /// Optional RFC 9745 deprecation Unix timestamp in seconds (`Deprecation: @<unix_ts>`).
    #[get(type(copy))]
    pub(crate) deprecated_at: Option<i64>,
    /// Optional RFC 8594 sunset Unix timestamp in seconds (pre-formatted as IMF-fixdate `Sunset`).
    #[get(type(copy))]
    pub(crate) sunset_at: Option<i64>,
    /// Optional documentation URI emitted as `Link: <uri>; rel="deprecation"`.
    pub(crate) deprecation_link: Option<String>,
    /// Optional sunset policy URI emitted as `Link: <uri>; rel="sunset"`.
    pub(crate) sunset_link: Option<String>,
    /// Optional replacement endpoint URI emitted as `Link: <uri>; rel="successor-version"`.
    pub(crate) replacement_path: Option<String>,
    /// When `true` and current time `>= sunset_at`, rejects requests with HTTP `410 Gone`.
    #[get(type(copy))]
    pub(crate) enforce_sunset: bool,
}

/// Declarative configuration compiled into an immutable [`DeprecationEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct DeprecationConfig {
    /// Ordered lifecycle governance rules compiled into exact and longest-prefix match tables.
    pub(crate) rules: Vec<DeprecationRule>,
    /// When `true` (default), appends governance links onto existing `Link` response headers using a 512-byte stack merge buffer.
    #[get(type(copy))]
    pub(crate) preserve_existing_link: bool,
    /// When `true`, skips overwriting `Deprecation` or `Sunset` headers already present on the response.
    #[get(type(copy))]
    pub(crate) skip_if_present: bool,
    /// `Content-Type` header emitted on `410 Gone` sunset enforcement responses.
    pub(crate) gone_content_type: String,
    /// Response body emitted on `410 Gone` sunset enforcement responses.
    pub(crate) gone_body: String,
    /// Optional deterministic Unix timestamp override in seconds (uses monotonic wall clock when `None`).
    #[get(type(copy))]
    pub(crate) clock_override: Option<i64>,
}

/// Lifecycle governance metadata exposed to downstream handlers via [`DeprecationPlugin::get_match`].
#[derive(Clone, Debug, Default, Eq, Getter, PartialEq)]
pub struct DeprecationMatch {
    /// Matched RFC 9745 deprecation Unix timestamp, if configured.
    #[get(type(copy))]
    pub(crate) deprecated_at: Option<i64>,
    /// Matched RFC 8594 sunset Unix timestamp, if configured.
    #[get(type(copy))]
    pub(crate) sunset_at: Option<i64>,
    /// Pre-formatted `Deprecation: @<unix_ts>` header value, if configured.
    pub(crate) deprecation_header: Option<String>,
    /// Pre-formatted IMF-fixdate `Sunset` header value, if configured.
    pub(crate) sunset_header: Option<String>,
    /// Pre-formatted RFC 8288 `Link` header value, if configured.
    pub(crate) link_header: Option<String>,
    /// Replacement successor endpoint URI, if configured.
    pub(crate) replacement_path: Option<String>,
    /// Whether the current timestamp has reached or passed `sunset_at`.
    #[get(type(copy))]
    pub(crate) is_sunset: bool,
    /// Whether `410 Gone` enforcement is enabled for this rule.
    #[get(type(copy))]
    pub(crate) enforce_sunset: bool,
}

/// Aggregated point-in-time telemetry snapshot summed across all 32 cache-line-aligned atomic stripes.
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct DeprecationMetricsSnapshot {
    /// Total requests evaluated by [`DeprecationEngine`].
    #[get(type(copy))]
    pub(crate) requests_evaluated: u64,
    /// Total requests matching a compiled deprecation or sunset rule.
    #[get(type(copy))]
    pub(crate) rules_matched: u64,
    /// Total responses enriched with an RFC 9745 `Deprecation` header.
    #[get(type(copy))]
    pub(crate) deprecation_injected: u64,
    /// Total responses enriched with an RFC 8594 `Sunset` header.
    #[get(type(copy))]
    pub(crate) sunset_injected: u64,
    /// Total responses enriched with an RFC 8288 `Link` header.
    #[get(type(copy))]
    pub(crate) links_injected: u64,
    /// Total requests rejected with HTTP `410 Gone` due to enforced past-sunset rules.
    #[get(type(copy))]
    pub(crate) sunset_enforced_410: u64,
    /// Total responses carrying dynamically marked deprecation or sunset metadata.
    #[get(type(copy))]
    pub(crate) dynamic_marked: u64,
    /// Total header injections skipped because `skip_if_present` was enabled and the header existed.
    #[get(type(copy))]
    pub(crate) skipped_present: u64,
}

/// Thread-safe cloneable handle to a compiled RFC 9745/8594/8288 lifecycle governance engine.
#[derive(Clone)]
pub struct DeprecationEngine {
    /// Shared immutable compiled rule tables, frozen wire frames, and striped telemetry.
    pub(crate) inner: Arc<DeprecationEngineInner>,
}

/// Process-wide lifecycle controller and per-request [`Context`] helper namespace for `hyperlane-plugin-deprecation`.
pub struct DeprecationPlugin;

/// Opt-in request middleware [`ServerHook`] registered at priority `-127`.
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-127)]
pub struct DeprecationRequestHook;

/// Opt-in response middleware [`ServerHook`] registered at priority `-37`.
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-37)]
pub struct DeprecationResponseHook;

/// Process-wide monotonic anchor translating `Instant::elapsed` into Unix epoch seconds.
pub(crate) struct DeprecationClockAnchor {
    /// Monotonic baseline instant captured once.
    pub(crate) instant: Instant,
    /// Signed Unix timestamp in seconds corresponding to `instant`.
    pub(crate) unix_secs: i64,
}

/// Dynamic per-request deprecation/sunset overrides stored inside [`Context`] attributes.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct DynamicDeprecationState {
    /// Optional dynamically formatted `Deprecation: @<unix_ts>` value.
    pub(crate) deprecation_header: Option<String>,
    /// Optional dynamically formatted IMF-fixdate `Sunset` value.
    pub(crate) sunset_header: Option<String>,
    /// Optional dynamically formatted `Link` header value.
    pub(crate) link_header: Option<String>,
}

/// Lightweight matched rule reference stashed inside [`Context`] without allocating strings.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct MatchedRuleSlot {
    /// Index into `DeprecationEngineInner::rules`.
    pub(crate) rule_idx: usize,
    /// Whether the rule had reached its sunset timestamp at request evaluation time.
    pub(crate) is_sunset: bool,
}

/// Lightweight marker stashed in [`Context`] when `try_handle_sync` defers `410 Gone` emission to `handle`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct PendingGoneSlot {
    /// Index into `DeprecationEngineInner::rules`.
    pub(crate) rule_idx: usize,
}

/// Cache-line-aligned atomic telemetry stripe eliminating cross-core false sharing.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct DeprecationTelemetryStripe {
    /// Total evaluated requests.
    pub(crate) requests_evaluated: AtomicU64,
    /// Total matched requests.
    pub(crate) rules_matched: AtomicU64,
    /// Total responses receiving `Deprecation`.
    pub(crate) deprecation_injected: AtomicU64,
    /// Total responses receiving `Sunset`.
    pub(crate) sunset_injected: AtomicU64,
    /// Total responses receiving `Link`.
    pub(crate) links_injected: AtomicU64,
    /// Total `410 Gone` enforced rejections.
    pub(crate) sunset_enforced_410: AtomicU64,
    /// Total responses carrying dynamic per-request markings.
    pub(crate) dynamic_marked: AtomicU64,
    /// Total header injections skipped due to `skip_if_present`.
    pub(crate) skipped_present: AtomicU64,
}

/// Precompiled immutable deprecation rule with frozen header values and prebuilt `410 Gone` wire frames.
pub(crate) struct CompiledDeprecationRule {
    /// HTTP method bitmask eligible for this rule.
    pub(crate) methods: u16,
    /// Optional RFC 9745 deprecation Unix timestamp.
    pub(crate) deprecated_at: Option<i64>,
    /// Optional RFC 8594 sunset Unix timestamp.
    pub(crate) sunset_at: Option<i64>,
    /// Pre-formatted RFC 9745 `Deprecation` header value (`@<unix_ts>`).
    pub(crate) deprecation_header: Option<Box<str>>,
    /// Pre-formatted RFC 8594 IMF-fixdate `Sunset` header value.
    pub(crate) sunset_header: Option<Box<str>>,
    /// Pre-formatted RFC 8288 `Link` header value combining deprecation, sunset, and successor links.
    pub(crate) link_header: Option<Box<str>>,
    /// Replacement successor endpoint URI, if configured.
    pub(crate) replacement_path: Option<Box<str>>,
    /// Whether past-sunset requests are terminated with `410 Gone`.
    pub(crate) enforce_sunset: bool,
    /// Frozen HTTP/1.1 `410 Gone` response bytes including body (`GET`/`POST`/etc.).
    pub(crate) wire_410_full: Arc<[u8]>,
    /// Frozen HTTP/1.1 `410 Gone` header-only response bytes (`HEAD`).
    pub(crate) wire_410_head: Arc<[u8]>,
    /// Pre-allocated `Context` attribute payload for active (not-yet-sunset) rule matches.
    pub(crate) slot_active: ArcAnySendSync,
    /// Pre-allocated `Context` attribute payload for past-sunset rule matches.
    pub(crate) slot_sunset: ArcAnySendSync,
    /// Pre-allocated `Context` attribute payload deferring `410 Gone` emission to async `handle`.
    pub(crate) slot_pending_gone: ArcAnySendSync,
}

/// Precompiled segment-bounded prefix bucket ordered longest-prefix first.
pub(crate) struct CompiledPrefixBucket {
    /// Normalized prefix string without trailing slash (except `"/"`).
    pub(crate) prefix: Box<str>,
    /// Rule indices registered for this exact prefix string.
    pub(crate) rule_indices: Box<[usize]>,
}

/// Shared immutable compiled state backing [`DeprecationEngine`].
pub(crate) struct DeprecationEngineInner {
    /// Compiled lifecycle rules indexed by exact and prefix tables.
    pub(crate) rules: Box<[CompiledDeprecationRule]>,
    /// Union of `methods` bitmasks across all compiled rules for O(1) method bypass.
    pub(crate) any_methods_mask: u16,
    /// Linear small-set exact-path buckets (`<= EXACT_LINEAR_THRESHOLD`) avoiding hash probing.
    pub(crate) exact_small: ExactSmallBuckets,
    /// `O(1)` exact-path lookup mapping normalized path -> slice of rule indices.
    pub(crate) exact_map: HashMapXxHash3_64<Box<str>, Box<[usize]>>,
    /// Optional exact-path rule indices for `"/"`.
    pub(crate) exact_root_indices: Option<Box<[usize]>>,
    /// 256-bit 2-byte mixed prefilter mask for non-root exact rules.
    pub(crate) exact_mask: [u64; 4],
    /// Minimum normalized length across non-root exact rules.
    pub(crate) exact_min_len: usize,
    /// 64-bit length mask for non-root exact rules (`len < 64`).
    pub(crate) exact_len_mask: u64,
    /// Whether any non-root exact rule has length `>= 64`.
    pub(crate) exact_has_long: bool,
    /// Segment-bounded prefix buckets sorted longest-prefix first.
    pub(crate) prefix_buckets: Box<[CompiledPrefixBucket]>,
    /// 256-bit second-byte prefilter mask for `prefix_buckets` (`prefix[1]` after leading `'/'`).
    pub(crate) prefix_mask: [u64; 4],
    /// Minimum normalized length across non-root `prefix_buckets`.
    pub(crate) prefix_min_len: usize,
    /// Whether `prefix_buckets` contains a root `"/"` bucket.
    pub(crate) prefix_has_root: bool,
    /// Fast flag skipping exact map lookup when no exact rules exist.
    pub(crate) has_exact: bool,
    /// Fast flag skipping prefix scan when no prefix rules exist.
    pub(crate) has_prefixes: bool,
    /// Whether existing `Link` headers are preserved and merged on the stack.
    pub(crate) preserve_existing_link: bool,
    /// Whether existing `Deprecation` or `Sunset` headers skip overwriting.
    pub(crate) skip_if_present: bool,
    /// Frozen `Content-Type` header value for HTTP/2 and HTTP/3 `410 Gone` fallback responses.
    pub(crate) gone_content_type: Box<str>,
    /// Frozen response body bytes for HTTP/2 and HTTP/3 `410 Gone` fallback responses.
    pub(crate) gone_body: Box<[u8]>,
    /// Optional deterministic Unix timestamp override in seconds.
    pub(crate) clock_override: Option<i64>,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry: Box<[DeprecationTelemetryStripe; TELEMETRY_STRIPES]>,
}
