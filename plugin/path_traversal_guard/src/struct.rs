use super::*;

/// Declarative OWASP path traversal, directory escape, and URL smuggling guard policy.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct PathTraversalGuardPolicy {
    /// Master enable switch; when `false`, requests bypass inspection transparently.
    #[get(type(copy))]
    pub(crate) enabled: bool,
    /// When `true`, logs telemetry and records `Monitored` decisions without blocking requests.
    #[get(type(copy))]
    pub(crate) monitor_only: bool,
    /// HTTP status emitted when blocking a request (`400 Bad Request` or `403 Forbidden`).
    #[get(type(copy))]
    pub(crate) reject_status: PathTraversalRejectStatus,
    /// Bitmask of HTTP methods inspected by this policy (defaults to [`METHOD_MASK_ALL`]).
    #[get(type(copy))]
    pub(crate) enforced_methods: u16,
    /// When `true`, blocks single- and double-percent-encoded dot-segments (`%2e%2e`, `%252e%252e`, `..%2f`).
    #[get(type(copy))]
    pub(crate) block_encoded_traversal: bool,
    /// When `true`, blocks literal and encoded backslashes (`\`, `%5c`, `%255c`).
    #[get(type(copy))]
    pub(crate) block_backslash: bool,
    /// When `true`, blocks overlong UTF-8 encodings (`%c0%af`, `%c0%ae`, `%e0%80%af`, `%f0%80%80%af`).
    #[get(type(copy))]
    pub(crate) block_overlong_utf8: bool,
    /// When `true`, blocks raw and percent-encoded NUL bytes and ASCII control characters (`< 0x20`, `0x7F`).
    #[get(type(copy))]
    pub(crate) block_null_and_control: bool,
    /// When `true`, blocks semicolon matrix-parameter / Tomcat-Spring path parameters (`;`, `..;/`).
    #[get(type(copy))]
    pub(crate) block_semicolon_segments: bool,
    /// When `true`, blocks consecutive slashes (`//`) used in path-normalization bypasses.
    #[get(type(copy))]
    pub(crate) block_double_slashes: bool,
    /// Maximum number of non-empty path segments permitted (`1..=MAX_CONFIGURABLE_SEGMENT_DEPTH`).
    #[get(type(copy))]
    pub(crate) max_segment_depth: usize,
    /// When `true`, emits the diagnostic `X-Path-Guard` response header (`allow`/`monitor`/`block`/`bypass`).
    #[get(type(copy))]
    pub(crate) emit_guard_header: bool,
}

/// Path-scoped override mapping an exact path or segment-bounded prefix to a [`PathTraversalGuardPolicy`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct PathTraversalPathRule {
    /// Normalized path or segment-bounded prefix starting with `/`.
    pub(crate) pattern: String,
    /// Path matching mode (`Exact` or segment-bounded `Prefix`).
    #[get(type(copy))]
    pub(crate) match_kind: PathTraversalPathMatch,
    /// Path traversal guard policy applied when this rule matches.
    pub(crate) policy: PathTraversalGuardPolicy,
}

/// Top-level declarative configuration compiled into an immutable [`PathTraversalGuardEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct PathTraversalGuardConfig {
    /// Fallback policy applied when no exact or prefix path override matches.
    pub(crate) default_policy: PathTraversalGuardPolicy,
    /// Ordered exact and segment-bounded prefix path override rules.
    pub(crate) rules: Vec<PathTraversalPathRule>,
    /// When `true`, skips overwriting an existing `X-Path-Guard` header on outgoing responses.
    #[get(type(copy))]
    pub(crate) skip_if_present: bool,
}

/// Request evaluation decision metadata exposed via [`PathTraversalGuardPlugin::get_decision`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct PathTraversalDecision {
    /// Classification of the guard decision (`Allowed`, `Monitored`, `Blocked`, or `Bypassed`).
    #[get(type(copy))]
    pub(crate) outcome: PathTraversalOutcome,
    /// Specific threat detected when `outcome` is `Blocked` or `Monitored`.
    #[get(type(copy))]
    pub(crate) threat: Option<PathTraversalThreat>,
    /// Count of non-empty segments observed before completion or threat detection.
    #[get(type(copy))]
    pub(crate) segment_depth: usize,
    /// HTTP status code (`400` or `403`) when `outcome == Blocked`.
    #[get(type(copy))]
    pub(crate) reject_status: Option<u16>,
    /// Whether a path override rule matched rather than the default policy.
    #[get(type(copy))]
    pub(crate) matched_override: bool,
}

/// Point-in-time telemetry snapshot summed across all 32 cache-line-aligned atomic stripes.
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct PathTraversalMetricsSnapshot {
    /// Total requests evaluated by the request hook or [`PathTraversalGuardEngine::evaluate_request`].
    #[get(type(copy))]
    pub(crate) requests_evaluated: u64,
    /// Total clean requests allowed through.
    #[get(type(copy))]
    pub(crate) allowed: u64,
    /// Total requests flagged under `monitor_only` audit mode.
    #[get(type(copy))]
    pub(crate) monitored: u64,
    /// Total requests blocked with `400 Bad Request` or `403 Forbidden`.
    #[get(type(copy))]
    pub(crate) blocked_total: u64,
    /// Total requests bypassed (disabled policy or excluded HTTP method).
    #[get(type(copy))]
    pub(crate) bypassed: u64,
    /// Total literal `..` segment detections.
    #[get(type(copy))]
    pub(crate) threat_dot_dot: u64,
    /// Total single/double-percent-encoded dot-segment detections.
    #[get(type(copy))]
    pub(crate) threat_encoded_dot_dot: u64,
    /// Total literal or encoded backslash traversal detections.
    #[get(type(copy))]
    pub(crate) threat_backslash: u64,
    /// Total overlong UTF-8 smuggling detections.
    #[get(type(copy))]
    pub(crate) threat_overlong_utf8: u64,
    /// Total NUL byte or control-character injection detections.
    #[get(type(copy))]
    pub(crate) threat_null_or_control: u64,
    /// Total semicolon path-parameter smuggling detections.
    #[get(type(copy))]
    pub(crate) threat_semicolon: u64,
    /// Total double-slash smuggling detections.
    #[get(type(copy))]
    pub(crate) threat_double_slash: u64,
    /// Total excessive segment-depth detections.
    #[get(type(copy))]
    pub(crate) threat_excessive_depth: u64,
    /// Total `X-Path-Guard` diagnostic response headers injected.
    #[get(type(copy))]
    pub(crate) guard_header_injected: u64,
}

/// Thread-safe cloneable handle to a compiled OWASP path traversal guard engine.
#[derive(Clone)]
pub struct PathTraversalGuardEngine {
    /// Shared immutable compiled policy tables, frozen wire frames, and striped telemetry.
    pub(crate) inner: Arc<PathTraversalGuardEngineInner>,
}

/// Process-wide lifecycle controller and [`Context`] inspection namespace for `hyperlane-plugin-path-traversal-guard`.
pub struct PathTraversalGuardPlugin;

/// Opt-in request middleware [`ServerHook`] registered at priority `-141`.
#[request_middleware(-141)]
pub struct PathTraversalGuardRequestHook {
    /// Deferred frozen HTTP/1.1 `400`/`403` wire frame to flush asynchronously.
    pub(crate) pending_wire: Option<Arc<[u8]>>,
}

/// Opt-in response middleware [`ServerHook`] registered at priority `-25`.
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-25)]
pub struct PathTraversalGuardResponseHook;

/// Lightweight decision slot stored inside [`Context`] with keep-alive key-slot reuse.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct PathTraversalContextSlot {
    /// Index into `PathTraversalGuardEngineInner::policies` (`0` = default, `1..` = overrides).
    pub(crate) policy_idx: usize,
    /// Materialized decision snapshot.
    pub(crate) decision: PathTraversalDecision,
}

/// Cache-line-aligned atomic telemetry stripe eliminating cross-core false sharing.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct PathTraversalTelemetryStripe {
    /// Total requests evaluated.
    pub(crate) requests_evaluated: AtomicU64,
    /// Total clean allowed requests.
    pub(crate) allowed: AtomicU64,
    /// Total audited requests in `monitor_only` mode.
    pub(crate) monitored: AtomicU64,
    /// Total blocked requests.
    pub(crate) blocked_total: AtomicU64,
    /// Total bypassed requests.
    pub(crate) bypassed: AtomicU64,
    /// Literal `..` detections.
    pub(crate) threat_dot_dot: AtomicU64,
    /// Encoded `..` detections.
    pub(crate) threat_encoded_dot_dot: AtomicU64,
    /// Backslash detections.
    pub(crate) threat_backslash: AtomicU64,
    /// Overlong UTF-8 detections.
    pub(crate) threat_overlong_utf8: AtomicU64,
    /// NUL/control detections.
    pub(crate) threat_null_or_control: AtomicU64,
    /// Semicolon path-parameter detections.
    pub(crate) threat_semicolon: AtomicU64,
    /// Double-slash detections.
    pub(crate) threat_double_slash: AtomicU64,
    /// Excessive segment-depth detections.
    pub(crate) threat_excessive_depth: AtomicU64,
    /// Diagnostic `X-Path-Guard` headers injected.
    pub(crate) guard_header_injected: AtomicU64,
}

/// Precompiled immutable policy holding frozen HTTP/1.1 rejection wire frames and reusable `Context` slots.
pub(crate) struct CompiledPolicy {
    /// Whether inspection is enabled.
    pub(crate) enabled: bool,
    /// Whether detections are audited without blocking.
    pub(crate) monitor_only: bool,
    /// Rejection HTTP status code (`400` or `403`).
    pub(crate) reject_status: PathTraversalRejectStatus,
    /// Bitmask of enforced HTTP methods.
    pub(crate) enforced_methods: u16,
    /// Whether encoded dot-segment traversal is blocked.
    pub(crate) block_encoded_traversal: bool,
    /// Whether raw/encoded backslash traversal is blocked.
    pub(crate) block_backslash: bool,
    /// Whether overlong UTF-8 smuggling is blocked.
    pub(crate) block_overlong_utf8: bool,
    /// Whether raw/encoded NUL and CTL bytes are blocked.
    pub(crate) block_null_and_control: bool,
    /// Whether semicolon matrix parameters are blocked.
    pub(crate) block_semicolon_segments: bool,
    /// Whether double slashes are blocked.
    pub(crate) block_double_slashes: bool,
    /// Maximum permitted path segment depth.
    pub(crate) max_segment_depth: usize,
    /// Whether `X-Path-Guard` diagnostic header is emitted on responses.
    pub(crate) emit_guard_header: bool,
    /// Frozen HTTP/1.1 `400`/`403` full wire frame with JSON body.
    pub(crate) wire_reject_full: Arc<[u8]>,
    /// Frozen HTTP/1.1 `400`/`403` header-only wire frame for `HEAD`.
    pub(crate) wire_reject_head: Arc<[u8]>,
    /// Pre-allocated `Context` attribute slot for bypassed requests (zero per-request allocation).
    pub(crate) bypass_slot_attr: ArcAnySendSync,
    /// Pre-allocated `Context` attribute slots for clean allowed paths with segment depth `0..=8`.
    pub(crate) allow_depth_slots: [ArcAnySendSync; 9],
}

/// Precompiled segment-bounded prefix override ordered longest-prefix first.
pub(crate) struct CompiledPrefixRule {
    /// Normalized prefix string without trailing slash (except `"/"`).
    pub(crate) prefix: Box<str>,
    /// Index into `PathTraversalGuardEngineInner::policies`.
    pub(crate) policy_idx: usize,
}

/// Shared immutable compiled state backing [`PathTraversalGuardEngine`].
pub(crate) struct PathTraversalGuardEngineInner {
    /// Compiled policies (`policies[0]` is default; `policies[1..]` are path overrides).
    pub(crate) policies: Box<[CompiledPolicy]>,
    /// Flat linear exact-path table for small rule counts (`<= EXACT_SMALL_THRESHOLD`).
    pub(crate) exact_small: Box<[(Box<str>, usize)]>,
    /// `O(1)` exact-path lookup mapping normalized path -> policy index when count exceeds [`EXACT_SMALL_THRESHOLD`].
    pub(crate) exact_map: HashMapXxHash3_64<Box<str>, usize>,
    /// 64-bit length bitmask prefiltering exact-path lookups in O(1).
    pub(crate) exact_len_mask: u64,
    /// 256-bit second-byte prefilter mask for exact-path overrides.
    pub(crate) exact_first_mask: [u64; 4],
    /// Segment-bounded prefix rules sorted longest-prefix first.
    pub(crate) prefix_rules: Box<[CompiledPrefixRule]>,
    /// 256-bit second-byte prefilter mask for `prefix_rules`.
    pub(crate) prefix_first_mask: [u64; 4],
    /// Minimum normalized byte length across non-root `prefix_rules`.
    pub(crate) prefix_min_len: usize,
    /// Whether `prefix_rules` contains root `"/"`.
    pub(crate) prefix_has_root: bool,
    /// Fast flag skipping exact-map lookup when no exact rules exist.
    pub(crate) has_exact: bool,
    /// Fast flag skipping prefix scan when no prefix rules exist.
    pub(crate) has_prefixes: bool,
    /// Fast flag skipping response-hook attribute lookup when no policy emits `X-Path-Guard`.
    pub(crate) any_emit_guard_header: bool,
    /// Whether existing `X-Path-Guard` response headers skip overwriting.
    pub(crate) skip_if_present: bool,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry: Box<[PathTraversalTelemetryStripe; TELEMETRY_STRIPES]>,
}
