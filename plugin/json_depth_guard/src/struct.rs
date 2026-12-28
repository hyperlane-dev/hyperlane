use super::*;

/// Structural, DoS budget, and syntax limits enforced by the streaming RFC 8259 JSON scanner.
#[derive(Clone, Copy, Data, Debug, Eq, PartialEq)]
pub struct JsonDepthLimits {
    /// Maximum container (`{`/`[`) nesting depth (`1..=256`).
    #[get(type(copy))]
    pub(crate) max_depth: u16,
    /// Maximum keys permitted inside any single JSON object (`0` disables cap).
    #[get(type(copy))]
    pub(crate) max_keys_per_object: u32,
    /// Maximum total keys permitted across the entire JSON document (`0` disables cap).
    #[get(type(copy))]
    pub(crate) max_total_keys: u32,
    /// Maximum elements permitted inside any single JSON array (`0` disables cap).
    #[get(type(copy))]
    pub(crate) max_array_items: u32,
    /// Maximum byte length of any single JSON string literal (`0` disables cap).
    #[get(type(copy))]
    pub(crate) max_string_bytes: usize,
    /// Maximum raw JSON payload byte length (`>= 2`).
    #[get(type(copy))]
    pub(crate) max_payload_bytes: usize,
    /// When `true`, rejects objects containing duplicate keys via stack-allocated `XxHash3_64` verification.
    #[get(type(copy))]
    pub(crate) reject_duplicate_keys: bool,
    /// When `true`, enforces full RFC 8259 number, literal, escape, and control-character syntax.
    #[get(type(copy))]
    pub(crate) strict_syntax: bool,
}

/// Segment-bounded or exact per-route override rule for [`JsonDepthGuardConfig`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct JsonDepthPathRule {
    /// Normalized path or segment-bounded prefix (must begin with `/`).
    pub(crate) prefix: String,
    /// When `true`, matches only the exact normalized path; when `false`, matches on `/` segment boundaries.
    #[get(type(copy))]
    pub(crate) exact: bool,
    /// When `false`, requests matching this rule bypass JSON inspection.
    #[get(type(copy))]
    pub(crate) enabled: bool,
    /// Optional per-route [`JsonDepthLimits`] overriding the global default limits.
    #[get(type(copy))]
    pub(crate) limits: Option<JsonDepthLimits>,
    /// Optional per-route `monitor_only` override.
    #[get(type(copy))]
    pub(crate) monitor_only: Option<bool>,
}

/// Declarative configuration compiled into an immutable zero-allocation [`JsonDepthGuardEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct JsonDepthGuardConfig {
    /// Global enable toggle; when `false`, both middleware hooks act as zero-work pass-throughs.
    #[get(type(copy))]
    pub(crate) enabled: bool,
    /// Global dry-run flag; when `true`, violations are recorded in summaries and telemetry without blocking.
    #[get(type(copy))]
    pub(crate) monitor_only: bool,
    /// Default structural and DoS limits applied when no path rule overrides them.
    #[get(type(copy))]
    pub(crate) limits: JsonDepthLimits,
    /// Per-route exact and segment-bounded prefix override rules.
    pub(crate) path_rules: Vec<JsonDepthPathRule>,
    /// Exact normalized request paths excluded from inspection.
    pub(crate) excluded_paths: Vec<String>,
    /// Segment-bounded normalized request path prefixes excluded from inspection.
    pub(crate) excluded_prefixes: Vec<String>,
    /// When `true`, only inspects requests carrying `application/json`, `text/json`, or `+json` `Content-Type`.
    #[get(type(copy))]
    pub(crate) require_json_content_type: bool,
    /// When `true`, emits `X-Json-Guard-Depth` and `X-Json-Guard-Decision` telemetry headers on responses.
    #[get(type(copy))]
    pub(crate) emit_headers: bool,
    /// HTTP status code emitted for structural/budget/duplicate-key violations (`400`, `413`, or `422`; default `422`).
    #[get(type(copy))]
    pub(crate) reject_status_code: usize,
    /// HTTP status code emitted when payload byte length exceeds `max_payload_bytes` (`400`, `413`, or `422`; default `413`).
    #[get(type(copy))]
    pub(crate) too_large_status_code: usize,
    /// HTTP status code emitted for malformed RFC 8259 syntax/escape/control-char errors (`400`, `413`, or `422`; default `400`).
    #[get(type(copy))]
    pub(crate) malformed_status_code: usize,
}

/// Structural telemetry produced by scanning one JSON byte payload with [`JsonDepthGuardPlugin::scan_bytes`].
#[derive(Clone, Copy, Data, Debug, Default, Eq, PartialEq)]
pub struct JsonScanMetrics {
    /// Maximum `{`/`[` nesting depth reached during scanning.
    #[get(type(copy))]
    pub(crate) max_depth_seen: u16,
    /// Largest single-object key count observed.
    #[get(type(copy))]
    pub(crate) max_object_keys_seen: u32,
    /// Total object keys scanned across the payload.
    #[get(type(copy))]
    pub(crate) total_keys: u32,
    /// Largest single-array item count observed.
    #[get(type(copy))]
    pub(crate) max_array_items_seen: u32,
    /// Largest single string literal content byte length observed.
    #[get(type(copy))]
    pub(crate) max_string_bytes_seen: usize,
    /// Raw payload byte length inspected.
    #[get(type(copy))]
    pub(crate) payload_bytes: usize,
    /// First policy or RFC 8259 violation encountered, if any.
    #[get(type(copy))]
    pub(crate) violation: Option<JsonDepthViolation>,
}

/// Per-request evaluation summary stored in [`Context`] under [`JSON_DEPTH_GUARD_ATTR`].
#[derive(Clone, Copy, Data, Debug, Default, Eq, PartialEq)]
pub struct JsonDepthGuardSummary {
    /// Final enforcement decision for this request.
    #[get(type(copy))]
    pub(crate) decision: JsonDepthDecision,
    /// First detected violation, if any.
    #[get(type(copy))]
    pub(crate) violation: Option<JsonDepthViolation>,
    /// Maximum JSON nesting depth observed.
    #[get(type(copy))]
    pub(crate) max_depth_seen: u16,
    /// Total object keys scanned across the payload.
    #[get(type(copy))]
    pub(crate) total_keys: u32,
    /// Raw JSON payload byte length inspected.
    #[get(type(copy))]
    pub(crate) payload_bytes: usize,
    /// Whether `monitor_only` dry-run mode was active for this request.
    #[get(type(copy))]
    pub(crate) monitor_only: bool,
    /// Whether the request was explicitly bypassed via exclusion or [`JsonDepthGuardPlugin::bypass_request`].
    #[get(type(copy))]
    pub(crate) bypassed: bool,
}

/// Aggregated lock-free telemetry snapshot reported by [`JsonDepthGuardEngine::stats`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct JsonDepthGuardStats {
    /// Total requests evaluated by the request middleware hook.
    #[get(type(copy))]
    pub(crate) total_requests: u64,
    /// JSON requests allowed after passing all checks.
    #[get(type(copy))]
    pub(crate) allowed: u64,
    /// Requests skipped due to disabled mode, empty body, or non-JSON `Content-Type`.
    #[get(type(copy))]
    pub(crate) skipped: u64,
    /// Requests bypassed via exclusion rules, disabled path rules, or explicit bypass.
    #[get(type(copy))]
    pub(crate) bypassed: u64,
    /// Requests rejected with HTTP `400`/`413`/`422`.
    #[get(type(copy))]
    pub(crate) blocked: u64,
    /// Violating requests permitted and recorded under `monitor_only` mode.
    #[get(type(copy))]
    pub(crate) monitored: u64,
    /// Cumulative `MaxDepthExceeded` violations.
    #[get(type(copy))]
    pub(crate) violations_depth: u64,
    /// Cumulative `MaxKeysPerObjectExceeded` violations.
    #[get(type(copy))]
    pub(crate) violations_keys_per_object: u64,
    /// Cumulative `MaxTotalKeysExceeded` violations.
    #[get(type(copy))]
    pub(crate) violations_total_keys: u64,
    /// Cumulative `MaxArrayItemsExceeded` violations.
    #[get(type(copy))]
    pub(crate) violations_array_items: u64,
    /// Cumulative `MaxStringBytesExceeded` violations.
    #[get(type(copy))]
    pub(crate) violations_string_bytes: u64,
    /// Cumulative `MaxPayloadBytesExceeded` violations.
    #[get(type(copy))]
    pub(crate) violations_payload_bytes: u64,
    /// Cumulative `DuplicateKeyDetected` violations.
    #[get(type(copy))]
    pub(crate) violations_duplicate_key: u64,
    /// Cumulative `InvalidControlChar` violations.
    #[get(type(copy))]
    pub(crate) violations_control_char: u64,
    /// Cumulative `InvalidEscapeSequence` violations.
    #[get(type(copy))]
    pub(crate) violations_escape: u64,
    /// Cumulative `MalformedSyntax` violations.
    #[get(type(copy))]
    pub(crate) violations_syntax: u64,
    /// Cumulative JSON payload bytes inspected across all scanned requests.
    #[get(type(copy))]
    pub(crate) total_bytes_scanned: u64,
}

/// Thread-safe cloneable handle to a compiled zero-allocation [`JsonDepthGuardEngine`].
#[derive(Clone)]
pub struct JsonDepthGuardEngine {
    /// Shared immutable compiled policy, prefilters, frozen wire frames, and 32-stripe telemetry.
    pub(crate) inner: Arc<JsonDepthGuardEngineInner>,
}

/// Process-wide lifecycle controller, standalone scanner, and [`Context`] helper namespace.
pub struct JsonDepthGuardPlugin;

/// Opt-in request middleware [`ServerHook`] registered at priority `-184`.
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-184)]
pub struct JsonDepthGuardRequestHook;

/// Opt-in response middleware [`ServerHook`] registered at priority `-92`.
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-92)]
pub struct JsonDepthGuardResponseHook;

/// Compiled per-route or default JSON depth guard policy.
pub(crate) struct CompiledPathPolicy {
    /// Whether JSON inspection is enabled for this policy.
    pub(crate) enabled: bool,
    /// Effective `monitor_only` toggle for this policy.
    pub(crate) monitor_only: bool,
    /// Effective structural and budget limits.
    pub(crate) limits: JsonDepthLimits,
}

/// Compiled segment-bounded prefix rule entry.
pub(crate) struct CompiledPrefixRule {
    /// Normalized prefix string (leading `/`).
    pub(crate) prefix: Box<str>,
    /// Index into `JsonDepthGuardEngineInner::policies`.
    pub(crate) policy_idx: usize,
}

/// 128-byte cache-line-aligned atomic telemetry stripe eliminating cross-core false sharing.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct JsonDepthTelemetryStripe {
    /// Total requests evaluated on this stripe.
    pub(crate) total_requests: AtomicU64,
    /// Allowed JSON requests.
    pub(crate) allowed: AtomicU64,
    /// Skipped requests.
    pub(crate) skipped: AtomicU64,
    /// Bypassed requests.
    pub(crate) bypassed: AtomicU64,
    /// Blocked requests.
    pub(crate) blocked: AtomicU64,
    /// Monitored violations.
    pub(crate) monitored: AtomicU64,
    /// Per-violation counters indexed by `violation_index(v)`.
    pub(crate) violations: [AtomicU64; VIOLATION_VARIANT_COUNT],
    /// Cumulative payload bytes scanned.
    pub(crate) total_bytes_scanned: AtomicU64,
}

/// Compact duplicate-key record stored inside the zero-allocation stack arena.
#[derive(Clone, Copy, Default)]
pub(crate) struct DupKeyRecord {
    /// 64-bit `XxHash3_64` digest of the decoded key bytes.
    pub(crate) hash: u64,
    /// Byte start offset in the input payload (inside quotes).
    pub(crate) start: usize,
    /// Byte end offset in the input payload (before closing quote).
    pub(crate) end: usize,
    /// Whether the raw slice contains any backslash escape requiring decoded comparison.
    pub(crate) has_escape: bool,
}

/// Immutable compiled state shared across all worker threads via `Arc`.
pub(crate) struct JsonDepthGuardEngineInner {
    /// Global enable toggle.
    pub(crate) enabled: bool,
    /// Whether `Content-Type` must indicate JSON (`application/json`, `text/json`, or `+json`).
    pub(crate) require_json_content_type: bool,
    /// Whether `X-Json-Guard-Depth` and `X-Json-Guard-Decision` headers are emitted on responses.
    pub(crate) emit_headers: bool,
    /// HTTP status code for structural/budget/duplicate-key violations.
    pub(crate) reject_status_code: usize,
    /// HTTP status code for payload size violations.
    pub(crate) too_large_status_code: usize,
    /// HTTP status code for syntax/escape/control-char violations.
    pub(crate) malformed_status_code: usize,
    /// Compiled policies (`policies[0]` is default; `1..` are route overrides).
    pub(crate) policies: Box<[CompiledPathPolicy]>,
    /// Whether any exact or prefix path rules exist.
    pub(crate) has_path_rules: bool,
    /// Exact path rule lookup (`small` linear slice or `HashMap`).
    pub(crate) exact_rules: CompiledExactRules,
    /// 256-bit prefilter for exact rule second byte (`bytes[1]`).
    pub(crate) exact_rule_mask: ByteMask256,
    /// 64-bit length bitmask for exact rules.
    pub(crate) exact_rule_len_mask: u64,
    /// Optional exact rule matching `"/"`.
    pub(crate) exact_rule_root_idx: Option<usize>,
    /// Segment-bounded prefix rules sorted longest-first.
    pub(crate) prefix_rules: Box<[CompiledPrefixRule]>,
    /// 256-bit prefilter for prefix rules.
    pub(crate) prefix_rule_mask: ByteMask256,
    /// Minimum byte length of non-root prefix rules.
    pub(crate) prefix_rule_min_len: usize,
    /// Whether a `"/"` prefix rule exists.
    pub(crate) prefix_rule_has_root: bool,
    /// Whether any exact or prefix exclusions exist.
    pub(crate) has_exclusions: bool,
    /// Exact excluded paths (`small` linear slice or `HashSetXxHash3_64`).
    pub(crate) excluded_exact: CompiledExactExclusions,
    /// 256-bit prefilter for exact exclusions.
    pub(crate) excluded_exact_mask: ByteMask256,
    /// 64-bit length bitmask for exact exclusions.
    pub(crate) excluded_exact_len_mask: u64,
    /// Whether `"/"` is explicitly excluded.
    pub(crate) excluded_exact_has_root: bool,
    /// Segment-bounded excluded prefixes sorted longest-first.
    pub(crate) excluded_prefixes: Box<[Box<str>]>,
    /// 256-bit prefilter for excluded prefixes.
    pub(crate) excluded_prefix_mask: ByteMask256,
    /// Minimum byte length of non-root excluded prefixes.
    pub(crate) excluded_prefix_min_len: usize,
    /// Whether `"/"` is in `excluded_prefixes`.
    pub(crate) excluded_prefix_has_root: bool,
    /// Pre-frozen HTTP/1.1 `(full, head)` wire frames indexed by `violation_index(v)`.
    pub(crate) frozen_wires: [FrozenWirePair; VIOLATION_VARIANT_COUNT],
    /// Pre-allocated `Skipped` summary slot avoiding heap allocation on non-JSON traffic.
    pub(crate) skipped_summary_arc: ArcAnySendSync,
    /// Pre-allocated `Bypassed` summary slot avoiding heap allocation on excluded traffic.
    pub(crate) bypassed_summary_arc: ArcAnySendSync,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry: Box<[JsonDepthTelemetryStripe; TELEMETRY_STRIPES]>,
}
