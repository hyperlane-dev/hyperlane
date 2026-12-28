use super::*;

/// Segment-bounded path override rule customizing query limits and HPP policy for a URL prefix.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct QueryLimitPathRule {
    /// Segment-bounded URL path prefix starting with `/` (for example `"/api/search"`).
    pub(crate) prefix: String,
    /// Whether guard inspection is active for matching paths (`false` bypasses cleanly).
    #[get(type(copy))]
    pub(crate) enabled: bool,
    /// Optional per-rule audit-only toggle overriding the global `monitor_only` setting.
    #[get(type(copy))]
    pub(crate) monitor_only: Option<bool>,
    /// Optional per-rule maximum total query string byte length (`0` = unlimited).
    #[get(type(copy))]
    pub(crate) max_query_bytes: Option<usize>,
    /// Optional per-rule maximum query parameter count (`0` = unlimited).
    #[get(type(copy))]
    pub(crate) max_param_count: Option<usize>,
    /// Optional per-rule maximum single parameter key byte length (`0` = unlimited).
    #[get(type(copy))]
    pub(crate) max_key_bytes: Option<usize>,
    /// Optional per-rule maximum single parameter value byte length (`0` = unlimited).
    #[get(type(copy))]
    pub(crate) max_value_bytes: Option<usize>,
    /// Optional per-rule maximum bracket nesting depth (`0` = unlimited).
    #[get(type(copy))]
    pub(crate) max_nesting_depth: Option<usize>,
    /// Optional per-rule duplicate-key HPP policy.
    #[get(type(copy))]
    pub(crate) duplicate_policy: Option<DuplicateKeyPolicy>,
    /// Optional per-rule control-character / NUL / CRLF smuggling check toggle.
    #[get(type(copy))]
    pub(crate) reject_control_chars: Option<bool>,
    /// Optional per-rule malformed `%XX` percent-encoding check toggle.
    #[get(type(copy))]
    pub(crate) reject_malformed_percent: Option<bool>,
}

/// Declarative configuration compiled into an immutable zero-allocation [`QueryLimitGuardEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct QueryLimitGuardConfig {
    /// Enables query limit and HPP enforcement when `true`.
    #[get(type(copy))]
    pub(crate) enabled: bool,
    /// Audits violations without rejecting requests when `true`.
    #[get(type(copy))]
    pub(crate) monitor_only: bool,
    /// Maximum total query string byte length (`0` = unlimited).
    #[get(type(copy))]
    pub(crate) max_query_bytes: usize,
    /// Maximum query parameter occurrences (`0` = unlimited).
    #[get(type(copy))]
    pub(crate) max_param_count: usize,
    /// Maximum byte length of any single parameter key (`0` = unlimited).
    #[get(type(copy))]
    pub(crate) max_key_bytes: usize,
    /// Maximum byte length of any single parameter value (`0` = unlimited).
    #[get(type(copy))]
    pub(crate) max_value_bytes: usize,
    /// Maximum bracket nesting depth such as `a[b][c]` (`0` = unlimited).
    #[get(type(copy))]
    pub(crate) max_nesting_depth: usize,
    /// Duplicate-key HTTP Parameter Pollution policy.
    #[get(type(copy))]
    pub(crate) duplicate_policy: DuplicateKeyPolicy,
    /// Parameter keys explicitly permitted to repeat when `duplicate_policy` is [`DuplicateKeyPolicy::AllowListedOnly`].
    pub(crate) duplicate_allowlist: Vec<String>,
    /// Parameter keys unconditionally rejected if present in the query string.
    pub(crate) forbidden_keys: Vec<String>,
    /// Parameter keys that must be present on every non-bypassed request.
    pub(crate) required_keys: Vec<String>,
    /// Rejects `NUL`, bare `CR`/`LF`, C0, and `DEL` control characters in keys and values when `true`.
    #[get(type(copy))]
    pub(crate) reject_control_chars: bool,
    /// Rejects malformed or truncated `%XX` percent-encoding sequences when `true`.
    #[get(type(copy))]
    pub(crate) reject_malformed_percent: bool,
    /// Emits `X-Query-Guard-Status` response header when `true`.
    #[get(type(copy))]
    pub(crate) emit_status_header: bool,
    /// Segment-bounded path override rules resolved longest-prefix first.
    pub(crate) path_rules: Vec<QueryLimitPathRule>,
    /// Exact normalized request paths excluded from inspection.
    pub(crate) excluded_paths: Vec<String>,
    /// Segment-bounded request path prefixes excluded from inspection.
    pub(crate) excluded_prefixes: Vec<String>,
}

/// Reusable per-request query evaluation summary stored in [`Context`] under [`ATTR_QUERY_LIMIT_SUMMARY`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct QueryLimitSummary {
    /// Total evaluated query string bytes.
    #[get(type(copy))]
    pub(crate) query_bytes: usize,
    /// Total evaluated query parameter occurrences.
    #[get(type(copy))]
    pub(crate) param_count: usize,
    /// Maximum observed bracket nesting depth across evaluated keys.
    #[get(type(copy))]
    pub(crate) max_observed_depth: usize,
    /// Number of duplicate parameter occurrences observed.
    #[get(type(copy))]
    pub(crate) duplicate_count: usize,
    /// Guard enforcement verdict recorded for this request.
    #[get(type(copy))]
    pub(crate) action: QueryLimitGuardAction,
    /// Specific violation detected, if any.
    #[get(type(copy))]
    pub(crate) violation: Option<QueryLimitGuardViolation>,
}

/// Point-in-time aggregated telemetry snapshot across all 32 cache-line-aligned atomic stripes.
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct QueryLimitGuardMetricsSnapshot {
    /// Total requests inspected by [`QueryLimitGuardEngine::process_request_sync`].
    #[get(type(copy))]
    pub(crate) total_requests: u64,
    /// Total requests passing all query budgets and HPP policies.
    #[get(type(copy))]
    pub(crate) allowed_total: u64,
    /// Total violating requests allowed through in `monitor_only` audit mode.
    #[get(type(copy))]
    pub(crate) monitored_total: u64,
    /// Total requests rejected with `400 Bad Request` (key/value size, CTL, or malformed `%XX`).
    #[get(type(copy))]
    pub(crate) rejected_400_total: u64,
    /// Total requests rejected with `414 URI Too Long` (query byte budget exceeded).
    #[get(type(copy))]
    pub(crate) rejected_414_total: u64,
    /// Total requests rejected with `422 Unprocessable Entity` (count, nesting, HPP, forbidden/required key).
    #[get(type(copy))]
    pub(crate) rejected_422_total: u64,
    /// Total requests bypassed via disabled rule or path exclusion.
    #[get(type(copy))]
    pub(crate) bypassed_total: u64,
    /// Total responses where `X-Query-Guard-Status` was emitted.
    #[get(type(copy))]
    pub(crate) status_headers_emitted: u64,
}

/// Cache-line-aligned atomic telemetry stripe eliminating cross-core false sharing.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct QueryLimitGuardTelemetryStripe {
    /// Total requests allowed.
    pub(crate) allowed_total: AtomicU64,
    /// Total requests audited in `monitor_only` mode.
    pub(crate) monitored_total: AtomicU64,
    /// Total `400` rejections.
    pub(crate) rejected_400_total: AtomicU64,
    /// Total `414` rejections.
    pub(crate) rejected_414_total: AtomicU64,
    /// Total `422` rejections.
    pub(crate) rejected_422_total: AtomicU64,
    /// Total bypassed requests.
    pub(crate) bypassed_total: AtomicU64,
    /// Total responses with `X-Query-Guard-Status` emitted.
    pub(crate) status_headers_emitted: AtomicU64,
}

/// Staged synchronous rejection marker carried from `try_handle_sync` to `handle`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct QueryLimitRejectPending {
    /// Whether a synchronous HTTP/1.1 rejection is pending async wire flush.
    pub(crate) pending: bool,
    /// Detected violation selecting `400`, `414`, or `422` frozen wire framing.
    pub(crate) violation: QueryLimitGuardViolation,
}

/// Precompiled query limit rule shared by the default policy and each segment-bounded path override.
pub(crate) struct CompiledQueryRule {
    /// Normalized segment-bounded path prefix (`""` for default rule).
    pub(crate) prefix: Box<str>,
    /// Whether guard inspection is active for this rule.
    pub(crate) enabled: bool,
    /// Whether violations are audited without rejecting requests.
    pub(crate) monitor_only: bool,
    /// Maximum total query string byte length (`0` = unlimited).
    pub(crate) max_query_bytes: usize,
    /// Maximum query parameter occurrences (`0` = unlimited).
    pub(crate) max_param_count: usize,
    /// Maximum single parameter key byte length (`0` = unlimited).
    pub(crate) max_key_bytes: usize,
    /// Maximum single parameter value byte length (`0` = unlimited).
    pub(crate) max_value_bytes: usize,
    /// Maximum bracket nesting depth (`0` = unlimited).
    pub(crate) max_nesting_depth: usize,
    /// Active duplicate-key HPP policy.
    pub(crate) duplicate_policy: DuplicateKeyPolicy,
    /// Whether NUL/CR/LF/CTL smuggling detection is enabled.
    pub(crate) reject_control_chars: bool,
    /// Whether malformed `%XX` detection is enabled.
    pub(crate) reject_malformed_percent: bool,
}

/// Stack-allocated 64-slot `XxHash3_64` open-addressed set for zero-allocation duplicate-key detection.
pub(crate) struct StackDupKeyTable<'a> {
    /// Uninitialized stack slot array storing borrowed key slices.
    pub(crate) slots: [MaybeUninit<&'a str>; DUP_TABLE_SLOTS],
    /// 64-bit occupancy bitmap tracking initialized slots in `slots`.
    pub(crate) occupied_mask: u64,
    /// Number of distinct keys stored in the inline stack table.
    pub(crate) inline_len: usize,
    /// Lazy heap overflow set allocated only when distinct keys exceed [`DUP_TABLE_MAX_INLINE`].
    pub(crate) overflow: Option<HashSetXxHash3_64<&'a str>>,
}

/// Shared immutable compiled state backing [`QueryLimitGuardEngine`].
pub(crate) struct QueryLimitGuardEngineInner {
    /// Default compiled rule used when no path override matches.
    pub(crate) default_rule: CompiledQueryRule,
    /// Longest-prefix-first segment-bounded path override rules.
    pub(crate) path_rules: Box<[CompiledQueryRule]>,
    /// 256-bit prefilter mask over byte 1 of non-root path override rules.
    pub(crate) path_rule_first_mask: [u64; 4],
    /// Whether a root `"/"` path override rule exists.
    pub(crate) has_root_path_rule: bool,
    /// Linear small-set duplicate-allowed keys (`<= LINEAR_SET_THRESHOLD`).
    pub(crate) dup_allow_small: Box<[Box<str>]>,
    /// `XxHash3_64` set of duplicate-allowed keys (`> LINEAR_SET_THRESHOLD`).
    pub(crate) dup_allow_set: Option<HashSetXxHash3_64<String>>,
    /// Fast flag skipping allowlist lookups when empty.
    pub(crate) has_dup_allowlist: bool,
    /// Linear small-set forbidden keys (`<= LINEAR_SET_THRESHOLD`).
    pub(crate) forbidden_small: Box<[Box<str>]>,
    /// `XxHash3_64` set of forbidden keys (`> LINEAR_SET_THRESHOLD`).
    pub(crate) forbidden_set: Option<HashSetXxHash3_64<String>>,
    /// 64-bit length bitmask over forbidden key lengths.
    pub(crate) forbidden_len_mask: u64,
    /// Fast flag skipping forbidden key checks when empty.
    pub(crate) has_forbidden_keys: bool,
    /// Compiled required keys that must appear on every non-bypassed request.
    pub(crate) required_keys: Box<[Box<str>]>,
    /// 64-bit length bitmask over required key lengths.
    pub(crate) required_len_mask: u64,
    /// Whether `QueryLimitGuardResponseHook` emits `X-Query-Guard-Status`.
    pub(crate) emit_status_header: bool,
    /// Linear small-set exact excluded paths (`<= LINEAR_SET_THRESHOLD`).
    pub(crate) excluded_small: Box<[Box<str>]>,
    /// `XxHash3_64` set of exact excluded paths (`> LINEAR_SET_THRESHOLD`).
    pub(crate) excluded_set: Option<HashSetXxHash3_64<String>>,
    /// 64-bit length prefilter mask over exact excluded path byte lengths.
    pub(crate) excluded_exact_len_mask: u64,
    /// Segment-bounded excluded path prefixes.
    pub(crate) excluded_prefixes: Box<[Box<str>]>,
    /// 256-bit prefilter mask over byte 1 of excluded paths and prefixes.
    pub(crate) excluded_first_mask: [u64; 4],
    /// Whether a root `"/"` exclusion exists.
    pub(crate) has_root_exclusion: bool,
    /// Fast flag skipping exclusion checks when no exclusions exist.
    pub(crate) has_exclusions: bool,
    /// Frozen HTTP/1.1 full `400 Bad Request` wire frame.
    pub(crate) wire_400: Box<[u8]>,
    /// Frozen HTTP/1.1 `HEAD` `400 Bad Request` wire frame.
    pub(crate) wire_400_head: Box<[u8]>,
    /// Frozen HTTP/1.1 full `414 URI Too Long` wire frame.
    pub(crate) wire_414: Box<[u8]>,
    /// Frozen HTTP/1.1 `HEAD` `414 URI Too Long` wire frame.
    pub(crate) wire_414_head: Box<[u8]>,
    /// Frozen HTTP/1.1 full `422 Unprocessable Entity` wire frame.
    pub(crate) wire_422: Box<[u8]>,
    /// Frozen HTTP/1.1 `HEAD` `422 Unprocessable Entity` wire frame.
    pub(crate) wire_422_head: Box<[u8]>,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry: Box<[QueryLimitGuardTelemetryStripe; TELEMETRY_STRIPE_COUNT]>,
}

/// Thread-safe cloneable handle to a compiled zero-allocation HTTP Query Limit & HPP Guard engine.
#[derive(Clone)]
pub struct QueryLimitGuardEngine {
    /// Shared immutable compiled state.
    pub(crate) inner: Arc<QueryLimitGuardEngineInner>,
}

/// Zero-sized namespace exposing [`QueryLimitGuardPlugin`] lifecycle, context summary, and telemetry APIs.
pub struct QueryLimitGuardPlugin;

/// Auto-registered request middleware (`order = -183`) enforcing OWASP query budgets and HPP policies.
#[request_middleware(-183)]
pub struct QueryLimitGuardRequestHook;

/// Auto-registered response middleware (`order = -91`) emitting optional `X-Query-Guard-Status` headers.
#[response_middleware(-91)]
pub struct QueryLimitGuardResponseHook;
