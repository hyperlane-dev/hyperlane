use super::*;

/// Compact bitflags representation of W3C `Clear-Site-Data` directives with `O(1)` static header resolution.
#[derive(Clone, Copy, Debug, Default, Eq, Getter, Hash, PartialEq)]
pub struct ClearSiteDataDirectives {
    /// Underlying directive bitmask (`DIRECTIVE_BIT_*`).
    #[get(type(copy))]
    pub(crate) bits: u8,
}

/// Compact HTTP method bitmask for `<1ns` rule filtering on the request hot path.
#[derive(Clone, Copy, Debug, Default, Eq, Getter, Hash, PartialEq)]
pub struct ClearSiteDataMethodMask {
    /// Underlying HTTP method bitmask (`METHOD_BIT_*`).
    #[get(type(copy))]
    pub(crate) bits: u16,
}

/// Path-scoped rule mapping exact paths or segment-bounded prefixes to precompiled `Clear-Site-Data` headers.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct ClearSiteDataPathRule {
    /// Exact path or segment-bounded prefix (must start with `/`).
    pub(crate) pattern: String,
    /// Whether `pattern` matches exact paths or segment-bounded prefixes.
    #[get(type(copy))]
    pub(crate) match_kind: ClearSiteDataPathMatch,
    /// HTTP methods eligible to trigger this rule.
    #[get(type(copy))]
    pub(crate) methods: ClearSiteDataMethodMask,
    /// Standard W3C directive bitflags emitted when this rule matches.
    #[get(type(copy))]
    pub(crate) directives: ClearSiteDataDirectives,
    /// Optional validated custom extension directive tokens (for example `"prefetchCache"`).
    pub(crate) custom_tokens: Vec<String>,
    /// Optional query parameter name that must be present on the request for this rule to match.
    pub(crate) trigger_query_param: Option<String>,
    /// Optional exact value required for `trigger_query_param` (`None` matches any present value).
    pub(crate) trigger_query_value: Option<String>,
    /// Optional request header name (ASCII case-insensitive) that must be present for this rule to match.
    pub(crate) trigger_header_name: Option<String>,
    /// Optional exact value required for `trigger_header_name` (`None` matches any present value).
    pub(crate) trigger_header_value: Option<String>,
    /// Optional per-rule override for `only_on_success` (`None` inherits global configuration).
    #[get(type(copy))]
    pub(crate) only_on_success: Option<bool>,
    /// Optional per-rule override for `only_on_https` (`None` inherits global configuration).
    #[get(type(copy))]
    pub(crate) only_on_https: Option<bool>,
}

/// Declarative configuration compiled into an immutable [`ClearSiteDataEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct ClearSiteDataConfig {
    /// Ordered exact and segment-bounded prefix rules.
    pub(crate) path_rules: Vec<ClearSiteDataPathRule>,
    /// When `true`, only injects `Clear-Site-Data` on `2xx`/`3xx` responses (`200..=399`).
    #[get(type(copy))]
    pub(crate) only_on_success: bool,
    /// When `true`, enforces the W3C §3.1 secure-context guard (HTTPS/HTTP3 or trusted proxy headers).
    #[get(type(copy))]
    pub(crate) only_on_https: bool,
    /// When `true`, trusts `X-Forwarded-Proto`, `X-Url-Scheme`, `Front-End-Https`, and `Forwarded: proto=https`.
    #[get(type(copy))]
    pub(crate) trust_forwarded_proto: bool,
    /// When `true`, treats `localhost`, `*.localhost`, `127.0.0.1`, and `[::1]` as trustworthy under `only_on_https`.
    #[get(type(copy))]
    pub(crate) allow_localhost_http: bool,
    /// When `true`, skips emitting if the response already contains a `Clear-Site-Data` header.
    #[get(type(copy))]
    pub(crate) skip_if_present: bool,
    /// Header conflict resolution mode (`Replace` or deduplicated `Append`).
    #[get(type(copy))]
    pub(crate) header_mode: ClearSiteDataHeaderMode,
    /// Exact normalized request paths bypassed completely.
    pub(crate) exclude_paths: Vec<String>,
    /// Segment-bounded normalized request path prefixes bypassed completely.
    pub(crate) exclude_prefixes: Vec<String>,
}

/// Aggregated lock-free telemetry snapshot summed across all 32 cache-line-aligned stripes.
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct ClearSiteDataMetricsSnapshot {
    /// Total requests inspected by [`ClearSiteDataRequestHook`].
    #[get(type(copy))]
    pub(crate) total_requests: u64,
    /// Total requests matching a configured [`ClearSiteDataPathRule`].
    #[get(type(copy))]
    pub(crate) rule_matched: u64,
    /// Total responses triggered dynamically via [`ClearSiteDataPlugin`] `Context` helpers.
    #[get(type(copy))]
    pub(crate) dynamic_triggered: u64,
    /// Total responses where a `Clear-Site-Data` header was injected or updated.
    #[get(type(copy))]
    pub(crate) headers_injected: u64,
    /// Total matched/triggered responses skipped due to non-`2xx`/`3xx` status when `only_on_success` is active.
    #[get(type(copy))]
    pub(crate) skipped_status: u64,
    /// Total matched/triggered responses skipped due to insecure non-HTTPS transport when `only_on_https` is active.
    #[get(type(copy))]
    pub(crate) skipped_insecure: u64,
    /// Total matched/triggered responses skipped because `Clear-Site-Data` was already present with `skip_if_present`.
    #[get(type(copy))]
    pub(crate) skipped_present: u64,
    /// Total responses emitting the `"*"` wildcard directive.
    #[get(type(copy))]
    pub(crate) wildcard_emitted: u64,
}

/// Thread-safe cloneable handle to a compiled W3C `Clear-Site-Data` policy engine.
#[derive(Clone)]
pub struct ClearSiteDataEngine {
    /// Shared immutable compiled policy state.
    pub(crate) inner: Arc<ClearSiteDataEngineInner>,
}

/// Process-wide lifecycle and per-request [`Context`] helper namespace for `hyperlane-plugin-clear-site-data`.
pub struct ClearSiteDataPlugin;

/// Opt-in request middleware [`ServerHook`] registered at priority `-63`.
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-63)]
pub struct ClearSiteDataRequestHook;

/// Opt-in response middleware [`ServerHook`] registered at priority `-42`.
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-42)]
pub struct ClearSiteDataResponseHook;

/// Cache-line-aligned atomic telemetry stripe preventing cross-core false sharing.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct ClearSiteDataTelemetryStripe {
    /// Total requests inspected.
    pub(crate) total_requests: AtomicU64,
    /// Total requests matching a path rule.
    pub(crate) rule_matched: AtomicU64,
    /// Total responses triggered dynamically via `Context`.
    pub(crate) dynamic_triggered: AtomicU64,
    /// Total responses where `Clear-Site-Data` was injected.
    pub(crate) headers_injected: AtomicU64,
    /// Responses skipped for status code.
    pub(crate) skipped_status: AtomicU64,
    /// Responses skipped for insecure transport.
    pub(crate) skipped_insecure: AtomicU64,
    /// Responses skipped because header already existed.
    pub(crate) skipped_present: AtomicU64,
    /// Responses emitting wildcard `"*"`.
    pub(crate) wildcard_emitted: AtomicU64,
    /// Coalesced matched requests counter (`total_requests + rule_matched`).
    pub(crate) matched_requests: AtomicU64,
    /// Coalesced wildcard injection counter (`headers_injected + wildcard_emitted`).
    pub(crate) wildcard_injected: AtomicU64,
}

/// Precompiled path rule entry ready for zero-allocation evaluation on the hot path.
pub(crate) struct CompiledClearRule {
    /// Method bitmask filter.
    pub(crate) methods: u16,
    /// Optional required query parameter name.
    pub(crate) trigger_query_param: Option<Box<str>>,
    /// Optional required exact query parameter value.
    pub(crate) trigger_query_value: Option<Box<str>>,
    /// Optional required lowercase request header name.
    pub(crate) trigger_header_name: Option<Box<str>>,
    /// Optional required exact request header value.
    pub(crate) trigger_header_value: Option<Box<str>>,
    /// Pre-allocated `Context` attribute slot carrying [`MatchedClearDecision`] with zero per-request allocation.
    pub(crate) decision_slot: ArcAnySendSync,
}

/// Compiled prefix rule bucket ordered longest-prefix first.
pub(crate) struct CompiledPrefixClearRule {
    /// Normalized prefix string without trailing slash (except `"/"`).
    pub(crate) prefix: Box<str>,
    /// Rules sharing this exact normalized prefix (evaluated in declaration order).
    pub(crate) rules: Box<[CompiledClearRule]>,
}

/// Context-carried decision stored by [`ClearSiteDataRequestHook`] when a path rule matched.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct MatchedClearDecision {
    /// Zero-atomic static header slice for standard directives and wildcard, when available.
    pub(crate) static_header: Option<&'static str>,
    /// Pre-rendered frozen `Clear-Site-Data` header value.
    pub(crate) frozen_header: Arc<str>,
    /// Whether this decision emits `"*"`.
    pub(crate) is_wildcard: bool,
    /// Effective `only_on_success` guard from the matched rule.
    pub(crate) only_on_success: bool,
    /// Effective `only_on_https` guard from the matched rule.
    pub(crate) only_on_https: bool,
}

/// Shared immutable compiled state backing [`ClearSiteDataEngine`].
pub(crate) struct ClearSiteDataEngineInner {
    /// Bitwise OR of `methods` masks across all compiled rules for O(1) method bypass.
    pub(crate) all_rules_methods_mask: u16,
    /// Linear small-set exact-path rule buckets (`<= EXACT_LINEAR_THRESHOLD`) avoiding SipHash.
    pub(crate) exact_small: ExactRuleSmall,
    /// `O(1)` exact-path rule buckets (supporting multiple methods/triggers on the same path).
    pub(crate) exact_rules: ExactRuleMap,
    /// 256-bit mixed prefilter mask for exact-path rules.
    pub(crate) exact_rule_mask: [u64; 4],
    /// Minimum normalized length across non-root exact-path rules.
    pub(crate) exact_rule_min_len: usize,
    /// Maximum normalized length across non-root exact-path rules.
    pub(crate) exact_rule_max_len: usize,
    /// Whether exact-path rules contain root `"/"`.
    pub(crate) exact_rule_has_root: bool,
    /// Segment-bounded prefix rule buckets sorted longest-prefix first.
    pub(crate) prefix_rules: Box<[CompiledPrefixClearRule]>,
    /// 256-bit second-byte prefilter mask for `prefix_rules` (`byte[1]` after leading `'/'`).
    pub(crate) prefix_rule_mask: [u64; 4],
    /// Minimum normalized length across non-root `prefix_rules`.
    pub(crate) prefix_rule_min_len: usize,
    /// Whether `prefix_rules` contains a root `"/"` catch-all bucket.
    pub(crate) prefix_rule_has_root: bool,
    /// Fast flag skipping path rule lookup when no path rules are configured.
    pub(crate) has_rules: bool,
    /// Global default `only_on_success` guard applied to dynamic triggers.
    pub(crate) only_on_success: bool,
    /// Global default `only_on_https` guard applied to dynamic triggers.
    pub(crate) only_on_https: bool,
    /// Whether reverse-proxy scheme headers are trusted for HTTPS detection.
    pub(crate) trust_forwarded_proto: bool,
    /// Whether loopback/localhost origins satisfy `only_on_https`.
    pub(crate) allow_localhost_http: bool,
    /// Whether emission is skipped if `Clear-Site-Data` is already present.
    pub(crate) skip_if_present: bool,
    /// Header conflict resolution mode (`Replace` or `Append`).
    pub(crate) header_mode: ClearSiteDataHeaderMode,
    /// Exact excluded paths.
    pub(crate) exclude_paths: Box<[Box<str>]>,
    /// 256-bit mixed prefilter mask for `exclude_paths`.
    pub(crate) exclude_exact_mask: [u64; 4],
    /// Minimum normalized length across non-root `exclude_paths`.
    pub(crate) exclude_exact_min_len: usize,
    /// Maximum normalized length across non-root `exclude_paths`.
    pub(crate) exclude_exact_max_len: usize,
    /// Whether `exclude_paths` contains root `"/"`.
    pub(crate) exclude_exact_has_root: bool,
    /// Segment-bounded excluded path prefixes.
    pub(crate) exclude_prefixes: Box<[Box<str>]>,
    /// 256-bit second-byte prefilter mask for `exclude_prefixes` (`byte[1]` after leading `'/'`).
    pub(crate) exclude_prefix_mask: [u64; 4],
    /// Minimum normalized length across non-root `exclude_prefixes`.
    pub(crate) exclude_prefix_min_len: usize,
    /// Whether `exclude_prefixes` contains a root `"/"` catch-all exclusion.
    pub(crate) exclude_prefix_has_root: bool,
    /// Fast flag skipping exclusion checks when no exclusions are configured.
    pub(crate) has_exclusions: bool,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry: Box<[ClearSiteDataTelemetryStripe; TELEMETRY_STRIPES]>,
}
