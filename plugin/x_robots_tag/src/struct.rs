use super::*;

/// Bot-targeted crawler directive group (for example `gptbot: noindex`).
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct XRobotsBotRule {
    /// Target crawler user-agent token (for example `"googlebot"`, `"gptbot"`, `"claudebot"`).
    pub(crate) bot_name: String,
    /// One or more [`XRobotsDirective`] entries applied to `bot_name`.
    pub(crate) directives: Vec<XRobotsDirective>,
}

/// Declarative `X-Robots-Tag` policy combining global directives, bot-targeted rules, and wire format.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct XRobotsTagPolicy {
    /// Global directives emitted without a bot prefix (for example `noindex, nofollow`).
    pub(crate) directives: Vec<XRobotsDirective>,
    /// Bot-targeted directive groups (for example `gptbot: noindex`, `googlebot: nosnippet`).
    pub(crate) bot_rules: Vec<XRobotsBotRule>,
    /// Header emission format (`SeparateHeaders` or `CommaJoined`).
    #[get(type(copy))]
    pub(crate) header_format: XRobotsHeaderFormat,
}

/// Segment-bounded URL path prefix override rule for `X-Robots-Tag`.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct XRobotsTagPathRule {
    /// Segment-bounded URL path prefix starting with `/` (for example `"/admin"` or `"/staging"`).
    pub(crate) prefix: String,
    /// Optional diagnostic label emitted in `X-Robots-Rule` when enabled.
    pub(crate) name: String,
    /// Whether `X-Robots-Tag` stamping is active for matching paths (`false` bypasses cleanly).
    #[get(type(copy))]
    pub(crate) enabled: bool,
    /// Optional policy override applied on matching paths.
    #[get(type(clone))]
    pub(crate) policy: Option<XRobotsTagPolicy>,
    /// Optional override replacing pre-existing `X-Robots-Tag` response headers.
    #[get(type(copy))]
    pub(crate) overwrite_existing: Option<bool>,
    /// Optional response status-code filter override.
    #[get(type(copy))]
    pub(crate) status_filter: Option<XRobotsStatusFilter>,
}

/// Case-insensitive file-extension suffix override rule (for example `.pdf` or `.docx`).
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct XRobotsTagExtensionRule {
    /// File extension suffix with or without leading dot (for example `".pdf"` or `"pdf"`).
    pub(crate) extension: String,
    /// Optional diagnostic label emitted in `X-Robots-Rule` when enabled.
    pub(crate) name: String,
    /// Whether `X-Robots-Tag` stamping is active for matching extensions (`false` bypasses cleanly).
    #[get(type(copy))]
    pub(crate) enabled: bool,
    /// Optional policy override applied on matching extensions.
    #[get(type(clone))]
    pub(crate) policy: Option<XRobotsTagPolicy>,
    /// Optional override replacing pre-existing `X-Robots-Tag` response headers.
    #[get(type(copy))]
    pub(crate) overwrite_existing: Option<bool>,
    /// Optional response status-code filter override.
    #[get(type(copy))]
    pub(crate) status_filter: Option<XRobotsStatusFilter>,
}

/// Declarative configuration compiled into an immutable zero-allocation [`XRobotsTagEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct XRobotsTagConfig {
    /// Enables `X-Robots-Tag` request resolution and response stamping when `true`.
    #[get(type(copy))]
    pub(crate) enabled: bool,
    /// Default [`XRobotsTagPolicy`] applied when no staging-host, path, or extension rule matches.
    pub(crate) policy: XRobotsTagPolicy,
    /// Default response status-code filter (`SuccessAndRedirect` by default).
    #[get(type(copy))]
    pub(crate) status_filter: XRobotsStatusFilter,
    /// Replaces pre-existing `X-Robots-Tag` response headers when `true` (preserves existing when `false`).
    #[get(type(copy))]
    pub(crate) overwrite_existing: bool,
    /// Emits `X-Robots-Rule` diagnostic response header when `true`.
    #[get(type(copy))]
    pub(crate) emit_diagnostic_header: bool,
    /// Segment-bounded path prefix rules resolved longest-prefix first.
    pub(crate) path_rules: Vec<XRobotsTagPathRule>,
    /// Case-insensitive file-extension suffix rules (matched when no path rule matches).
    pub(crate) extension_rules: Vec<XRobotsTagExtensionRule>,
    /// Optional staging/preview `Host` patterns (for example `"*.staging.*"`, `"*.preview.*"`).
    pub(crate) staging_host_patterns: Vec<String>,
    /// Optional override policy applied when a staging host pattern matches (defaults to `noindex, nofollow`).
    #[get(type(clone))]
    pub(crate) staging_policy: Option<XRobotsTagPolicy>,
    /// Exact normalized request paths excluded from `X-Robots-Tag` stamping.
    pub(crate) excluded_paths: Vec<String>,
    /// Segment-bounded request path prefixes excluded from `X-Robots-Tag` stamping.
    pub(crate) excluded_prefixes: Vec<String>,
}

/// Zero-allocation copyable per-request evaluation summary stored in [`Context`] under [`ATTR_X_ROBOTS_TAG_SUMMARY`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct XRobotsTagSummary {
    /// Final execution outcome recorded for this request/response lifecycle.
    #[get(type(copy))]
    pub(crate) outcome: XRobotsOutcome,
    /// Rule layer that matched during request-phase resolution.
    #[get(type(copy))]
    pub(crate) source: XRobotsRuleSource,
    /// Matched rule index within compiled `path_rules` or `extension_rules`, if applicable.
    #[get(type(copy))]
    pub(crate) rule_index: Option<usize>,
    /// Number of `X-Robots-Tag` response header values stamped onto the response.
    #[get(type(copy))]
    pub(crate) headers_written: u16,
}

/// Point-in-time aggregated telemetry snapshot across all 32 cache-line-aligned atomic stripes.
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct XRobotsTagMetricsSnapshot {
    /// Total requests resolved by [`XRobotsTagEngine::process_request_sync`].
    #[get(type(copy))]
    pub(crate) requests_checked: u64,
    /// Total responses inspected by [`XRobotsTagEngine::process_response_sync`].
    #[get(type(copy))]
    pub(crate) responses_checked: u64,
    /// Total responses stamped with one or more `X-Robots-Tag` header values.
    #[get(type(copy))]
    pub(crate) headers_applied: u64,
    /// Total requests matched by an automatic staging-domain `Host` pattern.
    #[get(type(copy))]
    pub(crate) staging_host_matches: u64,
    /// Total requests matched by a segment-bounded [`XRobotsTagPathRule`].
    #[get(type(copy))]
    pub(crate) path_rule_matches: u64,
    /// Total requests matched by a case-insensitive [`XRobotsTagExtensionRule`].
    #[get(type(copy))]
    pub(crate) extension_rule_matches: u64,
    /// Total responses where an existing `X-Robots-Tag` header was preserved (`overwrite_existing = false`).
    #[get(type(copy))]
    pub(crate) preserved_existing: u64,
    /// Total request or response evaluations bypassed by exclusions, disabled rules, or status filters.
    #[get(type(copy))]
    pub(crate) bypassed: u64,
}

/// Cache-line-aligned atomic telemetry stripe eliminating cross-core false sharing.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct XRobotsTelemetryStripe {
    /// Total requests checked.
    pub(crate) requests_checked: AtomicU64,
    /// Total responses checked.
    pub(crate) responses_checked: AtomicU64,
    /// Total responses stamped with `X-Robots-Tag`.
    pub(crate) headers_applied: AtomicU64,
    /// Total staging-host matches.
    pub(crate) staging_host_matches: AtomicU64,
    /// Total path rule matches.
    pub(crate) path_rule_matches: AtomicU64,
    /// Total extension rule matches.
    pub(crate) extension_rule_matches: AtomicU64,
    /// Total responses preserving pre-existing `X-Robots-Tag`.
    pub(crate) preserved_existing: AtomicU64,
    /// Total bypassed or status-filtered evaluations.
    pub(crate) bypassed: AtomicU64,
}

/// Precompiled zero-allocation `X-Robots-Tag` rule carrying frozen header values.
pub(crate) struct CompiledRobotsRule {
    /// Normalized path prefix (for path rules) or lowercase `.ext` suffix (for extension rules) or `""`.
    pub(crate) pattern: Box<str>,
    /// Diagnostic label emitted in `X-Robots-Rule` when `emit_diagnostic_header` is enabled.
    pub(crate) label: Box<str>,
    /// Whether this rule stamps headers (`false` bypasses cleanly).
    pub(crate) enabled: bool,
    /// Response status-code filter for this rule.
    pub(crate) status_filter: XRobotsStatusFilter,
    /// Whether to overwrite pre-existing `X-Robots-Tag` response headers.
    pub(crate) overwrite_existing: bool,
    /// Pre-frozen `X-Robots-Tag` header value(s) stamped without heap formatting on the hot path.
    pub(crate) frozen_headers: Box<[Box<str>]>,
}

/// Shared immutable compiled state backing [`XRobotsTagEngine`].
pub(crate) struct XRobotsTagEngineInner {
    /// Master enabled flag.
    pub(crate) enabled: bool,
    /// Default compiled rule applied when no staging-host, path, or extension rule matches.
    pub(crate) default_rule: CompiledRobotsRule,
    /// Optional compiled staging-host override rule (present when `staging_host_patterns` is non-empty).
    pub(crate) staging_rule: Option<CompiledRobotsRule>,
    /// Precompiled staging-host wildcard matchers.
    pub(crate) staging_hosts: Box<[CompiledHostPattern]>,
    /// Longest-prefix-first segment-bounded path override rules.
    pub(crate) path_rules: Box<[CompiledRobotsRule]>,
    /// 256-bit prefilter mask over byte 1 of non-root path override rules.
    pub(crate) path_rule_first_mask: [u64; 4],
    /// Whether a root `"/"` path override rule exists.
    pub(crate) has_root_path_rule: bool,
    /// Minimum byte length among configured path override rules.
    pub(crate) min_path_rule_len: usize,
    /// Case-insensitive file-extension suffix override rules.
    pub(crate) extension_rules: Box<[CompiledRobotsRule]>,
    /// 256-bit prefilter mask over lowercased last byte of configured extensions.
    pub(crate) ext_last_byte_mask: [u64; 4],
    /// Minimum byte length among configured extensions (including `.`).
    pub(crate) min_ext_len: usize,
    /// Whether `XRobotsTagResponseHook` emits `X-Robots-Rule` diagnostic header.
    pub(crate) emit_diagnostic_header: bool,
    /// Linear small-set exact excluded paths (`<= LINEAR_SET_THRESHOLD`).
    pub(crate) excluded_small: Box<[Box<str>]>,
    /// `XxHash3_64` set of exact excluded paths (`> LINEAR_SET_THRESHOLD`).
    pub(crate) excluded_set: Option<HashSetXxHash3_64<String>>,
    /// Segment-bounded excluded path prefixes.
    pub(crate) excluded_prefixes: Box<[Box<str>]>,
    /// 256-bit prefilter mask over byte 1 of excluded paths and prefixes.
    pub(crate) excluded_first_mask: [u64; 4],
    /// Whether a root `"/"` exclusion exists.
    pub(crate) has_root_exclusion: bool,
    /// Fast flag skipping exclusion checks when no exclusions exist.
    pub(crate) has_exclusions: bool,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry: Box<[XRobotsTelemetryStripe; TELEMETRY_STRIPE_COUNT]>,
}

/// Thread-safe cloneable handle to a compiled zero-allocation `X-Robots-Tag` engine.
#[derive(Clone)]
pub struct XRobotsTagEngine {
    /// Shared immutable compiled state.
    pub(crate) inner: Arc<XRobotsTagEngineInner>,
}

/// Process-wide lifecycle controller and per-request [`Context`] helper facade for `hyperlane-plugin-x-robots-tag`.
pub struct XRobotsTagPlugin;

/// Opt-in request [`ServerHook`] automatically registered at priority `-149`.
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-149)]
pub struct XRobotsTagRequestHook;

/// Opt-in response [`ServerHook`] automatically registered at priority `-17`.
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-17)]
pub struct XRobotsTagResponseHook;
