use super::*;

/// Weighted variant arm inside an [`ExperimentRule`].
#[derive(Clone, Debug, Eq, Getter, PartialEq)]
pub struct VariantWeight {
    /// Variant name (for example `"control"`, `"canary"`, `"treatment-b"`).
    pub(crate) name: String,
    /// Traffic share in basis points (`0..=10_000`, where `100` = `1.00%`).
    #[get(type(copy))]
    pub(crate) weight_bps: u16,
}

/// Rollout or A/B experiment definition scoped to a path prefix.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct ExperimentRule {
    /// Unique experiment or feature-flag name.
    pub(crate) name: String,
    /// Segment-bounded path prefix (`"/"` matches all routes).
    pub(crate) path_prefix: String,
    /// Weighted variant arms evaluated sequentially up to `10_000` bps.
    pub(crate) variants: Vec<VariantWeight>,
    /// Fallback variant returned when weights sum to less than `10_000`.
    pub(crate) default_variant: String,
}

/// Resolved assignment stored in [`Context`] under [`ATTR_CANARY_DECISION`].
#[derive(Clone, Debug, Eq, Getter, PartialEq)]
pub struct CanaryDecision {
    /// Name of the matched experiment.
    pub(crate) experiment: String,
    /// Selected variant name.
    pub(crate) variant: String,
    /// Basis-point bucket (`0..10_000`) computed for the request (`0` when overridden).
    #[get(type(copy))]
    pub(crate) bucket: u16,
    /// `true` when forced via the configured override header.
    #[get(type(copy))]
    pub(crate) overridden: bool,
}

/// Configuration for [`CanaryPlugin`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct CanaryConfig {
    /// Ordered experiment rules (first matching path prefix wins).
    pub(crate) experiments: Vec<ExperimentRule>,
    /// Request header supplying sticky bucketing identity (default `x-user-id`).
    pub(crate) sticky_header: String,
    /// Optional fallback cookie name supplying sticky bucketing identity.
    pub(crate) sticky_cookie: Option<String>,
    /// Optional header allowing QA/ops to force a specific variant (`x-canary-override`).
    pub(crate) override_header: Option<String>,
    /// Response header name emitting the chosen variant (empty disables response header).
    pub(crate) variant_response_header: String,
    /// Whether to append sticky header to `Vary` when a variant is emitted.
    #[get(type(copy))]
    pub(crate) emit_vary: bool,
}

/// Compiled pre-indexed experiment arm for fast O(V) bucket selection.
#[derive(Clone, Debug)]
pub(crate) struct CompiledExperiment {
    /// Experiment name.
    pub(crate) name: String,
    /// Pre-concatenated `name + 0xff` bytes for single-write prefix hashing.
    pub(crate) hash_prefix: Box<[u8]>,
    /// Normalized path prefix.
    pub(crate) prefix: String,
    /// `true` when `prefix` is the `"/"` catch-all route.
    pub(crate) is_catch_all: bool,
    /// Cumulative `(upper_exclusive_bps, variant_name)` thresholds.
    pub(crate) cumulative: Box<[(u16, String)]>,
    /// Fallback variant name.
    pub(crate) default_variant: String,
}

/// Compiled canary & feature-flag evaluation engine backing [`CanaryRequestHook`] and [`CanaryResponseHook`].
#[derive(Clone, Debug)]
pub struct CanaryPlugin {
    /// Compiled experiment rules sorted longest-prefix first.
    pub(crate) rules: Box<[CompiledExperiment]>,
    /// Fast flag set when `rules` contains a single `"/"` catch-all rule at index `0`.
    pub(crate) single_catch_all: bool,
    /// 256-bit prefilter mask over byte 1 of non-root experiment prefixes.
    pub(crate) rule_first_mask: [u64; 4],
    /// Whether any `"/"` catch-all experiment rule exists.
    pub(crate) has_catch_all_rule: bool,
    /// Minimum byte length among configured experiment prefixes.
    pub(crate) min_rule_len: usize,
    /// Lowercased sticky header name.
    pub(crate) sticky_header_lower: String,
    /// Cached optional sticky cookie name.
    pub(crate) sticky_cookie_name: Option<String>,
    /// Optional lowercased forced override header name.
    pub(crate) override_header_lower: Option<String>,
    /// Lowercased response variant header name.
    pub(crate) variant_header_lower: String,
    /// Cached flag set when `emit_vary` is enabled and `sticky_header_lower` is non-empty.
    pub(crate) emit_vary_with_sticky: bool,
}

/// Opt-in request middleware assigning deterministic experiment variants into [`Context`].
#[derive(Clone, Copy, Debug, Default)]
#[hyperlane::request_middleware(-88)]
pub struct CanaryRequestHook;

/// Opt-in response middleware emitting `X-Variant` and `Vary` headers for matched experiments.
#[derive(Clone, Copy, Debug, Default)]
#[hyperlane::response_middleware(-68)]
pub struct CanaryResponseHook;

/// Internal canary rule evaluation result prior to populating [`CanaryDecision`].
#[derive(Debug)]
pub(crate) struct CanaryRuleMatch {
    /// Matched experiment index in `CanaryPlugin::rules`.
    pub(crate) rule_idx: usize,
    /// Optional matched cumulative arm index.
    pub(crate) arm_idx: Option<usize>,
    /// Optional forced override variant string.
    pub(crate) override_variant: Option<String>,
    /// Computed basis-point bucket.
    pub(crate) bucket: u16,
    /// Whether the variant came from a forced override header.
    pub(crate) overridden: bool,
}
