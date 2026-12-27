/// Validation and lifecycle errors returned by [`CostAttributionEngine`](crate::CostAttributionEngine) and [`CostAttributionPlugin`](crate::CostAttributionPlugin).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CostAttributionError {
    /// Configured path exclusion or route-prefix rule was empty, lacked a leading `/`, or contained unsafe bytes.
    InvalidPathRule(String),
    /// Configured route tier label was empty or contained invalid header value bytes.
    InvalidRouteTier(String),
    /// Configured route-prefix basis-points multiplier was zero.
    InvalidMultiplier,
    /// Configured tenant extractor header or cookie name was empty or contained invalid token bytes.
    InvalidExtractorName(String),
    /// Configured default tenant ID or per-tenant budget tenant ID failed validation (`1..=64` `[A-Za-z0-9._:-]`).
    InvalidTenantId(String),
    /// Configured `soft_budget_units` exceeded `hard_budget_units`.
    InvalidBudgetRange,
    /// Configured hard-budget rejection HTTP status code fell outside `400..=599`.
    InvalidRejectStatus(usize),
    /// Configured rejection `Content-Type` header value was empty or contained unsafe control bytes.
    InvalidHeaderValue(String),
    /// [`CostAttributionPlugin::init`](crate::CostAttributionPlugin::init) was called more than once in the same process.
    AlreadyInitialized,
}

/// Strategy used to extract a tenant identifier from each incoming HTTP request.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum TenantExtractor {
    /// Extract the trimmed value of a request header (for example `x-tenant-id` or `x-api-key`).
    Header(String),
    /// Extract the value of a named request cookie from the `Cookie` header.
    Cookie(String),
    /// Extract the 0-based non-empty path segment (for example segment `1` of `/tenants/acme/orders` yields `"acme"`).
    PathSegment(usize),
}

/// Five enterprise FinOps presets compiled into [`CostAttributionConfig`](crate::CostAttributionConfig).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum CostAttributionPreset {
    /// Balanced multi-tenant SaaS API metering (`x-tenant-id`, tiered `/api/search` and `/api/export` multipliers, `5xx` waived).
    #[default]
    SaasApiTiered,
    /// Egress-dominated CDN/asset chargeback emphasizing response KiB metering with `/media` override.
    EgressMeteredCdn,
    /// Compute-intensive AI/ML inference metering weighting wall-clock compute milliseconds and `/v1/inference` + `/v1/embeddings` tiers.
    ComputeHeavyAi,
    /// Strict prepaid per-tenant budget enforcement with soft warning (`800_000`) and hard `402 Payment Required` ceiling (`1_000_000`).
    StrictPrepaidBudget,
    /// Non-blocking FinOps audit mode evaluating budgets and recording ledger/telemetry without rejecting traffic.
    MonitorAudit,
}

/// Final per-request policy decision recorded on [`CostAttributionSummary`](crate::CostAttributionSummary).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum CostAttributionDecision {
    /// Passed through because the plugin configuration is disabled.
    #[default]
    AllowDisabled,
    /// Passed through because the active request was explicitly bypassed via [`CostAttributionPlugin::bypass_request`](crate::CostAttributionPlugin::bypass_request).
    AllowBypassed,
    /// Passed through because the request path matched `excluded_paths` or `excluded_prefixes`.
    AllowExcludedPath,
    /// Request metered normally within configured tenant budget ceilings.
    MeteredWithinBudget,
    /// Request metered and allowed while flagging that the tenant reached or exceeded its soft budget threshold.
    MeteredSoftWarning,
    /// Hard budget ceiling observed under `monitor_only` mode without blocking the request.
    MonitoredHardExceeded,
    /// Request rejected before route execution because the tenant exhausted its hard budget ceiling.
    RejectedHardBudget,
}
