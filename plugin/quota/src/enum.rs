/// Enforcement mode governing [`QuotaPlugin`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum QuotaMode {
    /// Rejects over-budget requests with `429 Too Many Requests` and `Retry-After`.
    #[default]
    Block,
    /// Evaluates quota, emits headers, and records telemetry without blocking requests.
    Monitor,
}

/// Evaluation outcome produced by [`QuotaPlugin`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QuotaOutcome {
    /// Request admitted within nominal plan budget.
    Allowed,
    /// Request admitted within budget after crossing `soft_warn_bps`.
    Warned,
    /// Request admitted within configured `overage_limit` beyond nominal budget.
    OverageAllowed,
    /// Request rejected because usage plus route cost exceeded `budget + overage_limit`.
    Rejected,
    /// Request bypassed via an exempt prefix.
    Bypassed,
}

/// Configuration validation errors returned by [`QuotaPlugin::compile`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QuotaError {
    /// A [`QuotaPlan`] was registered with an empty name.
    EmptyPlanName,
    /// A [`QuotaPlan`] specified `window_secs == 0`.
    InvalidWindowSecs,
    /// A [`QuotaPlan`] specified `budget == 0`.
    InvalidBudget,
    /// A [`QuotaPlan`] specified `soft_warn_bps > 10_000`.
    InvalidSoftWarnBps,
    /// [`QuotaConfig`] contained zero plans.
    NoPlansConfigured,
    /// [`QuotaConfig::default_plan`] did not match any registered plan.
    UnknownDefaultPlan,
    /// A [`RouteCost`] rule had an empty path.
    EmptyRoutePath,
    /// A [`RouteCost`] rule or `default_cost` specified zero cost.
    InvalidRouteCost,
}
