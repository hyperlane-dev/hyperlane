/// Enterprise configuration presets for [`crate::HedgedRequestConfig`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HedgedRequestPreset {
    /// Google "The Tail at Scale" default profile: adaptive p95 delay, 10% hedge ratio budget, safe methods.
    TailAtScaleP95,
    /// Aggressive read-latency cutting profile: adaptive p90 delay, 15% hedge ratio, tight 2ms..1s bounds.
    AggressiveReadP90,
    /// Conservative overload-safe profile: adaptive p99 delay, 5% hedge ratio, 16-token burst cap.
    Conservative5PctBudget,
    /// Deterministic edge profile: fixed 35ms hedge delay with 10% token budget and metadata headers.
    FixedDelayEdge,
    /// Dry-run audit profile: observes latency histogram and evaluates eligibility without issuing hedges.
    MonitorAudit,
}

/// Strategy used to compute the hedge trigger delay for a route tier.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum HedgeDelayMode {
    /// Dynamically computes hedge delay from the lock-free 32-bucket logarithmic latency histogram.
    #[default]
    Adaptive,
    /// Uses the configured constant `initial_hedge_delay_ms` delay without histogram adaptation.
    Fixed,
}

/// Eligibility and coordination outcome recorded on [`crate::HedgedRequestSummary`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum HedgeEligibility {
    /// Request was eligible and assigned an active hedge delay and budget snapshot.
    Eligible,
    /// Request was bypassed because the plugin is disabled or the path is excluded.
    #[default]
    SkippedBypass,
    /// Request method is not idempotent/safe and lacked an allowed `Idempotency-Key`.
    SkippedMethod,
    /// Request carried `Cache-Control: no-store` or `X-No-Hedge: 1`/`true`.
    SkippedOptOut,
    /// Request already carried `X-Hedge-Attempt >= 2` (prevents recursive hedge amplification).
    SkippedUpstreamProbe,
    /// Hedge token budget or in-flight circuit-breaker cap was exhausted.
    ThrottledBudget,
    /// Request was eligible under `monitor_only` dry-run mode (no secondary attempt dispatched).
    MonitorOnly,
}

/// Winner classification returned by [`crate::HedgedRequestPlugin::execute_hedged`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HedgeExecutionWinner {
    /// Primary attempt completed before the hedge delay elapsed or won the race.
    Primary,
    /// Secondary hedged attempt completed first and won the tail-latency race.
    Hedge,
}

/// Validation and initialization errors returned by `hyperlane-plugin-hedged-request`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HedgedRequestError {
    /// Invalid `min_hedge_delay_ms`, `initial_hedge_delay_ms`, or `max_hedge_delay_ms` ordering or zero value.
    InvalidDelayBounds,
    /// Configured `target_quantile_bps` fell outside `5_000..=9_999`.
    InvalidQuantile,
    /// Configured `rolling_window_samples` was zero or smaller than `min_samples`.
    InvalidRollingWindow,
    /// Configured `max_hedge_ratio_bps` fell outside `1..=5_000`.
    InvalidHedgeRatio,
    /// Configured `budget_burst_tokens` or `max_inflight_hedges` was zero.
    InvalidBudgetCap,
    /// Configured `deadline_budget_ms` was zero.
    InvalidDeadlineBudget,
    /// Configured `max_attempts` fell outside `2..=4`.
    InvalidMaxAttempts,
    /// Configured `allowed_methods` bitmask was empty (`0`).
    EmptyMethodMask,
    /// Configured HTTP header name was empty or contained invalid token bytes.
    InvalidHeaderName(String),
    /// Configured path or prefix failed leading `/` or control-byte validation.
    InvalidPath(String),
    /// Two configured route rules normalized to the same prefix.
    DuplicateRouteRule(String),
    /// Configured route rules exceeded [`crate::MAX_ROUTE_RULES`].
    TooManyRouteRules,
    /// [`crate::HedgedRequestPlugin::init`] was invoked more than once.
    AlreadyInitialized,
}
