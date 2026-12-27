/// Enterprise configuration presets for [`crate::AdaptiveTimeoutConfig`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdaptiveTimeoutPreset {
    /// Tight low-latency API profile (`25ms..=2s`, `250ms` cold-start, `2.0x p99`, emits headers).
    LowLatencyApi,
    /// Balanced web service profile (`100ms..=15s`, `3s` cold-start, `2.5x p99`).
    BalancedWeb,
    /// Strict edge gateway profile (`50ms..=5s`, `1s` cold-start, `1.8x p95`, emits both headers).
    StrictGateway,
    /// Tolerant batch / report profile (`500ms..=120s`, `30s` cold-start, `3.0x p99.5`, `Retry-After: 5`).
    TolerantBatch,
    /// Non-blocking audit profile (`monitor_only = true`, emits headers without enforcing `504`).
    MonitorAudit,
}

/// Outcome recorded on [`crate::AdaptiveTimeoutSummary`] during request and response processing.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum AdaptiveTimeoutAction {
    /// Request was bypassed due to disabled config or excluded path/prefix.
    #[default]
    Bypassed,
    /// Deadline budget used the cold-start `initial_timeout_ms` before `min_samples` elapsed.
    ColdStart,
    /// Deadline budget was dynamically computed from the rolling EWMA / percentile tracker.
    Adaptive,
    /// Client-supplied deadline header tightened the effective budget within `[min, effective]`.
    ClientClamped,
    /// Request exceeded its deadline and was enforced with `504 Gateway Timeout`.
    EnforcedTimeout,
    /// Request exceeded its deadline while `monitor_only` was active (response preserved).
    MonitorExceeded,
}

/// Validation, initialization, and execution errors returned by `hyperlane-plugin-adaptive-timeout`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AdaptiveTimeoutError {
    /// Invalid `min_timeout_ms`, `initial_timeout_ms`, or `max_timeout_ms` ordering or zero value.
    InvalidBounds,
    /// Configured `base_multiplier_millis` fell outside `1_000..=100_000`.
    InvalidMultiplier,
    /// Configured `target_percentile_bps` fell outside `5_000..=9_999`.
    InvalidPercentile,
    /// Configured `ewma_alpha_256` fell outside `1..=256`.
    InvalidEwmaAlpha,
    /// Configured `rolling_window_samples` was zero or smaller than `min_samples`.
    InvalidRollingWindow,
    /// Configured HTTP header name was empty or contained invalid token bytes.
    InvalidHeaderName(String),
    /// Configured path or prefix failed leading `/` or control-byte validation.
    InvalidPath(String),
    /// Two configured route rules normalized to the same prefix.
    DuplicateRouteRule(String),
    /// Configured route rules exceeded [`crate::MAX_ROUTE_RULES`].
    TooManyRouteRules,
    /// Configured `timeout_content_type` was empty or contained control bytes.
    InvalidContentType,
    /// [`crate::AdaptiveTimeoutPlugin::init`] was invoked more than once.
    AlreadyInitialized,
    /// Async operation bounded by [`crate::AdaptiveTimeoutPlugin::run_with_budget`] exceeded its deadline.
    DeadlineExceeded,
}
