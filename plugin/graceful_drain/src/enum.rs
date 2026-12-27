/// Configuration validation and lifecycle errors returned by `hyperlane-plugin-graceful-drain`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GracefulDrainError {
    /// A configured exempt path or prefix is empty, oversized, lacks a leading `/`, or contains control bytes.
    InvalidPath(String),
    /// A configured header name is empty, oversized, or contains non-RFC-9110 token bytes.
    InvalidHeaderName(String),
    /// A configured header value or bypass token is empty, oversized, or contains control bytes.
    InvalidHeaderValue(String),
    /// A configured rejection HTTP status code lies outside `400..=599`.
    InvalidStatusCode(usize),
    /// [`GracefulDrainPlugin::init`] was invoked after the global engine was already initialized.
    AlreadyInitialized,
}

/// Active lifecycle phase of a [`GracefulDrainEngine`].
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum DrainPhase {
    /// Normal traffic admission with zero drain side effects.
    #[default]
    Serving,
    /// Graceful drain phase admitting requests while signaling HTTP/1.1 `Connection: close` to recycle LB pools.
    SoftDraining,
    /// Hard drain phase rejecting non-exempt requests with configured `503 Service Unavailable` and `Retry-After`.
    HardDraining,
    /// Terminal drained phase rejecting all non-exempt traffic after drain completion.
    Drained,
}

/// Per-request enforcement outcome recorded inside [`GracefulDrainSummary`].
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum DrainOutcome {
    /// Request admitted normally while engine is in [`DrainPhase::Serving`].
    #[default]
    Serving,
    /// Request admitted during [`DrainPhase::SoftDraining`] (HTTP/1.1 receives `Connection: close` when configured).
    SoftDrainAllowed,
    /// Request bypassed drain enforcement via an exempt path, prefix, or HTTP method.
    ExemptBypass,
    /// Request bypassed drain enforcement via a valid constant-time bypass header token.
    BypassTokenAllowed,
    /// Request would have been rejected during hard/drained phase, but was admitted under `monitor_only`.
    MonitoredReject,
    /// Request rejected with `503` during [`DrainPhase::HardDraining`].
    HardDrainRejected,
    /// Request rejected with `503` during [`DrainPhase::Drained`].
    DrainedRejected,
    /// Middleware is disabled and acted as a transparent no-op.
    Disabled,
}

/// Curated enterprise presets for [`GracefulDrainConfig`].
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum GracefulDrainPreset {
    /// Balanced rolling-deploy profile: 30s soft drain with `Connection: close`, `/healthz`/`/readyz`/`/metrics` + `OPTIONS` exempt, `Retry-After: 30`.
    #[default]
    ZeroDowntimeRolling,
    /// Kubernetes `preStop`/SIGTERM pod termination profile: 15s soft drain auto-escalating to `503`, probe paths exempt, `X-Drain-State` enabled.
    KubernetesPodTerm,
    /// Immediate hard-drain profile rejecting new requests with `503` as soon as drain starts, keeping health probes exempt.
    ImmediateHardDrain,
    /// Non-blocking audit profile (`monitor_only = true`) recording drain telemetry and emitting diagnostic headers without rejecting requests.
    AuditOnly,
    /// Transparent disabled no-op profile bypassing all drain checks and response mutations.
    Disabled,
}
