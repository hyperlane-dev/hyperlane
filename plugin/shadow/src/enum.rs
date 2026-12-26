/// Operating mode governing how [`ShadowEngine`](crate::ShadowEngine) handles sampled requests.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ShadowMode {
    /// Transforms headers and enqueues cloned requests into the lock-free bounded shadow queue.
    #[default]
    Active,
    /// Evaluates scoping and sampling and updates telemetry without cloning or enqueuing payloads.
    DryRun,
    /// Evaluates scoping and sampling, updates telemetry, and records [`ShadowDecisionRecord`](crate::ShadowDecisionRecord) in [`Context`](hyperlane::Context) without enqueuing.
    Monitor,
}

/// Strategy used to decide whether an eligible request falls inside `sample_bps`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum ShadowSamplingStrategy {
    /// Per-thread `xoroshiro128++` zero-float basis-point sampling.
    #[default]
    Random,
    /// Deterministic sticky `XxHash3_64` sampling keyed by the named request header (falling back to request path).
    DeterministicHeader(String),
    /// Deterministic sticky `XxHash3_64` sampling keyed by the request path.
    DeterministicPath,
}

/// Final shadowing decision produced by [`ShadowEngine::evaluate`](crate::ShadowEngine::evaluate).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ShadowDecision {
    /// Request was transformed and enqueued into the lock-free shadow dispatch queue.
    Mirrored,
    /// Request matched sampling criteria in [`ShadowMode::DryRun`] without enqueuing.
    DryRunMirrored,
    /// Request matched sampling criteria in [`ShadowMode::Monitor`] without enqueuing.
    Monitored,
    /// Request was sampled in [`ShadowMode::Active`] but dropped immediately because the bounded queue was full.
    DroppedFull,
    /// Request was bypassed because its sampling bucket fell outside `sample_bps`.
    SkippedSample,
    /// Request was bypassed by route inclusion or exclusion rules.
    SkippedRoute,
    /// Request was bypassed because its HTTP method was not enabled in `allowed_methods`.
    SkippedMethod,
    /// Request was bypassed because one or more `required_headers` did not match.
    SkippedHeader,
    /// Request was bypassed because its body exceeded `max_body_bytes`.
    SkippedBodyTooLarge,
    /// Request was bypassed because it already carried the shadow marker header (loop prevention).
    SkippedLoop,
}

/// Configuration and initialization errors returned by [`ShadowEngine::compile`](crate::ShadowEngine::compile) and [`ShadowPlugin::init`](crate::ShadowPlugin::init).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ShadowError {
    /// The configured shadow target URI was empty or contained invalid characters.
    InvalidTarget(String),
    /// A configured route path or prefix did not start with `/` or contained control characters.
    InvalidPath(String),
    /// A configured header name was empty or contained invalid RFC 9110 `tchar` bytes.
    InvalidHeaderName(String),
    /// A configured header value contained control characters (`NUL`, `CR`, `LF`, `DEL`, or non-HTAB CTL).
    InvalidHeaderValue(String),
    /// Configured `sample_bps` exceeded [`MAX_SAMPLE_BPS`](crate::MAX_SAMPLE_BPS).
    InvalidSampleRate,
    /// Configured `queue_capacity` was zero.
    InvalidQueueCapacity,
    /// [`ShadowPlugin::init`](crate::ShadowPlugin::init) was called more than once.
    AlreadyInitialized,
}
