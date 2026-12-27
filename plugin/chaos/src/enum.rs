/// Operating mode governing how [`ChaosEngine`](crate::ChaosEngine) acts when a fault triggers.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ChaosMode {
    /// Injects the configured fault (abort, delay, body corruption, or headers) into live traffic.
    #[default]
    Active,
    /// Evaluates scoping and probability and records telemetry without mutating or delaying traffic.
    DryRun,
    /// Evaluates scoping and probability, records telemetry, and attaches [`ChaosDecisionRecord`](crate::ChaosDecisionRecord) in [`Context`](hyperlane::Context) without mutating traffic.
    Monitor,
}

/// Strategy used to decide whether an eligible request falls inside `fault_bps`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum ChaosSamplingStrategy {
    /// Per-thread `xoroshiro128++` zero-float basis-point sampling.
    #[default]
    Random,
    /// Deterministic sticky `XxHash3_64` sampling keyed by the named request header (falling back to request path).
    DeterministicHeader(String),
    /// Deterministic sticky `XxHash3_64` sampling keyed by the request path.
    DeterministicPath,
}

/// Supported frozen HTTP status codes for abort fault injection.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ChaosAbortStatus {
    /// `500 Internal Server Error`.
    InternalServerError,
    /// `502 Bad Gateway`.
    BadGateway,
    /// `503 Service Unavailable`.
    #[default]
    ServiceUnavailable,
    /// `504 Gateway Timeout`.
    GatewayTimeout,
    /// `429 Too Many Requests`.
    TooManyRequests,
}

/// Response body mutation applied when a corruption fault triggers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChaosCorruptKind {
    /// Truncates the response body to at most `max_bytes`.
    Truncate(usize),
    /// XORs every byte of the response body with the given non-zero bitmask (zero mask defaults to `0xff`).
    XorMask(u8),
}

/// Fault behavior injected when a request matches scoping and probability rules.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChaosFault {
    /// Immediately aborts the request with a frozen HTTP/1.1 (or H2/H3/HEAD) error status response.
    Abort(ChaosAbortStatus),
    /// Delays the request by a fixed (`min_ms == max_ms`) or bounded uniform jitter duration in milliseconds.
    Delay {
        /// Minimum injected delay in milliseconds.
        min_ms: u64,
        /// Maximum injected delay in milliseconds (`>= 1` and `>= min_ms`).
        max_ms: u64,
    },
    /// Mutates the response body in the response phase via truncation or XOR byte corruption.
    CorruptBody(ChaosCorruptKind),
    /// Injects only the configured diagnostic and custom response headers without delaying or aborting.
    InjectHeaders,
}

/// Final fault-injection decision produced by [`ChaosEngine`](crate::ChaosEngine).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChaosDecision {
    /// Active abort fault was triggered and will short-circuit the request.
    InjectedAbort(ChaosAbortStatus),
    /// Active latency fault was triggered with the selected delay in milliseconds.
    InjectedDelay(u64),
    /// Active response body corruption fault was scheduled for the response phase.
    InjectedCorrupt(ChaosCorruptKind),
    /// Active response header injection was scheduled for the response phase.
    InjectedHeaders,
    /// Fault triggered in [`ChaosMode::DryRun`] without mutating or delaying traffic.
    DryRunTriggered,
    /// Fault triggered in [`ChaosMode::Monitor`] and recorded in [`Context`](hyperlane::Context) without mutating traffic.
    Monitored,
    /// Request bypassed immediately because the lock-free kill-switch was disabled.
    BypassedKillSwitch,
    /// Request bypassed because its HTTP method was outside `allowed_methods`.
    SkippedMethod,
    /// Request bypassed by route inclusion or exclusion rules.
    SkippedRoute,
    /// Request bypassed because the opt-in `activation_header` guard did not match.
    SkippedActivation,
    /// Request bypassed because its basis-point bucket fell outside `fault_bps`.
    SkippedProbability,
}

/// Configuration and initialization errors returned by [`ChaosEngine::compile`](crate::ChaosEngine::compile) and [`ChaosPlugin::init`](crate::ChaosPlugin::init).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ChaosError {
    /// A configured route path or prefix did not start with `/` or contained control characters.
    InvalidPath(String),
    /// A configured header name was empty or contained invalid RFC 9110 `tchar` bytes.
    InvalidHeaderName(String),
    /// A configured header value contained control characters (`NUL`, `CR`, `LF`, `DEL`, or non-HTAB CTL).
    InvalidHeaderValue(String),
    /// Configured `fault_bps` exceeded [`MAX_FAULT_BPS`](crate::MAX_FAULT_BPS).
    InvalidFaultRate,
    /// Configured delay range had `max_ms == 0` or `min_ms > max_ms`.
    InvalidDelayRange,
    /// [`ChaosPlugin::init`](crate::ChaosPlugin::init) was called more than once.
    AlreadyInitialized,
}

/// Internal pending request-phase action passed from `try_handle_sync` to `handle`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ChaosPendingRequest {
    /// No pending request action (keeps reusable keep-alive slot warm).
    Idle,
    /// Send the frozen abort response and reject the request pipeline.
    Abort,
    /// Sleep for the selected duration in milliseconds before continuing.
    Delay(u64),
}

/// Internal scheduled response-phase action read by [`ChaosResponseHook`](crate::ChaosResponseHook).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ChaosPendingResponse {
    /// No pending response action (keeps reusable keep-alive slot warm).
    Idle,
    /// Corrupt the response body and stamp configured response headers.
    Corrupt(ChaosCorruptKind),
    /// Stamp configured response headers only.
    HeadersOnly,
}
