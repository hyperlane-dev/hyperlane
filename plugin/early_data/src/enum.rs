/// Operating mode governing RFC 8470 TLS 0-RTT Early Data enforcement.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum EarlyDataMode {
    /// Rejects all `Early-Data: 1` requests (even safe methods) unless overridden by an `Allow` or `Bypass` path rule.
    Strict,
    /// Permits `Early-Data: 1` on configured safe HTTP methods and rejects unsafe methods with `425 Too Early`.
    #[default]
    AllowSafe,
    /// Never rejects requests; records `monitored_unsafe` telemetry for requests that would otherwise receive `425`.
    Monitor,
}

/// Matching strategy for an [`crate::EarlyDataPathRule`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EarlyDataPathMatch {
    /// Matches when the request path equals `path` exactly.
    Exact,
    /// Matches on a segment boundary (`path` or `path/...`), evaluated longest-prefix first.
    Prefix,
}

/// Policy action applied when an [`crate::EarlyDataPathRule`] matches a request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EarlyDataPathAction {
    /// Explicitly permits `Early-Data: 1` requests even on unsafe methods, with query strings, or in `Strict` mode.
    Allow,
    /// Explicitly rejects `Early-Data: 1` requests even on safe methods (for example `/auth/` or `/payment/`).
    Reject,
    /// Completely bypasses early-data enforcement and `Vary: Early-Data` injection for this path.
    Bypass,
}

/// Response wire format used for pre-baked `425 Too Early` rejections.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum EarlyDataResponseFormat {
    /// Emits `application/json; charset=utf-8` (`{"error":"too_early","status":425,"message":"..."}`).
    #[default]
    Json,
    /// Emits `text/plain; charset=utf-8` with the configured rejection message.
    PlainText,
}

/// Controls when [`crate::EarlyDataResponseHook`] injects `Vary: Early-Data`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum EarlyDataVaryPolicy {
    /// Injects `Vary: Early-Data` on all non-bypassed responses (RFC 8470 §5.2 safe default).
    #[default]
    Always,
    /// Injects `Vary: Early-Data` only when the request carried an `Early-Data` header.
    WhenEarlyDataPresent,
    /// Never modifies the response `Vary` header.
    Disabled,
}

/// Per-request RFC 8470 evaluation decision stored in [`hyperlane::Context`] under [`crate::ATTR_EARLY_DATA_DECISION`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum EarlyDataDecision {
    /// Request did not carry an `Early-Data` header.
    #[default]
    NotEarlyData,
    /// Request arrived with `Early-Data: 1` and was permitted by the safe-method allowlist.
    AllowedSafe,
    /// Request arrived with `Early-Data: 1` and was explicitly permitted by an [`crate::EarlyDataPathRule`].
    AllowedByRule,
    /// Request arrived with `Early-Data: 1` and was rejected with `425 Too Early`.
    RejectedTooEarly,
    /// Request carried a malformed `Early-Data` header value and was rejected with `425 Too Early`.
    RejectedMalformed,
    /// Request arrived with unsafe `Early-Data: 1` in `Monitor` mode and was allowed through.
    MonitoredUnsafe,
    /// Request carried a malformed `Early-Data` header in `Monitor` mode (or when malformed rejection is disabled).
    MonitoredMalformed,
    /// Request matched a `Bypass` path rule and skipped early-data checks.
    Bypassed,
}

/// Configuration or initialization error returned by [`crate::EarlyDataEngine::try_new`] and [`crate::EarlyDataPlugin::init`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EarlyDataError {
    /// A path rule does not start with `'/'` or contains control/non-printable ASCII characters.
    InvalidPath(String),
    /// The configured `425 Too Early` rejection message is empty or contains non-printable ASCII characters.
    InvalidRejectedMessage,
    /// [`crate::EarlyDataPlugin::init`] was called after the global singleton was already installed.
    AlreadyInitialized,
}

/// Parsed RFC 8470 `Early-Data` request header state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum EarlyDataHeaderState {
    /// No `Early-Data` header was present on the request.
    Absent,
    /// Valid RFC 8470 `Early-Data: 1` header was present.
    ValidOne,
    /// At least one `Early-Data` header carried an invalid value.
    Malformed,
}
