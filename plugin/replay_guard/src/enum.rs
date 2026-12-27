/// Curated enterprise anti-replay presets for [`ReplayGuardConfig`].
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum ReplayGuardPreset {
    /// Protects `POST`/`PUT`/`PATCH`/`DELETE` with 5-minute window, 30s skew, 16..=128 printable token nonce, and client IP scoping.
    #[default]
    StrictApiMutations,
    /// High-assurance payment profile with 60s window, 5s skew, 24..=128 hex nonce, millisecond timestamps, client IP scoping, and diagnostic header.
    PaymentHighAssurance,
    /// Inbound webhook anti-replay profile protecting `POST` with 5-minute window, 60s skew, 8..=128 printable token nonce, and second timestamps.
    WebhookAntiReplay,
    /// Non-blocking audit profile recording replay and timestamp violations in telemetry, summary, and diagnostic header without rejecting requests.
    AuditOnly,
    /// Globally disabled pass-through profile performing zero per-request work.
    Disabled,
}

/// Allowed ASCII character set enforced on incoming `X-Nonce` header values.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum NonceFormat {
    /// Printable non-whitespace ASCII token bytes (`0x21..=0x7E`).
    #[default]
    PrintableToken,
    /// Strictly hexadecimal ASCII bytes (`[0-9a-fA-F]`).
    Hex,
    /// Strictly RFC 4648 Base64URL bytes (`[a-zA-Z0-9_-]`).
    Base64Url,
}

/// Unit interpretation applied to numeric `X-Timestamp` Unix epoch values.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum TimestampUnit {
    /// Values `< 10_000_000_000` are interpreted as Unix seconds; larger values as Unix milliseconds.
    #[default]
    Auto,
    /// Always interprets timestamps as Unix epoch seconds.
    Seconds,
    /// Always interprets timestamps as Unix epoch milliseconds.
    Milliseconds,
}

/// Scoping dimension combined with the nonce hash so distinct clients or tenants never collide.
#[derive(Clone, Debug, Default, Eq, Hash, PartialEq)]
pub enum ReplayScope {
    /// Global nonce deduplication across all callers.
    #[default]
    None,
    /// Scopes each nonce to the direct client socket IP address (normalized IPv4/IPv6).
    ClientIp,
    /// Scopes each nonce to the value of a configured HTTP request header (for example `x-tenant-id` or `authorization`).
    Header(String),
}

/// Enforcement outcome recorded in [`ReplayGuardSummary`] and diagnostic headers.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum ReplayGuardAction {
    /// Request passed timestamp window and nonce uniqueness checks.
    #[default]
    Allowed,
    /// Request bypassed enforcement due to disabled config, excluded path, or unscoped HTTP method.
    Bypassed,
    /// Violation detected while `monitor_only` was enabled; request was allowed through.
    MonitorViolation,
    /// Request rejected with `400 Bad Request` due to missing or malformed nonce/timestamp.
    RejectedBadRequest,
    /// Request rejected with `401 Unauthorized` due to expired or future-skewed timestamp.
    RejectedTimestamp,
    /// Request rejected with `409 Conflict` because the nonce was already seen inside the replay window.
    RejectedReplay,
}

/// Specific anti-replay validation failure reason recorded in [`ReplayGuardSummary`].
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum ReplayRejectReason {
    /// No validation failure occurred.
    #[default]
    None,
    /// Configured nonce header was missing or empty.
    MissingNonce,
    /// Nonce length fell outside `min_nonce_len..=max_nonce_len` or contained disallowed characters.
    MalformedNonce,
    /// Configured timestamp header was missing or empty.
    MissingTimestamp,
    /// Timestamp was not a valid unsigned base-10 integer or overflowed.
    MalformedTimestamp,
    /// Request timestamp was older than `now - max_age_secs`.
    TimestampExpired,
    /// Request timestamp was further ahead than `now + max_future_skew_secs`.
    TimestampInFuture,
    /// Scoped nonce was already consumed inside the active replay window.
    NonceReplayed,
}

/// Configuration and lifecycle errors returned by [`ReplayGuardEngine::compile`] and [`ReplayGuardPlugin::init`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReplayGuardError {
    /// A configured header name was empty or contained illegal RFC 9110 token characters.
    InvalidHeaderName(String),
    /// A configured header value was empty or contained control characters.
    InvalidHeaderValue(String),
    /// An excluded path or prefix did not start with `/` or contained control characters.
    InvalidPath(String),
    /// Nonce length bounds violated `1 <= min_nonce_len <= max_nonce_len <= 512`.
    InvalidNonceBounds,
    /// `max_age_secs` or `max_tracked_nonces` was zero.
    InvalidWindowOrCapacity,
    /// [`ReplayGuardPlugin::init`] was called more than once in the same process.
    AlreadyInitialized,
}

/// Internal compiled scoping representation avoiding per-request header lowercasing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum CompiledReplayScope {
    /// Global scope without caller partitioning.
    None,
    /// Peer socket IP address scope.
    ClientIp,
    /// Lowercased request header name scope.
    Header(String),
}
