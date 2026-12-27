/// Source that determined the selected canary cohort for a request.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum CanarySource {
    /// Selected by an explicit override request header (for example `X-Canary-Force`).
    OverrideHeader,
    /// Selected by an incoming sticky canary cookie.
    Cookie,
    /// Selected by deterministic `XxHash3_64` consistent-hash bucketing.
    ConsistentHash,
    /// Selected by the fallback cohort because no weighted cohort matched or no key existed.
    #[default]
    DefaultFallback,
    /// Evaluated in dry-run `monitor_only` mode without mutating upstream routing headers.
    MonitorOnly,
    /// Skipped because the request path was excluded or outside configured include rules.
    Bypassed,
}

/// Request attribute used as input to deterministic consistent-hash bucketing.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum CanaryHashKeySource {
    /// Hash a configured request header value (for example `X-User-Id`).
    Header,
    /// Hash a configured request cookie value (for example session cookie).
    Cookie,
    /// Hash the direct peer IP address from the transport stream.
    RemoteIp,
    /// Hash the incoming request path.
    Path,
    /// Hash the configured request header when present, falling back to direct peer IP.
    #[default]
    HeaderOrIp,
}

/// `SameSite` attribute emitted on sticky canary `Set-Cookie` headers.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum CanaryCookieSameSite {
    /// Emits `SameSite=Lax`.
    #[default]
    Lax,
    /// Emits `SameSite=Strict`.
    Strict,
    /// Emits `SameSite=None`.
    None,
}

/// Validation errors returned when compiling a [`CanaryHeaderConfig`](crate::CanaryHeaderConfig).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CanaryHeaderError {
    /// A cohort or fallback cohort name was empty after trimming.
    EmptyCohortName,
    /// A cohort name contained disallowed characters or exceeded length limits.
    InvalidCohortToken(String),
    /// Two configured cohorts shared the same normalized name.
    DuplicateCohort(String),
    /// No cohorts were configured.
    NoCohortsConfigured,
    /// The sum of configured cohort weights exceeded `10_000` basis points.
    WeightSumOverflow(u32),
    /// A configured HTTP header name failed RFC 9110 `tchar` validation.
    InvalidHeaderName(String),
    /// A configured cookie name failed RFC 6265 token validation.
    InvalidCookieName(String),
    /// A configured sticky cookie `Path` did not start with `'/'` or contained unsafe bytes.
    InvalidCookiePath(String),
    /// The configured consistent-hash salt was empty.
    EmptySalt,
}
