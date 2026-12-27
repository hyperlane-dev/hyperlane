/// All 8 W3C Referrer Policy directive tokens.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum ReferrerPolicyDirective {
    /// Never send the `Referer` header (`no-referrer`).
    NoReferrer,
    /// Send full URL on same security level, omit on HTTPS-to-HTTP downgrade (`no-referrer-when-downgrade`).
    NoReferrerWhenDowngrade,
    /// Send only the ASCII serialized origin (`origin`).
    Origin,
    /// Send full URL on same-origin and origin only on cross-origin (`origin-when-cross-origin`).
    OriginWhenCrossOrigin,
    /// Send full URL on same-origin, omit on cross-origin (`same-origin`).
    SameOrigin,
    /// Send origin on same security level, omit on HTTPS-to-HTTP downgrade (`strict-origin`).
    StrictOrigin,
    /// Send full URL on same-origin, origin on cross-origin without downgrade, omit on downgrade (`strict-origin-when-cross-origin`).
    #[default]
    StrictOriginWhenCrossOrigin,
    /// Always send the full URL (`unsafe-url`).
    UnsafeUrl,
}

/// Curated W3C Referrer Policy configuration presets.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum ReferrerPolicyPreset {
    /// Maximum privacy: emits `no-referrer`.
    StrictPrivacy,
    /// Modern browser-aligned default: emits `strict-origin-when-cross-origin`.
    #[default]
    BalancedDefault,
    /// Same-origin isolation: emits `same-origin`.
    SameOriginOnly,
    /// Multi-token fallback chain: emits `no-referrer-when-downgrade, strict-origin-when-cross-origin`.
    LegacyFallback,
}

/// Path matching strategy for [`ReferrerPolicyPathRule`] and [`ReferrerGuardPathRule`].
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum ReferrerPolicyPathMatch {
    /// Matches only the exact normalized request path.
    #[default]
    Exact,
    /// Matches the prefix or any path starting with `prefix/` (segment-bounded).
    Prefix,
}

/// Enforcement mode for the optional inbound `Referer` origin/hotlink guard.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum ReferrerGuardMode {
    /// Inbound `Referer` origin guard is disabled (zero-overhead default).
    #[default]
    Disabled,
    /// Evaluates inbound `Referer` headers and records telemetry/decisions without blocking requests.
    ReportOnly,
    /// Rejects disallowed inbound `Referer` origins with the configured status (default `403 Forbidden`).
    Enforce,
}

/// Decision recorded by the inbound `Referer` origin/hotlink guard for one request.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum ReferrerGuardDecision {
    /// Inbound `Referer` guard is disabled.
    #[default]
    GuardDisabled,
    /// Request path or method is outside the configured guard scope.
    AllowedExempt,
    /// Request omitted `Referer` and `allow_missing_referer` is enabled.
    AllowedMissing,
    /// Inbound `Referer` origin host matched the request `Host` header.
    AllowedSameHost,
    /// Inbound `Referer` origin matched an explicit entry in `allowed_origins`.
    AllowedOrigin,
    /// Inbound `Referer` was missing, malformed, or disallowed under [`ReferrerGuardMode::ReportOnly`].
    BlockedReportOnly,
    /// Inbound `Referer` was missing, malformed, or disallowed and terminated under [`ReferrerGuardMode::Enforce`].
    BlockedEnforced,
}

/// Validation and lifecycle errors returned by [`ReferrerPolicyEngine`] and [`ReferrerPolicyPlugin`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReferrerPolicyError {
    /// A configured directive list was empty.
    EmptyDirectives,
    /// A path rule was empty, missing a leading `/`, or contained unsafe bytes.
    InvalidPathRule(String),
    /// An allowed origin string was not a valid `http://` or `https://` origin.
    InvalidOrigin(String),
    /// A configured rejection status code fell outside `400..=599`.
    InvalidRejectStatus(usize),
    /// A configured rejection header value was empty or contained unsafe control bytes.
    InvalidHeaderValue(String),
    /// A guard path rule specified an empty HTTP method bitmask.
    EmptyMethodMask,
    /// [`ReferrerPolicyPlugin::init`] was called more than once in the same process.
    AlreadyInitialized,
}
