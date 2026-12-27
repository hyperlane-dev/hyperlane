/// Verification policy governing how peer CIDR and edge secrets are combined.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum OriginShieldMode {
    /// Require only that the connecting peer IP matches a trusted edge CIDR (or loopback if enabled).
    CidrOnly,
    /// Require only a valid static edge secret or HMAC-SHA256 timestamped signature.
    SecretOnly,
    /// Require both a trusted peer CIDR and a valid edge secret or HMAC-SHA256 signature.
    #[default]
    CidrAndSecret,
    /// Accept the request when either the peer CIDR or the edge secret/HMAC succeeds.
    CidrOrSecret,
    /// Exempt matching routes completely from origin-shield verification.
    Exempt,
}

/// Action taken when a request fails origin-shield verification (unless `monitor_only` is enabled).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum OriginShieldAction {
    /// Immediately reject the request with the configured status and pre-frozen wire frame.
    #[default]
    Block,
    /// Record telemetry and tag the summary/response header while allowing the request to continue.
    TagOnly,
}

/// Detailed verification outcome recorded in [`OriginShieldSummary`](crate::OriginShieldSummary).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum OriginShieldDecision {
    /// Request passed all required origin-shield checks.
    #[default]
    Verified,
    /// Request bypassed origin shielding because the engine is disabled.
    BypassDisabled,
    /// Request bypassed origin shielding via an `Exempt` per-route override.
    BypassExemptRoute,
    /// Request bypassed origin shielding via explicit [`OriginShieldPlugin::bypass_request`](crate::OriginShieldPlugin::bypass_request).
    BypassManual,
    /// Request failed peer CIDR verification.
    RejectedCidr,
    /// Request failed static shared-secret verification.
    RejectedSecret,
    /// Request failed HMAC-SHA256 signature verification (missing, malformed, or digest mismatch).
    RejectedHmacInvalid,
    /// Request failed HMAC-SHA256 anti-replay timestamp skew verification.
    RejectedHmacExpired,
    /// Request failed verification while `monitor_only` dry-run mode was active.
    MonitorViolation,
}

/// Built-in enterprise configuration presets for [`OriginShieldConfig`](crate::OriginShieldConfig).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OriginShieldPreset {
    /// Cloudflare edge CIDRs + mandatory `X-Origin-Shield-Secret` + header hygiene.
    CloudflareStrictDualGate,
    /// AWS CloudFront dual-key `X-Origin-Verify` rotation with secret stripping.
    AwsCloudfrontSecretRotation,
    /// Fastly edge CIDRs + HMAC-SHA256 timestamped anti-replay signatures.
    FastlyEdgeCidrAndHmac,
    /// Strict dual-gate returning stealth `404 Not Found` and suppressing shield status headers.
    Stealth404OriginLock,
    /// Non-blocking `monitor_only` audit preset for safe rollout visibility.
    MonitorAudit,
}

/// Validation and lifecycle errors returned by [`OriginShieldEngine`](crate::OriginShieldEngine) and [`OriginShieldPlugin`](crate::OriginShieldPlugin).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OriginShieldError {
    /// A configured IPv4 or IPv6 CIDR entry could not be parsed.
    InvalidCidr(String),
    /// A configured HTTP header name failed RFC 9110 token validation.
    InvalidHeaderName(String),
    /// A configured HTTP header value failed RFC 9110 field-value validation.
    InvalidHeaderValue(String),
    /// A configured route path rule was empty, malformed, or lacked a leading `/`.
    InvalidPathRule(String),
    /// Configured rejection status code was outside `400..=599`.
    InvalidRejectStatus(usize),
    /// A configured secret string was empty.
    EmptySecret,
    /// Secret verification is required by the active mode or route rule, yet no secret was configured.
    MissingSecret,
    /// CIDR verification is required by the active mode or route rule, yet no trusted CIDRs or loopback allowance were configured.
    MissingCidr,
    /// Global [`OriginShieldPlugin::init`](crate::OriginShieldPlugin::init) was invoked after an engine was already installed.
    AlreadyInitialized,
}

/// Internal result of secret or HMAC-SHA256 verification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SecretCheckOutcome {
    /// Verified using the primary static shared secret.
    PrimaryStatic,
    /// Verified using the secondary rotation static shared secret.
    SecondaryStatic,
    /// Verified using a valid timestamped HMAC-SHA256 signature.
    ValidHmac,
    /// Failed static shared-secret verification.
    InvalidStatic,
    /// Failed HMAC-SHA256 signature syntax or digest verification.
    InvalidHmac,
    /// Failed HMAC-SHA256 anti-replay clock-skew validation.
    ExpiredHmac,
}
