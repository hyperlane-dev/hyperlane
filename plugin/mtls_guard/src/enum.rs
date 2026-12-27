/// Enforcement mode for [`MtlsGuardConfig`].
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum MtlsGuardMode {
    /// Rejects requests that fail mTLS verification or authorization with configured `401`/`403` responses.
    #[default]
    Block,
    /// Allows requests through while stamping diagnostic `X-Mtls-Status` headers and recording [`MtlsGuardSummary`].
    TagOnly,
}

/// Five enterprise zero-trust mTLS configuration presets for [`MtlsGuardConfig`].
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum MtlsGuardPreset {
    /// Zero-trust Envoy/Istio SPIFFE service mesh profile accepting `X-Forwarded-Client-Cert`, enforcing trusted loopback/RFC1918 proxy CIDRs, stripping spoofed headers from untrusted peers, and propagating downstream identity headers.
    #[default]
    SpiffeServiceMesh,
    /// High-assurance pinned SHA-256 client certificate fingerprint profile requiring explicit certificate pins, checking expiration, and enforcing strict `401`/`403` blocking.
    StrictPinnedFingerprints,
    /// Nginx/HAProxy ingress profile consuming `X-SSL-Client-Verify`, `X-SSL-Client-S-DN`, `X-SSL-Client-I-DN`, `X-SSL-Client-Fingerprint`, and `X-SSL-Client-Not-After` headers with expiration checks and status stamping.
    NginxIngressClientCert,
    /// Strict Envoy/Istio `X-Forwarded-Client-Cert` zero-trust profile with trusted proxy CIDR enforcement, spoof-header stripping, expiration checks, and downstream identity propagation.
    EnvoyXfccZeroTrust,
    /// Non-blocking audit profile (`monitor_only = true`) evaluating both Envoy XFCC and Nginx SSL headers, emitting `X-Mtls-Status`, and collecting telemetry without rejecting traffic.
    MonitorAudit,
}

/// Path matching semantics for [`MtlsRouteRule`].
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum MtlsPathMatch {
    /// Matches the normalized request path identically.
    #[default]
    Exact,
    /// Matches the normalized request path on a `/` segment boundary.
    Prefix,
}

/// Source of the extracted client certificate metadata.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum MtlsCertSource {
    /// No client certificate metadata header was present or accepted.
    #[default]
    None,
    /// Extracted from Envoy/Istio `X-Forwarded-Client-Cert` (`XFCC`).
    EnvoyXfcc,
    /// Extracted from Nginx/HAProxy/Cloudflare `X-SSL-Client-*` headers.
    NginxSsl,
}

/// Detailed mTLS evaluation decision recorded in [`MtlsGuardSummary`] and telemetry.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum MtlsGuardDecision {
    /// Plugin is disabled; request passed through untouched.
    #[default]
    AllowedDisabled,
    /// Request path matched global `excluded_paths` or `excluded_prefixes`.
    AllowedExcluded,
    /// Request path matched an exempt [`MtlsRouteRule`].
    AllowedExemptRoute,
    /// Client certificate passed verification and all configured identity checks.
    AllowedVerified,
    /// Client certificate satisfied a configured SPIFFE URI allow rule.
    AllowedSpiffe,
    /// Client certificate matched a pinned SHA-256 fingerprint allowlist entry.
    AllowedPinnedFingerprint,
    /// Client certificate satisfied configured Subject CN/OU/Issuer DN rules.
    AllowedSubjectMatch,
    /// Client certificate satisfied configured DNS SAN rules.
    AllowedSanMatch,
    /// Client certificate was required but missing from the request.
    BlockedMissingCert,
    /// Edge proxy reported client verification failure (`NONE` or `FAILED:...`).
    BlockedVerifyFailed,
    /// Client certificate expiration timestamp (`X-SSL-Client-Not-After`) is in the past.
    BlockedExpiredCert,
    /// Peer IP did not match `trusted_proxy_cidrs` while trusted-proxy enforcement was enabled.
    BlockedUntrustedProxy,
    /// Client certificate header (`XFCC`, fingerprint hex, or expiry date) was syntactically invalid.
    BlockedMalformedHeader,
    /// Client certificate SHA-256 fingerprint is listed in the CRL revocation blocklist.
    BlockedRevokedFingerprint,
    /// Client certificate SHA-256 fingerprint did not match the required pinned allowlist.
    BlockedUnpinnedFingerprint,
    /// Client certificate SPIFFE URI was missing or did not match any allowed SPIFFE rule.
    BlockedSpiffeDenied,
    /// Client certificate Subject CN/OU/Issuer DN did not satisfy configured allowlists.
    BlockedSubjectDenied,
    /// Client certificate DNS SAN did not satisfy configured allowlists.
    BlockedSanDenied,
}

/// Validation and lifecycle errors returned by [`MtlsGuardEngine`] and [`MtlsGuardPlugin`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MtlsGuardError {
    /// Global [`MtlsGuardPlugin`] singleton was already initialized.
    AlreadyInitialized,
    /// Configured trusted-proxy CIDR or IP string is invalid.
    InvalidCidr(String),
    /// Configured SHA-256 certificate fingerprint hex string is invalid.
    InvalidFingerprint(String),
    /// Configured SPIFFE URI rule is invalid (must start with `spiffe://<trust-domain>`).
    InvalidSpiffeRule(String),
    /// Configured path or prefix rule is invalid (must start with `/` without control bytes or spaces).
    InvalidPath(String),
    /// Configured route rule name is empty or contains invalid characters.
    InvalidRuleName(String),
    /// Configured identity match pattern (CN, OU, Issuer DN, or DNS SAN) is empty or contains control bytes.
    InvalidIdentityRule(String),
    /// Configured HTTP rejection status code is outside `400..=599`.
    InvalidStatusCode(usize),
    /// Configured `reject_content_type` is empty or contains CR/LF/control bytes.
    InvalidContentType(String),
    /// Configured route rule pattern duplicates an earlier route rule of the same match kind.
    DuplicateRouteRule(String),
}
