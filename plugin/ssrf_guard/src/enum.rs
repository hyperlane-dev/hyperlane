/// Built-in OWASP SSRF deployment presets for `hyperlane-plugin-ssrf-guard`.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum SsrfGuardPreset {
    /// Strict cloud edge preset: HTTPS-only, ports `[443]`, blocks cloud IMDS, private/loopback/link-local/reserved IPs, userinfo, and emits `X-SSRF-Guard` with `403 Forbidden`.
    #[default]
    StrictCloudEdge,
    /// Standard webhook preset: permits `http:` and `https:` on ports `[80, 443]`, blocks cloud IMDS, private/loopback/link-local/reserved IPs, userinfo, and rejects with `400 Bad Request`.
    WebhookStandard,
    /// Internal service-mesh preset: permits RFC 1918 private networks on `http:`/`https:`, while still blocking cloud metadata (`169.254.169.254`, `fd00:ec2::254`, etc.), loopback, link-local, userinfo, and non-HTTP schemes.
    InternalMesh,
    /// Non-blocking audit preset: evaluates strict SSRF rules, records `Monitored` telemetry and `SsrfGuardSummary`, and emits `X-SSRF-Guard: monitor`.
    AuditOnly,
    /// Disabled pass-through preset performing no SSRF inspection and emitting no diagnostic headers.
    Disabled,
}

/// HTTP error status emitted when an SSRF payload is blocked.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum SsrfGuardRejectStatus {
    /// `400 Bad Request` (malformed or disallowed target URL rejection).
    BadRequest400,
    /// `403 Forbidden` (default OWASP SSRF security-policy denial).
    #[default]
    Forbidden403,
}

/// Path matching strategy for an [`SsrfGuardPathRule`](crate::SsrfGuardPathRule).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum SsrfGuardPathMatch {
    /// Matches only the exact normalized request path (`O(1)` hash lookup).
    Exact,
    /// Matches the normalized path and any descendant path on a `/` segment boundary.
    #[default]
    Prefix,
}

/// Request evaluation outcome recorded inside [`SsrfGuardSummary`](crate::SsrfGuardSummary).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum SsrfGuardOutcome {
    /// All inspected target URLs passed configured SSRF checks (or no target URL parameters/headers were present).
    #[default]
    Allowed,
    /// An SSRF threat was detected under `monitor_only` audit mode and allowed through.
    Monitored,
    /// An SSRF threat was detected and blocked with `400 Bad Request` or `403 Forbidden`.
    Blocked,
    /// Request bypassed inspection (disabled policy, excluded path/prefix, or excluded HTTP method).
    Bypassed,
}

/// Specific OWASP SSRF threat classification returned by inspection and telemetry.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum SsrfGuardThreat {
    /// Non-HTTP(S) scheme (`file:`, `gopher:`, `dict:`, `ftp:`, `ldap:`, `javascript:`, `data:`) or `http:` when HTTPS-only.
    DisallowedScheme,
    /// URL authority contains `@` userinfo spoofing (e.g. `allowed.com@169.254.169.254`).
    UserinfoSpoofing,
    /// Target URL contains CRLF, NUL, ASCII control characters, whitespace, or raw backslash smuggling.
    ControlOrInjection,
    /// Target URL byte length exceeded `max_url_length`.
    UrlTooLong,
    /// Target URL is structurally malformed (missing host, invalid port, unclosed IPv6 bracket).
    MalformedUrl,
    /// Target points to a cloud instance metadata endpoint (`169.254.169.254`, `169.254.170.2`, `100.100.100.200`, `fd00:ec2::254`, `metadata.google.internal`, `metadata.goog`, `instance-data`, `metadata.azure.internal`, `metadata.tencentyun.com`).
    CloudMetadataHost,
    /// Target resolves to loopback (`127.0.0.0/8`, `::1`, `localhost`, `*.localhost`, or obfuscated/IPv4-mapped equivalents).
    LoopbackAddress,
    /// Target resolves to link-local (`169.254.0.0/16`, `fe80::/10`, `*.local`).
    LinkLocalAddress,
    /// Target resolves to private/internal address space (RFC 1918, RFC 6598 CGNAT, IPv6 ULA `fc00::/7`, `*.internal`).
    PrivateNetworkAddress,
    /// Target resolves to unspecified (`0.0.0.0/8`, `::`), multicast (`224.0.0.0/4`, `ff00::/8`), documentation, benchmark, or reserved ranges.
    UnspecifiedOrReservedAddress,
    /// Target host matched `blocked_hosts` or failed a non-empty `allowed_hosts` allowlist.
    BlockedHost,
    /// Target port is not permitted by a non-empty `allowed_ports` policy.
    DisallowedPort,
}

/// Configuration validation and initialization errors for `hyperlane-plugin-ssrf-guard`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SsrfGuardError {
    /// A configured rule or exclusion path lacks a leading `/` or contains control/whitespace/backslash bytes.
    InvalidPath(String),
    /// A configured `allowed_hosts` or `blocked_hosts` entry is empty or malformed.
    InvalidHostPattern(String),
    /// A configured URL-bearing query parameter name is empty or contains invalid bytes.
    InvalidParamName(String),
    /// A configured URL-bearing header name is empty or contains invalid bytes.
    InvalidHeaderName(String),
    /// A configured `max_url_length` is zero or exceeds [`MAX_CONFIGURABLE_URL_LENGTH`](crate::MAX_CONFIGURABLE_URL_LENGTH).
    InvalidMaxUrlLength(usize),
    /// Two path override rules share the same `(pattern, match_kind)`.
    DuplicateRule(String),
    /// [`SsrfGuardPlugin::init`](crate::SsrfGuardPlugin::init) was called more than once.
    AlreadyInitialized,
}
