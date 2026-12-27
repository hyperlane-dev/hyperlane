use super::*;

/// Curated RFC 6265bis cookie prefix security and hardening presets.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum CookiePrefixPreset {
    /// Strict RFC 6265bis enforcement: blocks spoofed `__Host-`/`__Secure-` cookies over plain HTTP
    /// (`400 Bad Request`), blocks malformed/CTL inbound cookies, and rejects non-compliant outbound
    /// prefixed `Set-Cookie` headers without forcing global defaults on unprefixed cookies.
    #[default]
    StrictRfc6265bis,
    /// Self-healing hardening profile: strips spoofed inbound prefix cookies over plain HTTP,
    /// strips malformed cookies, auto-hardens outbound `__Host-*`/`__Secure-*` headers, and enables
    /// global `HttpOnly`, `Secure`, and default `SameSite=Lax`.
    AutoHardenAll,
    /// Non-invasive observation mode: inspects inbound `Cookie` and outbound `Set-Cookie` headers,
    /// populates [`CookiePrefixState`], and records telemetry without blocking or mutating headers.
    AuditOnly,
    /// Pass-through disabled profile leaving all request and response cookies untouched.
    Disabled,
}

/// Action taken when inbound `__Host-*` or `__Secure-*` cookies arrive over insecure plain HTTP.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum InboundPrefixAction {
    /// Rejects the request with HTTP `400 Bad Request`.
    #[default]
    Block,
    /// Strips violating prefixed cookies from inbound `Cookie` headers while preserving safe cookies.
    Strip,
    /// Records telemetry and [`CookiePrefixState`] without blocking or mutating the request.
    AuditOnly,
    /// Skips insecure prefix checks on inbound requests.
    Disabled,
}

/// Action taken when inbound `Cookie` headers contain malformed syntax or control characters.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum MalformedCookieAction {
    /// Rejects the request with HTTP `400 Bad Request`.
    #[default]
    Block,
    /// Strips malformed cookie pairs while preserving valid pairs.
    Strip,
    /// Records telemetry and [`CookiePrefixState`] without blocking or mutating the request.
    AuditOnly,
    /// Skips malformed syntax and CTL checks on inbound requests.
    Disabled,
}

/// Enforcement strategy applied to outbound `Set-Cookie` headers carrying `__Host-` or `__Secure-`.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum ResponsePrefixMode {
    /// Automatically strips forbidden `Domain=`, fixes `Path=/`, and injects missing `Secure`.
    AutoHarden,
    /// Drops any outbound `Set-Cookie` header that violates RFC 6265bis prefix requirements.
    #[default]
    RejectStrip,
    /// Records telemetry without modifying or dropping outbound `Set-Cookie` headers.
    AuditOnly,
    /// Skips outbound prefix enforcement.
    Disabled,
}

/// Optional default `SameSite` directive injected onto outbound `Set-Cookie` headers when absent.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum CookieSameSite {
    /// `SameSite=Lax` (balanced CSRF protection for top-level navigations).
    #[default]
    Lax,
    /// `SameSite=Strict` (strict first-party-only cookie transmission).
    Strict,
    /// `SameSite=None` (cross-site cookie transmission; automatically enforces `Secure`).
    None,
}

/// Path matching strategy for [`CookiePrefixPathRule`].
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum CookiePrefixPathMatch {
    /// Matches only the exact normalized request path.
    #[default]
    Exact,
    /// Matches the prefix or any path starting with `prefix/` (segment-bounded).
    Prefix,
}

/// Per-path override action selected by a [`CookiePrefixPathRule`].
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum CookiePrefixPathAction {
    /// Run both inbound `Cookie` checks and outbound `Set-Cookie` enforcement/hardening.
    #[default]
    Enforce,
    /// Skip both request and response cookie prefix checks on matching paths.
    Bypass,
    /// Run inbound `Cookie` checks only; skip outbound `Set-Cookie` checks.
    RequestOnly,
    /// Skip inbound `Cookie` checks; still run outbound `Set-Cookie` checks.
    ResponseOnly,
    /// Downgrade both inbound and outbound enforcement to non-mutating audit telemetry on this path.
    AuditOnly,
}

/// Classification of the most recent inbound cookie violation observed on a request.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum CookiePrefixViolationKind {
    /// A `__Host-*` cookie arrived over an insecure plain HTTP transport.
    InsecureHostPrefix,
    /// A `__Secure-*` cookie arrived over an insecure plain HTTP transport.
    InsecureSecurePrefix,
    /// An inbound `Cookie` header contained an empty or invalid RFC 6265 cookie name or missing `=`.
    MalformedSyntax,
    /// An inbound `Cookie` header contained an illegal ASCII control byte (`< 0x20` except HTAB, or `0x7F`).
    ControlCharacter,
}

/// Validation and lifecycle errors returned by [`CookiePrefixGuardEngine`] and [`CookiePrefixGuardPlugin`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CookiePrefixError {
    /// A path rule pattern was empty, missing a leading `/`, or contained unsafe characters.
    InvalidPathRule(String),
    /// [`CookiePrefixGuardPlugin::init`] was called more than once in the same process.
    AlreadyInitialized,
}

/// Classified RFC 6265bis cookie prefix kind on a cookie name.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CookiePrefixKind {
    /// Cookie name carries no RFC 6265bis security prefix.
    None,
    /// Cookie name starts with `__Host-` (ASCII case-insensitive).
    Host,
    /// Cookie name starts with `__Secure-` (ASCII case-insensitive).
    Secure,
}

/// Internal evaluation outcome of a single outbound `Set-Cookie` header.
pub(crate) enum SetCookieDecision {
    /// Header is already compliant and requires zero mutation.
    KeepUnchanged,
    /// Header was hardened and replaced with a normalized value.
    Replace(String),
    /// Header violated prefix requirements under `RejectStrip` and must be removed.
    DropHeader,
}
