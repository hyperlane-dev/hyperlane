/// Directive values for the `Cross-Origin-Opener-Policy` (COOP) response header.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum CoopPolicy {
    /// Allows sharing the browsing context group with cross-origin documents (`unsafe-none`).
    #[default]
    UnsafeNone,
    /// Retains references to newly opened popups that do not set COOP (`same-origin-allow-popups`).
    SameOriginAllowPopups,
    /// Isolates the browsing context group strictly to same-origin documents (`same-origin`).
    SameOrigin,
    /// Severs opener references for cross-origin documents while permitting popups (`noopener-allow-popups`).
    NoopenerAllowPopups,
}

/// Directive values for the `Cross-Origin-Embedder-Policy` (COEP) response header.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum CoepPolicy {
    /// Permits loading cross-origin resources without explicit opt-in (`unsafe-none`).
    #[default]
    UnsafeNone,
    /// Requires all cross-origin subresources to opt in via CORP or CORS (`require-corp`).
    RequireCorp,
    /// Loads cross-origin no-cors subresources without credentials (`credentialless`).
    Credentialless,
}

/// Directive values for the `Cross-Origin-Resource-Policy` (CORP) response header.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum CorpPolicy {
    /// Restricts resource loading to same-site origins (`same-site`).
    SameSite,
    /// Restricts resource loading strictly to the same origin (`same-origin`).
    #[default]
    SameOrigin,
    /// Permits any origin to embed or load the resource (`cross-origin`).
    CrossOrigin,
}

/// Built-in cross-origin isolation deployment presets.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum CrossOriginIsolationPreset {
    /// Strict `SharedArrayBuffer` isolation: COOP `same-origin`, COEP `require-corp`, CORP `same-origin`, and `Origin-Agent-Cluster: ?1`.
    #[default]
    StrictSabIsolation,
    /// Credentialless `SharedArrayBuffer` isolation: COOP `same-origin`, COEP `credentialless`, CORP `same-origin`, and `Origin-Agent-Cluster: ?1`.
    CredentiallessIsolation,
    /// Non-enforcing audit preset emitting COOP-Report-Only `same-origin` and COEP-Report-Only `require-corp`.
    ReportOnlyAudit,
    /// Emits no cross-origin isolation headers.
    Disabled,
}

/// Path matching strategy for a [`CrossOriginIsolationRule`](crate::CrossOriginIsolationRule).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum CrossOriginIsolationPathMatch {
    /// Matches only the exact normalized request path (`O(1)` hash lookup).
    Exact,
    /// Matches the normalized path and any descendant path on a `/` segment boundary.
    #[default]
    Prefix,
}

/// Configuration validation and initialization errors for `hyperlane-plugin-cross-origin-isolation`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CrossOriginIsolationError {
    /// A configured rule path is empty, lacks a leading `/`, or contains control bytes.
    InvalidPath(String),
    /// A configured `report-to` endpoint is empty, exceeds [`MAX_REPORT_TO_ENDPOINT_LEN`](crate::MAX_REPORT_TO_ENDPOINT_LEN), or contains non-RFC 7230 `tchar` bytes.
    InvalidReportToEndpoint(String),
    /// Two path override rules share the same `(pattern, match_kind)`.
    DuplicateRule(String),
    /// [`CrossOriginIsolationPlugin::init`](crate::CrossOriginIsolationPlugin::init) was called more than once.
    AlreadyInitialized,
}
