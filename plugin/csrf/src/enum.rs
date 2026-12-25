/// Enforcement mode for [`super::CsrfPlugin`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum CsrfMode {
    /// Rejects requests that fail CSRF validation with the configured HTTP rejection status.
    #[default]
    Block,
    /// Evaluates requests, records telemetry and context outcome, and allows traffic to continue.
    Monitor,
}

/// `SameSite` attribute policy applied to auto-issued CSRF cookies.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum CsrfSameSite {
    /// `SameSite=Strict` — cookie never sent on cross-site requests.
    Strict,
    /// `SameSite=Lax` — cookie sent on top-level safe navigations (default).
    #[default]
    Lax,
    /// `SameSite=None` — cookie sent on cross-site requests (requires `Secure`).
    None,
}

/// Evaluation outcome recorded per request in telemetry and [`super::ATTR_CSRF_OUTCOME`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CsrfOutcome {
    /// Admitted immediately via safe HTTP method bitmask (`GET`/`HEAD`/`OPTIONS`/`TRACE`).
    AllowSafe,
    /// Admitted because the request path matched a configured exempt prefix.
    AllowExempt,
    /// Admitted after passing Fetch Metadata/Origin checks and constant-time token verification.
    AllowToken,
    /// Rejected because the CSRF cookie or submitted token was missing.
    BlockedMissing,
    /// Rejected because the CSRF token signature or double-submit match failed.
    BlockedMismatch,
    /// Rejected because `Sec-Fetch-Site`, `Origin`, or `Referer` violated origin policy.
    BlockedOrigin,
}
