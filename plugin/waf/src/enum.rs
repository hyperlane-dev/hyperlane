/// Enforcement mode controlling how [`crate::WafEngine`] acts on matched rules.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum WafMode {
    /// Rejects matching requests with the configured HTTP status and response body.
    #[default]
    Block,
    /// Records metrics and attaches [`crate::WafMatch`] to `Context` without blocking the request.
    Monitor,
}

/// Threat classification assigned to a [`crate::WafRule`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WafCategory {
    /// SQL injection signatures.
    SqlInjection,
    /// Cross-site scripting signatures.
    CrossSiteScripting,
    /// Path traversal and local file inclusion signatures.
    PathTraversal,
    /// Operating system command injection signatures.
    CommandInjection,
    /// SSRF, XXE, and template/JNDI injection signatures.
    SsrfOrXxe,
    /// Automated vulnerability scanner `User-Agent` signatures.
    ScannerUserAgent,
    /// Application-defined custom WAF signature.
    Custom,
}

/// HTTP request component where a WAF rule matched.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WafLocation {
    /// Normalized request path.
    Path,
    /// Query parameter name or value.
    Query,
    /// General request header name or value.
    Header,
    /// Request `User-Agent` header matched against scanner signatures.
    UserAgent,
    /// Request body payload.
    Body,
}

/// Action decided by [`crate::WafEngine`] for an evaluated request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WafAction {
    /// Request passed all enabled WAF checks.
    Allow,
    /// Request bypassed inspection via an exempt path or prefix.
    Exempt,
    /// Request matched a rule while running in [`WafMode::Monitor`].
    Monitor,
    /// Request matched a rule while running in [`WafMode::Block`].
    Block,
}
