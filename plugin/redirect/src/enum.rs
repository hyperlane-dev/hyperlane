/// HTTP redirect status codes supported by [`RedirectPlugin`].
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum RedirectStatus {
    /// `301 Moved Permanently` (legacy permanent redirect).
    MovedPermanently301,
    /// `302 Found` (legacy temporary redirect).
    Found302,
    /// `307 Temporary Redirect` (method-preserving temporary redirect).
    Temporary307,
    /// `308 Permanent Redirect` (method-preserving permanent redirect, default).
    #[default]
    Permanent308,
}

/// Operating mode for [`RedirectEngine`] and [`RedirectRequestHook`].
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum RedirectMode {
    /// Enforce redirects by transmitting the `3xx` response and short-circuiting downstream hooks.
    #[default]
    Enforce,
    /// Evaluate rules and update telemetry/context attributes without interrupting the request.
    Monitor,
}

/// Host canonicalization strategy applied during canonical URL evaluation.
#[derive(Clone, Debug, Default, Eq, Hash, PartialEq)]
pub enum HostCanonicalization {
    /// Preserve the incoming `Host` header unchanged.
    #[default]
    None,
    /// Redirect apex domains (`example.com`) to `www.example.com` (skips IPs and `localhost`).
    ForceWww,
    /// Redirect `www.` domains (`www.example.com`) to apex `example.com`.
    ForceApex,
    /// Redirect all non-matching hosts to a fixed canonical host (for example `"example.com"`).
    Fixed(String),
}

/// Trailing-slash normalization policy applied during canonical URL evaluation.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum TrailingSlashPolicy {
    /// Leave trailing slashes untouched.
    #[default]
    Preserve,
    /// Strip trailing `/` from non-root paths (`/about/` -> `/about`).
    Strip,
    /// Append trailing `/` to non-root paths (`/about` -> `/about/`).
    Enforce,
}

/// Classification of the redirect outcome evaluated for a request.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum RedirectReason {
    /// Request did not match any redirect rule or canonicalization change.
    #[default]
    None,
    /// Request matched an `O(1)` exact path redirect rule.
    ExactRule,
    /// Request matched a segment-bounded prefix trie redirect rule.
    PrefixRule,
    /// Request was upgraded from plaintext HTTP to HTTPS.
    HttpsUpgrade,
    /// Request host was canonicalized (WWW/apex/fixed host).
    HostCanonical,
    /// Request path trailing slash was normalized.
    TrailingSlash,
    /// Request was bypassed by route, method, or host exclusions.
    Skipped,
    /// Redirect was suppressed to prevent a self-redirect or hop-limit loop.
    LoopPrevented,
}

/// Configuration validation and initialization errors for [`RedirectEngine`] and [`RedirectPlugin`].
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum RedirectError {
    /// Rule source path is empty, lacks leading `/`, or contains control bytes.
    InvalidPath,
    /// Redirect target URL is empty or syntactically malformed.
    InvalidTarget,
    /// Target or host contains forbidden CRLF or ASCII control bytes.
    UnsafeHeaderValue,
    /// External, protocol-relative, or non-HTTP target was blocked by open-redirect protection.
    OpenRedirectBlocked,
    /// Two rules registered the same `(host, source)` key.
    DuplicateRule,
    /// Rules form a redirect cycle or exceed `max_redirect_chain`.
    RedirectLoop,
    /// `max_redirect_chain` was set to zero.
    ZeroMaxHops,
    /// Canonical or allowlisted host is empty or invalid.
    InvalidCanonicalHost,
    /// [`RedirectPlugin::init`] was invoked more than once.
    AlreadyInitialized,
}

/// Internal pending redirect payload passed from `try_handle_sync` to `handle`.
#[derive(Clone)]
pub(crate) enum PendingRedirect {
    /// Pre-serialized frozen HTTP/1.1 wire rule index (zero allocation on H1.1 send).
    FrozenExact(usize),
    /// Dynamically assembled redirect status and `Location` value.
    Dynamic {
        /// Redirect HTTP status code.
        status: RedirectStatus,
        /// Validated `Location` header value.
        location: String,
    },
}
