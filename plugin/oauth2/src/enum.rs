use super::*;

/// Internal result of synchronous evaluation distinguishing complete decisions from async introspection misses.
pub(crate) enum SyncEval {
    /// Request resolved synchronously (allowed or rejected).
    Done(Box<OAuth2Outcome>),
    /// Cache miss requiring asynchronous [`TokenIntrospector::introspect`] with the already-extracted token.
    NeedsAsync(String, TokenSource),
}

/// Operating mode of [`OAuth2Engine`](crate::OAuth2Engine).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum OAuth2Mode {
    /// Rejects unauthenticated or under-scoped requests with RFC 6750 `401`/`403` responses.
    #[default]
    Enforce,
    /// Evaluates tokens, records telemetry, and attaches principals when valid without blocking requests.
    Monitor,
}

/// Scope matching semantics evaluated against the 128-bit granted scope bitmask.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ScopeMatchPolicy {
    /// Caller must hold every scope required by the matched rule (`(granted & required) == required`).
    #[default]
    All,
    /// Caller must hold at least one scope required by the matched rule (`(granted & required) != 0`).
    Any,
}

/// Transport location from which an RFC 6750 Bearer access token was extracted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TokenSource {
    /// `Authorization: Bearer <token>` HTTP request header (default and recommended).
    Header,
    /// `access_token=<token>` URI query parameter (opt-in only).
    Query,
    /// `access_token=<token>` `application/x-www-form-urlencoded` body parameter (opt-in only).
    Form,
}

/// RFC 7636 PKCE code challenge transformation method.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum PkceMethod {
    /// SHA-256 digest encoded as unpadded Base64URL (`BASE64URL(SHA256(code_verifier))`).
    #[default]
    S256,
    /// Direct constant-time equality between `code_verifier` and `code_challenge`.
    Plain,
}

/// Classification of an OAuth 2.0 authentication or authorization rejection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OAuth2RejectReason {
    /// No Bearer token was provided in any enabled transport location.
    MissingToken,
    /// A Bearer token was supplied but failed RFC 6750 syntax or length validation.
    InvalidTokenFormat,
    /// Introspection reported the token as unknown or revoked.
    InvalidToken,
    /// Introspection returned an expired `exp` claim beyond allowed clock skew.
    ExpiredToken,
    /// Introspection explicitly reported `active == false`.
    InactiveToken,
    /// Introspected `iss` claim did not match the configured required issuer.
    InvalidIssuer,
    /// Introspected `aud` claims did not contain the configured required audience.
    InvalidAudience,
    /// Token was valid but did not satisfy the matched route/method scope bitmask.
    InsufficientScope,
    /// Upstream [`TokenIntrospector`](crate::TokenIntrospector) returned a transport or backend error.
    IntrospectorError,
}

/// Configuration validation and lifecycle errors for [`OAuth2Engine`](crate::OAuth2Engine) and [`OAuth2Plugin`](crate::OAuth2Plugin).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OAuth2Error {
    /// Configured `WWW-Authenticate` realm is empty or contains unsafe characters.
    InvalidRealm,
    /// Route path or prefix does not begin with `/`.
    InvalidPath(String),
    /// Configured scope token is empty or contains invalid RFC 6749 bytes.
    InvalidScope(String),
    /// Total distinct scope names across rules exceed 128-bit bitmask capacity.
    TooManyScopes,
    /// Cache capacity was configured as zero.
    InvalidCacheCapacity,
    /// [`OAuth2Plugin::init`](crate::OAuth2Plugin::init) was invoked more than once.
    AlreadyInitialized,
}
