use super::*;

/// Pluggable RFC 7662 / OIDC OAuth 2.0 token introspector resolving opaque or JWT access tokens.
pub trait TokenIntrospector: Send + Sync + 'static {
    /// Introspects `token` asynchronously and returns its active metadata record or `Ok(None)` when unknown.
    ///
    /// # Arguments
    ///
    /// - `&'a self` - Token introspector instance.
    /// - `&'a str` - Validated RFC 6750 Bearer access token.
    ///
    /// # Returns
    ///
    /// - `IntrospectFuture<'a>` - Future yielding `Ok(Some(record))`, `Ok(None)`, or `Err(reason)`.
    fn introspect<'a>(&'a self, token: &'a str) -> IntrospectFuture<'a>;

    /// Optional zero-future synchronous fast path for in-memory or local-verification introspectors.
    ///
    /// Returning `None` defers resolution to [`TokenIntrospector::introspect`].
    ///
    /// # Arguments
    ///
    /// - `&str` - Validated RFC 6750 Bearer access token.
    ///
    /// # Returns
    ///
    /// - `Option<Result<Option<OAuth2IntrospectionRecord>, String>>` - Immediate result when available synchronously, or `None`.
    fn introspect_sync(
        &self,
        _token: &str,
    ) -> Option<Result<Option<OAuth2IntrospectionRecord>, String>> {
        None
    }
}
