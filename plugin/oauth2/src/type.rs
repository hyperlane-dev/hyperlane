use super::*;

/// Boxed asynchronous future returned by [`TokenIntrospector::introspect`].
pub type IntrospectFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Option<OAuth2IntrospectionRecord>, String>> + Send + 'a>>;

/// 128-bit scope bitmask supporting `O(1)` bitwise `All`/`Any` authorization checks.
pub type ScopeMask = u128;

/// Cached token introspection state shared by reference across concurrent requests.
pub(crate) type CachedPrincipalState = Result<Arc<OAuth2Principal>, OAuth2RejectReason>;

/// Outcome of a synchronous cache probe before falling back to async introspection.
pub(crate) type SyncCacheLookup =
    Result<(CachedPrincipalState, TokenSource), (String, TokenSource)>;
