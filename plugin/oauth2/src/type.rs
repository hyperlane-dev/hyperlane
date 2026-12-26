use super::*;

/// Boxed asynchronous future returned by [`TokenIntrospector::introspect`].
pub type IntrospectFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Option<OAuth2IntrospectionRecord>, String>> + Send + 'a>>;

/// 128-bit scope bitmask supporting `O(1)` bitwise `All`/`Any` authorization checks.
pub type ScopeMask = u128;
