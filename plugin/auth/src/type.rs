use super::*;

/// Boxed `Send` future returned by an async [`Authenticator`].
pub type AuthFuture<'a> =
    Pin<Box<dyn Future<Output = Result<AuthPrincipal, AuthError>> + Send + 'a>>;
