use super::*;

/// A single response-mutating macro operation eligible for single-chain fusion.
pub(crate) enum ResponseOp {
    /// Sets the HTTP status code.
    StatusCode(Expr),
    /// Sets the HTTP reason phrase.
    ReasonPhrase(Expr),
    /// Sets the HTTP response version.
    Version(Expr),
    /// Clears all response headers.
    ClearHeaders,
    /// Replaces a response header (`key => value`).
    HeaderSet(Expr, Expr),
    /// Appends a response header (`key, value`).
    HeaderAdd(Expr, Expr),
    /// Sets the response body.
    Body(Expr),
}
