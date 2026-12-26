use super::*;

/// Result type returned by RFC 9530 HTTP digest configuration, parsing, and plugin lifecycle APIs.
pub type HttpDigestResult<T> = Result<T, HttpDigestError>;
