use super::*;

/// Extracted HTTP/2 framing metadata produced while populating a framework [`Request`] in one pass.
#[derive(Debug)]
pub(crate) struct H2PreparedRequest {
    /// Validated `content-length` header value when declared by the peer.
    pub(crate) declared_content_length: Option<usize>,
    /// Whether the request carries an unparameterized `expect: 100-continue` token.
    pub(crate) expect_continue: bool,
    /// Deferred non-framing head validation error checked after body framing completes.
    pub(crate) deferred_error: Option<RequestError>,
}
