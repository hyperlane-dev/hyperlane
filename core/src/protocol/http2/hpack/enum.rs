use super::*;

/// Failure modes produced while decoding an RFC 7541 HPACK request header block.
#[derive(Debug)]
pub(crate) enum HpackDecodeError {
    /// Connection-fatal HPACK compression error requiring `GOAWAY(COMPRESSION_ERROR)`.
    Compression,
    /// Semantic HTTP/2 request header or limit violation answered via framework error hooks.
    Request(RequestError),
}
