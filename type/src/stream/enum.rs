use super::*;

/// Result of inspecting buffered WebSocket wire bytes.
pub(crate) enum WebSocketParseStep {
    /// More bytes must be read from the transport before a frame completes.
    NeedMore,
    /// A complete data message payload was reassembled and validated.
    Message(RequestBody),
    /// A control ping frame arrived and requires a matching pong reply.
    Ping(Vec<u8>),
}

/// Outcome of the zero-pool stack-buffer HTTP/1.1 read fast path.
pub(super) enum FastHttpRead {
    /// Complete request head and body were parsed with no unread trailing bytes.
    Complete,
    /// Complete request head and body were parsed; trailing pipelined bytes were moved to `leftover`.
    CompleteWithLeftover(Vec<u8>, usize, usize),
    /// Head was parsed, but fixed-length or chunked body still needs incremental reading.
    BodyPending(RequestFraming, Vec<u8>, usize),
    /// Buffered bytes did not yet contain the full header block; fall back to incremental reader.
    IncompleteHead(Vec<u8>, usize),
}
