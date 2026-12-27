use super::*;

/// Poll result of reading up to `bufs.len()` QUIC receive chunks paired with stream FIN status.
pub(crate) type H3ReadChunksPoll = Poll<Result<(usize, bool), io::Error>>;

/// Poll result of accepting a peer bidirectional QUIC stream and immediately polling its first chunks.
pub(crate) type H3AcceptBiReadPoll = Poll<Result<(StreamId, H3ReadChunksPoll), io::Error>>;
