use super::*;

/// Poll result of reading up to `bufs.len()` QUIC receive chunks paired with stream FIN status.
pub(crate) type H3ReadChunksPoll = Poll<Result<(usize, bool), io::Error>>;

/// Poll result of accepting a peer bidirectional QUIC stream and immediately polling its first chunks.
pub(crate) type H3AcceptBiReadPoll = Poll<Result<(StreamId, H3ReadChunksPoll), io::Error>>;

/// Endpoint state passed when accepting a new incoming QUIC connection.
pub(super) type H3NewConnState<'a> = (
    &'a ConnectionEnv,
    &'a Arc<H3SharedUdp>,
    &'a Arc<H3EndpointInbox>,
    &'a mut Vec<Option<H3EndpointConn>>,
    &'a mut Vec<JoinHandle<()>>,
);
