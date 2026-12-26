/// Maximum number of reusable TLS record buffers kept per worker thread.
pub(crate) const MAX_POOLED_TLS_BUFFERS: usize = 64;

/// Initial byte size of pooled TLS incoming/outgoing record buffers (fits one max 16 KiB TLS record + overhead).
pub(crate) const TLS_RECORD_BUFFER_SIZE: usize = 18 * 1024;

/// Maximum incoming ciphertext buffer growth allowed during handshake or record framing.
pub(crate) const TLS_MAX_INCOMING_BUFFER: usize = 64 * 1024;

/// Maximum outgoing ciphertext buffer growth allowed before failing a stalled connection.
pub(crate) const TLS_MAX_OUTGOING_BUFFER: usize = 256 * 1024;

/// Maximum plaintext bytes encrypted into a single TLS record.
pub(crate) const TLS_MAX_PLAINTEXT_CHUNK: usize = 16 * 1024;

/// Size of the uninitialized stack buffer used for zero-pool TLS reads (stays under one 16 KiB OS page to avoid stack probes).
pub(crate) const TLS_STACK_READ_BUF_SIZE: usize = 8 * 1024;

/// Failure reported if the TCP socket accepts no bytes during TLS transmission.
pub(crate) const TLS_TRANSMIT_WRITE_ZERO: &str = "tcp write zero during tls transmit";

/// Size of the small stack buffer used to encrypt typical API/keep-alive TLS writes with minimal zeroing.
pub(crate) const TLS_SMALL_STACK_WRITE_BUF_SIZE: usize = 256;

/// Maximum plaintext length encrypted through the small stack fast path in [`TlsTransport`].
pub(crate) const TLS_SMALL_STACK_WRITE_PLAINTEXT_CAP: usize = 192;

/// Size of the stack buffer used to encrypt small TLS writes without borrowing the buffer pool.
pub(crate) const TLS_STACK_WRITE_BUF_SIZE: usize = 576;

/// Failure reported if the outgoing TLS ciphertext buffer exceeds its safety bound.
pub(crate) const TLS_OUTGOING_BUFFER_EXCEEDED: &str = "tls outgoing buffer exceeds limit";

/// Maximum plaintext length encrypted through the stack fast path in [`TlsTransport`].
pub(crate) const TLS_STACK_WRITE_PLAINTEXT_CAP: usize = 512;

/// Failure reported if the TLS peer closes TCP without sending a `close_notify` alert.
pub(crate) const TLS_PEER_CLOSED_WITHOUT_CLOSE_NOTIFY: &str =
    "tls peer closed connection without close_notify";

/// Failure reported if incoming handshake or record bytes exceed the safety bound.
pub(crate) const TLS_INCOMING_BUFFER_EXCEEDED: &str = "tls incoming record exceeds limit";

/// Failure reported if the peer closes TCP before finishing the TLS handshake.
pub(crate) const TLS_HANDSHAKE_EOF: &str = "tls handshake eof";

/// Failure reported if the TLS connection terminates before finishing the handshake.
pub(crate) const TLS_HANDSHAKE_CLOSED: &str = "tls closed during handshake";

/// Failure reported if the TCP socket accepts no bytes while flushing encrypted TLS data.
pub(crate) const TLS_FLUSH_WRITE_ZERO: &str = "tcp write zero during tls flush";

/// Failure reported when writing to a TLS transport whose write half is already closed.
pub(crate) const TLS_WRITE_SIDE_CLOSED: &str = "tls write side closed";

/// Failure reported when rustls enters an unexpected state during a TLS write.
pub(crate) const TLS_UNEXPECTED_WRITE_STATE: &str = "unexpected tls state on write";
