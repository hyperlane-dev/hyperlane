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

/// Maximum plaintext bytes coalesced across consecutive 16 KiB TLS 1.3 records in one write syscall.
pub(crate) const TLS_MULTI_RECORD_BATCH_MAX: usize = 4 * TLS_MAX_PLAINTEXT_CHUNK;

/// Size of the uninitialized stack buffer used for zero-pool TLS reads (stays under one 16 KiB OS page to avoid stack probes).
pub(crate) const TLS_STACK_READ_BUF_SIZE: usize = 8 * 1024;

/// Failure reported if the TCP socket accepts no bytes during TLS transmission.
pub(crate) const TLS_TRANSMIT_WRITE_ZERO: &str = "tcp write zero during tls transmit";

/// Size of the small stack buffer used to encrypt typical API/keep-alive TLS writes with minimal zeroing.
pub(crate) const TLS_SMALL_STACK_WRITE_BUF_SIZE: usize = 256;

/// Maximum plaintext length encrypted through the small stack fast path in [`TlsTransport`].
pub(crate) const TLS_SMALL_STACK_WRITE_PLAINTEXT_CAP: usize = 192;

/// Size of the stack buffer used to encrypt medium TLS writes without borrowing the buffer pool.
pub(crate) const TLS_STACK_WRITE_BUF_SIZE: usize = 4160;

/// Failure reported if the outgoing TLS ciphertext buffer exceeds its safety bound.
pub(crate) const TLS_OUTGOING_BUFFER_EXCEEDED: &str = "tls outgoing buffer exceeds limit";

/// Maximum plaintext length encrypted through the stack fast path in [`TlsTransport`].
pub(crate) const TLS_STACK_WRITE_PLAINTEXT_CAP: usize = 4096;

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

/// TLS record header length in bytes (content type, legacy version, and 16-bit payload length).
pub(crate) const TLS_RECORD_HEADER_LEN: usize = 5;

/// AEAD authentication tag length in bytes for TLS 1.3 GCM and ChaCha20-Poly1305 suites.
pub(crate) const TLS13_TAG_LEN: usize = 16;

/// Total TLS 1.3 record framing overhead in bytes (5-byte header + 1-byte inner content type + 16-byte tag).
pub(crate) const TLS13_RECORD_OVERHEAD: usize = TLS_RECORD_HEADER_LEN + 1 + TLS13_TAG_LEN;

/// Maximum TLS 1.3 encrypted record payload length per RFC 8446 §5.2 (`2^14 + 256`).
pub(crate) const TLS13_MAX_CIPHERTEXT_LEN: usize = TLS_MAX_PLAINTEXT_CHUNK + 256;

/// TLS outer record legacy version major byte (`0x03`).
pub(crate) const TLS_LEGACY_VERSION_MAJOR: u8 = 0x03;

/// TLS outer record legacy version minor byte (`0x03` for TLS 1.2 compatibility).
pub(crate) const TLS_LEGACY_VERSION_MINOR: u8 = 0x03;

/// TLS `ChangeCipherSpec` record content type (`20`).
pub(crate) const TLS_CONTENT_CHANGE_CIPHER_SPEC: u8 = 20;

/// TLS `Alert` record content type (`21`).
pub(crate) const TLS_CONTENT_ALERT: u8 = 21;

/// TLS `Handshake` record content type (`22`).
pub(crate) const TLS_CONTENT_HANDSHAKE: u8 = 22;

/// TLS `ApplicationData` record content type (`23`).
pub(crate) const TLS_CONTENT_APPLICATION_DATA: u8 = 23;

/// TLS `close_notify` alert description code (`0`).
pub(crate) const TLS_ALERT_CLOSE_NOTIFY: u8 = 0;

/// TLS 1.3 `KeyUpdate` handshake message type (`24`).
pub(crate) const TLS_HANDSHAKE_KEY_UPDATE: u8 = 24;

/// Two-byte TLS `close_notify` alert payload (warning level `1`, description `0`).
pub(crate) const TLS_CLOSE_NOTIFY_PAYLOAD: [u8; 2] = [1, TLS_ALERT_CLOSE_NOTIFY];

/// Five-byte TLS 1.3 `KeyUpdate(update_not_requested)` handshake message payload.
pub(crate) const TLS_KEY_UPDATE_NOT_REQUESTED: [u8; 5] = [TLS_HANDSHAKE_KEY_UPDATE, 0, 0, 1, 0];

/// RFC 8446 §5.5 AES-GCM per-key record limit (`2^24 - 1`) before automatic TLS 1.3 `KeyUpdate`.
pub(crate) const TLS13_AES_GCM_TX_LIMIT: u64 = (1u64 << 24) - 1;

/// RFC 8446 §5.5 ChaCha20-Poly1305 per-key record limit before automatic TLS 1.3 `KeyUpdate`.
pub(crate) const TLS13_CHACHA20_TX_LIMIT: u64 = u64::MAX - 1;

/// Failure reported when in-place TLS 1.3 AEAD encryption or decryption fails.
pub(crate) const TLS_DECRYPT_FAILED: &str = "tls 1.3 record aead failed";

/// Failure reported when an incoming TLS 1.3 record violates framing or inner content rules.
pub(crate) const TLS_INVALID_RECORD: &str = "invalid tls 1.3 record framing";

/// Failure reported when the peer sends a non-close-notify TLS 1.3 alert.
pub(crate) const TLS_PEER_ALERT: &str = "tls 1.3 peer sent fatal alert";

/// Failure reported when extracted TLS 1.3 traffic secrets use an unsupported cipher variant.
pub(crate) const TLS_UNSUPPORTED_SECRET: &str = "unsupported tls 1.3 traffic secret";

/// Failure reported when a TLS 1.3 traffic key sequence number reaches `u64::MAX`.
pub(crate) const TLS_SEQ_EXHAUSTED: &str = "tls 1.3 sequence number exhausted";
