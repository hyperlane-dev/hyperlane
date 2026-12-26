/// Exact 24-byte HTTP/2 client connection preface (RFC 9113 §3.4).
pub(crate) const H2_CLIENT_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// Size of an HTTP/2 frame header in bytes (RFC 9113 §4.1).
pub(crate) const H2_FRAME_HEADER_LEN: usize = 9;

/// HTTP/2 `DATA` frame type (RFC 9113 §6.1).
pub(crate) const H2_FRAME_DATA: u8 = 0x00;

/// HTTP/2 `HEADERS` frame type (RFC 9113 §6.2).
pub(crate) const H2_FRAME_HEADERS: u8 = 0x01;

/// HTTP/2 `PRIORITY` frame type (RFC 9113 §6.3).
pub(crate) const H2_FRAME_PRIORITY: u8 = 0x02;

/// HTTP/2 `RST_STREAM` frame type (RFC 9113 §6.4).
pub(crate) const H2_FRAME_RST_STREAM: u8 = 0x03;

/// HTTP/2 `SETTINGS` frame type (RFC 9113 §6.5).
pub(crate) const H2_FRAME_SETTINGS: u8 = 0x04;

/// HTTP/2 `PUSH_PROMISE` frame type (RFC 9113 §6.6).
pub(crate) const H2_FRAME_PUSH_PROMISE: u8 = 0x05;

/// HTTP/2 `PING` frame type (RFC 9113 §6.7).
pub(crate) const H2_FRAME_PING: u8 = 0x06;

/// HTTP/2 `GOAWAY` frame type (RFC 9113 §6.8).
pub(crate) const H2_FRAME_GOAWAY: u8 = 0x07;

/// HTTP/2 `WINDOW_UPDATE` frame type (RFC 9113 §6.9).
pub(crate) const H2_FRAME_WINDOW_UPDATE: u8 = 0x08;

/// HTTP/2 `CONTINUATION` frame type (RFC 9113 §6.10).
pub(crate) const H2_FRAME_CONTINUATION: u8 = 0x09;

/// HTTP/2 `END_STREAM` / `ACK` flag bit (`0x01`).
pub(crate) const H2_FLAG_END_STREAM: u8 = 0x01;

/// HTTP/2 `ACK` flag bit on `SETTINGS` and `PING` frames (`0x01`).
pub(crate) const H2_FLAG_ACK: u8 = 0x01;

/// HTTP/2 `END_HEADERS` flag bit on `HEADERS` and `CONTINUATION` frames (`0x04`).
pub(crate) const H2_FLAG_END_HEADERS: u8 = 0x04;

/// HTTP/2 `PADDED` flag bit on `DATA` and `HEADERS` frames (`0x08`).
pub(crate) const H2_FLAG_PADDED: u8 = 0x08;

/// HTTP/2 `PRIORITY` flag bit on `HEADERS` frames (`0x20`).
pub(crate) const H2_FLAG_PRIORITY: u8 = 0x20;

/// HTTP/2 `NO_ERROR` code (RFC 9113 §7).
pub(crate) const H2_ERR_NO_ERROR: u32 = 0x00;

/// HTTP/2 `PROTOCOL_ERROR` code (RFC 9113 §7).
pub(crate) const H2_ERR_PROTOCOL_ERROR: u32 = 0x01;

/// HTTP/2 `INTERNAL_ERROR` code (RFC 9113 §7).
pub(crate) const H2_ERR_INTERNAL_ERROR: u32 = 0x02;

/// HTTP/2 `FLOW_CONTROL_ERROR` code (RFC 9113 §7).
pub(crate) const H2_ERR_FLOW_CONTROL_ERROR: u32 = 0x03;

/// HTTP/2 `STREAM_CLOSED` code (RFC 9113 §7).
pub(crate) const H2_ERR_STREAM_CLOSED: u32 = 0x05;

/// HTTP/2 `FRAME_SIZE_ERROR` code (RFC 9113 §7).
pub(crate) const H2_ERR_FRAME_SIZE_ERROR: u32 = 0x06;

/// HTTP/2 `REFUSED_STREAM` code (RFC 9113 §7).
pub(crate) const H2_ERR_REFUSED_STREAM: u32 = 0x07;

/// HTTP/2 `COMPRESSION_ERROR` code (RFC 9113 §7).
pub(crate) const H2_ERR_COMPRESSION_ERROR: u32 = 0x09;

/// HTTP/2 `SETTINGS_ENABLE_PUSH` identifier (`0x02`).
pub(crate) const H2_SETTING_ENABLE_PUSH: u16 = 0x02;

/// HTTP/2 `SETTINGS_MAX_CONCURRENT_STREAMS` identifier (`0x03`).
pub(crate) const H2_SETTING_MAX_CONCURRENT_STREAMS: u16 = 0x03;

/// HTTP/2 `SETTINGS_INITIAL_WINDOW_SIZE` identifier (`0x04`).
pub(crate) const H2_SETTING_INITIAL_WINDOW_SIZE: u16 = 0x04;

/// HTTP/2 `SETTINGS_MAX_FRAME_SIZE` identifier (`0x05`).
pub(crate) const H2_SETTING_MAX_FRAME_SIZE: u16 = 0x05;

/// HTTP/2 `SETTINGS_MAX_HEADER_LIST_SIZE` identifier (`0x06`).
pub(crate) const H2_SETTING_MAX_HEADER_LIST_SIZE: u16 = 0x06;

/// RFC 9113 default initial flow-control window size (`65535` bytes).
pub(crate) const H2_DEFAULT_WINDOW_SIZE: i32 = 65_535;

/// RFC 9113 maximum legal flow-control window size (`2^31 - 1`).
pub(crate) const H2_MAX_WINDOW_SIZE: i64 = 0x7FFF_FFFF;

/// RFC 9113 minimum legal `SETTINGS_MAX_FRAME_SIZE` (`16384` bytes).
pub(crate) const H2_MIN_MAX_FRAME_SIZE: usize = 16_384;

/// RFC 9113 maximum legal `SETTINGS_MAX_FRAME_SIZE` (`2^24 - 1`).
pub(crate) const H2_MAX_ALLOWED_FRAME_SIZE: usize = 16_777_215;

/// Initial per-connection HTTP/2 read buffer capacity (`64 KiB`, fitting max 32 KiB frame + header).
pub(crate) const H2_READ_BUF_CAP: usize = 64 * 1024;

/// Initial per-connection coalesced outbound write buffer capacity (`32 KiB`).
pub(crate) const H2_OUT_BUF_INIT_CAP: usize = 32 * 1024;

/// Coalesced outbound flush threshold (`16 KiB`, matching one maximum TLS 1.3 record).
pub(crate) const H2_TLS_COALESCE_THRESHOLD: usize = 16 * 1024;

/// Maximum reusable HTTP/2 stream slots cached locally per connection.
pub(crate) const H2_CONN_CACHED_SLOTS: usize = 16;

/// Maximum pooled request body buffers retained inside one HTTP/2 connection.
pub(crate) const H2_CONN_BODY_POOL_CAP: usize = 16;

/// Maximum retained capacity of an HTTP/2 `hpack_scratch` buffer on a pooled transport.
pub(crate) const H2_HPACK_SCRATCH_MAX_CAP: usize = 16 * 1024;

/// Failure reported if an HTTP/2 client preface is invalid or truncated.
pub(crate) const H2_INVALID_PREFACE: &str = "invalid http2 client connection preface";

/// Failure reported if an HTTP/2 stream is reset by the peer while reading its request body.
pub(crate) const H2_STREAM_RESET_BY_PEER: &str = "http2 request stream reset by peer";

/// Failure reported if an HTTP/2 response head is emitted more than once on the same stream.
pub(crate) const RESPONSE_HEAD_ALREADY_SENT: &str = "response head already sent";

/// Debug struct label for [`H2DirectTransport`].
pub(super) const H2_DIRECT_TRANSPORT_DEBUG_NAME: &str = "H2DirectTransport";

/// Debug field label for peer addresses on [`H2DirectTransport`].
pub(super) const H2_DIRECT_TRANSPORT_PEERS_FIELD: &str = "peers";
