/// Base64 padding byte required at the tail of an RFC 6455 `Sec-WebSocket-Key`.
pub(crate) const WS_KEY_PAD_BYTE: u8 = b'=';

/// Base64 plus byte permitted inside an RFC 6455 `Sec-WebSocket-Key`.
pub(crate) const WS_KEY_PLUS_BYTE: u8 = b'+';

/// Base64 slash byte permitted inside an RFC 6455 `Sec-WebSocket-Key`.
pub(crate) const WS_KEY_SLASH_BYTE: u8 = b'/';
