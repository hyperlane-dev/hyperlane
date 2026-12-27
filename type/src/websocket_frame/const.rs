/// Base64 padding byte required at the tail of an RFC 6455 `Sec-WebSocket-Key`.
pub(crate) const WS_KEY_PAD_BYTE: u8 = b'=';

/// Base64 plus byte permitted inside an RFC 6455 `Sec-WebSocket-Key`.
pub(crate) const WS_KEY_PLUS_BYTE: u8 = b'+';

/// Base64 slash byte permitted inside an RFC 6455 `Sec-WebSocket-Key`.
pub(crate) const WS_KEY_SLASH_BYTE: u8 = b'/';

/// NEON byte-shuffle indices unpacking 12 input bytes into 4 `[b1, b0, b2, b1]` 32-bit lanes.
#[cfg(target_arch = "aarch64")]
pub(crate) const WS_BASE64_SHUFFLE_NEON: [u8; 16] =
    [1, 0, 2, 1, 4, 3, 5, 4, 7, 6, 8, 7, 10, 9, 11, 10];
