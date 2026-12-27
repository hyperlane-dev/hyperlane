/// Default global request body size cap (`1 MiB`).
pub const DEFAULT_MAX_BODY_BYTES: usize = 1024 * 1024;

/// Default `Content-Type` emitted for `413 Payload Too Large` rejections.
pub const DEFAULT_REJECT_CONTENT_TYPE: &str = "application/json; charset=utf-8";

/// Default JSON body emitted for `413 Payload Too Large` rejections.
pub const DEFAULT_REJECT_BODY: &[u8] =
    br#"{"error":"payload_too_large","message":"request body exceeds configured limit"}"#;

/// Root slash path constant.
pub(crate) const ROOT_SLASH: &str = "/";

/// Private context attribute map key stashing a synchronous 413 reject across `try_handle_sync -> handle`.
pub(crate) const ATTR_BODY_LIMIT_REJECT_MAP_KEY: &str = "__hyperlane_plugin_body_limit_reject";

/// ASCII forward-slash byte (`/`).
pub(crate) const ASCII_SLASH: u8 = b'/';

/// ASCII digit zero byte (`0`).
pub(crate) const ASCII_ZERO: u8 = b'0';

/// ASCII space byte (`0x20`) used for fast trim boundary checks.
pub(crate) const ASCII_SPACE: u8 = b' ';

/// ASCII semicolon delimiter byte (`;`).
pub(crate) const ASCII_SEMI: u8 = b';';

/// Maximum map capacity eligible for zero-hash linear scan fast paths.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;
