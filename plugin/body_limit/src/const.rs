/// Default global request body size cap (`1 MiB`).
pub const DEFAULT_MAX_BODY_BYTES: usize = 1024 * 1024;

/// Default `Content-Type` emitted for `413 Payload Too Large` rejections.
pub const DEFAULT_REJECT_CONTENT_TYPE: &str = "application/json; charset=utf-8";

/// Default JSON body emitted for `413 Payload Too Large` rejections.
pub const DEFAULT_REJECT_BODY: &[u8] =
    br#"{"error":"payload_too_large","message":"request body exceeds configured limit"}"#;

/// Root slash path constant.
pub(crate) const ROOT_SLASH: &str = "/";
