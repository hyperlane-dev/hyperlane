use super::*;

/// Per-prefix request body limit override rule.
#[derive(Clone, Debug, Eq, Getter, PartialEq)]
pub struct PrefixBodyLimit {
    /// Segment-bounded path prefix (for example `"/upload"`).
    pub(crate) prefix: String,
    /// Maximum allowed body size in bytes (`0` = unlimited).
    #[get(type(copy))]
    pub(crate) max_bytes: usize,
}

/// Per-MIME-type request body limit override rule.
#[derive(Clone, Debug, Eq, Getter, PartialEq)]
pub struct MimeBodyLimit {
    /// Lowercased MIME prefix or exact media type (for example `"application/json"` or `"multipart/"`).
    pub(crate) mime_prefix: String,
    /// Maximum allowed body size in bytes (`0` = unlimited).
    #[get(type(copy))]
    pub(crate) max_bytes: usize,
}

/// User-facing configuration for [`BodyLimitPlugin`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct BodyLimitConfig {
    /// Global fallback maximum body size in bytes (`0` = unlimited).
    #[get(type(copy))]
    pub(crate) default_max_bytes: usize,
    /// Longest-prefix-first path overrides.
    pub(crate) prefix_limits: Vec<PrefixBodyLimit>,
    /// MIME media-type overrides checked when no path override matched (or applied as tighter cap).
    pub(crate) mime_limits: Vec<MimeBodyLimit>,
    /// Whether to inspect declared `Content-Length` in addition to buffered body length.
    #[get(type(copy))]
    pub(crate) check_content_length: bool,
    /// Rejection HTTP status code (default `413 Payload Too Large`).
    #[get(type(copy))]
    pub(crate) reject_status: HttpStatus,
    /// `Content-Type` header emitted on rejected responses.
    pub(crate) reject_content_type: String,
    /// Rejection response body bytes.
    pub(crate) reject_body: Vec<u8>,
}

/// Precompiled zero-allocation request body size guard backing [`BodyLimitHook`].
#[derive(Clone, Debug)]
pub struct BodyLimitPlugin {
    /// Retained configuration.
    pub(crate) config: BodyLimitConfig,
    /// Cached global fallback maximum body size (`0` = unlimited).
    pub(crate) default_max_bytes: usize,
    /// Cached flag indicating whether `Content-Length` is checked.
    pub(crate) check_content_length: bool,
    /// Cached flag indicating whether any prefix or MIME limit overrides exist.
    pub(crate) has_overrides: bool,
    /// Normalized prefix rules sorted longest-prefix first.
    pub(crate) prefix_rules: Box<[(String, usize)]>,
    /// Lowercased MIME prefix rules sorted longest-prefix first.
    pub(crate) mime_rules: Box<[(String, usize)]>,
    /// Pre-serialized `413 Payload Too Large` HTTP wire buffer.
    pub(crate) prebuilt_reject_wire: Vec<u8>,
}

/// Opt-in request middleware enforcing global, per-prefix, and per-MIME body size caps.
#[derive(Clone, Copy, Debug, Default)]
#[hyperlane::request_middleware(-106)]
pub struct BodyLimitHook;
