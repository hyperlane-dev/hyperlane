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

/// Keep-alive reusable attribute slot tracking a pending synchronous `413` rejection.
pub(crate) struct PendingBodyLimitReject {
    /// Atomic flag set to `true` when `try_handle_sync` deferred a rejection to `handle`.
    pub(crate) pending: AtomicBool,
}

/// Precompiled zero-allocation request body size guard backing [`BodyLimitHook`].
#[derive(Clone, Debug)]
pub struct BodyLimitPlugin {
    /// Cached global fallback maximum body size (`0` = unlimited).
    pub(crate) default_max_bytes: usize,
    /// Cached flag indicating whether `Content-Length` is checked.
    pub(crate) check_content_length: bool,
    /// Cached flag indicating whether any prefix or MIME limit overrides exist.
    pub(crate) has_overrides: bool,
    /// Whether a root `"/"` prefix override rule exists.
    pub(crate) has_root_prefix: bool,
    /// Whether all MIME rules are free of `;` and whitespace (enables zero-delimiter prefix matching).
    pub(crate) mime_rules_clean: bool,
    /// Compact 64-bit folded prefilter mask over byte 1 (`b & 63`) of non-root prefix rules.
    pub(crate) prefix_first_mask: u64,
    /// Minimum byte length among configured prefix rules (`usize::MAX` when empty).
    pub(crate) min_prefix_len: usize,
    /// Compact 64-bit case-folded prefilter mask over byte 0 (`b & 63`) of MIME prefix rules.
    pub(crate) mime_first_mask: u64,
    /// Minimum byte length among configured MIME rules (`usize::MAX` when empty).
    pub(crate) min_mime_len: usize,
    /// Minimum non-zero limit across default, prefix, and MIME rules (`usize::MAX` if all unlimited).
    pub(crate) min_nonzero_limit: usize,
    /// Normalized prefix rules sorted longest-prefix first.
    pub(crate) prefix_rules: Box<[(Box<[u8]>, usize)]>,
    /// Lowercased MIME prefix rules sorted longest-prefix first.
    pub(crate) mime_rules: Box<[(Box<[u8]>, usize)]>,
    /// Pre-serialized `413 Payload Too Large` HTTP wire buffer.
    pub(crate) prebuilt_reject_wire: Vec<u8>,
    /// Retained configuration.
    pub(crate) config: BodyLimitConfig,
}

/// Opt-in request middleware enforcing global, per-prefix, and per-MIME body size caps.
#[derive(Clone, Copy, Debug, Default)]
#[hyperlane::request_middleware(-106)]
pub struct BodyLimitHook;
