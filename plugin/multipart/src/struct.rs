use super::*;

/// One validated uploaded file extracted from a `multipart/form-data` request.
#[derive(Clone, Debug, Eq, Getter, PartialEq)]
pub struct UploadedFile {
    /// Form field name.
    pub(crate) field_name: String,
    /// Traversal-safe sanitized filename.
    pub(crate) filename: String,
    /// Effective MIME type (sniffed magic MIME when available, else declared `Content-Type`).
    pub(crate) content_type: String,
    /// Raw uploaded file bytes.
    pub(crate) data: Vec<u8>,
}

/// Validated `multipart/form-data` payload attached to [`Context`] under [`ATTR_PARSED_MULTIPART`].
#[derive(Clone, Debug, Default, Eq, Getter, PartialEq)]
pub struct ParsedMultipart {
    /// Non-file `(name, value)` UTF-8 text fields in arrival order.
    pub(crate) fields: Vec<(String, String)>,
    /// Validated uploaded files in arrival order.
    pub(crate) files: Vec<UploadedFile>,
}

/// Configuration for [`MultipartPlugin`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct MultipartConfig {
    /// Maximum total bytes of the multipart request body.
    #[get(type(copy))]
    pub(crate) max_total_bytes: usize,
    /// Maximum total parts (fields + files).
    #[get(type(copy))]
    pub(crate) max_parts: usize,
    /// Maximum uploaded file parts.
    #[get(type(copy))]
    pub(crate) max_files: usize,
    /// Maximum bytes per uploaded file.
    #[get(type(copy))]
    pub(crate) max_file_bytes: usize,
    /// Maximum bytes per text field.
    #[get(type(copy))]
    pub(crate) max_field_bytes: usize,
    /// Allowed MIME type prefixes for uploaded files (empty allows all MIME types).
    pub(crate) allowed_mime_prefixes: Vec<String>,
    /// When `true`, magic-byte sniffing overrides client-declared MIME when a known signature matches.
    #[get(type(copy))]
    pub(crate) sniff_mime: bool,
}

/// Compiled bounded multipart parser & guard backing [`MultipartHook`].
#[derive(Clone, Debug)]
pub struct MultipartPlugin {
    /// Retained configuration.
    pub(crate) config: MultipartConfig,
    /// Lowercased allowed MIME prefixes.
    pub(crate) allowed_mime_lower: Box<[Box<str>]>,
    /// Minimum byte length among `allowed_mime_lower` prefixes.
    pub(crate) min_allowed_mime_len: usize,
    /// 256-bit first-byte prefilter mask over `allowed_mime_lower` (both lower and upper ASCII forms).
    pub(crate) allowed_mime_first_mask: [u64; 4],
    /// Prebuilt `400 Bad Request` wire response.
    pub(crate) bad_request_wire: Vec<u8>,
    /// Prebuilt `413 Payload Too Large` wire response.
    pub(crate) too_large_wire: Vec<u8>,
    /// Prebuilt `415 Unsupported Media Type` wire response.
    pub(crate) disallowed_mime_wire: Vec<u8>,
}

/// Keep-alive reusable atomic attribute slot staging a synchronous multipart rejection code across `try_handle_sync -> handle`.
pub(crate) struct PendingMultipartRejectSlot {
    /// Atomic rejection tag (`0` = none, `1` = 400, `2` = 413, `3` = 415).
    pub(crate) code: AtomicU8,
}

/// Opt-in request middleware validating and parsing `multipart/form-data` uploads into [`Context`].
#[derive(Clone, Copy, Debug, Default)]
#[hyperlane::request_middleware(-76)]
pub struct MultipartHook;
