/// Context attribute key storing the validated [`ParsedMultipart`] form payload.
pub const ATTR_PARSED_MULTIPART: &str = "hyperlane_plugin_multipart.form";

/// Default maximum total multipart request body bytes (`10 MiB`).
pub const DEFAULT_MAX_TOTAL_BYTES: usize = 10 * 1024 * 1024;

/// Default maximum total parts allowed in a single multipart request (`64`).
pub const DEFAULT_MAX_PARTS: usize = 64;

/// Default maximum uploaded files allowed in a single multipart request (`16`).
pub const DEFAULT_MAX_FILES: usize = 16;

/// Default maximum bytes allowed for a single uploaded file (`5 MiB`).
pub const DEFAULT_MAX_FILE_BYTES: usize = 5 * 1024 * 1024;

/// Default maximum bytes allowed for a single non-file form field (`64 KiB`).
pub const DEFAULT_MAX_FIELD_BYTES: usize = 64 * 1024;

/// Media type prefix identifying multipart form-data requests.
pub const MULTIPART_FORM_DATA_PREFIX: &str = "multipart/form-data";

/// Default `Content-Type` emitted for multipart error responses.
pub const DEFAULT_ERROR_CONTENT_TYPE: &str = "application/json; charset=utf-8";

/// Default `400 Bad Request` JSON body for malformed multipart payloads.
pub const DEFAULT_BAD_MULTIPART_BODY: &[u8] =
    br#"{"error":"invalid_multipart","message":"malformed multipart/form-data payload"}"#;

/// Default `413 Payload Too Large` JSON body for oversized uploads or part limits.
pub const DEFAULT_TOO_LARGE_BODY: &[u8] =
    br#"{"error":"payload_too_large","message":"multipart upload exceeds configured limits"}"#;

/// Default `415 Unsupported Media Type` JSON body for disallowed uploaded file MIME types.
pub const DEFAULT_DISALLOWED_MIME_BODY: &[u8] =
    br#"{"error":"unsupported_media_type","message":"uploaded file media type is not allowed"}"#;

/// Default fallback filename when sanitization strips all characters.
pub(crate) const FALLBACK_FILENAME: &str = "upload";

/// Boundary parameter prefix (`boundary=`).
pub(crate) const BOUNDARY_PARAM_PREFIX: &str = "boundary=";

/// Content-Disposition header name in lowercase.
pub(crate) const HEADER_CONTENT_DISPOSITION: &str = "content-disposition";

/// Content-Type header name in lowercase.
pub(crate) const HEADER_CONTENT_TYPE_LOWER: &str = "content-type";

/// Double-dash boundary marker bytes.
pub(crate) const DOUBLE_DASH: &[u8] = b"--";

/// Header/body CRLFCRLF separator bytes.
pub(crate) const CRLF_CRLF: &[u8] = b"\r\n\r\n";

/// Sniffed MIME constant for PNG images.
pub(crate) const MIME_PNG: &str = "image/png";

/// Sniffed MIME constant for JPEG images.
pub(crate) const MIME_JPEG: &str = "image/jpeg";

/// Sniffed MIME constant for GIF images.
pub(crate) const MIME_GIF: &str = "image/gif";

/// Sniffed MIME constant for WebP images.
pub(crate) const MIME_WEBP: &str = "image/webp";

/// Sniffed MIME constant for PDF documents.
pub(crate) const MIME_PDF: &str = "application/pdf";

/// Sniffed MIME constant for ZIP archives.
pub(crate) const MIME_ZIP: &str = "application/zip";

/// Sniffed MIME constant for GZIP streams.
pub(crate) const MIME_GZIP: &str = "application/gzip";

/// Fallback generic binary MIME type.
pub(crate) const MIME_OCTET_STREAM: &str = "application/octet-stream";

/// Error display messages.
pub(crate) const ERR_MISSING_BOUNDARY: &str = "missing multipart boundary parameter";

/// Error display message for malformed part structure.
pub(crate) const ERR_MALFORMED_BODY: &str = "malformed multipart body";

/// Error display message for exceeding total body cap.
pub(crate) const ERR_TOTAL_TOO_LARGE: &str = "multipart body exceeds max_total_bytes";

/// Error display message for exceeding max parts.
pub(crate) const ERR_TOO_MANY_PARTS: &str = "multipart upload exceeds max_parts";

/// Error display message for exceeding max files.
pub(crate) const ERR_TOO_MANY_FILES: &str = "multipart upload exceeds max_files";

/// Error display message for exceeding single file limit.
pub(crate) const ERR_FILE_TOO_LARGE: &str = "uploaded file exceeds max_file_bytes";

/// Error display message for exceeding single text field limit.
pub(crate) const ERR_FIELD_TOO_LARGE: &str = "form field exceeds max_field_bytes";

/// Error display message for disallowed MIME type.
pub(crate) const ERR_DISALLOWED_MIME: &str = "uploaded file MIME type is disallowed";

/// Preformatted context map key storing the parsed [`crate::ParsedMultipart`] payload.
pub(crate) const ATTR_PARSED_MULTIPART_MAP_KEY: &str =
    "External(\"hyperlane_plugin_multipart.form\")";

/// Preformatted context map key stashing a sync-evaluated multipart rejection code across `try_handle_sync -> handle`.
pub(crate) const ATTR_MULTIPART_REJECT_MAP_KEY: &str =
    "External(\"hyperlane_plugin_multipart_reject\")";

/// Atomic slot sentinel indicating no multipart rejection is queued.
pub(crate) const REJECT_CODE_NONE: u8 = 0;

/// Compact rejection code mapping to `400 Bad Request`.
pub(crate) const REJECT_CODE_BAD_REQUEST: u8 = 1;

/// Compact rejection code mapping to `413 Payload Too Large`.
pub(crate) const REJECT_CODE_TOO_LARGE: u8 = 2;

/// Compact rejection code mapping to `415 Unsupported Media Type`.
pub(crate) const REJECT_CODE_DISALLOWED_MIME: u8 = 3;

/// SWAR broadcast of `0x01` per byte for 8-byte parallel delimiter detection.
pub(crate) const SWAR_ONES: u64 = 0x0101_0101_0101_0101;

/// SWAR high-bit lane mask (`0x80` per byte) for 8-byte parallel delimiter detection.
pub(crate) const SWAR_HIGH_BITS: u64 = 0x8080_8080_8080_8080;

/// ASCII carriage return byte (`\r`).
pub(crate) const BYTE_CR: u8 = b'\r';

/// ASCII line feed byte (`\n`).
pub(crate) const BYTE_LF: u8 = b'\n';

/// ASCII hyphen byte (`-`).
pub(crate) const BYTE_DASH: u8 = b'-';

/// Line terminator bytes (`\r\n`).
pub(crate) const CRLF_BYTES: &[u8] = b"\r\n";

/// Packed native-endian 4-byte `\r\n\r\n` sentinel for single-instruction header-end matching.
pub(crate) const CRLF_CRLF_U32: u32 = u32::from_ne_bytes(*b"\r\n\r\n");

/// Small-map linear scan capacity threshold avoiding hashing on compact request header and attribute maps.
pub(crate) const SMALL_MAP_SCAN_LIMIT: usize = 16;

/// `Content-Disposition` parameter key `"name"`.
pub(crate) const PARAM_NAME: &str = "name";

/// `Content-Disposition` parameter key `"filename"`.
pub(crate) const PARAM_FILENAME: &str = "filename";
