/// Canonical lowercase `X-Content-Type-Options` response header name.
pub const HEADER_X_CONTENT_TYPE_OPTIONS: &str = "x-content-type-options";

/// Canonical RFC / Fetch `nosniff` directive value for `X-Content-Type-Options`.
pub const VALUE_NOSNIFF: &str = "nosniff";

/// Optional diagnostic response header reporting the MIME-sniff guard decision action.
pub const HEADER_X_MIME_SNIFF_ACTION: &str = "x-mime-sniff-action";

/// [`Context`](hyperlane::Context) attribute key storing [`MimeSniffGuardSummary`](crate::MimeSniffGuardSummary).
pub const ATTR_MIME_SNIFF_SUMMARY: &str = "hyperlane.mime_sniff_guard.summary";

/// Default maximum leading payload bytes inspected for magic-byte and polyglot signatures.
pub const DEFAULT_MAX_INSPECT_BYTES: usize = 512;

/// Default rule label emitted when the global default policy applies.
pub const DEFAULT_RULE_NAME: &str = "default";

/// Canonical MIME string for PNG images.
pub const MIME_IMAGE_PNG: &str = "image/png";

/// Canonical MIME string for JPEG images.
pub const MIME_IMAGE_JPEG: &str = "image/jpeg";

/// Canonical MIME string for GIF images.
pub const MIME_IMAGE_GIF: &str = "image/gif";

/// Canonical MIME string for WebP images.
pub const MIME_IMAGE_WEBP: &str = "image/webp";

/// Canonical MIME string for PDF documents.
pub const MIME_APPLICATION_PDF: &str = "application/pdf";

/// Canonical MIME string for ZIP archives.
pub const MIME_APPLICATION_ZIP: &str = "application/zip";

/// Canonical MIME string for Gzip streams.
pub const MIME_APPLICATION_GZIP: &str = "application/gzip";

/// Canonical MIME string for WebAssembly binaries.
pub const MIME_APPLICATION_WASM: &str = "application/wasm";

/// Canonical MIME string for ELF executables.
pub const MIME_APPLICATION_ELF: &str = "application/x-elf";

/// Canonical MIME string for Mach-O executables.
pub const MIME_APPLICATION_MACHO: &str = "application/x-mach-binary";

/// Canonical MIME string for Windows PE executables.
pub const MIME_APPLICATION_PE: &str = "application/vnd.microsoft.portable-executable";

/// Canonical MIME string for HTML / script active documents.
pub const MIME_TEXT_HTML: &str = "text/html";

/// Canonical MIME string for SVG XML documents.
pub const MIME_IMAGE_SVG: &str = "image/svg+xml";

/// Canonical MIME string for plain text payloads.
pub const MIME_TEXT_PLAIN: &str = "text/plain";

/// Canonical fallback MIME string for unrecognized binary payloads.
pub const MIME_OCTET_STREAM: &str = "application/octet-stream";

/// Preformatted `Context` attribute map key for [`ATTR_MIME_SNIFF_SUMMARY`].
pub(crate) const ATTR_SUMMARY_MAP_KEY: &str = "External(\"hyperlane.mime_sniff_guard.summary\")";

/// Preformatted `Context` attribute map key staging deferred HTTP/1.1 `415` wire bytes.
pub(crate) const ATTR_PENDING_415_MAP_KEY: &str =
    "External(\"hyperlane.mime_sniff_guard.pending_415\")";

/// Number of cache-line-aligned atomic telemetry stripes (power of two).
pub(crate) const TELEMETRY_STRIPES: usize = 32;

/// Bitmask indexing [`TELEMETRY_STRIPES`].
pub(crate) const TELEMETRY_STRIPE_MASK: usize = TELEMETRY_STRIPES - 1;

/// Maximum exact-path rule count stored in a flat linear slice before switching to `HashMapXxHash3_64`.
pub(crate) const SMALL_RULE_LINEAR_THRESHOLD: usize = 8;

/// Small-map linear scan capacity threshold avoiding SipHash probing on compact header and attribute maps.
pub(crate) const SMALL_MAP_SCAN_LIMIT: usize = 16;

/// Canonical root path literal `"/"`.
pub(crate) const ROOT_PATH: &str = "/";

/// JSON `Content-Type` emitted on `415 Unsupported Media Type` rejections.
pub(crate) const REJECT_415_CONTENT_TYPE: &str = "application/json; charset=utf-8";

/// JSON response body emitted on polyglot MIME-confusion rejections.
pub(crate) const REJECT_415_POLYGLOT_BODY: &[u8] =
    br#"{"error":"unsupported_media_type","reason":"polyglot_or_mime_confusion"}"#;

/// JSON response body emitted on executable upload rejections.
pub(crate) const REJECT_415_EXECUTABLE_BODY: &[u8] =
    br#"{"error":"unsupported_media_type","reason":"executable_upload_blocked"}"#;

/// JSON response body emitted on concrete MIME mismatch rejections.
pub(crate) const REJECT_415_MISMATCH_BODY: &[u8] =
    br#"{"error":"unsupported_media_type","reason":"mime_magic_mismatch"}"#;

/// Diagnostic action value when an upload passed inspection cleanly.
pub(crate) const ACTION_ALLOWED: &str = "allowed";

/// Diagnostic action value when `X-Content-Type-Options: nosniff` was stamped.
pub(crate) const ACTION_NOSNIFF_STAMPED: &str = "nosniff-stamped";

/// Diagnostic action value when a polyglot upload was blocked with `415`.
pub(crate) const ACTION_BLOCKED_POLYGLOT: &str = "blocked-polyglot";

/// Diagnostic action value when an executable upload was blocked with `415`.
pub(crate) const ACTION_BLOCKED_EXECUTABLE: &str = "blocked-executable";

/// Diagnostic action value when a declared-vs-detected MIME mismatch was blocked with `415`.
pub(crate) const ACTION_BLOCKED_MISMATCH: &str = "blocked-mismatch";

/// Diagnostic action value when a violation was observed in `monitor_only` mode without blocking.
pub(crate) const ACTION_MONITORED: &str = "monitored";

/// Diagnostic action value when a response body mismatched its declared `Content-Type`.
pub(crate) const ACTION_RESPONSE_MISMATCH: &str = "response-mismatch";

/// Diagnostic action value when evaluation was bypassed via disabled policy, exclusion, or bypass rule.
pub(crate) const ACTION_BYPASS: &str = "bypass";

/// Declared media type matching XHTML documents.
pub(crate) const MIME_APPLICATION_XHTML: &str = "application/xhtml+xml";

/// Declared media type matching XML documents (`application/xml`).
pub(crate) const MIME_APPLICATION_XML: &str = "application/xml";

/// Declared media type matching XML documents (`text/xml`).
pub(crate) const MIME_TEXT_XML: &str = "text/xml";

/// Declared media type prefix for image formats.
pub(crate) const PREFIX_IMAGE: &str = "image/";

/// Declared media type prefix for audio formats.
pub(crate) const PREFIX_AUDIO: &str = "audio/";

/// Declared media type prefix for video formats.
pub(crate) const PREFIX_VIDEO: &str = "video/";

/// Declared media type prefix for font formats.
pub(crate) const PREFIX_FONT: &str = "font/";

/// Declared media type prefix for JSON payloads.
pub(crate) const MIME_APPLICATION_JSON: &str = "application/json";

/// Declared media type alias for JPEG (`image/jpg`).
pub(crate) const MIME_IMAGE_JPG_ALIAS: &str = "image/jpg";

/// Declared media type alias for ZIP (`application/x-zip-compressed`).
pub(crate) const MIME_APPLICATION_X_ZIP: &str = "application/x-zip-compressed";

/// Declared media type alias for Gzip (`application/x-gzip`).
pub(crate) const MIME_APPLICATION_X_GZIP: &str = "application/x-gzip";

/// UTF-8 BOM prefix bytes (`0xEF 0xBB 0xBF`).
pub(crate) const UTF8_BOM: &[u8; 3] = &[0xEF, 0xBB, 0xBF];

/// PNG 8-byte magic header.
pub(crate) const MAGIC_PNG: &[u8; 8] = &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];

/// JPEG 3-byte magic header.
pub(crate) const MAGIC_JPEG: &[u8; 3] = &[0xFF, 0xD8, 0xFF];

/// GIF87a 6-byte magic header.
pub(crate) const MAGIC_GIF87A: &[u8; 6] = b"GIF87a";

/// GIF89a 6-byte magic header.
pub(crate) const MAGIC_GIF89A: &[u8; 6] = b"GIF89a";

/// RIFF container 4-byte prefix.
pub(crate) const MAGIC_RIFF: &[u8; 4] = b"RIFF";

/// WEBP container 4-byte marker at offset 8.
pub(crate) const MAGIC_WEBP: &[u8; 4] = b"WEBP";

/// PDF 5-byte magic header.
pub(crate) const MAGIC_PDF: &[u8; 5] = b"%PDF-";

/// ZIP local file header magic bytes.
pub(crate) const MAGIC_ZIP_LOCAL: &[u8; 4] = &[b'P', b'K', 0x03, 0x04];

/// ZIP empty archive magic bytes.
pub(crate) const MAGIC_ZIP_EMPTY: &[u8; 4] = &[b'P', b'K', 0x05, 0x06];

/// ZIP spanned archive magic bytes.
pub(crate) const MAGIC_ZIP_SPAN: &[u8; 4] = &[b'P', b'K', 0x07, 0x08];

/// Gzip 2-byte magic header.
pub(crate) const MAGIC_GZIP: &[u8; 2] = &[0x1F, 0x8B];

/// WebAssembly 4-byte binary magic header.
pub(crate) const MAGIC_WASM: &[u8; 4] = &[0x00, b'a', b's', b'm'];

/// ELF 4-byte binary magic header.
pub(crate) const MAGIC_ELF: &[u8; 4] = &[0x7F, b'E', b'L', b'F'];

/// Mach-O 32-bit big-endian magic header.
pub(crate) const MAGIC_MACHO_BE32: &[u8; 4] = &[0xFE, 0xED, 0xFA, 0xCE];

/// Mach-O 64-bit big-endian magic header.
pub(crate) const MAGIC_MACHO_BE64: &[u8; 4] = &[0xFE, 0xED, 0xFA, 0xCF];

/// Mach-O 32-bit little-endian magic header.
pub(crate) const MAGIC_MACHO_LE32: &[u8; 4] = &[0xCE, 0xFA, 0xED, 0xFE];

/// Mach-O 64-bit little-endian magic header.
pub(crate) const MAGIC_MACHO_LE64: &[u8; 4] = &[0xCF, 0xFA, 0xED, 0xFE];

/// Mach-O universal fat binary magic header.
pub(crate) const MAGIC_MACHO_FAT: &[u8; 4] = &[0xCA, 0xFE, 0xBA, 0xBE];

/// DOS/PE `MZ` 2-byte magic prefix.
pub(crate) const MAGIC_PE_DOS: &[u8; 2] = b"MZ";

/// Standard DOS stub continuation bytes (`0x90 0x00`) following `MZ`.
pub(crate) const MAGIC_PE_STUB: &[u8; 4] = &[b'M', b'Z', 0x90, 0x00];

/// PE NT header signature (`PE\0\0`).
pub(crate) const MAGIC_PE_NT: &[u8; 4] = &[b'P', b'E', 0x00, 0x00];

/// Case-insensitive HTML/script tag prefixes triggering active-content classification.
pub(crate) const HTML_TAG_PREFIXES: &[&[u8]] = &[
    b"<!doctype html",
    b"<html",
    b"<script",
    b"<iframe",
    b"<body",
    b"<head",
    b"<object",
    b"<embed",
];

/// Case-insensitive embedded polyglot tag prefixes scanned inside binary media uploads.
pub(crate) const POLYGLOT_TAG_PREFIXES: &[&[u8]] =
    &[b"<script", b"<!doctype html", b"<html", b"<iframe", b"<svg"];

/// Case-insensitive `<svg` root tag prefix.
pub(crate) const TAG_SVG_PREFIX: &[u8] = b"<svg";

/// Case-insensitive `<?xml` declaration prefix.
pub(crate) const TAG_XML_PREFIX: &[u8] = b"<?xml";

/// ASCII space byte (`0x20`).
pub(crate) const BYTE_SPACE: u8 = 0x20;

/// ASCII tab byte (`'\t'`).
pub(crate) const BYTE_TAB: u8 = b'\t';

/// ASCII LF byte (`'\n'`).
pub(crate) const BYTE_LF: u8 = b'\n';

/// ASCII CR byte (`'\r'`).
pub(crate) const BYTE_CR: u8 = b'\r';

/// ASCII DEL control byte (`0x7F`).
pub(crate) const BYTE_DEL: u8 = 0x7F;

/// ASCII forward-slash byte (`'/'`).
pub(crate) const BYTE_SLASH: u8 = b'/';

/// ASCII semicolon byte (`';'`).
pub(crate) const BYTE_SEMICOLON: u8 = b';';

/// ASCII open angle bracket byte (`'<'`).
pub(crate) const BYTE_LT: u8 = b'<';

/// SWAR lane-ones constant for portable 8-byte scanning.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_LO_ONES: u64 = 0x0101_0101_0101_0101;

/// SWAR lane-high-bit constant for portable 8-byte scanning.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_HI_BITS: u64 = 0x8080_8080_8080_8080;

/// Error display prefix for invalid path patterns.
pub(crate) const ERR_INVALID_PATH_PREFIX: &str = "invalid mime-sniff-guard path pattern: ";

/// Error display prefix for invalid rule names.
pub(crate) const ERR_INVALID_RULE_NAME_PREFIX: &str = "invalid mime-sniff-guard rule name: ";

/// Error display message for zero `max_inspect_bytes`.
pub(crate) const ERR_INVALID_INSPECT_LIMIT: &str =
    "mime-sniff-guard max_inspect_bytes must be greater than zero";

/// Error display prefix for duplicate path rules.
pub(crate) const ERR_DUPLICATE_RULE_PREFIX: &str = "duplicate mime-sniff-guard path rule: ";

/// Error display message when [`MimeSniffGuardPlugin::init`](crate::MimeSniffGuardPlugin::init) is called more than once.
pub(crate) const ERR_ALREADY_INITIALIZED: &str =
    "hyperlane-plugin-mime-sniff-guard is already initialized";
