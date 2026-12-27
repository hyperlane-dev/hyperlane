/// Canonical RFC 9218 HTTP `Priority` header name (lowercase).
pub const PRIORITY_HEADER_NAME: &str = "priority";

/// Canonical `Vary` token emitted when `merge_vary` is enabled.
pub const VARY_PRIORITY_TOKEN: &str = "Priority";

/// Default diagnostic response header name emitting the resolved [`PriorityClass`](crate::PriorityClass).
pub const DEFAULT_CLASS_HEADER: &str = "x-priority-class";

/// [`Context`](hyperlane::Context) attribute key storing the resolved [`PriorityDecision`](crate::PriorityDecision).
pub const ATTR_HTTP_PRIORITY: &str = "hyperlane.priority_hints.decision";

/// Minimum valid RFC 9218 urgency level (`0`, highest priority).
pub const PRIORITY_MIN_URGENCY: u8 = 0;

/// Maximum valid RFC 9218 urgency level (`7`, lowest priority).
pub const PRIORITY_MAX_URGENCY: u8 = 7;

/// Default RFC 9218 urgency level (`3`) when omitted by client and server.
pub const PRIORITY_DEFAULT_URGENCY: u8 = 3;

/// Pre-baked `O(1)` lookup table of all 16 canonical RFC 9218 `Priority` header values indexed by `((urgency as usize) << 1) | usize::from(incremental)`.
pub const CANONICAL_PRIORITY_HEADERS: [&str; 16] = [
    "u=0", "u=0, i", "u=1", "u=1, i", "u=2", "u=2, i", "u=3", "u=3, i", "u=4", "u=4, i", "u=5",
    "u=5, i", "u=6", "u=6, i", "u=7", "u=7, i",
];

/// Preformatted internal [`Context`](hyperlane::Context) map key for zero-allocation reuse of [`PriorityDecision`](crate::PriorityDecision).
pub(crate) const ATTR_HTTP_PRIORITY_MAP_KEY: &str =
    "External(\"hyperlane.priority_hints.decision\")";

/// Number of cache-line-aligned atomic telemetry stripes (power of two).
pub(crate) const TELEMETRY_STRIPE_COUNT: usize = 32;

/// Number of RFC 9218 urgency levels (`0..=7`).
pub(crate) const URGENCY_BUCKET_COUNT: usize = 8;

/// Stack buffer capacity in bytes for zero-allocation deduplicated `Vary` header assembly.
pub(crate) const VARY_STACK_CAP: usize = 512;

/// Small-map linear scan capacity threshold avoiding SipHash on compact header and attribute maps.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Root path string `"/"`.
pub(crate) const ROOT_PATH: &str = "/";

/// Wildcard `Vary: *` token.
pub(crate) const VARY_WILDCARD: &str = "*";

/// Comma-space separator used when merging `Vary` header tokens.
pub(crate) const VARY_SEPARATOR: &[u8] = b", ";

/// Diagnostic class label for [`PriorityClass::Critical`](crate::PriorityClass::Critical).
pub(crate) const CLASS_LABEL_CRITICAL: &str = "critical";

/// Diagnostic class label for [`PriorityClass::High`](crate::PriorityClass::High).
pub(crate) const CLASS_LABEL_HIGH: &str = "high";

/// Diagnostic class label for [`PriorityClass::Normal`](crate::PriorityClass::Normal).
pub(crate) const CLASS_LABEL_NORMAL: &str = "normal";

/// Diagnostic class label for [`PriorityClass::Low`](crate::PriorityClass::Low).
pub(crate) const CLASS_LABEL_LOW: &str = "low";

/// Diagnostic class label for [`PriorityClass::Background`](crate::PriorityClass::Background).
pub(crate) const CLASS_LABEL_BACKGROUND: &str = "background";

/// MIME prefix matching HTML documents.
pub(crate) const MIME_TEXT_HTML: &str = "text/html";

/// MIME prefix matching CSS stylesheets.
pub(crate) const MIME_TEXT_CSS: &str = "text/css";

/// MIME prefix matching JavaScript modules (`application/javascript`).
pub(crate) const MIME_APP_JAVASCRIPT: &str = "application/javascript";

/// MIME prefix matching JavaScript modules (`text/javascript`).
pub(crate) const MIME_TEXT_JAVASCRIPT: &str = "text/javascript";

/// MIME prefix matching web fonts (`font/`).
pub(crate) const MIME_FONT_PREFIX: &str = "font/";

/// MIME prefix matching JSON payloads (`application/json`).
pub(crate) const MIME_APP_JSON: &str = "application/json";

/// MIME prefix matching XML payloads (`application/xml`).
pub(crate) const MIME_APP_XML: &str = "application/xml";

/// MIME prefix matching plain text (`text/plain`).
pub(crate) const MIME_TEXT_PLAIN: &str = "text/plain";

/// MIME prefix matching image assets (`image/`).
pub(crate) const MIME_IMAGE_PREFIX: &str = "image/";

/// MIME prefix matching video streams (`video/`).
pub(crate) const MIME_VIDEO_PREFIX: &str = "video/";

/// MIME prefix matching audio streams (`audio/`).
pub(crate) const MIME_AUDIO_PREFIX: &str = "audio/";

/// MIME prefix matching binary downloads (`application/octet-stream`).
pub(crate) const MIME_OCTET_STREAM: &str = "application/octet-stream";

/// File extension for HTML documents (`html`).
pub(crate) const EXT_HTML: &str = "html";

/// File extension for short HTML documents (`htm`).
pub(crate) const EXT_HTM: &str = "htm";

/// File extension for CSS stylesheets (`css`).
pub(crate) const EXT_CSS: &str = "css";

/// File extension for JavaScript (`js`).
pub(crate) const EXT_JS: &str = "js";

/// File extension for ES modules (`mjs`).
pub(crate) const EXT_MJS: &str = "mjs";

/// File extension for WOFF2 web fonts (`woff2`).
pub(crate) const EXT_WOFF2: &str = "woff2";

/// File extension for WOFF web fonts (`woff`).
pub(crate) const EXT_WOFF: &str = "woff";

/// File extension for JSON documents (`json`).
pub(crate) const EXT_JSON: &str = "json";

/// File extension for PNG images (`png`).
pub(crate) const EXT_PNG: &str = "png";

/// File extension for JPEG images (`jpg`).
pub(crate) const EXT_JPG: &str = "jpg";

/// File extension for JPEG images (`jpeg`).
pub(crate) const EXT_JPEG: &str = "jpeg";

/// File extension for WebP images (`webp`).
pub(crate) const EXT_WEBP: &str = "webp";

/// File extension for AVIF images (`avif`).
pub(crate) const EXT_AVIF: &str = "avif";

/// File extension for SVG vector images (`svg`).
pub(crate) const EXT_SVG: &str = "svg";

/// File extension for MP4 video (`mp4`).
pub(crate) const EXT_MP4: &str = "mp4";

/// File extension for WebM video (`webm`).
pub(crate) const EXT_WEBM: &str = "webm";

/// File extension for ZIP archives (`zip`).
pub(crate) const EXT_ZIP: &str = "zip";

/// File extension for WebAssembly binaries (`wasm`).
pub(crate) const EXT_WASM: &str = "wasm";

/// SWAR mask with the high bit of every byte set (`0x80`).
pub(crate) const SWAR_HIGH_BITS: u64 = 0x8080_8080_8080_8080;

/// SWAR mask with every byte set to ASCII space (`0x20`).
pub(crate) const SWAR_SPACES: u64 = 0x2020_2020_2020_2020;

/// SWAR mask with every byte set to ASCII DEL (`0x7f`).
pub(crate) const SWAR_DEL: u64 = 0x7f7f_7f7f_7f7f_7f7f;

/// SWAR mask with the low bit of every byte set (`0x01`).
pub(crate) const SWAR_LO_ONES: u64 = 0x0101_0101_0101_0101;

/// HTTP/1.1 `tchar` lookup table (RFC 9110 §5.6.2) for compile-time header name validation.
pub(crate) const TCHAR_TABLE: [bool; 256] = {
    let mut table: [bool; 256] = [false; 256];
    let mut i: usize = 0;
    while i < 256 {
        let b: u8 = i as u8;
        table[i] = matches!(
            b,
            b'0'..=b'9'
                | b'A'..=b'Z'
                | b'a'..=b'z'
                | b'!'
                | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        );
        i += 1;
    }
    table
};

/// Error message prefix for invalid RFC 9218 urgency values (`> 7`).
pub(crate) const ERR_INVALID_URGENCY_PREFIX: &str = "invalid RFC 9218 urgency (expected 0..=7): ";

/// Error message for inverted urgency clamp bounds (`min_urgency > max_urgency`).
pub(crate) const ERR_INVALID_URGENCY_RANGE: &str =
    "invalid urgency clamp range: min_urgency exceeds max_urgency";

/// Error message prefix for invalid route path prefixes.
pub(crate) const ERR_INVALID_PATH_PREFIX: &str = "invalid priority hints path prefix: ";

/// Error message prefix for invalid HTTP header names.
pub(crate) const ERR_INVALID_HEADER_NAME_PREFIX: &str = "invalid priority hints header name: ";

/// Error message prefix for invalid MIME content-type rule prefixes.
pub(crate) const ERR_INVALID_CONTENT_TYPE_PREFIX: &str =
    "invalid priority hints content-type rule: ";

/// Error message prefix for invalid file-extension rule entries.
pub(crate) const ERR_INVALID_EXTENSION_PREFIX: &str = "invalid priority hints extension rule: ";

/// Error message when [`PriorityHintsPlugin::init`](crate::PriorityHintsPlugin::init) is called more than once.
pub(crate) const ERR_ALREADY_INITIALIZED: &str = "priority hints plugin already initialized";
