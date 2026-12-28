/// Canonical lowercase RFC 5789 `Accept-Patch` response header name.
pub const HEADER_ACCEPT_PATCH: &str = "accept-patch";

/// Canonical lowercase Linked Data Platform `Accept-Post` response header name.
pub const HEADER_ACCEPT_POST: &str = "accept-post";

/// Canonical lowercase RFC 9110 `Allow` response header name.
pub const HEADER_ALLOW: &str = "allow";

/// Optional diagnostic response header reporting the middleware decision (`allow`, `monitor`, `reject-415`, `options`, `bypass`).
pub const HEADER_X_ACCEPT_PATCH_ACTION: &str = "x-accept-patch-action";

/// RFC 7396 JSON Merge Patch media type (`application/merge-patch+json`).
pub const MIME_MERGE_PATCH_JSON: &str = "application/merge-patch+json";

/// RFC 6902 JSON Patch media type (`application/json-patch+json`).
pub const MIME_JSON_PATCH_JSON: &str = "application/json-patch+json";

/// Kubernetes Strategic Merge Patch media type (`application/strategic-merge-patch+json`).
pub const MIME_STRATEGIC_MERGE_PATCH_JSON: &str = "application/strategic-merge-patch+json";

/// RFC 5261 XML Patch media type (`application/xml-patch+xml`).
pub const MIME_XML_PATCH_XML: &str = "application/xml-patch+xml";

/// Plain text media type (`text/plain`).
pub const MIME_TEXT_PLAIN: &str = "text/plain";

/// Standard JSON media type (`application/json`).
pub const MIME_APPLICATION_JSON: &str = "application/json";

/// [`Context`](hyperlane::Context) attribute key storing [`AcceptPatchSummary`](crate::AcceptPatchSummary).
pub const ATTR_ACCEPT_PATCH_SUMMARY: &str = "hyperlane.accept_patch.summary";

/// Default `Content-Type` header emitted on `415 Unsupported Media Type` rejections.
pub const DEFAULT_REJECT_CONTENT_TYPE: &str = "application/json; charset=utf-8";

/// Default JSON response body emitted on `415 Unsupported Media Type` rejections.
pub const DEFAULT_REJECT_BODY: &str = r#"{"error":"unsupported_media_type","message":"Unsupported media type; inspect Accept-Patch or Accept-Post header"}"#;

/// Preformatted `Context` attribute map key for [`ATTR_ACCEPT_PATCH_SUMMARY`].
pub(crate) const ATTR_SUMMARY_MAP_KEY: &str = "External(\"hyperlane.accept_patch.summary\")";

/// Preformatted `Context` attribute map key for pending async wire response handoff.
pub(crate) const ATTR_PENDING_WIRE_MAP_KEY: &str =
    "External(\"hyperlane.accept_patch.pending_wire\")";

/// Number of cache-line-aligned atomic telemetry stripes (power of two).
pub(crate) const TELEMETRY_STRIPES: usize = 32;

/// Bitmask indexing [`TELEMETRY_STRIPES`].
pub(crate) const TELEMETRY_STRIPE_MASK: usize = TELEMETRY_STRIPES - 1;

/// Maximum exact-path rule count stored in a flat linear array before switching to `HashMapXxHash3_64`.
pub(crate) const EXACT_LINEAR_THRESHOLD: usize = 8;

/// Small-map linear scan capacity threshold avoiding SipHash probing on compact header and attribute maps.
pub(crate) const SMALL_MAP_SCAN_LIMIT: usize = 16;

/// Stack buffer capacity in bytes for formatting decimal `Content-Length` values.
pub(crate) const USIZE_STACK_CAP: usize = 20;

/// Canonical root path literal `"/"`.
pub(crate) const ROOT_PATH: &str = "/";

/// Comma-space separator joining multiple media types or method tokens.
pub(crate) const COMMA_SPACE: &str = ", ";

/// Diagnostic action value for allowed requests.
pub(crate) const ACTION_ALLOW: &str = "allow";

/// Diagnostic action value for monitored (non-blocking) mismatches.
pub(crate) const ACTION_MONITOR: &str = "monitor";

/// Diagnostic action value for `415 Unsupported Media Type` rejections.
pub(crate) const ACTION_REJECT_415: &str = "reject-415";

/// Diagnostic action value for handled `OPTIONS` capability discovery responses.
pub(crate) const ACTION_OPTIONS: &str = "options";

/// Diagnostic action value for bypassed requests.
pub(crate) const ACTION_BYPASS: &str = "bypass";

/// Frozen HTTP/1.1 `415 Unsupported Media Type` response status line.
pub(crate) const WIRE_415_STATUS_LINE: &str = "HTTP/1.1 415 Unsupported Media Type\r\n";

/// Frozen HTTP/1.1 `204 No Content` response status line for handled `OPTIONS` discovery.
pub(crate) const WIRE_204_STATUS_LINE: &str = "HTTP/1.1 204 No Content\r\n";

/// HTTP/1.1 `content-type: ` wire header prefix.
pub(crate) const WIRE_HDR_CONTENT_TYPE: &str = "content-type: ";

/// HTTP/1.1 `content-length: ` wire header prefix.
pub(crate) const WIRE_HDR_CONTENT_LENGTH: &str = "content-length: ";

/// HTTP/1.1 `content-length: 0\r\n` wire header line.
pub(crate) const WIRE_HDR_CONTENT_LENGTH_ZERO: &str = "content-length: 0\r\n";

/// HTTP/1.1 `connection: keep-alive\r\n` wire header line.
pub(crate) const WIRE_HDR_KEEP_ALIVE: &str = "connection: keep-alive\r\n";

/// HTTP/1.1 `accept-patch: ` wire header prefix.
pub(crate) const WIRE_HDR_ACCEPT_PATCH: &str = "accept-patch: ";

/// HTTP/1.1 `accept-post: ` wire header prefix.
pub(crate) const WIRE_HDR_ACCEPT_POST: &str = "accept-post: ";

/// HTTP/1.1 `allow: ` wire header prefix.
pub(crate) const WIRE_HDR_ALLOW: &str = "allow: ";

/// HTTP/1.1 `x-accept-patch-action: ` wire header prefix.
pub(crate) const WIRE_HDR_ACTION: &str = "x-accept-patch-action: ";

/// HTTP/1.1 CRLF line terminator.
pub(crate) const CRLF: &str = "\r\n";

/// Inclusive lower bound of HTTP `2xx` success status codes.
pub(crate) const STATUS_SUCCESS_MIN: usize = 200;

/// Inclusive upper bound of HTTP `2xx` success status codes.
pub(crate) const STATUS_SUCCESS_MAX: usize = 299;

/// HTTP `405 Method Not Allowed` status code eligible for `SuccessAndMethodErrors` advertisement.
pub(crate) const STATUS_METHOD_NOT_ALLOWED: usize = 405;

/// HTTP `415 Unsupported Media Type` status code eligible for `SuccessAndMethodErrors` advertisement.
pub(crate) const STATUS_UNSUPPORTED_MEDIA_TYPE: usize = 415;

/// Two-digit ASCII decimal lookup table for zero-allocation integer formatting.
pub(crate) const DEC_PAIR_LUT: &[u8; 200] = b"00010203040506070809\
10111213141516171819\
20212223242526272829\
30313233343536373839\
40414243444546474849\
50515253545556575859\
60616263646566676869\
70717273747576777879\
80818283848586878889\
90919293949596979899";

/// ASCII space byte (`0x20`).
pub(crate) const BYTE_SPACE: u8 = 0x20;

/// ASCII DEL control byte (`0x7F`).
pub(crate) const BYTE_DEL: u8 = 0x7F;

/// ASCII slash byte (`'/'`).
pub(crate) const BYTE_SLASH: u8 = b'/';

/// ASCII semicolon byte (`';'`).
pub(crate) const BYTE_SEMICOLON: u8 = b';';

/// ASCII uppercase `'A'` byte for SIMD case-insensitive ASCII matching.
#[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
pub(crate) const BYTE_UPPER_A: u8 = b'A';

/// ASCII uppercase `'Z'` byte for SIMD case-insensitive ASCII matching.
#[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
pub(crate) const BYTE_UPPER_Z: u8 = b'Z';

/// ASCII lowercase `'a'` byte for `accept-patch` header prefix prefiltering.
pub(crate) const BYTE_LOWER_A: u8 = b'a';

/// ASCII zero digit byte (`'0'`).
pub(crate) const BYTE_ZERO: u8 = b'0';

/// RFC 9110 `tchar` 256-entry lookup table for O(1) media-type and HTTP method token validation.
pub(crate) const TCHAR_LUT: [bool; 256] = {
    let mut table: [bool; 256] = [false; 256];
    let mut idx: usize = 0;
    while idx < 256 {
        let ch: u8 = idx as u8;
        let is_alnum: bool = ch.is_ascii_alphanumeric();
        let is_sym: bool = ch == b'!'
            || ch == b'#'
            || ch == b'$'
            || ch == b'%'
            || ch == b'&'
            || ch == b'\''
            || ch == b'*'
            || ch == b'+'
            || ch == b'-'
            || ch == b'.'
            || ch == b'^'
            || ch == b'_'
            || ch == b'`'
            || ch == b'|'
            || ch == b'~';
        table[idx] = is_alnum || is_sym;
        idx += 1;
    }
    table
};

/// NEON `vqtbl1q_u8` low-nibble lookup table for exact RFC 9110 `tchar` validation.
#[cfg(target_arch = "aarch64")]
pub(crate) const NEON_TCHAR_LO_LUT: [u8; 16] = [
    0x3A, 0x3F, 0x3E, 0x3F, 0x3F, 0x3F, 0x3F, 0x3F, 0x3E, 0x3E, 0x3D, 0x15, 0x34, 0x15, 0x3D, 0x1C,
];

/// NEON `vqtbl1q_u8` high-nibble lookup table for exact RFC 9110 `tchar` validation.
#[cfg(target_arch = "aarch64")]
pub(crate) const NEON_TCHAR_HI_LUT: [u8; 16] = [
    0x00, 0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// SWAR lane-ones constant for portable 8-byte scanning.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_LO_ONES: u64 = 0x0101_0101_0101_0101;

/// SWAR lane-high-bit constant for portable 8-byte scanning.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_HI_BITS: u64 = 0x8080_8080_8080_8080;

/// Error display prefix for invalid path patterns.
pub(crate) const ERR_INVALID_PATH_PREFIX: &str = "invalid accept-patch path pattern: ";

/// Error display prefix for invalid MIME media types.
pub(crate) const ERR_INVALID_MEDIA_TYPE_PREFIX: &str = "invalid accept-patch media type: ";

/// Error display prefix for invalid HTTP method names in `Allow`.
pub(crate) const ERR_INVALID_METHOD_PREFIX: &str = "invalid accept-patch Allow method token: ";

/// Error display prefix for invalid rejection header values.
pub(crate) const ERR_INVALID_HEADER_PREFIX: &str = "invalid accept-patch header value: ";

/// Error display message when enforcement is active with no patch media types configured.
pub(crate) const ERR_EMPTY_PATCH_TYPES: &str =
    "accept-patch requires at least one patch media type when enabled and enforcing PATCH";

/// Error display prefix for duplicate `(pattern, match_kind)` path override rules.
pub(crate) const ERR_DUPLICATE_RULE_PREFIX: &str = "duplicate accept-patch path rule: ";

/// Error display message when [`AcceptPatchPlugin::init`](crate::AcceptPatchPlugin::init) is called more than once.
pub(crate) const ERR_ALREADY_INITIALIZED: &str =
    "hyperlane-plugin-accept-patch is already initialized";
