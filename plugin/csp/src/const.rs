/// `Content-Security-Policy` response header name.
pub const CSP_HEADER: &str = "content-security-policy";

/// `Content-Security-Policy-Report-Only` response header name.
pub const CSP_REPORT_ONLY_HEADER: &str = "content-security-policy-report-only";

/// `Reporting-Endpoints` response header name.
pub const REPORTING_ENDPOINTS_HEADER: &str = "reporting-endpoints";

/// `Context` attribute key storing the per-request [`crate::CspNonce`].
pub const CSP_NONCE_CONTEXT_ATTR: &str = "csp_nonce";

/// Fixed byte length of a stack-allocated 128-bit Base64URL CSP nonce (`16` bytes encoded).
pub const CSP_NONCE_LEN: usize = 24;

/// Default maximum byte size accepted by the built-in CSP violation report collector (`16 KiB`).
pub const DEFAULT_MAX_REPORT_BYTES: usize = 16 * 1024;

/// Preformatted `Context` attribute map key for [`CSP_NONCE_CONTEXT_ATTR`].
pub(crate) const CSP_NONCE_ATTR_MAP_KEY: &str = "External(\"csp_nonce\")";

/// Preformatted `Context` attribute map key passing violation response status to the async request hook.
pub(crate) const CSP_VIOLATION_STATUS_MAP_KEY: &str =
    "External(\"hyperlane.csp.violation_status\")";

/// Maximum bucket capacity for capacity-bounded linear scan avoiding SipHash.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Packed 8-byte ASCII case-folding mask (`0x2020_2020_2020_2020`).
pub(crate) const CASE_FOLD_U64: u64 = 0x2020_2020_2020_2020;

/// Packed little-endian lowercase `"text/htm"` prefix (`b"text/htm"`).
pub(crate) const PACKED_TEXT_HTM: u64 = u64::from_le_bytes(*b"text/htm");

/// Number of cache-line-aligned atomic telemetry stripes.
pub(crate) const TELEMETRY_STRIPE_COUNT: usize = 32;

/// Bitmask mapping a thread stripe index into `0..TELEMETRY_STRIPE_COUNT`.
pub(crate) const TELEMETRY_STRIPE_MASK: usize = TELEMETRY_STRIPE_COUNT - 1;

/// Exact-path count threshold above which an `XxHash3_64` hash set replaces linear scanning.
pub(crate) const EXACT_SET_THRESHOLD: usize = 8;

/// Maximum permitted length for a single CSP directive value or extra directive name.
pub(crate) const MAX_DIRECTIVE_LEN: usize = 2048;

/// Maximum permitted length for a reporting endpoint group name or URL.
pub(crate) const MAX_ENDPOINT_LEN: usize = 512;

/// Maximum permitted number of configured route override rules.
pub(crate) const MAX_ROUTE_RULES: usize = 256;

/// Maximum permitted body size cap (`1 MiB`) for violation reports.
pub(crate) const MAX_REPORT_BYTES_LIMIT: usize = 1024 * 1024;

/// Number of 64-byte ChaCha20 keystream blocks held in the thread-local buffer (`4` x 16-byte nonces).
pub(crate) const CHACHA_BLOCK_BYTES: usize = 64;

/// Number of random bytes consumed per 128-bit cryptographic CSP nonce.
pub(crate) const NONCE_RAW_BYTES: usize = 16;

/// RFC 8439 ChaCha20 initial state constants (`"expand 32-byte k"`).
pub(crate) const CHACHA_CONSTANTS: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

/// RFC 4648 §5 URL-safe Base64 alphabet.
pub(crate) const BASE64URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Base64 padding byte (`=`).
pub(crate) const BASE64_PAD: u8 = b'=';

/// CSP directive name `default-src`.
pub(crate) const DIR_DEFAULT_SRC: &str = "default-src";

/// CSP directive name `script-src`.
pub(crate) const DIR_SCRIPT_SRC: &str = "script-src";

/// CSP directive name `style-src`.
pub(crate) const DIR_STYLE_SRC: &str = "style-src";

/// CSP directive name `img-src`.
pub(crate) const DIR_IMG_SRC: &str = "img-src";

/// CSP directive name `connect-src`.
pub(crate) const DIR_CONNECT_SRC: &str = "connect-src";

/// CSP directive name `font-src`.
pub(crate) const DIR_FONT_SRC: &str = "font-src";

/// CSP directive name `frame-ancestors`.
pub(crate) const DIR_FRAME_ANCESTORS: &str = "frame-ancestors";

/// CSP directive name `base-uri`.
pub(crate) const DIR_BASE_URI: &str = "base-uri";

/// CSP directive name `form-action`.
pub(crate) const DIR_FORM_ACTION: &str = "form-action";

/// CSP directive name `upgrade-insecure-requests`.
pub(crate) const DIR_UPGRADE_INSECURE_REQUESTS: &str = "upgrade-insecure-requests";

/// CSP source expression `'strict-dynamic'`.
pub(crate) const SRC_STRICT_DYNAMIC: &str = "'strict-dynamic'";

/// CSP source expression `'self'`.
pub(crate) const SRC_SELF: &str = "'self'";

/// CSP source expression `'none'`.
pub(crate) const SRC_NONE: &str = "'none'";

/// CSP directive name `report-to`.
pub(crate) const DIR_REPORT_TO: &str = "report-to";

/// CSP directive name `report-uri`.
pub(crate) const DIR_REPORT_URI: &str = "report-uri";

/// CSP nonce source prefix spliced before the 24-byte Base64URL nonce.
pub(crate) const NONCE_TOKEN_PREFIX: &str = "'nonce-";

/// CSP nonce source suffix spliced after the 24-byte Base64URL nonce.
pub(crate) const NONCE_TOKEN_SUFFIX: &str = "'";

/// Separator between serialized CSP directives.
pub(crate) const DIRECTIVE_SEPARATOR: &str = "; ";

/// Separator between serialized `Reporting-Endpoints` members.
pub(crate) const ENDPOINT_SEPARATOR: &str = ", ";

/// MIME type for legacy CSP Level 2 violation reports.
pub(crate) const MIME_CSP_REPORT: &str = "application/csp-report";

/// MIME type for W3C Reporting API JSON batch reports.
pub(crate) const MIME_REPORTS_JSON: &str = "application/reports+json";

/// MIME type for generic JSON payloads.
pub(crate) const MIME_JSON: &str = "application/json";

/// HTML MIME type prefix for `Content-Type` filtering.
pub(crate) const MIME_TEXT_HTML: &str = "text/html";

/// XHTML MIME type prefix for `Content-Type` filtering.
pub(crate) const MIME_XHTML: &str = "application/xhtml+xml";

/// Legacy JavaScript MIME type prefix for `Content-Type` filtering.
pub(crate) const MIME_APP_JS: &str = "application/javascript";

/// Standard JavaScript MIME type prefix for `Content-Type` filtering.
pub(crate) const MIME_TEXT_JS: &str = "text/javascript";

/// SVG MIME type prefix for `Content-Type` filtering.
pub(crate) const MIME_IMAGE_SVG: &str = "image/svg+xml";

/// PDF MIME type prefix for `Content-Type` filtering.
pub(crate) const MIME_APP_PDF: &str = "application/pdf";

/// Legacy CSP report JSON wrapper key (`"csp-report"`).
pub(crate) const JSON_KEY_CSP_REPORT: &str = "csp-report";

/// W3C Reporting API report type value (`"csp-violation"`).
pub(crate) const JSON_TYPE_CSP_VIOLATION: &str = "csp-violation";

/// W3C Reporting API report type field key (`"type"`).
pub(crate) const JSON_KEY_TYPE: &str = "type";

/// W3C Reporting API report body field key (`"body"`).
pub(crate) const JSON_KEY_BODY: &str = "body";

/// Legacy CSP report field key `"document-uri"`.
pub(crate) const JSON_KEY_DOC_URI_LEGACY: &str = "document-uri";

/// Reporting API CSP report field key `"documentURL"`.
pub(crate) const JSON_KEY_DOC_URL_MODERN: &str = "documentURL";

/// Legacy CSP report field key `"violated-directive"`.
pub(crate) const JSON_KEY_VIOLATED_LEGACY: &str = "violated-directive";

/// Legacy CSP report field key `"effective-directive"`.
pub(crate) const JSON_KEY_EFFECTIVE_LEGACY: &str = "effective-directive";

/// Reporting API CSP report field key `"effectiveDirective"`.
pub(crate) const JSON_KEY_EFFECTIVE_MODERN: &str = "effectiveDirective";

/// Legacy CSP report field key `"blocked-uri"`.
pub(crate) const JSON_KEY_BLOCKED_LEGACY: &str = "blocked-uri";

/// Reporting API CSP report field key `"blockedURL"`.
pub(crate) const JSON_KEY_BLOCKED_MODERN: &str = "blockedURL";

/// CSP report field key `"disposition"`.
pub(crate) const JSON_KEY_DISPOSITION: &str = "disposition";

/// Legacy CSP report field key `"status-code"`.
pub(crate) const JSON_KEY_STATUS_LEGACY: &str = "status-code";

/// Reporting API CSP report field key `"statusCode"`.
pub(crate) const JSON_KEY_STATUS_MODERN: &str = "statusCode";

/// Frozen HTTP/1.1 `204 No Content` wire frame for accepted CSP violation reports.
pub(crate) const WIRE_H1_204: &[u8] = b"HTTP/1.1 204 No Content\r\ncontent-length: 0\r\n\r\n";

/// Frozen HTTP/1.1 `400 Bad Request` wire frame for malformed CSP violation reports.
pub(crate) const WIRE_H1_400: &[u8] = b"HTTP/1.1 400 Bad Request\r\ncontent-type: application/json\r\ncontent-length: 30\r\n\r\n{\"error\":\"invalid_csp_report\"}";

/// Frozen HTTP/1.1 `413 Payload Too Large` wire frame for oversized CSP violation reports.
pub(crate) const WIRE_H1_413: &[u8] = b"HTTP/1.1 413 Payload Too Large\r\ncontent-type: application/json\r\ncontent-length: 31\r\n\r\n{\"error\":\"csp_report_too_large\"}";

/// Frozen HTTP/1.1 `415 Unsupported Media Type` wire frame for invalid CSP report `Content-Type`.
pub(crate) const WIRE_H1_415: &[u8] = b"HTTP/1.1 415 Unsupported Media Type\r\ncontent-type: application/json\r\ncontent-length: 35\r\n\r\n{\"error\":\"unsupported_report_type\"}";

/// JSON error body for malformed CSP violation reports.
pub(crate) const BODY_400: &[u8] = b"{\"error\":\"invalid_csp_report\"}";

/// JSON error body for oversized CSP violation reports.
pub(crate) const BODY_413: &[u8] = b"{\"error\":\"csp_report_too_large\"}";

/// JSON error body for unsupported CSP report `Content-Type`.
pub(crate) const BODY_415: &[u8] = b"{\"error\":\"unsupported_report_type\"}";

/// Error display message when a CSP policy has no directives configured.
pub(crate) const ERR_EMPTY_POLICY: &str = "csp policy must specify at least one directive";

/// Error display message when a CSP directive name or value contains unsafe characters.
pub(crate) const ERR_INVALID_DIRECTIVE: &str =
    "csp directive name or value contains invalid, control, or semicolon bytes";

/// Error display message when a reporting endpoint group or URL is invalid.
pub(crate) const ERR_INVALID_ENDPOINT: &str =
    "csp reporting endpoint group must be an RFC 9110 token with a valid URL";

/// Error display message when a configured path or prefix does not start with `/`.
pub(crate) const ERR_INVALID_PATH: &str =
    "configured csp path or prefix must start with '/' and contain no control bytes";

/// Error display message when `max_report_bytes` is zero or exceeds the safety bound.
pub(crate) const ERR_INVALID_REPORT_LIMIT: &str =
    "csp max_report_bytes must be between 1 and 1048576 bytes";

/// Error display message when configured route rules exceed the safety bound.
pub(crate) const ERR_TOO_MANY_RULES: &str = "csp route rule count exceeds maximum limit";

/// Error display message when `CspPlugin::init` is called more than once.
pub(crate) const ERR_ALREADY_INITIALIZED: &str = "csp plugin is already initialized";

/// Debug struct label for [`crate::CspEngine`].
pub(crate) const DEBUG_CSP_ENGINE: &str = "CspEngine";

/// Debug field name for `mode`.
pub(crate) const DEBUG_FIELD_MODE: &str = "mode";

/// Debug field name for `requires_nonce`.
pub(crate) const DEBUG_FIELD_REQUIRES_NONCE: &str = "requires_nonce";

/// Debug field name for `route_rules`.
pub(crate) const DEBUG_FIELD_ROUTE_RULES: &str = "route_rules";

/// Lookup table of valid RFC 9110 HTTP token bytes.
pub(crate) const HTTP_TOKEN_LUT: [bool; 256] = {
    let mut lut: [bool; 256] = [false; 256];
    let mut i: usize = 0;
    while i < 256 {
        let b: u8 = i as u8;
        let alnum: bool = b.is_ascii_alphanumeric();
        let punct: bool = matches!(
            b,
            b'!' | b'#'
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
        lut[i] = alnum || punct;
        i += 1;
    }
    lut
};
