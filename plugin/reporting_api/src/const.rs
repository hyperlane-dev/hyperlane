/// Canonical lowercase W3C Reporting API v1 `Reporting-Endpoints` response header name.
pub const HEADER_REPORTING_ENDPOINTS: &str = "reporting-endpoints";

/// Canonical lowercase W3C Network Error Logging `NEL` response header name.
pub const HEADER_NEL: &str = "nel";

/// MIME media type for W3C Reporting API v1 batched JSON reports.
pub const CONTENT_TYPE_REPORTS_JSON: &str = "application/reports+json";

/// MIME media type for legacy CSP Level 2 JSON violation reports.
pub const CONTENT_TYPE_CSP_REPORT: &str = "application/csp-report";

/// Default built-in report ingestion endpoint path.
pub const DEFAULT_INGEST_PATH: &str = "/_reports";

/// Default maximum request body size accepted by the report collector (`64 KiB`).
pub const DEFAULT_MAX_BODY_BYTES: usize = 65_536;

/// Default bounded ring-buffer capacity for stored [`crate::BrowserReport`] summaries.
pub const DEFAULT_MAX_STORED_REPORTS: usize = 1024;

/// Default NEL policy `max_age` duration in seconds (24 hours).
pub const DEFAULT_NEL_MAX_AGE_SECS: u64 = 86_400;

/// Strict security preset NEL policy `max_age` duration in seconds (30 days).
pub const STRICT_NEL_MAX_AGE_SECS: u64 = 2_592_000;

/// Default reporting endpoint group name used by presets.
pub const DEFAULT_ENDPOINT_NAME: &str = "default";

/// Dedicated CSP endpoint group name used by the strict security preset.
pub const CSP_ENDPOINT_NAME: &str = "csp-endpoint";

/// Dedicated NEL endpoint group name used by the strict security preset.
pub const NEL_ENDPOINT_NAME: &str = "nel-endpoint";

/// Number of cache-line-aligned atomic telemetry stripes (power of two).
pub(crate) const TELEMETRY_STRIPE_COUNT: usize = 32;

/// Maximum retained characters for [`crate::BrowserReport::body_summary`].
pub(crate) const MAX_BODY_SUMMARY_BYTES: usize = 512;

/// Internal context attribute key storing keep-alive reusable pending ingest response state.
pub(crate) const ATTR_PENDING_INGEST_KEY: &str = "hyperlane_plugin_reporting_api_pending";

/// Small-map linear scan capacity threshold avoiding SipHash probing on compact header and attribute maps.
pub(crate) const SMALL_MAP_SCAN_LIMIT: usize = 16;

/// Canonical root path literal.
pub(crate) const ROOT_PATH: &str = "/";

/// Required HTTPS URL scheme prefix for W3C Reporting API endpoints.
pub(crate) const HTTPS_URL_PREFIX: &str = "https://";

/// Lowercase `X-Forwarded-Proto` request header name for secure-context detection.
pub(crate) const HEADER_X_FORWARDED_PROTO: &str = "x-forwarded-proto";

/// Lowercase `Forwarded` request header name for RFC 7239 secure-context detection.
pub(crate) const HEADER_FORWARDED: &str = "forwarded";

/// Lowercase `Front-End-Https` request header name for reverse-proxy HTTPS detection.
pub(crate) const HEADER_FRONT_END_HTTPS: &str = "front-end-https";

/// Lowercase `X-Url-Scheme` request header name for reverse-proxy HTTPS detection.
pub(crate) const HEADER_X_URL_SCHEME: &str = "x-url-scheme";

/// Lowercase `https` scheme token.
pub(crate) const SCHEME_HTTPS: &str = "https";

/// Lowercase `proto=` parameter prefix inside RFC 7239 `Forwarded` headers.
pub(crate) const FORWARDED_PROTO_PREFIX: &str = "proto=";

/// Lowercase `on` value for `Front-End-Https`.
pub(crate) const VALUE_ON: &str = "on";

/// JSON key for `report_to` in NEL header payloads.
pub(crate) const NEL_KEY_REPORT_TO: &str = "report_to";

/// JSON key for `max_age` in NEL header payloads.
pub(crate) const NEL_KEY_MAX_AGE: &str = "max_age";

/// JSON key for `include_subdomains` in NEL header payloads.
pub(crate) const NEL_KEY_INCLUDE_SUBDOMAINS: &str = "include_subdomains";

/// JSON key for `success_fraction` in NEL header payloads.
pub(crate) const NEL_KEY_SUCCESS_FRACTION: &str = "success_fraction";

/// JSON key for `failure_fraction` in NEL header payloads.
pub(crate) const NEL_KEY_FAILURE_FRACTION: &str = "failure_fraction";

/// JSON key for `request_headers` in NEL header payloads.
pub(crate) const NEL_KEY_REQUEST_HEADERS: &str = "request_headers";

/// JSON key for `response_headers` in NEL header payloads.
pub(crate) const NEL_KEY_RESPONSE_HEADERS: &str = "response_headers";

/// JSON field name for report `age`.
pub(crate) const JSON_FIELD_AGE: &str = "age";

/// JSON field name for report `type`.
pub(crate) const JSON_FIELD_TYPE: &str = "type";

/// JSON field name for report `url`.
pub(crate) const JSON_FIELD_URL: &str = "url";

/// JSON field name for report `user_agent`.
pub(crate) const JSON_FIELD_USER_AGENT: &str = "user_agent";

/// JSON field name for report `body`.
pub(crate) const JSON_FIELD_BODY: &str = "body";

/// JSON field name wrapping legacy CSP Level 2 violation payloads.
pub(crate) const JSON_FIELD_CSP_REPORT: &str = "csp-report";

/// JSON field name for `document-uri` inside legacy CSP Level 2 payloads.
pub(crate) const JSON_FIELD_DOCUMENT_URI: &str = "document-uri";

/// Canonical report type string for CSP violations.
pub(crate) const REPORT_TYPE_CSP: &str = "csp-violation";

/// Canonical report type string for Network Error Logging reports.
pub(crate) const REPORT_TYPE_NEL: &str = "network-error";

/// Canonical report type string for browser deprecation reports.
pub(crate) const REPORT_TYPE_DEPRECATION: &str = "deprecation";

/// Canonical report type string for browser intervention reports.
pub(crate) const REPORT_TYPE_INTERVENTION: &str = "intervention";

/// Canonical report type string for browser crash reports.
pub(crate) const REPORT_TYPE_CRASH: &str = "crash";

/// Canonical report type string for COOP reports.
pub(crate) const REPORT_TYPE_COOP: &str = "coop";

/// Canonical report type string for COEP reports.
pub(crate) const REPORT_TYPE_COEP: &str = "coep";

/// Canonical report type string for Permissions-Policy violation reports.
pub(crate) const REPORT_TYPE_PERMISSIONS_POLICY: &str = "permissions-policy-violation";

/// Canonical report type string for Document-Policy violation reports.
pub(crate) const REPORT_TYPE_DOCUMENT_POLICY: &str = "document-policy-violation";

/// Canonical report type string for Integrity-Policy violation reports.
pub(crate) const REPORT_TYPE_INTEGRITY: &str = "integrity-violation";

/// Default JSON error content type emitted on collector rejections.
pub(crate) const ERROR_CONTENT_TYPE_JSON: &str = "application/json";

/// Prebuilt frozen HTTP/1.1 `204 No Content` wire frame for accepted report batches.
pub(crate) const WIRE_204_NO_CONTENT: &[u8] =
    b"HTTP/1.1 204 No Content\r\ncontent-length: 0\r\nconnection: keep-alive\r\n\r\n";

/// Prebuilt frozen HTTP/1.1 `400 Bad Request` wire frame for malformed report JSON.
pub(crate) const WIRE_400_BAD_REQUEST: &[u8] = b"HTTP/1.1 400 Bad Request\r\ncontent-type: application/json\r\ncontent-length: 34\r\nconnection: keep-alive\r\n\r\n{\"error\":\"invalid_report_payload\"}";

/// Prebuilt frozen HTTP/1.1 `405 Method Not Allowed` wire frame for non-POST collector requests.
pub(crate) const WIRE_405_METHOD_NOT_ALLOWED: &[u8] = b"HTTP/1.1 405 Method Not Allowed\r\nallow: POST\r\ncontent-type: application/json\r\ncontent-length: 30\r\nconnection: keep-alive\r\n\r\n{\"error\":\"method_not_allowed\"}";

/// Prebuilt frozen HTTP/1.1 `413 Payload Too Large` wire frame for oversized report bodies.
pub(crate) const WIRE_413_PAYLOAD_TOO_LARGE: &[u8] = b"HTTP/1.1 413 Payload Too Large\r\ncontent-type: application/json\r\ncontent-length: 29\r\nconnection: keep-alive\r\n\r\n{\"error\":\"payload_too_large\"}";

/// Prebuilt frozen HTTP/1.1 `415 Unsupported Media Type` wire frame for invalid report `Content-Type`.
pub(crate) const WIRE_415_UNSUPPORTED_MEDIA_TYPE: &[u8] = b"HTTP/1.1 415 Unsupported Media Type\r\ncontent-type: application/json\r\ncontent-length: 34\r\nconnection: keep-alive\r\n\r\n{\"error\":\"unsupported_media_type\"}";

/// Error JSON body for HTTP/2 and HTTP/3 `400 Bad Request` responses.
pub(crate) const BODY_400_INVALID_PAYLOAD: &[u8] = b"{\"error\":\"invalid_report_payload\"}";

/// Error JSON body for HTTP/2 and HTTP/3 `405 Method Not Allowed` responses.
pub(crate) const BODY_405_METHOD_NOT_ALLOWED: &[u8] = b"{\"error\":\"method_not_allowed\"}";

/// Error JSON body for HTTP/2 and HTTP/3 `413 Payload Too Large` responses.
pub(crate) const BODY_413_PAYLOAD_TOO_LARGE: &[u8] = b"{\"error\":\"payload_too_large\"}";

/// Error JSON body for HTTP/2 and HTTP/3 `415 Unsupported Media Type` responses.
pub(crate) const BODY_415_UNSUPPORTED_MEDIA_TYPE: &[u8] = b"{\"error\":\"unsupported_media_type\"}";

/// Lowercase `allow` header name emitted on `405 Method Not Allowed` responses.
pub(crate) const HEADER_ALLOW: &str = "allow";

/// Allowed method token emitted in `Allow` header on `405`.
pub(crate) const METHOD_POST_STR: &str = "POST";

/// ASCII space byte (`0x20`).
pub(crate) const BYTE_SPACE: u8 = 0x20;

/// ASCII DEL byte (`0x7F`).
pub(crate) const BYTE_DEL: u8 = 0x7F;

/// ASCII forward slash byte (`'/'`).
pub(crate) const BYTE_SLASH: u8 = b'/';

/// ASCII double quote byte (`'"'`).
pub(crate) const BYTE_QUOTE: u8 = b'"';

/// ASCII backslash byte (`'\\'`).
pub(crate) const BYTE_BACKSLASH: u8 = b'\\';

/// ASCII semicolon byte (`';'`).
pub(crate) const BYTE_SEMICOLON: u8 = b';';

/// ASCII comma byte (`','`).
pub(crate) const BYTE_COMMA: u8 = b',';

/// ASCII colon byte (`':'`).
pub(crate) const BYTE_COLON: u8 = b':';

/// ASCII lowercase `'a'` byte.
pub(crate) const BYTE_LOWER_A: u8 = b'a';

/// ASCII lowercase `'z'` byte.
pub(crate) const BYTE_LOWER_Z: u8 = b'z';

/// ASCII `'*'` byte.
pub(crate) const BYTE_ASTERISK: u8 = b'*';

/// ASCII `'_'` byte.
#[cfg(target_arch = "x86_64")]
pub(crate) const BYTE_UNDERSCORE: u8 = b'_';

/// ASCII `'-'` byte.
#[cfg(target_arch = "x86_64")]
pub(crate) const BYTE_DASH: u8 = b'-';

/// ASCII `'.'` byte.
#[cfg(target_arch = "x86_64")]
pub(crate) const BYTE_DOT: u8 = b'.';

/// NEON `vqtbl1q_u8` low-nibble lookup table for exact RFC 8941 dictionary key validation.
#[cfg(target_arch = "aarch64")]
pub(crate) const NEON_SF_KEY_LO_LUT: [u8; 16] = [
    0x12, 0x1A, 0x1A, 0x1A, 0x1A, 0x1A, 0x1A, 0x1A, 0x1A, 0x1A, 0x19, 0x08, 0x08, 0x09, 0x09, 0x0C,
];

/// NEON `vqtbl1q_u8` high-nibble lookup table for exact RFC 8941 dictionary key validation.
#[cfg(target_arch = "aarch64")]
pub(crate) const NEON_SF_KEY_HI_LUT: [u8; 16] = [
    0x00, 0x00, 0x01, 0x02, 0x00, 0x04, 0x08, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// NEON `vqtbl1q_u8` low-nibble lookup table for exact RFC 9110 `tchar` header token validation.
#[cfg(target_arch = "aarch64")]
pub(crate) const NEON_HTTP_TCHAR_LO_LUT: [u8; 16] = [
    0x3A, 0x3F, 0x3E, 0x3F, 0x3F, 0x3F, 0x3F, 0x3F, 0x3E, 0x3E, 0x3D, 0x15, 0x34, 0x15, 0x3D, 0x1C,
];

/// NEON `vqtbl1q_u8` high-nibble lookup table for exact RFC 9110 `tchar` header token validation.
#[cfg(target_arch = "aarch64")]
pub(crate) const NEON_HTTP_TCHAR_HI_LUT: [u8; 16] = [
    0x00, 0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// ASCII `'!'` byte (lowest printable non-space ASCII byte `0x21`).
pub(crate) const BYTE_PRINTABLE_MIN: u8 = 0x21;

/// ASCII `'~'` byte (highest printable non-DEL ASCII byte `0x7E`).
pub(crate) const BYTE_PRINTABLE_MAX: u8 = 0x7E;

/// Signed `i8` constant immediately preceding `0x21` for SSE2 range checks.
#[cfg(target_arch = "x86_64")]
pub(crate) const SSE2_BEFORE_PRINTABLE_MIN: i8 = 0x20;

/// Signed `i8` constant immediately following `0x7E` for SSE2 range checks.
#[cfg(target_arch = "x86_64")]
pub(crate) const SSE2_AFTER_PRINTABLE_MAX: i8 = 0x7F;

/// Signed `i8` constant immediately preceding `'a'` for SSE2 checks.
#[cfg(target_arch = "x86_64")]
pub(crate) const SSE2_BEFORE_LOWER_A: i8 = (b'a' - 1) as i8;

/// Signed `i8` constant immediately following `'z'` for SSE2 checks.
#[cfg(target_arch = "x86_64")]
pub(crate) const SSE2_AFTER_LOWER_Z: i8 = (b'z' + 1) as i8;

/// Signed `i8` constant immediately preceding `'0'` for SSE2 checks.
#[cfg(target_arch = "x86_64")]
pub(crate) const SSE2_BEFORE_ZERO: i8 = (b'0' - 1) as i8;

/// Signed `i8` constant immediately following `'9'` for SSE2 checks.
#[cfg(target_arch = "x86_64")]
pub(crate) const SSE2_AFTER_NINE: i8 = (b'9' + 1) as i8;

/// 8-byte SWAR lane-ones mask (`0x01` per byte).
pub(crate) const SWAR_LO_ONES: u64 = 0x0101_0101_0101_0101;

/// 8-byte SWAR high-bit mask (`0x80` per byte).
pub(crate) const SWAR_HI_BITS: u64 = 0x8080_8080_8080_8080;

/// 8-byte SWAR threshold for bytes `< 0x21` (`0x21` per byte).
pub(crate) const SWAR_PRINTABLE_MIN: u64 = 0x2121_2121_2121_2121;

/// 8-byte SWAR broadcast of `'"'` (`0x22` per byte).
pub(crate) const SWAR_QUOTE: u64 = 0x2222_2222_2222_2222;

/// 8-byte SWAR broadcast of `'\\'` (`0x5C` per byte).
pub(crate) const SWAR_BACKSLASH: u64 = 0x5C5C_5C5C_5C5C_5C5C;

/// 8-byte SWAR broadcast of `0x7F` (`DEL`) per byte.
pub(crate) const SWAR_DEL: u64 = 0x7F7F_7F7F_7F7F_7F7F;

/// RFC 8941 Structured Field dictionary key character LUT (`a-z`, `0-9`, `_`, `-`, `.`, `*`).
pub(crate) const SF_KEY_CHAR_LUT: [bool; 256] = {
    let mut lut: [bool; 256] = [false; 256];
    let mut b: usize = b'a' as usize;
    while b <= b'z' as usize {
        lut[b] = true;
        b += 1;
    }
    let mut d: usize = b'0' as usize;
    while d <= b'9' as usize {
        lut[d] = true;
        d += 1;
    }
    lut[b'_' as usize] = true;
    lut[b'-' as usize] = true;
    lut[b'.' as usize] = true;
    lut[b'*' as usize] = true;
    lut
};

/// RFC 9110 HTTP token (`tchar`) 256-entry lookup table for NEL header-name validation.
pub(crate) const HTTP_TCHAR_LUT: [bool; 256] = {
    let mut lut: [bool; 256] = [false; 256];
    let mut b: usize = b'0' as usize;
    while b <= b'9' as usize {
        lut[b] = true;
        b += 1;
    }
    let mut u: usize = b'A' as usize;
    while u <= b'Z' as usize {
        lut[u] = true;
        u += 1;
    }
    let mut l: usize = b'a' as usize;
    while l <= b'z' as usize {
        lut[l] = true;
        l += 1;
    }
    let specials: &[u8] = b"!#$%&'*+-.^_`|~";
    let mut idx: usize = 0;
    while idx < specials.len() {
        lut[specials[idx] as usize] = true;
        idx += 1;
    }
    lut
};

/// Strict security preset NEL `success_fraction` (`1%`).
pub(crate) const STRICT_NEL_SUCCESS_FRACTION: f64 = 0.01;

/// Default NEL `failure_fraction` (`100%`).
pub(crate) const DEFAULT_NEL_FAILURE_FRACTION: f64 = 1.0;

/// Zero fraction constant for NEL policy configuration.
pub(crate) const NEL_ZERO_FRACTION: f64 = 0.0;

/// Maximum valid fraction value for NEL sampling rates.
pub(crate) const NEL_MAX_FRACTION: f64 = 1.0;

/// Error label for `success_fraction` validation errors.
pub(crate) const LABEL_SUCCESS_FRACTION: &str = "success_fraction";

/// Error label for `failure_fraction` validation errors.
pub(crate) const LABEL_FAILURE_FRACTION: &str = "failure_fraction";

/// Prefix for `Display` formatting of [`crate::ReportingApiError::InvalidEndpointName`].
pub(crate) const ERR_PREFIX_ENDPOINT_NAME: &str = "invalid RFC 8941 reporting endpoint name: ";

/// Prefix for `Display` formatting of [`crate::ReportingApiError::InvalidEndpointUrl`].
pub(crate) const ERR_PREFIX_ENDPOINT_URL: &str = "invalid HTTPS reporting endpoint URL: ";

/// Prefix for `Display` formatting of [`crate::ReportingApiError::DuplicateEndpointName`].
pub(crate) const ERR_PREFIX_DUPLICATE_ENDPOINT: &str = "duplicate reporting endpoint name: ";

/// Prefix for `Display` formatting of [`crate::ReportingApiError::InvalidNelReportTo`].
pub(crate) const ERR_PREFIX_NEL_REPORT_TO: &str = "invalid NEL report_to group name: ";

/// Prefix for `Display` formatting of [`crate::ReportingApiError::InvalidNelFraction`].
pub(crate) const ERR_PREFIX_NEL_FRACTION: &str = "invalid NEL sampling fraction: ";

/// Prefix for `Display` formatting of [`crate::ReportingApiError::InvalidNelHeaderName`].
pub(crate) const ERR_PREFIX_NEL_HEADER: &str = "invalid NEL header token name: ";

/// Prefix for `Display` formatting of [`crate::ReportingApiError::InvalidPathPrefix`].
pub(crate) const ERR_PREFIX_PATH_PREFIX: &str = "invalid reporting path override prefix: ";

/// Prefix for `Display` formatting of [`crate::ReportingApiError::InvalidIngestPath`].
pub(crate) const ERR_PREFIX_INGEST_PATH: &str = "invalid reporting ingestion endpoint path: ";

/// Display message for [`crate::ReportingApiError::InvalidMaxBodyBytes`].
pub(crate) const ERR_MSG_MAX_BODY_BYTES: &str =
    "reporting max_body_bytes must be greater than zero";

/// Display message for [`crate::ReportingApiError::AlreadyInitialized`].
pub(crate) const ERR_MSG_ALREADY_INITIALIZED: &str = "ReportingApiPlugin is already initialized";
