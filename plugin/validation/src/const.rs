/// RFC 9457 Problem Details media type emitted on validation failures.
pub const PROBLEM_JSON_CONTENT_TYPE: &str = "application/problem+json; charset=utf-8";

/// Default RFC 9457 problem type URI (`"about:blank"`).
pub const DEFAULT_PROBLEM_TYPE_URI: &str = "about:blank";

/// Default maximum JSON nesting depth enforced against stack/CPU DoS attacks.
pub const DEFAULT_JSON_MAX_DEPTH: usize = 32;

/// Default maximum JSON body size in bytes (`1 MiB`).
pub const DEFAULT_JSON_MAX_BODY_BYTES: usize = 1_048_576;

/// Default HTTP status code emitted for semantic schema violations (`422 Unprocessable Entity`).
pub const DEFAULT_SEMANTIC_STATUS_CODE: usize = 422;

/// Number of cache-line-aligned per-thread telemetry counter stripes (power of two).
pub(crate) const VALIDATION_METRIC_STRIPES: usize = 32;

/// Bitmask mapping stripe assignments into `0..VALIDATION_METRIC_STRIPES`.
pub(crate) const VALIDATION_STRIPE_MASK: usize = VALIDATION_METRIC_STRIPES - 1;

/// Private context attribute key storing a stashed [`crate::ValidationFailure`] across `try_handle_sync -> handle`.
pub(crate) const ATTR_VALIDATION_FAILURE: &str = "__hyperlane_plugin_validation_failure";

/// Root path slash literal.
pub(crate) const PATH_SLASH: &str = "/";

/// Root path slash character.
pub(crate) const PATH_SLASH_CHAR: char = '/';

/// Root path slash byte.
pub(crate) const PATH_SLASH_BYTE: u8 = b'/';

/// Expected byte length of an RFC 4122 UUID string (`8-4-4-4-12`).
pub(crate) const UUID_LEN: usize = 36;

/// Expected byte length of an ISO-8601 calendar date (`YYYY-MM-DD`).
pub(crate) const ISO_DATE_LEN: usize = 10;

/// RFC 9457 title for HTTP 400 Bad Request.
pub(crate) const TITLE_BAD_REQUEST: &str = "Bad Request";

/// RFC 9457 title for HTTP 422 Unprocessable Entity.
pub(crate) const TITLE_UNPROCESSABLE_ENTITY: &str = "Unprocessable Entity";

/// Fallback RFC 9457 title for custom validation status codes.
pub(crate) const TITLE_VALIDATION_FAILED: &str = "Validation Failed";

/// Preformatted HTTP/1.1 `400 Bad Request` RFC 9457 wire prefix up to `content-length` digits.
pub(crate) const WIRE_PROBLEM_400_PREFIX: &[u8] = b"HTTP/1.1 400 Bad Request\r\ncontent-type: application/problem+json; charset=utf-8\r\nconnection: keep-alive\r\ncontent-length: ";

/// Preformatted HTTP/1.1 `422 Unprocessable Entity` RFC 9457 wire prefix up to `content-length` digits.
pub(crate) const WIRE_PROBLEM_422_PREFIX: &[u8] = b"HTTP/1.1 422 Unprocessable Entity\r\ncontent-type: application/problem+json; charset=utf-8\r\nconnection: keep-alive\r\ncontent-length: ";

/// HTTP/1.1 status line prefix (`HTTP/1.1 `).
pub(crate) const WIRE_HTTP11_PREFIX: &[u8] = b"HTTP/1.1 ";

/// HTTP/1.1 RFC 9457 headers following the status line up to `content-length` digits.
pub(crate) const WIRE_PROBLEM_HEADERS_MID: &[u8] = b"\r\ncontent-type: application/problem+json; charset=utf-8\r\nconnection: keep-alive\r\ncontent-length: ";

/// HTTP/1.1 header terminator (`\r\n\r\n`).
pub(crate) const WIRE_HEADER_END: &[u8] = b"\r\n\r\n";

/// Maximum HTTP/1.1 header headroom reserved at the front of a single RFC 9457 wire buffer.
pub(crate) const WIRE_PROBLEM_HEADER_RESERVE: usize = 160;

/// Field name reported for top-level body failures.
pub(crate) const FIELD_BODY: &str = "$body";

/// Validation failure message for missing required header.
pub(crate) const MSG_HEADER_REQUIRED: &str = "missing required header";

/// Validation failure message for missing required query parameter.
pub(crate) const MSG_QUERY_REQUIRED: &str = "missing required query parameter";

/// Validation failure message for minimum length violation.
pub(crate) const MSG_TOO_SHORT: &str = "value is shorter than min_len";

/// Validation failure message for maximum length violation.
pub(crate) const MSG_TOO_LONG: &str = "value exceeds max_len";

/// Validation failure message for non-ASCII content when `ascii_only` is set.
pub(crate) const MSG_NON_ASCII: &str = "value must contain ASCII characters only";

/// Validation failure message for invalid integer syntax.
pub(crate) const MSG_INVALID_INT: &str = "value must be a valid 64-bit integer";

/// Validation failure message for integer minimum violation.
pub(crate) const MSG_INT_TOO_SMALL: &str = "integer value is below int_min";

/// Validation failure message for integer maximum violation.
pub(crate) const MSG_INT_TOO_LARGE: &str = "integer value exceeds int_max";

/// Validation failure message for invalid floating-point syntax.
pub(crate) const MSG_INVALID_FLOAT: &str = "value must be a finite number";

/// Validation failure message for float minimum violation.
pub(crate) const MSG_FLOAT_TOO_SMALL: &str = "numeric value is below minimum";

/// Validation failure message for float maximum violation.
pub(crate) const MSG_FLOAT_TOO_LARGE: &str = "numeric value exceeds maximum";

/// Validation failure message for disallowed enum value.
pub(crate) const MSG_NOT_ALLOWED: &str = "value is not in allowed_values";

/// Validation failure message for missing required prefix.
pub(crate) const MSG_PREFIX_MISMATCH: &str = "value does not match required prefix";

/// Validation failure message for missing required suffix.
pub(crate) const MSG_SUFFIX_MISMATCH: &str = "value does not match required suffix";

/// Validation failure message for format mismatch.
pub(crate) const MSG_FORMAT_MISMATCH: &str = "value does not match required format";

/// Validation failure message for missing required JSON body.
pub(crate) const MSG_BODY_REQUIRED: &str = "request body is required";

/// Validation failure message for oversized JSON body.
pub(crate) const MSG_BODY_TOO_LARGE: &str = "request body exceeds max_body_bytes";

/// Validation failure message for malformed JSON syntax.
pub(crate) const MSG_INVALID_JSON: &str = "malformed JSON payload";

/// Validation failure message for excessive JSON nesting depth.
pub(crate) const MSG_JSON_MAX_DEPTH: &str = "JSON nesting exceeds max_depth";

/// Validation failure message for JSON root type mismatch.
pub(crate) const MSG_JSON_ROOT_TYPE: &str = "JSON root type does not match schema";

/// Validation failure message for JSON property type mismatch.
pub(crate) const MSG_JSON_PROP_TYPE: &str = "JSON property type does not match schema";

/// Validation failure message for missing required JSON property.
pub(crate) const MSG_JSON_PROP_REQUIRED: &str = "missing required JSON property";

/// Validation failure message for forbidden additional JSON property.
pub(crate) const MSG_JSON_ADDITIONAL_PROP: &str = "unknown JSON property is not allowed";

/// Validation failure message for JSON array below `min_items` or `min_len`.
pub(crate) const MSG_JSON_ARRAY_TOO_SHORT: &str = "JSON array has fewer items than allowed";

/// Validation failure message for JSON array above `max_items` or `max_len`.
pub(crate) const MSG_JSON_ARRAY_TOO_LONG: &str = "JSON array has more items than allowed";

/// JSON prefix for RFC 9457 `type` field.
pub(crate) const JSON_TYPE_PREFIX: &[u8] = br#"{"type":"#;

/// JSON key for RFC 9457 `title` field.
pub(crate) const JSON_TITLE_KEY: &[u8] = br#","title":"#;

/// JSON key for RFC 9457 `status` field.
pub(crate) const JSON_STATUS_KEY: &[u8] = br#","status":"#;

/// JSON key for RFC 9457 `detail` field.
pub(crate) const JSON_DETAIL_KEY: &[u8] = br#","detail":"#;

/// JSON key for RFC 9457 extension `field` member.
pub(crate) const JSON_FIELD_KEY: &[u8] = br#","field":"#;

/// Lowercase hexadecimal digit table for `\u00XX` JSON control escaping.
pub(crate) const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

/// JSON escaped double-quote sequence.
pub(crate) const ESC_QUOTE: &[u8] = b"\\\"";

/// JSON escaped backslash sequence.
pub(crate) const ESC_BACKSLASH: &[u8] = b"\\\\";

/// JSON escaped backspace sequence.
pub(crate) const ESC_BS: &[u8] = b"\\b";

/// JSON escaped form-feed sequence.
pub(crate) const ESC_FF: &[u8] = b"\\f";

/// JSON escaped line-feed sequence.
pub(crate) const ESC_LF: &[u8] = b"\\n";

/// JSON escaped carriage-return sequence.
pub(crate) const ESC_CR: &[u8] = b"\\r";

/// JSON escaped tab sequence.
pub(crate) const ESC_TAB: &[u8] = b"\\t";

/// JSON Unicode escape prefix for ASCII control bytes.
pub(crate) const ESC_UNICODE_PREFIX: &[u8] = b"\\u00";

/// JSON literal `true`.
pub(crate) const JSON_LIT_TRUE: &[u8] = b"true";

/// JSON literal `false`.
pub(crate) const JSON_LIT_FALSE: &[u8] = b"false";

/// JSON literal `null`.
pub(crate) const JSON_LIT_NULL: &[u8] = b"null";

/// Compile-time lookup table mapping ASCII bytes to hex digit value (`0..=15`) or `0xFF`.
pub(crate) const HEX_LUT: [u8; 256] = {
    let mut table: [u8; 256] = [0xFF; 256];
    let mut i: usize = 0;
    while i < 10 {
        table[(b'0' as usize) + i] = i as u8;
        i += 1;
    }
    let mut j: usize = 0;
    while j < 6 {
        table[(b'a' as usize) + j] = (10 + j) as u8;
        table[(b'A' as usize) + j] = (10 + j) as u8;
        j += 1;
    }
    table
};

/// Compile-time lookup table of valid ASCII alphanumeric bytes (`[A-Za-z0-9]`).
pub(crate) const ALNUM_LUT: [bool; 256] = {
    let mut table: [bool; 256] = [false; 256];
    let mut b: usize = 0;
    while b < 256 {
        let byte: u8 = b as u8;
        table[b] = byte.is_ascii_alphanumeric();
        b += 1;
    }
    table
};

/// Compile-time lookup table of valid RFC-safe email local-part ASCII bytes.
pub(crate) const EMAIL_LOCAL_LUT: [bool; 256] = {
    let mut table: [bool; 256] = ALNUM_LUT;
    let extra: &[u8] = b"!#$%&'*+-/=?^_`{|}~.";
    let mut i: usize = 0;
    while i < extra.len() {
        table[extra[i] as usize] = true;
        i += 1;
    }
    table
};

/// Compile-time lookup table of valid email domain label bytes (`[A-Za-z0-9-]`).
pub(crate) const EMAIL_DOMAIN_LUT: [bool; 256] = {
    let mut table: [bool; 256] = ALNUM_LUT;
    table[b'-' as usize] = true;
    table
};

/// Canonical label for [`crate::ValidationErrorKind::Header`].
pub(crate) const KIND_HEADER: &str = "header";

/// Canonical label for [`crate::ValidationErrorKind::Query`].
pub(crate) const KIND_QUERY: &str = "query";

/// Canonical label for [`crate::ValidationErrorKind::Body`].
pub(crate) const KIND_BODY: &str = "body";

/// Canonical label for [`crate::ValidationErrorKind::JsonSyntax`].
pub(crate) const KIND_JSON_SYNTAX: &str = "json_syntax";

/// Maximum hash map capacity eligible for linear scan fast paths.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Maximum JSON object property count stored in a flat cache-friendly linear slice.
pub(crate) const SMALL_JSON_PROP_LIMIT: usize = 8;

/// Maximum exact route count stored in a flat linear slice avoiding hashing.
pub(crate) const SMALL_ROUTE_LINEAR_LIMIT: usize = 8;

/// Maximum exact bypass path count stored in a flat linear slice avoiding hashing.
pub(crate) const SMALL_BYPASS_LINEAR_LIMIT: usize = 8;

/// ASCII `@` byte separating email local and domain parts.
pub(crate) const BYTE_AT: u8 = b'@';

/// ASCII double-quote byte `"` delimiting JSON strings.
pub(crate) const BYTE_QUOTE: u8 = b'"';

/// ASCII backslash byte `\` introducing JSON escape sequences.
pub(crate) const BYTE_BACKSLASH: u8 = b'\\';

/// ASCII space threshold (`0x20`) below which bytes are illegal unescaped JSON control chars.
pub(crate) const BYTE_SPACE: u8 = 0x20;
