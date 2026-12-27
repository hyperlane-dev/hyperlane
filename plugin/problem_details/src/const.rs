/// RFC 9457 media type for Problem Details JSON responses.
pub const PROBLEM_JSON_MEDIA_TYPE: &str = "application/problem+json; charset=utf-8";

/// Media type prefix checked to avoid double-wrapping existing Problem Details responses.
pub const PROBLEM_JSON_PREFIX: &str = "application/problem+json";

/// Default RFC 9457 `type` URI (`"about:blank"`).
pub const ABOUT_BLANK_TYPE: &str = "about:blank";

/// Default fallback title for unrecognized error status codes.
pub(crate) const DEFAULT_ERROR_TITLE: &str = "HTTP Error";

/// Standard status code titles for RFC 9457 normalization.
pub(crate) const TITLE_BAD_REQUEST: &str = "Bad Request";

/// Standard title for HTTP 401.
pub(crate) const TITLE_UNAUTHORIZED: &str = "Unauthorized";

/// Standard title for HTTP 403.
pub(crate) const TITLE_FORBIDDEN: &str = "Forbidden";

/// Standard title for HTTP 404.
pub(crate) const TITLE_NOT_FOUND: &str = "Not Found";

/// Standard title for HTTP 405.
pub(crate) const TITLE_METHOD_NOT_ALLOWED: &str = "Method Not Allowed";

/// Standard title for HTTP 409.
pub(crate) const TITLE_CONFLICT: &str = "Conflict";

/// Standard title for HTTP 413.
pub(crate) const TITLE_PAYLOAD_TOO_LARGE: &str = "Payload Too Large";

/// Standard title for HTTP 422.
pub(crate) const TITLE_UNPROCESSABLE_ENTITY: &str = "Unprocessable Entity";

/// Standard title for HTTP 429.
pub(crate) const TITLE_TOO_MANY_REQUESTS: &str = "Too Many Requests";

/// Standard title for HTTP 500.
pub(crate) const TITLE_INTERNAL_SERVER_ERROR: &str = "Internal Server Error";

/// Standard title for HTTP 502.
pub(crate) const TITLE_BAD_GATEWAY: &str = "Bad Gateway";

/// Standard title for HTTP 503.
pub(crate) const TITLE_SERVICE_UNAVAILABLE: &str = "Service Unavailable";

/// Standard title for HTTP 504.
pub(crate) const TITLE_GATEWAY_TIMEOUT: &str = "Gateway Timeout";

/// Plain text media prefix eligible for automatic wrapping.
pub(crate) const TEXT_PLAIN_PREFIX: &str = "text/plain";

/// Stack copy scratch capacity in bytes for zero-allocation detail and instance slicing.
pub(crate) const STACK_COPY_CAP: usize = 256;

/// JSON prefix when writing an arbitrary `type` URI.
pub(crate) const JSON_TYPE_KEY: &[u8] = br#"{"type":"#;

/// Combined JSON prefix when `type` is the default `"about:blank"`.
pub(crate) const JSON_ABOUT_BLANK_PREFIX: &[u8] = br#"{"type":"about:blank","title":"#;

/// JSON field prefix for `title`.
pub(crate) const JSON_TITLE_KEY: &[u8] = br#","title":"#;

/// JSON field prefix for `status`.
pub(crate) const JSON_STATUS_KEY: &[u8] = br#","status":"#;

/// JSON field prefix for `detail`.
pub(crate) const JSON_DETAIL_KEY: &[u8] = br#","detail":"#;

/// JSON field prefix for `instance`.
pub(crate) const JSON_INSTANCE_KEY: &[u8] = br#","instance":"#;

/// Lowercase hexadecimal digits used for `\u00XX` JSON control escapes.
pub(crate) const JSON_HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

/// Two-digit ASCII decimal lookup pairs for branch-light status code formatting.
pub(crate) const DEC_DIGITS_LUT: &[u8; 200] = b"00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899";

/// JSON Unicode escape prefix for ASCII control bytes.
pub(crate) const JSON_UNICODE_PREFIX: &[u8] = b"\\u00";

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

/// ASCII double-quote byte.
pub(crate) const BYTE_QUOTE: u8 = b'"';

/// ASCII backslash byte.
pub(crate) const BYTE_BACKSLASH: u8 = b'\\';

/// ASCII forward-slash byte.
pub(crate) const BYTE_SLASH: u8 = b'/';

/// ASCII comma byte.
pub(crate) const BYTE_COMMA: u8 = b',';

/// ASCII colon byte.
pub(crate) const BYTE_COLON: u8 = b':';

/// ASCII closing brace byte.
pub(crate) const BYTE_RBRACE: u8 = b'}';

/// ASCII digit zero byte.
pub(crate) const BYTE_ZERO: u8 = b'0';

/// ASCII backspace control byte (`0x08`).
pub(crate) const BYTE_BS: u8 = 0x08;

/// ASCII tab control byte (`0x09`).
pub(crate) const BYTE_TAB: u8 = 0x09;

/// ASCII line-feed control byte (`0x0A`).
pub(crate) const BYTE_LF: u8 = 0x0A;

/// ASCII form-feed control byte (`0x0C`).
pub(crate) const BYTE_FF: u8 = 0x0C;

/// ASCII carriage-return control byte (`0x0D`).
pub(crate) const BYTE_CR: u8 = 0x0D;

/// Exclusive upper bound of ASCII control bytes requiring JSON escaping.
pub(crate) const BYTE_CONTROL_LIMIT: u8 = 0x20;

/// Prebuilt minimal RFC 9457 JSON template for HTTP 400.
pub(crate) const TEMPLATE_400: &[u8] =
    br#"{"type":"about:blank","title":"Bad Request","status":400}"#;

/// Prebuilt minimal RFC 9457 JSON template for HTTP 401.
pub(crate) const TEMPLATE_401: &[u8] =
    br#"{"type":"about:blank","title":"Unauthorized","status":401}"#;

/// Prebuilt minimal RFC 9457 JSON template for HTTP 403.
pub(crate) const TEMPLATE_403: &[u8] =
    br#"{"type":"about:blank","title":"Forbidden","status":403}"#;

/// Prebuilt minimal RFC 9457 JSON template for HTTP 404.
pub(crate) const TEMPLATE_404: &[u8] =
    br#"{"type":"about:blank","title":"Not Found","status":404}"#;

/// Prebuilt minimal RFC 9457 JSON template for HTTP 405.
pub(crate) const TEMPLATE_405: &[u8] =
    br#"{"type":"about:blank","title":"Method Not Allowed","status":405}"#;

/// Prebuilt minimal RFC 9457 JSON template for HTTP 409.
pub(crate) const TEMPLATE_409: &[u8] = br#"{"type":"about:blank","title":"Conflict","status":409}"#;

/// Prebuilt minimal RFC 9457 JSON template for HTTP 413.
pub(crate) const TEMPLATE_413: &[u8] =
    br#"{"type":"about:blank","title":"Payload Too Large","status":413}"#;

/// Prebuilt minimal RFC 9457 JSON template for HTTP 422.
pub(crate) const TEMPLATE_422: &[u8] =
    br#"{"type":"about:blank","title":"Unprocessable Entity","status":422}"#;

/// Prebuilt minimal RFC 9457 JSON template for HTTP 429.
pub(crate) const TEMPLATE_429: &[u8] =
    br#"{"type":"about:blank","title":"Too Many Requests","status":429}"#;

/// Prebuilt minimal RFC 9457 JSON template for HTTP 500.
pub(crate) const TEMPLATE_500: &[u8] =
    br#"{"type":"about:blank","title":"Internal Server Error","status":500}"#;

/// Prebuilt minimal RFC 9457 JSON template for HTTP 502.
pub(crate) const TEMPLATE_502: &[u8] =
    br#"{"type":"about:blank","title":"Bad Gateway","status":502}"#;

/// Prebuilt minimal RFC 9457 JSON template for HTTP 503.
pub(crate) const TEMPLATE_503: &[u8] =
    br#"{"type":"about:blank","title":"Service Unavailable","status":503}"#;

/// Prebuilt minimal RFC 9457 JSON template for HTTP 504.
pub(crate) const TEMPLATE_504: &[u8] =
    br#"{"type":"about:blank","title":"Gateway Timeout","status":504}"#;

/// Maximum bucket capacity scanned linearly to avoid SipHash on small response header maps.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// SWAR high-bit lane mask (`0x80` per byte) for 8-byte parallel JSON escape scanning.
pub(crate) const SWAR_HIGH_BITS: u64 = 0x8080_8080_8080_8080;

/// SWAR broadcast of `0x01` per byte for exact-byte equality detection.
pub(crate) const SWAR_ONES: u64 = 0x0101_0101_0101_0101;

/// SWAR broadcast of `0x20` per byte for `< 0x20` control-byte detection.
pub(crate) const SWAR_SPACE: u64 = 0x2020_2020_2020_2020;

/// SWAR broadcast of `"` (`0x22`) per byte for JSON quote detection.
pub(crate) const SWAR_QUOTE: u64 = 0x2222_2222_2222_2222;

/// SWAR broadcast of `\` (`0x5C`) per byte for JSON backslash detection.
pub(crate) const SWAR_BACKSLASH: u64 = 0x5C5C_5C5C_5C5C_5C5C;
