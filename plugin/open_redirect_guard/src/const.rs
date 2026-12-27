/// Diagnostic response header reporting the guard outcome (`X-Open-Redirect-Guard`).
pub const HEADER_X_OPEN_REDIRECT_GUARD: &str = "x-open-redirect-guard";

/// [`Context`](hyperlane::Context) attribute key storing the per-request [`crate::OpenRedirectGuardSummary`].
pub const ATTR_OPEN_REDIRECT_GUARD_SUMMARY: &str = "hyperlane_open_redirect_guard_summary";

/// Default redirect query parameter names inspected during request-phase validation.
pub const DEFAULT_REDIRECT_QUERY_PARAMS: &[&str] = &[
    "next",
    "redirect",
    "return_to",
    "redirect_uri",
    "continue",
    "url",
    "goto",
    "target",
    "dest",
];

/// Default safe fallback path used by `SanitizeFallback` mode (`"/"`).
pub const DEFAULT_SAFE_FALLBACK_PATH: &str = "/";

/// Default `Content-Type` header emitted on blocked redirect rejection responses.
pub const DEFAULT_REJECT_CONTENT_TYPE: &str = "text/plain; charset=utf-8";

/// Default rejection body emitted for `400 Bad Request` open-redirect blocks.
pub const DEFAULT_REJECT_400_BODY: &str = "Bad Request: unsafe redirect target detected";

/// Default rejection body emitted for `403 Forbidden` open-redirect blocks.
pub const DEFAULT_REJECT_403_BODY: &str = "Forbidden: untrusted redirect target blocked";

/// Preformatted `Context` attribute map key for [`ATTR_OPEN_REDIRECT_GUARD_SUMMARY`].
pub(crate) const ATTR_OPEN_REDIRECT_SUMMARY_MAP_KEY: &str =
    "External(\"hyperlane_open_redirect_guard_summary\")";

/// Preformatted `Context` attribute map key for staged synchronous rejections across `try_handle_sync -> handle`.
pub(crate) const ATTR_OPEN_REDIRECT_REJECT_MAP_KEY: &str =
    "External(\"hyperlane_open_redirect_guard_reject_pending\")";

/// Outcome diagnostic label for allowed requests/responses.
pub(crate) const OUTCOME_LABEL_ALLOW: &str = "allow";

/// Outcome diagnostic label for blocked requests.
pub(crate) const OUTCOME_LABEL_BLOCK_REQUEST: &str = "block-request";

/// Outcome diagnostic label for blocked `3xx` responses.
pub(crate) const OUTCOME_LABEL_BLOCK_RESPONSE: &str = "block-response";

/// Outcome diagnostic label for sanitized `3xx` responses.
pub(crate) const OUTCOME_LABEL_SANITIZE: &str = "sanitize";

/// Outcome diagnostic label for monitor-only audited violations.
pub(crate) const OUTCOME_LABEL_MONITOR: &str = "monitor";

/// Outcome diagnostic label for bypassed requests.
pub(crate) const OUTCOME_LABEL_BYPASS: &str = "bypass";

/// Diagnostic header prefix separator between outcome and violation tag (`"; reason="`).
pub(crate) const DIAG_REASON_SEP: &str = "; reason=";

/// Diagnostic violation label for control characters or CRLF smuggling.
pub(crate) const VIOLATION_LABEL_CTL: &str = "ctl";

/// Diagnostic violation label for protocol-relative bypasses.
pub(crate) const VIOLATION_LABEL_PROTOCOL_RELATIVE: &str = "protocol-relative";

/// Diagnostic violation label for dangerous schemes.
pub(crate) const VIOLATION_LABEL_DANGEROUS_SCHEME: &str = "dangerous-scheme";

/// Diagnostic violation label for userinfo spoofing.
pub(crate) const VIOLATION_LABEL_USERINFO: &str = "userinfo";

/// Diagnostic violation label for insecure `http:` schemes.
pub(crate) const VIOLATION_LABEL_INSECURE_SCHEME: &str = "insecure-scheme";

/// Diagnostic violation label for untrusted destination hosts.
pub(crate) const VIOLATION_LABEL_UNTRUSTED_HOST: &str = "untrusted-host";

/// Diagnostic violation label for disallowed relative paths.
pub(crate) const VIOLATION_LABEL_RELATIVE_DISALLOWED: &str = "relative-disallowed";

/// HTTP status code `400 Bad Request`.
pub(crate) const STATUS_400_CODE: usize = 400;

/// HTTP status code `403 Forbidden`.
pub(crate) const STATUS_403_CODE: usize = 403;

/// HTTP status code `301 Moved Permanently`.
pub(crate) const STATUS_301_CODE: usize = 301;

/// HTTP status code `302 Found`.
pub(crate) const STATUS_302_CODE: usize = 302;

/// HTTP status code `303 See Other`.
pub(crate) const STATUS_303_CODE: usize = 303;

/// HTTP status code `307 Temporary Redirect`.
pub(crate) const STATUS_307_CODE: usize = 307;

/// HTTP status code `308 Permanent Redirect`.
pub(crate) const STATUS_308_CODE: usize = 308;

/// HTTP/1.1 reason phrase line for `400`.
pub(crate) const WIRE_STATUS_400: &str = "400 Bad Request";

/// HTTP/1.1 reason phrase line for `403`.
pub(crate) const WIRE_STATUS_403: &str = "403 Forbidden";

/// Wire HTTP/1.1 prefix.
pub(crate) const WIRE_HTTP11_PREFIX: &str = "HTTP/1.1 ";

/// Wire `Content-Type` header line prefix.
pub(crate) const WIRE_CONTENT_TYPE_LINE: &str = "\r\nContent-Type: ";

/// Wire `Content-Length` header line prefix.
pub(crate) const WIRE_CONTENT_LENGTH_LINE: &str = "\r\nContent-Length: ";

/// Wire `Connection: keep-alive` terminator.
pub(crate) const WIRE_KEEP_ALIVE_END: &str = "\r\nConnection: keep-alive\r\n\r\n";

/// Number of cache-line-aligned atomic telemetry stripes (power of two).
pub(crate) const TELEMETRY_STRIPE_COUNT: usize = 32;

/// Bitmask indexing [`TELEMETRY_STRIPE_COUNT`].
pub(crate) const TELEMETRY_STRIPE_MASK: usize = TELEMETRY_STRIPE_COUNT - 1;

/// Maximum linear small-set size before upgrading to `HashSetXxHash3_64`.
pub(crate) const LINEAR_SET_THRESHOLD: usize = 8;

/// Maximum hash map capacity eligible for linear scan fast paths.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Stack buffer capacity for zero-allocation percent decoding (`1024` bytes).
pub(crate) const DECODE_STACK_CAP: usize = 1_024;

/// Stack buffer capacity for formatting `X-Open-Redirect-Guard` diagnostic header values.
pub(crate) const DIAG_HEADER_STACK_CAP: usize = 64;

/// Stack buffer capacity for decimal `usize` formatting.
pub(crate) const USIZE_STACK_BUF_LEN: usize = 20;

/// Maximum configured path or prefix byte length.
pub(crate) const MAX_PATH_LEN: usize = 2_048;

/// Maximum configured query parameter or header name byte length.
pub(crate) const MAX_NAME_LEN: usize = 128;

/// Maximum configured allowed host byte length.
pub(crate) const MAX_HOST_LEN: usize = 255;

/// Root path literal `"/"`.
pub(crate) const ROOT_PATH: &str = "/";

/// Lowercase `http` scheme identifier.
pub(crate) const SCHEME_HTTP: &str = "http";

/// Lowercase `https` scheme identifier.
pub(crate) const SCHEME_HTTPS: &str = "https";

/// Wildcard host prefix `"*."`.
pub(crate) const WILDCARD_HOST_PREFIX: &str = "*.";

/// ASCII slash byte `'/'`.
pub(crate) const BYTE_SLASH: u8 = b'/';

/// ASCII backslash byte `'\\'`.
pub(crate) const BYTE_BACKSLASH: u8 = b'\\';

/// ASCII percent byte `'%'`.
pub(crate) const BYTE_PERCENT: u8 = b'%';

/// ASCII colon byte `':'`.
pub(crate) const BYTE_COLON: u8 = b':';

/// ASCII at-sign byte `'@'`.
pub(crate) const BYTE_AT: u8 = b'@';

/// ASCII question-mark byte `'?'`.
pub(crate) const BYTE_QUESTION: u8 = b'?';

/// ASCII hash byte `'#'`.
pub(crate) const BYTE_HASH: u8 = b'#';

/// ASCII dot byte `'.'`.
pub(crate) const BYTE_DOT: u8 = b'.';

/// ASCII left bracket `'['` for IPv6 literals.
pub(crate) const BYTE_LBRACKET: u8 = b'[';

/// ASCII right bracket `']'` for IPv6 literals.
pub(crate) const BYTE_RBRACKET: u8 = b']';

/// ASCII space byte (`0x20`).
pub(crate) const BYTE_SPACE: u8 = 0x20;

/// ASCII DEL byte (`0x7F`).
pub(crate) const BYTE_DEL: u8 = 0x7F;

/// Minimum printable non-space ASCII byte (`0x21`).
pub(crate) const BYTE_PRINTABLE_MIN: u8 = 0x21;

/// Maximum printable ASCII byte (`0x7E`).
pub(crate) const BYTE_PRINTABLE_MAX: u8 = 0x7E;

/// ASCII digit zero byte (`'0'`).
pub(crate) const BYTE_ZERO: u8 = b'0';

/// Signed byte just above ASCII space (`0x21`) for SSE2 control/space detection.
#[cfg(target_arch = "x86_64")]
pub(crate) const BYTE_AFTER_SPACE_I8: i8 = 0x21;

/// SIMD bitmask flag indicating any control or space byte (`<= 0x20` or `0x7F`).
pub(crate) const FLAG_CTL_OR_SPACE: u8 = 1 << 0;

/// SIMD bitmask flag indicating presence of `'%'`.
pub(crate) const FLAG_PERCENT: u8 = 1 << 1;

/// SIMD bitmask flag indicating presence of `'\\'`.
pub(crate) const FLAG_BACKSLASH: u8 = 1 << 2;

/// SIMD bitmask flag indicating presence of `':'`.
pub(crate) const FLAG_COLON: u8 = 1 << 3;

/// SIMD bitmask flag indicating presence of `'@'`.
pub(crate) const FLAG_AT: u8 = 1 << 4;

/// Invalid hex nibble sentinel (`0xFF`).
pub(crate) const HEX_INVALID: u8 = 0xFF;

/// Two-digit ASCII decimal lookup pairs for zero-allocation stack integer formatting.
pub(crate) const DEC_DIGITS_LUT: &[u8; 200] = b"00010203040506070809\
10111213141516171819\
20212223242526272829\
30313233343536373839\
40414243444546474849\
50515253545556575859\
60616263646566676869\
70717273747576777879\
80818283848586878889\
90919293949596979899";

/// 256-entry ASCII hex nibble decode table (`0..=15` or `HEX_INVALID`).
pub(crate) const HEX_DECODE_LUT: [u8; 256] = {
    let mut lut: [u8; 256] = [HEX_INVALID; 256];
    let mut idx: usize = 0;
    while idx < 256 {
        let b: u8 = idx as u8;
        if b >= b'0' && b <= b'9' {
            lut[idx] = b - b'0';
        } else if b >= b'a' && b <= b'f' {
            lut[idx] = b - b'a' + 10;
        } else if b >= b'A' && b <= b'F' {
            lut[idx] = b - b'A' + 10;
        }
        idx += 1;
    }
    lut
};

/// RFC 9110 `tchar` 256-entry lookup table for O(1) header name validation.
pub(crate) const HTTP_TCHAR_LUT: [bool; 256] = {
    let mut lut: [bool; 256] = [false; 256];
    let mut idx: usize = 0;
    while idx < 256 {
        let b: u8 = idx as u8;
        lut[idx] = b.is_ascii_alphanumeric()
            || b == b'!'
            || b == b'#'
            || b == b'$'
            || b == b'%'
            || b == b'&'
            || b == b'\''
            || b == b'*'
            || b == b'+'
            || b == b'-'
            || b == b'.'
            || b == b'^'
            || b == b'_'
            || b == b'`'
            || b == b'|'
            || b == b'~';
        idx += 1;
    }
    lut
};

/// RFC 3986 scheme continuation byte table (`ALPHA / DIGIT / "+" / "-" / "."`).
pub(crate) const SCHEME_CHAR_LUT: [bool; 256] = {
    let mut lut: [bool; 256] = [false; 256];
    let mut idx: usize = 0;
    while idx < 256 {
        let b: u8 = idx as u8;
        lut[idx] = b.is_ascii_alphanumeric() || b == b'+' || b == b'-' || b == b'.';
        idx += 1;
    }
    lut
};

/// Valid DNS/IP host byte lookup table (`ALPHA / DIGIT / "-" / "." / ":" / "[" / "]"`).
pub(crate) const HOST_CHAR_LUT: [bool; 256] = {
    let mut lut: [bool; 256] = [false; 256];
    let mut idx: usize = 0;
    while idx < 256 {
        let b: u8 = idx as u8;
        lut[idx] = b.is_ascii_alphanumeric()
            || b == b'-'
            || b == b'.'
            || b == b':'
            || b == b'['
            || b == b']';
        idx += 1;
    }
    lut
};

/// Error display prefix for invalid configured path patterns.
pub(crate) const ERR_INVALID_PATH: &str = "invalid open-redirect-guard path pattern: ";

/// Error display prefix for invalid configured allowed host patterns.
pub(crate) const ERR_INVALID_HOST: &str = "invalid open-redirect-guard host pattern: ";

/// Error display prefix for invalid configured query parameter names.
pub(crate) const ERR_INVALID_PARAM_NAME: &str = "invalid open-redirect-guard query parameter: ";

/// Error display prefix for invalid configured header names.
pub(crate) const ERR_INVALID_HEADER_NAME: &str = "invalid open-redirect-guard header name: ";

/// Error display prefix for invalid configured safe fallback paths.
pub(crate) const ERR_INVALID_FALLBACK_PATH: &str = "invalid open-redirect-guard fallback path: ";

/// Error display message when `OpenRedirectGuardPlugin::init` is called more than once.
pub(crate) const ERR_ALREADY_INITIALIZED: &str =
    "hyperlane-plugin-open-redirect-guard is already initialized";

/// Debug struct label for [`crate::OpenRedirectGuardEngine`].
pub(crate) const DEBUG_ENGINE_NAME: &str = "OpenRedirectGuardEngine";

/// Debug field label for `enabled`.
pub(crate) const DEBUG_FIELD_ENABLED: &str = "enabled";

/// Debug field label for `mode`.
pub(crate) const DEBUG_FIELD_MODE: &str = "mode";

/// Debug field label for `allowed_host_count`.
pub(crate) const DEBUG_FIELD_ALLOWED_HOSTS: &str = "allowed_host_count";

/// Debug field label for `rule_count`.
pub(crate) const DEBUG_FIELD_RULE_COUNT: &str = "rule_count";
