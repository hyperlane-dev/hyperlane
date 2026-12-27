/// Diagnostic response header reporting total evaluated request header bytes (`X-Header-Budget-Used`).
pub const HEADER_X_HEADER_BUDGET_USED: &str = "x-header-budget-used";

/// Diagnostic response header reporting the guard enforcement action (`X-Header-Guard-Action`).
pub const HEADER_X_HEADER_GUARD_ACTION: &str = "x-header-guard-action";

/// [`Context`](hyperlane::Context) attribute key storing the per-request [`crate::HeaderBudgetSummary`].
pub const ATTR_HEADER_BUDGET_SUMMARY: &str = "hyperlane_header_budget_summary";

/// Default maximum number of individual HTTP request header fields (`64`).
pub const DEFAULT_MAX_HEADER_COUNT: usize = 64;

/// Default maximum byte length of a single HTTP request header name (`128`).
pub const DEFAULT_MAX_HEADER_NAME_BYTES: usize = 128;

/// Default maximum byte length of a single HTTP request header value (`8192`).
pub const DEFAULT_MAX_HEADER_VALUE_BYTES: usize = 8_192;

/// Default maximum cumulative header bytes across all request headers (`16_384`).
pub const DEFAULT_MAX_TOTAL_HEADER_BYTES: usize = 16_384;

/// Default maximum cumulative `Cookie` header bytes (`4096`).
pub const DEFAULT_MAX_COOKIE_BYTES: usize = 4_096;

/// Default maximum request URI byte length (`4096`).
pub const DEFAULT_MAX_URI_BYTES: usize = 4_096;

/// Default maximum request query string byte length (`2048`).
pub const DEFAULT_MAX_QUERY_BYTES: usize = 2_048;

/// Default `Content-Type` header emitted on `431`, `414`, and `400` rejection responses.
pub const DEFAULT_REJECT_CONTENT_TYPE: &str = "text/plain; charset=utf-8";

/// Default rejection body emitted for `431 Request Header Fields Too Large`.
pub const DEFAULT_REJECT_431_BODY: &str = "Request Header Fields Too Large: header budget exceeded";

/// Default rejection body emitted for `414 URI Too Long`.
pub const DEFAULT_REJECT_414_BODY: &str = "URI Too Long: request target budget exceeded";

/// Default rejection body emitted for `400 Bad Request` control-character violations.
pub const DEFAULT_REJECT_400_BODY: &str =
    "Bad Request: illegal control character in request headers or URI";

/// Preformatted `Context` attribute map key for [`ATTR_HEADER_BUDGET_SUMMARY`].
pub(crate) const ATTR_HEADER_BUDGET_SUMMARY_MAP_KEY: &str =
    "External(\"hyperlane_header_budget_summary\")";

/// Preformatted `Context` attribute map key for staged synchronous rejections across `try_handle_sync -> handle`.
pub(crate) const ATTR_HEADER_GUARD_REJECT_MAP_KEY: &str =
    "External(\"hyperlane_header_size_guard_reject_pending\")";

/// Diagnostic action label emitted when a request passes all budgets.
pub(crate) const ACTION_LABEL_ALLOW: &str = "allow";

/// Diagnostic action label emitted when a violation is observed in `monitor_only` mode.
pub(crate) const ACTION_LABEL_MONITOR: &str = "monitor";

/// Diagnostic action label emitted when a request is rejected.
pub(crate) const ACTION_LABEL_REJECT: &str = "reject";

/// Diagnostic action label emitted when a request bypasses inspection.
pub(crate) const ACTION_LABEL_BYPASS: &str = "bypass";

/// Strict edge preset maximum header count (`32`).
pub(crate) const STRICT_MAX_HEADER_COUNT: usize = 32;

/// Strict edge preset maximum header name length (`64`).
pub(crate) const STRICT_MAX_HEADER_NAME_BYTES: usize = 64;

/// Strict edge preset maximum header value length (`4096`).
pub(crate) const STRICT_MAX_HEADER_VALUE_BYTES: usize = 4_096;

/// Strict edge preset maximum total header bytes (`8192`).
pub(crate) const STRICT_MAX_TOTAL_HEADER_BYTES: usize = 8_192;

/// Strict edge preset maximum `Cookie` bytes (`2048`).
pub(crate) const STRICT_MAX_COOKIE_BYTES: usize = 2_048;

/// Strict edge preset maximum URI bytes (`2048`).
pub(crate) const STRICT_MAX_URI_BYTES: usize = 2_048;

/// Strict edge preset maximum query bytes (`1024`).
pub(crate) const STRICT_MAX_QUERY_BYTES: usize = 1_024;

/// Large-cookie web preset maximum header count (`100`).
pub(crate) const LARGE_WEB_MAX_HEADER_COUNT: usize = 100;

/// Large-cookie web preset maximum header name length (`256`).
pub(crate) const LARGE_WEB_MAX_HEADER_NAME_BYTES: usize = 256;

/// Large-cookie web preset maximum header value length (`16_384`).
pub(crate) const LARGE_WEB_MAX_HEADER_VALUE_BYTES: usize = 16_384;

/// Large-cookie web preset maximum total header bytes (`32_768`).
pub(crate) const LARGE_WEB_MAX_TOTAL_HEADER_BYTES: usize = 32_768;

/// Large-cookie web preset maximum `Cookie` bytes (`16_384`).
pub(crate) const LARGE_WEB_MAX_COOKIE_BYTES: usize = 16_384;

/// Large-cookie web preset maximum URI bytes (`8192`).
pub(crate) const LARGE_WEB_MAX_URI_BYTES: usize = 8_192;

/// Large-cookie web preset maximum query bytes (`4096`).
pub(crate) const LARGE_WEB_MAX_QUERY_BYTES: usize = 4_096;

/// HTTP status code `431 Request Header Fields Too Large`.
pub(crate) const STATUS_431_CODE: usize = 431;

/// HTTP status code `414 URI Too Long`.
pub(crate) const STATUS_414_CODE: usize = 414;

/// HTTP status code `400 Bad Request`.
pub(crate) const STATUS_400_CODE: usize = 400;

/// HTTP/1.1 reason phrase line for `431`.
pub(crate) const WIRE_STATUS_431: &str = "431 Request Header Fields Too Large";

/// HTTP/1.1 reason phrase line for `414`.
pub(crate) const WIRE_STATUS_414: &str = "414 URI Too Long";

/// HTTP/1.1 reason phrase line for `400`.
pub(crate) const WIRE_STATUS_400: &str = "400 Bad Request";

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

/// Maximum exact excluded path count stored in a flat linear slice before switching to `HashSetXxHash3_64`.
pub(crate) const EXACT_LINEAR_THRESHOLD: usize = 8;

/// Maximum exempt header count stored in a flat linear slice before switching to `HashSetXxHash3_64`.
pub(crate) const EXEMPT_HEADER_LINEAR_THRESHOLD: usize = 8;

/// Maximum hash map capacity eligible for linear scan fast paths.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Maximum configured exempt header name byte length.
pub(crate) const MAX_CONFIG_NAME_LEN: usize = 128;

/// Maximum configured path prefix byte length.
pub(crate) const MAX_PATH_LEN: usize = 2048;

/// Overhead per HTTP/1.1 header line (`": "` + `"\r\n"` = 4 bytes) accounted in total header byte budgets.
pub(crate) const HEADER_LINE_WIRE_OVERHEAD: usize = 4;

/// Stack buffer capacity in bytes for decimal `usize` formatting.
pub(crate) const USIZE_STACK_BUF_LEN: usize = 20;

/// Root path literal `"/"`.
pub(crate) const ROOT_PATH: &str = "/";

/// ASCII slash byte `'/'`.
pub(crate) const BYTE_SLASH: u8 = b'/';

/// ASCII horizontal tab byte (`0x09`).
pub(crate) const BYTE_TAB: u8 = b'\t';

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

/// Signed byte just above ASCII space (`0x21`) for SSE2 URI control-byte detection.
#[cfg(target_arch = "x86_64")]
pub(crate) const BYTE_AFTER_SPACE_I8: i8 = 0x21;

/// 64-bit SWAR mask isolating the high bit of each byte lane.
pub(crate) const SWAR_HI_BITS: u64 = 0x8080_8080_8080_8080;

/// 64-bit SWAR mask isolating the low 7 bits of each byte lane.
pub(crate) const SWAR_LO7_BITS: u64 = 0x7F7F_7F7F_7F7F_7F7F;

/// 64-bit SWAR broadcast of ASCII space (`0x20`) across 8 byte lanes.
pub(crate) const SWAR_SPACE_BYTES: u64 = 0x2020_2020_2020_2020;

/// 64-bit SWAR broadcast of `0x21` across 8 byte lanes for URI control/space checks.
pub(crate) const SWAR_AFTER_SPACE_BYTES: u64 = 0x2121_2121_2121_2121;

/// 64-bit SWAR broadcast of `0x01` across 8 byte lanes for `0x7F` DEL detection.
pub(crate) const SWAR_ONE_BYTES: u64 = 0x0101_0101_0101_0101;

/// Byte length of the HTTP `cookie` header name.
pub(crate) const COOKIE_HEADER_LEN: usize = 6;

/// Native-endian 4-byte lowercase word `"cook"` for O(1) `Cookie` header detection.
pub(crate) const COOKIE_PREFIX_U32: u32 = u32::from_ne_bytes(*b"cook");

/// Native-endian 2-byte lowercase word `"ie"` for O(1) `Cookie` header detection.
pub(crate) const COOKIE_SUFFIX_U16: u16 = u16::from_ne_bytes(*b"ie");

/// 4-byte ASCII lowercase bitmask.
pub(crate) const ASCII_CASE_BIT_U32: u32 = 0x2020_2020;

/// 2-byte ASCII lowercase bitmask.
pub(crate) const ASCII_CASE_BIT_U16: u16 = 0x2020;

/// Bitmask flag indicating `X-Header-Budget-Used` was updated in place.
pub(crate) const DIAG_USED_FOUND_BIT: u8 = 0b01;

/// Bitmask flag indicating `X-Header-Guard-Action` was updated in place.
pub(crate) const DIAG_ACTION_FOUND_BIT: u8 = 0b10;

/// Bitmask indicating both diagnostic headers were updated in place.
pub(crate) const DIAG_BOTH_FOUND_MASK: u8 = 0b11;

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

/// RFC 9110 `tchar` 256-entry lookup table for O(1) header name validation.
pub(crate) const HTTP_TCHAR_LUT: [bool; 256] = {
    let mut lut: [bool; 256] = [false; 256];
    let mut idx: usize = 0;
    while idx < 256 {
        let b: u8 = idx as u8;
        lut[idx] = b.is_ascii_alphanumeric()
            || matches!(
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
        idx += 1;
    }
    lut
};

/// Error display prefix for invalid configured path patterns.
pub(crate) const ERR_INVALID_PATH: &str = "invalid header-size-guard path pattern: ";

/// Error display prefix for invalid configured header names.
pub(crate) const ERR_INVALID_HEADER_NAME: &str = "invalid header-size-guard header name: ";

/// Error display message when `HeaderSizeGuardPlugin::init` is called more than once.
pub(crate) const ERR_ALREADY_INITIALIZED: &str =
    "hyperlane-plugin-header-size-guard is already initialized";

/// Debug struct label for [`crate::HeaderSizeGuardEngine`].
pub(crate) const DEBUG_ENGINE_NAME: &str = "HeaderSizeGuardEngine";

/// Debug field label for `enabled`.
pub(crate) const DEBUG_FIELD_ENABLED: &str = "enabled";

/// Debug field label for `monitor_only`.
pub(crate) const DEBUG_FIELD_MONITOR_ONLY: &str = "monitor_only";

/// Debug field label for `rule_count`.
pub(crate) const DEBUG_FIELD_RULE_COUNT: &str = "rule_count";

/// Debug field label for `exempt_header_count`.
pub(crate) const DEBUG_FIELD_EXEMPT_HEADERS: &str = "exempt_header_count";
