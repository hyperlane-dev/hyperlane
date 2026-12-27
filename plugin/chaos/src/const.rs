/// [`Context`](hyperlane::Context) attribute key storing [`ChaosDecisionRecord`](crate::ChaosDecisionRecord).
pub const ATTR_CHAOS_DECISION: &str = "hyperlane.chaos.decision";

/// Maximum fault injection probability in basis points (`10_000` = 100.00%).
pub const MAX_FAULT_BPS: u16 = 10_000;

/// Default fault injection probability in basis points (`0` = disabled until configured).
pub const DEFAULT_FAULT_BPS: u16 = 0;

/// Default `Content-Type` header emitted on injected abort responses.
pub const DEFAULT_ABORT_CONTENT_TYPE: &str = "text/plain; charset=utf-8";

/// Default response body emitted on injected abort responses.
pub const DEFAULT_ABORT_BODY: &str = "chaos fault injected";

/// Default diagnostic header stamped on chaos-affected responses when enabled.
pub const DEFAULT_CHAOS_HEADER: &str = "x-chaos-injected";

/// HTTP method bit flag matching `GET`.
pub const METHOD_BIT_GET: u16 = 1 << 0;

/// HTTP method bit flag matching `HEAD`.
pub const METHOD_BIT_HEAD: u16 = 1 << 1;

/// HTTP method bit flag matching `POST`.
pub const METHOD_BIT_POST: u16 = 1 << 2;

/// HTTP method bit flag matching `PUT`.
pub const METHOD_BIT_PUT: u16 = 1 << 3;

/// HTTP method bit flag matching `DELETE`.
pub const METHOD_BIT_DELETE: u16 = 1 << 4;

/// HTTP method bit flag matching `PATCH`.
pub const METHOD_BIT_PATCH: u16 = 1 << 5;

/// HTTP method bit flag matching `OPTIONS`.
pub const METHOD_BIT_OPTIONS: u16 = 1 << 6;

/// HTTP method bit flag matching `CONNECT`.
pub const METHOD_BIT_CONNECT: u16 = 1 << 7;

/// HTTP method bit flag matching `TRACE`.
pub const METHOD_BIT_TRACE: u16 = 1 << 8;

/// HTTP method bit flag matching non-standard extension methods.
pub const METHOD_BIT_OTHER: u16 = 1 << 9;

/// HTTP method bitmask matching all RFC 9110 safe read-only methods (`GET`, `HEAD`, `OPTIONS`).
pub const METHOD_MASK_SAFE: u16 = METHOD_BIT_GET + METHOD_BIT_HEAD + METHOD_BIT_OPTIONS;

/// HTTP method bitmask matching all HTTP methods.
pub const METHOD_MASK_ALL: u16 = 0x03ff;

/// Preformatted internal [`Context`](hyperlane::Context) map key for zero-allocation reuse of [`ChaosDecisionRecord`](crate::ChaosDecisionRecord).
pub(crate) const ATTR_CHAOS_DECISION_MAP_KEY: &str = "External(\"hyperlane.chaos.decision\")";

/// Preformatted internal [`Context`](hyperlane::Context) map key for zero-allocation reuse of pending request actions.
pub(crate) const ATTR_CHAOS_PENDING_REQ_MAP_KEY: &str = "External(\"hyperlane.chaos.pending_req\")";

/// Preformatted internal [`Context`](hyperlane::Context) map key for zero-allocation reuse of pending response actions.
pub(crate) const ATTR_CHAOS_PENDING_RESP_MAP_KEY: &str =
    "External(\"hyperlane.chaos.pending_resp\")";

/// Number of cache-line-aligned atomic telemetry stripes.
pub(crate) const TELEMETRY_STRIPE_COUNT: usize = 32;

/// Maximum hash map capacity eligible for linear scan fast paths.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Threshold above which exact excluded paths switch from linear scan to `XxHash3_64` hash lookup.
pub(crate) const EXCLUDE_SET_THRESHOLD: usize = 8;

/// SplitMix64 mixing increment constant.
pub(crate) const SPLITMIX64_GAMMA: u64 = 0x9e37_79b9_7f4a_7c15;

/// SplitMix64 first multiplication constant.
pub(crate) const SPLITMIX64_MUL1: u64 = 0xbf58_476d_1ce4_e5b9;

/// SplitMix64 second multiplication constant.
pub(crate) const SPLITMIX64_MUL2: u64 = 0x94d0_49bb_1331_11eb;

/// Initial non-zero PRNG seed base.
pub(crate) const RNG_SEED_BASE: u64 = 0x517c_c1b7_2722_0a95;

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

/// Frozen HTTP/1.1 status line for `500 Internal Server Error`.
pub(crate) const WIRE_STATUS_500: &str = "HTTP/1.1 500 Internal Server Error\r\n";

/// Frozen HTTP/1.1 status line for `502 Bad Gateway`.
pub(crate) const WIRE_STATUS_502: &str = "HTTP/1.1 502 Bad Gateway\r\n";

/// Frozen HTTP/1.1 status line for `503 Service Unavailable`.
pub(crate) const WIRE_STATUS_503: &str = "HTTP/1.1 503 Service Unavailable\r\n";

/// Frozen HTTP/1.1 status line for `504 Gateway Timeout`.
pub(crate) const WIRE_STATUS_504: &str = "HTTP/1.1 504 Gateway Timeout\r\n";

/// Frozen HTTP/1.1 status line for `429 Too Many Requests`.
pub(crate) const WIRE_STATUS_429: &str = "HTTP/1.1 429 Too Many Requests\r\n";

/// Header line prefix for `content-type`.
pub(crate) const WIRE_CONTENT_TYPE_PREFIX: &str = "content-type: ";

/// Header line prefix for `content-length`.
pub(crate) const WIRE_CONTENT_LENGTH_PREFIX: &str = "content-length: ";

/// HTTP/1.1 CRLF line delimiter.
pub(crate) const WIRE_CRLF: &str = "\r\n";

/// Header separator between name and value in frozen HTTP/1.1 wire buffers.
pub(crate) const WIRE_COLON_SPACE: &str = ": ";

/// Diagnostic header value for abort fault injection.
pub(crate) const CHAOS_LABEL_ABORT: &str = "abort";

/// Diagnostic header value for latency fault injection.
pub(crate) const CHAOS_LABEL_DELAY: &str = "delay";

/// Diagnostic header value for response body corruption/truncation.
pub(crate) const CHAOS_LABEL_CORRUPT: &str = "corrupt";

/// Diagnostic header value for header-only fault injection.
pub(crate) const CHAOS_LABEL_HEADERS: &str = "headers";

/// Error message prefix for invalid route paths or prefixes.
pub(crate) const ERR_INVALID_PATH_PREFIX: &str = "invalid chaos path or prefix: ";

/// Error message prefix for invalid HTTP header names.
pub(crate) const ERR_INVALID_HEADER_NAME_PREFIX: &str = "invalid chaos header name: ";

/// Error message prefix for invalid HTTP header values.
pub(crate) const ERR_INVALID_HEADER_VALUE_PREFIX: &str = "invalid chaos header value: ";

/// Error message for out-of-range basis-point fault probability (`> 10_000`).
pub(crate) const ERR_INVALID_FAULT_RATE: &str =
    "chaos fault_bps must be within 0..=10000 basis points";

/// Error message for invalid delay bounds (`min_ms > max_ms` or `max_ms == 0`).
pub(crate) const ERR_INVALID_DELAY_RANGE: &str =
    "chaos delay range requires max_ms >= 1 and min_ms <= max_ms";

/// Error message when [`ChaosPlugin::init`](crate::ChaosPlugin::init) is called more than once.
pub(crate) const ERR_ALREADY_INITIALIZED: &str = "chaos plugin already initialized";
