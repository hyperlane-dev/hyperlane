/// Context attribute key storing [`SseBackpressureSummary`](crate::SseBackpressureSummary).
pub const ATTR_SSE_BACKPRESSURE_SUMMARY: &str = "hyperlane.sse_backpressure.summary";

/// Context attribute key storing the active RAII [`SseStreamPermit`](crate::SseStreamPermit).
pub const ATTR_SSE_STREAM_PERMIT: &str = "hyperlane.sse_backpressure.permit";

/// Standard SSE resume request header name (`last-event-id`).
pub const HEADER_LAST_EVENT_ID: &str = "last-event-id";

/// Reverse-proxy anti-buffering response header name (`x-accel-buffering`).
pub const HEADER_X_ACCEL_BUFFERING: &str = "x-accel-buffering";

/// Reverse-proxy anti-buffering header value (`no`).
pub const VALUE_ACCEL_BUFFERING_NO: &str = "no";

/// Anti-buffering SSE `Cache-Control` directive value (`no-cache, no-transform`).
pub const VALUE_SSE_CACHE_CONTROL: &str = "no-cache, no-transform";

/// Diagnostic response header reporting the active backpressure policy.
pub const HEADER_SSE_BACKPRESSURE_POLICY: &str = "x-sse-backpressure-policy";

/// Diagnostic response header reporting the configured SSE heartbeat interval in milliseconds.
pub const HEADER_SSE_HEARTBEAT_MS: &str = "x-sse-heartbeat-ms";

/// Diagnostic response header reporting the configured SSE client `retry:` directive in milliseconds.
pub const HEADER_SSE_RETRY_MS: &str = "x-sse-retry-ms";

/// Diagnostic response header reporting active streams for the matched partition key.
pub const HEADER_SSE_ACTIVE_STREAMS: &str = "x-sse-active-streams";

/// Default tenant isolation header name (`x-tenant-id`).
pub const DEFAULT_TENANT_HEADER: &str = "x-tenant-id";

/// Default global concurrent SSE stream cap (`10_000`).
pub const DEFAULT_MAX_GLOBAL_STREAMS: usize = 10_000;

/// Default per-key concurrent SSE stream cap (`16`).
pub const DEFAULT_MAX_STREAMS_PER_KEY: usize = 16;

/// Default bounded event queue capacity per consumer (`256`).
pub const DEFAULT_QUEUE_CAPACITY: usize = 256;

/// Default queue high-watermark percentage (`80%`).
pub const DEFAULT_HIGH_WATERMARK_PCT: u8 = 80;

/// Default queue low-watermark recovery percentage (`50%`).
pub const DEFAULT_LOW_WATERMARK_PCT: u8 = 50;

/// Default maximum `Last-Event-ID` header length in bytes (`128`).
pub const DEFAULT_MAX_LAST_EVENT_ID_BYTES: usize = 128;

/// Default maximum replay window gap for numeric `Last-Event-ID` resume (`1_000` events).
pub const DEFAULT_MAX_REPLAY_WINDOW: u64 = 1_000;

/// Default SSE heartbeat comment interval in milliseconds (`15_000` ms).
pub const DEFAULT_HEARTBEAT_INTERVAL_MS: u64 = 15_000;

/// Default SSE `retry:` reconnect hint in milliseconds (`3_000` ms).
pub const DEFAULT_RETRY_DIRECTIVE_MS: u64 = 3_000;

/// Default SSE heartbeat comment text (`keep-alive`).
pub const DEFAULT_HEARTBEAT_COMMENT: &str = "keep-alive";

/// Default `Retry-After` header value in seconds on `429`/`503` rejections (`5` seconds).
pub const DEFAULT_RETRY_AFTER_SECS: u64 = 5;

/// Default `Content-Type` header emitted on frozen SSE rejection responses.
pub const DEFAULT_REJECT_CONTENT_TYPE: &str = "text/plain; charset=utf-8";

/// Default rejection body emitted when per-key SSE stream cap is exceeded (`429`).
pub const DEFAULT_PER_KEY_REJECT_BODY: &str = "SSE Per-Client Stream Limit Exceeded";

/// Default rejection body emitted when global SSE stream cap is exceeded (`503`).
pub const DEFAULT_GLOBAL_REJECT_BODY: &str = "SSE Global Stream Capacity Exhausted";

/// Default rejection body emitted when `Last-Event-ID` fails strict validation (`400`).
pub const DEFAULT_INVALID_RESUME_BODY: &str = "Invalid Last-Event-ID Header";

/// HTTP status code `400 Bad Request`.
pub const STATUS_BAD_REQUEST: usize = 400;

/// HTTP status code `429 Too Many Requests`.
pub const STATUS_TOO_MANY_REQUESTS: usize = 429;

/// HTTP status code `503 Service Unavailable`.
pub const STATUS_SERVICE_UNAVAILABLE: usize = 503;

/// Preformatted internal context attribute map key for [`ATTR_SSE_BACKPRESSURE_SUMMARY`].
pub(crate) const ATTR_SUMMARY_MAP_KEY: &str = "External(\"hyperlane.sse_backpressure.summary\")";

/// Preformatted internal context attribute map key for [`ATTR_SSE_STREAM_PERMIT`].
pub(crate) const ATTR_PERMIT_MAP_KEY: &str = "External(\"hyperlane.sse_backpressure.permit\")";

/// Preformatted internal context attribute map key for request-to-response handoff state.
pub(crate) const ATTR_STATE_MAP_KEY: &str = "External(\"hyperlane.sse_backpressure.state\")";

/// Number of cache-line-aligned atomic telemetry stripes (`32`, power of two).
pub(crate) const TELEMETRY_STRIPE_COUNT: usize = 32;

/// Bitmask indexing into the 32 telemetry stripes.
pub(crate) const TELEMETRY_STRIPE_MASK: usize = TELEMETRY_STRIPE_COUNT - 1;

/// Number of cache-line-aligned stream table shards (`64`, power of two).
pub(crate) const STREAM_SHARD_COUNT: usize = 64;

/// Bitmask indexing into the 64 stream table shards.
pub(crate) const STREAM_SHARD_MASK: usize = STREAM_SHARD_COUNT - 1;

/// Maximum small map capacity scanned linearly to avoid SipHash overhead.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Threshold switching exact path lists from linear scan to `HashSet`.
pub(crate) const EXACT_PATH_LINEAR_LIMIT: usize = 16;

/// DIR-16 IPv4 lookup table entry count (`65_536` `/16` buckets).
pub(crate) const DIR16_TABLE_LEN: usize = 65_536;

/// Stack buffer capacity for formatting decimal `usize` / `u64` values without allocation.
pub(crate) const DECIMAL_STACK_CAP: usize = 20;

/// Stack buffer capacity for formatting IPv4/IPv6 keys without heap allocation.
pub(crate) const IP_STACK_BUF_LEN: usize = 48;

/// Stack buffer capacity for composite partition keys hashed via `XxHash3_64`.
pub(crate) const KEY_STACK_BUF_LEN: usize = 160;

/// Lowercase SSE media type essence (`text/event-stream`).
pub(crate) const MEDIA_TYPE_EVENT_STREAM: &[u8] = b"text/event-stream";

/// Canonical root path string (`/`).
pub(crate) const ROOT_SLASH: &str = "/";

/// Default unknown client key fallback when no peer IP or header is available.
pub(crate) const ANONYMOUS_KEY: &str = "anonymous";

/// Composite key field separator byte (`0x1F`).
pub(crate) const KEY_FIELD_SEP: u8 = 0x1F;

/// ASCII forward-slash byte (`/`).
pub(crate) const BYTE_SLASH: u8 = b'/';

/// ASCII comma byte (`,`).
pub(crate) const BYTE_COMMA: u8 = b',';

/// ASCII semicolon byte (`;`).
pub(crate) const BYTE_SEMICOLON: u8 = b';';

/// ASCII space byte (`0x20`).
pub(crate) const BYTE_SPACE: u8 = b' ';

/// ASCII horizontal tab byte (`0x09`).
pub(crate) const BYTE_TAB: u8 = b'\t';

/// ASCII DEL byte (`0x7F`).
pub(crate) const BYTE_DEL: u8 = 0x7F;

/// ASCII digit zero byte (`'0'`).
pub(crate) const BYTE_ZERO: u8 = b'0';

/// ASCII lowercase `'t'` byte starting `text/event-stream`.
pub(crate) const BYTE_LOWER_T: u8 = b't';

/// ASCII case-folding bit (`0x20`).
pub(crate) const ASCII_CASE_BIT: u8 = 0x20;

/// SWAR broadcast low-bit mask across 8 bytes (`0x01`).
pub(crate) const SWAR_LO_ONES: u64 = 0x0101_0101_0101_0101;

/// SWAR broadcast high-bit mask across 8 bytes (`0x80`).
pub(crate) const SWAR_HI_BITS: u64 = 0x8080_8080_8080_8080;

/// SWAR broadcast space mask across 8 bytes (`0x20`).
pub(crate) const SWAR_SPACES: u64 = 0x2020_2020_2020_2020;

/// SWAR broadcast DEL mask across 8 bytes (`0x7F`).
pub(crate) const SWAR_DEL: u64 = 0x7F7F_7F7F_7F7F_7F7F;

/// Policy label emitted in headers for `DropOldest`.
pub(crate) const POLICY_LABEL_DROP_OLDEST: &str = "drop-oldest";

/// Policy label emitted in headers for `DropNewest`.
pub(crate) const POLICY_LABEL_DROP_NEWEST: &str = "drop-newest";

/// Policy label emitted in headers for `CoalesceLatest`.
pub(crate) const POLICY_LABEL_COALESCE_LATEST: &str = "coalesce-latest";

/// Policy label emitted in headers for `DisconnectSlow`.
pub(crate) const POLICY_LABEL_DISCONNECT_SLOW: &str = "disconnect-slow";

/// SSE `retry:` wire frame prefix.
pub(crate) const SSE_RETRY_PREFIX: &str = "retry: ";

/// SSE comment wire frame prefix.
pub(crate) const SSE_COMMENT_PREFIX: &str = ": ";

/// SSE frame terminator (`\n\n`).
pub(crate) const SSE_FRAME_END: &str = "\n\n";

/// Lowercase `Forwarded` `for=` parameter prefix.
pub(crate) const FORWARDED_FOR_PREFIX: &str = "for=";

/// HTTP/1.1 wire prefix for frozen rejection frames.
pub(crate) const WIRE_HTTP11_PREFIX: &str = "HTTP/1.1 ";

/// Reason phrase for `400 Bad Request`.
pub(crate) const REASON_BAD_REQUEST: &str = "Bad Request";

/// Reason phrase for `429 Too Many Requests`.
pub(crate) const REASON_TOO_MANY_REQUESTS: &str = "Too Many Requests";

/// Reason phrase for `503 Service Unavailable`.
pub(crate) const REASON_SERVICE_UNAVAILABLE: &str = "Service Unavailable";

/// Wire line prefix for `content-type: `.
pub(crate) const WIRE_CONTENT_TYPE_PREFIX: &str = "content-type: ";

/// Wire line prefix for `content-length: `.
pub(crate) const WIRE_CONTENT_LENGTH_PREFIX: &str = "content-length: ";

/// Wire line prefix for `retry-after: `.
pub(crate) const WIRE_RETRY_AFTER_PREFIX: &str = "retry-after: ";

/// Wire line for `cache-control: no-cache, no-transform\r\n`.
pub(crate) const WIRE_CACHE_CONTROL_LINE: &str = "cache-control: no-cache, no-transform\r\n";

/// Wire line for `connection: keep-alive\r\n`.
pub(crate) const WIRE_CONNECTION_KEEP_ALIVE: &str = "connection: keep-alive\r\n";

/// HTTP/1.1 CRLF terminator.
pub(crate) const WIRE_CRLF: &str = "\r\n";

/// Preformatted `"0"`..=`"99"` decimal strings avoiding division on small counters.
pub(crate) const DEC_0_99: [&str; 100] = [
    "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16",
    "17", "18", "19", "20", "21", "22", "23", "24", "25", "26", "27", "28", "29", "30", "31", "32",
    "33", "34", "35", "36", "37", "38", "39", "40", "41", "42", "43", "44", "45", "46", "47", "48",
    "49", "50", "51", "52", "53", "54", "55", "56", "57", "58", "59", "60", "61", "62", "63", "64",
    "65", "66", "67", "68", "69", "70", "71", "72", "73", "74", "75", "76", "77", "78", "79", "80",
    "81", "82", "83", "84", "85", "86", "87", "88", "89", "90", "91", "92", "93", "94", "95", "96",
    "97", "98", "99",
];

/// Two-digit ASCII decimal lookup table for branch-light integer formatting.
pub(crate) const DEC_DIGITS_LUT: &[u8; 200] = b"00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899";

/// Lookup table marking valid RFC 9110 HTTP header token (`tchar`) bytes.
pub(crate) const HTTP_TCHAR_LUT: [bool; 256] = {
    let mut table: [bool; 256] = [false; 256];
    let mut i: usize = 0;
    while i < 256 {
        let b: u8 = i as u8;
        let is_alnum: bool = b.is_ascii_alphanumeric();
        let is_extra: bool = b == b'!'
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
        table[i] = is_alnum || is_extra;
        i += 1;
    }
    table
};

/// Preset `ai_token_stream` per-key concurrent stream cap (`4`).
pub(crate) const PRESET_AI_MAX_STREAMS_PER_KEY: usize = 4;

/// Preset `ai_token_stream` global concurrent stream cap (`4_000`).
pub(crate) const PRESET_AI_MAX_GLOBAL_STREAMS: usize = 4_000;

/// Preset `ai_token_stream` queue capacity (`512`).
pub(crate) const PRESET_AI_QUEUE_CAPACITY: usize = 512;

/// Preset `ai_token_stream` heartbeat interval in milliseconds (`10_000` ms).
pub(crate) const PRESET_AI_HEARTBEAT_MS: u64 = 10_000;

/// Preset `ai_token_stream` retry directive in milliseconds (`2_000` ms).
pub(crate) const PRESET_AI_RETRY_MS: u64 = 2_000;

/// Preset `multi_tenant_sse` per-tenant concurrent stream cap (`64`).
pub(crate) const PRESET_TENANT_MAX_STREAMS_PER_KEY: usize = 64;

/// Preset `multi_tenant_sse` global concurrent stream cap (`20_000`).
pub(crate) const PRESET_TENANT_MAX_GLOBAL_STREAMS: usize = 20_000;

/// Preset `high_fanout_edge` per-key concurrent stream cap (`32`).
pub(crate) const PRESET_FANOUT_MAX_STREAMS_PER_KEY: usize = 32;

/// Preset `high_fanout_edge` global concurrent stream cap (`100_000`).
pub(crate) const PRESET_FANOUT_MAX_GLOBAL_STREAMS: usize = 100_000;

/// Preset `high_fanout_edge` queue capacity (`128`).
pub(crate) const PRESET_FANOUT_QUEUE_CAPACITY: usize = 128;

/// Preset `high_fanout_edge` heartbeat interval in milliseconds (`20_000` ms).
pub(crate) const PRESET_FANOUT_HEARTBEAT_MS: u64 = 20_000;

/// Preset `high_fanout_edge` retry directive in milliseconds (`5_000` ms).
pub(crate) const PRESET_FANOUT_RETRY_MS: u64 = 5_000;

/// Error message when `max_global_streams` is zero.
pub(crate) const ERR_INVALID_GLOBAL_CAP: &str =
    "sse backpressure max_global_streams must be positive";

/// Error message when `max_streams_per_key` is zero or exceeds `max_global_streams`.
pub(crate) const ERR_INVALID_PER_KEY_CAP: &str =
    "sse backpressure max_streams_per_key must be positive and <= max_global_streams";

/// Error message when `queue_capacity` is zero.
pub(crate) const ERR_INVALID_QUEUE_CAP: &str = "sse backpressure queue_capacity must be positive";

/// Error message when watermark percentages are out of range or inverted.
pub(crate) const ERR_INVALID_WATERMARKS: &str = "sse backpressure watermarks require 1 <= high_watermark_pct <= 100 and low_watermark_pct < high_watermark_pct";

/// Error message prefix when a path include/exclude rule is invalid.
pub(crate) const ERR_INVALID_PATH_RULE: &str = "invalid sse backpressure path rule: ";

/// Error message prefix when a trusted proxy CIDR string is invalid.
pub(crate) const ERR_INVALID_PROXY_CIDR: &str = "invalid sse backpressure trusted proxy CIDR: ";

/// Error message prefix when a header name is invalid.
pub(crate) const ERR_INVALID_HEADER_NAME: &str = "invalid sse backpressure header name: ";

/// Error message prefix when a header value or comment contains invalid control bytes.
pub(crate) const ERR_INVALID_HEADER_VALUE: &str = "invalid sse backpressure header value: ";

/// Error message when [`SseBackpressurePlugin::init`](crate::SseBackpressurePlugin::init) is called more than once.
pub(crate) const ERR_ALREADY_INITIALIZED: &str =
    "hyperlane-plugin-sse-backpressure is already initialized";
