/// Context attribute key storing the per-request [`RequestCoalesceSummary`](crate::RequestCoalesceSummary).
pub const REQUEST_COALESCE_ATTR: &str = "hyperlane.request_coalesce.summary";

/// Response header name reporting coalescing outcome (`leader|follower|bypass|timeout|overflow`).
pub const HEADER_COALESCE_STATUS: &str = "X-Coalesce-Status";

/// Response header name reporting how many follower requests shared this leader execution.
pub const HEADER_COALESCE_WAITERS: &str = "X-Coalesce-Waiters";

/// `X-Coalesce-Status` token emitted for the singleflight leader request.
pub const COALESCE_STATUS_LEADER: &str = "leader";

/// `X-Coalesce-Status` token emitted for coalesced follower and micro-TTL shared responses.
pub const COALESCE_STATUS_FOLLOWER: &str = "follower";

/// `X-Coalesce-Status` token emitted when coalescing was bypassed.
pub const COALESCE_STATUS_BYPASS: &str = "bypass";

/// `X-Coalesce-Status` token emitted when a follower timed out waiting for the leader.
pub const COALESCE_STATUS_TIMEOUT: &str = "timeout";

/// `X-Coalesce-Status` token emitted when per-key waiter overflow triggered rejection or bypass.
pub const COALESCE_STATUS_OVERFLOW: &str = "overflow";

/// HTTP status code `503 Service Unavailable` for strict overflow rejection.
pub const STATUS_SERVICE_UNAVAILABLE: usize = 503;

/// HTTP status code `429 Too Many Requests` for rate-style overflow rejection.
pub const STATUS_TOO_MANY_REQUESTS: usize = 429;

/// Method bitmask bit enabling HTTP `GET` coalescing.
pub const METHOD_MASK_GET: u8 = 1 << 0;

/// Method bitmask bit enabling HTTP `HEAD` coalescing.
pub const METHOD_MASK_HEAD: u8 = 1 << 1;

/// Method bitmask bit enabling HTTP `OPTIONS` coalescing.
pub const METHOD_MASK_OPTIONS: u8 = 1 << 2;

/// Method bitmask bit enabling HTTP `POST` coalescing.
pub const METHOD_MASK_POST: u8 = 1 << 3;

/// Default allowed HTTP methods mask (`GET | HEAD`).
pub const DEFAULT_ALLOWED_METHODS_MASK: u8 = METHOD_MASK_GET | METHOD_MASK_HEAD;

/// Union of all supported method mask bits (`GET`, `HEAD`, `OPTIONS`, `POST`).
pub const ALL_SUPPORTED_METHODS_MASK: u8 =
    METHOD_MASK_GET + METHOD_MASK_HEAD + METHOD_MASK_OPTIONS + METHOD_MASK_POST;

/// Default maximum concurrent followers waiting per singleflight key (`64`).
pub const DEFAULT_MAX_WAITERS_PER_KEY: usize = 64;

/// Default maximum concurrent active in-flight keys across all 64 shards (`4096`).
pub const DEFAULT_MAX_INFLIGHT_KEYS: usize = 4096;

/// Default maximum response body byte length eligible for sharing (`1 MiB`).
pub const DEFAULT_MAX_BODY_BYTES: usize = 1_048_576;

/// Default follower wait timeout in milliseconds (`5000` ms).
pub const DEFAULT_WAIT_TIMEOUT_MS: u64 = 5000;

/// Default micro-TTL response share window in milliseconds (`0` ms = pure in-flight singleflight).
pub const DEFAULT_SHARE_WINDOW_MS: u64 = 0;

/// Default `Content-Type` emitted on frozen overflow rejection responses.
pub const DEFAULT_OVERFLOW_CONTENT_TYPE: &str = "text/plain; charset=utf-8";

/// Default response body payload emitted on frozen overflow rejection responses.
pub const DEFAULT_OVERFLOW_BODY: &str = "Request Coalesce Waiters Exceeded";

/// Default `Retry-After` delay in seconds emitted on overflow rejections (`1` second).
pub const DEFAULT_RETRY_AFTER_SECS: u64 = 1;

/// Preset CDN origin shield maximum waiters per key (`128`).
pub const CDN_MAX_WAITERS_PER_KEY: usize = 128;

/// Preset CDN origin shield micro-TTL response share window (`50` ms).
pub const CDN_SHARE_WINDOW_MS: u64 = 50;

/// Preset API read-heavy follower wait timeout (`3000` ms).
pub const API_WAIT_TIMEOUT_MS: u64 = 3000;

/// Preset strict singleflight maximum waiters per key (`32`).
pub const STRICT_MAX_WAITERS_PER_KEY: usize = 32;

/// Preset strict singleflight follower wait timeout (`2000` ms).
pub const STRICT_WAIT_TIMEOUT_MS: u64 = 2000;

/// Preset micro-cache burst maximum waiters per key (`256`).
pub const MICRO_CACHE_MAX_WAITERS_PER_KEY: usize = 256;

/// Preset micro-cache burst response share window (`250` ms).
pub const MICRO_CACHE_SHARE_WINDOW_MS: u64 = 250;

/// Preformatted `Context` attribute map key for [`REQUEST_COALESCE_ATTR`].
pub(crate) const REQUEST_COALESCE_ATTR_MAP_KEY: &str =
    "External(\"hyperlane.request_coalesce.summary\")";

/// Preformatted `Context` attribute map key for internal per-request singleflight state.
pub(crate) const REQUEST_STATE_ATTR_MAP_KEY: &str =
    "External(\"hyperlane.request_coalesce.req_state\")";

/// Preformatted `Context` attribute map key for staged async request ingress actions.
pub(crate) const PENDING_ACTION_ATTR_MAP_KEY: &str =
    "External(\"hyperlane.request_coalesce.pending_action\")";

/// Static zero waiter count string avoiding decimal formatting on uncontested leaders/bypasses.
pub(crate) const ZERO_WAITERS_STR: &str = "0";

/// Maximum map capacity for linear scan avoiding SipHash on compact request/response/attribute maps.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Stack scratch capacity for zero-allocation singleflight composite key assembly.
pub(crate) const STACK_KEY_CAP: usize = 256;

/// Maximum query entries sorted on the stack before falling back to heap `Vec`.
pub(crate) const STACK_QUERY_SORT_CAP: usize = 16;

/// Number of cache-line-aligned atomic telemetry stripes (`32`).
pub(crate) const TELEMETRY_STRIPE_COUNT: usize = 32;

/// Bitmask indexing into the 32 telemetry stripes.
pub(crate) const TELEMETRY_STRIPE_MASK: usize = TELEMETRY_STRIPE_COUNT - 1;

/// Number of cache-line-aligned singleflight table shards (`64`).
pub(crate) const SINGLEFLIGHT_SHARD_COUNT: usize = 64;

/// Bitmask indexing into the 64 singleflight table shards.
pub(crate) const SINGLEFLIGHT_SHARD_MASK: usize = SINGLEFLIGHT_SHARD_COUNT - 1;

/// Maximum micro-TTL shared entries retained per shard (`64 * 64 = 4096` total).
pub(crate) const MAX_SHARED_ENTRIES_PER_SHARD: usize = 64;

/// Threshold switching exact excluded-path tables from linear scan to `HashSet`.
pub(crate) const EXACT_LINEAR_THRESHOLD: usize = 16;

/// Stack capacity for formatting decimal `usize` header values without allocation.
pub(crate) const DECIMAL_STACK_CAP: usize = 20;

/// Root path constant.
pub(crate) const ROOT_PATH: &str = "/";

/// Vary header name `accept-encoding` used by presets.
pub(crate) const PRESET_VARY_ACCEPT_ENCODING: &str = "accept-encoding";

/// Vary header name `accept` used by presets.
pub(crate) const PRESET_VARY_ACCEPT: &str = "accept";

/// Composite key field separator byte (`0x1f`, ASCII unit separator).
pub(crate) const KEY_FIELD_SEP: u8 = 0x1f;

/// Composite key sub-field separator byte (`0x1e`, ASCII record separator).
pub(crate) const KEY_ITEM_SEP: u8 = 0x1e;

/// HTTP/1.1 wire prefix for frozen overflow rejection frames.
pub(crate) const WIRE_HTTP11_PREFIX: &str = "HTTP/1.1 ";

/// Reason phrase for `503 Service Unavailable`.
pub(crate) const REASON_SERVICE_UNAVAILABLE: &str = "Service Unavailable";

/// Reason phrase for `429 Too Many Requests`.
pub(crate) const REASON_TOO_MANY_REQUESTS: &str = "Too Many Requests";

/// Generic reason phrase for other configured `4xx`/`5xx` overflow status codes.
pub(crate) const REASON_COALESCE_OVERFLOW: &str = "Request Coalesce Overflow";

/// Wire line prefix for `content-type:`.
pub(crate) const WIRE_CONTENT_TYPE_PREFIX: &str = "content-type: ";

/// Wire line prefix for `content-length:`.
pub(crate) const WIRE_CONTENT_LENGTH_PREFIX: &str = "content-length: ";

/// Wire line prefix for `retry-after:`.
pub(crate) const WIRE_RETRY_AFTER_PREFIX: &str = "retry-after: ";

/// Wire line for `x-coalesce-status: overflow`.
pub(crate) const WIRE_OVERFLOW_STATUS_HEADER: &str = "x-coalesce-status: overflow\r\n";

/// Wire line for `x-coalesce-waiters: 0`.
pub(crate) const WIRE_OVERFLOW_WAITERS_HEADER: &str = "x-coalesce-waiters: 0\r\n";

/// Wire line for `connection: keep-alive`.
pub(crate) const WIRE_CONNECTION_KEEP_ALIVE: &str = "connection: keep-alive\r\n";

/// HTTP/1.1 CRLF terminator.
pub(crate) const WIRE_CRLF: &str = "\r\n";

/// Summary flag bit marking a coalesced follower or micro-TTL response.
pub(crate) const SUMMARY_FLAG_COALESCED: u8 = 0x01;

/// Summary flag bit marking a micro-TTL shared window hit.
pub(crate) const SUMMARY_FLAG_SHARED_WINDOW: u8 = 0x02;

/// Summary flag bit marking `monitor_only` dry-run evaluation.
pub(crate) const SUMMARY_FLAG_MONITOR_ONLY: u8 = 0x04;

/// Summary flag bit marking an overflow rejection response.
pub(crate) const SUMMARY_FLAG_BLOCKED: u8 = 0x08;

/// Summary flag bit marking a bypassed request.
pub(crate) const SUMMARY_FLAG_BYPASSED: u8 = 0x10;

/// Diagnostic message prefix for invalid path exclusion rules.
pub(crate) const ERR_MSG_INVALID_PATH_RULE: &str = "invalid request coalesce path rule: ";

/// Diagnostic message prefix for invalid Vary or tenant header names.
pub(crate) const ERR_MSG_INVALID_HEADER_NAME: &str = "invalid request coalesce header name: ";

/// Diagnostic message for empty or unsupported allowed method mask.
pub(crate) const ERR_MSG_INVALID_METHOD_MASK: &str =
    "request coalesce allowed_methods_mask must enable at least one supported method";

/// Diagnostic message for zero `max_inflight_keys`.
pub(crate) const ERR_MSG_INVALID_MAX_INFLIGHT: &str =
    "request coalesce max_inflight_keys must be positive";

/// Diagnostic message prefix for invalid overflow rejection HTTP status code.
pub(crate) const ERR_MSG_INVALID_OVERFLOW_STATUS: &str =
    "invalid request coalesce overflow status code: ";

/// Diagnostic message prefix for invalid overflow header value.
pub(crate) const ERR_MSG_INVALID_HEADER_VALUE: &str =
    "invalid request coalesce overflow header value: ";

/// Diagnostic message for duplicate process-wide initialization.
pub(crate) const ERR_MSG_ALREADY_INITIALIZED: &str =
    "hyperlane-plugin-request-coalesce is already initialized";

/// Lookup table marking valid HTTP header field-name token bytes (RFC 9110 tchar).
pub(crate) const HEADER_NAME_VALID_TABLE: [bool; 256] = {
    let mut table: [bool; 256] = [false; 256];
    let mut byte: usize = 0;
    while byte < 256 {
        let ch: u8 = byte as u8;
        let is_lower: bool = ch >= b'a' && ch <= b'z';
        let is_upper: bool = ch >= b'A' && ch <= b'Z';
        let is_digit: bool = ch >= b'0' && ch <= b'9';
        let is_alpha: bool = is_lower || is_upper;
        let is_alnum: bool = is_alpha || is_digit;
        let is_punct_a: bool = ch == b'-' || ch == b'_';
        let is_punct_b: bool = ch == b'.' || ch == b'!';
        let is_punct: bool = is_punct_a || is_punct_b;
        table[byte] = is_alnum || is_punct;
        byte += 1;
    }
    table
};

/// SWAR broadcast mask repeating `0x01` in every byte lane.
pub(crate) const SWAR_LO_ONES: u64 = 0x0101_0101_0101_0101;

/// SWAR broadcast mask repeating `0x80` in every byte lane.
pub(crate) const SWAR_HI_BITS: u64 = 0x8080_8080_8080_8080;

/// SWAR broadcast mask repeating `0x20` (ASCII case-fold bit) in every byte lane.
pub(crate) const SWAR_CASE_FOLD: u64 = 0x2020_2020_2020_2020;

/// SWAR broadcast pattern for lowercase `'n'` (`0x6e`).
pub(crate) const SWAR_LOWER_N: u64 = 0x6e6e_6e6e_6e6e_6e6e;

/// Little-endian 64-bit representation of lowercase `b"no-cache"` for single-instruction SWAR matching.
pub(crate) const SWAR_NO_CACHE_LE: u64 = u64::from_le_bytes(*b"no-cache");

/// Little-endian 64-bit representation of lowercase `b"no-store"` for single-instruction SWAR matching.
pub(crate) const SWAR_NO_STORE_LE: u64 = u64::from_le_bytes(*b"no-store");

/// 64-bit case-folding mask for 8-byte directives with literal `'-'` at byte index 2 (not folded).
pub(crate) const SWAR_ALPHA_FOLD_DASH_MASK: u64 = 0x2020_2020_2000_2020;
