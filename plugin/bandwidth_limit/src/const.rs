/// Context attribute key storing the per-request [`BandwidthLimitSummary`](crate::BandwidthLimitSummary).
pub const BANDWIDTH_LIMIT_ATTR: &str = "hyperlane.bandwidth_limit.summary";

/// Response header name advertising the active bandwidth ceiling in bytes per second.
pub const HEADER_BANDWIDTH_LIMIT: &str = "X-Bandwidth-Limit";

/// Response header name advertising the remaining burst budget in bytes.
pub const HEADER_BANDWIDTH_REMAINING: &str = "X-Bandwidth-Remaining";

/// Response header name advertising the number of seconds before retrying a rejected request.
pub const HEADER_RETRY_AFTER: &str = "Retry-After";

/// Response header name advertising the diagnostic bandwidth shaping action label.
pub const HEADER_BANDWIDTH_ACTION: &str = "X-Bandwidth-Action";

/// Default HTTP status code emitted for rate-exceeded rejections (`429 Too Many Requests`).
pub const STATUS_TOO_MANY_REQUESTS: usize = 429;

/// Alternate HTTP status code emitted for bandwidth quota rejections (`509 Bandwidth Limit Exceeded`).
pub const STATUS_BANDWIDTH_LIMIT_EXCEEDED: usize = 509;

/// Default sustained bandwidth limit for the `DefaultApi` preset (`10 MiB/s`).
pub const DEFAULT_API_BYTES_PER_SEC: u64 = 10 * 1024 * 1024;

/// Default burst capacity for the `DefaultApi` preset (`2 MiB`).
pub const DEFAULT_API_BURST_BYTES: u64 = 2 * 1024 * 1024;

/// Default minimum response body size metered by `DefaultApi` (`4 KiB`).
pub const DEFAULT_API_MIN_RESPONSE_BYTES: u64 = 4 * 1024;

/// Default sustained bandwidth limit for the `MediaCdn` preset (`2 MiB/s`).
pub const MEDIA_CDN_BYTES_PER_SEC: u64 = 2 * 1024 * 1024;

/// Default burst capacity for the `MediaCdn` preset (`512 KiB`).
pub const MEDIA_CDN_BURST_BYTES: u64 = 512 * 1024;

/// Default maximum async throttle delay in milliseconds for `MediaCdn` (`2000 ms`).
pub const MEDIA_CDN_MAX_THROTTLE_MS: u64 = 2_000;

/// Default sustained bandwidth limit for the `StrictTenant` preset (`1 MiB/s`).
pub const STRICT_TENANT_BYTES_PER_SEC: u64 = 1024 * 1024;

/// Default burst capacity for the `StrictTenant` preset (`256 KiB`).
pub const STRICT_TENANT_BURST_BYTES: u64 = 256 * 1024;

/// Default maximum single request body size for `StrictTenant` (`1 MiB`).
pub const STRICT_TENANT_MAX_REQUEST_BYTES: u64 = 1024 * 1024;

/// Default sustained bandwidth limit for the `DownloadCap` preset (`5 MiB/s`).
pub const DOWNLOAD_CAP_BYTES_PER_SEC: u64 = 5 * 1024 * 1024;

/// Default burst capacity for the `DownloadCap` preset (`1 MiB`).
pub const DOWNLOAD_CAP_BURST_BYTES: u64 = 1024 * 1024;

/// Default minimum response body size metered by `DownloadCap` (`64 KiB`).
pub const DOWNLOAD_CAP_MIN_RESPONSE_BYTES: u64 = 64 * 1024;

/// Default maximum async throttle delay in milliseconds for `DownloadCap` (`1000 ms`).
pub const DOWNLOAD_CAP_MAX_THROTTLE_MS: u64 = 1_000;

/// Default `Content-Type` header emitted on bandwidth rejection responses.
pub const DEFAULT_REJECT_CONTENT_TYPE: &str = "text/plain; charset=utf-8";

/// Default response body emitted on bandwidth rejection responses.
pub const DEFAULT_REJECT_BODY: &str = "Bandwidth Limit Exceeded";

/// Default tenant header name used by the `StrictTenant` preset.
pub const DEFAULT_TENANT_HEADER: &str = "x-tenant-id";

/// Preformatted `Context` attribute map key matching [`BANDWIDTH_LIMIT_ATTR`].
pub(crate) const BANDWIDTH_SUMMARY_MAP_KEY: &str =
    "External(\"hyperlane.bandwidth_limit.summary\")";

/// Preformatted `Context` attribute map key for keep-alive reusable pending request action slot.
pub(crate) const PENDING_REQ_MAP_KEY: &str = "__hyperlane_bw_pending_req";

/// Preformatted `Context` attribute map key for keep-alive reusable pending response action slot.
pub(crate) const PENDING_RESP_MAP_KEY: &str = "__hyperlane_bw_pending_resp";

/// Maximum map capacity eligible for linear-scan SipHash bypass.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Nanoseconds per second as `u64` for fast hardware 64-bit token-bucket arithmetic.
pub(crate) const NANOS_PER_SEC_U64: u64 = 1_000_000_000;

/// Maximum byte count whose product with `NANOS_PER_SEC_U64` fits inside `u64`.
pub(crate) const U64_MAX_DIV_NANOS: u64 = u64::MAX / NANOS_PER_SEC_U64;

/// Empty string slice constant.
pub(crate) const EMPTY_STR: &str = "";

/// ASCII dot separator byte (`.`).
pub(crate) const BYTE_DOT: u8 = b'.';

/// ASCII digit zero byte (`0`).
pub(crate) const BYTE_ZERO: u8 = b'0';

/// Number of cache-line-aligned atomic telemetry and bucket stripes.
pub(crate) const STRIPE_COUNT: usize = 32;

/// Bitmask indexing into the 32 stripes.
pub(crate) const STRIPE_MASK: usize = STRIPE_COUNT - 1;

/// Number of fixed lock-free client bucket slots per stripe (`32 * 64 = 2048` concurrent client slots).
pub(crate) const BUCKET_SLOTS_PER_STRIPE: usize = 64;

/// Bitmask indexing into per-stripe client bucket slots.
pub(crate) const BUCKET_SLOT_MASK: usize = BUCKET_SLOTS_PER_STRIPE - 1;

/// Number of nanoseconds per second for exact integer token-bucket arithmetic.
pub(crate) const NANOS_PER_SEC: u128 = 1_000_000_000;

/// Number of nanoseconds per millisecond.
pub(crate) const NANOS_PER_MS: u64 = 1_000_000;

/// Threshold switching exact path tables from flat linear scan to `HashSet`.
pub(crate) const EXACT_LINEAR_THRESHOLD: usize = 16;

/// Stack capacity for formatting decimal `u64` header values.
pub(crate) const DECIMAL_STACK_CAP: usize = 20;

/// Stack capacity for extracting client keys (`X-Forwarded-For` / remote IP).
pub(crate) const CLIENT_KEY_STACK_CAP: usize = 128;

/// Lowercase `x-bandwidth-limit` response header key.
pub(crate) const RESP_HDR_LIMIT_LOWER: &str = "x-bandwidth-limit";

/// Lowercase `x-bandwidth-remaining` response header key.
pub(crate) const RESP_HDR_REMAINING_LOWER: &str = "x-bandwidth-remaining";

/// Lowercase `retry-after` response header key.
pub(crate) const RESP_HDR_RETRY_AFTER_LOWER: &str = "retry-after";

/// Lowercase `x-bandwidth-action` response header key.
pub(crate) const RESP_HDR_ACTION_LOWER: &str = "x-bandwidth-action";

/// Lowercase `x-forwarded-for` request header name.
pub(crate) const REQ_HDR_XFF_LOWER: &str = "x-forwarded-for";

/// Fallback client key used for global buckets or missing client identifiers.
pub(crate) const GLOBAL_CLIENT_KEY: &str = "global";

/// Fallback client key used when remote IP or custom header is absent.
pub(crate) const UNKNOWN_CLIENT_KEY: &str = "unknown";

/// Root path constant.
pub(crate) const ROOT_PATH: &str = "/";

/// Lowercase MIME prefix excluded by `DefaultApi`.
pub(crate) const MIME_APPLICATION_JSON: &str = "application/json";

/// Lowercase MIME prefix targeted by `MediaCdn`.
pub(crate) const MIME_VIDEO_PREFIX: &str = "video/";

/// Lowercase MIME prefix targeted by `MediaCdn`.
pub(crate) const MIME_AUDIO_PREFIX: &str = "audio/";

/// Lowercase MIME prefix targeted by `MediaCdn`.
pub(crate) const MIME_IMAGE_PREFIX: &str = "image/";

/// Lowercase MIME prefix targeted by `MediaCdn`.
pub(crate) const MIME_OCTET_STREAM: &str = "application/octet-stream";

/// Action label emitted when traffic passes within bandwidth limits.
pub(crate) const ACTION_ALLOWED: &str = "allowed";

/// Action label emitted when traffic is asynchronously paced via throttle delay.
pub(crate) const ACTION_THROTTLED: &str = "throttled";

/// Action label emitted when traffic is rejected due to exceeding bandwidth limits.
pub(crate) const ACTION_REJECTED: &str = "rejected";

/// Action label emitted when `monitor_only` records an over-limit event without enforcing.
pub(crate) const ACTION_MONITORED: &str = "monitored";

/// Action label emitted when a request bypasses bandwidth shaping.
pub(crate) const ACTION_BYPASSED: &str = "bypassed";

/// HTTP/1.1 wire prefix for frozen rejection responses.
pub(crate) const WIRE_HTTP11_PREFIX: &str = "HTTP/1.1 ";

/// Reason phrase for `429 Too Many Requests`.
pub(crate) const REASON_TOO_MANY_REQUESTS: &str = "Too Many Requests";

/// Reason phrase for `509 Bandwidth Limit Exceeded`.
pub(crate) const REASON_BANDWIDTH_LIMIT_EXCEEDED: &str = "Bandwidth Limit Exceeded";

/// Generic reason phrase for other configured `4xx`/`5xx` rejection codes.
pub(crate) const REASON_LIMIT_EXCEEDED: &str = "Limit Exceeded";

/// Wire line prefix for `content-type:`.
pub(crate) const WIRE_CONTENT_TYPE_PREFIX: &str = "content-type: ";

/// Wire line prefix for `content-length:`.
pub(crate) const WIRE_CONTENT_LENGTH_PREFIX: &str = "content-length: ";

/// Wire line prefix for `retry-after:`.
pub(crate) const WIRE_RETRY_AFTER_PREFIX: &str = "retry-after: ";

/// Wire line prefix for `x-bandwidth-limit:`.
pub(crate) const WIRE_BANDWIDTH_LIMIT_PREFIX: &str = "x-bandwidth-limit: ";

/// Wire line for `x-bandwidth-remaining: 0`.
pub(crate) const WIRE_BANDWIDTH_REMAINING_ZERO: &str = "x-bandwidth-remaining: 0\r\n";

/// Wire line for `x-bandwidth-action: rejected`.
pub(crate) const WIRE_BANDWIDTH_ACTION_REJECTED: &str = "x-bandwidth-action: rejected\r\n";

/// Wire line for `connection: keep-alive`.
pub(crate) const WIRE_CONNECTION_KEEP_ALIVE: &str = "connection: keep-alive\r\n";

/// HTTP/1.1 CRLF line terminator.
pub(crate) const WIRE_CRLF: &str = "\r\n";

/// Zero string constant for header values.
pub(crate) const ZERO_VALUE_STR: &str = "0";

/// FNV-1a 64-bit offset basis for fast client-key hashing.
pub(crate) const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;

/// FNV-1a 64-bit prime multiplier.
pub(crate) const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

/// Two-digit ASCII lookup table for branchless decimal integer formatting.
pub(crate) const DIGITS_200: &[u8; 200] = b"\
00010203040506070809\
10111213141516171819\
20212223242526272829\
30313233343536373839\
40414243444546474849\
50515253545556575859\
60616263646566676869\
70717273747576777879\
80818283848586878889\
90919293949596979899";

/// Error display prefix for invalid rate configuration.
pub(crate) const ERR_MSG_INVALID_RATE: &str =
    "bandwidth limit bytes_per_sec must be greater than zero";

/// Error display prefix for invalid burst configuration.
pub(crate) const ERR_MSG_INVALID_BURST: &str =
    "bandwidth limit burst_bytes must be greater than zero";

/// Error display prefix for invalid path rule.
pub(crate) const ERR_MSG_INVALID_PATH_RULE: &str = "invalid bandwidth limit path rule: ";

/// Error display prefix for invalid MIME content-type filter.
pub(crate) const ERR_MSG_INVALID_CONTENT_TYPE: &str =
    "invalid bandwidth limit content-type filter: ";

/// Error display prefix for invalid client key header name.
pub(crate) const ERR_MSG_INVALID_HEADER_NAME: &str = "invalid bandwidth limit header name: ";

/// Error display prefix for invalid rejection status code.
pub(crate) const ERR_MSG_INVALID_REJECT_STATUS: &str = "invalid bandwidth limit reject status: ";

/// Error display prefix for invalid header value.
pub(crate) const ERR_MSG_INVALID_HEADER_VALUE: &str = "invalid bandwidth limit header value: ";

/// Error display message for duplicate process-wide initialization.
pub(crate) const ERR_MSG_ALREADY_INITIALIZED: &str =
    "hyperlane-plugin-bandwidth-limit is already initialized";
