use super::*;

/// Context attribute key storing the per-request [`SlowlorisGuardSummary`](crate::SlowlorisGuardSummary).
pub const ATTR_SLOWLORIS_GUARD_SUMMARY: &str = "hyperlane.slowloris_guard.summary";

/// Diagnostic response header name advertising the Slowloris guard decision action.
pub const HEADER_X_SLOWLORIS_ACTION: &str = "x-slowloris-action";

/// Default maximum concurrent in-flight requests permitted per client IP.
pub const DEFAULT_MAX_CONCURRENT_PER_IP: u32 = 32;

/// Default maximum HTTP request header count permitted per request.
pub const DEFAULT_MAX_HEADER_COUNT: usize = 64;

/// Default maximum cumulative HTTP request header bytes permitted per request (`16 KiB`).
pub const DEFAULT_MAX_TOTAL_HEADER_BYTES: usize = 16_384;

/// Default maximum declared `Content-Length` permitted when no body bytes have arrived (`64 KiB`).
pub const DEFAULT_MAX_CONTENT_LENGTH_WITHOUT_BODY: u64 = 65_536;

/// Default minimum body upload throughput in bytes per second (`1024 B/s`).
pub const DEFAULT_MIN_BODY_THROUGHPUT_BPS: u64 = 1_024;

/// Default violation strike threshold triggering a temporary per-IP cooldown ban.
pub const DEFAULT_STRIKE_THRESHOLD: u32 = 5;

/// Default temporary per-IP cooldown ban duration in seconds (`60s`).
pub const DEFAULT_BAN_DURATION_SECS: u64 = 60;

/// Default sliding strike expiry window in seconds (`120s`).
pub const DEFAULT_STRIKE_WINDOW_SECS: u64 = 120;

/// Default `Content-Type` header emitted on `408` and `429` Slowloris rejections.
pub const DEFAULT_REJECT_CONTENT_TYPE: &str = "application/json; charset=utf-8";

/// Default JSON body emitted on `408 Request Timeout` Slowloris rejections.
pub const DEFAULT_TIMEOUT_REJECT_BODY: &[u8] =
    br#"{"error":"slow_request_timeout","message":"request violated slowloris guard limits"}"#;

/// Default JSON body emitted on `429 Too Many Requests` connection-exhaustion or ban rejections.
pub const DEFAULT_RATE_REJECT_BODY: &[u8] =
    br#"{"error":"too_many_connections","message":"client ip exceeded slowloris guard limits"}"#;

/// Error message when `ban_duration_secs` is zero while `strike_threshold > 0`.
pub(crate) const ERR_BAN_DURATION_ZERO: &str =
    "ban_duration_secs must be positive when strike_threshold > 0";

/// Error message when `strike_window_secs` is zero while `strike_threshold > 0`.
pub(crate) const ERR_STRIKE_WINDOW_ZERO: &str =
    "strike_window_secs must be positive when strike_threshold > 0";

/// Error message when global engine initialization is attempted more than once.
pub(crate) const ERR_ALREADY_INITIALIZED: &str =
    "hyperlane-plugin-slowloris-guard global engine is already initialized";

/// Number of cache-line-aligned lock-free per-IP tracker shards (power of two).
pub(crate) const IP_SHARD_COUNT: usize = 64;

/// Bitmask mapping IP hashes into `0..IP_SHARD_COUNT`.
pub(crate) const IP_SHARD_MASK: usize = IP_SHARD_COUNT - 1;

/// Number of tracked per-IP slots inside each shard (`64 * 16 = 1024` concurrent tracked IPs).
pub(crate) const SHARD_SLOT_COUNT: usize = 16;

/// Bitmask indexing [`SHARD_SLOT_COUNT`] for O(1) direct-mapped home-slot probing.
pub(crate) const SHARD_SLOT_MASK: usize = SHARD_SLOT_COUNT - 1;

/// Number of cache-line-aligned atomic telemetry stripes (power of two).
pub(crate) const TELEMETRY_STRIPE_COUNT: usize = 32;

/// Bitmask mapping worker threads into `0..TELEMETRY_STRIPE_COUNT`.
pub(crate) const TELEMETRY_STRIPE_MASK: usize = TELEMETRY_STRIPE_COUNT - 1;

/// Maximum exact excluded path count scanned linearly before indexing into `HashSetXxHash3_64`.
pub(crate) const LINEAR_SET_THRESHOLD: usize = 8;

/// Maximum map capacity scanned linearly to avoid SipHash overhead on small header/attribute tables.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Maximum permitted byte length for configured path patterns.
pub(crate) const MAX_PATH_LEN: usize = 1024;

/// Maximum permitted byte length for configured `Content-Type` header values.
pub(crate) const MAX_HEADER_VALUE_LEN: usize = 256;

/// Milliseconds per second conversion factor.
pub(crate) const MS_PER_SEC: u64 = 1_000;

/// Strict public edge preset maximum concurrent requests per IP.
pub(crate) const STRICT_MAX_CONCURRENT_PER_IP: u32 = 16;

/// Strict public edge preset maximum header count.
pub(crate) const STRICT_MAX_HEADER_COUNT: usize = 40;

/// Strict public edge preset maximum total header bytes (`8 KiB`).
pub(crate) const STRICT_MAX_TOTAL_HEADER_BYTES: usize = 8_192;

/// Strict public edge preset maximum `Content-Length` without body (`16 KiB`).
pub(crate) const STRICT_MAX_CONTENT_LENGTH_WITHOUT_BODY: u64 = 16_384;

/// Strict public edge preset minimum body throughput (`4 KiB/s`).
pub(crate) const STRICT_MIN_BODY_THROUGHPUT_BPS: u64 = 4_096;

/// Strict public edge preset strike threshold.
pub(crate) const STRICT_STRIKE_THRESHOLD: u32 = 3;

/// Strict public edge preset ban duration in seconds (`120s`).
pub(crate) const STRICT_BAN_DURATION_SECS: u64 = 120;

/// Upload-friendly preset maximum concurrent requests per IP.
pub(crate) const UPLOAD_MAX_CONCURRENT_PER_IP: u32 = 64;

/// Upload-friendly preset maximum header count.
pub(crate) const UPLOAD_MAX_HEADER_COUNT: usize = 100;

/// Upload-friendly preset maximum total header bytes (`32 KiB`).
pub(crate) const UPLOAD_MAX_TOTAL_HEADER_BYTES: usize = 32_768;

/// Upload-friendly preset maximum `Content-Length` without body (`1 MiB`).
pub(crate) const UPLOAD_MAX_CONTENT_LENGTH_WITHOUT_BODY: u64 = 1_048_576;

/// Upload-friendly preset minimum body throughput (`256 B/s`).
pub(crate) const UPLOAD_MIN_BODY_THROUGHPUT_BPS: u64 = 256;

/// Upload-friendly preset strike threshold.
pub(crate) const UPLOAD_STRIKE_THRESHOLD: u32 = 8;

/// Upload-friendly preset ban duration in seconds (`30s`).
pub(crate) const UPLOAD_BAN_DURATION_SECS: u64 = 30;

/// Formatted `Context` external attribute map key matching `ATTR_SLOWLORIS_GUARD_SUMMARY`.
pub(crate) const ATTR_SUMMARY_MAP_KEY: &str = "External(\"hyperlane.slowloris_guard.summary\")";

/// Internal `Context` map key for the reusable keep-alive rejection/tracking [`SlowlorisGuardSlot`](crate::SlowlorisGuardSlot).
pub(crate) const ATTR_SLOT_MAP_KEY: &str = "hyperlane.slowloris_guard.slot";

/// Canonical lowercase `X-Forwarded-For` header name.
pub(crate) const HEADER_X_FORWARDED_FOR: &str = "x-forwarded-for";

/// Canonical lowercase RFC 7239 `Forwarded` header name.
pub(crate) const HEADER_FORWARDED: &str = "forwarded";

/// Canonical lowercase `X-Real-IP` header name.
pub(crate) const HEADER_X_REAL_IP: &str = "x-real-ip";

/// Canonical `Connection` header value signaling immediate socket reclamation on HTTP/1.1 rejections.
pub(crate) const VALUE_CONNECTION_CLOSE: &str = "close";

/// Canonical diagnostic label for admitted requests.
pub(crate) const LABEL_ACTION_ALLOWED: &str = "allowed";

/// Canonical diagnostic label for exempt paths.
pub(crate) const LABEL_ACTION_EXEMPT: &str = "exempt";

/// Canonical diagnostic label for monitor-only recorded violations.
pub(crate) const LABEL_ACTION_MONITORED: &str = "monitored";

/// Canonical diagnostic label for `408 Request Timeout` rejections.
pub(crate) const LABEL_ACTION_REJECTED_408: &str = "rejected-408";

/// Canonical diagnostic label for `429 Too Many Requests` rejections.
pub(crate) const LABEL_ACTION_REJECTED_429: &str = "rejected-429";

/// Canonical diagnostic label when middleware is disabled.
pub(crate) const LABEL_ACTION_DISABLED: &str = "disabled";

/// Canonical label for no violation.
pub(crate) const LABEL_VIOLATION_NONE: &str = "none";

/// Canonical label for temporary IP cooldown ban.
pub(crate) const LABEL_VIOLATION_BANNED: &str = "ip-banned";

/// Canonical label for per-IP concurrency limit breach.
pub(crate) const LABEL_VIOLATION_CONCURRENT: &str = "concurrent-limit";

/// Canonical label for header count limit breach.
pub(crate) const LABEL_VIOLATION_HEADER_COUNT: &str = "header-count";

/// Canonical label for total header bytes limit breach.
pub(crate) const LABEL_VIOLATION_HEADER_BYTES: &str = "header-bytes";

/// Canonical label for incomplete Slow-POST declared `Content-Length` without body.
pub(crate) const LABEL_VIOLATION_SLOW_POST_INCOMPLETE: &str = "slow-post-incomplete";

/// Canonical label for body throughput below minimum bytes per second.
pub(crate) const LABEL_VIOLATION_LOW_THROUGHPUT: &str = "low-throughput";

/// Root slash path constant.
pub(crate) const ROOT_SLASH: &str = "/";

/// RFC 7239 `unknown` obfuscated node identifier.
pub(crate) const FORWARDED_UNKNOWN: &str = "unknown";

/// RFC 7239 `for=` directive prefix length.
pub(crate) const FORWARDED_FOR_LEN: usize = 4;

/// Maximum IPv4 CIDR prefix length (`32`).
pub(crate) const IPV4_MAX_PREFIX: u8 = 32;

/// Maximum IPv6 CIDR prefix length (`128`).
pub(crate) const IPV6_MAX_PREFIX: u8 = 128;

/// Default fallback client IP when peer address is absent (`0.0.0.0`).
pub(crate) const FALLBACK_UNSPECIFIED_IP: IpAddr = IpAddr::V4(Ipv4Addr::UNSPECIFIED);

/// Default Kubernetes health probe paths exempted by enterprise presets.
pub(crate) const DEFAULT_EXCLUDED_PROBES: [&str; 3] = ["/healthz", "/readyz", "/metrics"];

/// ASCII forward-slash byte (`'/'`).
pub(crate) const BYTE_SLASH: u8 = b'/';

/// ASCII comma byte (`','`).
pub(crate) const BYTE_COMMA: u8 = b',';

/// ASCII semicolon byte (`';'`).
pub(crate) const BYTE_SEMICOLON: u8 = b';';

/// ASCII equals byte (`'='`).
pub(crate) const BYTE_EQUALS: u8 = b'=';

/// ASCII dot byte (`'.'`).
pub(crate) const BYTE_DOT: u8 = b'.';

/// ASCII colon byte (`':'`).
pub(crate) const BYTE_COLON: u8 = b':';

/// ASCII double-quote byte (`'"'`).
pub(crate) const BYTE_QUOTE: u8 = b'"';

/// ASCII opening bracket byte (`'['`).
pub(crate) const BYTE_LBRACKET: u8 = b'[';

/// ASCII underscore byte (`'_'`).
pub(crate) const BYTE_UNDERSCORE: u8 = b'_';

/// ASCII digit zero byte (`'0'`).
pub(crate) const BYTE_ZERO: u8 = b'0';

/// ASCII horizontal tab byte (`'\t'`).
pub(crate) const BYTE_TAB: u8 = b'\t';

/// Printable ASCII lower bound (`0x20`).
pub(crate) const BYTE_SPACE: u8 = 0x20;

/// ASCII DEL control byte (`0x7F`).
pub(crate) const BYTE_DEL: u8 = 0x7F;

/// Lowercase `'f'` byte for case-insensitive `for=` matching.
pub(crate) const BYTE_LOWER_F: u8 = b'f';

/// Lowercase `'o'` byte for case-insensitive `for=` matching.
pub(crate) const BYTE_LOWER_O: u8 = b'o';

/// Lowercase `'r'` byte for case-insensitive `for=` matching.
pub(crate) const BYTE_LOWER_R: u8 = b'r';

/// SWAR broadcast of `0x01` per byte for 8-byte reverse comma scanning.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_ONES: u64 = 0x0101_0101_0101_0101;

/// SWAR high-bit lane mask (`0x80` per byte) for 8-byte reverse comma scanning.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_HIGH_BITS: u64 = 0x8080_8080_8080_8080;

/// SWAR broadcast of `','` (`0x2C`) per byte for 8-byte reverse comma scanning.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_COMMA: u64 = 0x2C2C_2C2C_2C2C_2C2C;
