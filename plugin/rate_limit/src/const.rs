/// Standard `RateLimit-Limit` response header name.
pub const HEADER_RATE_LIMIT_LIMIT: &str = "ratelimit-limit";

/// Standard `RateLimit-Remaining` response header name.
pub const HEADER_RATE_LIMIT_REMAINING: &str = "ratelimit-remaining";

/// Standard `RateLimit-Reset` response header name (seconds until window/burst reset).
pub const HEADER_RATE_LIMIT_RESET: &str = "ratelimit-reset";

/// Default maximum requests permitted per window.
pub const DEFAULT_RATE_LIMIT_REQUESTS: u64 = 100;

/// Default rate-limit window duration in milliseconds (60 seconds).
pub const DEFAULT_RATE_LIMIT_WINDOW_MS: u64 = 60_000;

/// Default burst capacity when not overridden.
pub const DEFAULT_RATE_LIMIT_BURST: u64 = 100;

/// Default maximum tracked distinct rate-limit keys across all shards.
pub const DEFAULT_RATE_LIMIT_MAX_KEYS: usize = 65_536;

/// Number of independent lock-striped shards (`64`, power of two).
pub(crate) const RATE_LIMIT_SHARD_COUNT: usize = 64;

/// Nanoseconds per millisecond conversion factor.
pub(crate) const NANOS_PER_MS: u64 = 1_000_000;

/// Nanoseconds per second conversion factor.
pub(crate) const NANOS_PER_SEC: u64 = 1_000_000_000;

/// Fallback key used when no peer address or forwarding header is available.
pub(crate) const FALLBACK_CLIENT_KEY: &str = "anonymous";

/// Maximum decimal digits needed to format any `u64` on the stack.
pub(crate) const U64_STACK_BUF_LEN: usize = 20;

/// Stack buffer capacity in bytes for formatting any IPv4 or IPv6 address without heap allocation.
pub(crate) const IP_STACK_BUF_LEN: usize = 64;

/// Maximum header name length lowercased on the stack before falling back to heap allocation.
pub(crate) const STACK_HEADER_NAME_LEN: usize = 64;

/// Separator character joining request path and client IP in composite rate-limit keys.
pub(crate) const KEY_PATH_IP_SEPARATOR: char = '|';

/// Comma delimiter separating addresses in `X-Forwarded-For` headers.
pub(crate) const XFF_COMMA_DELIMITER: char = ',';
