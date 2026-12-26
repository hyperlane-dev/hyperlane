/// Default maximum forwarded request body size (10 MiB).
pub const DEFAULT_GATEWAY_MAX_BODY_SIZE: usize = 10 * 1024 * 1024;

/// Default consecutive upstream failure count before opening the circuit breaker.
pub const DEFAULT_CIRCUIT_FAILURE_THRESHOLD: u32 = 5;

/// Default circuit breaker open cooldown window in milliseconds.
pub const DEFAULT_CIRCUIT_RESET_MS: u64 = 15_000;

/// Default upstream request timeout in milliseconds.
pub const DEFAULT_UPSTREAM_TIMEOUT_MS: u64 = 10_000;

/// Standard `X-Forwarded-For` header name.
pub const HEADER_X_FORWARDED_FOR: &str = "x-forwarded-for";

/// Standard `X-Forwarded-Host` header name.
pub const HEADER_X_FORWARDED_HOST: &str = "x-forwarded-host";

/// Standard `X-Forwarded-Proto` header name.
pub const HEADER_X_FORWARDED_PROTO: &str = "x-forwarded-proto";

/// Standard `X-Gateway-Upstream` diagnostic header name.
pub const HEADER_X_GATEWAY_UPSTREAM: &str = "x-gateway-upstream";

/// Nanoseconds per second used by the lock-free GCRA rate limiter.
pub(crate) const NANOS_PER_SECOND: u64 = 1_000_000_000;

/// Milliseconds per second used by the monotonic gateway clock anchor.
pub(crate) const MILLIS_PER_SECOND: u64 = 1_000;

/// Golden-ratio odd multiplier used for Power-of-Two-Choices index mixing.
pub(crate) const P2C_MIX_MULTIPLIER: usize = 0x9E37_79B9;

/// Maximum precomputed slot count for `O(1)` weighted round-robin selection.
pub(crate) const WEIGHTED_RING_MAX_LEN: usize = 256;

/// Lowercase `http` protocol tag for `X-Forwarded-Proto`.
pub(crate) const PROTO_HTTP: &str = "http";

/// Lowercase `close` token commonly present in `Connection` headers.
pub(crate) const HEADER_VALUE_CLOSE: &str = "close";

/// Lowercase `proxy-connection` legacy hop-by-hop header name.
pub(crate) const HEADER_PROXY_CONNECTION: &str = "proxy-connection";

/// Lowercase `trailer` hop-by-hop header name.
pub(crate) const HEADER_TRAILER: &str = "trailer";

/// Lowercase `content-length` header name.
pub(crate) const HEADER_CONTENT_LENGTH: &str = "content-length";

/// ASCII forward-slash byte (`/`).
pub(crate) const ASCII_SLASH: u8 = b'/';

/// Route count threshold above which [`crate::GatewayRuntime`] switches to first-segment hash indexing.
pub(crate) const GATEWAY_ROUTE_INDEX_THRESHOLD: usize = 4;

/// Stack buffer capacity for zero-allocation formatting of client IP addresses.
pub(crate) const GATEWAY_PEER_IP_STACK_CAP: usize = 48;

/// Separator used when appending a peer IP onto an existing `X-Forwarded-For` header.
pub(crate) const XFF_SEPARATOR: &str = ", ";

/// Bitmask of byte lengths matching standard RFC 9110 hop-by-hop header names (`2, 7, 10, 16, 17, 18, 19`).
pub(crate) const HOP_BY_HOP_LEN_MASK: u32 =
    (1 << 2) | (1 << 7) | (1 << 10) | (1 << 16) | (1 << 17) | (1 << 18) | (1 << 19);

/// ASCII digit zero byte (`0`) used by stack IPv4 formatting.
pub(crate) const ASCII_ZERO: u8 = b'0';

/// ASCII dot separator byte (`.`) used by stack IPv4 formatting.
pub(crate) const ASCII_DOT: u8 = b'.';
