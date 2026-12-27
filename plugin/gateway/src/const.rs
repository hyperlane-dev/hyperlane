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

/// Lowercase `content-length` header name.
pub(crate) const HEADER_CONTENT_LENGTH: &str = "content-length";

/// ASCII forward-slash byte (`/`).
pub(crate) const ASCII_SLASH: u8 = b'/';

/// Route count threshold above which [`crate::GatewayRuntime`] switches to first-segment hash indexing.
pub(crate) const GATEWAY_ROUTE_INDEX_THRESHOLD: usize = 4;

/// Maximum hash map capacity eligible for zero-SipHash linear scanning.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Packed little-endian lowercase `"proxy-co"` prefix of `"proxy-connection"`.
pub(crate) const PACKED_PROXY_CONN_0: u64 = u64::from_le_bytes(*b"proxy-co");

/// Packed little-endian lowercase `"nnection"` suffix of `"proxy-connection"`.
pub(crate) const PACKED_PROXY_CONN_1: u64 = u64::from_le_bytes(*b"nnection");

/// Packed little-endian lowercase `"transfer"` prefix of `"transfer-encoding"`.
pub(crate) const PACKED_TRANSFER_0: u64 = u64::from_le_bytes(*b"transfer");

/// Packed little-endian lowercase `"encoding"` suffix of `"transfer-encoding"`.
pub(crate) const PACKED_TRANSFER_1: u64 = u64::from_le_bytes(*b"encoding");

/// Packed little-endian lowercase `"proxy-au"` prefix of `"proxy-authenticate"` / `"proxy-authorization"`.
pub(crate) const PACKED_PROXY_AU_0: u64 = u64::from_le_bytes(*b"proxy-au");

/// Packed little-endian lowercase `"thentica"` middle of `"proxy-authenticate"`.
pub(crate) const PACKED_PROXY_AUTH_1: u64 = u64::from_le_bytes(*b"thentica");

/// Packed little-endian lowercase `"te"` tail of `"proxy-authenticate"`.
pub(crate) const PACKED_PROXY_AUTH_2: u16 = u16::from_le_bytes(*b"te");

/// Packed little-endian lowercase `"thorizat"` middle of `"proxy-authorization"`.
pub(crate) const PACKED_PROXY_AUTHZ_1: u64 = u64::from_le_bytes(*b"thorizat");

/// Packed little-endian lowercase `"tion"` tail of `"proxy-authorization"`.
pub(crate) const PACKED_PROXY_AUTHZ_2: u32 = u32::from_le_bytes(*b"tion");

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

/// ASCII comma delimiter byte (`,`) used by `Connection` token parsing.
pub(crate) const ASCII_COMMA: u8 = b',';

/// ASCII hyphen byte (`-`) used in hop-by-hop header validation.
pub(crate) const ASCII_DASH: u8 = b'-';

/// ASCII question-mark byte (`?`) delimiting query strings.
pub(crate) const ASCII_QUESTION: u8 = b'?';

/// ASCII ampersand byte (`&`) separating query parameters.
pub(crate) const ASCII_AMPERSAND: u8 = b'&';

/// ASCII equals byte (`=`) separating query key/value pairs.
pub(crate) const ASCII_EQUALS: u8 = b'=';

/// Packed 2-byte ASCII case-folding mask (`0x2020`).
pub(crate) const CASE_FOLD_U16: u16 = 0x2020;

/// Packed 4-byte ASCII case-folding mask (`0x2020_2020`).
pub(crate) const CASE_FOLD_U32: u32 = 0x2020_2020;

/// Packed 8-byte ASCII case-folding mask (`0x2020_2020_2020_2020`).
pub(crate) const CASE_FOLD_U64: u64 = 0x2020_2020_2020_2020;

/// Packed little-endian lowercase `"te"` header name.
pub(crate) const PACKED_TE_U16: u16 = u16::from_le_bytes(*b"te");

/// Packed little-endian lowercase `"upgr"` prefix of `"upgrade"`.
pub(crate) const PACKED_UPGRADE_HEAD: u32 = u32::from_le_bytes(*b"upgr");

/// Packed little-endian lowercase `"rade"` suffix of `"upgrade"`.
pub(crate) const PACKED_UPGRADE_TAIL: u32 = u32::from_le_bytes(*b"rade");

/// Packed little-endian lowercase `"trai"` prefix of `"trailer"`.
pub(crate) const PACKED_TRAILER_HEAD: u32 = u32::from_le_bytes(*b"trai");

/// Packed little-endian lowercase `"iler"` suffix of `"trailer"`.
pub(crate) const PACKED_TRAILER_TAIL: u32 = u32::from_le_bytes(*b"iler");

/// Packed little-endian lowercase `"connecti"` prefix of `"connection"`.
pub(crate) const PACKED_CONN_HEAD: u64 = u64::from_le_bytes(*b"connecti");

/// Packed little-endian lowercase `"on"` suffix of `"connection"`.
pub(crate) const PACKED_CONN_TAIL: u16 = u16::from_le_bytes(*b"on");

/// Packed little-endian lowercase `"keep-ali"` prefix of `"keep-alive"`.
pub(crate) const PACKED_KEEP_HEAD: u64 = u64::from_le_bytes(*b"keep-ali");

/// Packed little-endian lowercase `"ve"` suffix of `"keep-alive"`.
pub(crate) const PACKED_KEEP_TAIL: u16 = u16::from_le_bytes(*b"ve");

/// SWAR low-bit lane constant for 8-byte byte scanning on non-SIMD targets.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_LO_ONES: u64 = 0x0101_0101_0101_0101;

/// SWAR high-bit lane constant for 8-byte byte scanning on non-SIMD targets.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_HI_BITS: u64 = 0x8080_8080_8080_8080;
