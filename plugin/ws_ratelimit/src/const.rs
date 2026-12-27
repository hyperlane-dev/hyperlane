/// Context attribute key storing the per-request [`WsRateLimitSummary`](crate::WsRateLimitSummary).
pub const WS_RATELIMIT_ATTR: &str = "hyperlane.ws_ratelimit.summary";

/// Context attribute key storing the active RAII [`WsConnectionGuard`](crate::WsConnectionGuard) for an admitted upgrade.
pub const WS_RATELIMIT_GUARD_ATTR: &str = "hyperlane.ws_ratelimit.guard";

/// Response header reporting the effective WebSocket handshake rate limit per second.
pub const HEADER_WS_RATELIMIT_LIMIT: &str = "X-WS-RateLimit-Limit";

/// Response header reporting remaining WebSocket handshake burst allowance.
pub const HEADER_WS_RATELIMIT_REMAINING: &str = "X-WS-RateLimit-Remaining";

/// Response header reporting active concurrent WebSocket connections for the resolved key.
pub const HEADER_WS_RATELIMIT_CONNECTIONS: &str = "X-WS-RateLimit-Connections";

/// Response header reporting the maximum concurrent WebSocket connections permitted per key.
pub const HEADER_WS_RATELIMIT_MAX_CONNECTIONS: &str = "X-WS-RateLimit-Max-Connections";

/// Diagnostic response header reporting the WebSocket rate-limit evaluation outcome.
pub const HEADER_WS_RATELIMIT_ACTION: &str = "X-WS-RateLimit-Action";

/// Default tenant header inspected under [`WsKeySource::TenantHeader`](crate::WsKeySource::TenantHeader).
pub const DEFAULT_TENANT_HEADER: &str = "x-tenant-id";

/// Default maximum concurrent WebSocket connections per key.
pub const DEFAULT_MAX_CONNECTIONS_PER_KEY: usize = 32;

/// Default global concurrent WebSocket connection ceiling across all keys (`0` = unlimited).
pub const DEFAULT_MAX_TOTAL_CONNECTIONS: usize = 100_000;

/// Default sustained WebSocket handshakes per second per key.
pub const DEFAULT_HANDSHAKES_PER_SEC: u64 = 10;

/// Default WebSocket handshake burst allowance per key.
pub const DEFAULT_HANDSHAKE_BURST: u64 = 20;

/// Default sustained WebSocket messages per second per key.
pub const DEFAULT_MESSAGES_PER_SEC: u64 = 60;

/// Default WebSocket message burst allowance per key.
pub const DEFAULT_MESSAGE_BURST: u64 = 120;

/// Default sustained WebSocket payload bytes per second per key (`1 MiB/s`).
pub const DEFAULT_BYTES_PER_SEC: u64 = 1_048_576;

/// Default WebSocket payload byte burst allowance per key (`2 MiB`).
pub const DEFAULT_BYTE_BURST: u64 = 2_097_152;

/// Default maximum payload bytes per WebSocket frame (`64 KiB`).
pub const DEFAULT_MAX_FRAME_BYTES: usize = 65_536;

/// Default maximum `Sec-WebSocket-Extensions` header length before rejecting as a compression bomb.
pub const DEFAULT_MAX_EXTENSIONS_LEN: usize = 256;

/// Default maximum extension entries allowed in `Sec-WebSocket-Extensions`.
pub const DEFAULT_MAX_EXTENSION_COUNT: usize = 4;

/// Default minimum permitted `permessage-deflate` LZ77 window bits (RFC 7692 valid range `8..=15`).
pub const DEFAULT_MIN_WINDOW_BITS: u8 = 9;

/// Default `Content-Type` header emitted on frozen rejection responses.
pub const DEFAULT_REJECT_CONTENT_TYPE: &str = "application/json; charset=utf-8";

/// Default JSON body emitted on `429 Too Many Requests` handshake rate rejections.
pub const DEFAULT_RATE_LIMIT_BODY: &str =
    r#"{"error":"ws_rate_limited","message":"websocket handshake rate limit exceeded"}"#;

/// Default JSON body emitted on `503 Service Unavailable` concurrent-connection cap rejections.
pub const DEFAULT_CONN_LIMIT_BODY: &str =
    r#"{"error":"ws_connection_limit","message":"websocket concurrent connection limit reached"}"#;

/// Default JSON body emitted on `403 Forbidden` origin allowlist rejections.
pub const DEFAULT_ORIGIN_REJECT_BODY: &str =
    r#"{"error":"ws_origin_forbidden","message":"websocket origin is not allowed"}"#;

/// Default JSON body emitted on `400 Bad Request` malformed upgrade or compression-bomb rejections.
pub const DEFAULT_BAD_UPGRADE_BODY: &str =
    r#"{"error":"ws_bad_upgrade","message":"invalid or disallowed websocket upgrade request"}"#;

/// Number of cache-line-aligned shards in the lock-free WebSocket rate limiter table.
pub(crate) const WS_SHARD_COUNT: usize = 64;

/// Bitmask mapping a 64-bit hash to a shard index (`0..64`).
pub(crate) const WS_SHARD_MASK: usize = WS_SHARD_COUNT - 1;

/// Number of direct-mapped lock-free atomic key slots per shard (`64 * 32 = 2048` total slots).
pub(crate) const WS_SLOTS_PER_SHARD: usize = 32;

/// Bitmask mapping shifted hash bits to a per-shard slot index (`0..32`).
pub(crate) const WS_SLOT_MASK: usize = WS_SLOTS_PER_SHARD - 1;

/// Number of cache-line-aligned atomic telemetry stripes (`32`).
pub(crate) const TELEMETRY_STRIPE_COUNT: usize = 32;

/// Bitmask selecting a telemetry stripe (`0..32`).
pub(crate) const TELEMETRY_STRIPE_MASK: usize = TELEMETRY_STRIPE_COUNT - 1;

/// Maximum HashMap capacity eligible for linear-scan SipHash bypass.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Linear exact-path threshold before switching to `HashSet`.
pub(crate) const EXACT_LINEAR_THRESHOLD: usize = 8;

/// Maximum byte length permitted for configured header names or origins.
pub(crate) const MAX_CONFIG_STR_LEN: usize = 256;

/// Stack buffer capacity for zero-allocation client IP or decimal formatting.
pub(crate) const KEY_STACK_CAP: usize = 64;

/// Stack buffer capacity for unsigned 64-bit base-10 integer formatting.
pub(crate) const DECIMAL_STACK_CAP: usize = 24;

/// Nanoseconds per second (`1e9`) for pure-integer GCRA math.
pub(crate) const NANOS_PER_SEC: u128 = 1_000_000_000;

/// Nanoseconds per second as `u64` for fast hardware 64-bit division paths.
pub(crate) const NANOS_PER_SEC_U64: u64 = 1_000_000_000;

/// Largest `u64` value whose product with `NANOS_PER_SEC_U64` fits in `u64`.
pub(crate) const U64_MAX_DIV_NANOS: u64 = u64::MAX / NANOS_PER_SEC_U64;

/// Nanoseconds per millisecond (`1e6`).
pub(crate) const NANOS_PER_MS: u64 = 1_000_000;

/// Exact RFC 6455 `Sec-WebSocket-Key` Base64 string length (`24` bytes).
pub(crate) const WS_KEY_B64_LEN: usize = 24;

/// Lowercase ASCII `websocket` token bytes.
pub(crate) const TOKEN_WEBSOCKET: &[u8] = b"websocket";

/// Lowercase ASCII `upgrade` token bytes.
pub(crate) const TOKEN_UPGRADE: &[u8] = b"upgrade";

/// Required RFC 6455 `Sec-WebSocket-Version` header value.
pub(crate) const WS_VERSION_13: &[u8] = b"13";

/// Lowercase ASCII `permessage-deflate` extension token bytes.
pub(crate) const TOKEN_PERMESSAGE_DEFLATE: &[u8] = b"permessage-deflate";

/// Lowercase ASCII `server_max_window_bits` parameter prefix.
pub(crate) const PARAM_SERVER_MAX_WINDOW: &[u8] = b"server_max_window_bits";

/// Lowercase ASCII `client_max_window_bits` parameter prefix.
pub(crate) const PARAM_CLIENT_MAX_WINDOW: &[u8] = b"client_max_window_bits";

/// Root path slash literal.
pub(crate) const ROOT_PATH: &str = "/";

/// Lowercase `x-forwarded-for` request header name.
pub(crate) const HDR_XFF_LOWER: &str = "x-forwarded-for";

/// Lowercase `forwarded` request header name.
pub(crate) const HDR_FORWARDED_LOWER: &str = "forwarded";

/// Lowercase `x-real-ip` request header name.
pub(crate) const HDR_X_REAL_IP_LOWER: &str = "x-real-ip";

/// Lowercase `x-ws-ratelimit-limit` response header key.
pub(crate) const RESP_HDR_LIMIT_LOWER: &str = "x-ws-ratelimit-limit";

/// Lowercase `x-ws-ratelimit-remaining` response header key.
pub(crate) const RESP_HDR_REMAINING_LOWER: &str = "x-ws-ratelimit-remaining";

/// Lowercase `x-ws-ratelimit-connections` response header key.
pub(crate) const RESP_HDR_CONNECTIONS_LOWER: &str = "x-ws-ratelimit-connections";

/// Lowercase `x-ws-ratelimit-max-connections` response header key.
pub(crate) const RESP_HDR_MAX_CONNECTIONS_LOWER: &str = "x-ws-ratelimit-max-connections";

/// Lowercase `x-ws-ratelimit-action` response header key.
pub(crate) const RESP_HDR_ACTION_LOWER: &str = "x-ws-ratelimit-action";

/// Preformatted `Context` attribute map key matching [`WS_RATELIMIT_ATTR`].
pub(crate) const WS_SUMMARY_MAP_KEY: &str = "External(\"hyperlane.ws_ratelimit.summary\")";

/// Preformatted `Context` attribute map key matching [`WS_RATELIMIT_GUARD_ATTR`].
pub(crate) const WS_GUARD_MAP_KEY: &str = "External(\"hyperlane.ws_ratelimit.guard\")";

/// Internal `Context` attribute map key for keep-alive reusable pending rejection state.
pub(crate) const WS_PENDING_REJECT_MAP_KEY: &str = "__hyperlane_ws_ratelimit_pending_reject";

/// Internal `Context` attribute map key marking manual request bypass.
pub(crate) const WS_BYPASS_MAP_KEY: &str = "__hyperlane_ws_ratelimit_bypass";

/// Static fallback client key when using [`WsKeySource::Global`](crate::WsKeySource::Global).
pub(crate) const GLOBAL_KEY_STR: &str = "global";

/// Static fallback client key when no IP, tenant, or subprotocol is present.
pub(crate) const UNKNOWN_KEY_STR: &str = "unknown";

/// Static zero string for header stamping.
pub(crate) const ZERO_STR: &str = "0";

/// Wildcard origin prefix (`"*."`).
pub(crate) const WILDCARD_ORIGIN_PREFIX: &str = "*.";

/// HTTP scheme prefix (`"http://"`).
pub(crate) const SCHEME_HTTP: &str = "http://";

/// HTTPS scheme prefix (`"https://"`).
pub(crate) const SCHEME_HTTPS: &str = "https://";

/// Diagnostic action label for non-WebSocket pass-through requests.
pub(crate) const ACTION_NOT_WEBSOCKET: &str = "not-websocket";

/// Diagnostic action label for disabled engine pass-through.
pub(crate) const ACTION_DISABLED: &str = "disabled";

/// Diagnostic action label for manually bypassed or excluded path requests.
pub(crate) const ACTION_EXCLUDED: &str = "excluded";

/// Diagnostic action label for admitted WebSocket handshakes.
pub(crate) const ACTION_ALLOWED: &str = "allowed";

/// Diagnostic action label for monitor-only observed violations.
pub(crate) const ACTION_MONITORED: &str = "monitored";

/// Diagnostic action label for `429` handshake rate-limit rejections.
pub(crate) const ACTION_RATE_LIMITED: &str = "rate-limited";

/// Diagnostic action label for `503` concurrent-connection cap rejections.
pub(crate) const ACTION_CONN_LIMITED: &str = "connection-limited";

/// Diagnostic action label for `403` origin rejections.
pub(crate) const ACTION_ORIGIN_FORBIDDEN: &str = "origin-forbidden";

/// Diagnostic action label for `400` bad-upgrade or compression-bomb rejections.
pub(crate) const ACTION_BAD_UPGRADE: &str = "bad-upgrade";

/// HTTP/1.1 wire prefix for frozen rejection frames.
pub(crate) const WIRE_HTTP11_PREFIX: &str = "HTTP/1.1 ";

/// HTTP/1.1 CRLF delimiter.
pub(crate) const WIRE_CRLF: &str = "\r\n";

/// HTTP/1.1 `Content-Type: ` wire header prefix.
pub(crate) const WIRE_CONTENT_TYPE_PREFIX: &str = "Content-Type: ";

/// HTTP/1.1 `Content-Length: ` wire header prefix.
pub(crate) const WIRE_CONTENT_LENGTH_PREFIX: &str = "Content-Length: ";

/// HTTP/1.1 `Retry-After: ` wire header prefix.
pub(crate) const WIRE_RETRY_AFTER_PREFIX: &str = "Retry-After: ";

/// HTTP/1.1 `X-WS-RateLimit-Limit: ` wire header prefix.
pub(crate) const WIRE_WS_LIMIT_PREFIX: &str = "X-WS-RateLimit-Limit: ";

/// HTTP/1.1 `X-WS-RateLimit-Remaining: 0\r\n` wire header line.
pub(crate) const WIRE_WS_REMAINING_ZERO: &str = "X-WS-RateLimit-Remaining: 0\r\n";

/// HTTP/1.1 `X-WS-RateLimit-Action: ` wire header prefix.
pub(crate) const WIRE_WS_ACTION_PREFIX: &str = "X-WS-RateLimit-Action: ";

/// HTTP/1.1 `Connection: keep-alive\r\n` wire header line.
pub(crate) const WIRE_CONNECTION_KEEP_ALIVE: &str = "Connection: keep-alive\r\n";

/// Pending rejection code meaning no rejection is staged.
pub(crate) const PENDING_REJECT_NONE: u8 = 0;

/// Pending rejection code for `429 Too Many Requests`.
pub(crate) const PENDING_REJECT_RATE: u8 = 1;

/// Pending rejection code for `503 Service Unavailable`.
pub(crate) const PENDING_REJECT_CONN: u8 = 2;

/// Pending rejection code for `403 Forbidden` origin rejection.
pub(crate) const PENDING_REJECT_ORIGIN: u8 = 3;

/// Pending rejection code for `400 Bad Request` malformed upgrade / compression bomb.
pub(crate) const PENDING_REJECT_BAD_UPGRADE: u8 = 4;

/// Pending rejection code for `503 Service Unavailable` global connection cap.
pub(crate) const PENDING_REJECT_GLOBAL_CONN: u8 = 5;

/// ASCII space byte (`0x20`).
pub(crate) const BYTE_SPACE: u8 = b' ';

/// ASCII tab byte (`0x09`).
pub(crate) const BYTE_TAB: u8 = b'\t';

/// ASCII DEL byte (`0x7F`).
pub(crate) const BYTE_DEL: u8 = 0x7F;

/// ASCII forward-slash byte (`/`).
pub(crate) const BYTE_SLASH: u8 = b'/';

/// ASCII comma byte (`,`).
pub(crate) const BYTE_COMMA: u8 = b',';

/// ASCII semicolon byte (`;`).
pub(crate) const BYTE_SEMI: u8 = b';';

/// ASCII equals byte (`=`).
pub(crate) const BYTE_EQUALS: u8 = b'=';

/// ASCII digit zero byte (`0`).
pub(crate) const BYTE_ZERO: u8 = b'0';

/// ASCII dot byte (`.`).
pub(crate) const BYTE_DOT: u8 = b'.';

/// ASCII quote byte (`"`).
pub(crate) const BYTE_QUOTE: u8 = b'"';

/// ASCII colon byte (`:`).
pub(crate) const BYTE_COLON: u8 = b':';

/// Two-digit ASCII decimal lookup table for branch-light unsigned integer formatting.
pub(crate) const DEC_DIGITS_LUT: &[u8; 200] = b"00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899";

/// RFC 9110 HTTP token character lookup table (`1` = valid `tchar`).
pub(crate) const HTTP_TOKEN_LUT: [u8; 256] = {
    let mut table: [u8; 256] = [0; 256];
    let mut i: usize = 0;
    while i < 256 {
        let b: u8 = i as u8;
        let is_alnum: bool = b.is_ascii_alphanumeric();
        let is_sym: bool = matches!(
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
        if is_alnum || is_sym {
            table[i] = 1;
        }
        i += 1;
    }
    table
};

/// RFC 4648 Base64 alphabet lookup table (`1` = valid Base64 character excluding `=`).
pub(crate) const B64_CHAR_LUT: [u8; 256] = {
    let mut table: [u8; 256] = [0; 256];
    let mut i: usize = 0;
    while i < 256 {
        let b: u8 = i as u8;
        if b.is_ascii_alphanumeric() || b == b'+' || b == b'/' {
            table[i] = 1;
        }
        i += 1;
    }
    table
};

/// Debug struct name for [`WsRateLimitEngine`](crate::WsRateLimitEngine).
pub(crate) const DEBUG_ENGINE_NAME: &str = "WsRateLimitEngine";

/// Debug struct name for [`WsConnectionGuardInner`](crate::WsConnectionGuardInner).
pub(crate) const DEBUG_GUARD_NAME: &str = "WsConnectionGuardInner";

/// Debug field name for `shard_idx`.
pub(crate) const DEBUG_FIELD_SHARD_IDX: &str = "shard_idx";

/// Debug field name for `slot_idx`.
pub(crate) const DEBUG_FIELD_SLOT_IDX: &str = "slot_idx";

/// Debug field name for `key_hash`.
pub(crate) const DEBUG_FIELD_KEY_HASH: &str = "key_hash";

/// Debug field name for `rule_idx`.
pub(crate) const DEBUG_FIELD_RULE_IDX: &str = "rule_idx";

/// Debug field name for `released`.
pub(crate) const DEBUG_FIELD_RELEASED: &str = "released";

/// Empty string literal constant.
pub(crate) const EMPTY_STR: &str = "";

/// Debug field name for `enabled`.
pub(crate) const DEBUG_FIELD_ENABLED: &str = "enabled";

/// Debug field name for `max_connections_per_key`.
pub(crate) const DEBUG_FIELD_MAX_CONNS: &str = "max_connections_per_key";

/// Debug field name for `handshakes_per_sec`.
pub(crate) const DEBUG_FIELD_HANDSHAKES: &str = "handshakes_per_sec";

/// Debug field name for `monitor_only`.
pub(crate) const DEBUG_FIELD_MONITOR: &str = "monitor_only";

/// Lowercase `for=` parameter prefix inside RFC 7239 `Forwarded` headers.
pub(crate) const FORWARDED_FOR_PREFIX: &[u8] = b"for=";

/// Error display string for invalid path rules.
pub(crate) const ERR_INVALID_PATH: &str = "invalid websocket rate-limit path rule: ";

/// Error display string for invalid header names.
pub(crate) const ERR_INVALID_HEADER_NAME: &str = "invalid websocket rate-limit header name: ";

/// Error display string for invalid header values.
pub(crate) const ERR_INVALID_HEADER_VALUE: &str = "invalid websocket rate-limit header value: ";

/// Error display string for invalid CIDR rules.
pub(crate) const ERR_INVALID_CIDR: &str = "invalid trusted-proxy CIDR: ";

/// Error display string for invalid origin allowlist entries.
pub(crate) const ERR_INVALID_ORIGIN: &str = "invalid websocket allowed origin: ";

/// Error display string for zero or inconsistent rate limits.
pub(crate) const ERR_INVALID_LIMIT: &str = "invalid websocket rate-limit quota parameter";

/// Error display string for invalid `permessage-deflate` window bits.
pub(crate) const ERR_INVALID_WINDOW_BITS: &str =
    "min_deflate_window_bits must be within RFC 7692 range 8..=15";

/// Error display string for duplicate global plugin initialization.
pub(crate) const ERR_ALREADY_INIT: &str = "WsRateLimitPlugin has already been initialized";
