use super::*;

/// Per-prefix WebSocket quota override compiled with segment-bounded matching.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct WsPathRule {
    /// Normalized segment-bounded path prefix (for example `"/ws/chat"`).
    pub(crate) prefix: String,
    /// Maximum concurrent WebSocket connections per key for matching routes.
    #[get(type(copy))]
    pub(crate) max_connections_per_key: usize,
    /// Sustained WebSocket handshakes per second per key for matching routes.
    #[get(type(copy))]
    pub(crate) handshakes_per_sec: u64,
    /// WebSocket handshake burst capacity per key for matching routes.
    #[get(type(copy))]
    pub(crate) handshake_burst: u64,
    /// Sustained WebSocket messages per second per key for matching routes.
    #[get(type(copy))]
    pub(crate) messages_per_sec: u64,
    /// WebSocket message burst capacity per key for matching routes.
    #[get(type(copy))]
    pub(crate) message_burst: u64,
    /// Sustained WebSocket payload bytes per second per key for matching routes.
    #[get(type(copy))]
    pub(crate) bytes_per_sec: u64,
    /// WebSocket payload byte burst capacity per key for matching routes.
    #[get(type(copy))]
    pub(crate) byte_burst: u64,
    /// Maximum payload bytes per single WebSocket frame for matching routes.
    #[get(type(copy))]
    pub(crate) max_frame_bytes: usize,
}

/// Declarative configuration compiled into an immutable lock-free 64-shard [`WsRateLimitEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct WsRateLimitConfig {
    /// Global enable toggle; when `false`, both hooks act as zero-work pass-throughs.
    #[get(type(copy))]
    pub(crate) enabled: bool,
    /// Rate-limit bucket keying strategy.
    #[get(type(copy))]
    pub(crate) key_source: WsKeySource,
    /// Lowercase tenant header name inspected when `key_source == WsKeySource::TenantHeader`.
    pub(crate) tenant_header: String,
    /// Trusted-proxy IPv4/IPv6 CIDR list enabling right-to-left DIR-16 `XFF`/`Forwarded`/`X-Real-IP` peeling.
    pub(crate) trusted_proxy_cidrs: Vec<String>,
    /// Maximum concurrent WebSocket connections permitted per key (`>= 1`).
    #[get(type(copy))]
    pub(crate) max_connections_per_key: usize,
    /// Global concurrent WebSocket connection ceiling across all keys (`0` = unlimited).
    #[get(type(copy))]
    pub(crate) max_total_connections: usize,
    /// Sustained WebSocket handshakes per second per key (`>= 1`).
    #[get(type(copy))]
    pub(crate) handshakes_per_sec: u64,
    /// WebSocket handshake burst capacity per key (`>= 1`).
    #[get(type(copy))]
    pub(crate) handshake_burst: u64,
    /// Sustained WebSocket messages per second per key (`>= 1`).
    #[get(type(copy))]
    pub(crate) messages_per_sec: u64,
    /// WebSocket message burst capacity per key (`>= 1`).
    #[get(type(copy))]
    pub(crate) message_burst: u64,
    /// Sustained WebSocket payload bytes per second per key (`>= 1`).
    #[get(type(copy))]
    pub(crate) bytes_per_sec: u64,
    /// WebSocket payload byte burst capacity per key (`>= 1`).
    #[get(type(copy))]
    pub(crate) byte_burst: u64,
    /// Maximum permitted payload bytes per individual WebSocket frame (`>= 1`).
    #[get(type(copy))]
    pub(crate) max_frame_bytes: usize,
    /// When `true`, rejects any `Sec-WebSocket-Extensions` requesting `permessage-deflate` compression.
    #[get(type(copy))]
    pub(crate) block_compression_extensions: bool,
    /// Maximum byte length permitted for `Sec-WebSocket-Extensions` (`0` = unlimited).
    #[get(type(copy))]
    pub(crate) max_extensions_len: usize,
    /// Maximum comma-delimited extensions permitted in `Sec-WebSocket-Extensions` (`0` = unlimited).
    #[get(type(copy))]
    pub(crate) max_extension_count: usize,
    /// Minimum permitted `permessage-deflate` LZ77 window bits (`8..=15`) when compression is allowed.
    #[get(type(copy))]
    pub(crate) min_deflate_window_bits: u8,
    /// When `true`, strictly validates RFC 6455 `Sec-WebSocket-Key` (24-char Base64) and `Sec-WebSocket-Version: 13`.
    #[get(type(copy))]
    pub(crate) strict_upgrade_validation: bool,
    /// Optional exact or `*.domain` origin allowlist; empty permits all origins.
    pub(crate) allowed_origins: Vec<String>,
    /// When `true` and `allowed_origins` is non-empty, rejects upgrades lacking an `Origin` header.
    #[get(type(copy))]
    pub(crate) require_origin_header: bool,
    /// Exact normalized paths excluded from WebSocket rate limiting.
    pub(crate) excluded_paths: Vec<String>,
    /// Segment-bounded normalized path prefixes excluded from WebSocket rate limiting.
    pub(crate) excluded_prefixes: Vec<String>,
    /// Per-prefix WebSocket quota override rules sorted longest-prefix first.
    pub(crate) path_rules: Vec<WsPathRule>,
    /// When `true`, evaluates all policies and records telemetry/summaries without blocking requests or frames.
    #[get(type(copy))]
    pub(crate) monitor_only: bool,
    /// When `true`, stamps `X-WS-RateLimit-*` headers onto responses for evaluated WebSocket upgrades.
    #[get(type(copy))]
    pub(crate) emit_headers: bool,
    /// When `true`, stamps diagnostic `X-WS-RateLimit-Action` onto responses.
    #[get(type(copy))]
    pub(crate) emit_action_header: bool,
    /// `Content-Type` header emitted on frozen rejection responses.
    pub(crate) reject_content_type: String,
    /// Response body payload emitted on `429 Too Many Requests` rejections.
    pub(crate) rate_limit_body: String,
    /// Response body payload emitted on `503 Service Unavailable` connection-cap rejections.
    pub(crate) connection_limit_body: String,
    /// Response body payload emitted on `403 Forbidden` origin rejections.
    pub(crate) origin_reject_body: String,
    /// Response body payload emitted on `400 Bad Request` malformed-upgrade / compression-bomb rejections.
    pub(crate) bad_upgrade_body: String,
}

/// Per-request WebSocket rate-limit summary stashed in [`Context`] under [`WS_RATELIMIT_ATTR`].
#[derive(Clone, Data, Debug, Default, Eq, PartialEq)]
pub struct WsRateLimitSummary {
    /// Final handshake evaluation decision.
    #[get(type(copy))]
    pub(crate) decision: WsRateLimitDecision,
    /// Non-zero 64-bit `XxHash3_64` bucket key digest (`0` when bypassed/non-WebSocket).
    #[get(type(copy))]
    pub(crate) key_hash: u64,
    /// Active rule scope index (`0` for global default, `1..` for matched `path_rules`).
    #[get(type(copy))]
    pub(crate) rule_index: usize,
    /// Effective handshake rate limit per second applied to this upgrade.
    #[get(type(copy))]
    pub(crate) handshake_limit: u64,
    /// Remaining handshake burst allowance after evaluating this upgrade.
    #[get(type(copy))]
    pub(crate) handshake_remaining: u64,
    /// Observed active concurrent WebSocket connections for the resolved key.
    #[get(type(copy))]
    pub(crate) active_connections: usize,
    /// Effective maximum concurrent WebSocket connections per key.
    #[get(type(copy))]
    pub(crate) max_connections: usize,
    /// Suggested `Retry-After` interval in seconds when rate/connection limited (`0` otherwise).
    #[get(type(copy))]
    pub(crate) retry_after_secs: u64,
    /// Whether `monitor_only` mode observed a violation without blocking.
    #[get(type(copy))]
    pub(crate) monitor_only: bool,
    /// Whether enforcement actively rejected this handshake.
    #[get(type(copy))]
    pub(crate) blocked: bool,
    /// Resolved client key string recorded for observability.
    pub(crate) client_key: String,
}

/// Point-in-time aggregated lock-free telemetry snapshot reported by [`WsRateLimitEngine::stats`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct WsRateLimitStats {
    /// Total HTTP requests inspected by [`WsRateLimitRequestHook`].
    #[get(type(copy))]
    pub(crate) total_requests: u64,
    /// Non-WebSocket HTTP requests passed through immediately.
    #[get(type(copy))]
    pub(crate) non_websocket_passed: u64,
    /// Requests passed through because the engine was disabled.
    #[get(type(copy))]
    pub(crate) allowed_disabled: u64,
    /// Requests bypassed via manual bypass or excluded path/prefix.
    #[get(type(copy))]
    pub(crate) allowed_excluded: u64,
    /// WebSocket handshakes admitted within all quotas.
    #[get(type(copy))]
    pub(crate) handshakes_admitted: u64,
    /// WebSocket handshakes rejected with `400 Bad Request` for malformed RFC 6455 headers.
    #[get(type(copy))]
    pub(crate) rejected_bad_upgrade: u64,
    /// WebSocket handshakes rejected with `400 Bad Request` for disallowed/bomb compression extensions.
    #[get(type(copy))]
    pub(crate) rejected_compression_bomb: u64,
    /// WebSocket handshakes rejected with `403 Forbidden` for unauthorized `Origin`.
    #[get(type(copy))]
    pub(crate) rejected_origin: u64,
    /// WebSocket handshakes rejected with `429 Too Many Requests` for handshake rate excess.
    #[get(type(copy))]
    pub(crate) rejected_handshake_rate: u64,
    /// WebSocket handshakes rejected with `503 Service Unavailable` for per-key connection cap.
    #[get(type(copy))]
    pub(crate) rejected_connection_limit: u64,
    /// WebSocket handshakes rejected with `503 Service Unavailable` for global connection cap.
    #[get(type(copy))]
    pub(crate) rejected_global_connection_limit: u64,
    /// Violations observed in `monitor_only` audit mode without blocking.
    #[get(type(copy))]
    pub(crate) monitor_only_violations: u64,
    /// WebSocket frames admitted via [`WsRateLimitEngine::check_frame`] or [`WsConnectionGuard::check_frame`].
    #[get(type(copy))]
    pub(crate) frames_allowed: u64,
    /// WebSocket frames rejected for exceeding `max_frame_bytes`.
    #[get(type(copy))]
    pub(crate) frames_rejected_payload: u64,
    /// WebSocket frames rejected for exceeding per-key message rate.
    #[get(type(copy))]
    pub(crate) frames_rejected_rate: u64,
    /// WebSocket frames rejected for exceeding per-key byte bandwidth.
    #[get(type(copy))]
    pub(crate) frames_rejected_bandwidth: u64,
    /// Total WebSocket frame payload bytes accounted across all admitted frames.
    #[get(type(copy))]
    pub(crate) total_frame_bytes: u64,
    /// Total active concurrent WebSocket connections released via RAII drop or explicit release.
    #[get(type(copy))]
    pub(crate) connections_released: u64,
    /// Responses stamped with `X-WS-RateLimit-*` headers.
    #[get(type(copy))]
    pub(crate) headers_written: u64,
    /// Current live count of active concurrent WebSocket connections across all keys.
    #[get(type(copy))]
    pub(crate) active_total_connections: usize,
}

/// Panic- and drop-safe RAII handle holding one active WebSocket connection slot.
///
/// Cloning shares the underlying release state; calling [`WsConnectionGuard::release`] or
/// dropping the final clone releases both the per-key slot and the global connection count once.
#[derive(Clone, Debug)]
pub struct WsConnectionGuard {
    /// Shared single-release interior state.
    pub(crate) inner: Arc<WsConnectionGuardInner>,
}

/// Thread-safe cloneable handle to a compiled lock-free 64-shard [`WsRateLimitEngine`].
#[derive(Clone)]
pub struct WsRateLimitEngine {
    /// Shared immutable compiled policy, 64-shard atomic limiter table, and 32-stripe telemetry.
    pub(crate) inner: Arc<WsRateLimitEngineInner>,
}

/// Process-wide lifecycle controller and per-request [`Context`] helper namespace for `hyperlane-plugin-ws-ratelimit`.
pub struct WsRateLimitPlugin;

/// Opt-in request middleware [`ServerHook`] registered at priority `-172`.
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-172)]
pub struct WsRateLimitRequestHook;

/// Opt-in response middleware [`ServerHook`] registered at priority `-79`.
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-79)]
pub struct WsRateLimitResponseHook;

/// Single-release interior state backing [`WsConnectionGuard`].
pub(crate) struct WsConnectionGuardInner {
    /// Owning engine state.
    pub(crate) engine: Arc<WsRateLimitEngineInner>,
    /// Shard index (`0..64`) holding the per-key connection counter.
    pub(crate) shard_idx: usize,
    /// Slot index (`0..32`) inside the shard.
    pub(crate) slot_idx: usize,
    /// Non-zero 64-bit bucket key digest.
    pub(crate) key_hash: u64,
    /// Matched rule scope index (`0` default, `1..` path rule).
    pub(crate) rule_idx: usize,
    /// Atomic single-release guard preventing double release across explicit release and `Drop`.
    pub(crate) released: AtomicBool,
}

/// Lock-free atomic per-key WebSocket rate-limit and connection-cap slot inside a [`WsRateShard`].
#[derive(Default)]
pub(crate) struct WsKeySlot {
    /// Non-zero 64-bit `XxHash3_64` key digest (`0` = empty slot).
    pub(crate) key_hash: AtomicU64,
    /// Active concurrent WebSocket connections for this slot.
    pub(crate) active_conns: AtomicUsize,
    /// GCRA virtual theoretical arrival time (ns) for handshake rate limiting.
    pub(crate) handshake_tat_ns: AtomicU64,
    /// GCRA virtual theoretical arrival time (ns) for message/frame rate limiting.
    pub(crate) message_tat_ns: AtomicU64,
    /// GCRA virtual theoretical arrival time (ns) for byte-bandwidth rate limiting.
    pub(crate) byte_tat_ns: AtomicU64,
}

/// Cache-line-aligned shard holding 32 lock-free [`WsKeySlot`] entries.
#[repr(align(128))]
pub(crate) struct WsRateShard {
    /// Direct-mapped lock-free atomic WebSocket limiter slots.
    pub(crate) slots: WsShardSlotArray,
}

/// Cache-line-aligned atomic telemetry stripe eliminating cross-core false sharing.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct WsTelemetryStripe {
    /// Total requests inspected.
    pub(crate) total_requests: AtomicU64,
    /// Non-WebSocket requests passed through.
    pub(crate) non_websocket_passed: AtomicU64,
    /// Allowed because disabled.
    pub(crate) allowed_disabled: AtomicU64,
    /// Allowed via manual bypass or path exclusion.
    pub(crate) allowed_excluded: AtomicU64,
    /// Admitted WebSocket handshakes.
    pub(crate) handshakes_admitted: AtomicU64,
    /// Rejected bad upgrade headers.
    pub(crate) rejected_bad_upgrade: AtomicU64,
    /// Rejected compression bombs.
    pub(crate) rejected_compression_bomb: AtomicU64,
    /// Rejected unauthorized origins.
    pub(crate) rejected_origin: AtomicU64,
    /// Rejected handshake rate limit.
    pub(crate) rejected_handshake_rate: AtomicU64,
    /// Rejected per-key connection cap.
    pub(crate) rejected_connection_limit: AtomicU64,
    /// Rejected global connection cap.
    pub(crate) rejected_global_connection_limit: AtomicU64,
    /// Monitor-only violations.
    pub(crate) monitor_only_violations: AtomicU64,
    /// Admitted frames.
    pub(crate) frames_allowed: AtomicU64,
    /// Rejected oversized frame payloads.
    pub(crate) frames_rejected_payload: AtomicU64,
    /// Rejected frame message rate.
    pub(crate) frames_rejected_rate: AtomicU64,
    /// Rejected frame byte bandwidth.
    pub(crate) frames_rejected_bandwidth: AtomicU64,
    /// Total frame payload bytes accounted.
    pub(crate) total_frame_bytes: AtomicU64,
    /// Released active connections.
    pub(crate) connections_released: AtomicU64,
    /// Stamped response header count.
    pub(crate) headers_written: AtomicU64,
}

/// Cache-line-aligned global concurrent WebSocket connection counter.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct PaddedTotalConns {
    /// Live active WebSocket connection count across all keys.
    pub(crate) count: AtomicUsize,
}

/// Stack-allocated [`fmt::Write`] cursor formatting IPv6 addresses into [`KeyStackBuf`] without heap allocation.
pub(crate) struct KeyStackCursor<'a> {
    /// Destination uninitialized stack buffer.
    pub(crate) dst: &'a mut KeyStackBuf,
    /// Number of valid bytes written into `dst`.
    pub(crate) len: usize,
}

/// Keep-alive reusable attribute slot staging a synchronous rejection for async wire delivery.
pub(crate) struct PendingWsReject {
    /// Rejection kind (`PENDING_REJECT_*`).
    pub(crate) kind: AtomicU8,
    /// Suggested `Retry-After` seconds (`>= 1` for 429/503).
    pub(crate) retry_after_secs: AtomicU64,
    /// Effective handshake limit per second for dynamic `429` header framing.
    pub(crate) handshake_limit: AtomicU64,
}

/// Keep-alive reusable attribute slot tracking manual request bypass.
pub(crate) struct PendingWsBypass {
    /// `true` when the active request was explicitly bypassed via [`WsRateLimitPlugin::bypass_request`].
    pub(crate) bypassed: AtomicBool,
}

/// Compiled IPv4 CIDR network entry for DIR-16 trusted-proxy verification.
#[derive(Clone, Copy)]
pub(crate) struct CompiledIpv4Cidr {
    /// Masked IPv4 network prefix in host byte order.
    pub(crate) network: u32,
    /// Prefix bitmask in host byte order.
    pub(crate) mask: u32,
}

/// Compiled IPv6 CIDR network entry for DIR-16 trusted-proxy verification.
#[derive(Clone, Copy)]
pub(crate) struct CompiledIpv6Cidr {
    /// Masked IPv6 network prefix in host byte order.
    pub(crate) network: u128,
    /// Prefix bitmask in host byte order.
    pub(crate) mask: u128,
}

/// Compiled exact or wildcard (`*.example.com`) allowed origin entry.
pub(crate) struct CompiledOriginRule {
    /// Lowercased origin string (exact) or dot-prefixed host suffix (`".example.com"`).
    pub(crate) pattern: Box<str>,
    /// `true` for wildcard subdomain host suffix rules (`*.example.com`).
    pub(crate) is_wildcard: bool,
}

/// Precompiled segment-bounded per-prefix WebSocket quota rule.
pub(crate) struct CompiledWsPathRule {
    /// Normalized path prefix.
    pub(crate) prefix: Box<str>,
    /// Maximum concurrent connections per key.
    pub(crate) max_connections_per_key: usize,
    /// Sustained handshakes per second.
    pub(crate) handshakes_per_sec: u64,
    /// Precomputed handshake burst tolerance in nanoseconds.
    pub(crate) handshake_burst_ns: u64,
    /// Sustained messages per second.
    pub(crate) messages_per_sec: u64,
    /// Precomputed message burst tolerance in nanoseconds.
    pub(crate) message_burst_ns: u64,
    /// Sustained payload bytes per second.
    pub(crate) bytes_per_sec: u64,
    /// Precomputed byte burst tolerance in nanoseconds.
    pub(crate) byte_burst_ns: u64,
    /// Maximum frame payload bytes.
    pub(crate) max_frame_bytes: usize,
}

/// Borrowed WebSocket upgrade, origin, tenant, and proxy headers captured in a single scan.
#[derive(Clone, Copy, Default)]
pub(crate) struct ScannedWsHeaders<'a> {
    /// `Upgrade` header value, if present.
    pub(crate) upgrade: Option<&'a str>,
    /// `Connection` header value, if present.
    pub(crate) connection: Option<&'a str>,
    /// `Sec-WebSocket-Key` header value, if present.
    pub(crate) ws_key: Option<&'a str>,
    /// `Sec-WebSocket-Version` header value, if present.
    pub(crate) ws_version: Option<&'a str>,
    /// `Sec-WebSocket-Protocol` header value, if present.
    pub(crate) ws_protocol: Option<&'a str>,
    /// `Sec-WebSocket-Extensions` header value, if present.
    pub(crate) ws_extensions: Option<&'a str>,
    /// `Origin` header value, if present.
    pub(crate) origin: Option<&'a str>,
    /// Configured tenant header value, if present.
    pub(crate) tenant: Option<&'a str>,
    /// `X-Forwarded-For` header value, if present.
    pub(crate) xff: Option<&'a str>,
    /// `Forwarded` header value, if present.
    pub(crate) forwarded: Option<&'a str>,
    /// `X-Real-IP` header value, if present.
    pub(crate) x_real_ip: Option<&'a str>,
}

/// Result of a lock-free atomic GCRA token-bucket consumption attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct GcraOutcome {
    /// `true` when admitted within rate and burst limits.
    pub(crate) allowed: bool,
    /// Remaining burst allowance units after consumption (`0` on deny).
    pub(crate) remaining: u64,
    /// Required wait duration in nanoseconds on deny (`0` on allow).
    pub(crate) wait_ns: u64,
}

/// Immutable compiled policy, 64-shard atomic limiter, and 32-stripe telemetry inside [`WsRateLimitEngine`].
pub(crate) struct WsRateLimitEngineInner {
    /// Global enable toggle.
    pub(crate) enabled: bool,
    /// Keying strategy.
    pub(crate) key_source: WsKeySource,
    /// Pre-lowercased tenant header name.
    pub(crate) tenant_header_lower: Box<str>,
    /// Compiled IPv4 trusted-proxy CIDRs.
    pub(crate) trusted_v4: Box<[CompiledIpv4Cidr]>,
    /// Compiled IPv6 trusted-proxy CIDRs.
    pub(crate) trusted_v6: Box<[CompiledIpv6Cidr]>,
    /// Fast flag indicating whether any trusted-proxy CIDRs are configured.
    pub(crate) has_trusted_proxies: bool,
    /// Default max concurrent connections per key.
    pub(crate) max_connections_per_key: usize,
    /// Global concurrent connection ceiling (`0` = unlimited).
    pub(crate) max_total_connections: usize,
    /// Default handshakes per second.
    pub(crate) handshakes_per_sec: u64,
    /// Precomputed default handshake burst window in nanoseconds.
    pub(crate) handshake_burst_ns: u64,
    /// Default messages per second.
    pub(crate) messages_per_sec: u64,
    /// Precomputed default message burst window in nanoseconds.
    pub(crate) message_burst_ns: u64,
    /// Default payload bytes per second.
    pub(crate) bytes_per_sec: u64,
    /// Precomputed default byte burst window in nanoseconds.
    pub(crate) byte_burst_ns: u64,
    /// Default max payload bytes per frame.
    pub(crate) max_frame_bytes: usize,
    /// Rejects `permessage-deflate` extensions when `true`.
    pub(crate) block_compression_extensions: bool,
    /// Max `Sec-WebSocket-Extensions` header length (`0` = unlimited).
    pub(crate) max_extensions_len: usize,
    /// Max comma-separated extensions count (`0` = unlimited).
    pub(crate) max_extension_count: usize,
    /// Minimum permitted deflate LZ77 window bits (`8..=15`).
    pub(crate) min_deflate_window_bits: u8,
    /// Strict RFC 6455 key/version check flag.
    pub(crate) strict_upgrade_validation: bool,
    /// Compiled allowed origin rules.
    pub(crate) allowed_origins: Box<[CompiledOriginRule]>,
    /// Require `Origin` header when `allowed_origins` is non-empty.
    pub(crate) require_origin_header: bool,
    /// Fast flag indicating whether any exact or prefix path exclusions exist.
    pub(crate) has_exclusions: bool,
    /// 64-bit length mask prefiltering exact excluded paths.
    pub(crate) excluded_exact_len_mask: u64,
    /// Small linear exact excluded path slice.
    pub(crate) excluded_exact_small: Box<[Box<str>]>,
    /// HashSet fallback for large exact excluded path lists.
    pub(crate) excluded_exact_set: HashSet<Box<str>>,
    /// 256-bit first-byte mask over byte 1 of excluded prefixes.
    pub(crate) excluded_prefix_mask: ByteBitset256,
    /// Whether `"/"` itself is in `excluded_prefixes`.
    pub(crate) excluded_root_prefix: bool,
    /// Normalized segment-bounded excluded prefixes sorted longest-first.
    pub(crate) excluded_prefixes: Box<[Box<str>]>,
    /// 256-bit first-byte mask over byte 1 of `path_rules`.
    pub(crate) rule_prefix_mask: ByteBitset256,
    /// Optional index in `path_rules` matching `"/"`.
    pub(crate) root_rule_index: Option<usize>,
    /// Compiled segment-bounded per-prefix rules sorted longest-first.
    pub(crate) path_rules: Box<[CompiledWsPathRule]>,
    /// Audit-only flag suppressing all rejections.
    pub(crate) monitor_only: bool,
    /// Emit `X-WS-RateLimit-*` response headers flag.
    pub(crate) emit_headers: bool,
    /// Emit diagnostic `X-WS-RateLimit-Action` header flag.
    pub(crate) emit_action_header: bool,
    /// Configured rejection `Content-Type`.
    pub(crate) reject_content_type: Box<str>,
    /// Configured `429` body.
    pub(crate) rate_limit_body: Box<str>,
    /// Configured `503` body.
    pub(crate) connection_limit_body: Box<str>,
    /// Configured `403` body.
    pub(crate) origin_reject_body: Box<str>,
    /// Configured `400` body.
    pub(crate) bad_upgrade_body: Box<str>,
    /// Frozen HTTP/1.1 `429` full wire frame (`Retry-After: 1`, default limit).
    pub(crate) prebuilt_429_wire: Box<[u8]>,
    /// Frozen HTTP/1.1 `429` `HEAD` wire frame (`Retry-After: 1`, default limit).
    pub(crate) prebuilt_429_head_wire: Box<[u8]>,
    /// Frozen HTTP/1.1 `503` full wire frame (`Retry-After: 1`).
    pub(crate) prebuilt_503_wire: Box<[u8]>,
    /// Frozen HTTP/1.1 `503` `HEAD` wire frame (`Retry-After: 1`).
    pub(crate) prebuilt_503_head_wire: Box<[u8]>,
    /// Frozen HTTP/1.1 `403` full wire frame.
    pub(crate) prebuilt_403_wire: Box<[u8]>,
    /// Frozen HTTP/1.1 `403` `HEAD` wire frame.
    pub(crate) prebuilt_403_head_wire: Box<[u8]>,
    /// Frozen HTTP/1.1 `400` full wire frame.
    pub(crate) prebuilt_400_wire: Box<[u8]>,
    /// Frozen HTTP/1.1 `400` `HEAD` wire frame.
    pub(crate) prebuilt_400_head_wire: Box<[u8]>,
    /// Preformatted default handshake limit string for fast header stamping.
    pub(crate) default_limit_str: Box<str>,
    /// Preformatted default max connections string for fast header stamping.
    pub(crate) default_max_conns_str: Box<str>,
    /// Global active WebSocket connection counter.
    pub(crate) total_active_conns: PaddedTotalConns,
    /// 64 cache-line-aligned atomic WebSocket limiter shards (`64 * 32 = 2048` slots).
    pub(crate) shards: Box<WsShardArray>,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry: Box<TelemetryStripeArray>,
}
