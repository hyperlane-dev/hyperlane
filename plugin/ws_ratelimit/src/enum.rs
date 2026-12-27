use super::*;

/// Validation and lifecycle errors returned by [`WsRateLimitEngine`](crate::WsRateLimitEngine) and [`WsRateLimitPlugin`](crate::WsRateLimitPlugin).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WsRateLimitError {
    /// Configured path rule or exclusion was empty, lacked a leading `/`, or contained unsafe bytes.
    InvalidPathRule(String),
    /// Configured tenant header name was empty or contained invalid RFC 9110 token bytes.
    InvalidHeaderName(String),
    /// Configured rejection `Content-Type` header value was empty or contained unsafe control bytes.
    InvalidHeaderValue(String),
    /// Configured trusted-proxy CIDR failed IPv4/IPv6 CIDR parsing.
    InvalidTrustedProxyCidr(String),
    /// Configured allowed origin was empty or contained control/whitespace bytes.
    InvalidOrigin(String),
    /// Configured rate, burst, connection cap, or frame limit was zero or inconsistent.
    InvalidLimit,
    /// Configured `min_deflate_window_bits` fell outside RFC 7692 valid range `8..=15`.
    InvalidWindowBits,
    /// [`WsRateLimitPlugin::init`](crate::WsRateLimitPlugin::init) was invoked more than once.
    AlreadyInitialized,
}

/// Partitioning strategy selecting the rate-limit bucket key for WebSocket handshakes and connections.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum WsKeySource {
    /// Key by resolved client IP address (applying DIR-16 trusted-proxy peeling when configured).
    #[default]
    ClientIp,
    /// Key by the configured tenant header value (falling back to `"unknown"` when absent).
    TenantHeader,
    /// Key by the first negotiated `Sec-WebSocket-Protocol` subprotocol token.
    Subprotocol,
    /// Composite key combining resolved client IP and `Sec-WebSocket-Protocol` subprotocol.
    IpAndSubprotocol,
    /// Share a single global rate-limit bucket across all clients.
    Global,
}

/// Five enterprise configuration presets compiled into [`WsRateLimitConfig`](crate::WsRateLimitConfig).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum WsRateLimitPreset {
    /// Strict chat/messaging server (`16` conns/IP, `5` handshakes/s, `30` msg/s, `16 KiB` frame cap, compression guard).
    #[default]
    StrictChat,
    /// Low-latency real-time trading gateway (`64` conns/key, `50` handshakes/s, `1000` msg/s, compression disabled).
    RealtimeTrading,
    /// High-fanout public streaming feed (`128` conns/IP, `25` handshakes/s, `20` msg/s, `32 KiB` frame cap).
    PublicFanout,
    /// Multi-tenant WebSocket SaaS keyed by `x-tenant-id` (`256` conns/tenant, `100` handshakes/s, `500` msg/s, `4 MiB/s`).
    MultiTenantWs,
    /// Non-blocking audit mode evaluating all handshake, origin, compression, and quota checks without rejecting.
    MonitorAudit,
}

/// Handshake evaluation decision recorded on [`WsRateLimitSummary`](crate::WsRateLimitSummary).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum WsRateLimitDecision {
    /// Request was not a WebSocket upgrade request and passed through untouched.
    #[default]
    NotWebSocket,
    /// Engine was disabled and passed the request through untouched.
    AllowDisabled,
    /// Request bypassed enforcement via manual bypass or excluded path/prefix.
    AllowExcluded,
    /// WebSocket upgrade satisfied origin, header, connection-cap, and handshake-rate limits.
    AllowAdmitted,
    /// Violation observed in `monitor_only` audit mode without blocking.
    MonitorObserved,
    /// Rejected with `400 Bad Request` due to malformed RFC 6455 upgrade headers.
    RejectBadUpgrade,
    /// Rejected with `400 Bad Request` due to disallowed or bomb-like `Sec-WebSocket-Extensions`.
    RejectCompressionBomb,
    /// Rejected with `403 Forbidden` because `Origin` did not match `allowed_origins`.
    RejectOriginForbidden,
    /// Rejected with `429 Too Many Requests` because handshake rate exceeded bucket budget.
    RejectHandshakeRateExceeded,
    /// Rejected with `503 Service Unavailable` because per-key concurrent connections reached capacity.
    RejectConnectionLimitExceeded,
    /// Rejected with `503 Service Unavailable` because global concurrent connections reached capacity.
    RejectGlobalConnectionLimitExceeded,
}

/// Frame-level message-rate, payload-size, and byte-bandwidth enforcement decision.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum WsFrameDecision {
    /// Frame is permitted within payload, message-rate, and byte-bandwidth budgets.
    Allow {
        /// Remaining message burst allowance after charging this frame.
        remaining_messages: u64,
        /// Remaining payload byte burst allowance after charging this frame.
        remaining_bytes: u64,
    },
    /// Frame exceeded `max_frame_bytes` payload cap.
    RejectPayloadTooLarge {
        /// Effective maximum frame payload size in bytes.
        max_frame_bytes: usize,
        /// Observed frame payload size in bytes.
        observed_bytes: usize,
    },
    /// Frame exceeded per-key message/frame GCRA rate limit.
    RejectMessageRateExceeded {
        /// Suggested backoff duration in milliseconds (`>= 1`).
        retry_after_ms: u64,
    },
    /// Frame exceeded per-key byte-bandwidth GCRA rate limit.
    RejectBandwidthExceeded {
        /// Suggested backoff duration in milliseconds (`>= 1`).
        retry_after_ms: u64,
    },
}

/// Internal classification of WebSocket upgrade headers scanned from an incoming request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum UpgradeScanKind {
    /// Request does not carry `Upgrade: websocket` or WebSocket upgrade headers.
    NotWebSocket,
    /// Request attempted a WebSocket upgrade with missing or invalid RFC 6455 headers.
    Malformed,
    /// Request attempted a WebSocket upgrade carrying disallowed or suspicious compression extensions.
    CompressionBomb,
    /// Request carries valid RFC 6455 WebSocket upgrade headers.
    Valid,
}
