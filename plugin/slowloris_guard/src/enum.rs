/// Configuration validation and lifecycle errors returned by `hyperlane-plugin-slowloris-guard`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SlowlorisGuardError {
    /// A configured excluded path or prefix is empty, oversized, lacks a leading `/`, or contains control bytes.
    InvalidPath(String),
    /// A configured trusted proxy IP or CIDR rule is malformed.
    InvalidCidr(String),
    /// A configured rejection `Content-Type` header value is empty, oversized, or contains control bytes.
    InvalidHeaderValue(String),
    /// A configured numeric threshold or limit is invalid (for example zero concurrency limit when enabled).
    InvalidLimit(String),
    /// [`SlowlorisGuardPlugin::init`](crate::SlowlorisGuardPlugin::init) was called after the global engine was already installed.
    AlreadyInitialized,
}

/// Specific Slowloris, Slow-POST, or connection-exhaustion policy violation detected on a request.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum SlowlorisViolation {
    /// Request satisfied all Slowloris guard checks.
    #[default]
    None,
    /// Client IP is currently serving a temporary strike cooldown ban (`429 Too Many Requests`).
    IpTemporarilyBanned,
    /// Client IP exceeded `max_concurrent_per_ip` active in-flight requests (`429 Too Many Requests`).
    ConcurrentLimitExceeded,
    /// Request exceeded `max_header_count` header fields (`408 Request Timeout`).
    HeaderCountExceeded,
    /// Request exceeded `max_total_header_bytes` cumulative header bytes (`408 Request Timeout`).
    HeaderBytesExceeded,
    /// Request declared `Content-Length` above `max_content_length_without_body` with an empty or incomplete body (`408 Request Timeout`).
    SlowPostIncompleteBody,
    /// Request body upload throughput fell below `min_body_throughput_bps` (`408 Request Timeout`).
    BodyThroughputTooLow,
}

/// Enforcement decision recorded for a single HTTP request inside [`SlowlorisGuardSummary`](crate::SlowlorisGuardSummary).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum SlowlorisAction {
    /// Request passed all Slowloris guard checks and was admitted.
    #[default]
    Allowed,
    /// Request bypassed Slowloris enforcement via an excluded exact path or prefix.
    Exempt,
    /// Request triggered a violation under `monitor_only` mode and was admitted with telemetry recorded.
    Monitored,
    /// Request was rejected with `408 Request Timeout` and `Connection: close`.
    RejectedTimeout,
    /// Request was rejected with `429 Too Many Requests` and `Connection: close`.
    RejectedTooManyRequests,
    /// Middleware is disabled and acted as a transparent no-op.
    Disabled,
}

/// Curated enterprise presets for [`SlowlorisGuardConfig`](crate::SlowlorisGuardConfig).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum SlowlorisGuardPreset {
    /// Hardened public-edge profile: 16 concurrent/IP, 40 headers / 8 KiB, 16 KiB incomplete body cap, 4 KiB/s min throughput, 3 strikes -> 120s ban.
    StrictPublicEdge,
    /// Balanced production API profile: 32 concurrent/IP, 64 headers / 16 KiB, 64 KiB incomplete body cap, 1 KiB/s min throughput, 5 strikes -> 60s ban.
    #[default]
    BalancedApi,
    /// Generous upload-friendly profile: 64 concurrent/IP, 100 headers / 32 KiB, 1 MiB incomplete body cap, 256 B/s min throughput, 8 strikes -> 30s ban.
    UploadFriendly,
    /// Non-blocking audit profile (`monitor_only = true`) recording violations and emitting `X-Slowloris-Action` without rejecting traffic.
    AuditOnly,
    /// Transparent disabled no-op profile bypassing all tracking and inspection.
    Disabled,
}

/// Pre-selected rejection wire kind staged across `try_handle_sync -> handle`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) enum StagedRejectKind {
    /// No pending rejection.
    #[default]
    None,
    /// Staged `408 Request Timeout` with `Connection: close`.
    Timeout408,
    /// Staged `429 Too Many Requests` with `Connection: close` and `Retry-After`.
    TooManyRequests429,
}
