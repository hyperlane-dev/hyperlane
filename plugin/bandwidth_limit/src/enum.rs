/// Validation and lifecycle errors returned by [`BandwidthLimitEngine`](crate::BandwidthLimitEngine) and [`BandwidthLimitPlugin`](crate::BandwidthLimitPlugin).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BandwidthLimitError {
    /// Configured `bytes_per_sec` was zero.
    InvalidRate,
    /// Configured `burst_bytes` was zero.
    InvalidBurst,
    /// Configured path exclusion or per-prefix rule was empty, lacked a leading `/`, or contained unsafe bytes.
    InvalidPathRule(String),
    /// Configured MIME content-type prefix was empty or contained unsafe bytes.
    InvalidContentType(String),
    /// Configured custom client-key header name was empty or contained invalid header token bytes.
    InvalidHeaderName(String),
    /// Configured rejection HTTP status code fell outside `400..=599`.
    InvalidRejectStatus(usize),
    /// Configured rejection `Content-Type` header value was empty or contained unsafe control bytes.
    InvalidHeaderValue(String),
    /// [`BandwidthLimitPlugin::init`](crate::BandwidthLimitPlugin::init) was called more than once in the same process.
    AlreadyInitialized,
}

/// Enforcement strategy applied when a request or response exceeds its token-bucket bandwidth budget.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum BandwidthAction {
    /// Immediately reject over-limit traffic with the configured HTTP status (`429` or `509`) and `Retry-After`.
    #[default]
    Reject,
    /// Asynchronously pace over-limit traffic by sleeping for the required refill delay up to `max_throttle_delay_ms`, rejecting only if the delay exceeds the cap.
    Throttle,
}

/// Strategy used to partition lock-free token buckets across clients, routes, or globally.
#[derive(Clone, Debug, Default, Eq, Hash, PartialEq)]
pub enum ClientKeySource {
    /// Share a single global token bucket across all clients for each policy scope.
    Global,
    /// Partition token buckets by the peer socket IP address (falling back to `"unknown"` when unavailable).
    #[default]
    RemoteIp,
    /// Partition token buckets by the leftmost client IP in `X-Forwarded-For`, falling back to peer remote IP.
    XForwardedFor,
    /// Partition token buckets by the trimmed value of a custom request header (such as `x-tenant-id`).
    Header(String),
}

/// Five enterprise bandwidth-shaping presets compiled into [`BandwidthLimitConfig`](crate::BandwidthLimitConfig).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum BandwidthLimitPreset {
    /// Balanced API protection (`10 MiB/s`, `2 MiB` burst, per-client `X-Forwarded-For`, `429` reject, skips responses `< 4 KiB` and `application/json`).
    #[default]
    DefaultApi,
    /// Smooth media/CDN pacing (`2 MiB/s`, `512 KiB` burst, `Throttle` up to `2000 ms`, targets `video/`, `audio/`, `image/`, `application/octet-stream`).
    MediaCdn,
    /// Strict per-tenant isolation (`1 MiB/s`, `256 KiB` burst, `x-tenant-id` header key, meters both request and response bodies, rejects with `509`).
    StrictTenant,
    /// Large file download cap (`5 MiB/s`, `1 MiB` burst, peer `RemoteIp`, `Throttle` up to `1000 ms`, meters responses `>= 64 KiB`, fallback `509`).
    DownloadCap,
    /// Audit-only telemetry mode evaluating all rules and recording [`BandwidthLimitStats`](crate::BandwidthLimitStats) without rejecting or delaying traffic.
    MonitorAudit,
}

/// Policy evaluation outcome recorded on [`BandwidthLimitSummary`](crate::BandwidthLimitSummary).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum BandwidthLimitDecision {
    /// Passed through because the plugin configuration is disabled.
    #[default]
    AllowDisabled,
    /// Passed through because the active request was explicitly bypassed via [`BandwidthLimitPlugin::bypass_request`](crate::BandwidthLimitPlugin::bypass_request).
    AllowBypassed,
    /// Passed through because the request path matched `excluded_paths` or `excluded_prefixes`.
    AllowExcludedPath,
    /// Passed through during response evaluation because `Content-Type` was excluded or did not match `target_content_types`.
    AllowExcludedMime,
    /// Passed through during response evaluation because body byte size was below `min_response_bytes`.
    AllowBelowMinBytes,
    /// Allowed immediately because sufficient token-bucket byte capacity was available.
    AllowWithinLimit,
    /// Asynchronously paced via token-bucket refill delay before continuing.
    ThrottlePaced,
    /// Blocked because the request body exceeded `max_request_bytes`.
    RejectRequestTooLarge,
    /// Blocked because request bytes exceeded the active token-bucket bandwidth rate.
    RejectRequestRateExceeded,
    /// Blocked because response bytes exceeded the active token-bucket bandwidth rate.
    RejectResponseRateExceeded,
}

/// Internal pending asynchronous action bridged from `try_handle_sync` to async `handle`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PendingAsyncAction {
    /// Emit a rejection response (`retry_after_secs`, `limit_bytes_per_sec`).
    Reject(u64, u64),
    /// Sleep asynchronously for `delay_ns` nanoseconds to pace bandwidth.
    Throttle(u64),
}
