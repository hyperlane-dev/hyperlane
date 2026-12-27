use super::*;

/// Validation and lifecycle errors returned by [`RequestCoalesceEngine`](crate::RequestCoalesceEngine) and [`RequestCoalescePlugin`](crate::RequestCoalescePlugin).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RequestCoalesceError {
    /// Configured excluded path or prefix rule was empty, lacked a leading `/`, or contained unsafe bytes.
    InvalidPathRule(String),
    /// Configured Vary or tenant header name was empty or contained invalid token bytes.
    InvalidHeaderName(String),
    /// Configured `allowed_methods_mask` was zero or contained unsupported method bits.
    InvalidMethodMask,
    /// Configured `max_inflight_keys` was zero.
    InvalidMaxInflightKeys,
    /// Configured overflow rejection status code fell outside `400..=599`.
    InvalidOverflowStatus(usize),
    /// Configured overflow `Content-Type` header value was empty or contained unsafe control bytes.
    InvalidHeaderValue(String),
    /// [`RequestCoalescePlugin::init`](crate::RequestCoalescePlugin::init) was called more than once in the same process.
    AlreadyInitialized,
}

/// Policy applied when concurrent followers for a singleflight key exceed `max_waiters_per_key`.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum OverflowPolicy {
    /// Allow excess callers to execute independently as bypass without blocking.
    #[default]
    Bypass,
    /// Reject excess callers immediately with a precompiled frozen `503`/`429` wire response.
    Reject,
}

/// Policy determining which HTTP response status codes from the leader are eligible to share with followers.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum CoalesceStatusPolicy {
    /// Share cacheable HTTP statuses (`200`, `203`, `204`, `206`, `301`, `404`, `410`); isolate `5xx` errors.
    #[default]
    CacheableOnly,
    /// Share only `200`, `203`, `204`, and `206` success responses.
    SuccessOnly,
    /// Share all `1xx`–`4xx` responses while isolating `5xx` server errors.
    AllNonServerError,
    /// Share all HTTP status codes (`100..=599`), including `5xx`.
    AllStatuses,
}

/// Five enterprise singleflight presets compiled into [`RequestCoalesceConfig`](crate::RequestCoalesceConfig).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum RequestCoalescePreset {
    /// Origin shield for CDN/edge workloads (`GET`/`HEAD`, `Vary: accept-encoding`, 128 waiters, 50 ms micro-TTL share window).
    #[default]
    CdnOriginShield,
    /// Read-heavy API protection (`GET`/`HEAD`, `Vary: accept, accept-encoding`, 64 waiters, 3000 ms timeout, `SuccessOnly`).
    ApiReadHeavy,
    /// Strict bounded singleflight rejecting waiter overflow with frozen `503 Service Unavailable` + `Retry-After`.
    StrictSingleflight,
    /// Burst-absorption micro-cache window (`250` ms share window, 256 waiters) for ultra-hot read keys.
    MicroCacheBurst,
    /// Non-blocking audit mode evaluating eligibility and recording telemetry without holding followers or rejecting.
    MonitorAudit,
}

/// Per-request coalescing decision recorded on [`RequestCoalesceSummary`](crate::RequestCoalesceSummary).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum RequestCoalesceDecision {
    /// Passed through because coalescing is disabled.
    #[default]
    BypassDisabled,
    /// Passed through because the request was manually bypassed via [`RequestCoalescePlugin::bypass_request`](crate::RequestCoalescePlugin::bypass_request).
    BypassManual,
    /// Passed through because the HTTP method is not enabled in `allowed_methods_mask`.
    BypassMethod,
    /// Passed through because the request path matched `excluded_paths` or `excluded_prefixes`.
    BypassExcludedPath,
    /// Passed through because `Authorization` or `Cookie` header was present.
    BypassAuthOrCookie,
    /// Passed through because `Cache-Control` contained `no-cache` or `no-store`.
    BypassCacheControl,
    /// Passed through because active in-flight keys reached `max_inflight_keys`.
    BypassInflightCap,
    /// Excess waiter bypassed to execute independently under `OverflowPolicy::Bypass`.
    BypassWaiterOverflow,
    /// Eligible request observed in `monitor_only` dry-run mode without coalescing.
    MonitorObserved,
    /// Request acquired the singleflight slot as leader and executed the downstream handler.
    Leader,
    /// Request attached to an active leader and received its shared response.
    Follower,
    /// Request was answered directly from the leader's recent micro-TTL share window.
    SharedWindowHit,
    /// Follower timed out waiting for the leader and fell through to execute independently.
    FollowerTimeout,
    /// Excess waiter was rejected with a frozen overflow wire frame under `OverflowPolicy::Reject`.
    RejectedOverflow,
}

/// Internal broadcast outcome published by a leader when completing or dropping its singleflight slot.
#[derive(Clone)]
pub(crate) enum SharedResponseOutcome {
    /// Leader produced a shareable response snapshot.
    Shared(Arc<CoalescedResponse>),
    /// Leader aborted, panicked, exceeded `max_body_bytes`, or returned an ineligible status; followers execute independently.
    BypassLeader,
}

/// Internal request-phase transition bridging synchronous evaluation to async follower waiting or overflow rejection.
pub(crate) enum RequestIngressAction {
    /// Request completed ingress synchronously (leader acquired, monitor-only, or bypass).
    SyncContinue,
    /// Request matched an active micro-TTL shared response that must be sent asynchronously.
    ServeSharedWindow(Arc<CoalescedResponse>, u64),
    /// Request must await an active in-flight leader entry asynchronously.
    AwaitLeader(Arc<InflightEntry>, u64),
    /// Request exceeded per-key waiters under `OverflowPolicy::Reject` and must emit a frozen wire frame.
    RejectOverflow(u64),
}
