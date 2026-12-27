/// Validation and lifecycle errors returned by [`SseBackpressureEngine`](crate::SseBackpressureEngine) and [`SseBackpressurePlugin`](crate::SseBackpressurePlugin).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SseBackpressureError {
    /// Configured `max_global_streams` was zero.
    InvalidGlobalCap,
    /// Configured `max_streams_per_key` was zero or exceeded `max_global_streams`.
    InvalidPerKeyCap,
    /// Configured `queue_capacity` was zero.
    InvalidQueueCapacity,
    /// Configured `high_watermark_pct` or `low_watermark_pct` was out of range or inverted.
    InvalidWatermarks,
    /// Configured include or exclude path rule was empty, lacked a leading `/`, or contained unsafe bytes.
    InvalidPathRule(String),
    /// Configured trusted proxy CIDR failed IPv4/IPv6 CIDR parsing.
    InvalidProxyCidr(String),
    /// Configured tenant or topic header name was empty or contained non-token bytes.
    InvalidHeaderName(String),
    /// Configured rejection `Content-Type` or heartbeat comment contained forbidden control bytes.
    InvalidHeaderValue(String),
    /// [`SseBackpressurePlugin::init`](crate::SseBackpressurePlugin::init) was called more than once.
    AlreadyInitialized,
}

/// Partitioning strategy used to key the 64-shard SSE stream admission table via `XxHash3_64`.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum SsePartitionKey {
    /// Partition by direct or trusted-proxy peeled client IP address.
    #[default]
    ClientIp,
    /// Partition by configured tenant isolation header (falling back to client IP when absent).
    TenantHeader,
    /// Partition by normalized request stream topic path.
    TopicPath,
    /// Partition by composite `(client IP, topic path)` key.
    ClientAndTopic,
    /// Partition by composite `(tenant header, topic path)` key.
    TenantAndTopic,
}

/// Overflow policy applied by [`SseBackpressureQueue`](crate::SseBackpressureQueue) when a slow consumer reaches capacity.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum BackpressurePolicy {
    /// Evict the oldest queued event to admit the newest event.
    #[default]
    DropOldest,
    /// Discard the incoming event while keeping existing queued events intact.
    DropNewest,
    /// Replace the latest queued event matching the same coalesce key (or tail slot) with the newest payload.
    CoalesceLatest,
    /// Terminate the slow consumer stream immediately instead of buffering unbounded lag.
    DisconnectSlow,
}

/// Queue watermark hysteresis state tracked by [`SseBackpressureQueue`](crate::SseBackpressureQueue).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum WatermarkState {
    /// Queue depth is healthy (below high watermark or recovered to low watermark).
    #[default]
    Normal,
    /// Queue depth reached or exceeded `high_watermark_pct` and has not yet drained to `low_watermark_pct`.
    High,
}

/// Result returned when pushing an event into [`SseBackpressureQueue`](crate::SseBackpressureQueue).
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum EnqueueOutcome {
    /// Event enqueued cleanly without overflow.
    Enqueued,
    /// Queue was full; oldest queued event was evicted to admit the new event.
    DroppedOldest,
    /// Queue was full; incoming event was dropped.
    DroppedNewest,
    /// Queue was full; latest event was coalesced in place.
    CoalescedLatest,
    /// Consumer fell behind under `DisconnectSlow` (or exceeded max consecutive drops) and should disconnect.
    DisconnectSlow,
}

/// Classification of an incoming `Last-Event-ID` header during SSE admission.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum ResumeDecision {
    /// No `Last-Event-ID` header was supplied; stream starts fresh.
    #[default]
    Fresh,
    /// Valid `Last-Event-ID` accepted within configured replay window.
    Resumed,
    /// Numeric `Last-Event-ID` gap exceeded `max_replay_window` and was clamped to the oldest permitted cursor.
    Clamped,
    /// `Last-Event-ID` exceeded byte cap or contained forbidden control/CRLF bytes.
    Invalid,
}

/// Final admission decision recorded on [`SseBackpressureSummary`](crate::SseBackpressureSummary).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum SseAdmissionDecision {
    /// Passed through because the plugin is disabled.
    #[default]
    BypassDisabled,
    /// Passed through because the request did not negotiate `Accept: text/event-stream` (and path did not force SSE).
    BypassNonSse,
    /// Passed through because path include/exclude rules excluded this request.
    BypassPath,
    /// Stream admitted within both global and per-key caps.
    Admitted,
    /// Evaluated in `monitor_only` dry-run mode without rejecting traffic.
    MonitorObserved,
    /// Rejected (`429`) because per-key concurrent SSE streams reached `max_streams_per_key`.
    RejectedPerKeyCap,
    /// Rejected (`503`) because global concurrent SSE streams reached `max_global_streams`.
    RejectedGlobalCap,
    /// Rejected (`400`) because `Last-Event-ID` failed strict validation.
    RejectedInvalidResume,
}

/// Five enterprise SSE backpressure presets compiled into [`SseBackpressureConfig`](crate::SseBackpressureConfig).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum SseBackpressurePreset {
    /// General real-time feeds (`ClientIp`, `DropOldest`, 16/client, 10k global, 256 queue).
    #[default]
    RealtimeFeed,
    /// LLM / AI token streaming (`ClientAndTopic`, `DisconnectSlow`, 4/client, 4k global, 512 queue, 10s heartbeat).
    AiTokenStream,
    /// Multi-tenant SaaS SSE (`TenantAndTopic`, `DropOldest`, 64/tenant, 20k global, trusted-proxy XFF).
    MultiTenantSse,
    /// High-fanout edge telemetry/quotes (`ClientIp`, `CoalesceLatest`, 32/client, 100k global, 128 queue).
    HighFanoutEdge,
    /// Non-blocking audit mode evaluating caps, resume headers, and telemetry without rejecting traffic.
    MonitorAudit,
}

/// Internal rejection kind staged from `try_handle_sync` to async `handle` without re-evaluating.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) enum PendingRejectionKind {
    /// No pending rejection.
    #[default]
    None,
    /// Per-key concurrent stream cap exceeded (`429 Too Many Requests`).
    PerKeyCap,
    /// Global concurrent stream cap exceeded (`503 Service Unavailable`).
    GlobalCap,
    /// Invalid `Last-Event-ID` header under strict validation (`400 Bad Request`).
    InvalidResume,
}
