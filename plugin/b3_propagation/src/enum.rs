/// Outbound Zipkin B3 wire header format emitted by [`B3PropagationResponseHook`](crate::B3PropagationResponseHook).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum B3HeaderFormat {
    /// Emits only the compact Zipkin B3 single header (`b3`).
    #[default]
    Single,
    /// Emits only the traditional multi-header B3 fields (`X-B3-TraceId`, `X-B3-SpanId`, optional `X-B3-ParentSpanId`, `X-B3-Sampled`, `X-B3-Flags`).
    Multi,
    /// Emits both the single `b3` header and the multi-header `X-B3-*` fields for heterogeneous meshes.
    Both,
}

/// Zipkin B3 trace sampling state.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum B3SampleState {
    /// Sampling decision deferred to downstream sampler (omitted in `b3` single header).
    #[default]
    Defer,
    /// Trace explicitly denied sampling (`0`).
    Deny,
    /// Trace explicitly accepted for sampling (`1`).
    Accept,
    /// Trace forced into debug sampling mode (`d` in single header / `X-B3-Flags: 1` in multi-header).
    Debug,
}

/// Policy controlling how malformed incoming B3 headers are handled.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum B3InvalidPolicy {
    /// Ignores malformed B3 headers and originates a fresh trace context (or bridges W3C `traceparent` when enabled).
    #[default]
    FallbackNew,
    /// Rejects malformed B3 headers with a frozen `400 Bad Request` response (`Status::Reject`).
    Enforce,
}

/// Provenance indicating how the active [`B3Context`](crate::B3Context) was established.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum B3Origin {
    /// Newly generated trace and span identifiers originated locally.
    #[default]
    Generated,
    /// Extracted from the incoming Zipkin B3 single header (`b3`).
    SingleHeader,
    /// Extracted from incoming Zipkin B3 multi-headers (`X-B3-*`).
    MultiHeader,
    /// Bridged from an incoming W3C Trace Context `traceparent` header.
    W3cBridge,
}

/// Configuration validation and initialization errors for `hyperlane-plugin-b3-propagation`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum B3PropagationError {
    /// Configured `sampling_bps` exceeded [`B3_MAX_SAMPLING_BPS`](crate::B3_MAX_SAMPLING_BPS) (`10_000`).
    InvalidSamplingBps(u16),
    /// Configured exempt path or prefix did not start with `/` or contained control characters.
    InvalidPath(String),
    /// [`B3PropagationPlugin::init`](crate::B3PropagationPlugin::init) was invoked more than once.
    AlreadyInitialized,
}
