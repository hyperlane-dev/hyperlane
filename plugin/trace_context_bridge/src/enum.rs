use super::*;

/// Supported distributed tracing wire propagation formats.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum TraceFormat {
    /// W3C Trace Context (`traceparent` and `tracestate`).
    W3c,
    /// Zipkin B3 single-header (`b3`).
    B3Single,
    /// Zipkin B3 multi-header (`X-B3-TraceId`, `X-B3-SpanId`, `X-B3-Sampled`, `X-B3-Flags`).
    B3Multi,
    /// AWS X-Ray (`X-Amzn-Trace-Id`).
    AwsXRay,
    /// GCP Cloud Trace (`X-Cloud-Trace-Context`).
    GcpCloudTrace,
    /// Datadog (`x-datadog-trace-id`, `x-datadog-parent-id`, `x-datadog-sampling-priority`).
    Datadog,
}

/// Origin of the active trace context resolved for a request.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum TraceOrigin {
    /// Extracted from an inbound wire header in the given format.
    Extracted(TraceFormat),
    /// Freshly minted 128-bit trace ID and 64-bit span ID on root ingress.
    Generated,
    /// No valid inbound trace context was present and root generation was disabled.
    None,
}

/// Configuration and lifecycle errors returned by [`TraceContextBridgeEngine`](crate::TraceContextBridgeEngine) and [`TraceContextBridgePlugin`](crate::TraceContextBridgePlugin).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TraceContextBridgeError {
    /// `sample_rate_bps` exceeded `10_000`.
    InvalidSampleRate(u16),
    /// `precedence` contained zero formats.
    EmptyPrecedence,
    /// An excluded exact path or prefix did not begin with `/`.
    InvalidPath(String),
    /// A configured response header name was empty or contained invalid token bytes.
    InvalidHeaderName(String),
    /// A configured `tracestate` vendor entry had invalid key or value characters.
    InvalidTracestateEntry,
    /// `max_tracestate_members` or `max_tracestate_bytes` was zero.
    InvalidTracestateLimits,
    /// [`TraceContextBridgePlugin::init`](crate::TraceContextBridgePlugin::init) was called more than once.
    AlreadyInitialized,
}

/// Outcome of inspecting one inbound tracing header format.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FormatParseResult {
    /// Header was not present on the request.
    Absent,
    /// Header was present and parsed into a valid non-zero trace context.
    Parsed(ParsedWireTrace),
    /// Header was present but syntactically malformed or contained an all-zero ID.
    Malformed,
}
