use super::*;

/// Internal decoded wire trace tuple returned by protocol parsers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ParsedWireTrace {
    /// Non-zero 128-bit trace identifier.
    pub(crate) trace_id: TraceId,
    /// Non-zero 64-bit span/parent identifier (`0` only when AWS X-Ray omits `Parent=`).
    pub(crate) span_id: SpanId,
    /// Optional upstream sampling decision (`None` triggers deterministic `XxHash3_64` head sampling).
    pub(crate) sampled: Option<bool>,
    /// Preserved W3C trace-flags byte (`0` when not originating from W3C).
    pub(crate) flags: u8,
}

/// Declarative configuration compiled into an immutable [`TraceContextBridgeEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct TraceContextBridgeConfig {
    /// Ordered inbound extraction precedence (first valid format wins).
    pub(crate) precedence: Vec<TraceFormat>,
    /// Bitmask of outbound `FORMAT_MASK_*` wire formats to inject onto downstream requests.
    #[get(type(copy))]
    pub(crate) emit_formats_mask: u8,
    /// Deterministic `XxHash3_64` head-based sampling probability in basis points (`0..=10_000`) when no upstream decision exists.
    #[get(type(copy))]
    pub(crate) sample_rate_bps: u16,
    /// Whether to generate a fresh 128-bit trace ID and 64-bit span ID when no valid inbound context exists.
    #[get(type(copy))]
    pub(crate) generate_root_if_missing: bool,
    /// Whether to mint a fresh child 64-bit `span_id` on ingress while recording the inbound span in `parent_span_id`.
    #[get(type(copy))]
    pub(crate) advance_span_id: bool,
    /// Optional `(vendor_key, vendor_value)` entry prepended/updated in W3C `tracestate`.
    #[get(type(clone))]
    pub(crate) tracestate_vendor_entry: Option<(String, String)>,
    /// Maximum list members retained when clamping `tracestate` (default `32`).
    #[get(type(copy))]
    pub(crate) max_tracestate_members: usize,
    /// Maximum total bytes retained when clamping `tracestate` (default `512`).
    #[get(type(copy))]
    pub(crate) max_tracestate_bytes: usize,
    /// Whether to echo the canonical W3C `traceparent` header on HTTP responses.
    #[get(type(copy))]
    pub(crate) echo_traceparent: bool,
    /// Optional lowercase response header name echoing the 32-hex `trace_id` (for example `Some("x-trace-id")`).
    #[get(type(clone))]
    pub(crate) echo_trace_id_header: Option<String>,
    /// Whether to echo `x-trace-bridge-source` diagnostic header on HTTP responses.
    #[get(type(copy))]
    pub(crate) echo_source_header: bool,
    /// When `true`, parses, samples, attaches summary, and updates telemetry without mutating request or response headers.
    #[get(type(copy))]
    pub(crate) monitor_only: bool,
    /// Exact paths bypassed from tracing translation.
    pub(crate) excluded_paths: Vec<String>,
    /// Segment-bounded path prefixes bypassed from tracing translation.
    pub(crate) excluded_prefixes: Vec<String>,
}

/// Resolved distributed trace context attached to [`Context`] under [`ATTR_TRACE_CONTEXT_BRIDGE`].
#[derive(Clone, Debug, Eq, Getter, PartialEq)]
pub struct TraceContextSummary {
    /// Active 128-bit trace identifier (`0` only when [`TraceOrigin::None`]).
    #[get(type(copy))]
    pub(crate) trace_id: TraceId,
    /// Active 64-bit span identifier (`0` only when [`TraceOrigin::None`]).
    #[get(type(copy))]
    pub(crate) span_id: SpanId,
    /// Upstream parent span identifier when extracted from an inbound header.
    #[get(type(copy))]
    pub(crate) parent_span_id: Option<SpanId>,
    /// Resolved sampling decision (`true` = sampled in).
    #[get(type(copy))]
    pub(crate) sampled: bool,
    /// Resolved W3C `trace-flags` byte (bit 0 synchronized with `sampled`).
    #[get(type(copy))]
    pub(crate) trace_flags: u8,
    /// Origin of this trace context (`Extracted`, `Generated`, or `None`).
    #[get(type(copy))]
    pub(crate) origin: TraceOrigin,
    /// Count of present inbound tracing headers rejected as malformed or all-zero during extraction.
    #[get(type(copy))]
    pub(crate) malformed_count: u8,
    /// Pre-formatted canonical W3C `traceparent` string (`55` bytes, empty when [`TraceOrigin::None`]).
    pub(crate) traceparent: String,
    /// Pre-formatted 32-character lowercase hex `trace_id` (empty when [`TraceOrigin::None`]).
    pub(crate) trace_id_hex: String,
    /// Merged and clamped W3C `tracestate` string, if present.
    #[get(type(clone))]
    pub(crate) tracestate: Option<String>,
}

/// Point-in-time aggregated telemetry snapshot reported by [`TraceContextBridgeEngine::metrics`] and [`TraceContextBridgePlugin::metrics`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct TraceContextBridgeMetricsSnapshot {
    /// Total requests processed by the request middleware (excluding bypassed paths).
    #[get(type(copy))]
    pub(crate) requests_total: u64,
    /// Total requests bypassed via excluded exact paths or prefixes.
    #[get(type(copy))]
    pub(crate) bypassed: u64,
    /// Total requests whose context was extracted from W3C `traceparent`.
    #[get(type(copy))]
    pub(crate) extracted_w3c: u64,
    /// Total requests whose context was extracted from Zipkin B3 single header (`b3`).
    #[get(type(copy))]
    pub(crate) extracted_b3_single: u64,
    /// Total requests whose context was extracted from Zipkin B3 multi-headers (`X-B3-*`).
    #[get(type(copy))]
    pub(crate) extracted_b3_multi: u64,
    /// Total requests whose context was extracted from AWS X-Ray (`X-Amzn-Trace-Id`).
    #[get(type(copy))]
    pub(crate) extracted_aws_xray: u64,
    /// Total requests whose context was extracted from GCP (`X-Cloud-Trace-Context`).
    #[get(type(copy))]
    pub(crate) extracted_gcp: u64,
    /// Total requests whose context was extracted from Datadog (`x-datadog-*`).
    #[get(type(copy))]
    pub(crate) extracted_datadog: u64,
    /// Total root traces freshly generated on ingress.
    #[get(type(copy))]
    pub(crate) generated_root: u64,
    /// Total malformed or all-zero tracing headers encountered during extraction.
    #[get(type(copy))]
    pub(crate) malformed_headers: u64,
    /// Total resolved traces marked sampled-in.
    #[get(type(copy))]
    pub(crate) sampled_in: u64,
    /// Total resolved traces marked sampled-out.
    #[get(type(copy))]
    pub(crate) sampled_out: u64,
    /// Total HTTP responses stamped with echo headers.
    #[get(type(copy))]
    pub(crate) response_echoed: u64,
}

/// Cache-line-aligned atomic telemetry stripe preventing cross-core false sharing.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct TraceBridgeTelemetryStripe {
    /// Total processed requests.
    pub(crate) requests_total: AtomicU64,
    /// Total excluded/bypassed requests.
    pub(crate) bypassed: AtomicU64,
    /// Extracted W3C count.
    pub(crate) extracted_w3c: AtomicU64,
    /// Extracted B3 single-header count.
    pub(crate) extracted_b3_single: AtomicU64,
    /// Extracted B3 multi-header count.
    pub(crate) extracted_b3_multi: AtomicU64,
    /// Extracted AWS X-Ray count.
    pub(crate) extracted_aws_xray: AtomicU64,
    /// Extracted GCP Cloud Trace count.
    pub(crate) extracted_gcp: AtomicU64,
    /// Extracted Datadog count.
    pub(crate) extracted_datadog: AtomicU64,
    /// Generated root trace count.
    pub(crate) generated_root: AtomicU64,
    /// Malformed/all-zero header count.
    pub(crate) malformed_headers: AtomicU64,
    /// Sampled-in count.
    pub(crate) sampled_in: AtomicU64,
    /// Sampled-out count.
    pub(crate) sampled_out: AtomicU64,
    /// Response echo count.
    pub(crate) response_echoed: AtomicU64,
}

/// Compiled immutable state shared across worker threads via [`Arc`].
pub(crate) struct TraceContextBridgeInner {
    /// Retained source configuration.
    pub(crate) config: TraceContextBridgeConfig,
    /// Deduplicated inbound format precedence array.
    pub(crate) precedence: Box<[TraceFormat]>,
    /// Outbound emission bitmask (`FORMAT_MASK_*`).
    pub(crate) emit_formats_mask: u8,
    /// Deterministic head-sampling basis points (`0..=10_000`).
    pub(crate) sample_rate_bps: u16,
    /// Whether root traces are generated when inbound context is missing.
    pub(crate) generate_root_if_missing: bool,
    /// Whether a fresh child span ID is minted on every ingress.
    pub(crate) advance_span_id: bool,
    /// Optional validated `(key, "key=value")` tracestate vendor pair.
    pub(crate) vendor_entry: Option<(Box<str>, Box<str>)>,
    /// Maximum `tracestate` list members.
    pub(crate) max_tracestate_members: usize,
    /// Maximum `tracestate` byte length.
    pub(crate) max_tracestate_bytes: usize,
    /// Echo canonical `traceparent` on response.
    pub(crate) echo_traceparent: bool,
    /// Optional lowercased response `trace_id` header name.
    pub(crate) echo_trace_id_header: Option<Box<str>>,
    /// Echo `x-trace-bridge-source` on response.
    pub(crate) echo_source_header: bool,
    /// Fast flag skipping response hook work when no response echo header is enabled or `monitor_only` is active.
    pub(crate) has_response_echo: bool,
    /// Monitor-only flag suppressing header mutation.
    pub(crate) monitor_only: bool,
    /// Fast flag skipping path exclusion logic when no excluded paths or prefixes exist.
    pub(crate) has_exclusions: bool,
    /// Small linear exact excluded paths (`<= EXACT_SET_THRESHOLD`).
    pub(crate) excluded_small: Box<[Box<str>]>,
    /// Large exact excluded path hash set (`> EXACT_SET_THRESHOLD`).
    pub(crate) excluded_set: Option<HashSetXxHash3_64<String>>,
    /// 64-bit length prefilter bitmask over exact excluded paths (`1..=63`).
    pub(crate) excluded_exact_len_mask: u64,
    /// 256-bit byte-1 prefilter mask over non-root exact excluded paths.
    pub(crate) excluded_exact_mask: [u64; 4],
    /// Whether root `"/"` is in exact excluded paths.
    pub(crate) excluded_exact_has_root: bool,
    /// Minimum exact excluded path length.
    pub(crate) excluded_exact_min_len: usize,
    /// Maximum exact excluded path length.
    pub(crate) excluded_exact_max_len: usize,
    /// Normalized segment-bounded excluded path prefixes.
    pub(crate) excluded_prefixes: Box<[Box<str>]>,
    /// 256-bit byte-1 prefilter mask over non-root excluded prefixes.
    pub(crate) excluded_prefix_mask: [u64; 4],
    /// Whether root `"/"` is in excluded prefixes.
    pub(crate) excluded_prefix_has_root: bool,
    /// Minimum excluded prefix length.
    pub(crate) excluded_prefix_min_len: usize,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry: Box<[TraceBridgeTelemetryStripe; TELEMETRY_STRIPES]>,
}

/// Thread-safe cloneable handle to a compiled multi-vendor trace context translator engine.
#[derive(Clone)]
pub struct TraceContextBridgeEngine {
    /// Shared compiled engine state.
    pub(crate) inner: Arc<TraceContextBridgeInner>,
}

/// Process-wide lifecycle controller for [`TraceContextBridgeRequestHook`] and [`TraceContextBridgeResponseHook`].
pub struct TraceContextBridgePlugin;

/// Opt-in request middleware [`ServerHook`] registered at reserved priority `-178`.
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-178)]
pub struct TraceContextBridgeRequestHook;

/// Opt-in response middleware [`ServerHook`] registered at reserved priority `-86`.
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-86)]
pub struct TraceContextBridgeResponseHook;
