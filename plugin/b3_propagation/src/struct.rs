use super::*;

/// Active Zipkin B3 distributed trace context stored in [`Context`] under [`ATTR_B3_CONTEXT`].
#[derive(Clone, Data, Debug, Eq, Hash, PartialEq)]
pub struct B3Context {
    /// Lowercase hexadecimal trace identifier (16 chars for 64-bit, 32 chars for 128-bit).
    pub(crate) trace_id: String,
    /// Lowercase hexadecimal 64-bit span identifier (16 chars).
    pub(crate) span_id: String,
    /// Optional lowercase hexadecimal 64-bit parent span identifier (16 chars).
    pub(crate) parent_span_id: Option<String>,
    /// Effective Zipkin B3 sampling decision (`Defer`, `Deny`, `Accept`, or `Debug`).
    #[get(type(copy))]
    pub(crate) sample_state: B3SampleState,
    /// Source that established this trace context.
    #[get(type(copy))]
    pub(crate) origin: B3Origin,
}

/// Top-level Zipkin B3 propagation configuration compiled into an immutable [`B3PropagationEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct B3PropagationConfig {
    /// Outbound wire header format (`Single`, `Multi`, or `Both`).
    #[get(type(copy))]
    pub(crate) emit_format: B3HeaderFormat,
    /// Emits B3 propagation headers on HTTP responses when `true`.
    #[get(type(copy))]
    pub(crate) emit_response_headers: bool,
    /// Left-pads incoming 64-bit B3 trace IDs with 16 `'0'` characters to 128-bit when `true`.
    #[get(type(copy))]
    pub(crate) pad_64bit_to_128bit: bool,
    /// Generates 128-bit (32-char) trace IDs when originating new traces (`false` generates 64-bit).
    #[get(type(copy))]
    pub(crate) generate_128bit_trace_id: bool,
    /// Policy applied when incoming B3 headers are syntactically malformed (`FallbackNew` or `Enforce`).
    #[get(type(copy))]
    pub(crate) invalid_policy: B3InvalidPolicy,
    /// Sampling rate in basis points (`0..=10_000`) applied when sampling state is deferred or newly generated.
    #[get(type(copy))]
    pub(crate) sampling_bps: u16,
    /// Uses deterministic trace-ID hashing for sampling decisions when `true`; otherwise uses thread-local `SplitMix64`.
    #[get(type(copy))]
    pub(crate) deterministic_sampling: bool,
    /// Preserves incoming `X-B3-Flags: 1` / `b3: d` debug sampling state when `true`; downgrades to `Accept` when `false`.
    #[get(type(copy))]
    pub(crate) honor_debug_flag: bool,
    /// Enables bidirectional W3C `traceparent` <-> B3 bridging when `true`.
    #[get(type(copy))]
    pub(crate) w3c_traceparent_bridge: bool,
    /// Mints a fresh child `span_id` (moving incoming `span_id` to `parent_span_id`) for inbound B3 contexts when `true`.
    #[get(type(copy))]
    pub(crate) create_child_span: bool,
    /// Exact normalized request paths exempted from B3 extraction and emission.
    pub(crate) exempt_paths: Vec<String>,
    /// Segment-bounded request path prefixes exempted from B3 extraction and emission.
    pub(crate) exempt_prefixes: Vec<String>,
    /// Plain-text response body returned for `400 Bad Request` rejections under [`B3InvalidPolicy::Enforce`].
    pub(crate) reject_body: String,
}

/// Point-in-time aggregated telemetry snapshot across all 32 cache-line-aligned atomic stripes.
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct B3PropagationMetricsSnapshot {
    /// Total non-exempt requests processed by [`B3PropagationEngine::apply_request`].
    #[get(type(copy))]
    pub(crate) total_requests: u64,
    /// Total requests parsed from the compact `b3` single header.
    #[get(type(copy))]
    pub(crate) single_header_parsed: u64,
    /// Total requests parsed from multi-header `X-B3-*` headers.
    #[get(type(copy))]
    pub(crate) multi_header_parsed: u64,
    /// Total requests bridged inbound from a W3C `traceparent` header.
    #[get(type(copy))]
    pub(crate) w3c_bridged_in: u64,
    /// Total requests/responses where a W3C `traceparent` header was emitted outbound.
    #[get(type(copy))]
    pub(crate) w3c_bridged_out: u64,
    /// Total requests where fresh trace/span identifiers were originated locally.
    #[get(type(copy))]
    pub(crate) generated_traces: u64,
    /// Total requests carrying malformed B3 headers.
    #[get(type(copy))]
    pub(crate) invalid_headers: u64,
    /// Total requests rejected with `400 Bad Request` under [`B3InvalidPolicy::Enforce`].
    #[get(type(copy))]
    pub(crate) rejected_requests: u64,
    /// Total resolved trace contexts whose final sampling state was [`B3SampleState::Accept`].
    #[get(type(copy))]
    pub(crate) sampled_accepted: u64,
    /// Total resolved trace contexts whose final sampling state was [`B3SampleState::Deny`].
    #[get(type(copy))]
    pub(crate) sampled_denied: u64,
    /// Total resolved trace contexts whose final sampling state was [`B3SampleState::Debug`].
    #[get(type(copy))]
    pub(crate) debug_flagged: u64,
    /// Total responses on which B3 propagation headers were emitted.
    #[get(type(copy))]
    pub(crate) response_headers_emitted: u64,
}

/// Cache-line-aligned atomic telemetry stripe eliminating cross-core false sharing.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct B3TelemetryStripe {
    /// Total non-exempt requests processed.
    pub(crate) total_requests: AtomicU64,
    /// Valid single-header `b3` requests parsed.
    pub(crate) single_header_parsed: AtomicU64,
    /// Valid multi-header `X-B3-*` requests parsed.
    pub(crate) multi_header_parsed: AtomicU64,
    /// Inbound W3C `traceparent` bridges.
    pub(crate) w3c_bridged_in: AtomicU64,
    /// Outbound W3C `traceparent` bridges.
    pub(crate) w3c_bridged_out: AtomicU64,
    /// Locally generated trace contexts.
    pub(crate) generated_traces: AtomicU64,
    /// Malformed incoming B3 headers detected.
    pub(crate) invalid_headers: AtomicU64,
    /// Enforce-mode `400 Bad Request` rejections.
    pub(crate) rejected_requests: AtomicU64,
    /// Contexts resolved as `Accept`.
    pub(crate) sampled_accepted: AtomicU64,
    /// Contexts resolved as `Deny`.
    pub(crate) sampled_denied: AtomicU64,
    /// Contexts resolved as `Debug`.
    pub(crate) debug_flagged: AtomicU64,
    /// Responses emitting B3 headers.
    pub(crate) response_headers_emitted: AtomicU64,
}

/// Zero-allocation extracted incoming B3 and W3C request header references.
pub(crate) struct ExtractedB3Headers<'a> {
    /// Incoming `b3` single header value, if present.
    pub(crate) single: Option<&'a str>,
    /// Incoming `x-b3-traceid` header value, if present.
    pub(crate) trace_id: Option<&'a str>,
    /// Incoming `x-b3-spanid` header value, if present.
    pub(crate) span_id: Option<&'a str>,
    /// Incoming `x-b3-parentspanid` header value, if present.
    pub(crate) parent_span_id: Option<&'a str>,
    /// Incoming `x-b3-sampled` header value, if present.
    pub(crate) sampled: Option<&'a str>,
    /// Incoming `x-b3-flags` header value, if present.
    pub(crate) flags: Option<&'a str>,
    /// Incoming W3C `traceparent` header value, if present.
    pub(crate) traceparent: Option<&'a str>,
}

/// Stack-allocated parsed B3 single/multi/W3C fields before storing in `Context`.
pub(crate) struct ParsedB3Fields {
    /// ASCII lowercase hex trace ID bytes (first `trace_len` bytes initialized: 16 or 32).
    pub(crate) trace_buf: [u8; 32],
    /// Effective trace ID byte length (`16` or `32`).
    pub(crate) trace_len: usize,
    /// ASCII lowercase hex 64-bit span ID bytes (`16` bytes).
    pub(crate) span_buf: [u8; 16],
    /// Optional ASCII lowercase hex 64-bit parent span ID bytes (`16` bytes).
    pub(crate) parent_buf: Option<[u8; 16]>,
    /// Resolved sampling state.
    pub(crate) sample_state: B3SampleState,
    /// Provenance of the parsed trace context.
    pub(crate) origin: B3Origin,
}

/// Shared immutable compiled state backing [`B3PropagationEngine`].
pub(crate) struct B3PropagationEngineInner {
    /// Outbound wire header format.
    pub(crate) emit_format: B3HeaderFormat,
    /// Whether B3 headers are emitted on HTTP responses.
    pub(crate) emit_response_headers: bool,
    /// Whether 64-bit trace IDs are zero-padded to 128-bit.
    pub(crate) pad_64bit_to_128bit: bool,
    /// Whether newly generated trace IDs are 128-bit (`true`) or 64-bit (`false`).
    pub(crate) generate_128bit_trace_id: bool,
    /// Policy for malformed incoming B3 headers.
    pub(crate) invalid_policy: B3InvalidPolicy,
    /// Sampling probability in basis points (`0..=10_000`).
    pub(crate) sampling_bps: u16,
    /// Deterministic trace-ID hashing sampler flag.
    pub(crate) deterministic_sampling: bool,
    /// Whether `Debug` flag is honored (`true`) or downgraded to `Accept` (`false`).
    pub(crate) honor_debug_flag: bool,
    /// Bidirectional W3C `traceparent` interop bridge flag.
    pub(crate) w3c_traceparent_bridge: bool,
    /// Whether inbound spans spawn a child span automatically.
    pub(crate) create_child_span: bool,
    /// Small linear list of normalized exact exempt paths (`<= 4` entries).
    pub(crate) exempt_small: Box<[String]>,
    /// `XxHash3_64` hash set of normalized exact exempt paths (`> 4` entries).
    pub(crate) exempt_set: Option<HashSetXxHash3_64<String>>,
    /// 64-bit length bitmask over exact exempt paths (`len < 64`).
    pub(crate) exempt_exact_len_mask: u64,
    /// 256-bit mixed prefilter mask for exact exempt paths.
    pub(crate) exempt_exact_mask: [u64; 4],
    /// Minimum normalized length across non-root exact exempt paths.
    pub(crate) exempt_exact_min_len: usize,
    /// Maximum normalized length across non-root exact exempt paths.
    pub(crate) exempt_exact_max_len: usize,
    /// Whether exact exempt paths contain `"/"`.
    pub(crate) exempt_exact_has_root: bool,
    /// Normalized segment-bounded exempt path prefixes.
    pub(crate) exempt_prefixes: Box<[String]>,
    /// 256-bit second-byte prefilter mask for `exempt_prefixes` (`prefix[1]` after leading `'/'`).
    pub(crate) exempt_prefix_mask: [u64; 4],
    /// Minimum normalized length across non-root `exempt_prefixes`.
    pub(crate) exempt_prefix_min_len: usize,
    /// Whether `exempt_prefixes` contains a root `"/"` exemption.
    pub(crate) exempt_prefix_has_root: bool,
    /// Fast flag skipping all exemption checks when no exempt paths or prefixes are configured.
    pub(crate) has_exemptions: bool,
    /// Plain-text rejection body for HTTP/2 and HTTP/3 fallback responses.
    pub(crate) reject_body: String,
    /// Frozen pre-serialized HTTP/1.1 `400 Bad Request` wire frame.
    pub(crate) reject_wire: Arc<[u8]>,
    /// Frozen pre-serialized HTTP/1.1 `400 Bad Request` `HEAD` wire frame.
    pub(crate) reject_head_wire: Arc<[u8]>,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry: Box<[B3TelemetryStripe; TELEMETRY_STRIPE_COUNT]>,
}

/// Thread-safe cloneable handle to a compiled zero-allocation Zipkin B3 propagation engine.
#[derive(Clone)]
pub struct B3PropagationEngine {
    /// Shared immutable compiled engine state.
    pub(crate) inner: Arc<B3PropagationEngineInner>,
}

/// Process-wide lifecycle controller and per-request [`Context`] facade for `hyperlane-plugin-b3-propagation`.
pub struct B3PropagationPlugin;

/// Opt-in request [`ServerHook`] automatically registered at priority `-131`.
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-131)]
pub struct B3PropagationRequestHook;

/// Opt-in response [`ServerHook`] automatically registered at priority `-35`.
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-35)]
pub struct B3PropagationResponseHook;
