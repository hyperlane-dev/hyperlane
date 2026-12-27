use super::*;

/// Per-route CBOR codec policy override matching an exact path or segment-bounded prefix.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct CborCodecRouteRule {
    /// Normalized path or segment-bounded prefix (e.g. `"/healthz"` or `"/api/iot"`).
    pub(crate) path: String,
    /// When `true`, matches `path` and any sub-path delimited by `/`; when `false`, matches exact path only.
    #[get(type(copy))]
    pub(crate) is_prefix: bool,
    /// Processing mode applied to matching requests.
    #[get(type(copy))]
    pub(crate) mode: CborCodecMode,
    /// Optional per-route override for `require_deterministic`.
    #[get(type(copy))]
    pub(crate) require_deterministic: Option<bool>,
    /// Optional per-route override for `max_body_bytes`.
    #[get(type(copy))]
    pub(crate) max_body_bytes: Option<usize>,
}

/// Declarative configuration compiled into an immutable [`CborCodecEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct CborCodecConfig {
    /// Global enable toggle; when `false`, both hooks act as zero-work pass-throughs.
    #[get(type(copy))]
    pub(crate) enabled: bool,
    /// Global processing mode (`BridgeJson` by default).
    #[get(type(copy))]
    pub(crate) mode: CborCodecMode,
    /// When `true`, enforces RFC 8949 §4.2 deterministic encoding (definite lengths, minimal integers).
    #[get(type(copy))]
    pub(crate) require_deterministic: bool,
    /// When `true`, rejects CBOR maps containing duplicate encoded keys.
    #[get(type(copy))]
    pub(crate) reject_duplicate_keys: bool,
    /// Maximum permitted container nesting depth (`1..=256`, default `32`).
    #[get(type(copy))]
    pub(crate) max_depth: usize,
    /// Maximum permitted total data items per payload (default `4096`).
    #[get(type(copy))]
    pub(crate) max_items: usize,
    /// Maximum permitted request/response payload byte size (default `1 MiB`).
    #[get(type(copy))]
    pub(crate) max_body_bytes: usize,
    /// Semantic CBOR tag policy (`AllowAll` by default).
    #[get(type(copy))]
    pub(crate) tag_policy: CborTagPolicy,
    /// Sorted/deduplicated tag numbers used by [`CborTagPolicy::AllowList`] or [`CborTagPolicy::DenyList`].
    pub(crate) tag_list: Vec<u64>,
    /// When `true`, accepts structured `+cbor` media types (e.g. `application/problem+cbor`).
    #[get(type(copy))]
    pub(crate) accept_structured_suffix: bool,
    /// When `true`, decodes inbound CBOR request bodies into JSON for downstream handlers in `BridgeJson` mode.
    #[get(type(copy))]
    pub(crate) decode_request_to_json: bool,
    /// When `true`, encodes outbound JSON response bodies into CBOR when `Accept` prefers CBOR.
    #[get(type(copy))]
    pub(crate) encode_response_to_cbor: bool,
    /// When `true`, rejects requests with `406 Not Acceptable` if `Accept` explicitly excludes supported formats.
    #[get(type(copy))]
    pub(crate) strict_accept: bool,
    /// When `true`, merges `Accept` into the response `Vary` header on negotiated routes.
    #[get(type(copy))]
    pub(crate) emit_vary_accept: bool,
    /// When `true`, stamps `X-Cbor-Codec` diagnostic headers on outgoing responses.
    #[get(type(copy))]
    pub(crate) emit_diagnostic_header: bool,
    /// When `true`, validates and records telemetry without blocking requests or mutating bodies.
    #[get(type(copy))]
    pub(crate) monitor_only: bool,
    /// Per-route overrides evaluated exact-first, then longest segment-bounded prefix.
    pub(crate) route_rules: Vec<CborCodecRouteRule>,
}

/// Structural metrics produced by validating a CBOR payload with [`CborCodecEngine::validate_cbor`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct CborValidationReport {
    /// Total bytes consumed from the CBOR payload.
    #[get(type(copy))]
    pub(crate) byte_len: usize,
    /// Total CBOR data items visited.
    #[get(type(copy))]
    pub(crate) item_count: usize,
    /// Maximum container nesting depth observed.
    #[get(type(copy))]
    pub(crate) max_depth_seen: usize,
    /// Total semantic tags (major type 6) encountered.
    #[get(type(copy))]
    pub(crate) tag_count: usize,
    /// `true` when the payload satisfies RFC 8949 §4.2 deterministic encoding rules.
    #[get(type(copy))]
    pub(crate) is_deterministic: bool,
}

/// Per-request CBOR codec summary stashed in [`Context`] under [`CBOR_CODEC_ATTR`].
#[derive(Clone, Data, Debug, Default, Eq, PartialEq)]
pub struct CborCodecSummary {
    /// Detailed request/response processing outcome.
    #[get(type(copy))]
    pub(crate) decision: CborCodecDecision,
    /// Canonical `X-Cbor-Codec` diagnostic label.
    pub(crate) status_label: String,
    /// Effective processing mode applied after route-rule lookup.
    #[get(type(copy))]
    pub(crate) applied_mode: CborCodecMode,
    /// Negotiated response format from the client's `Accept` header.
    #[get(type(copy))]
    pub(crate) negotiated_format: CborNegotiatedFormat,
    /// `true` when the incoming request carried a CBOR media type.
    #[get(type(copy))]
    pub(crate) request_was_cbor: bool,
    /// `true` when the inbound CBOR request body was transcoded into JSON.
    #[get(type(copy))]
    pub(crate) request_decoded_to_json: bool,
    /// `true` when the outbound JSON response body was transcoded into CBOR.
    #[get(type(copy))]
    pub(crate) response_encoded_to_cbor: bool,
    /// Number of CBOR items validated on the inbound request (`0` if not CBOR).
    #[get(type(copy))]
    pub(crate) validated_items: usize,
    /// Maximum CBOR nesting depth observed on the inbound request.
    #[get(type(copy))]
    pub(crate) validated_depth: usize,
    /// Violation kind when validation or negotiation failed, if any.
    #[get(type(copy))]
    pub(crate) violation: Option<CborViolationKind>,
    /// `true` when the request was actively rejected on the wire.
    #[get(type(copy))]
    pub(crate) blocked: bool,
    /// `true` when evaluated in `monitor_only` dry-run mode.
    #[get(type(copy))]
    pub(crate) monitor_only: bool,
    /// `true` when bypassed via disabled state, exempt route, or manual bypass.
    #[get(type(copy))]
    pub(crate) bypassed: bool,
    /// Effective per-route `require_deterministic` flag carried to response encoding.
    #[get(type(copy))]
    pub(crate) require_deterministic: bool,
    /// Effective per-route `max_body_bytes` cap carried to response encoding.
    #[get(type(copy))]
    pub(crate) effective_max_body_bytes: usize,
}

/// Point-in-time aggregated lock-free telemetry snapshot returned by [`CborCodecEngine::stats`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct CborCodecStats {
    /// Total requests evaluated by [`CborCodecEngine`].
    #[get(type(copy))]
    pub(crate) total_requests: u64,
    /// Total responses evaluated by [`CborCodecEngine`].
    #[get(type(copy))]
    pub(crate) total_responses: u64,
    /// Inbound CBOR requests validated successfully.
    #[get(type(copy))]
    pub(crate) validated_cbor_requests: u64,
    /// Inbound CBOR requests transcoded into JSON.
    #[get(type(copy))]
    pub(crate) decoded_cbor_to_json: u64,
    /// Outbound JSON responses transcoded into CBOR.
    #[get(type(copy))]
    pub(crate) encoded_json_to_cbor: u64,
    /// Requests passing through unchanged without CBOR body processing.
    #[get(type(copy))]
    pub(crate) passthrough_requests: u64,
    /// Requests bypassed because the engine is disabled.
    #[get(type(copy))]
    pub(crate) bypass_disabled: u64,
    /// Requests bypassed via an `Exempt` route rule.
    #[get(type(copy))]
    pub(crate) bypass_exempt_route: u64,
    /// Requests bypassed via [`CborCodecPlugin::bypass_request`].
    #[get(type(copy))]
    pub(crate) bypass_manual: u64,
    /// Requests rejected with `400 Bad Request` for invalid or non-canonical CBOR.
    #[get(type(copy))]
    pub(crate) rejected_bad_cbor: u64,
    /// Requests rejected with `413 Payload Too Large`.
    #[get(type(copy))]
    pub(crate) rejected_too_large: u64,
    /// Requests rejected with `415 Unsupported Media Type`.
    #[get(type(copy))]
    pub(crate) rejected_unsupported_media_type: u64,
    /// Requests rejected with `406 Not Acceptable`.
    #[get(type(copy))]
    pub(crate) rejected_not_acceptable: u64,
    /// Violations observed without blocking in `monitor_only` mode.
    #[get(type(copy))]
    pub(crate) monitor_only_violations: u64,
    /// Outbound responses skipped from CBOR encoding because transcoding failed or exceeded limits.
    #[get(type(copy))]
    pub(crate) response_encode_skipped: u64,
}

/// Thread-safe cloneable handle to a compiled [`CborCodecEngine`].
#[derive(Clone)]
pub struct CborCodecEngine {
    /// Shared immutable configuration, compiled route table, frozen wire frames, and striped telemetry.
    pub(crate) inner: Arc<CborCodecEngineInner>,
}

/// Process-wide lifecycle controller and per-request [`Context`] helper namespace for `hyperlane-plugin-cbor-codec`.
pub struct CborCodecPlugin;

/// Opt-in request middleware [`ServerHook`] registered at priority `-174`.
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-174)]
pub struct CborCodecRequestHook;

/// Opt-in response middleware [`ServerHook`] registered at priority `-82`.
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-82)]
pub struct CborCodecResponseHook;

/// Cache-line-aligned atomic telemetry stripe eliminating cross-core false sharing.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct CborCodecTelemetryStripe {
    /// Total evaluated requests.
    pub(crate) total_requests: AtomicU64,
    /// Total evaluated responses.
    pub(crate) total_responses: AtomicU64,
    /// Validated CBOR requests.
    pub(crate) validated_cbor_requests: AtomicU64,
    /// CBOR-to-JSON decoded requests.
    pub(crate) decoded_cbor_to_json: AtomicU64,
    /// JSON-to-CBOR encoded responses.
    pub(crate) encoded_json_to_cbor: AtomicU64,
    /// Passthrough requests.
    pub(crate) passthrough_requests: AtomicU64,
    /// Disabled bypasses.
    pub(crate) bypass_disabled: AtomicU64,
    /// Exempt-route bypasses.
    pub(crate) bypass_exempt_route: AtomicU64,
    /// Manual bypasses.
    pub(crate) bypass_manual: AtomicU64,
    /// `400` rejections.
    pub(crate) rejected_bad_cbor: AtomicU64,
    /// `413` rejections.
    pub(crate) rejected_too_large: AtomicU64,
    /// `415` rejections.
    pub(crate) rejected_unsupported_media_type: AtomicU64,
    /// `406` rejections.
    pub(crate) rejected_not_acceptable: AtomicU64,
    /// Monitor-only violations.
    pub(crate) monitor_only_violations: AtomicU64,
    /// Skipped response encodings.
    pub(crate) response_encode_skipped: AtomicU64,
}

/// Compiled per-route override entry.
#[derive(Clone, Debug)]
pub(crate) struct CompiledRouteRule {
    /// Normalized path or prefix string.
    pub(crate) path: String,
    /// Mode override.
    pub(crate) mode: CborCodecMode,
    /// Optional `require_deterministic` override.
    pub(crate) require_deterministic: Option<bool>,
    /// Optional `max_body_bytes` override.
    pub(crate) max_body_bytes: Option<usize>,
}

/// Compiled per-route policy table supporting exact lookup and 256-bit prefiltered longest-prefix matching.
pub(crate) struct CompiledRouteTable {
    /// Exact path override rules.
    pub(crate) exact: Box<[CompiledRouteRule]>,
    /// Segment-bounded prefix rules sorted descending by length (longest match first).
    pub(crate) prefixes: Box<[CompiledRouteRule]>,
    /// 256-bit prefilter mask keyed by the byte immediately following the leading `/` of each prefix rule.
    pub(crate) prefix_first_byte_mask: [u64; 4],
    /// `true` when the root prefix `"/"` is registered in `prefixes`.
    pub(crate) has_root_prefix: bool,
}

/// Pre-frozen HTTP/1.1 full and `HEAD` rejection wire frames for `400`, `406`, `413`, and `415`.
pub(crate) struct FrozenRejectFrames {
    /// Frozen `400 Bad Request` full response wire bytes.
    pub(crate) bad_request_full: Box<[u8]>,
    /// Frozen `400 Bad Request` `HEAD` response wire bytes.
    pub(crate) bad_request_head: Box<[u8]>,
    /// Frozen `406 Not Acceptable` full response wire bytes.
    pub(crate) not_acceptable_full: Box<[u8]>,
    /// Frozen `406 Not Acceptable` `HEAD` response wire bytes.
    pub(crate) not_acceptable_head: Box<[u8]>,
    /// Frozen `413 Payload Too Large` full response wire bytes.
    pub(crate) too_large_full: Box<[u8]>,
    /// Frozen `413 Payload Too Large` `HEAD` response wire bytes.
    pub(crate) too_large_head: Box<[u8]>,
    /// Frozen `415 Unsupported Media Type` full response wire bytes.
    pub(crate) unsupported_media_full: Box<[u8]>,
    /// Frozen `415 Unsupported Media Type` `HEAD` response wire bytes.
    pub(crate) unsupported_media_head: Box<[u8]>,
}

/// Immutable compiled state shared across threads inside [`CborCodecEngine`].
pub(crate) struct CborCodecEngineInner {
    /// Global enable toggle.
    pub(crate) enabled: bool,
    /// Global mode.
    pub(crate) mode: CborCodecMode,
    /// Global deterministic encoding enforcement flag.
    pub(crate) require_deterministic: bool,
    /// Global duplicate map-key rejection flag.
    pub(crate) reject_duplicate_keys: bool,
    /// Maximum container nesting depth.
    pub(crate) max_depth: usize,
    /// Maximum total items.
    pub(crate) max_items: usize,
    /// Maximum payload bytes.
    pub(crate) max_body_bytes: usize,
    /// Semantic tag policy.
    pub(crate) tag_policy: CborTagPolicy,
    /// Sorted deduplicated tag allow/denylist.
    pub(crate) tag_list: Box<[u64]>,
    /// Structured `+cbor` suffix acceptance toggle.
    pub(crate) accept_structured_suffix: bool,
    /// Inbound CBOR -> JSON decoding toggle.
    pub(crate) decode_request_to_json: bool,
    /// Outbound JSON -> CBOR encoding toggle.
    pub(crate) encode_response_to_cbor: bool,
    /// Strict `406 Not Acceptable` negotiation toggle.
    pub(crate) strict_accept: bool,
    /// `Vary: Accept` stamping toggle.
    pub(crate) emit_vary_accept: bool,
    /// `X-Cbor-Codec` diagnostic header toggle.
    pub(crate) emit_diagnostic_header: bool,
    /// Dry-run `monitor_only` toggle.
    pub(crate) monitor_only: bool,
    /// Compiled per-route override table.
    pub(crate) route_table: CompiledRouteTable,
    /// Pre-frozen HTTP/1.1 rejection wire frames.
    pub(crate) frozen: FrozenRejectFrames,
    /// 32-stripe cache-line-aligned atomic telemetry array.
    pub(crate) telemetry: TelemetryStripeArray,
}

/// Validation parameters bundled for internal streaming CBOR verification helpers.
#[derive(Clone, Copy)]
pub(crate) struct CborValidateOpts<'a> {
    /// Enforce RFC 8949 §4.2 deterministic definite-length minimal encoding.
    pub(crate) require_deterministic: bool,
    /// Reject duplicate encoded keys within any CBOR map.
    pub(crate) reject_duplicate_keys: bool,
    /// Maximum container nesting depth.
    pub(crate) max_depth: usize,
    /// Maximum total data items.
    pub(crate) max_items: usize,
    /// Maximum input payload bytes.
    pub(crate) max_body_bytes: usize,
    /// Semantic tag policy.
    pub(crate) tag_policy: CborTagPolicy,
    /// Sorted tag allow/denylist slice.
    pub(crate) tag_list: &'a [u64],
}

/// Internal iterative frame entry used during CBOR-to-JSON emission.
#[derive(Clone, Copy)]
pub(crate) struct CborJsonFrame {
    /// `true` for map, `false` for array.
    pub(crate) is_map: bool,
    /// `true` when indefinite length (terminated by `0xff`).
    pub(crate) indefinite: bool,
    /// Remaining items (elements for array, pairs for map) when definite.
    pub(crate) remaining: usize,
    /// `true` when the next item in a map is a key.
    pub(crate) expecting_key: bool,
    /// `true` after at least one element/pair has been emitted (controls `,` separator).
    pub(crate) emitted_any: bool,
}
