use super::*;

/// Structural telemetry returned after validating a MessagePack payload.
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct MsgPackStats {
    /// Total encoded payload size in bytes.
    #[get(type(copy))]
    pub(crate) byte_len: usize,
    /// Maximum container nesting depth reached (`0` for scalar root values).
    #[get(type(copy))]
    pub(crate) max_depth: usize,
    /// Total scalar and container elements visited across the payload.
    #[get(type(copy))]
    pub(crate) element_count: usize,
    /// Total MessagePack extension (`fixext`/`ext`) values encountered.
    #[get(type(copy))]
    pub(crate) ext_count: usize,
}

/// Segment-bounded path-prefix override rule for [`MsgPackCodecConfig`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct MsgPackRouteRule {
    /// Normalized path prefix starting with `'/'` (for example `"/rpc"` or `"/healthz"`).
    pub(crate) path_prefix: String,
    /// Optional override operating mode for matching routes.
    #[get(type(copy))]
    pub(crate) mode: Option<MsgPackCodecMode>,
    /// Optional override maximum payload size in bytes for matching routes.
    #[get(type(copy))]
    pub(crate) max_payload_bytes: Option<usize>,
    /// Optional override maximum nesting depth for matching routes.
    #[get(type(copy))]
    pub(crate) max_nesting_depth: Option<usize>,
    /// Optional override extension type policy for matching routes.
    pub(crate) ext_policy: Option<MsgPackExtPolicy>,
    /// When `true`, completely bypasses MessagePack validation and transcoding on matching routes.
    #[get(type(copy))]
    pub(crate) exempt: bool,
}

/// Declarative configuration compiled into an immutable [`MsgPackCodecEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct MsgPackCodecConfig {
    /// Whether the engine is active (`false` turns hooks into zero-cost passthrough).
    #[get(type(copy))]
    pub(crate) enabled: bool,
    /// Operating mode (`ValidateOnly`, `RequireMsgPack`, or `BridgeTranscode`).
    #[get(type(copy))]
    pub(crate) mode: MsgPackCodecMode,
    /// When `true`, observes violations and records telemetry/summaries without rejecting or mutating traffic.
    #[get(type(copy))]
    pub(crate) monitor_only: bool,
    /// Hard maximum MessagePack or JSON transcoding payload size in bytes (`>= 1`).
    #[get(type(copy))]
    pub(crate) max_payload_bytes: usize,
    /// Hard maximum container nesting depth (`1..=128`).
    #[get(type(copy))]
    pub(crate) max_nesting_depth: usize,
    /// Hard maximum total elements/entries permitted across one payload (`>= 1`).
    #[get(type(copy))]
    pub(crate) max_container_elements: usize,
    /// When `true`, rejects payloads containing unread trailing bytes after the root value.
    #[get(type(copy))]
    pub(crate) reject_trailing_bytes: bool,
    /// Policy governing MessagePack `ext`/`fixext` extension types.
    pub(crate) ext_policy: MsgPackExtPolicy,
    /// When `true` in `RequireMsgPack` mode, rejects requests whose `Accept` header explicitly excludes MessagePack (`406`).
    #[get(type(copy))]
    pub(crate) enforce_accept_negotiation: bool,
    /// When `true`, emits or merges `Vary: Accept` on responses handled by the codec.
    #[get(type(copy))]
    pub(crate) emit_vary_accept: bool,
    /// When `true`, stamps `X-MsgPack-Codec` diagnostic header on responses.
    #[get(type(copy))]
    pub(crate) emit_codec_header: bool,
    /// Canonical `Content-Type` stamped on outbound MessagePack responses (default `application/msgpack`).
    pub(crate) response_content_type: String,
    /// `Content-Type` header emitted on frozen rejection responses.
    pub(crate) reject_content_type: String,
    /// Segment-bounded path-prefix override rules (longest matching prefix wins).
    pub(crate) route_rules: Vec<MsgPackRouteRule>,
}

/// Per-request codec evaluation summary stored in [`Context`] under [`MSGPACK_CODEC_ATTR`].
#[derive(Clone, Debug, Default, Eq, Getter, PartialEq)]
pub struct MsgPackCodecSummary {
    /// Final codec decision recorded for this request/response lifecycle.
    #[get(type(copy))]
    pub(crate) decision: MsgPackCodecDecision,
    /// Client `Accept` negotiation preference observed on the request.
    #[get(type(copy))]
    pub(crate) accept_preference: MsgPackAcceptPreference,
    /// Whether the incoming request carried a MessagePack `Content-Type`.
    #[get(type(copy))]
    pub(crate) request_was_msgpack: bool,
    /// Whether the inbound request body was transcoded from MessagePack to JSON.
    #[get(type(copy))]
    pub(crate) request_transcoded: bool,
    /// Whether the outbound response body was transcoded from JSON to MessagePack.
    #[get(type(copy))]
    pub(crate) response_transcoded: bool,
    /// Validated MessagePack input byte length (`0` when not validated).
    #[get(type(copy))]
    pub(crate) input_bytes: usize,
    /// Output transcoded byte length (`0` when not transcoded).
    #[get(type(copy))]
    pub(crate) output_bytes: usize,
    /// Maximum nesting depth observed during MessagePack validation.
    #[get(type(copy))]
    pub(crate) max_depth: usize,
    /// Total elements observed during MessagePack validation.
    #[get(type(copy))]
    pub(crate) element_count: usize,
    /// Validation error recorded on rejection or `monitor_only` violation, if any.
    #[get(type(copy))]
    pub(crate) validation_error: Option<MsgPackValidationError>,
}

/// Point-in-time aggregated telemetry snapshot summed across all 32 atomic stripes.
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct MsgPackMetricsSnapshot {
    /// Total requests inspected by [`MsgPackCodecEngine`].
    #[get(type(copy))]
    pub(crate) requests_total: u64,
    /// Total inbound MessagePack payloads validated successfully.
    #[get(type(copy))]
    pub(crate) validated_total: u64,
    /// Total inbound MessagePack requests transcoded to JSON.
    #[get(type(copy))]
    pub(crate) transcoded_requests_total: u64,
    /// Total outbound JSON responses transcoded to MessagePack.
    #[get(type(copy))]
    pub(crate) transcoded_responses_total: u64,
    /// Total requests passed through untouched or bypassed.
    #[get(type(copy))]
    pub(crate) bypassed_total: u64,
    /// Total `400 Bad Request` rejections (malformed, depth, element, ext, or trailing bytes).
    #[get(type(copy))]
    pub(crate) rejected_400_total: u64,
    /// Total `406 Not Acceptable` negotiation rejections.
    #[get(type(copy))]
    pub(crate) rejected_406_total: u64,
    /// Total `413 Payload Too Large` size limit rejections.
    #[get(type(copy))]
    pub(crate) rejected_413_total: u64,
    /// Total `415 Unsupported Media Type` rejections.
    #[get(type(copy))]
    pub(crate) rejected_415_total: u64,
    /// Total violations observed under `monitor_only` audit mode.
    #[get(type(copy))]
    pub(crate) monitor_violations_total: u64,
    /// Cumulative validated/transcoded inbound payload bytes.
    #[get(type(copy))]
    pub(crate) bytes_in_total: u64,
    /// Cumulative transcoded outbound payload bytes.
    #[get(type(copy))]
    pub(crate) bytes_out_total: u64,
}

/// Cache-line-aligned atomic telemetry stripe eliminating cross-core false sharing.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct MsgPackTelemetryStripe {
    /// Total requests inspected.
    pub(crate) requests_total: AtomicU64,
    /// Total validated MessagePack requests.
    pub(crate) validated_total: AtomicU64,
    /// Total inbound MessagePack -> JSON transcodes.
    pub(crate) transcoded_requests_total: AtomicU64,
    /// Total outbound JSON -> MessagePack transcodes.
    pub(crate) transcoded_responses_total: AtomicU64,
    /// Total bypassed/passthrough requests.
    pub(crate) bypassed_total: AtomicU64,
    /// Total `400` rejections.
    pub(crate) rejected_400_total: AtomicU64,
    /// Total `406` rejections.
    pub(crate) rejected_406_total: AtomicU64,
    /// Total `413` rejections.
    pub(crate) rejected_413_total: AtomicU64,
    /// Total `415` rejections.
    pub(crate) rejected_415_total: AtomicU64,
    /// Total monitor-mode violations.
    pub(crate) monitor_violations_total: AtomicU64,
    /// Cumulative inbound bytes processed.
    pub(crate) bytes_in_total: AtomicU64,
    /// Cumulative outbound transcoded bytes emitted.
    pub(crate) bytes_out_total: AtomicU64,
}

/// Precompiled segment-bounded path-prefix override entry sorted longest-prefix first.
pub(crate) struct CompiledRouteRule {
    /// Normalized prefix string (no trailing slash unless `"/"`).
    pub(crate) path_prefix: Box<str>,
    /// Optional mode override.
    pub(crate) mode: Option<MsgPackCodecMode>,
    /// Optional max payload size override.
    pub(crate) max_payload_bytes: Option<usize>,
    /// Optional max nesting depth override.
    pub(crate) max_nesting_depth: Option<usize>,
    /// Optional compiled `ext` type policy override.
    pub(crate) ext_policy: Option<CompiledExtPolicy>,
    /// Whether matching paths bypass codec handling.
    pub(crate) exempt: bool,
}

/// Keep-alive reusable attribute slot carrying a deferred synchronous rejection kind.
pub(crate) struct PendingRejectSlot {
    /// Active rejection kind awaiting async wire transmission, or `None` when idle.
    pub(crate) kind: Option<RejectKind>,
}

/// Internal container frame pushed onto the fixed stack during MessagePack decoding.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ContainerFrame {
    /// Active container role (`Array`, `MapKey`, or `MapValue`).
    pub(crate) kind: ContainerKind,
    /// Remaining items (`Array`) or key-value pairs (`MapKey`/`MapValue`) in this container.
    pub(crate) remaining: usize,
    /// Whether at least one item/entry has already been emitted (for JSON comma placement).
    pub(crate) emitted_any: bool,
}

/// Immutable compiled state backing [`MsgPackCodecEngine`].
pub(crate) struct MsgPackCodecEngineInner {
    /// Engine enabled toggle.
    pub(crate) enabled: bool,
    /// Base operating mode.
    pub(crate) mode: MsgPackCodecMode,
    /// Non-blocking audit mode flag.
    pub(crate) monitor_only: bool,
    /// Base max payload bytes.
    pub(crate) max_payload_bytes: usize,
    /// Base max nesting depth.
    pub(crate) max_nesting_depth: usize,
    /// Base max container elements.
    pub(crate) max_container_elements: usize,
    /// Reject unread trailing bytes flag.
    pub(crate) reject_trailing_bytes: bool,
    /// Base compiled extension type policy.
    pub(crate) ext_policy: CompiledExtPolicy,
    /// Enforce `406 Not Acceptable` on `RequireMsgPack` routes.
    pub(crate) enforce_accept_negotiation: bool,
    /// Emit/merge `Vary: Accept` response header.
    pub(crate) emit_vary_accept: bool,
    /// Emit `X-MsgPack-Codec` diagnostic header.
    pub(crate) emit_codec_header: bool,
    /// Canonical outbound MessagePack `Content-Type`.
    pub(crate) response_content_type: Box<str>,
    /// Rejection `Content-Type`.
    pub(crate) reject_content_type: Box<str>,
    /// Sorted segment-bounded per-route rules (longest prefix first).
    pub(crate) route_rules: Box<[CompiledRouteRule]>,
    /// 256-bit 2-byte mixed prefilter mask over non-root `route_rules`.
    pub(crate) route_mask: [u64; 4],
    /// Minimum normalized length across non-root `route_rules`.
    pub(crate) route_min_len: usize,
    /// Whether `route_rules` contains a catch-all `"/"` prefix.
    pub(crate) route_has_root: bool,
    /// Frozen HTTP/1.1 `400 Bad Request` wire bytes (full).
    pub(crate) wire_400_full: Box<[u8]>,
    /// Frozen HTTP/1.1 `400 Bad Request` wire bytes (`HEAD`).
    pub(crate) wire_400_head: Box<[u8]>,
    /// Frozen HTTP/1.1 `406 Not Acceptable` wire bytes (full).
    pub(crate) wire_406_full: Box<[u8]>,
    /// Frozen HTTP/1.1 `406 Not Acceptable` wire bytes (`HEAD`).
    pub(crate) wire_406_head: Box<[u8]>,
    /// Frozen HTTP/1.1 `413 Payload Too Large` wire bytes (full).
    pub(crate) wire_413_full: Box<[u8]>,
    /// Frozen HTTP/1.1 `413 Payload Too Large` wire bytes (`HEAD`).
    pub(crate) wire_413_head: Box<[u8]>,
    /// Frozen HTTP/1.1 `415 Unsupported Media Type` wire bytes (full).
    pub(crate) wire_415_full: Box<[u8]>,
    /// Frozen HTTP/1.1 `415 Unsupported Media Type` wire bytes (`HEAD`).
    pub(crate) wire_415_head: Box<[u8]>,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry: Box<TelemetryStripeArray>,
}

/// Thread-safe cloneable handle to a compiled zero-dependency MessagePack codec engine.
#[derive(Clone)]
pub struct MsgPackCodecEngine {
    /// Shared immutable compiled engine state.
    pub(crate) inner: Arc<MsgPackCodecEngineInner>,
}

/// Process-wide lifecycle controller and [`Context`] helper namespace for `hyperlane-plugin-msgpack-codec`.
#[derive(Clone, Copy, Debug, Default)]
pub struct MsgPackCodecPlugin;

/// Opt-in request middleware [`ServerHook`] registered at reserved priority `-175`.
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-175)]
pub struct MsgPackCodecRequestHook;

/// Opt-in response middleware [`ServerHook`] registered at reserved priority `-83`.
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-83)]
pub struct MsgPackCodecResponseHook;
