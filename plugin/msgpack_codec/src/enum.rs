/// Operating mode governing MessagePack validation, enforcement, and JSON transcoding.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum MsgPackCodecMode {
    /// Validate inbound MessagePack payloads when present; pass other media types untouched.
    #[default]
    ValidateOnly,
    /// Require MessagePack `Content-Type` on body-bearing requests (`415` otherwise) and validate strictly.
    RequireMsgPack,
    /// Bidirectional bridge: transcode inbound MessagePack -> JSON and outbound JSON -> MessagePack when `Accept` prefers MessagePack.
    BridgeTranscode,
}

/// Policy governing MessagePack extension (`fixext`/`ext8`/`ext16`/`ext32`) type codes (`i8`).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum MsgPackExtPolicy {
    /// Permit all signed 8-bit MessagePack extension type codes (`-128..=127`).
    #[default]
    AllowAll,
    /// Reject all MessagePack extension values.
    RejectAll,
    /// Permit only extension type codes explicitly listed in the allowlist.
    AllowList(Vec<i8>),
}

/// Client `Accept` negotiation preference derived from HTTP `Accept` headers.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum MsgPackAcceptPreference {
    /// No `Accept` header present or wildcard fallback favoring default representation.
    #[default]
    Default,
    /// Client prefers MessagePack (`application/msgpack`, `application/x-msgpack`, or `application/vnd.msgpack`).
    PreferMsgPack,
    /// Client prefers JSON (`application/json`).
    PreferJson,
    /// Client explicitly rejected MessagePack (`q=0`) under strict negotiation.
    NotAcceptable,
}

/// Evaluation outcome recorded in [`MsgPackCodecSummary`](crate::MsgPackCodecSummary).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum MsgPackCodecDecision {
    /// Request/response passed through untouched (non-MessagePack or bodyless).
    #[default]
    Passthrough,
    /// Inbound MessagePack payload passed structural and DoS validation.
    Validated,
    /// Inbound MessagePack request body was validated and transcoded to JSON.
    TranscodedRequest,
    /// Outbound JSON response body was transcoded to MessagePack.
    TranscodedResponse,
    /// Both inbound request and outbound response were transcoded.
    TranscodedBoth,
    /// Request bypassed codec checks due to an exempt route or disabled toggle.
    Bypassed,
    /// Violation observed and allowed because `monitor_only` audit mode was active.
    MonitorViolation,
    /// Request rejected with `400 Bad Request` (malformed MessagePack, depth/element/ext/trailing violation).
    RejectedBadRequest,
    /// Request rejected with `406 Not Acceptable` (client `Accept` excludes MessagePack).
    RejectedNotAcceptable,
    /// Request rejected with `413 Payload Too Large` (payload exceeds `max_payload_bytes`).
    RejectedPayloadTooLarge,
    /// Request rejected with `415 Unsupported Media Type` (required MessagePack `Content-Type` missing).
    RejectedUnsupportedMediaType,
}

/// Built-in enterprise configuration presets for [`MsgPackCodecConfig`](crate::MsgPackCodecConfig).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MsgPackCodecPreset {
    /// Strict binary RPC enforcement (`RequireMsgPack`, `RejectAll` ext types, strict `Accept`, `415`/`406`).
    StrictRpc,
    /// Bidirectional JSON <-> MessagePack API bridge (`BridgeTranscode`, `Vary: Accept`, `X-MsgPack-Codec`).
    ApiBridge,
    /// High-throughput telemetry ingestion (`ValidateOnly`, tight depth/element bounds, allows ext timestamps).
    LowLatencyTelemetry,
    /// Safe MessagePack validation when present while passing JSON/other content untouched.
    PassthroughValidate,
    /// Non-blocking `monitor_only` audit mode logging structural violations without rejecting requests.
    MonitorAudit,
}

/// Configuration validation and lifecycle errors for [`MsgPackCodecEngine`](crate::MsgPackCodecEngine) and [`MsgPackCodecPlugin`](crate::MsgPackCodecPlugin).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MsgPackCodecError {
    /// Configured `max_payload_bytes` was zero.
    InvalidMaxPayload,
    /// Configured `max_nesting_depth` was zero or exceeded `128`.
    InvalidMaxDepth,
    /// Configured `max_container_elements` was zero.
    InvalidMaxElements,
    /// A configured route path rule was empty, lacked a leading `/`, or contained control bytes.
    InvalidPathRule(String),
    /// A configured HTTP header value contained forbidden control bytes.
    InvalidHeaderValue(String),
    /// Global [`MsgPackCodecPlugin::init`](crate::MsgPackCodecPlugin::init) was invoked more than once.
    AlreadyInitialized,
}

/// Structural validation and transcoding errors returned by MessagePack codec operations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MsgPackValidationError {
    /// Input payload was empty.
    EmptyPayload,
    /// Payload exceeded configured `max_payload_bytes`.
    PayloadTooLarge,
    /// Input ended prematurely while decoding a header, string, binary, or container item.
    UnexpectedEof,
    /// Input contained the permanently unused MessagePack format byte `0xc1`.
    ReservedFormatByte,
    /// A MessagePack string contained invalid UTF-8 bytes.
    InvalidUtf8,
    /// Container nesting exceeded configured `max_nesting_depth`.
    MaxDepthExceeded,
    /// Total container items exceeded configured `max_container_elements`.
    MaxElementsExceeded,
    /// Extra unread bytes remained after the root value when `reject_trailing_bytes` was enabled.
    TrailingBytes,
    /// An extension (`ext`/`fixext`) value used a disallowed signed type code.
    ExtTypeDisallowed(i8),
    /// A MessagePack map contained a non-string key during JSON transcoding.
    NonStringMapKey,
    /// A MessagePack float was `NaN` or infinite during strict JSON transcoding.
    NonFiniteFloat,
    /// Input JSON bytes were syntactically malformed during JSON -> MessagePack transcoding.
    InvalidJson,
}

/// Internal HTTP rejection class mapping to frozen `400`/`406`/`413`/`415` wire frames.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RejectKind {
    /// `400 Bad Request`.
    BadRequest,
    /// `406 Not Acceptable`.
    NotAcceptable,
    /// `413 Payload Too Large`.
    PayloadTooLarge,
    /// `415 Unsupported Media Type`.
    UnsupportedMediaType,
}

/// Internal media type classification of HTTP `Content-Type` headers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum MediaKind {
    /// `application/msgpack`, `application/x-msgpack`, or `application/vnd.msgpack`.
    MsgPack,
    /// `application/json` (or `application/*+json`).
    Json,
    /// Absent or unrelated media type.
    Other,
}

/// Internal compiled `ext` type policy with `O(1)` 256-bit bitmask lookup.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CompiledExtPolicy {
    /// Allow every `i8` ext type.
    AllowAll,
    /// Reject every `i8` ext type.
    RejectAll,
    /// Allow only `i8` values whose `code as u8` bit is set in the 256-bit mask.
    Mask([u64; 4]),
}

/// Internal iterative container frame for zero-recursion MessagePack validation and JSON transcoding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ContainerKind {
    /// MessagePack array expecting `remaining` items.
    Array,
    /// MessagePack map expecting `remaining` entries (key then value).
    MapKey,
    /// MessagePack map currently expecting the value paired with the previous key.
    MapValue,
}
