/// Processing mode controlling how [`CborCodecEngine`](crate::CborCodecEngine) validates and transcodes HTTP payloads.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum CborCodecMode {
    /// Validate inbound CBOR payloads and transcode CBOR <-> JSON when negotiated (default).
    #[default]
    BridgeJson,
    /// Validate inbound CBOR payloads strictly without mutating request or response bodies.
    PassthroughValidate,
    /// Require CBOR `Content-Type` on body-carrying requests and CBOR `Accept` negotiation strictly.
    StrictCborOnly,
    /// Exempt matching routes from CBOR validation and transcoding completely.
    Exempt,
}

/// Semantic CBOR tag (major type 6) validation policy.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum CborTagPolicy {
    /// Permit all RFC 8949 semantic tags.
    #[default]
    AllowAll,
    /// Reject every RFC 8949 semantic tag.
    DenyAll,
    /// Permit only tag numbers explicitly listed in `tag_list`.
    AllowList,
    /// Reject tag numbers explicitly listed in `tag_list`.
    DenyList,
}

/// Negotiated HTTP representation selected from the client's `Accept` header.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum CborNegotiatedFormat {
    /// No CBOR preference was signaled; keep default/JSON representation.
    #[default]
    Default,
    /// Client explicitly prefers `application/cbor` (or `+cbor`).
    Cbor,
    /// Client explicitly prefers `application/json` (or `+json`).
    Json,
    /// Client `Accept` header explicitly rejected all supported formats (`q=0`).
    Unacceptable,
}

/// Specific RFC 8949 structural, deterministic, or transcoding violation category.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CborViolationKind {
    /// Input ended unexpectedly or contained an invalid break code.
    Truncated,
    /// Encountered reserved additional info (`28`, `29`, or `30`).
    ReservedAdditionalInfo,
    /// Encountered an indefinite-length item while definite-length encoding is required.
    IndefiniteLengthDisallowed,
    /// Encountered a non-minimal integer, invalid simple value (`< 32` with `ai=24`), or non-canonical float.
    NonCanonicalEncoding,
    /// Major type 3 text string was not valid UTF-8.
    InvalidUtf8,
    /// Nesting depth exceeded `max_depth`.
    MaxDepthExceeded,
    /// Total CBOR or JSON data items exceeded `max_items`.
    MaxItemsExceeded,
    /// Payload size exceeded `max_body_bytes`.
    MaxBodyBytesExceeded,
    /// CBOR map contained duplicate encoded keys.
    DuplicateMapKey,
    /// CBOR semantic tag violated the configured [`CborTagPolicy`].
    DisallowedTag,
    /// Extra bytes remained after the root CBOR or JSON value.
    TrailingBytes,
    /// Malformed JSON syntax during JSON-to-CBOR transcoding.
    InvalidJson,
    /// Valid CBOR construct cannot be represented losslessly in JSON (non-finite float or non-string map key).
    TranscodeUnsupported,
}

/// Detailed request/response codec decision recorded in [`CborCodecSummary`](crate::CborCodecSummary).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum CborCodecDecision {
    /// Request or response passed through without CBOR processing.
    #[default]
    Passthrough,
    /// Inbound CBOR payload was validated and passed through unchanged.
    ValidatedCbor,
    /// Inbound CBOR payload was validated and transcoded to JSON.
    DecodedCborToJson,
    /// Outbound JSON response was transcoded to CBOR per `Accept` negotiation.
    EncodedJsonToCbor,
    /// Codec processing was bypassed because the engine is disabled.
    BypassDisabled,
    /// Codec processing was bypassed via an `Exempt` route rule.
    BypassExemptRoute,
    /// Codec processing was bypassed via [`CborCodecPlugin::bypass_request`](crate::CborCodecPlugin::bypass_request).
    BypassManual,
    /// Request was rejected with `400 Bad Request` due to invalid CBOR.
    RejectedBadCbor,
    /// Request was rejected with `413 Payload Too Large` due to exceeding `max_body_bytes`.
    RejectedTooLarge,
    /// Request was rejected with `415 Unsupported Media Type` in strict CBOR mode.
    RejectedUnsupportedMediaType,
    /// Request was rejected with `406 Not Acceptable` due to strict `Accept` negotiation.
    RejectedNotAcceptable,
    /// Violation was observed without blocking because `monitor_only` mode is enabled.
    MonitorViolation,
}

/// Five built-in enterprise configuration presets for [`CborCodecConfig`](crate::CborCodecConfig).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CborCodecPreset {
    /// Strict IoT/CoAP CBOR-only gateway: deterministic, no tags, tight depth/item/size caps, `415`/`406`/`400`/`413`.
    StrictIot,
    /// Bidirectional CBOR <-> JSON API bridge decoding inbound CBOR to JSON and encoding outbound JSON to CBOR.
    ApiBridge,
    /// RFC 8949 §4.2 canonical deterministic CBOR validator & encoder allowing standard RFC tags (`0,1,2,3,32`).
    CanonicalDeterministic,
    /// Structural CBOR validation without body transcoding for native CBOR handlers.
    PassthroughValidate,
    /// Non-blocking `monitor_only` rollout preset recording full validation and negotiation telemetry.
    MonitorAudit,
}

/// Configuration, lifecycle, and codec errors returned by [`CborCodecEngine`](crate::CborCodecEngine) and [`CborCodecPlugin`](crate::CborCodecPlugin).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CborCodecError {
    /// Configured `max_depth` was `0` or exceeded `256`.
    InvalidMaxDepth(usize),
    /// Configured `max_items` was `0`.
    InvalidMaxItems,
    /// Configured `max_body_bytes` was `0`.
    InvalidMaxBodyBytes,
    /// A route path rule was empty, malformed, or lacked a leading `/`.
    InvalidPathRule(String),
    /// Global [`CborCodecPlugin::init`](crate::CborCodecPlugin::init) was invoked after an engine was already installed.
    AlreadyInitialized,
    /// CBOR or JSON validation/transcoding failed with a specific [`CborViolationKind`].
    CodecViolation(CborViolationKind),
}

/// Internal container frame kind tracked on the iterative CBOR validator stack.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CborFrameKind {
    /// Definite-length array with `remaining` elements left.
    Array {
        /// Remaining elements to parse.
        remaining: usize,
    },
    /// Indefinite-length array terminated by `0xff`.
    IndefiniteArray,
    /// Definite-length map tracking key/value alternation and encoded key spans for uniqueness checks.
    Map {
        /// Remaining key-value pairs (counts down on value completion).
        remaining_pairs: usize,
        /// `true` when the next item is a map key, `false` when it is a value.
        expecting_key: bool,
        /// Start index in the shared map-key slice table for this map scope.
        key_base: usize,
    },
    /// Indefinite-length map terminated by `0xff` when expecting a key.
    IndefiniteMap {
        /// `true` when the next item is a map key (or break), `false` when it is a value.
        expecting_key: bool,
        /// Start index in the shared map-key slice table for this map scope.
        key_base: usize,
    },
}

/// Internal pending async rejection status stashed in [`Context`] when `try_handle_sync` defers wire emission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PendingRejectStatus {
    /// Emit frozen `400 Bad Request`.
    BadRequest,
    /// Emit frozen `406 Not Acceptable`.
    NotAcceptable,
    /// Emit frozen `413 Payload Too Large`.
    PayloadTooLarge,
    /// Emit frozen `415 Unsupported Media Type`.
    UnsupportedMediaType,
}
