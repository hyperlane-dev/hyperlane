/// Built-in enterprise deployment presets for `hyperlane-plugin-json-depth-guard`.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum JsonDepthGuardPreset {
    /// Strict REST/JSON API protection (`depth <= 16`, `128` keys/object, `1024` total keys, `256 KiB` cap).
    #[default]
    StrictApi,
    /// GraphQL-over-JSON envelope profile (`depth <= 24`, larger string budget for `query` fields, `512 KiB` cap).
    GraphqlJsonPayload,
    /// Lenient webhook ingestion profile (`depth <= 64`, `16384` total keys/items, `4 MiB` cap).
    WebhookLenient,
    /// PCI-DSS / financial API profile with tight depth (`<= 12`) and strict duplicate-key rejection enabled.
    PciZeroDupKeys,
    /// Non-blocking audit profile (`monitor_only = true`, duplicate-key inspection enabled, response headers emitted).
    MonitorAudit,
}

/// Specific RFC 8259 structural, DoS budget, or syntax violation detected during streaming JSON scanning.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum JsonDepthViolation {
    /// Structural container (`{`/`[`) nesting exceeded configured `max_depth`.
    MaxDepthExceeded,
    /// Single JSON object exceeded configured `max_keys_per_object`.
    MaxKeysPerObjectExceeded,
    /// Total keys across the entire JSON document exceeded configured `max_total_keys`.
    MaxTotalKeysExceeded,
    /// Single JSON array exceeded configured `max_array_items`.
    MaxArrayItemsExceeded,
    /// Single JSON string literal exceeded configured `max_string_bytes`.
    MaxStringBytesExceeded,
    /// Raw JSON request payload exceeded configured `max_payload_bytes`.
    MaxPayloadBytesExceeded,
    /// Two keys within the same JSON object collided while `reject_duplicate_keys` was enabled.
    DuplicateKeyDetected,
    /// Unescaped ASCII control byte (`0x00..=0x1F`) appeared inside a JSON string literal.
    InvalidControlChar,
    /// Invalid backslash escape or malformed `\uXXXX` hex quartet appeared inside a JSON string.
    InvalidEscapeSequence,
    /// Structural RFC 8259 syntax violation (unexpected token, bad number/literal, trailing comma, or trailing bytes).
    MalformedSyntax,
}

/// Final per-request enforcement outcome recorded in [`JsonDepthGuardSummary`](crate::JsonDepthGuardSummary).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum JsonDepthDecision {
    /// Payload passed all configured structural, budget, and syntax checks.
    #[default]
    Allow,
    /// Request was skipped (plugin disabled, empty non-JSON body, or non-JSON `Content-Type`).
    Skipped,
    /// Request was explicitly excluded by path rule or [`JsonDepthGuardPlugin::bypass_request`](crate::JsonDepthGuardPlugin::bypass_request).
    Bypassed,
    /// Request violated a policy limit or syntax check and was rejected with HTTP `400`/`413`/`422`.
    Blocked,
    /// Request violated a policy limit or syntax check under `monitor_only` mode and was allowed through.
    Monitored,
}

/// Configuration validation and initialization errors for `hyperlane-plugin-json-depth-guard`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum JsonDepthGuardError {
    /// Configured `max_depth` was `0` or exceeded [`MAX_SUPPORTED_JSON_DEPTH`](crate::MAX_SUPPORTED_JSON_DEPTH) (`256`).
    InvalidMaxDepth(u16),
    /// Configured `max_payload_bytes` was smaller than `2`.
    InvalidMaxPayloadBytes(usize),
    /// Configured rejection HTTP status code was not `400`, `413`, or `422`.
    InvalidRejectStatus(usize),
    /// Configured path rule or exclusion path lacked a leading `/` or contained control characters.
    InvalidPath(String),
    /// Two configured path rules shared the same normalized `(pattern, exact)` key.
    DuplicatePathRule(String),
    /// [`JsonDepthGuardPlugin::init`](crate::JsonDepthGuardPlugin::init) was invoked more than once.
    AlreadyInitialized,
}

/// Internal RFC 8259 streaming state-machine expectation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ParserExpect {
    /// Expect any JSON value (document root, array element, or object member value).
    Value,
    /// Expect `}` or the first string key immediately after `{`.
    ObjectKeyOrEnd,
    /// Expect `:` immediately after an object key string.
    ObjectColon,
    /// Expect `,` or `}` after an object member value.
    ObjectCommaOrEnd,
    /// Expect a string key immediately after `,` inside an object (forbids trailing comma).
    ObjectKey,
    /// Expect `]` or the first element value immediately after `[`.
    ArrayValueOrEnd,
    /// Expect `,` or `]` after an array element value.
    ArrayCommaOrEnd,
    /// Expect end of input (only whitespace allowed after root value).
    EndOfInput,
}
