/// Built-in deployment presets for `hyperlane-plugin-content-type-guard`.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum ContentTypeGuardPreset {
    /// Strict JSON API guard: allows only `application/json`, requires `utf-8` when charset is present or always enforced, emits `nosniff` and `Accept-Post`/`Accept-Patch`.
    #[default]
    JsonApiStrict,
    /// Web application preset: allows `application/json`, `application/x-www-form-urlencoded`, and `multipart/form-data`, emits `nosniff`.
    WebFormAndJson,
    /// Passive MIME-sniffing protection only: skips request `Content-Type` enforcement and emits `X-Content-Type-Options: nosniff` on responses.
    NoSniffOnly,
    /// Completely disabled pass-through policy emitting no headers and enforcing no request rules.
    Disabled,
}

/// Path matching strategy for a [`ContentTypeGuardPathRule`](crate::ContentTypeGuardPathRule).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum ContentTypeGuardPathMatch {
    /// Matches only the exact normalized request path (`O(1)` hash lookup).
    Exact,
    /// Matches the normalized path and any descendant path on a `/` segment boundary.
    #[default]
    Prefix,
}

/// Request evaluation outcome recorded inside [`ContentTypeGuardDecision`](crate::ContentTypeGuardDecision).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum ContentTypeGuardOutcome {
    /// Request carried a permitted `Content-Type` media type and charset.
    #[default]
    Allowed,
    /// Request bypassed validation (unenforced HTTP method, empty body allowed, or pass-through policy).
    Bypassed,
    /// Enforced request was missing a `Content-Type` header (`415 Unsupported Media Type`).
    RejectedMissing,
    /// Enforced request carried a syntactically malformed or oversized `Content-Type` header (`415 Unsupported Media Type`).
    RejectedMalformed,
    /// Enforced request carried a denied or non-allowlisted media type (`415 Unsupported Media Type`).
    RejectedUnsupportedMediaType,
    /// Enforced request did not satisfy the configured required charset (`415 Unsupported Media Type`).
    RejectedCharset,
}

/// Configuration validation and initialization errors for `hyperlane-plugin-content-type-guard`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ContentTypeGuardError {
    /// A configured rule path is empty, lacks a leading `/`, or contains whitespace/control bytes.
    InvalidPath(String),
    /// A configured allowed or denied media-type pattern is not valid RFC 9110 `type/subtype` or `type/*`.
    InvalidMediaType(String),
    /// A configured required charset is empty or contains non-RFC 9110 `tchar` bytes.
    InvalidCharset(String),
    /// A configured `default_response_content_type` header value is empty, oversized, or contains control bytes.
    InvalidDefaultResponseContentType(String),
    /// Two path override rules share the same `(pattern, match_kind)`.
    DuplicateRule(String),
    /// [`ContentTypeGuardPlugin::init`](crate::ContentTypeGuardPlugin::init) was called more than once.
    AlreadyInitialized,
}
