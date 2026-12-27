/// Built-in RFC 5789 `Accept-Patch` deployment presets for `hyperlane-plugin-accept-patch`.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum AcceptPatchPreset {
    /// Enforces and advertises RFC 7396 JSON Merge Patch (`application/merge-patch+json`).
    #[default]
    JsonMergePatch,
    /// Enforces and advertises RFC 6902 JSON Patch (`application/json-patch+json`).
    JsonPatchRfc6902,
    /// Enforces and advertises both RFC 7396 JSON Merge Patch and RFC 6902 JSON Patch.
    DualJsonPatch,
    /// Non-blocking audit mode allowing both JSON patch formats, logging `Monitored` telemetry, and emitting `X-Accept-Patch-Action`.
    AuditOnly,
    /// Disabled transparent pass-through preset performing no validation and emitting no headers.
    Disabled,
}

/// Path matching strategy for an [`AcceptPatchPathRule`](crate::AcceptPatchPathRule).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum AcceptPatchPathMatch {
    /// Matches only the exact normalized request path.
    Exact,
    /// Matches the normalized path and any descendant path on a `/` segment boundary.
    #[default]
    Prefix,
}

/// Controls which HTTP responses receive pre-frozen `Accept-Patch`, `Accept-Post`, and `Allow` headers.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum AcceptPatchAdvertiseMode {
    /// Advertises capability headers exclusively on `OPTIONS` responses.
    OptionsOnly,
    /// Advertises capability headers on `OPTIONS`, `2xx`, `405 Method Not Allowed`, and `415 Unsupported Media Type` responses.
    #[default]
    SuccessAndMethodErrors,
    /// Advertises capability headers on every non-bypassed response regardless of status code or method.
    Always,
}

/// Request evaluation outcome recorded in [`AcceptPatchSummary`](crate::AcceptPatchSummary).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum AcceptPatchOutcome {
    /// Request passed media-type enforcement or used a non-enforced HTTP method.
    #[default]
    Allowed,
    /// Inbound `OPTIONS` request was answered directly with frozen `204 No Content` capability headers.
    OptionsHandled,
    /// Unsupported `PATCH`/`POST` media type was detected in `monitor_only` audit mode and allowed through.
    Monitored,
    /// Unsupported `PATCH`/`POST` media type was rejected with `415 Unsupported Media Type`.
    Rejected415,
    /// Request bypassed inspection because the policy is disabled or the path is excluded.
    Bypassed,
}

/// Configuration validation and lifecycle errors for `hyperlane-plugin-accept-patch`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AcceptPatchError {
    /// A configured rule or exclusion path lacks a leading `/` or contains control/whitespace bytes.
    InvalidPath(String),
    /// A configured media type is not a valid RFC 9110 `type/subtype` token pair.
    InvalidMediaType(String),
    /// A configured `Allow` HTTP method token is empty or contains invalid token bytes.
    InvalidMethodName(String),
    /// A configured rejection `Content-Type` header value is empty or contains control bytes.
    InvalidHeaderValue(String),
    /// `enforce_patch` is enabled on a policy with no configured `patch_media_types`.
    EmptyPatchMediaTypes,
    /// Two path override rules share the same normalized `(pattern, match_kind)`.
    DuplicateRule(String),
    /// [`AcceptPatchPlugin::init`](crate::AcceptPatchPlugin::init) was called more than once.
    AlreadyInitialized,
}

/// Internal pending short-circuit action staged by `try_handle_sync` for async wire emission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PendingWireKind {
    /// Emit frozen `415 Unsupported Media Type` for the matched policy index.
    Reject415(usize),
    /// Emit frozen `204 No Content` `OPTIONS` discovery response for the matched policy index.
    Options204(usize),
}
