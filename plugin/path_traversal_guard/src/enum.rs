/// Built-in OWASP deployment presets for `hyperlane-plugin-path-traversal-guard`.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum PathTraversalPreset {
    /// Strict edge gateway preset: blocks all traversal, encoding, backslash, overlong UTF-8, NUL/CTL, semicolon, and `//` smuggling with `400 Bad Request` and emits `X-Path-Guard`.
    #[default]
    StrictEdge,
    /// Standard API preset: blocks traversal, encoding, backslash, overlong UTF-8, NUL/CTL, and semicolon smuggling with `403 Forbidden`, allows `//`, and omits `X-Path-Guard`.
    ApiStandard,
    /// Non-blocking audit preset: evaluates all OWASP rules, records telemetry and `PathTraversalDecision` (`Monitored`), and emits `X-Path-Guard: monitor`.
    AuditOnly,
    /// Disabled pass-through preset performing no path inspection and emitting no diagnostic headers.
    Disabled,
}

/// HTTP error status emitted when a path traversal or smuggling attempt is blocked.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum PathTraversalRejectStatus {
    /// `400 Bad Request` (default edge-proxy malformed/smuggled URI rejection).
    #[default]
    BadRequest400,
    /// `403 Forbidden` (explicit security-policy access denial).
    Forbidden403,
}

/// Path matching strategy for a [`PathTraversalPathRule`](crate::PathTraversalPathRule).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum PathTraversalPathMatch {
    /// Matches only the exact normalized request path (`O(1)` hash lookup).
    Exact,
    /// Matches the normalized path and any descendant path on a `/` segment boundary.
    #[default]
    Prefix,
}

/// Request evaluation outcome recorded inside [`PathTraversalDecision`](crate::PathTraversalDecision).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum PathTraversalOutcome {
    /// Path passed all configured OWASP traversal and smuggling checks.
    #[default]
    Allowed,
    /// Threat was detected under `monitor_only` audit mode and allowed through.
    Monitored,
    /// Threat was detected and blocked with `400 Bad Request` or `403 Forbidden`.
    Blocked,
    /// Request bypassed inspection (disabled policy or excluded HTTP method).
    Bypassed,
}

/// Specific OWASP path traversal or URL smuggling threat classification.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum PathTraversalThreat {
    /// Literal `..` parent-directory segment (`/a/../b`, `/..`, `../`).
    DotDotSegment,
    /// Single- or double-percent-encoded dot-segment traversal (`%2e%2e`, `%252e%252e`, `..%2f`).
    EncodedDotDot,
    /// Raw or percent-encoded Windows/IIS backslash traversal (`\`, `%5c`, `%255c`).
    BackslashTraversal,
    /// Overlong UTF-8 slash/dot smuggling (`%c0%af`, `%c0%ae`, `%e0%80%af`, `%f0%80%80%af`).
    OverlongUtf8Encoding,
    /// Raw or percent-encoded NUL byte or ASCII control character (`\0`, `%00`, `< 0x20`, `0x7F`).
    NullOrControlByte,
    /// Semicolon matrix-parameter / Tomcat-Spring path-parameter smuggling (`..;/`, `;jsessionid=`).
    SemicolonPathParameter,
    /// Double-slash path normalization smuggling (`//`).
    DoubleSlash,
    /// Request path segment count exceeded `max_segment_depth`.
    ExcessiveDepth,
}

/// Configuration validation and initialization errors for `hyperlane-plugin-path-traversal-guard`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PathTraversalGuardError {
    /// A configured rule path is empty, lacks a leading `/`, or contains whitespace/control/backslash bytes.
    InvalidPath(String),
    /// A configured `max_segment_depth` is zero or exceeds [`MAX_CONFIGURABLE_SEGMENT_DEPTH`](crate::MAX_CONFIGURABLE_SEGMENT_DEPTH).
    InvalidMaxSegmentDepth(usize),
    /// Two path override rules share the same `(pattern, match_kind)`.
    DuplicateRule(String),
    /// [`PathTraversalGuardPlugin::init`](crate::PathTraversalGuardPlugin::init) was called more than once.
    AlreadyInitialized,
}
