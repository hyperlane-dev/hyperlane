/// Supported W3C Subresource Integrity cryptographic hash algorithms ordered by strength.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum SriAlgorithm {
    /// SHA-256 (`sha256-...`, 32-byte digest / 44-char Base64).
    Sha256,
    /// SHA-384 (`sha384-...`, 48-byte digest / 64-char Base64, W3C recommended default).
    #[default]
    Sha384,
    /// SHA-512 (`sha512-...`, 64-byte digest / 88-char Base64).
    Sha512,
}

/// W3C `Integrity-Policy` `blocked-destinations` resource destination classes.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum SriDestination {
    /// Subresource `<script>` destinations (`script`).
    Script,
    /// Subresource `<link rel="stylesheet">` destinations (`style`).
    Style,
}

/// Five curated enterprise W3C Subresource Integrity deployment presets.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum SriPreset {
    /// Enforces `Integrity-Policy: blocked-destinations=(script), sources=(inline)` with SHA-384.
    #[default]
    StrictScripts,
    /// Enforces `Integrity-Policy: blocked-destinations=(script style), sources=(inline)` with SHA-384 + SHA-512.
    StrictScriptsAndStyles,
    /// CDN asset profile stamping SHA-384 `X-Content-SRI` on `.js`/`.mjs`/`.css` responses with 64-shard caching.
    CdnAssetsSha384,
    /// Non-blocking rollout emitting `Integrity-Policy-Report-Only` with `endpoints=(sri-reports)`.
    ReportOnlyRollout,
    /// Audit-only profile logging/recording mismatches without rejecting requests.
    MonitorAudit,
}

/// Path or extension rule match mode.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum SriPathMatch {
    /// Matches one exact normalized request path (e.g. `"/assets/app.js"`).
    Exact,
    /// Matches a segment-bounded path prefix (e.g. `"/assets"` matches `"/assets"` and `"/assets/a.js"`, not `"/assets2"`).
    Prefix,
    /// Matches an ASCII case-insensitive file extension suffix (e.g. `".js"`, `".css"`).
    Extension,
}

/// Policy enforcement action applied by a matching [`SriPathRule`].
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum SriRuleAction {
    /// Enforce SRI validation and response stamping normally.
    Enforce,
    /// Record telemetry and summary outcomes without rejecting requests.
    Monitor,
    /// Skip SRI request validation and response stamping completely.
    Exempt,
}

/// Evaluation outcome for inbound client-supplied SRI headers (`X-SRI-Digest` / `Sec-SRI-Integrity`).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum SriClientHeaderOutcome {
    /// No client SRI header was present and none was required.
    #[default]
    NotPresent,
    /// At least one valid SRI token met strength requirements and matched any verified body or pin.
    Valid,
    /// A client SRI header had invalid syntax, unsupported prefix, or invalid Base64 payload.
    Malformed,
    /// All valid SRI tokens used an algorithm weaker than the configured minimum strength.
    WeakAlgorithm,
    /// Provided SRI digest did not match the computed request body digest or pinned resource digest.
    Mismatch,
    /// Client SRI header was required by policy for this path but missing.
    MissingRequired,
}

/// Overall request-phase Subresource Integrity evaluation decision.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum SriDecision {
    /// Request satisfied all configured SRI checks.
    #[default]
    Allowed,
    /// Request matched an exempt path or extension rule.
    Exempt,
    /// Violation observed under monitor-only mode; request allowed through.
    Monitored,
    /// Rejected with HTTP `400 Bad Request` due to malformed SRI header syntax.
    BlockedMalformed,
    /// Rejected with HTTP `403 Forbidden` due to weak SRI algorithm below minimum threshold.
    BlockedWeakAlgorithm,
    /// Rejected with HTTP `422 Unprocessable Entity` due to digest mismatch against body or pin.
    BlockedMismatch,
    /// Rejected with HTTP `403 Forbidden` due to missing required SRI header.
    BlockedMissingRequired,
}

/// Configuration validation and global initialization errors for `hyperlane-plugin-subresource-integrity`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SriError {
    /// Path or extension rule pattern was malformed.
    InvalidPathRule(String),
    /// Reporting endpoint token contained non-token or whitespace characters.
    InvalidEndpoint(String),
    /// Pinned digest entry had an invalid path or malformed SRI digest list.
    InvalidDigestPin(String),
    /// Configured HTTP header name contained invalid RFC 9110 token bytes.
    InvalidHeaderName(String),
    /// Digest cache capacity was zero.
    InvalidCacheCapacity,
    /// Process-global plugin instance was already initialized.
    AlreadyInitialized,
}
