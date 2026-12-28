/// Fetch/WHATWG `Cross-Origin-Resource-Policy` header directive.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum CorpDirective {
    /// Permits only exact same-origin requests (`Cross-Origin-Resource-Policy: same-origin`).
    #[default]
    SameOrigin,
    /// Permits same-origin and same-site (eTLD+1) requests (`Cross-Origin-Resource-Policy: same-site`).
    SameSite,
    /// Permits cross-origin resource loading (`Cross-Origin-Resource-Policy: cross-origin`).
    CrossOrigin,
}

/// Curated enterprise configuration presets for [`CorpConfig`].
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum CorpPreset {
    /// Enforces `same-origin` globally with `Vary: Origin, Sec-Fetch-Site` and strict malformed-header rejection.
    #[default]
    StrictSameOrigin,
    /// Enforces `same-site` globally with `/assets` scoped to `same-site` and `/public` scoped to `cross-origin`.
    SameSiteAssets,
    /// Emits `cross-origin` globally for public CDN assets while keeping `/api` locked to `same-origin`.
    PublicCdnCrossOrigin,
    /// Enforces `same-origin` with strict `Sec-Fetch-Dest` script/iframe/object/embed isolation for sensitive APIs.
    ApiIsolated,
    /// Evaluates `same-origin` rules in non-blocking `monitor_only` audit mode for safe production rollouts.
    MonitorAudit,
}

/// Path matching mode for [`CorpPathRule`].
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum CorpPathMatchKind {
    /// Matches an exact normalized path (for example `"/api/v1/token"`).
    #[default]
    Exact,
    /// Matches a segment-bounded path prefix (for example `"/assets"` matches `"/assets"` and `"/assets/app.js"`).
    Prefix,
}

/// Per-request enforcement decision recorded inside [`CorpSummary`].
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum CorpDecision {
    /// Request permitted under the active `Cross-Origin-Resource-Policy` directive.
    #[default]
    Allowed,
    /// Request permitted via a configured trusted origin or trusted site allowlist entry.
    AllowedTrusted,
    /// Request bypassed because the middleware is disabled or the path matched an exclusion.
    Bypassed,
    /// Request violated the active policy and was rejected with `403 Forbidden` or `400 Bad Request`.
    Blocked,
    /// Request violated the active policy in `monitor_only` mode and was allowed through for auditing.
    MonitorBlocked,
}

/// Specific reason a request violated or passed CORP policy inspection.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum CorpViolationReason {
    /// No policy violation occurred.
    #[default]
    None,
    /// `Sec-Fetch-Site: cross-site` or cross-site `Origin`/`Referer` violated `same-origin` or `same-site`.
    CrossSiteBlocked,
    /// `Sec-Fetch-Site: same-site` or subdomain `Origin`/`Referer` violated `same-origin`.
    SameSiteBlocked,
    /// Opaque `Origin: null` was rejected under `same-origin` or `same-site`.
    NullOriginBlocked,
    /// Request matched a blocked `Sec-Fetch-Mode` or `Sec-Fetch-Dest` policy constraint.
    FetchConstraintBlocked,
    /// Malformed `Sec-Fetch-Site`, `Origin`, `Referer`, or `Host` header rejected with `400 Bad Request`.
    MalformedHeader,
}

/// Configuration validation or process-wide initialization error for `hyperlane-plugin-cross-origin-resource-policy`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CorpError {
    /// Configured path rule or exclusion did not start with `'/'` or contained invalid header bytes.
    InvalidPath(String),
    /// Configured trusted origin was malformed or lacked an `http://`/`https://` authority.
    InvalidOrigin(String),
    /// Configured trusted site hostname was empty or contained invalid host bytes.
    InvalidSite(String),
    /// Configured `Sec-Fetch-Mode` or `Sec-Fetch-Dest` token was empty or contained invalid bytes.
    InvalidToken(String),
    /// Configured rejection body or content-type exceeded bounds or contained control bytes.
    InvalidRejectConfig,
    /// [`CorpPlugin::init`] was invoked after a global engine was already installed.
    AlreadyInitialized,
}

/// Parsed W3C `Sec-Fetch-Site` classification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SecFetchSite {
    /// Exact same origin (`same-origin`).
    SameOrigin,
    /// Same registrable site (`same-site`).
    SameSite,
    /// Cross-site request (`cross-site`).
    CrossSite,
    /// Direct user-initiated navigation (`none`).
    None,
    /// Unrecognized or malformed `Sec-Fetch-Site` token.
    Invalid,
}

/// Staged HTTP/1.1 frozen rejection wire variant carried from `try_handle_sync` to async `handle`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PendingWireKind {
    /// No pending async wire flush.
    None,
    /// Frozen HTTP/1.1 `403 Forbidden` full response for active directive.
    Forbidden403(CorpDirective),
    /// Frozen HTTP/1.1 `403 Forbidden` `HEAD` response for active directive.
    Forbidden403Head(CorpDirective),
    /// Frozen HTTP/1.1 `400 Bad Request` full response for active directive.
    Malformed400(CorpDirective),
    /// Frozen HTTP/1.1 `400 Bad Request` `HEAD` response for active directive.
    Malformed400Head(CorpDirective),
    /// Structured non-HTTP/1.1 (`HTTP/2`/`HTTP/3`) response already populated in `ctx.response`.
    Structured,
}
