/// Validation and lifecycle errors returned by [`FetchMetadataEngine`] and [`FetchMetadataPlugin`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FetchMetadataError {
    /// A path exemption rule was empty, missing a leading `/`, or contained unsafe bytes.
    InvalidPathRule(String),
    /// A configured rejection status code fell outside `400..=599`.
    InvalidRejectStatus(usize),
    /// A configured rejection `Content-Type` header value was empty or contained unsafe control bytes.
    InvalidHeaderValue(String),
    /// A path exemption or custom allow rule specified an empty HTTP method bitmask.
    EmptyRuleFilter,
    /// [`FetchMetadataPlugin::init`] was called more than once in the same process.
    AlreadyInitialized,
}

/// Typed representation of the W3C `Sec-Fetch-Site` request header.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum FetchSite {
    /// Request originated from the exact same scheme, host, and port (`same-origin`).
    SameOrigin,
    /// Request originated from a different origin within the same registrable site (`same-site`).
    SameSite,
    /// Request originated from a distinct cross-site origin (`cross-site`).
    CrossSite,
    /// Direct user-initiated navigation such as bookmark or address bar entry (`none`).
    None,
    /// Unrecognized `Sec-Fetch-Site` token.
    Unknown,
}

/// Typed representation of the W3C `Sec-Fetch-Mode` request header.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum FetchMode {
    /// Top-level or nested document navigation (`navigate`).
    Navigate,
    /// Cross-origin resource sharing fetch (`cors`).
    Cors,
    /// No-CORS subresource request such as images, scripts, or stylesheets (`no-cors`).
    NoCors,
    /// Strict same-origin fetch (`same-origin`).
    SameOrigin,
    /// WebSocket handshake request (`websocket`).
    Websocket,
    /// Unrecognized `Sec-Fetch-Mode` token.
    Unknown,
}

/// Typed representation of the W3C `Sec-Fetch-Dest` request header.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum FetchDest {
    /// Top-level HTML document (`document`).
    Document,
    /// `<object>` element destination (`object`).
    Object,
    /// `<embed>` element destination (`embed`).
    Embed,
    /// `<iframe>` element destination (`iframe`).
    Iframe,
    /// `<script>` element destination (`script`).
    Script,
    /// `<img>` or CSS image destination (`image`).
    Image,
    /// `<link rel="stylesheet">` destination (`style`).
    Style,
    /// `<audio>` element destination (`audio`).
    Audio,
    /// `<video>` element destination (`video`).
    Video,
    /// `@font-face` font resource (`font`).
    Font,
    /// Generic `fetch()`, `XMLHttpRequest`, or `sendBeacon()` destination (`empty`).
    Empty,
    /// Dedicated Web Worker script (`worker`).
    Worker,
    /// Shared Web Worker script (`sharedworker`).
    SharedWorker,
    /// Service Worker script (`serviceworker`).
    ServiceWorker,
    /// Web App Manifest (`manifest`).
    Manifest,
    /// Legacy `<frame>` destination (`frame`).
    Frame,
    /// Browser reporting endpoint (`report`).
    Report,
    /// Unrecognized `Sec-Fetch-Dest` token.
    Unknown,
}

/// Policy enforcement mode for [`FetchMetadataEngine`].
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum FetchMetadataMode {
    /// Blocks policy violations with the configured rejection status (default `403 Forbidden`).
    #[default]
    Enforce,
    /// Records violation decisions and telemetry without blocking requests.
    ReportOnly,
}

/// Predefined W3C Fetch Metadata Resource Isolation Policy profiles.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum FetchMetadataPreset {
    /// Allows only `same-origin` and direct (`none`) requests; denies `same-site` and cross-site navigation.
    Strict,
    /// Standard W3C Resource Isolation Policy: allows `same-origin`, `same-site`, direct (`none`), and safe top-level `GET`/`HEAD` navigations.
    #[default]
    StandardNavigation,
    /// Hardened API profile: allows only `same-origin` and direct (`none`) requests, denying cross-site navigations and `same-site` subresources.
    ApiOnly,
}

/// Path matching strategy for a [`FetchMetadataPathRule`].
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum FetchMetadataPathMatch {
    /// Matches only the exact normalized request path.
    Exact,
    /// Matches the prefix itself or any child path separated by `/`.
    Prefix,
}

/// Evaluation decision produced by [`FetchMetadataEngine::evaluate`].
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum FetchMetadataDecision {
    /// Allowed because `Sec-Fetch-Site` is `same-origin`.
    AllowSameOrigin,
    /// Allowed because `Sec-Fetch-Site` is `same-site` and permitted by policy.
    AllowSameSite,
    /// Allowed because `Sec-Fetch-Site` is `none` (direct user-initiated navigation).
    AllowDirectNavigation,
    /// Allowed because the request is a safe cross-site top-level `GET`/`HEAD` `navigate` to a non-embeddable destination.
    AllowNavigation,
    /// Allowed because the request is a CORS preflight (`OPTIONS` with `Origin` and `Access-Control-Request-Method`).
    AllowCorsPreflight,
    /// Allowed because `Sec-Fetch-Site` was absent and `allow_missing_headers` is enabled.
    AllowMissingHeaders,
    /// Allowed because the request matched an exact or segment-bounded prefix exemption rule.
    AllowExemptPath,
    /// Allowed because the request matched an explicit [`FetchMetadataAllowRule`].
    AllowCustomRule,
    /// Blocked because the cross-site or disallowed same-site request violated Resource Isolation Policy.
    BlockCrossSite,
    /// Blocked because `Sec-Fetch-Site` was absent while `allow_missing_headers` is disabled.
    BlockMissingHeaders,
    /// Blocked because `Sec-Fetch-Site` contained an unrecognized token.
    BlockInvalidSite,
}
