/// Typed W3C Permissions-Policy feature directive identifier.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum PermissionsFeature {
    /// Camera device access (`camera`).
    Camera,
    /// Microphone device access (`microphone`).
    Microphone,
    /// Geolocation API access (`geolocation`).
    Geolocation,
    /// Payment Request API access (`payment`).
    Payment,
    /// WebUSB API access (`usb`).
    Usb,
    /// Fullscreen API access (`fullscreen`).
    Fullscreen,
    /// Media autoplay access (`autoplay`).
    Autoplay,
    /// Async Clipboard read access (`clipboard-read`).
    ClipboardRead,
    /// Async Clipboard write access (`clipboard-write`).
    ClipboardWrite,
    /// Screen Capture API access (`display-capture`).
    DisplayCapture,
    /// Accelerometer sensor access (`accelerometer`).
    Accelerometer,
    /// Gyroscope sensor access (`gyroscope`).
    Gyroscope,
    /// Magnetometer sensor access (`magnetometer`).
    Magnetometer,
    /// Topics API access (`browsing-topics`).
    BrowsingTopics,
    /// Legacy FLoC interest-cohort opt-out (`interest-cohort`).
    InterestCohort,
    /// Custom W3C Permissions-Policy token (lowercase ASCII `[a-z0-9-]`).
    Custom(String),
}

/// Structured allowlist assigned to a [`PermissionsFeature`] directive.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PermissionsAllowlist {
    /// Disallow the feature for all origins (`()`).
    None,
    /// Allow the feature only for the document's own origin (`(self)`).
    SelfOnly,
    /// Allow the feature for all origins including cross-origin iframes (`*`).
    Any,
    /// Allow the feature only for the listed explicit origins (`("https://a.example")`).
    Origins(Vec<String>),
    /// Allow the feature for `self` plus the listed explicit origins (`(self "https://a.example")`).
    SelfAndOrigins(Vec<String>),
}

/// W3C `Cross-Origin-Opener-Policy` (`COOP`) directive values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CoopPolicy {
    /// Default browsing context group sharing (`unsafe-none`).
    UnsafeNone,
    /// Isolate top-level window while allowing popups (`same-origin-allow-popups`).
    SameOriginAllowPopups,
    /// Strictly isolate browsing context group to same-origin (`same-origin`).
    SameOrigin,
}

/// W3C `Cross-Origin-Embedder-Policy` (`COEP`) directive values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CoepPolicy {
    /// Allow loading cross-origin resources without CORP/CORS (`unsafe-none`).
    UnsafeNone,
    /// Require CORP or CORS on every cross-origin subresource (`require-corp`).
    RequireCorp,
    /// Load cross-origin no-cors subresources without credentials (`credentialless`).
    Credentialless,
}

/// W3C `Cross-Origin-Resource-Policy` (`CORP`) directive values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CorpPolicy {
    /// Allow loading only from the same site (`same-site`).
    SameSite,
    /// Allow loading only from the exact same origin (`same-origin`).
    SameOrigin,
    /// Allow loading from any origin (`cross-origin`).
    CrossOrigin,
}

/// Built-in enterprise browser-sandbox preset bundles.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum PermissionsPolicyPreset {
    /// Locks down all sensitive browser APIs to `()`, with `COOP: same-origin`, `CORP: same-origin`, and `Origin-Agent-Cluster: ?1`.
    Strict,
    /// Balanced production baseline allowing `(self)` for fullscreen/autoplay/clipboard-write and `()` for sensors/hardware/payment.
    #[default]
    Standard,
    /// Full Cross-Origin Isolation (`COOP: same-origin`, `COEP: require-corp`, `CORP: same-origin`, `Origin-Agent-Cluster: ?1`) enabling `SharedArrayBuffer` and WebAssembly threads.
    CrossOriginIsolated,
}

/// Operating mode governing Fetch Metadata cross-origin request enforcement.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum PermissionsPolicyMode {
    /// Actively reject disallowed cross-site Fetch Metadata requests with `403 Forbidden`.
    #[default]
    Enforce,
    /// Record `fetch_metadata_monitored` telemetry without blocking requests.
    Monitor,
}

/// Per-request outcome stored in [`hyperlane::Context`] by [`crate::PermissionsPolicyRequestHook`] and [`crate::PermissionsPolicyResponseHook`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PermissionsPolicyDecision {
    /// Fetch Metadata check permitted the incoming request.
    FetchMetadataAllowed,
    /// Fetch Metadata check blocked the incoming request (`403 Forbidden` in `Enforce` mode).
    FetchMetadataBlocked,
    /// Fetch Metadata check detected a policy violation in `Monitor` mode and allowed the request through.
    FetchMetadataMonitored,
    /// Default browser-sandbox policy headers were applied to the response.
    Applied,
    /// A matching path-prefix policy override was applied to the response.
    Overridden,
    /// Request or response matched an exclusion, skip override, or already-set header skip rule.
    Skipped,
}

/// Configuration or initialization error returned by [`crate::PermissionsPolicyEngine::try_new`] and [`crate::PermissionsPolicyPlugin::init`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PermissionsPolicyError {
    /// A custom Permissions-Policy directive name is empty or contains non-token characters.
    InvalidDirective(String),
    /// An allowlist origin or trusted Fetch Metadata origin is empty, lacks an `http(s)://` scheme, or contains whitespace/control characters.
    InvalidOrigin(String),
    /// A configured `Document-Policy` header value is empty or contains non-printable ASCII or control characters.
    InvalidDocumentPolicy,
    /// An excluded path, excluded prefix, or path override prefix does not start with `'/'` or contains control characters.
    InvalidPath(String),
    /// [`crate::PermissionsPolicyPlugin::init`] was called after the global singleton was already installed.
    AlreadyInitialized,
}
