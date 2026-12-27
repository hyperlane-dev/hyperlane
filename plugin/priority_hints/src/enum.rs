/// High-level semantic priority tier mapped onto RFC 9218 urgency levels `0..=7`.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum PriorityClass {
    /// Highest scheduling priority (`u=0..=1`, for example critical HTML documents or auth endpoints).
    Critical,
    /// Elevated scheduling priority (`u=2`, for example render-blocking CSS, JS modules, or fonts).
    High,
    /// RFC 9218 default scheduling priority (`u=3`, for example standard API JSON responses).
    #[default]
    Normal,
    /// Reduced scheduling priority (`u=4..=5`, for example images or non-critical assets).
    Low,
    /// Lowest background priority (`u=6..=7`, for example bulk downloads, media streams, or prefetch).
    Background,
}

/// Policy controlling how incoming client `Priority` headers merge with server-computed priority.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum PriorityMergePolicy {
    /// Honors a valid client `Priority` header whenever present, falling back to server classification.
    #[default]
    ClientPreferred,
    /// Always enforces the server-computed priority (path rule, content type, extension, or default).
    ServerOverride,
    /// Honors the client `Priority` header while clamping its urgency within `[min_urgency, max_urgency]`.
    ClampUrgency,
}

/// Provenance recording which source produced the final resolved [`HttpPriority`](crate::HttpPriority).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum PrioritySource {
    /// Derived from [`PriorityHintsConfig::get_default_priority`](crate::PriorityHintsConfig::get_default_priority).
    #[default]
    Default,
    /// Parsed directly from the incoming RFC 9218 `Priority` request header.
    ClientHeader,
    /// Matched a configured longest-prefix [`PriorityPathRule`](crate::PriorityPathRule).
    PathRule,
    /// Classified from the response `Content-Type` header (custom rule or built-in MIME map).
    ContentType,
    /// Classified from the request path file extension (custom rule or built-in extension map).
    FileExtension,
    /// Explicitly overridden during request handling via [`PriorityHintsPlugin::set_priority`](crate::PriorityHintsPlugin::set_priority).
    ManualOverride,
}

/// Configuration validation and initialization errors for `hyperlane-plugin-priority-hints`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PriorityHintsError {
    /// Supplied RFC 9218 urgency exceeded [`PRIORITY_MAX_URGENCY`](crate::PRIORITY_MAX_URGENCY) (`7`).
    InvalidUrgency(u8),
    /// Configured `min_urgency` exceeded `max_urgency`.
    InvalidUrgencyRange,
    /// Configured path prefix did not start with `/` or contained control characters.
    InvalidPath(String),
    /// Configured response header name was empty or contained invalid RFC 9110 `tchar` bytes.
    InvalidHeaderName(String),
    /// Configured `Content-Type` rule prefix was empty or contained control characters.
    InvalidContentType(String),
    /// Configured file extension rule was empty or contained invalid characters.
    InvalidExtension(String),
    /// [`PriorityHintsPlugin::init`](crate::PriorityHintsPlugin::init) was invoked more than once.
    AlreadyInitialized,
}
