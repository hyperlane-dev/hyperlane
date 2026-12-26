use super::*;

/// Operating mode controlling whether [`HstsEngine`] enforces headers and redirects or only records telemetry.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum HstsMode {
    /// Emits `Strict-Transport-Security` (and optional `Alt-Svc`) headers and performs configured HTTP-to-HTTPS redirects.
    #[default]
    Enforce,
    /// Evaluates requests and records telemetry (`monitored_plaintext`, `excluded_host`, `excluded_path`) without redirecting or emitting headers.
    Monitor,
}

/// Predefined RFC 6797 HSTS policy presets for rapid configuration via [`HstsConfig::from_preset`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HstsPreset {
    /// 1-year `max-age=31536000` without `includeSubDomains` or `preload`.
    Standard,
    /// 2-year `max-age=63072000; includeSubDomains; preload` meeting hstspreload.org submission requirements.
    PreloadReady,
    /// Explicit HSTS opt-out (`max-age=0`) instructing user agents to remove a cached HSTS entry.
    Disable,
}

/// HTTP redirect status code emitted when upgrading plaintext HTTP requests to HTTPS.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum HstsRedirectStatus {
    /// `301 Moved Permanently`.
    #[default]
    MovedPermanently,
    /// `308 Permanent Redirect` (preserves HTTP method and request body).
    PermanentRedirect,
}

/// Outcome returned by [`HstsEngine::evaluate_request`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HstsDecision {
    /// Request proceeded normally (HTTPS request or HTTP redirect disabled).
    Continue,
    /// Plaintext HTTP request matched redirect policy and staged a validated HTTPS `Location` target.
    Redirected,
    /// Plaintext HTTP request matched redirect policy while running in [`HstsMode::Monitor`].
    MonitoredPlaintext,
    /// Request host was excluded by `excluded_hosts` or not present in `allowed_hosts`.
    ExcludedHost,
    /// Request path matched an exact path or segment-bounded prefix in `excluded_paths` / `excluded_prefixes`.
    ExcludedPath,
    /// Plaintext redirect was skipped because the incoming `Host` or request target failed sanitization.
    Skipped,
}

/// Configuration validation and plugin lifecycle errors.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HstsConfigError {
    /// A configured allowed or excluded host entry was empty, malformed, or contained unsafe bytes.
    InvalidHost,
    /// A configured excluded path or prefix did not start with `/` or contained control/whitespace bytes.
    InvalidPath,
    /// `https_port` was zero.
    InvalidPort,
    /// A configured `Alt-Svc` header value was empty, too long, or contained control bytes.
    InvalidAltSvc,
    /// `preload` was enabled without `include_sub_domains = true` and `max_age_secs >= 31_536_000`.
    PreloadRequirementsNotMet,
    /// [`HstsPlugin::init`] was called after an engine was already installed.
    AlreadyInitialized,
}
