/// Operating mode governing [`EarlyHintsPlugin`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum EarlyHintsMode {
    /// Emits `103 Early Hints` wire frames and optional `Link` response headers.
    #[default]
    Enabled,
    /// Evaluates routing and gating rules and records telemetry without writing wire bytes.
    Monitor,
}

/// RFC 8288 link relation types supported for `103 Early Hints`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum EarlyHintsRel {
    /// `rel=preload` — high-priority subresource preload.
    #[default]
    Preload,
    /// `rel=preconnect` — early DNS + TCP + TLS connection warm-up.
    Preconnect,
    /// `rel=modulepreload` — ES module graph preload.
    ModulePreload,
    /// `rel=dns-prefetch` — speculative DNS resolution.
    DnsPrefetch,
}

/// Fetch destination (`as=...`) parameter values for `rel=preload` links.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EarlyHintsAs {
    /// Stylesheet resource (`as=style`).
    Style,
    /// Classic or module script (`as=script`).
    Script,
    /// Web font resource (`as=font`).
    Font,
    /// Image resource (`as=image`).
    Image,
    /// Generic fetch/XHR resource (`as=fetch`).
    Fetch,
    /// HTML document (`as=document`).
    Document,
    /// Audio resource (`as=audio`).
    Audio,
    /// Video resource (`as=video`).
    Video,
    /// WebVTT media track (`as=track`).
    Track,
    /// Web worker script (`as=worker`).
    Worker,
}

/// CORS credentials mode (`crossorigin`) parameter for preloaded resources.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EarlyHintsCrossOrigin {
    /// Anonymous CORS fetch (`crossorigin`).
    Anonymous,
    /// Credentialed CORS fetch (`crossorigin=use-credentials`).
    UseCredentials,
}

/// Priority hint (`fetchpriority=...`) parameter for preloaded resources.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EarlyHintsFetchPriority {
    /// High fetch priority (`fetchpriority=high`).
    High,
    /// Low fetch priority (`fetchpriority=low`).
    Low,
    /// Browser-determined default priority (`fetchpriority=auto`).
    Auto,
}

/// Evaluation outcome recorded for a request passing through [`EarlyHintsEngine`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EarlyHintsOutcome {
    /// Matched a rule and emitted (or in monitor mode, would emit) Early Hints.
    Emitted,
    /// Skipped because the HTTP method is not permitted (`GET` / optional `HEAD`).
    SkippedMethod,
    /// Skipped because no exact or prefix route rule matched the request path.
    SkippedRoute,
    /// Skipped by client capability, `Accept`, `Sec-Fetch-Dest`, XHR, bot, or duplicate-hint filter.
    SkippedFilter,
}

/// Configuration and initialization errors returned by [`EarlyHintsPlugin`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EarlyHintsError {
    /// A rule path was empty or did not begin with `/`.
    InvalidPath,
    /// A rule contained zero links.
    EmptyLinks,
    /// A rule exceeded [`EarlyHintsConfig::get_max_links_per_rule`].
    TooManyLinks,
    /// A link URI was empty or contained CTL, CR/LF, whitespace, or angle brackets.
    InvalidUri,
    /// A link parameter (`type`, `imagesrcset`, or `imagesizes`) contained CTL or quote/escape bytes.
    InvalidParameter,
    /// Two exact rules or two prefix rules registered the same normalized path.
    DuplicateRoute,
    /// `max_links_per_rule` was configured as zero.
    ZeroMaxLinks,
    /// [`EarlyHintsPlugin::init`] was called after already being initialized.
    AlreadyInitialized,
}
