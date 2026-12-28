use super::*;

/// Formats [`ClickjackingGuardError`] with clear human-readable diagnostics.
impl Display for ClickjackingGuardError {
    /// Writes a descriptive error message to `f`.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting status.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPath(raw) => write!(f, "{ERR_INVALID_PATH}{raw}"),
            Self::InvalidOrigin(raw) => write!(f, "{ERR_INVALID_ORIGIN}{raw}"),
            Self::InvalidReportGroup(raw) => write!(f, "{ERR_INVALID_REPORT_GROUP}{raw}"),
            Self::EmptyAllowOrigins => f.write_str(ERR_EMPTY_ALLOW_ORIGINS),
            Self::AlreadyInitialized => f.write_str(ERR_ALREADY_INITIALIZED),
        }
    }
}

/// Marks [`ClickjackingGuardError`] as a standard Rust error type.
impl Error for ClickjackingGuardError {}

/// Formats [`ClickjackingGuardEngine`] concisely without dumping internal lookup tables.
impl Debug for ClickjackingGuardEngine {
    /// Writes key engine summary fields to `f`.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting status.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let Self { inner } = self;
        f.debug_struct(DEBUG_ENGINE_NAME)
            .field(DEBUG_FIELD_ENABLED, &inner.default_rule.enabled)
            .field(DEBUG_FIELD_POLICY, &inner.default_rule.policy_kind)
            .field(DEBUG_FIELD_RULE_COUNT, &inner.path_rules.len())
            .finish()
    }
}

/// Fluent builder methods for [`ClickjackingPathRule`].
impl ClickjackingPathRule {
    /// Creates a new enabled segment-bounded [`ClickjackingPathRule`] for `prefix`.
    ///
    /// # Arguments
    ///
    /// - `P` - Segment-bounded path prefix starting with `/` (for example `"/embed"`).
    ///
    /// # Returns
    ///
    /// - `Self` - Path rule inheriting unspecified settings from [`ClickjackingGuardConfig`].
    pub fn new<P>(prefix: P) -> Self
    where
        P: Into<String>,
    {
        Self {
            prefix: prefix.into(),
            enabled: true,
            policy: None,
            inspect_request_framing: None,
            monitor_only: None,
            html_only: None,
            overwrite_existing: None,
            report_to: None,
        }
    }

    /// Sets whether clickjacking guard inspection and header enforcement is enabled for this prefix.
    ///
    /// # Arguments
    ///
    /// - `bool` - `false` bypasses the guard for matching paths.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    pub fn with_enabled(mut self, enabled: bool) -> Self {
        self.set_enabled(enabled);
        self
    }

    /// Overrides the framing protection [`ClickjackingPolicy`] for this prefix.
    ///
    /// # Arguments
    ///
    /// - `ClickjackingPolicy` - Policy enforced on matching paths.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    pub fn with_policy(mut self, policy: ClickjackingPolicy) -> Self {
        self.set_policy(Some(policy));
        self
    }

    /// Overrides request-phase Fetch Metadata / `Origin` / `Referer` framing inspection for this prefix.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether to inspect incoming framing requests.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    pub fn with_inspect_request_framing(mut self, inspect: bool) -> Self {
        self.set_inspect_request_framing(Some(inspect));
        self
    }

    /// Overrides non-blocking `monitor_only` mode for this prefix.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` audits violations without blocking.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    pub fn with_monitor_only(mut self, monitor_only: bool) -> Self {
        self.set_monitor_only(Some(monitor_only));
        self
    }

    /// Overrides HTML-only response header filtering for this prefix.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` applies framing headers only to `text/html` and `application/xhtml+xml` responses.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    pub fn with_html_only(mut self, html_only: bool) -> Self {
        self.set_html_only(Some(html_only));
        self
    }

    /// Overrides whether pre-existing `X-Frame-Options` and CSP `frame-ancestors` headers are replaced.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` replaces existing framing headers/directives.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    pub fn with_overwrite_existing(mut self, overwrite: bool) -> Self {
        self.set_overwrite_existing(Some(overwrite));
        self
    }

    /// Overrides the `report-to` endpoint group token for this prefix.
    ///
    /// # Arguments
    ///
    /// - `G` - Valid RFC 9110 `tchar` endpoint group name.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    pub fn with_report_to<G>(mut self, group: G) -> Self
    where
        G: Into<String>,
    {
        self.set_report_to(Some(group.into()));
        self
    }
}

/// Default enterprise configuration (`SameOriginDefault` preset).
impl Default for ClickjackingGuardConfig {
    /// Constructs a [`ClickjackingGuardConfig`] using [`ClickjackingGuardPreset::SameOriginDefault`].
    ///
    /// # Returns
    ///
    /// - `Self` - Balanced enterprise same-origin configuration.
    fn default() -> Self {
        Self::from_preset(ClickjackingGuardPreset::SameOriginDefault)
    }
}

/// Preset constructors and fluent builders for [`ClickjackingGuardConfig`].
impl ClickjackingGuardConfig {
    /// Builds a [`ClickjackingGuardConfig`] from a curated enterprise [`ClickjackingGuardPreset`].
    ///
    /// # Arguments
    ///
    /// - `ClickjackingGuardPreset` - Security preset profile.
    ///
    /// # Returns
    ///
    /// - `Self` - Pre-configured [`ClickjackingGuardConfig`].
    pub fn from_preset(preset: ClickjackingGuardPreset) -> Self {
        let mut cfg: Self = Self {
            enabled: true,
            policy: ClickjackingPolicy::SameOrigin,
            allow_self_with_origins: true,
            emit_x_frame_options: true,
            emit_csp_frame_ancestors: true,
            emit_legacy_allow_from: false,
            inspect_request_framing: true,
            monitor_only: false,
            overwrite_existing: false,
            html_only: false,
            report_to: None,
            report_only_origins: Vec::new(),
            emit_diagnostic_header: false,
            path_rules: Vec::new(),
            excluded_paths: Vec::new(),
            excluded_prefixes: Vec::new(),
        };
        match preset {
            ClickjackingGuardPreset::StrictDeny => {
                cfg.set_policy(ClickjackingPolicy::Deny)
                    .set_overwrite_existing(true)
                    .set_emit_diagnostic_header(true);
            }
            ClickjackingGuardPreset::SameOriginDefault => {}
            ClickjackingGuardPreset::PartnerEmbed(origins) => {
                cfg.set_policy(ClickjackingPolicy::AllowOrigins(origins))
                    .set_allow_self_with_origins(true);
            }
            ClickjackingGuardPreset::AuditReportOnly => {
                cfg.set_policy(ClickjackingPolicy::ReportOnly)
                    .set_monitor_only(true)
                    .set_emit_diagnostic_header(true);
            }
            ClickjackingGuardPreset::Disabled => {
                cfg.set_enabled(false)
                    .set_policy(ClickjackingPolicy::Disabled);
            }
        }
        cfg
    }

    /// Sets whether the clickjacking guard is enabled.
    ///
    /// # Arguments
    ///
    /// - `bool` - Enabled flag.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_enabled(mut self, enabled: bool) -> Self {
        self.set_enabled(enabled);
        self
    }

    /// Sets the primary [`ClickjackingPolicy`].
    ///
    /// # Arguments
    ///
    /// - `ClickjackingPolicy` - Framing protection policy.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_policy(mut self, policy: ClickjackingPolicy) -> Self {
        self.set_policy(policy);
        self
    }

    /// Controls whether `'self'` is included alongside configured origins in `frame-ancestors`.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` prepends `'self'` before partner origins.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_allow_self_with_origins(mut self, allow_self: bool) -> Self {
        self.set_allow_self_with_origins(allow_self);
        self
    }

    /// Controls whether `X-Frame-Options` is emitted on responses.
    ///
    /// # Arguments
    ///
    /// - `bool` - Emit `X-Frame-Options` flag.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_emit_x_frame_options(mut self, emit: bool) -> Self {
        self.set_emit_x_frame_options(emit);
        self
    }

    /// Controls whether `Content-Security-Policy` (`frame-ancestors`) is emitted or merged.
    ///
    /// # Arguments
    ///
    /// - `bool` - Emit CSP `frame-ancestors` flag.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_emit_csp_frame_ancestors(mut self, emit: bool) -> Self {
        self.set_emit_csp_frame_ancestors(emit);
        self
    }

    /// Opts into legacy `X-Frame-Options: ALLOW-FROM <first-origin>` emission for `AllowOrigins`.
    ///
    /// # Arguments
    ///
    /// - `bool` - Legacy `ALLOW-FROM` compatibility flag.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_emit_legacy_allow_from(mut self, emit_legacy: bool) -> Self {
        self.set_emit_legacy_allow_from(emit_legacy);
        self
    }

    /// Controls whether request-phase `Sec-Fetch-Dest`/`Sec-Fetch-Site`/`Origin`/`Referer` inspection runs.
    ///
    /// # Arguments
    ///
    /// - `bool` - Request-phase inspection flag.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_inspect_request_framing(mut self, inspect: bool) -> Self {
        self.set_inspect_request_framing(inspect);
        self
    }

    /// Enables or disables non-blocking `monitor_only` audit mode on request-phase violations.
    ///
    /// # Arguments
    ///
    /// - `bool` - Monitor-only flag.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_monitor_only(mut self, monitor_only: bool) -> Self {
        self.set_monitor_only(monitor_only);
        self
    }

    /// Controls whether existing `X-Frame-Options` and CSP `frame-ancestors` directives are overwritten.
    ///
    /// # Arguments
    ///
    /// - `bool` - Overwrite flag.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_overwrite_existing(mut self, overwrite: bool) -> Self {
        self.set_overwrite_existing(overwrite);
        self
    }

    /// Restricts response header injection to `text/html` and `application/xhtml+xml` responses.
    ///
    /// # Arguments
    ///
    /// - `bool` - HTML-only filter flag.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_html_only(mut self, html_only: bool) -> Self {
        self.set_html_only(html_only);
        self
    }

    /// Sets the `report-to` endpoint group token appended to `ReportOnly` or CSP headers.
    ///
    /// # Arguments
    ///
    /// - `G` - Valid RFC 9110 `tchar` endpoint group name.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_report_to<G>(mut self, group: G) -> Self
    where
        G: Into<String>,
    {
        self.set_report_to(Some(group.into()));
        self
    }

    /// Appends an allowed origin for [`ClickjackingPolicy::ReportOnly`] reporting evaluation.
    ///
    /// # Arguments
    ///
    /// - `O` - Origin string (for example `"https://partner.example.com"`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_report_only_origin<O>(mut self, origin: O) -> Self
    where
        O: Into<String>,
    {
        self.get_mut_report_only_origins().push(origin.into());
        self
    }

    /// Enables or disables emission of the `X-Clickjacking-Guard` diagnostic response header.
    ///
    /// # Arguments
    ///
    /// - `bool` - Emit diagnostic header flag.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_emit_diagnostic_header(mut self, emit: bool) -> Self {
        self.set_emit_diagnostic_header(emit);
        self
    }

    /// Appends a segment-bounded [`ClickjackingPathRule`] override.
    ///
    /// # Arguments
    ///
    /// - `ClickjackingPathRule` - Per-prefix policy rule.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_path_rule(mut self, rule: ClickjackingPathRule) -> Self {
        self.get_mut_path_rules().push(rule);
        self
    }

    /// Appends an exact request path excluded from clickjacking inspection and header injection.
    ///
    /// # Arguments
    ///
    /// - `P` - Exact request path starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_excluded_path<P>(mut self, path: P) -> Self
    where
        P: Into<String>,
    {
        self.get_mut_excluded_paths().push(path.into());
        self
    }

    /// Appends a segment-bounded request path prefix excluded from clickjacking protection.
    ///
    /// # Arguments
    ///
    /// - `P` - Segment-bounded path prefix starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_excluded_prefix<P>(mut self, prefix: P) -> Self
    where
        P: Into<String>,
    {
        self.get_mut_excluded_prefixes().push(prefix.into());
        self
    }
}

/// Internal rule compilation helpers.
impl CompiledClickjackingRule {
    /// Compiles a resolved policy configuration into frozen static header values and origin matchers.
    ///
    /// # Arguments
    ///
    /// - `RuleCompileInput<'_>` - Bundled compilation parameters for one default or path rule.
    ///
    /// # Returns
    ///
    /// - `ClickjackingGuardResult<Self>` - Compiled rule or validation error.
    pub(crate) fn compile(input: RuleCompileInput<'_>) -> ClickjackingGuardResult<Self> {
        let RuleCompileInput {
            prefix,
            enabled,
            policy,
            config,
            inspect_request_framing,
            monitor_only,
            html_only,
            overwrite_existing,
            report_to,
        } = input;
        let validated_report_to: Option<String> = match report_to {
            Some(group) => Some(validate_report_group(group)?),
            None => None,
        };
        let frozen_report_to_suffix: Option<Box<str>> = validated_report_to.map(|group: String| {
            let mut s: String = String::with_capacity(CSP_REPORT_TO_PREFIX.len() + group.len());
            s.push_str(CSP_REPORT_TO_PREFIX);
            s.push_str(&group);
            s.into_boxed_str()
        });
        let allow_self: bool = config.get_allow_self_with_origins();
        let emit_xfo: bool = config.get_emit_x_frame_options();
        let emit_csp: bool = config.get_emit_csp_frame_ancestors();
        let emit_legacy: bool = config.get_emit_legacy_allow_from();
        let mut allowed_origins: Vec<CompiledOriginRule> = Vec::new();
        let mut canonical_origins: Vec<String> = Vec::new();
        let policy_kind: CompiledPolicyKind = match policy {
            ClickjackingPolicy::Deny => CompiledPolicyKind::Deny,
            ClickjackingPolicy::SameOrigin => CompiledPolicyKind::SameOrigin,
            ClickjackingPolicy::AllowOrigins(origins) => {
                if origins.is_empty() {
                    return Err(ClickjackingGuardError::EmptyAllowOrigins);
                }
                for raw in origins {
                    let (is_https, host_pattern, port, is_wildcard, canonical): NormalizedOriginEntry =
                        normalize_allowed_origin(raw)?;
                    allowed_origins.push(CompiledOriginRule {
                        is_https,
                        host_pattern,
                        port,
                        is_wildcard,
                    });
                    canonical_origins.push(canonical);
                }
                CompiledPolicyKind::AllowOrigins
            }
            ClickjackingPolicy::ReportOnly => {
                for raw in config.get_report_only_origins() {
                    let (is_https, host_pattern, port, is_wildcard, canonical): NormalizedOriginEntry =
                        normalize_allowed_origin(raw)?;
                    allowed_origins.push(CompiledOriginRule {
                        is_https,
                        host_pattern,
                        port,
                        is_wildcard,
                    });
                    canonical_origins.push(canonical);
                }
                CompiledPolicyKind::ReportOnly
            }
            ClickjackingPolicy::Disabled => CompiledPolicyKind::Disabled,
        };
        let effective_enabled: bool = enabled && policy_kind != CompiledPolicyKind::Disabled;
        let policy_kind: CompiledPolicyKind = if effective_enabled {
            policy_kind
        } else {
            CompiledPolicyKind::Disabled
        };
        let frozen_xfo: Option<Box<str>> = if !emit_xfo {
            None
        } else {
            match policy_kind {
                CompiledPolicyKind::Deny => Some(X_FRAME_OPTIONS_DENY.into()),
                CompiledPolicyKind::SameOrigin => Some(X_FRAME_OPTIONS_SAMEORIGIN.into()),
                CompiledPolicyKind::AllowOrigins => {
                    if emit_legacy {
                        let first: &str = canonical_origins[0].as_str();
                        let mut val: String =
                            String::with_capacity(XFO_ALLOW_FROM_PREFIX.len() + first.len());
                        val.push_str(XFO_ALLOW_FROM_PREFIX);
                        val.push_str(first);
                        Some(val.into_boxed_str())
                    } else {
                        None
                    }
                }
                CompiledPolicyKind::ReportOnly | CompiledPolicyKind::Disabled => None,
            }
        };
        let frozen_frame_ancestors: Option<Box<str>> = if !emit_csp {
            None
        } else {
            match policy_kind {
                CompiledPolicyKind::Deny => Some(FRAME_ANCESTORS_NONE.into()),
                CompiledPolicyKind::SameOrigin => Some(FRAME_ANCESTORS_SELF.into()),
                CompiledPolicyKind::AllowOrigins => {
                    let mut val: String = String::from(CSP_FRAME_ANCESTORS_PREFIX);
                    let mut first_tok: bool = true;
                    if allow_self {
                        val.push_str(CSP_SELF_TOKEN);
                        first_tok = false;
                    }
                    for origin in &canonical_origins {
                        if !first_tok {
                            val.push(' ');
                        }
                        val.push_str(origin);
                        first_tok = false;
                    }
                    Some(val.into_boxed_str())
                }
                CompiledPolicyKind::ReportOnly => {
                    if canonical_origins.is_empty() {
                        let base: &str = if allow_self {
                            FRAME_ANCESTORS_SELF
                        } else {
                            FRAME_ANCESTORS_NONE
                        };
                        Some(base.into())
                    } else {
                        let mut val: String = String::from(CSP_FRAME_ANCESTORS_PREFIX);
                        let mut first_tok: bool = true;
                        if allow_self {
                            val.push_str(CSP_SELF_TOKEN);
                            first_tok = false;
                        }
                        for origin in &canonical_origins {
                            if !first_tok {
                                val.push(' ');
                            }
                            val.push_str(origin);
                            first_tok = false;
                        }
                        Some(val.into_boxed_str())
                    }
                }
                CompiledPolicyKind::Disabled => None,
            }
        };
        let frozen_csp_full: Option<Box<str>> =
            frozen_frame_ancestors.as_deref().map(|fa: &str| {
                if let Some(ref suffix) = frozen_report_to_suffix {
                    let mut full: String = String::with_capacity(fa.len() + suffix.len());
                    full.push_str(fa);
                    full.push_str(suffix);
                    full.into_boxed_str()
                } else {
                    Box::from(fa)
                }
            });
        let csp_header_name: &'static str = if policy_kind == CompiledPolicyKind::ReportOnly {
            HEADER_CONTENT_SECURITY_POLICY_REPORT_ONLY
        } else {
            CONTENT_SECURITY_POLICY
        };
        Ok(Self {
            prefix,
            enabled: effective_enabled,
            policy_kind,
            allow_self,
            inspect_request_framing,
            monitor_only: monitor_only || policy_kind == CompiledPolicyKind::ReportOnly,
            html_only,
            overwrite_existing,
            allowed_origins: allowed_origins.into_boxed_slice(),
            frozen_xfo,
            frozen_frame_ancestors,
            frozen_csp_full,
            frozen_report_to_suffix,
            csp_header_name,
        })
    }

    /// Evaluates whether an incoming frame-embedding request violates this rule's policy.
    ///
    /// # Arguments
    ///
    /// - `&ScannedFrameHeaders<'_>` - Single-pass extracted Fetch Metadata, `Origin`, `Referer`, and `Host` headers.
    ///
    /// # Returns
    ///
    /// - `Option<ClickjackingViolation>` - Detected framing violation, or `None` when permitted.
    #[inline]
    pub(crate) fn evaluate_frame_request(
        &self,
        scanned: &ScannedFrameHeaders<'_>,
    ) -> Option<ClickjackingViolation> {
        let Self {
            policy_kind,
            allow_self,
            allowed_origins,
            ..
        } = self;
        match policy_kind {
            CompiledPolicyKind::Deny => Some(ClickjackingViolation::FrameEmbeddingDenied),
            CompiledPolicyKind::SameOrigin => {
                if let Some(site) = scanned.sec_fetch_site {
                    let s: &str = site.trim_ascii();
                    if s.eq_ignore_ascii_case(FETCH_SITE_SAME_ORIGIN)
                        || s.eq_ignore_ascii_case(FETCH_SITE_NONE)
                    {
                        return None;
                    }
                    if s.eq_ignore_ascii_case(FETCH_SITE_CROSS_SITE)
                        || s.eq_ignore_ascii_case(FETCH_SITE_SAME_SITE)
                    {
                        return Some(ClickjackingViolation::CrossSiteFrameBlocked);
                    }
                }
                let raw_origin: &str = scanned.origin.or(scanned.referer)?;
                let Some(parsed) = parse_incoming_origin(raw_origin) else {
                    return Some(ClickjackingViolation::UntrustedFrameOrigin);
                };
                let Some(req_host) = scanned.host else {
                    return Some(ClickjackingViolation::UntrustedFrameOrigin);
                };
                if origin_matches_host(parsed, req_host) {
                    None
                } else {
                    Some(ClickjackingViolation::UntrustedFrameOrigin)
                }
            }
            CompiledPolicyKind::AllowOrigins | CompiledPolicyKind::ReportOnly => {
                if allowed_origins.is_empty() && !*allow_self {
                    return Some(ClickjackingViolation::FrameEmbeddingDenied);
                }
                if *allow_self && let Some(site) = scanned.sec_fetch_site {
                    let s: &str = site.trim_ascii();
                    if s.eq_ignore_ascii_case(FETCH_SITE_SAME_ORIGIN)
                        || s.eq_ignore_ascii_case(FETCH_SITE_NONE)
                    {
                        return None;
                    }
                }
                let raw_origin: &str = match scanned.origin.or(scanned.referer) {
                    Some(v) => v,
                    None => {
                        if let Some(site) = scanned.sec_fetch_site
                            && (site
                                .trim_ascii()
                                .eq_ignore_ascii_case(FETCH_SITE_CROSS_SITE)
                                || site.trim_ascii().eq_ignore_ascii_case(FETCH_SITE_SAME_SITE))
                        {
                            return Some(ClickjackingViolation::UntrustedFrameOrigin);
                        }
                        return None;
                    }
                };
                let Some(parsed) = parse_incoming_origin(raw_origin) else {
                    return Some(ClickjackingViolation::UntrustedFrameOrigin);
                };
                if *allow_self
                    && let Some(req_host) = scanned.host
                    && origin_matches_host(parsed, req_host)
                {
                    return None;
                }
                if allowed_origins
                    .iter()
                    .any(|rule: &CompiledOriginRule| origin_matches_rule(parsed, rule))
                {
                    return None;
                }
                Some(ClickjackingViolation::UntrustedFrameOrigin)
            }
            CompiledPolicyKind::Disabled => None,
        }
    }
}

/// Core internal lookup and enforcement methods for [`ClickjackingGuardEngineInner`].
impl ClickjackingGuardEngineInner {
    /// Returns the calling worker's cache-line-isolated telemetry stripe.
    ///
    /// # Returns
    ///
    /// - `&ClickjackingTelemetryStripe` - Active worker stripe.
    #[inline(always)]
    pub(crate) fn stripe(&self) -> &ClickjackingTelemetryStripe {
        let Self { telemetry, .. } = self;
        &telemetry[current_telemetry_stripe()]
    }

    /// Checks whether `path` is excluded via exact paths or segment-bounded prefixes using 256-bit prefilter masks.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when excluded.
    #[inline(always)]
    pub(crate) fn is_excluded(&self, path: &str) -> bool {
        let Self {
            excluded_small,
            excluded_set,
            excluded_prefixes,
            excluded_first_mask,
            has_root_exclusion,
            has_exclusions,
            ..
        } = self;
        if !*has_exclusions {
            return false;
        }
        let pb: &[u8] = path.as_bytes();
        if !*has_root_exclusion && (pb.len() < 2 || !mask256_contains(excluded_first_mask, pb[1])) {
            return false;
        }
        if let Some(set) = excluded_set {
            if set.contains(path) {
                return true;
            }
        } else {
            for exact in excluded_small.iter() {
                if exact.as_ref() == path {
                    return true;
                }
            }
        }
        for prefix in excluded_prefixes.iter() {
            if matches_segment_prefix(path, prefix.as_ref()) {
                return true;
            }
        }
        false
    }

    /// Resolves the active [`CompiledClickjackingRule`] for `path` (longest-prefix first, 256-bit prefilter accelerated).
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `&CompiledClickjackingRule` - Matching path rule or the default rule.
    #[inline(always)]
    pub(crate) fn resolve_rule(&self, path: &str) -> &CompiledClickjackingRule {
        let Self {
            default_rule,
            path_rules,
            path_rule_first_mask,
            has_root_path_rule,
            min_path_rule_len,
            ..
        } = self;
        let pb: &[u8] = path.as_bytes();
        if pb.len() < *min_path_rule_len {
            return default_rule;
        }
        if !*has_root_path_rule && !mask256_contains(path_rule_first_mask, pb[1]) {
            return default_rule;
        }
        for rule in path_rules.iter() {
            if matches_segment_prefix(path, rule.prefix.as_ref()) {
                return rule;
            }
        }
        default_rule
    }
}

/// Compilation, inspection, enforcement, and telemetry APIs for [`ClickjackingGuardEngine`].
impl ClickjackingGuardEngine {
    /// Validates and compiles `config` into an immutable zero-allocation [`ClickjackingGuardEngine`].
    ///
    /// # Arguments
    ///
    /// - `ClickjackingGuardConfig` - Declarative clickjacking guard configuration.
    ///
    /// # Returns
    ///
    /// - `ClickjackingGuardResult<Self>` - Compiled engine or validation error.
    pub fn compile(config: ClickjackingGuardConfig) -> ClickjackingGuardResult<Self> {
        let default_rule: CompiledClickjackingRule =
            CompiledClickjackingRule::compile(RuleCompileInput {
                prefix: Box::from(""),
                enabled: config.get_enabled(),
                policy: config.get_policy(),
                config: &config,
                inspect_request_framing: config.get_inspect_request_framing(),
                monitor_only: config.get_monitor_only(),
                html_only: config.get_html_only(),
                overwrite_existing: config.get_overwrite_existing(),
                report_to: config.get_report_to().as_deref(),
            })?;
        let mut compiled_rules: Vec<CompiledClickjackingRule> =
            Vec::with_capacity(config.get_path_rules().len());
        for raw_rule in config.get_path_rules() {
            let norm_prefix: String = normalize_config_path(raw_rule.get_prefix())?;
            let rule_policy_opt: Option<ClickjackingPolicy> = raw_rule.get_policy();
            let policy_ref: &ClickjackingPolicy = rule_policy_opt
                .as_ref()
                .unwrap_or_else(|| config.get_policy());
            let inspect_req: bool = raw_rule
                .get_inspect_request_framing()
                .unwrap_or_else(|| config.get_inspect_request_framing());
            let monitor: bool = raw_rule
                .get_monitor_only()
                .unwrap_or_else(|| config.get_monitor_only());
            let html_only: bool = raw_rule
                .get_html_only()
                .unwrap_or_else(|| config.get_html_only());
            let overwrite: bool = raw_rule
                .get_overwrite_existing()
                .unwrap_or_else(|| config.get_overwrite_existing());
            let rule_report_to: Option<String> =
                raw_rule.get_report_to().or_else(|| config.get_report_to());
            let compiled: CompiledClickjackingRule =
                CompiledClickjackingRule::compile(RuleCompileInput {
                    prefix: norm_prefix.into_boxed_str(),
                    enabled: raw_rule.get_enabled(),
                    policy: policy_ref,
                    config: &config,
                    inspect_request_framing: inspect_req,
                    monitor_only: monitor,
                    html_only,
                    overwrite_existing: overwrite,
                    report_to: rule_report_to.as_deref(),
                })?;
            compiled_rules.push(compiled);
        }
        compiled_rules.sort_by(
            |a: &CompiledClickjackingRule, b: &CompiledClickjackingRule| {
                b.prefix.len().cmp(&a.prefix.len())
            },
        );
        let rule_prefixes: Vec<Box<str>> = compiled_rules
            .iter()
            .map(|r: &CompiledClickjackingRule| r.prefix.clone())
            .collect();
        let (path_rule_first_mask, has_root_path_rule, min_path_rule_len): PrefixFilterMeta =
            build_prefix_filter_meta(&rule_prefixes);
        let mut norm_excluded_paths: Vec<String> =
            Vec::with_capacity(config.get_excluded_paths().len());
        for raw in config.get_excluded_paths() {
            norm_excluded_paths.push(normalize_config_path(raw)?);
        }
        let mut norm_excluded_prefixes: Vec<Box<str>> =
            Vec::with_capacity(config.get_excluded_prefixes().len());
        for raw in config.get_excluded_prefixes() {
            norm_excluded_prefixes.push(normalize_config_path(raw)?.into_boxed_str());
        }
        let mut all_excl: Vec<Box<str>> =
            Vec::with_capacity(norm_excluded_paths.len() + norm_excluded_prefixes.len());
        for p in &norm_excluded_paths {
            all_excl.push(p.clone().into_boxed_str());
        }
        for p in &norm_excluded_prefixes {
            all_excl.push(p.clone());
        }
        let (excluded_first_mask, has_root_exclusion, _): PrefixFilterMeta =
            build_prefix_filter_meta(&all_excl);
        let (excluded_small, excluded_set): CompiledStringSet =
            compile_string_set(norm_excluded_paths);
        let has_exclusions: bool = !excluded_small.is_empty()
            || excluded_set.is_some()
            || !norm_excluded_prefixes.is_empty();
        let wire_reject: Box<[u8]> = build_frozen_reject_wire(true);
        let wire_reject_head: Box<[u8]> = build_frozen_reject_wire(false);
        let telemetry: Box<[ClickjackingTelemetryStripe; TELEMETRY_STRIPE_COUNT]> =
            Box::new(from_fn(|_: usize| ClickjackingTelemetryStripe::default()));
        Ok(Self {
            inner: Arc::new(ClickjackingGuardEngineInner {
                default_rule,
                path_rules: compiled_rules.into_boxed_slice(),
                path_rule_first_mask,
                has_root_path_rule,
                min_path_rule_len,
                emit_diagnostic_header: config.get_emit_diagnostic_header(),
                excluded_small,
                excluded_set,
                excluded_prefixes: norm_excluded_prefixes.into_boxed_slice(),
                excluded_first_mask,
                has_root_exclusion,
                has_exclusions,
                wire_reject,
                wire_reject_head,
                telemetry,
            }),
        })
    }

    /// Evaluates request-phase frame-embedding headers synchronously without allocating futures.
    ///
    /// Records [`ClickjackingGuardSummary`] into `ctx` (reusing keep-alive slots) and updates telemetry.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Incoming request context.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the request may continue; `false` when the framing request must be blocked with `403`.
    #[inline]
    pub fn process_request_sync(&self, ctx: &mut Context) -> bool {
        let Self { inner } = self;
        let stripe: &ClickjackingTelemetryStripe = inner.stripe();
        stripe.requests_checked.fetch_add(1, Ordering::Relaxed);
        let path: &str = ctx.get_request().get_path().as_str();
        if inner.is_excluded(path) {
            stripe.bypassed.fetch_add(1, Ordering::Relaxed);
            store_summary(
                ctx,
                ClickjackingGuardSummary {
                    outcome: ClickjackingOutcome::Bypassed,
                    violation: None,
                    frame_request_detected: false,
                    x_frame_options_applied: false,
                    csp_applied: false,
                },
            );
            return true;
        }
        let rule: &CompiledClickjackingRule = inner.resolve_rule(path);
        if !rule.enabled {
            stripe.bypassed.fetch_add(1, Ordering::Relaxed);
            store_summary(
                ctx,
                ClickjackingGuardSummary {
                    outcome: ClickjackingOutcome::Bypassed,
                    violation: None,
                    frame_request_detected: false,
                    x_frame_options_applied: false,
                    csp_applied: false,
                },
            );
            return true;
        }
        if !rule.inspect_request_framing {
            store_summary(
                ctx,
                ClickjackingGuardSummary {
                    outcome: ClickjackingOutcome::Allowed,
                    violation: None,
                    frame_request_detected: false,
                    x_frame_options_applied: false,
                    csp_applied: false,
                },
            );
            return true;
        }
        let scanned: ScannedFrameHeaders<'_> = scan_frame_headers(ctx.get_request().get_headers());
        let is_frame: bool = scanned.sec_fetch_dest.is_some_and(is_frame_fetch_dest);
        if !is_frame {
            store_summary(
                ctx,
                ClickjackingGuardSummary {
                    outcome: ClickjackingOutcome::Allowed,
                    violation: None,
                    frame_request_detected: false,
                    x_frame_options_applied: false,
                    csp_applied: false,
                },
            );
            return true;
        }
        stripe
            .frame_requests_detected
            .fetch_add(1, Ordering::Relaxed);
        let violation: Option<ClickjackingViolation> = rule.evaluate_frame_request(&scanned);
        let Some(viol) = violation else {
            store_summary(
                ctx,
                ClickjackingGuardSummary {
                    outcome: ClickjackingOutcome::Allowed,
                    violation: None,
                    frame_request_detected: true,
                    x_frame_options_applied: false,
                    csp_applied: false,
                },
            );
            return true;
        };
        if rule.monitor_only {
            stripe.monitored_violations.fetch_add(1, Ordering::Relaxed);
            store_summary(
                ctx,
                ClickjackingGuardSummary {
                    outcome: ClickjackingOutcome::Monitored,
                    violation: Some(viol),
                    frame_request_detected: true,
                    x_frame_options_applied: false,
                    csp_applied: false,
                },
            );
            return true;
        }
        stripe.blocked_requests.fetch_add(1, Ordering::Relaxed);
        store_summary(
            ctx,
            ClickjackingGuardSummary {
                outcome: ClickjackingOutcome::BlockedRequest,
                violation: Some(viol),
                frame_request_detected: true,
                x_frame_options_applied: false,
                csp_applied: false,
            },
        );
        false
    }

    /// Applies response-phase `X-Frame-Options` and smart-merged CSP `frame-ancestors` headers synchronously.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request and response context.
    ///
    /// # Returns
    ///
    /// - `ClickjackingGuardSummary` - Final per-request evaluation summary.
    #[inline]
    pub fn process_response_sync(&self, ctx: &mut Context) -> ClickjackingGuardSummary {
        let Self { inner } = self;
        let stripe: &ClickjackingTelemetryStripe = inner.stripe();
        stripe.responses_checked.fetch_add(1, Ordering::Relaxed);
        let mut summary: ClickjackingGuardSummary = load_summary(ctx).unwrap_or_default();
        let path: &str = ctx.get_request().get_path().as_str();
        if inner.is_excluded(path) {
            stripe.bypassed.fetch_add(1, Ordering::Relaxed);
            summary.outcome = ClickjackingOutcome::Bypassed;
            self.finish_response(ctx, summary);
            return summary;
        }
        let rule: &CompiledClickjackingRule = inner.resolve_rule(path);
        if !rule.enabled {
            stripe.bypassed.fetch_add(1, Ordering::Relaxed);
            summary.outcome = ClickjackingOutcome::Bypassed;
            self.finish_response(ctx, summary);
            return summary;
        }
        if ctx.get_response().get_headers().is_empty() {
            if rule.html_only {
                stripe.bypassed.fetch_add(1, Ordering::Relaxed);
                if summary.outcome != ClickjackingOutcome::Monitored {
                    summary.outcome = ClickjackingOutcome::Bypassed;
                }
                self.finish_response(ctx, summary);
                return summary;
            }
            let mut batch: [(&str, &str); 3] = [("", ""); 3];
            let mut batch_len: usize = 0;
            let mut xfo_applied: bool = false;
            let mut csp_applied: bool = false;
            if let Some(val) = rule.frozen_xfo.as_deref() {
                batch[batch_len] = (X_FRAME_OPTIONS, val);
                batch_len += 1;
                xfo_applied = true;
            }
            if let Some(ref fa_directive) = rule.frozen_frame_ancestors {
                let csp_full: &str = rule
                    .frozen_csp_full
                    .as_deref()
                    .unwrap_or(fa_directive.as_ref());
                batch[batch_len] = (rule.csp_header_name, csp_full);
                batch_len += 1;
                csp_applied = true;
            }
            summary.x_frame_options_applied = xfo_applied;
            summary.csp_applied = csp_applied;
            if xfo_applied || csp_applied {
                stripe.headers_applied.fetch_add(1, Ordering::Relaxed);
                if summary.outcome != ClickjackingOutcome::Monitored {
                    summary.outcome = ClickjackingOutcome::HeadersApplied;
                }
            }
            let mut diag_buf: [MaybeUninit<u8>; DIAG_HEADER_STACK_CAP] =
                [const { MaybeUninit::uninit() }; DIAG_HEADER_STACK_CAP];
            if inner.emit_diagnostic_header {
                let diag: &str = format_diagnostic_header_stack(&summary, &mut diag_buf);
                batch[batch_len] = (HEADER_X_CLICKJACKING_GUARD, diag);
                batch_len += 1;
            }
            if batch_len > 0 {
                let headers: &mut ResponseHeaders = ctx.get_mut_response().get_mut_headers();
                headers.reserve(batch_len);
                for &(name, val) in &batch[..batch_len] {
                    let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
                    dq.push_back(val.to_owned());
                    let _: Option<VecDeque<String>> = headers.insert(name.to_owned(), dq);
                }
            }
            store_summary(ctx, summary);
            return summary;
        }
        if !rule.html_only && ctx.get_response().get_headers().capacity() <= SMALL_MAP_CAP_LIMIT {
            let headers: &mut ResponseHeaders = ctx.get_mut_response().get_mut_headers();
            let mut has_xfo: bool = false;
            let mut has_csp: bool = false;
            let mut xfo_applied: bool = false;
            let mut csp_applied: bool = false;
            let csp_name: &str = rule.csp_header_name;
            let csp_name_len: usize = csp_name.len();
            let xfo_len: usize = X_FRAME_OPTIONS.len();
            for (k, vals) in headers.iter_mut() {
                let klen: usize = k.len();
                if klen == xfo_len
                    && (k.as_str() == X_FRAME_OPTIONS || k.eq_ignore_ascii_case(X_FRAME_OPTIONS))
                {
                    has_xfo = true;
                    if let Some(val) = rule.frozen_xfo.as_deref()
                        && rule.overwrite_existing
                    {
                        if let Some(first) = vals.front_mut() {
                            if first.as_str() != val {
                                first.clear();
                                first.push_str(val);
                            }
                            vals.truncate(1);
                        } else {
                            vals.push_back(val.to_owned());
                        }
                        xfo_applied = true;
                    }
                } else if klen == csp_name_len
                    && (k.as_str() == csp_name || k.eq_ignore_ascii_case(csp_name))
                {
                    has_csp = true;
                    if let Some(ref fa_directive) = rule.frozen_frame_ancestors
                        && let Some(existing_str) = vals.back_mut()
                    {
                        let span_opt: Option<CspDirectiveSpan> =
                            find_frame_ancestors_span(existing_str.as_str());
                        if span_opt.is_none() {
                            let csp_full: &str = rule
                                .frozen_csp_full
                                .as_deref()
                                .unwrap_or(fa_directive.as_ref());
                            let insert_str: &str = if rule.frozen_report_to_suffix.is_some()
                                && !existing_str.contains(CSP_REPORT_TO_KEY)
                            {
                                csp_full
                            } else {
                                fa_directive.as_ref()
                            };
                            let trimmed_len: usize = existing_str.trim_ascii_end().len();
                            existing_str.truncate(trimmed_len);
                            let sep: &str = if existing_str.is_empty() {
                                ""
                            } else if existing_str.ends_with(';') {
                                " "
                            } else {
                                CSP_DIR_SEP
                            };
                            existing_str.reserve(sep.len() + insert_str.len());
                            existing_str.push_str(sep);
                            existing_str.push_str(insert_str);
                            csp_applied = true;
                            stripe.csp_merged.fetch_add(1, Ordering::Relaxed);
                        } else if rule.overwrite_existing {
                            let mut csp_stack_buf: [MaybeUninit<u8>; CSP_MERGE_STACK_CAP] =
                                [const { MaybeUninit::uninit() }; CSP_MERGE_STACK_CAP];
                            if let Some(merged) = merge_csp_into_stack(
                                existing_str.as_str(),
                                fa_directive.as_ref(),
                                span_opt,
                                &mut csp_stack_buf,
                            ) {
                                let merged_len: usize = merged.len();
                                existing_str.clear();
                                existing_str.reserve(merged_len);
                                existing_str.push_str(merged);
                            } else {
                                *existing_str = merge_csp_heap_fallback(
                                    existing_str.as_str(),
                                    fa_directive.as_ref(),
                                    span_opt,
                                );
                            }
                            csp_applied = true;
                            stripe.csp_merged.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            }
            if !has_xfo && let Some(val) = rule.frozen_xfo.as_deref() {
                let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
                dq.push_back(val.to_owned());
                let _: Option<VecDeque<String>> = headers.insert(X_FRAME_OPTIONS.to_owned(), dq);
                xfo_applied = true;
            }
            if !has_csp && let Some(ref fa_directive) = rule.frozen_frame_ancestors {
                let csp_full: &str = rule
                    .frozen_csp_full
                    .as_deref()
                    .unwrap_or(fa_directive.as_ref());
                let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
                dq.push_back(csp_full.to_owned());
                let _: Option<VecDeque<String>> = headers.insert(csp_name.to_owned(), dq);
                csp_applied = true;
            }
            summary.x_frame_options_applied = xfo_applied;
            summary.csp_applied = csp_applied;
            if xfo_applied || csp_applied {
                stripe.headers_applied.fetch_add(1, Ordering::Relaxed);
                if summary.outcome != ClickjackingOutcome::Monitored {
                    summary.outcome = ClickjackingOutcome::HeadersApplied;
                }
            }
            self.finish_response(ctx, summary);
            return summary;
        }
        let need_xfo: bool = rule.frozen_xfo.is_some();
        let csp_name_opt: Option<&str> = if rule.frozen_frame_ancestors.is_some() {
            Some(rule.csp_header_name)
        } else {
            None
        };
        let scanned_resp: ScannedResponseHeaders<'_> = scan_response_headers_single_pass(
            ctx.get_response().get_headers(),
            rule.html_only,
            need_xfo,
            csp_name_opt,
        );
        if rule.html_only && !scanned_resp.content_type.is_some_and(is_html_content_type) {
            stripe.bypassed.fetch_add(1, Ordering::Relaxed);
            if summary.outcome != ClickjackingOutcome::Monitored {
                summary.outcome = ClickjackingOutcome::Bypassed;
            }
            self.finish_response(ctx, summary);
            return summary;
        }
        let mut xfo_applied: bool = false;
        let mut csp_applied: bool = false;
        let xfo_to_write: Option<&str> = match rule.frozen_xfo.as_deref() {
            Some(val) if !scanned_resp.has_xfo || rule.overwrite_existing => {
                xfo_applied = true;
                Some(val)
            }
            _ => None,
        };
        let mut csp_stack_buf: [MaybeUninit<u8>; CSP_MERGE_STACK_CAP] =
            [const { MaybeUninit::uninit() }; CSP_MERGE_STACK_CAP];
        let mut csp_stack_len: usize = 0;
        let mut csp_static_write: Option<&str> = None;
        let mut csp_owned_write: Option<String> = None;
        let mut csp_header_name: &str = rule.csp_header_name;
        if let Some(ref fa_directive) = rule.frozen_frame_ancestors {
            let csp_full: &str = rule
                .frozen_csp_full
                .as_deref()
                .unwrap_or(fa_directive.as_ref());
            csp_header_name = rule.csp_header_name;
            match scanned_resp.existing_csp {
                None => {
                    csp_static_write = Some(csp_full);
                    csp_applied = true;
                }
                Some(existing) => {
                    let span_opt: Option<CspDirectiveSpan> = find_frame_ancestors_span(existing);
                    let should_merge: bool = span_opt.is_none() || rule.overwrite_existing;
                    if should_merge {
                        let insert_str: &str = if span_opt.is_none()
                            && rule.frozen_report_to_suffix.is_some()
                            && !existing.contains(CSP_REPORT_TO_KEY)
                        {
                            csp_full
                        } else {
                            fa_directive.as_ref()
                        };
                        if let Some(merged_slice) =
                            merge_csp_into_stack(existing, insert_str, span_opt, &mut csp_stack_buf)
                        {
                            csp_stack_len = merged_slice.len();
                        } else {
                            csp_owned_write =
                                Some(merge_csp_heap_fallback(existing, insert_str, span_opt));
                        }
                        csp_applied = true;
                        stripe.csp_merged.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }
        if let Some(xfo_val) = xfo_to_write {
            if !scanned_resp.has_xfo {
                let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
                dq.push_back(xfo_val.to_owned());
                let _: Option<VecDeque<String>> = ctx
                    .get_mut_response()
                    .get_mut_headers()
                    .insert(X_FRAME_OPTIONS.to_owned(), dq);
            } else {
                set_response_header_in_place(ctx.get_mut_response(), X_FRAME_OPTIONS, xfo_val);
            }
        }
        if let Some(csp_val) = csp_static_write {
            let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
            dq.push_back(csp_val.to_owned());
            let _: Option<VecDeque<String>> = ctx
                .get_mut_response()
                .get_mut_headers()
                .insert(csp_header_name.to_owned(), dq);
        } else if csp_stack_len > 0 {
            let ptr: *const u8 = csp_stack_buf.as_ptr().cast::<u8>();
            // SAFETY: `merge_csp_into_stack` wrote `csp_stack_len` valid UTF-8 bytes into `csp_stack_buf`.
            let final_slice: &str =
                unsafe { from_utf8_unchecked(from_raw_parts(ptr, csp_stack_len)) };
            set_response_header_in_place(ctx.get_mut_response(), csp_header_name, final_slice);
        } else if let Some(owned) = csp_owned_write {
            set_response_header_in_place(ctx.get_mut_response(), csp_header_name, owned.as_str());
        }
        summary.x_frame_options_applied = xfo_applied;
        summary.csp_applied = csp_applied;
        if xfo_applied || csp_applied {
            stripe.headers_applied.fetch_add(1, Ordering::Relaxed);
            if summary.outcome != ClickjackingOutcome::Monitored {
                summary.outcome = ClickjackingOutcome::HeadersApplied;
            }
        }
        self.finish_response(ctx, summary);
        summary
    }

    /// Finalizes response summary storage and optional `X-Clickjacking-Guard` diagnostic header emission.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request/response context.
    /// - `ClickjackingGuardSummary` - Finalized evaluation summary.
    #[inline(always)]
    pub(crate) fn finish_response(&self, ctx: &mut Context, summary: ClickjackingGuardSummary) {
        let Self { inner } = self;
        if inner.emit_diagnostic_header {
            let mut diag_buf: [MaybeUninit<u8>; DIAG_HEADER_STACK_CAP] =
                [const { MaybeUninit::uninit() }; DIAG_HEADER_STACK_CAP];
            let diag: &str = format_diagnostic_header_stack(&summary, &mut diag_buf);
            set_response_header_in_place(ctx.get_mut_response(), HEADER_X_CLICKJACKING_GUARD, diag);
        }
        store_summary(ctx, summary);
    }

    /// Sends the frozen HTTP/1.1 `403` rejection frame (full or `HEAD`) or falls back to structured HTTP/2/HTTP/3 framing.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active request/response context.
    pub async fn send_reject_response(&self, stream: &mut Stream, ctx: &mut Context) {
        let Self { inner } = self;
        if ctx.get_request().get_version().is_http1_1() {
            let wire: &[u8] = if ctx.get_request().get_method().is_head() {
                inner.wire_reject_head.as_ref()
            } else {
                inner.wire_reject.as_ref()
            };
            let _: Result<(), ResponseError> = stream.try_send(wire).await;
            return;
        }
        let resp: &mut Response = ctx.get_mut_response();
        resp.set_status_code(STATUS_403_CODE)
            .set_header(CONTENT_TYPE, DEFAULT_REJECT_CONTENT_TYPE)
            .set_header(X_FRAME_OPTIONS, X_FRAME_OPTIONS_DENY)
            .set_header(CONTENT_SECURITY_POLICY, FRAME_ANCESTORS_NONE)
            .set_body(DEFAULT_REJECT_403_BODY.as_bytes());
        let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
    }

    /// Aggregates a point-in-time telemetry snapshot across all 32 cache-line-aligned atomic stripes.
    ///
    /// # Returns
    ///
    /// - `ClickjackingGuardMetricsSnapshot` - Aggregated request, framing, header, and bypass metrics.
    pub fn metrics(&self) -> ClickjackingGuardMetricsSnapshot {
        let Self { inner } = self;
        let mut snap: ClickjackingGuardMetricsSnapshot =
            ClickjackingGuardMetricsSnapshot::default();
        for stripe in inner.telemetry.iter() {
            snap.requests_checked += stripe.requests_checked.load(Ordering::Relaxed);
            snap.responses_checked += stripe.responses_checked.load(Ordering::Relaxed);
            snap.frame_requests_detected += stripe.frame_requests_detected.load(Ordering::Relaxed);
            snap.blocked_requests += stripe.blocked_requests.load(Ordering::Relaxed);
            snap.monitored_violations += stripe.monitored_violations.load(Ordering::Relaxed);
            snap.headers_applied += stripe.headers_applied.load(Ordering::Relaxed);
            snap.csp_merged += stripe.csp_merged.load(Ordering::Relaxed);
            snap.bypassed += stripe.bypassed.load(Ordering::Relaxed);
        }
        snap
    }
}

/// Process-wide lifecycle controller and `Context` summary accessors for [`ClickjackingGuardPlugin`].
impl ClickjackingGuardPlugin {
    /// Compiles `config` and installs the process-wide [`ClickjackingGuardEngine`] once.
    ///
    /// # Arguments
    ///
    /// - `ClickjackingGuardConfig` - Clickjacking protection configuration.
    ///
    /// # Returns
    ///
    /// - `ClickjackingGuardResult<ClickjackingGuardEngine>` - Installed engine handle or validation/duplicate error.
    pub fn init(
        config: ClickjackingGuardConfig,
    ) -> ClickjackingGuardResult<ClickjackingGuardEngine> {
        let engine: ClickjackingGuardEngine = ClickjackingGuardEngine::compile(config)?;
        CLICKJACKING_GUARD_ENGINE
            .set(engine.clone())
            .map_err(|_| ClickjackingGuardError::AlreadyInitialized)?;
        Ok(engine)
    }

    /// Returns a cloned handle to the globally installed [`ClickjackingGuardEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<ClickjackingGuardEngine>` - Global engine handle, or `None`.
    #[inline(always)]
    pub fn engine() -> Option<ClickjackingGuardEngine> {
        CLICKJACKING_GUARD_ENGINE.get().cloned()
    }

    /// Returns aggregated telemetry for the globally installed [`ClickjackingGuardEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<ClickjackingGuardMetricsSnapshot>` - Aggregated telemetry snapshot, or `None`.
    pub fn metrics() -> Option<ClickjackingGuardMetricsSnapshot> {
        CLICKJACKING_GUARD_ENGINE
            .get()
            .map(ClickjackingGuardEngine::metrics)
    }

    /// Reads the per-request [`ClickjackingGuardSummary`] stored in `ctx`, if present.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Request/response context.
    ///
    /// # Returns
    ///
    /// - `Option<ClickjackingGuardSummary>` - Stored evaluation summary, or `None`.
    #[inline(always)]
    pub fn summary(ctx: &Context) -> Option<ClickjackingGuardSummary> {
        load_summary(ctx)
    }
}

/// Implements [`ServerHook`] for [`ClickjackingGuardRequestHook`] with a zero-future synchronous fast path.
impl ServerHook for ClickjackingGuardRequestHook {
    /// Constructs [`ClickjackingGuardRequestHook`] for async rejection delivery.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Synchronously inspects incoming framing headers without allocating an async future on allowed/monitored/bypassed requests.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when allowed/uninitialized, or `None` to asynchronously send `403`.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = CLICKJACKING_GUARD_ENGINE.get() else {
            return Some(Status::Continue);
        };
        if engine.process_request_sync(ctx) {
            return Some(Status::Continue);
        }
        store_reject_pending(ctx);
        None
    }

    /// Sends the frozen `403` rejection response on blocked framing requests or runs request inspection when invoked directly.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Reject` after sending `403`, or `Status::Continue` when permitted.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(engine) = CLICKJACKING_GUARD_ENGINE.get() else {
            return Status::Continue;
        };
        if take_reject_pending(ctx) || !engine.process_request_sync(ctx) {
            engine.send_reject_response(stream, ctx).await;
            return Status::Reject;
        }
        Status::Continue
    }
}

/// Implements [`ServerHook`] for [`ClickjackingGuardResponseHook`] with a zero-future synchronous fast path.
impl ServerHook for ClickjackingGuardResponseHook {
    /// Constructs [`ClickjackingGuardResponseHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Synchronously applies `X-Frame-Options` and smart-merged CSP `frame-ancestors` without allocating an async future.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request/response context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = CLICKJACKING_GUARD_ENGINE.get() else {
            return Some(Status::Continue);
        };
        let _: ClickjackingGuardSummary = engine.process_response_sync(ctx);
        Some(Status::Continue)
    }

    /// Applies `X-Frame-Options` and smart-merged CSP `frame-ancestors` when invoked asynchronously.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request/response context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always `Status::Continue`.
    async fn handle(self, _: &mut Stream, ctx: &mut Context) -> Status {
        let Some(engine) = CLICKJACKING_GUARD_ENGINE.get() else {
            return Status::Continue;
        };
        let _: ClickjackingGuardSummary = engine.process_response_sync(ctx);
        Status::Continue
    }
}
