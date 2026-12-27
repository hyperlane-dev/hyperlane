use super::*;

/// Formats [`SwrError`] for human-readable diagnostics.
impl Display for SwrError {
    /// Writes a human-readable description of this error variant.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Destination formatting buffer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPath(p) => write!(f, "{ERR_INVALID_PATH_PREFIX}{p}"),
            Self::InvalidExtension(ext) => write!(f, "{ERR_INVALID_EXTENSION_PREFIX}{ext}"),
            Self::InvalidRuleName(name) => write!(f, "{ERR_INVALID_RULE_NAME_PREFIX}{name}"),
            Self::InvalidStatusCode(code) => write!(f, "{ERR_INVALID_STATUS_PREFIX}{code}"),
            Self::EmptyDirectives => f.write_str(ERR_EMPTY_DIRECTIVES),
            Self::DuplicateRule(key) => write!(f, "{ERR_DUPLICATE_RULE_PREFIX}{key}"),
            Self::AlreadyInitialized => f.write_str(ERR_ALREADY_INITIALIZED),
        }
    }
}

/// Marks [`SwrError`] as a standard error type.
impl Error for SwrError {}

/// Inherent helpers for [`SwrOutcome`].
impl SwrOutcome {
    /// Returns the diagnostic `X-SWR-Action` token corresponding to this outcome.
    ///
    /// # Returns
    ///
    /// - `&'static str` - Lowercase ASCII action token.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    #[must_use]
    pub fn as_action_str(self) -> &'static str {
        match self {
            Self::StampedFull => ACTION_STAMPED,
            Self::Merged => ACTION_MERGED,
            Self::Overwritten => ACTION_OVERWRITTEN,
            Self::Monitored => ACTION_MONITORED,
            Self::SkippedMethod => ACTION_SKIP_METHOD,
            Self::SkippedStatus => ACTION_SKIP_STATUS,
            Self::SkippedSensitive => ACTION_SKIP_SENSITIVE,
            Self::SkippedExisting => ACTION_SKIP_EXISTING,
            Self::Bypassed => ACTION_BYPASS,
        }
    }
}

/// Default construction for [`SwrDirectiveSpec`].
impl Default for SwrDirectiveSpec {
    /// Returns balanced API edge-cache defaults (`public, max-age=60, s-maxage=300, stale-while-revalidate=120, stale-if-error=86400`).
    ///
    /// # Returns
    ///
    /// - `Self` - Default directive specification.
    fn default() -> Self {
        Self {
            visibility: SwrCacheVisibility::Public,
            max_age_secs: Some(60),
            s_maxage_secs: Some(300),
            stale_while_revalidate_secs: Some(120),
            stale_if_error_secs: Some(86_400),
            immutable: false,
            must_revalidate: false,
            no_transform: false,
        }
    }
}

/// Fluent builder helpers for [`SwrDirectiveSpec`].
impl SwrDirectiveSpec {
    /// Creates an empty [`SwrDirectiveSpec`] with no visibility or duration directives set.
    ///
    /// # Returns
    ///
    /// - `Self` - Blank directive specification ready for customization.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            visibility: SwrCacheVisibility::None,
            max_age_secs: None,
            s_maxage_secs: None,
            stale_while_revalidate_secs: None,
            stale_if_error_secs: None,
            immutable: false,
            must_revalidate: false,
            no_transform: false,
        }
    }

    /// Sets the cache visibility directive (`Public`, `Private`, or `None`).
    ///
    /// # Arguments
    ///
    /// - `SwrCacheVisibility` - Desired cache visibility token.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated directive specification.
    #[must_use]
    pub fn with_visibility(mut self, visibility: SwrCacheVisibility) -> Self {
        self.set_visibility(visibility);
        self
    }

    /// Sets `max-age=<secs>` (or clears it with `None`).
    ///
    /// # Arguments
    ///
    /// - `Option<u64>` - Browser freshness lifetime in seconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated directive specification.
    #[must_use]
    pub fn with_max_age_secs(mut self, secs: Option<u64>) -> Self {
        self.set_max_age_secs(secs);
        self
    }

    /// Sets `s-maxage=<secs>` (or clears it with `None`).
    ///
    /// # Arguments
    ///
    /// - `Option<u64>` - Shared cache freshness lifetime in seconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated directive specification.
    #[must_use]
    pub fn with_s_maxage_secs(mut self, secs: Option<u64>) -> Self {
        self.set_s_maxage_secs(secs);
        self
    }

    /// Sets RFC 5861 `stale-while-revalidate=<secs>` (or clears it with `None`).
    ///
    /// # Arguments
    ///
    /// - `Option<u64>` - Background revalidation window in seconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated directive specification.
    #[must_use]
    pub fn with_stale_while_revalidate_secs(mut self, secs: Option<u64>) -> Self {
        self.set_stale_while_revalidate_secs(secs);
        self
    }

    /// Sets RFC 5861 `stale-if-error=<secs>` (or clears it with `None`).
    ///
    /// # Arguments
    ///
    /// - `Option<u64>` - Origin error fallback window in seconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated directive specification.
    #[must_use]
    pub fn with_stale_if_error_secs(mut self, secs: Option<u64>) -> Self {
        self.set_stale_if_error_secs(secs);
        self
    }

    /// Enables or disables RFC 8246 `immutable`.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether `immutable` is emitted.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated directive specification.
    #[must_use]
    pub fn with_immutable(mut self, enabled: bool) -> Self {
        self.set_immutable(enabled);
        self
    }

    /// Enables or disables `must-revalidate`.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether `must-revalidate` is emitted.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated directive specification.
    #[must_use]
    pub fn with_must_revalidate(mut self, enabled: bool) -> Self {
        self.set_must_revalidate(enabled);
        self
    }

    /// Enables or disables `no-transform`.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether `no-transform` is emitted.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated directive specification.
    #[must_use]
    pub fn with_no_transform(mut self, enabled: bool) -> Self {
        self.set_no_transform(enabled);
        self
    }
}

/// Constructors and fluent builders for [`SwrPathRule`].
impl SwrPathRule {
    /// Creates an exact-path [`SwrPathRule`] with compiled `directives`.
    ///
    /// # Arguments
    ///
    /// - `N` - Diagnostic rule name token.
    /// - `P` - Exact request path starting with `'/'`.
    /// - `SwrDirectiveSpec` - RFC 5861 directive specification.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed exact-path rule.
    #[must_use]
    pub fn exact<N, P>(name: N, pattern: P, directives: SwrDirectiveSpec) -> Self
    where
        N: Into<String>,
        P: Into<String>,
    {
        Self {
            name: name.into(),
            pattern: pattern.into(),
            match_kind: SwrPathMatch::Exact,
            directives,
            header_policy: None,
            bypass: false,
        }
    }

    /// Creates a segment-bounded prefix [`SwrPathRule`] with compiled `directives`.
    ///
    /// # Arguments
    ///
    /// - `N` - Diagnostic rule name token.
    /// - `P` - Segment-bounded prefix starting with `'/'`.
    /// - `SwrDirectiveSpec` - RFC 5861 directive specification.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed prefix rule.
    #[must_use]
    pub fn prefix<N, P>(name: N, pattern: P, directives: SwrDirectiveSpec) -> Self
    where
        N: Into<String>,
        P: Into<String>,
    {
        Self {
            name: name.into(),
            pattern: pattern.into(),
            match_kind: SwrPathMatch::Prefix,
            directives,
            header_policy: None,
            bypass: false,
        }
    }

    /// Creates a segment-bounded prefix [`SwrPathRule`] that bypasses `Cache-Control` stamping completely.
    ///
    /// # Arguments
    ///
    /// - `N` - Diagnostic rule name token.
    /// - `P` - Segment-bounded prefix starting with `'/'`.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed bypass prefix rule.
    #[must_use]
    pub fn bypass_prefix<N, P>(name: N, pattern: P) -> Self
    where
        N: Into<String>,
        P: Into<String>,
    {
        Self {
            name: name.into(),
            pattern: pattern.into(),
            match_kind: SwrPathMatch::Prefix,
            directives: SwrDirectiveSpec::default(),
            header_policy: None,
            bypass: true,
        }
    }

    /// Creates an exact-path [`SwrPathRule`] that bypasses `Cache-Control` stamping completely.
    ///
    /// # Arguments
    ///
    /// - `N` - Diagnostic rule name token.
    /// - `P` - Exact request path starting with `'/'`.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed bypass exact rule.
    #[must_use]
    pub fn bypass_exact<N, P>(name: N, pattern: P) -> Self
    where
        N: Into<String>,
        P: Into<String>,
    {
        Self {
            name: name.into(),
            pattern: pattern.into(),
            match_kind: SwrPathMatch::Exact,
            directives: SwrDirectiveSpec::default(),
            header_policy: None,
            bypass: true,
        }
    }

    /// Sets a per-path [`SwrHeaderPolicy`] override.
    ///
    /// # Arguments
    ///
    /// - `SwrHeaderPolicy` - Policy overriding the global `header_policy`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    #[must_use]
    pub fn with_header_policy(mut self, policy: SwrHeaderPolicy) -> Self {
        self.set_header_policy(Some(policy));
        self
    }
}

/// Constructors and fluent builders for [`SwrExtensionRule`].
impl SwrExtensionRule {
    /// Creates a case-insensitive file extension rule (e.g. `"js"`, `".woff2"`).
    ///
    /// # Arguments
    ///
    /// - `N` - Diagnostic rule name token.
    /// - `E` - File extension with or without leading `'.'`.
    /// - `SwrDirectiveSpec` - RFC 5861 directive specification.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed extension rule.
    #[must_use]
    pub fn new<N, E>(name: N, extension: E, directives: SwrDirectiveSpec) -> Self
    where
        N: Into<String>,
        E: Into<String>,
    {
        Self {
            name: name.into(),
            extension: extension.into(),
            directives,
            header_policy: None,
        }
    }

    /// Sets a per-extension [`SwrHeaderPolicy`] override.
    ///
    /// # Arguments
    ///
    /// - `SwrHeaderPolicy` - Policy overriding the global `header_policy`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated extension rule.
    #[must_use]
    pub fn with_header_policy(mut self, policy: SwrHeaderPolicy) -> Self {
        self.set_header_policy(Some(policy));
        self
    }
}

/// Default construction for [`StaleWhileRevalidateConfig`].
impl Default for StaleWhileRevalidateConfig {
    /// Returns the default [`SwrPreset::ApiEdgeCache`] configuration.
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self::from_preset(SwrPreset::ApiEdgeCache)
    }
}

/// Preset constructors and fluent builders for [`StaleWhileRevalidateConfig`].
impl StaleWhileRevalidateConfig {
    /// Constructs a declarative [`StaleWhileRevalidateConfig`] from a built-in [`SwrPreset`].
    ///
    /// # Arguments
    ///
    /// - `SwrPreset` - Deployment preset variant.
    ///
    /// # Returns
    ///
    /// - `Self` - Populated configuration ready for customization or compilation.
    #[must_use]
    pub fn from_preset(preset: SwrPreset) -> Self {
        let mut cfg: Self = Self {
            enabled: true,
            default_directives: SwrDirectiveSpec::default(),
            header_policy: SwrHeaderPolicy::Merge,
            allowed_methods: SWR_SAFE_METHODS,
            status_codes: DEFAULT_CACHEABLE_STATUS_CODES.to_vec(),
            skip_on_set_cookie: true,
            skip_on_authorization: true,
            respect_no_store: true,
            respect_no_cache: true,
            respect_private: true,
            audit_only: false,
            emit_diagnostic_headers: false,
            excluded_paths: Vec::new(),
            excluded_prefixes: Vec::new(),
            path_rules: Vec::new(),
            extension_rules: Vec::new(),
        };
        match preset {
            SwrPreset::ApiEdgeCache => {}
            SwrPreset::StaticAssets => {
                let static_spec: SwrDirectiveSpec = SwrDirectiveSpec::empty()
                    .with_visibility(SwrCacheVisibility::Public)
                    .with_max_age_secs(Some(31_536_000))
                    .with_stale_while_revalidate_secs(Some(86_400))
                    .with_stale_if_error_secs(Some(604_800))
                    .with_immutable(true);
                let fallback_spec: SwrDirectiveSpec = SwrDirectiveSpec::empty()
                    .with_visibility(SwrCacheVisibility::Public)
                    .with_max_age_secs(Some(300))
                    .with_stale_while_revalidate_secs(Some(60))
                    .with_stale_if_error_secs(Some(86_400));
                cfg.set_default_directives(fallback_spec);
                let ext_rules: Vec<SwrExtensionRule> = STATIC_ASSET_EXTENSIONS
                    .iter()
                    .map(|ext: &&str| {
                        SwrExtensionRule::new(STATIC_ASSET_RULE_NAME, *ext, static_spec)
                    })
                    .collect();
                cfg.set_extension_rules(ext_rules);
            }
            SwrPreset::CdnOriginShield => {
                let shield_spec: SwrDirectiveSpec = SwrDirectiveSpec::empty()
                    .with_visibility(SwrCacheVisibility::Public)
                    .with_max_age_secs(Some(30))
                    .with_s_maxage_secs(Some(3_600))
                    .with_stale_while_revalidate_secs(Some(600))
                    .with_stale_if_error_secs(Some(259_200));
                cfg.set_default_directives(shield_spec);
            }
            SwrPreset::AuditOnly => {
                cfg.set_audit_only(true);
                cfg.set_emit_diagnostic_headers(true);
            }
            SwrPreset::Disabled => {
                cfg.set_enabled(false);
            }
        }
        cfg
    }

    /// Enables or disables middleware evaluation.
    ///
    /// # Arguments
    ///
    /// - `bool` - Master enable switch.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_enabled(mut self, enabled: bool) -> Self {
        self.set_enabled(enabled);
        self
    }

    /// Sets the global default [`SwrDirectiveSpec`].
    ///
    /// # Arguments
    ///
    /// - `SwrDirectiveSpec` - Global fallback directive specification.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_default_directives(mut self, directives: SwrDirectiveSpec) -> Self {
        self.set_default_directives(directives);
        self
    }

    /// Sets the global [`SwrHeaderPolicy`].
    ///
    /// # Arguments
    ///
    /// - `SwrHeaderPolicy` - Interaction strategy with existing `Cache-Control` headers.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_header_policy(mut self, policy: SwrHeaderPolicy) -> Self {
        self.set_header_policy(policy);
        self
    }

    /// Sets the bitmask of allowed HTTP methods (e.g. [`SWR_SAFE_METHODS`]).
    ///
    /// # Arguments
    ///
    /// - `u16` - Method bitmask.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_allowed_methods(mut self, mask: u16) -> Self {
        self.set_allowed_methods(mask);
        self
    }

    /// Replaces the list of HTTP status codes eligible for `Cache-Control` stamping.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterable of HTTP status codes in `100..=599`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_status_codes<I>(mut self, codes: I) -> Self
    where
        I: IntoIterator<Item = usize>,
    {
        self.set_status_codes(codes.into_iter().collect());
        self
    }

    /// Enables or disables skipping responses carrying `Set-Cookie`.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether `Set-Cookie` skips stamping.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_skip_on_set_cookie(mut self, skip: bool) -> Self {
        self.set_skip_on_set_cookie(skip);
        self
    }

    /// Enables or disables skipping requests carrying `Authorization`.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether `Authorization` skips stamping.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_skip_on_authorization(mut self, skip: bool) -> Self {
        self.set_skip_on_authorization(skip);
        self
    }

    /// Enables or disables honoring existing `no-store` directives.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether `no-store` prevents mutation.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_respect_no_store(mut self, respect: bool) -> Self {
        self.set_respect_no_store(respect);
        self
    }

    /// Enables or disables honoring existing `no-cache` directives when merging.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether `no-cache` prevents merging.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_respect_no_cache(mut self, respect: bool) -> Self {
        self.set_respect_no_cache(respect);
        self
    }

    /// Enables or disables honoring existing `private` directives when merging public policies.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether `private` prevents public merging.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_respect_private(mut self, respect: bool) -> Self {
        self.set_respect_private(respect);
        self
    }

    /// Enables or disables non-blocking `audit_only` observation mode.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether `Cache-Control` mutations are suppressed while recording telemetry.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_audit_only(mut self, audit_only: bool) -> Self {
        self.set_audit_only(audit_only);
        self
    }

    /// Enables or disables emitting `X-SWR-Rule` and `X-SWR-Action` diagnostic response headers.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether diagnostic headers are emitted.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_emit_diagnostic_headers(mut self, emit: bool) -> Self {
        self.set_emit_diagnostic_headers(emit);
        self
    }

    /// Replaces the exact excluded paths list.
    ///
    /// # Arguments
    ///
    /// - `I` - Exact paths starting with `'/'`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_excluded_paths<I, S>(mut self, paths: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.set_excluded_paths(paths.into_iter().map(Into::into).collect());
        self
    }

    /// Replaces the segment-bounded excluded prefixes list.
    ///
    /// # Arguments
    ///
    /// - `I` - Segment-bounded prefixes starting with `'/'`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_excluded_prefixes<I, S>(mut self, prefixes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.set_excluded_prefixes(prefixes.into_iter().map(Into::into).collect());
        self
    }

    /// Appends one per-path [`SwrPathRule`] override.
    ///
    /// # Arguments
    ///
    /// - `SwrPathRule` - Path override rule.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_path_rule(mut self, rule: SwrPathRule) -> Self {
        self.get_mut_path_rules().push(rule);
        self
    }

    /// Replaces all per-path [`SwrPathRule`] overrides.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterable of path override rules.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_path_rules<I>(mut self, rules: I) -> Self
    where
        I: IntoIterator<Item = SwrPathRule>,
    {
        self.set_path_rules(rules.into_iter().collect());
        self
    }

    /// Appends one case-insensitive [`SwrExtensionRule`].
    ///
    /// # Arguments
    ///
    /// - `SwrExtensionRule` - File extension rule.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_extension_rule(mut self, rule: SwrExtensionRule) -> Self {
        self.get_mut_extension_rules().push(rule);
        self
    }

    /// Replaces all case-insensitive [`SwrExtensionRule`] entries.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterable of extension rules.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_extension_rules<I>(mut self, rules: I) -> Self
    where
        I: IntoIterator<Item = SwrExtensionRule>,
    {
        self.set_extension_rules(rules.into_iter().collect());
        self
    }
}

/// Telemetry recording helper on [`StaleWhileRevalidateEngineInner`].
impl StaleWhileRevalidateEngineInner {
    /// Increments the calling thread's cache-line-aligned telemetry stripe for `outcome`.
    ///
    /// # Arguments
    ///
    /// - `SwrOutcome` - Evaluated response outcome.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn record_outcome(&self, outcome: SwrOutcome) {
        let Self { telemetry, .. } = self;
        let stripe: &SwrTelemetryStripe = &telemetry[current_telemetry_stripe()];
        stripe.total_requests.fetch_add(1, Ordering::Relaxed);
        match outcome {
            SwrOutcome::StampedFull => {
                stripe.stamped_full.fetch_add(1, Ordering::Relaxed);
            }
            SwrOutcome::Merged => {
                stripe.merged.fetch_add(1, Ordering::Relaxed);
            }
            SwrOutcome::Overwritten => {
                stripe.overwritten.fetch_add(1, Ordering::Relaxed);
            }
            SwrOutcome::Monitored => {
                stripe.monitored.fetch_add(1, Ordering::Relaxed);
            }
            SwrOutcome::SkippedMethod => {
                stripe.skipped_method.fetch_add(1, Ordering::Relaxed);
            }
            SwrOutcome::SkippedStatus => {
                stripe.skipped_status.fetch_add(1, Ordering::Relaxed);
            }
            SwrOutcome::SkippedSensitive => {
                stripe.skipped_sensitive.fetch_add(1, Ordering::Relaxed);
            }
            SwrOutcome::SkippedExisting => {
                stripe.skipped_existing.fetch_add(1, Ordering::Relaxed);
            }
            SwrOutcome::Bypassed => {
                stripe.bypassed.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Reports whether normalized `path` matches any configured exact or prefix exclusion.
    ///
    /// # Arguments
    ///
    /// - `&str` - Normalized request path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when excluded.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn is_excluded(&self, path: &str) -> bool {
        let Self {
            excluded_paths,
            exclude_exact_mask,
            exclude_exact_min_len,
            exclude_exact_has_root,
            excluded_prefixes,
            exclude_prefix_mask,
            exclude_prefix_min_len,
            exclude_prefix_has_root,
            has_exclusions,
            ..
        } = self;
        if !*has_exclusions {
            return false;
        }
        if !excluded_paths.is_empty()
            && matches_prefix_filter(
                exclude_exact_mask,
                *exclude_exact_min_len,
                *exclude_exact_has_root,
                path,
            )
            && excluded_paths
                .iter()
                .map(Box::as_ref)
                .any(|excluded: &str| excluded == path)
        {
            return true;
        }
        if !excluded_prefixes.is_empty()
            && matches_prefix_filter(
                exclude_prefix_mask,
                *exclude_prefix_min_len,
                *exclude_prefix_has_root,
                path,
            )
        {
            let pb: &[u8] = path.as_bytes();
            return excluded_prefixes
                .iter()
                .map(Box::as_ref)
                .any(|pref: &[u8]| matches_segment_prefix(pb, pref));
        }
        false
    }

    /// Resolves the active compiled policy index for normalized `path` (exact -> longest-prefix -> extension -> default).
    ///
    /// # Arguments
    ///
    /// - `&str` - Normalized request path.
    ///
    /// # Returns
    ///
    /// - `usize` - Index into `self.policies` (`0` = global default).
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn resolve_policy_index(&self, path: &str) -> usize {
        let Self {
            exact_small,
            exact_map,
            exact_rule_mask,
            exact_rule_min_len,
            exact_rule_has_root,
            prefix_rules,
            prefix_rule_mask,
            prefix_rule_min_len,
            prefix_rule_has_root,
            ext_small,
            ext_map,
            ext_first_mask,
            ext_min_len,
            ext_max_len,
            has_extension_rules,
            ..
        } = self;
        if (!exact_small.is_empty() || !exact_map.is_empty())
            && matches_prefix_filter(
                exact_rule_mask,
                *exact_rule_min_len,
                *exact_rule_has_root,
                path,
            )
        {
            if !exact_small.is_empty() {
                for (pat, idx) in exact_small.iter() {
                    if pat.as_ref() == path {
                        return *idx;
                    }
                }
            } else if let Some(&idx) = exact_map.get(path) {
                return idx;
            }
        }
        if !prefix_rules.is_empty()
            && matches_prefix_filter(
                prefix_rule_mask,
                *prefix_rule_min_len,
                *prefix_rule_has_root,
                path,
            )
        {
            let pb: &[u8] = path.as_bytes();
            for rule in prefix_rules.iter() {
                if matches_segment_prefix(pb, rule.prefix.as_ref()) {
                    return rule.policy_idx;
                }
            }
        }
        if *has_extension_rules && let Some(ext) = extract_extension(path) {
            let eb: &[u8] = ext.as_bytes();
            let elen: usize = eb.len();
            if elen >= *ext_min_len && elen <= *ext_max_len {
                let first: u8 = eb[0];
                if (ext_first_mask[(first >> 6) as usize] & (1u64 << (first & 63))) != 0 {
                    if !ext_small.is_empty() {
                        for (rule_ext, idx) in ext_small.iter() {
                            if rule_ext.len() == elen && ext.eq_ignore_ascii_case(rule_ext.as_ref())
                            {
                                return *idx;
                            }
                        }
                    } else if let Some(&idx) = ext_map.get(ext) {
                        return idx;
                    } else if elen <= 32 {
                        let mut lower_buf: [MaybeUninit<u8>; 32] =
                            [const { MaybeUninit::uninit() }; 32];
                        let mut i: usize = 0;
                        while i < elen {
                            lower_buf[i].write(eb[i].to_ascii_lowercase());
                            i += 1;
                        }
                        // SAFETY: `0..elen` was initialized by ASCII-lowercasing valid UTF-8 `ext`.
                        let lower_ext: &str = unsafe {
                            from_utf8_unchecked(from_raw_parts(
                                lower_buf.as_ptr().cast::<u8>(),
                                elen,
                            ))
                        };
                        if let Some(&idx) = ext_map.get(lower_ext) {
                            return idx;
                        }
                    } else {
                        let lower_owned: String = ext.to_ascii_lowercase();
                        if let Some(&idx) = ext_map.get(lower_owned.as_str()) {
                            return idx;
                        }
                    }
                }
            }
        }
        0
    }
}

/// Core compilation, evaluation, and telemetry API for [`StaleWhileRevalidateEngine`].
impl StaleWhileRevalidateEngine {
    /// Validates and compiles a [`StaleWhileRevalidateConfig`] into a zero-allocation engine.
    ///
    /// # Arguments
    ///
    /// - `StaleWhileRevalidateConfig` - Declarative configuration.
    ///
    /// # Returns
    ///
    /// - `SwrResult<Self>` - Compiled engine or [`SwrError`].
    pub fn compile(config: StaleWhileRevalidateConfig) -> SwrResult<Self> {
        let status_mask: [u64; STATUS_MASK_WORDS] = build_status_mask(config.get_status_codes())?;
        let enabled: bool = config.get_enabled();
        let default_policy: CompiledSwrPolicy = compile_swr_policy(
            config.get_default_directives(),
            Box::from(DEFAULT_RULE_NAME),
            config.get_header_policy(),
            !enabled,
        )?;
        let mut policies: Vec<CompiledSwrPolicy> = Vec::with_capacity(
            1 + config.get_path_rules().len() + config.get_extension_rules().len(),
        );
        policies.push(default_policy);

        let mut excluded_paths_vec: Vec<Box<str>> =
            Vec::with_capacity(config.get_excluded_paths().len());
        for raw in config.get_excluded_paths() {
            let norm: Box<str> = normalize_path_pattern(raw)?;
            if !excluded_paths_vec.contains(&norm) {
                excluded_paths_vec.push(norm);
            }
        }
        let mut excluded_prefixes_str: Vec<Box<str>> =
            Vec::with_capacity(config.get_excluded_prefixes().len());
        for raw in config.get_excluded_prefixes() {
            let norm: Box<str> = normalize_path_pattern(raw)?;
            if !excluded_prefixes_str.contains(&norm) {
                excluded_prefixes_str.push(norm);
            }
        }
        let excluded_path_refs: Vec<&str> = excluded_paths_vec.iter().map(Box::as_ref).collect();
        let excluded_prefix_refs: Vec<&str> =
            excluded_prefixes_str.iter().map(Box::as_ref).collect();
        let (exclude_exact_mask, exclude_exact_min_len, exclude_exact_has_root): PrefixFilterMeta =
            build_prefix_filter(&excluded_path_refs);
        let (exclude_prefix_mask, exclude_prefix_min_len, exclude_prefix_has_root): PrefixFilterMeta =
            build_prefix_filter(&excluded_prefix_refs);
        let excluded_prefixes: Box<[Box<[u8]>]> = excluded_prefixes_str
            .iter()
            .map(Box::as_ref)
            .map(|s: &str| Box::from(s.as_bytes()))
            .collect::<Vec<Box<[u8]>>>()
            .into_boxed_slice();
        let has_exclusions: bool = !excluded_paths_vec.is_empty() || !excluded_prefixes.is_empty();

        let mut exact_entries: Vec<(Box<str>, usize)> = Vec::new();
        let mut prefix_entries: Vec<(Box<str>, usize)> = Vec::new();
        for rule in config.get_path_rules() {
            let norm_pat: Box<str> = normalize_path_pattern(rule.get_pattern())?;
            let norm_name: Box<str> = normalize_rule_name(rule.get_name())?;
            let effective_policy: SwrHeaderPolicy = rule
                .get_header_policy()
                .unwrap_or(config.get_header_policy());
            let compiled_pol: CompiledSwrPolicy = compile_swr_policy(
                rule.get_directives(),
                norm_name,
                effective_policy,
                rule.get_bypass(),
            )?;
            let policy_idx: usize = policies.len();
            match rule.get_match_kind() {
                SwrPathMatch::Exact => {
                    if exact_entries
                        .iter()
                        .any(|(existing, _): &(Box<str>, usize)| {
                            existing.as_ref() == norm_pat.as_ref()
                        })
                    {
                        return Err(SwrError::DuplicateRule(norm_pat.into_string()));
                    }
                    policies.push(compiled_pol);
                    exact_entries.push((norm_pat, policy_idx));
                }
                SwrPathMatch::Prefix => {
                    if prefix_entries
                        .iter()
                        .any(|(existing, _): &(Box<str>, usize)| {
                            existing.as_ref() == norm_pat.as_ref()
                        })
                    {
                        return Err(SwrError::DuplicateRule(norm_pat.into_string()));
                    }
                    policies.push(compiled_pol);
                    prefix_entries.push((norm_pat, policy_idx));
                }
            }
        }
        let exact_refs: Vec<&str> = exact_entries
            .iter()
            .map(|(p, _): &(Box<str>, usize)| p.as_ref())
            .collect();
        let (exact_rule_mask, exact_rule_min_len, exact_rule_has_root): PrefixFilterMeta =
            build_prefix_filter(&exact_refs);
        let (exact_small, exact_map): RuleMapPartition =
            if exact_entries.len() <= SMALL_RULE_LINEAR_THRESHOLD {
                (
                    exact_entries.into_boxed_slice(),
                    HashMapXxHash3_64Factory::hash_map_xx_hash3_64(),
                )
            } else {
                let mut map: HashMapXxHash3_64<Box<str>, usize> =
                    HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
                for (pat, idx) in exact_entries {
                    let _: Option<usize> = map.insert(pat, idx);
                }
                (Box::from([]), map)
            };
        prefix_entries.sort_by(|a: &(Box<str>, usize), b: &(Box<str>, usize)| {
            b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0))
        });
        let prefix_refs: Vec<&str> = prefix_entries
            .iter()
            .map(|(p, _): &(Box<str>, usize)| p.as_ref())
            .collect();
        let (prefix_rule_mask, prefix_rule_min_len, prefix_rule_has_root): PrefixFilterMeta =
            build_prefix_filter(&prefix_refs);
        let prefix_rules: Box<[CompiledPrefixRule]> = prefix_entries
            .into_iter()
            .map(|(p, idx): (Box<str>, usize)| CompiledPrefixRule {
                prefix: Box::from(p.as_bytes()),
                policy_idx: idx,
            })
            .collect::<Vec<CompiledPrefixRule>>()
            .into_boxed_slice();

        let mut ext_entries: Vec<(Box<str>, usize)> =
            Vec::with_capacity(config.get_extension_rules().len());
        let mut ext_first_mask: [u64; 4] = [0u64; 4];
        let mut ext_min_len: usize = usize::MAX;
        let mut ext_max_len: usize = 0;
        for ext_rule in config.get_extension_rules() {
            let norm_ext: Box<str> = normalize_extension(ext_rule.get_extension())?;
            let norm_name: Box<str> = normalize_rule_name(ext_rule.get_name())?;
            if ext_entries
                .iter()
                .any(|(existing, _): &(Box<str>, usize)| existing.as_ref() == norm_ext.as_ref())
            {
                return Err(SwrError::DuplicateRule(norm_ext.into_string()));
            }
            let effective_policy: SwrHeaderPolicy = ext_rule
                .get_header_policy()
                .unwrap_or(config.get_header_policy());
            let compiled_pol: CompiledSwrPolicy = compile_swr_policy(
                ext_rule.get_directives(),
                norm_name,
                effective_policy,
                false,
            )?;
            let policy_idx: usize = policies.len();
            policies.push(compiled_pol);
            let eb: &[u8] = norm_ext.as_bytes();
            ext_min_len = ext_min_len.min(eb.len());
            ext_max_len = ext_max_len.max(eb.len());
            let lower: u8 = eb[0];
            let upper: u8 = lower.to_ascii_uppercase();
            ext_first_mask[(lower >> 6) as usize] |= 1u64 << (lower & 63);
            ext_first_mask[(upper >> 6) as usize] |= 1u64 << (upper & 63);
            ext_entries.push((norm_ext, policy_idx));
        }
        let has_extension_rules: bool = !ext_entries.is_empty();
        let (ext_small, ext_map): RuleMapPartition =
            if ext_entries.len() <= SMALL_RULE_LINEAR_THRESHOLD {
                (
                    ext_entries.into_boxed_slice(),
                    HashMapXxHash3_64Factory::hash_map_xx_hash3_64(),
                )
            } else {
                let mut map: HashMapXxHash3_64<Box<str>, usize> =
                    HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
                for (ext, idx) in ext_entries {
                    let _: Option<usize> = map.insert(ext, idx);
                }
                (Box::from([]), map)
            };

        let telemetry: Box<[SwrTelemetryStripe; TELEMETRY_STRIPES]> =
            Box::new(from_fn(|_: usize| SwrTelemetryStripe::default()));

        Ok(Self {
            inner: Arc::new(StaleWhileRevalidateEngineInner {
                enabled,
                policies: policies.into_boxed_slice(),
                exact_small,
                exact_map,
                exact_rule_mask,
                exact_rule_min_len,
                exact_rule_has_root,
                prefix_rules,
                prefix_rule_mask,
                prefix_rule_min_len,
                prefix_rule_has_root,
                ext_small,
                ext_map,
                ext_first_mask,
                ext_min_len,
                ext_max_len,
                allowed_methods: config.get_allowed_methods(),
                status_mask,
                skip_on_set_cookie: config.get_skip_on_set_cookie(),
                skip_on_authorization: config.get_skip_on_authorization(),
                respect_no_store: config.get_respect_no_store(),
                respect_no_cache: config.get_respect_no_cache(),
                respect_private: config.get_respect_private(),
                audit_only: config.get_audit_only(),
                emit_diagnostic_headers: config.get_emit_diagnostic_headers(),
                excluded_paths: excluded_paths_vec.into_boxed_slice(),
                exclude_exact_mask,
                exclude_exact_min_len,
                exclude_exact_has_root,
                excluded_prefixes,
                exclude_prefix_mask,
                exclude_prefix_min_len,
                exclude_prefix_has_root,
                has_exclusions,
                has_extension_rules,
                telemetry,
            }),
        })
    }

    /// Compiles a built-in [`SwrPreset`] into a ready-to-use [`StaleWhileRevalidateEngine`].
    ///
    /// # Arguments
    ///
    /// - `SwrPreset` - Deployment preset variant.
    ///
    /// # Returns
    ///
    /// - `SwrResult<Self>` - Compiled preset engine or [`SwrError`].
    pub fn from_preset(preset: SwrPreset) -> SwrResult<Self> {
        Self::compile(StaleWhileRevalidateConfig::from_preset(preset))
    }

    /// Reports whether this compiled engine is enabled.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when enabled.
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        let Self { inner } = self;
        inner.enabled
    }

    /// Returns the precompiled default `Cache-Control` header value (empty when disabled).
    ///
    /// # Returns
    ///
    /// - `&str` - Precompiled header string.
    #[must_use]
    pub fn default_header_value(&self) -> &str {
        let Self { inner } = self;
        inner.policies[0].full_header.as_ref()
    }

    /// Captures request-phase method and `Authorization` state into a keep-alive reusable slot on `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    #[inline]
    pub fn handle_request(&self, ctx: &mut Context) {
        let Self { inner } = self;
        if !inner.enabled {
            return;
        }
        let req_method_bit: u16 = method_to_bit(ctx.get_request().get_method());
        let method_allowed: bool = (inner.allowed_methods & req_method_bit) != 0;
        let has_authorization: bool = inner.skip_on_authorization
            && has_authorization_header(ctx.get_request().get_headers());
        put_request_state(
            ctx,
            SwrRequestState {
                populated: true,
                has_authorization,
                method_allowed,
            },
        );
    }

    /// Evaluates the response against compiled RFC 5861 rules, mutating `Cache-Control` and recording telemetry.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request/response context.
    ///
    /// # Returns
    ///
    /// - `SwrOutcome` - Final action applied to the response.
    #[inline]
    pub fn handle_response(&self, ctx: &mut Context) -> SwrOutcome {
        let Self { inner } = self;
        if !inner.enabled {
            inner.record_outcome(SwrOutcome::Bypassed);
            put_summary_slot(ctx, SwrOutcome::Bypassed, "", false, false, false);
            return SwrOutcome::Bypassed;
        }
        let req_state: Option<SwrRequestState> = take_request_state(ctx);
        let (method_allowed, has_authorization): (bool, bool) = match req_state {
            Some(st) => (st.method_allowed, st.has_authorization),
            None => {
                let mbit: u16 = method_to_bit(ctx.get_request().get_method());
                let allowed: bool = (inner.allowed_methods & mbit) != 0;
                let has_auth: bool = inner.skip_on_authorization
                    && has_authorization_header(ctx.get_request().get_headers());
                (allowed, has_auth)
            }
        };
        let norm_path: &str = normalize_request_path(ctx.get_request().get_path());
        if inner.is_excluded(norm_path) {
            return self.finish_response(
                ctx,
                SwrOutcome::Bypassed,
                "",
                false,
                has_authorization,
                false,
            );
        }
        if !method_allowed {
            return self.finish_response(
                ctx,
                SwrOutcome::SkippedMethod,
                "",
                false,
                has_authorization,
                false,
            );
        }
        let policy_idx: usize = inner.resolve_policy_index(norm_path);
        let policy: &CompiledSwrPolicy = &inner.policies[policy_idx];
        let rule_name: &str = policy.name.as_ref();
        if policy.bypass {
            return self.finish_response(
                ctx,
                SwrOutcome::Bypassed,
                rule_name,
                false,
                has_authorization,
                false,
            );
        }
        if has_authorization {
            return self.finish_response(
                ctx,
                SwrOutcome::SkippedSensitive,
                rule_name,
                false,
                true,
                false,
            );
        }
        let status_code: usize = ctx.get_response().get_status_code();
        if !status_mask_contains(&inner.status_mask, status_code) {
            return self.finish_response(
                ctx,
                SwrOutcome::SkippedStatus,
                rule_name,
                false,
                false,
                false,
            );
        }
        let (existing_cc_opt, has_set_cookie): (Option<String>, bool) = {
            let (cc_ref, has_sc): ResponseHeaderInspection<'_> =
                inspect_response_headers(ctx.get_response().get_headers());
            if inner.skip_on_set_cookie && has_sc {
                (None, true)
            } else {
                (cc_ref.map(str::to_owned), has_sc)
            }
        };
        if inner.skip_on_set_cookie && has_set_cookie {
            return self.finish_response(
                ctx,
                SwrOutcome::SkippedSensitive,
                rule_name,
                false,
                false,
                true,
            );
        }
        let existing_trimmed: Option<&str> = existing_cc_opt
            .as_deref()
            .map(str::trim_ascii)
            .filter(|s: &&str| !s.is_empty());
        let Some(existing_cc) = existing_trimmed else {
            if inner.audit_only {
                return self.finish_response(
                    ctx,
                    SwrOutcome::Monitored,
                    rule_name,
                    false,
                    false,
                    has_set_cookie,
                );
            }
            stamp_response_header_in_place(
                ctx.get_mut_response(),
                HEADER_CACHE_CONTROL,
                policy.full_header.as_ref(),
            );
            return self.finish_response(
                ctx,
                SwrOutcome::StampedFull,
                rule_name,
                true,
                false,
                has_set_cookie,
            );
        };
        let flags: CacheControlFlags = inspect_cache_control_simd(existing_cc);
        if inner.respect_no_store && flags.has_no_store {
            return self.finish_response(
                ctx,
                SwrOutcome::SkippedSensitive,
                rule_name,
                false,
                false,
                has_set_cookie,
            );
        }
        match policy.header_policy {
            SwrHeaderPolicy::SkipIfPresent => self.finish_response(
                ctx,
                SwrOutcome::SkippedExisting,
                rule_name,
                false,
                false,
                has_set_cookie,
            ),
            SwrHeaderPolicy::Overwrite => {
                if inner.audit_only {
                    return self.finish_response(
                        ctx,
                        SwrOutcome::Monitored,
                        rule_name,
                        false,
                        false,
                        has_set_cookie,
                    );
                }
                stamp_response_header_in_place(
                    ctx.get_mut_response(),
                    HEADER_CACHE_CONTROL,
                    policy.full_header.as_ref(),
                );
                self.finish_response(
                    ctx,
                    SwrOutcome::Overwritten,
                    rule_name,
                    true,
                    false,
                    has_set_cookie,
                )
            }
            SwrHeaderPolicy::Merge => {
                if (inner.respect_no_cache && flags.has_no_cache)
                    || (inner.respect_private
                        && flags.has_private
                        && policy.visibility == SwrCacheVisibility::Public)
                {
                    return self.finish_response(
                        ctx,
                        SwrOutcome::SkippedSensitive,
                        rule_name,
                        false,
                        false,
                        has_set_cookie,
                    );
                }
                let need_swr: bool = policy.swr_directive.is_some() && !flags.has_swr;
                let need_sie: bool = policy.sie_directive.is_some() && !flags.has_sie;
                let suffix_opt: Option<&str> = match (need_swr, need_sie) {
                    (true, true) => policy.combined_suffix.as_deref(),
                    (true, false) => policy.swr_directive.as_deref(),
                    (false, true) => policy.sie_directive.as_deref(),
                    (false, false) => None,
                };
                let Some(suffix) = suffix_opt else {
                    return self.finish_response(
                        ctx,
                        SwrOutcome::SkippedExisting,
                        rule_name,
                        false,
                        false,
                        has_set_cookie,
                    );
                };
                if inner.audit_only {
                    return self.finish_response(
                        ctx,
                        SwrOutcome::Monitored,
                        rule_name,
                        false,
                        false,
                        has_set_cookie,
                    );
                }
                let mut stack_buf: [MaybeUninit<u8>; MERGE_STACK_CAP] =
                    [const { MaybeUninit::uninit() }; MERGE_STACK_CAP];
                if let Some(merged) = merge_cache_control_stack(existing_cc, suffix, &mut stack_buf)
                {
                    stamp_response_header_in_place(
                        ctx.get_mut_response(),
                        HEADER_CACHE_CONTROL,
                        merged,
                    );
                } else {
                    let mut heap_merged: String =
                        String::with_capacity(existing_cc.len() + COMMA_SPACE.len() + suffix.len());
                    heap_merged.push_str(existing_cc);
                    heap_merged.push_str(COMMA_SPACE);
                    heap_merged.push_str(suffix);
                    stamp_response_header_in_place(
                        ctx.get_mut_response(),
                        HEADER_CACHE_CONTROL,
                        heap_merged.as_str(),
                    );
                }
                self.finish_response(
                    ctx,
                    SwrOutcome::Merged,
                    rule_name,
                    true,
                    false,
                    has_set_cookie,
                )
            }
        }
    }

    /// Finalizes telemetry, optional `X-SWR-Rule`/`X-SWR-Action` headers, and keep-alive summary slot.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request/response context.
    /// - `SwrOutcome` - Final action outcome.
    /// - `&str` - Matched rule name.
    /// - `bool` - Whether `Cache-Control` was modified.
    /// - `bool` - Whether request carried `Authorization`.
    /// - `bool` - Whether response carried `Set-Cookie`.
    ///
    /// # Returns
    ///
    /// - `SwrOutcome` - Final action outcome.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    fn finish_response(
        &self,
        ctx: &mut Context,
        outcome: SwrOutcome,
        rule_name: &str,
        header_modified: bool,
        had_authorization: bool,
        had_set_cookie: bool,
    ) -> SwrOutcome {
        let Self { inner } = self;
        inner.record_outcome(outcome);
        if inner.emit_diagnostic_headers {
            let resp: &mut Response = ctx.get_mut_response();
            stamp_response_header_in_place(resp, HEADER_X_SWR_ACTION, outcome.as_action_str());
            if !rule_name.is_empty() {
                stamp_response_header_in_place(resp, HEADER_X_SWR_RULE, rule_name);
            }
        }
        put_summary_slot(
            ctx,
            outcome,
            rule_name,
            header_modified,
            had_authorization,
            had_set_cookie,
        );
        outcome
    }

    /// Captures an aggregated lock-free telemetry snapshot across all 32 atomic stripes.
    ///
    /// # Returns
    ///
    /// - `SwrMetricsSnapshot` - Summed counters snapshot.
    #[must_use]
    pub fn metrics(&self) -> SwrMetricsSnapshot {
        let Self { inner } = self;
        let mut snap: SwrMetricsSnapshot = SwrMetricsSnapshot::default();
        for stripe in inner.telemetry.iter() {
            snap.total_requests += stripe.total_requests.load(Ordering::Relaxed);
            snap.stamped_full += stripe.stamped_full.load(Ordering::Relaxed);
            snap.merged += stripe.merged.load(Ordering::Relaxed);
            snap.overwritten += stripe.overwritten.load(Ordering::Relaxed);
            snap.monitored += stripe.monitored.load(Ordering::Relaxed);
            snap.skipped_method += stripe.skipped_method.load(Ordering::Relaxed);
            snap.skipped_status += stripe.skipped_status.load(Ordering::Relaxed);
            snap.skipped_sensitive += stripe.skipped_sensitive.load(Ordering::Relaxed);
            snap.skipped_existing += stripe.skipped_existing.load(Ordering::Relaxed);
            snap.bypassed += stripe.bypassed.load(Ordering::Relaxed);
        }
        snap
    }
}

/// Process-wide lifecycle controller and [`Context`] facade for `hyperlane-plugin-stale-while-revalidate`.
impl StaleWhileRevalidatePlugin {
    /// Initializes the global [`StaleWhileRevalidateEngine`] once with `config`.
    ///
    /// # Arguments
    ///
    /// - `StaleWhileRevalidateConfig` - Declarative configuration.
    ///
    /// # Returns
    ///
    /// - `SwrResult<&'static StaleWhileRevalidateEngine>` - Installed engine reference or [`SwrError`].
    pub fn init(
        config: StaleWhileRevalidateConfig,
    ) -> SwrResult<&'static StaleWhileRevalidateEngine> {
        let compiled: StaleWhileRevalidateEngine = StaleWhileRevalidateEngine::compile(config)?;
        let mut installed: bool = false;
        let engine: &'static StaleWhileRevalidateEngine = GLOBAL_SWR_ENGINE.get_or_init(|| {
            installed = true;
            compiled
        });
        if installed {
            Ok(engine)
        } else {
            Err(SwrError::AlreadyInitialized)
        }
    }

    /// Initializes the global [`StaleWhileRevalidateEngine`] once using a built-in [`SwrPreset`].
    ///
    /// # Arguments
    ///
    /// - `SwrPreset` - Deployment preset variant.
    ///
    /// # Returns
    ///
    /// - `SwrResult<&'static StaleWhileRevalidateEngine>` - Installed engine reference or [`SwrError::AlreadyInitialized`].
    pub fn init_preset(preset: SwrPreset) -> SwrResult<&'static StaleWhileRevalidateEngine> {
        Self::init(StaleWhileRevalidateConfig::from_preset(preset))
    }

    /// Returns the initialized global [`StaleWhileRevalidateEngine`], if installed.
    ///
    /// # Returns
    ///
    /// - `Option<&'static StaleWhileRevalidateEngine>` - Global engine reference, or `None`.
    #[inline]
    #[must_use]
    pub fn get() -> Option<&'static StaleWhileRevalidateEngine> {
        GLOBAL_SWR_ENGINE.get()
    }

    /// Reads the [`StaleWhileRevalidateSummary`] recorded on `ctx`, if evaluated.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<StaleWhileRevalidateSummary>` - Cloned evaluation summary.
    #[inline]
    #[must_use]
    pub fn summary(ctx: &Context) -> Option<StaleWhileRevalidateSummary> {
        get_summary_slot(ctx)
    }

    /// Captures a telemetry snapshot from the global engine, if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<SwrMetricsSnapshot>` - Aggregated telemetry snapshot.
    #[inline]
    #[must_use]
    pub fn metrics() -> Option<SwrMetricsSnapshot> {
        Self::get().map(StaleWhileRevalidateEngine::metrics)
    }
}

/// Implements [`ServerHook`] for [`StaleWhileRevalidateRequestHook`].
impl ServerHook for StaleWhileRevalidateRequestHook {
    /// Constructs a per-request [`StaleWhileRevalidateRequestHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    #[inline]
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Synchronously captures method and `Authorization` eligibility with zero future allocation.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[inline]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        if let Some(engine) = StaleWhileRevalidatePlugin::get() {
            engine.handle_request(ctx);
        }
        Some(Status::Continue)
    }

    /// Captures request-phase eligibility when invoked asynchronously.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always `Status::Continue`.
    #[inline]
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        Self::try_handle_sync(stream, ctx).unwrap_or(Status::Continue)
    }
}

/// Implements [`ServerHook`] for [`StaleWhileRevalidateResponseHook`].
impl ServerHook for StaleWhileRevalidateResponseHook {
    /// Constructs a per-response [`StaleWhileRevalidateResponseHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    #[inline]
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Synchronously applies RFC 5861 `Cache-Control` policies and telemetry with zero future allocation.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[inline]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        if let Some(engine) = StaleWhileRevalidatePlugin::get() {
            let _: SwrOutcome = engine.handle_response(ctx);
        }
        Some(Status::Continue)
    }

    /// Applies RFC 5861 `Cache-Control` policies when invoked asynchronously.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always `Status::Continue`.
    #[inline]
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        Self::try_handle_sync(stream, ctx).unwrap_or(Status::Continue)
    }
}
