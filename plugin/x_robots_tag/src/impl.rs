use super::*;

/// Formats [`XRobotsTagError`] with clear human-readable diagnostics.
impl Display for XRobotsTagError {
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
            Self::InvalidExtension(raw) => write!(f, "{ERR_INVALID_EXTENSION}{raw}"),
            Self::InvalidBotName(raw) => write!(f, "{ERR_INVALID_BOT_NAME}{raw}"),
            Self::InvalidDirectiveValue(raw) => write!(f, "{ERR_INVALID_DIRECTIVE_VALUE}{raw}"),
            Self::InvalidHostPattern(raw) => write!(f, "{ERR_INVALID_HOST_PATTERN}{raw}"),
            Self::InvalidRuleName(raw) => write!(f, "{ERR_INVALID_RULE_NAME}{raw}"),
            Self::EmptyPolicy => f.write_str(ERR_EMPTY_POLICY),
            Self::EmptyBotDirectives(bot) => write!(f, "{ERR_EMPTY_BOT_DIRECTIVES}{bot}"),
            Self::AlreadyInitialized => f.write_str(ERR_ALREADY_INITIALIZED),
        }
    }
}

/// Marks [`XRobotsTagError`] as a standard Rust error type.
impl Error for XRobotsTagError {}

/// Formats [`XRobotsTagEngine`] concisely without dumping internal lookup tables.
impl Debug for XRobotsTagEngine {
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
            .field(DEBUG_FIELD_ENABLED, &inner.enabled)
            .field(DEBUG_FIELD_PATH_RULES, &inner.path_rules.len())
            .field(DEBUG_FIELD_EXTENSION_RULES, &inner.extension_rules.len())
            .field(DEBUG_FIELD_STAGING_HOSTS, &inner.staging_hosts.len())
            .finish()
    }
}

/// Constructors and builders for [`XRobotsBotRule`].
impl XRobotsBotRule {
    /// Creates a bot-targeted crawler directive rule (for example `"gptbot"` -> `[NoIndex]`).
    ///
    /// # Arguments
    ///
    /// - `B` - Target crawler user-agent token.
    /// - `Vec<XRobotsDirective>` - Directives enforced for that crawler.
    ///
    /// # Returns
    ///
    /// - `Self` - Configured bot rule.
    pub fn new<B>(bot_name: B, directives: Vec<XRobotsDirective>) -> Self
    where
        B: Into<String>,
    {
        Self {
            bot_name: bot_name.into(),
            directives,
        }
    }

    /// Appends an additional [`XRobotsDirective`] to this bot rule.
    ///
    /// # Arguments
    ///
    /// - `XRobotsDirective` - Directive to append.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated bot rule.
    pub fn with_directive(mut self, directive: XRobotsDirective) -> Self {
        self.get_mut_directives().push(directive);
        self
    }
}

/// Default `noindex, nofollow` policy for [`XRobotsTagPolicy`].
impl Default for XRobotsTagPolicy {
    /// Creates a default [`XRobotsTagPolicy`] emitting `noindex, nofollow`.
    ///
    /// # Returns
    ///
    /// - `Self` - Default `noindex, nofollow` policy.
    fn default() -> Self {
        Self::new(vec![XRobotsDirective::NoIndex, XRobotsDirective::NoFollow])
    }
}

/// Constructors and fluent builders for [`XRobotsTagPolicy`].
impl XRobotsTagPolicy {
    /// Creates a new [`XRobotsTagPolicy`] with global directives and separate-header format.
    ///
    /// # Arguments
    ///
    /// - `Vec<XRobotsDirective>` - Global crawler directives.
    ///
    /// # Returns
    ///
    /// - `Self` - New policy.
    pub fn new(directives: Vec<XRobotsDirective>) -> Self {
        Self {
            directives,
            bot_rules: Vec::new(),
            header_format: XRobotsHeaderFormat::SeparateHeaders,
        }
    }

    /// Creates a bot-targeted-only [`XRobotsTagPolicy`] with no global directives.
    ///
    /// # Arguments
    ///
    /// - `Vec<XRobotsBotRule>` - Bot-targeted directive rules.
    ///
    /// # Returns
    ///
    /// - `Self` - New bot-targeted policy.
    pub fn from_bot_rules(bot_rules: Vec<XRobotsBotRule>) -> Self {
        Self {
            directives: Vec::new(),
            bot_rules,
            header_format: XRobotsHeaderFormat::SeparateHeaders,
        }
    }

    /// Appends a global [`XRobotsDirective`] to this policy.
    ///
    /// # Arguments
    ///
    /// - `XRobotsDirective` - Directive to append.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_directive(mut self, directive: XRobotsDirective) -> Self {
        self.get_mut_directives().push(directive);
        self
    }

    /// Appends a bot-targeted [`XRobotsBotRule`] to this policy.
    ///
    /// # Arguments
    ///
    /// - `XRobotsBotRule` - Bot rule to append.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_bot_rule(mut self, rule: XRobotsBotRule) -> Self {
        self.get_mut_bot_rules().push(rule);
        self
    }

    /// Sets the [`XRobotsHeaderFormat`] (`SeparateHeaders` or `CommaJoined`).
    ///
    /// # Arguments
    ///
    /// - `XRobotsHeaderFormat` - Serialization format.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_header_format(mut self, format: XRobotsHeaderFormat) -> Self {
        self.set_header_format(format);
        self
    }
}

/// Fluent builder methods for [`XRobotsTagPathRule`].
impl XRobotsTagPathRule {
    /// Creates a new enabled segment-bounded [`XRobotsTagPathRule`] for `prefix`.
    ///
    /// # Arguments
    ///
    /// - `P` - Segment-bounded path prefix starting with `/` (for example `"/admin"`).
    ///
    /// # Returns
    ///
    /// - `Self` - Path rule inheriting unspecified settings from [`XRobotsTagConfig`].
    pub fn new<P>(prefix: P) -> Self
    where
        P: Into<String>,
    {
        Self {
            prefix: prefix.into(),
            name: String::new(),
            enabled: true,
            policy: None,
            overwrite_existing: None,
            status_filter: None,
        }
    }

    /// Sets the diagnostic rule name emitted in `X-Robots-Rule`.
    ///
    /// # Arguments
    ///
    /// - `N` - Valid RFC 9110 `tchar` rule label.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    pub fn with_name<N>(mut self, name: N) -> Self
    where
        N: Into<String>,
    {
        self.set_name(name.into());
        self
    }

    /// Sets whether `X-Robots-Tag` stamping is active for matching paths (`false` bypasses cleanly).
    ///
    /// # Arguments
    ///
    /// - `bool` - Enabled flag.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    pub fn with_enabled(mut self, enabled: bool) -> Self {
        self.set_enabled(enabled);
        self
    }

    /// Overrides the [`XRobotsTagPolicy`] applied to matching paths.
    ///
    /// # Arguments
    ///
    /// - `XRobotsTagPolicy` - Policy for matching paths.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    pub fn with_policy(mut self, policy: XRobotsTagPolicy) -> Self {
        self.set_policy(Some(policy));
        self
    }

    /// Overrides whether pre-existing `X-Robots-Tag` headers are replaced for matching paths.
    ///
    /// # Arguments
    ///
    /// - `bool` - Overwrite flag.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    pub fn with_overwrite_existing(mut self, overwrite: bool) -> Self {
        self.set_overwrite_existing(Some(overwrite));
        self
    }

    /// Overrides the [`XRobotsStatusFilter`] for matching paths.
    ///
    /// # Arguments
    ///
    /// - `XRobotsStatusFilter` - Response status-code eligibility filter.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    pub fn with_status_filter(mut self, filter: XRobotsStatusFilter) -> Self {
        self.set_status_filter(Some(filter));
        self
    }
}

/// Fluent builder methods for [`XRobotsTagExtensionRule`].
impl XRobotsTagExtensionRule {
    /// Creates a new enabled case-insensitive file-extension rule (for example `".pdf"` or `"pdf"`).
    ///
    /// # Arguments
    ///
    /// - `E` - File extension suffix with or without leading `.`.
    ///
    /// # Returns
    ///
    /// - `Self` - Extension rule inheriting unspecified settings from [`XRobotsTagConfig`].
    pub fn new<E>(extension: E) -> Self
    where
        E: Into<String>,
    {
        Self {
            extension: extension.into(),
            name: String::new(),
            enabled: true,
            policy: None,
            overwrite_existing: None,
            status_filter: None,
        }
    }

    /// Sets the diagnostic rule name emitted in `X-Robots-Rule`.
    ///
    /// # Arguments
    ///
    /// - `N` - Valid RFC 9110 `tchar` rule label.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated extension rule.
    pub fn with_name<N>(mut self, name: N) -> Self
    where
        N: Into<String>,
    {
        self.set_name(name.into());
        self
    }

    /// Sets whether `X-Robots-Tag` stamping is active for matching extensions (`false` bypasses cleanly).
    ///
    /// # Arguments
    ///
    /// - `bool` - Enabled flag.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated extension rule.
    pub fn with_enabled(mut self, enabled: bool) -> Self {
        self.set_enabled(enabled);
        self
    }

    /// Overrides the [`XRobotsTagPolicy`] applied to matching file extensions.
    ///
    /// # Arguments
    ///
    /// - `XRobotsTagPolicy` - Policy for matching extensions.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated extension rule.
    pub fn with_policy(mut self, policy: XRobotsTagPolicy) -> Self {
        self.set_policy(Some(policy));
        self
    }

    /// Overrides whether pre-existing `X-Robots-Tag` headers are replaced for matching extensions.
    ///
    /// # Arguments
    ///
    /// - `bool` - Overwrite flag.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated extension rule.
    pub fn with_overwrite_existing(mut self, overwrite: bool) -> Self {
        self.set_overwrite_existing(Some(overwrite));
        self
    }

    /// Overrides the [`XRobotsStatusFilter`] for matching file extensions.
    ///
    /// # Arguments
    ///
    /// - `XRobotsStatusFilter` - Response status-code eligibility filter.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated extension rule.
    pub fn with_status_filter(mut self, filter: XRobotsStatusFilter) -> Self {
        self.set_status_filter(Some(filter));
        self
    }
}

/// Default enterprise configuration (`NoIndexAll` preset).
impl Default for XRobotsTagConfig {
    /// Constructs an [`XRobotsTagConfig`] using [`XRobotsTagPreset::NoIndexAll`].
    ///
    /// # Returns
    ///
    /// - `Self` - Default `noindex, nofollow` configuration.
    fn default() -> Self {
        Self::from_preset(XRobotsTagPreset::NoIndexAll)
    }
}

/// Preset constructors and fluent builders for [`XRobotsTagConfig`].
impl XRobotsTagConfig {
    /// Builds an [`XRobotsTagConfig`] from a curated enterprise [`XRobotsTagPreset`].
    ///
    /// # Arguments
    ///
    /// - `XRobotsTagPreset` - Curated crawler governance preset.
    ///
    /// # Returns
    ///
    /// - `Self` - Pre-configured [`XRobotsTagConfig`].
    pub fn from_preset(preset: XRobotsTagPreset) -> Self {
        let mut cfg: Self = Self {
            enabled: true,
            policy: XRobotsTagPolicy::default(),
            status_filter: XRobotsStatusFilter::SuccessAndRedirect,
            overwrite_existing: false,
            emit_diagnostic_header: false,
            path_rules: Vec::new(),
            extension_rules: Vec::new(),
            staging_host_patterns: Vec::new(),
            staging_policy: None,
            excluded_paths: Vec::new(),
            excluded_prefixes: Vec::new(),
        };
        match preset {
            XRobotsTagPreset::NoIndexAll => {}
            XRobotsTagPreset::BlockAiCrawlers => {
                cfg.set_policy(XRobotsTagPolicy::from_bot_rules(vec![
                    XRobotsBotRule::new(BOT_GPTBOT, vec![XRobotsDirective::NoIndex]),
                    XRobotsBotRule::new(BOT_CCBOT, vec![XRobotsDirective::NoIndex]),
                    XRobotsBotRule::new(BOT_GOOGLE_EXTENDED, vec![XRobotsDirective::NoIndex]),
                    XRobotsBotRule::new(BOT_ANTHROPIC_AI, vec![XRobotsDirective::NoIndex]),
                    XRobotsBotRule::new(BOT_BYTESPIDER, vec![XRobotsDirective::NoIndex]),
                ]));
            }
            XRobotsTagPreset::StagingLockdown => {
                cfg.set_policy(XRobotsTagPolicy::new(vec![XRobotsDirective::None]))
                    .set_status_filter(XRobotsStatusFilter::All)
                    .set_overwrite_existing(true)
                    .set_emit_diagnostic_header(true);
            }
            XRobotsTagPreset::StrictPrivateApi => {
                cfg.set_policy(XRobotsTagPolicy::new(vec![
                    XRobotsDirective::NoIndex,
                    XRobotsDirective::NoFollow,
                    XRobotsDirective::NoArchive,
                    XRobotsDirective::NoSnippet,
                ]))
                .set_status_filter(XRobotsStatusFilter::All)
                .set_overwrite_existing(true);
            }
            XRobotsTagPreset::Disabled => {
                cfg.set_enabled(false);
            }
        }
        cfg
    }

    /// Sets whether `X-Robots-Tag` processing is enabled.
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

    /// Sets the default [`XRobotsTagPolicy`].
    ///
    /// # Arguments
    ///
    /// - `XRobotsTagPolicy` - Default crawler policy.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_policy(mut self, policy: XRobotsTagPolicy) -> Self {
        self.set_policy(policy);
        self
    }

    /// Sets the default response [`XRobotsStatusFilter`].
    ///
    /// # Arguments
    ///
    /// - `XRobotsStatusFilter` - Status-code filter.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_status_filter(mut self, filter: XRobotsStatusFilter) -> Self {
        self.set_status_filter(filter);
        self
    }

    /// Sets whether pre-existing `X-Robots-Tag` response headers are overwritten.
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

    /// Enables or disables emission of the `X-Robots-Rule` diagnostic response header.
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

    /// Appends a segment-bounded [`XRobotsTagPathRule`] override.
    ///
    /// # Arguments
    ///
    /// - `XRobotsTagPathRule` - Per-prefix path rule.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_path_rule(mut self, rule: XRobotsTagPathRule) -> Self {
        self.get_mut_path_rules().push(rule);
        self
    }

    /// Appends a case-insensitive [`XRobotsTagExtensionRule`] override.
    ///
    /// # Arguments
    ///
    /// - `XRobotsTagExtensionRule` - File-extension suffix rule.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_extension_rule(mut self, rule: XRobotsTagExtensionRule) -> Self {
        self.get_mut_extension_rules().push(rule);
        self
    }

    /// Appends a staging/preview `Host` wildcard pattern (for example `"*.staging.*"` or `"*.preview.*"`).
    ///
    /// # Arguments
    ///
    /// - `H` - Host pattern string.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_staging_host_pattern<H>(mut self, pattern: H) -> Self
    where
        H: Into<String>,
    {
        self.get_mut_staging_host_patterns().push(pattern.into());
        self
    }

    /// Sets a custom [`XRobotsTagPolicy`] applied when a staging host pattern matches.
    ///
    /// # Arguments
    ///
    /// - `XRobotsTagPolicy` - Policy applied to staging hosts.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_staging_policy(mut self, policy: XRobotsTagPolicy) -> Self {
        self.set_staging_policy(Some(policy));
        self
    }

    /// Appends an exact request path excluded from `X-Robots-Tag` stamping.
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

    /// Appends a segment-bounded request path prefix excluded from `X-Robots-Tag` stamping.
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

/// Core internal lookup and rule resolution helpers for [`XRobotsTagEngineInner`].
impl XRobotsTagEngineInner {
    /// Returns the calling worker's cache-line-isolated telemetry stripe.
    ///
    /// # Returns
    ///
    /// - `&XRobotsTelemetryStripe` - Active worker stripe.
    #[inline(always)]
    pub(crate) fn stripe(&self) -> &XRobotsTelemetryStripe {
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

    /// Checks whether the incoming request `Host` header matches any compiled staging-domain wildcard pattern.
    ///
    /// # Arguments
    ///
    /// - `&RequestHeaders` - Incoming request header map.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when a configured staging host pattern matched.
    #[inline(always)]
    pub(crate) fn matches_staging_host(&self, headers: &RequestHeaders) -> bool {
        let Self { staging_hosts, .. } = self;
        let Some(raw_host) = find_request_host(headers) else {
            return false;
        };
        let host: &str = extract_host_without_port(raw_host);
        if host.is_empty() {
            return false;
        }
        for pattern in staging_hosts.iter() {
            if matches_host_pattern(host, pattern) {
                return true;
            }
        }
        false
    }

    /// Finds the longest matching segment-bounded path rule index using 256-bit prefiltering.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Matched index in `self.path_rules`, if any.
    #[inline(always)]
    pub(crate) fn find_path_rule_index(&self, path: &str) -> Option<usize> {
        let Self {
            path_rules,
            path_rule_first_mask,
            has_root_path_rule,
            min_path_rule_len,
            ..
        } = self;
        let pb: &[u8] = path.as_bytes();
        if pb.len() < *min_path_rule_len {
            return None;
        }
        if !*has_root_path_rule && !mask256_contains(path_rule_first_mask, pb[1]) {
            return None;
        }
        for (idx, rule) in path_rules.iter().enumerate() {
            if matches_segment_prefix(path, rule.pattern.as_ref()) {
                return Some(idx);
            }
        }
        None
    }

    /// Finds the first matching case-insensitive file-extension rule index using 256-bit last-byte prefiltering.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Matched index in `self.extension_rules`, if any.
    #[inline(always)]
    pub(crate) fn find_extension_rule_index(&self, path: &str) -> Option<usize> {
        let Self {
            extension_rules,
            ext_last_byte_mask,
            min_ext_len,
            ..
        } = self;
        let pb: &[u8] = path.as_bytes();
        if pb.len() <= *min_ext_len {
            return None;
        }
        if !mask256_contains(ext_last_byte_mask, pb[pb.len() - 1]) {
            return None;
        }
        for (idx, rule) in extension_rules.iter().enumerate() {
            if matches_extension_suffix(path, rule.pattern.as_ref()) {
                return Some(idx);
            }
        }
        None
    }

    /// Resolves `(XRobotsRuleSource, Option<usize>, &CompiledRobotsRule)` for an incoming request.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    /// - `&RequestHeaders` - Incoming request headers.
    ///
    /// # Returns
    ///
    /// - `Option<(XRobotsRuleSource, Option<usize>, &CompiledRobotsRule)>` - Resolved active rule or `None` when bypassed.
    #[inline(always)]
    pub(crate) fn resolve_request_rule(
        &self,
        path: &str,
        headers: &RequestHeaders,
    ) -> Option<(XRobotsRuleSource, Option<usize>, &CompiledRobotsRule)> {
        let Self {
            enabled,
            default_rule,
            staging_rule,
            path_rules,
            extension_rules,
            ..
        } = self;
        if !*enabled || self.is_excluded(path) {
            return None;
        }
        if let Some(ref s_rule) = *staging_rule
            && self.matches_staging_host(headers)
        {
            return Some((XRobotsRuleSource::StagingHost, None, s_rule));
        }
        if let Some(idx) = self.find_path_rule_index(path) {
            let rule: &CompiledRobotsRule = &path_rules[idx];
            if !rule.enabled {
                return None;
            }
            return Some((XRobotsRuleSource::PathRule, Some(idx), rule));
        }
        if let Some(idx) = self.find_extension_rule_index(path) {
            let rule: &CompiledRobotsRule = &extension_rules[idx];
            if !rule.enabled {
                return None;
            }
            return Some((XRobotsRuleSource::ExtensionRule, Some(idx), rule));
        }
        Some((XRobotsRuleSource::Default, None, default_rule))
    }

    /// Looks up the compiled rule referenced by a previously resolved [`XRobotsTagSummary`].
    ///
    /// # Arguments
    ///
    /// - `XRobotsTagSummary` - Request-phase summary snapshot.
    ///
    /// # Returns
    ///
    /// - `Option<&CompiledRobotsRule>` - Matching compiled rule, or `None` when bypassed.
    #[inline(always)]
    pub(crate) fn rule_for_summary(
        &self,
        summary: XRobotsTagSummary,
    ) -> Option<&CompiledRobotsRule> {
        let Self {
            default_rule,
            staging_rule,
            path_rules,
            extension_rules,
            ..
        } = self;
        match summary.get_source() {
            XRobotsRuleSource::Default => Some(default_rule),
            XRobotsRuleSource::StagingHost => staging_rule.as_ref(),
            XRobotsRuleSource::PathRule => summary
                .get_rule_index()
                .and_then(|idx: usize| path_rules.get(idx)),
            XRobotsRuleSource::ExtensionRule => summary
                .get_rule_index()
                .and_then(|idx: usize| extension_rules.get(idx)),
            XRobotsRuleSource::Bypassed => None,
        }
    }
}

/// Compilation, request resolution, response stamping, and telemetry APIs for [`XRobotsTagEngine`].
impl XRobotsTagEngine {
    /// Validates and compiles `config` into an immutable zero-allocation [`XRobotsTagEngine`].
    ///
    /// # Arguments
    ///
    /// - `XRobotsTagConfig` - Declarative `X-Robots-Tag` configuration.
    ///
    /// # Returns
    ///
    /// - `XRobotsTagResult<Self>` - Compiled engine or validation error.
    pub fn compile(config: XRobotsTagConfig) -> XRobotsTagResult<Self> {
        let master_enabled: bool = config.get_enabled();
        let default_status_filter: XRobotsStatusFilter = config.get_status_filter();
        let default_overwrite: bool = config.get_overwrite_existing();
        let default_headers: Box<[Box<str>]> =
            compile_policy_headers(config.get_policy(), master_enabled)?;
        let default_rule: CompiledRobotsRule = CompiledRobotsRule {
            pattern: Box::from(""),
            label: Box::from(RULE_LABEL_DEFAULT),
            enabled: master_enabled,
            status_filter: default_status_filter,
            overwrite_existing: default_overwrite,
            frozen_headers: default_headers,
        };
        let mut compiled_staging_hosts: Vec<CompiledHostPattern> =
            Vec::with_capacity(config.get_staging_host_patterns().len());
        for raw_host in config.get_staging_host_patterns() {
            compiled_staging_hosts.push(compile_host_pattern(raw_host)?);
        }
        let staging_rule: Option<CompiledRobotsRule> = if compiled_staging_hosts.is_empty() {
            None
        } else {
            let staging_policy_opt: Option<XRobotsTagPolicy> = config.get_staging_policy();
            let fallback_staging: XRobotsTagPolicy = XRobotsTagPolicy::default();
            let effective_staging: &XRobotsTagPolicy =
                staging_policy_opt.as_ref().unwrap_or(&fallback_staging);
            let frozen: Box<[Box<str>]> = compile_policy_headers(effective_staging, true)?;
            Some(CompiledRobotsRule {
                pattern: Box::from(""),
                label: Box::from(RULE_LABEL_STAGING_HOST),
                enabled: true,
                status_filter: default_status_filter,
                overwrite_existing: true,
                frozen_headers: frozen,
            })
        };
        let mut compiled_path_rules: Vec<CompiledRobotsRule> =
            Vec::with_capacity(config.get_path_rules().len());
        for raw_rule in config.get_path_rules() {
            let norm_prefix: String = normalize_config_path(raw_rule.get_prefix())?;
            let label: Box<str> = validate_rule_name(raw_rule.get_name(), RULE_LABEL_PATH)?;
            let rule_enabled: bool = raw_rule.get_enabled();
            let policy_opt: Option<XRobotsTagPolicy> = raw_rule.get_policy();
            let policy_ref: &XRobotsTagPolicy =
                policy_opt.as_ref().unwrap_or_else(|| config.get_policy());
            let frozen: Box<[Box<str>]> = compile_policy_headers(policy_ref, rule_enabled)?;
            compiled_path_rules.push(CompiledRobotsRule {
                pattern: norm_prefix.into_boxed_str(),
                label,
                enabled: rule_enabled,
                status_filter: raw_rule
                    .get_status_filter()
                    .unwrap_or(default_status_filter),
                overwrite_existing: raw_rule
                    .get_overwrite_existing()
                    .unwrap_or(default_overwrite),
                frozen_headers: frozen,
            });
        }
        compiled_path_rules.sort_by(|a: &CompiledRobotsRule, b: &CompiledRobotsRule| {
            b.pattern.len().cmp(&a.pattern.len())
        });
        let rule_prefixes: Vec<Box<str>> = compiled_path_rules
            .iter()
            .map(|r: &CompiledRobotsRule| r.pattern.clone())
            .collect();
        let (path_rule_first_mask, has_root_path_rule, min_path_rule_len): PrefixFilterMeta =
            build_prefix_filter_meta(&rule_prefixes);
        let mut compiled_ext_rules: Vec<CompiledRobotsRule> =
            Vec::with_capacity(config.get_extension_rules().len());
        for raw_rule in config.get_extension_rules() {
            let norm_ext: Box<str> = normalize_extension(raw_rule.get_extension())?;
            let label: Box<str> = validate_rule_name(raw_rule.get_name(), RULE_LABEL_EXT)?;
            let rule_enabled: bool = raw_rule.get_enabled();
            let policy_opt: Option<XRobotsTagPolicy> = raw_rule.get_policy();
            let policy_ref: &XRobotsTagPolicy =
                policy_opt.as_ref().unwrap_or_else(|| config.get_policy());
            let frozen: Box<[Box<str>]> = compile_policy_headers(policy_ref, rule_enabled)?;
            compiled_ext_rules.push(CompiledRobotsRule {
                pattern: norm_ext,
                label,
                enabled: rule_enabled,
                status_filter: raw_rule
                    .get_status_filter()
                    .unwrap_or(default_status_filter),
                overwrite_existing: raw_rule
                    .get_overwrite_existing()
                    .unwrap_or(default_overwrite),
                frozen_headers: frozen,
            });
        }
        let (ext_last_byte_mask, min_ext_len): ExtensionFilterMeta =
            build_extension_filter_meta(&compiled_ext_rules);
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
        let telemetry: Box<[XRobotsTelemetryStripe; TELEMETRY_STRIPE_COUNT]> =
            Box::new(from_fn(|_: usize| XRobotsTelemetryStripe::default()));
        Ok(Self {
            inner: Arc::new(XRobotsTagEngineInner {
                enabled: master_enabled,
                default_rule,
                staging_rule,
                staging_hosts: compiled_staging_hosts.into_boxed_slice(),
                path_rules: compiled_path_rules.into_boxed_slice(),
                path_rule_first_mask,
                has_root_path_rule,
                min_path_rule_len,
                extension_rules: compiled_ext_rules.into_boxed_slice(),
                ext_last_byte_mask,
                min_ext_len,
                emit_diagnostic_header: config.get_emit_diagnostic_header(),
                excluded_small,
                excluded_set,
                excluded_prefixes: norm_excluded_prefixes.into_boxed_slice(),
                excluded_first_mask,
                has_root_exclusion,
                has_exclusions,
                telemetry,
            }),
        })
    }

    /// Resolves the matching `X-Robots-Tag` rule synchronously during the request phase and stores [`XRobotsTagSummary`] in `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Incoming request context.
    ///
    /// # Returns
    ///
    /// - `XRobotsTagSummary` - Request-phase resolved summary.
    #[inline]
    pub fn process_request_sync(&self, ctx: &mut Context) -> XRobotsTagSummary {
        let Self { inner } = self;
        let stripe: &XRobotsTelemetryStripe = inner.stripe();
        stripe.requests_checked.fetch_add(1, Ordering::Relaxed);
        let path: &str = ctx.get_request().get_path().as_str();
        let headers: &RequestHeaders = ctx.get_request().get_headers();
        let summary: XRobotsTagSummary = match inner.resolve_request_rule(path, headers) {
            Some((source, rule_index, _)) => {
                match source {
                    XRobotsRuleSource::StagingHost => {
                        stripe.staging_host_matches.fetch_add(1, Ordering::Relaxed);
                    }
                    XRobotsRuleSource::PathRule => {
                        stripe.path_rule_matches.fetch_add(1, Ordering::Relaxed);
                    }
                    XRobotsRuleSource::ExtensionRule => {
                        stripe
                            .extension_rule_matches
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    XRobotsRuleSource::Default | XRobotsRuleSource::Bypassed => {}
                }
                XRobotsTagSummary {
                    outcome: XRobotsOutcome::Pending,
                    source,
                    rule_index,
                    headers_written: 0,
                }
            }
            None => {
                stripe.bypassed.fetch_add(1, Ordering::Relaxed);
                XRobotsTagSummary {
                    outcome: XRobotsOutcome::Bypassed,
                    source: XRobotsRuleSource::Bypassed,
                    rule_index: None,
                    headers_written: 0,
                }
            }
        };
        store_summary(ctx, summary);
        summary
    }

    /// Stamps pre-frozen `X-Robots-Tag` header(s) onto the response synchronously without heap formatting.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `XRobotsTagSummary` - Finalized per-request summary.
    #[inline]
    pub fn process_response_sync(&self, ctx: &mut Context) -> XRobotsTagSummary {
        let Self { inner } = self;
        let stripe: &XRobotsTelemetryStripe = inner.stripe();
        stripe.responses_checked.fetch_add(1, Ordering::Relaxed);
        let emit_diag: bool = inner.emit_diagnostic_header;
        let (summary, _): (XRobotsTagSummary, &str) = update_summary_in_place(
            ctx,
            |existing: Option<XRobotsTagSummary>, req: &Request, resp: &mut Response| {
                let mut summary: XRobotsTagSummary = match existing {
                    Some(prev) => prev,
                    None => {
                        let path: &str = req.get_path().as_str();
                        let headers: &RequestHeaders = req.get_headers();
                        match inner.resolve_request_rule(path, headers) {
                            Some((source, rule_index, _)) => XRobotsTagSummary {
                                outcome: XRobotsOutcome::Pending,
                                source,
                                rule_index,
                                headers_written: 0,
                            },
                            None => XRobotsTagSummary {
                                outcome: XRobotsOutcome::Bypassed,
                                source: XRobotsRuleSource::Bypassed,
                                rule_index: None,
                                headers_written: 0,
                            },
                        }
                    }
                };
                let Some(rule) = inner.rule_for_summary(summary) else {
                    stripe.bypassed.fetch_add(1, Ordering::Relaxed);
                    summary.outcome = XRobotsOutcome::Bypassed;
                    if emit_diag {
                        write_response_header_reuse(
                            resp.get_mut_headers(),
                            HEADER_X_ROBOTS_RULE,
                            RULE_LABEL_BYPASSED,
                        );
                    }
                    return (summary, RULE_LABEL_BYPASSED);
                };
                let status_code: usize = resp.get_status_code();
                if !status_matches_filter(status_code, rule.status_filter) {
                    stripe.bypassed.fetch_add(1, Ordering::Relaxed);
                    summary.outcome = XRobotsOutcome::StatusFiltered;
                    if emit_diag {
                        write_response_header_reuse(
                            resp.get_mut_headers(),
                            HEADER_X_ROBOTS_RULE,
                            RULE_LABEL_STATUS_FILTERED,
                        );
                    }
                    return (summary, RULE_LABEL_STATUS_FILTERED);
                }
                if !rule.overwrite_existing && has_response_robots_header(resp.get_headers()) {
                    stripe.preserved_existing.fetch_add(1, Ordering::Relaxed);
                    summary.outcome = XRobotsOutcome::PreservedExisting;
                    if emit_diag {
                        write_response_header_reuse(
                            resp.get_mut_headers(),
                            HEADER_X_ROBOTS_RULE,
                            RULE_LABEL_PRESERVED,
                        );
                    }
                    return (summary, RULE_LABEL_PRESERVED);
                }
                stamp_frozen_robots_headers(resp, rule.frozen_headers.as_ref());
                summary.outcome = XRobotsOutcome::Applied;
                summary.headers_written = rule.frozen_headers.len() as u16;
                stripe.headers_applied.fetch_add(1, Ordering::Relaxed);
                let rule_label: &str = rule.label.as_ref();
                if emit_diag {
                    write_response_header_reuse(
                        resp.get_mut_headers(),
                        HEADER_X_ROBOTS_RULE,
                        rule_label,
                    );
                }
                (summary, rule_label)
            },
        );
        summary
    }

    /// Aggregates a point-in-time telemetry snapshot across all 32 cache-line-aligned atomic stripes.
    ///
    /// # Returns
    ///
    /// - `XRobotsTagMetricsSnapshot` - Aggregated request, rule match, stamping, and bypass telemetry.
    pub fn metrics(&self) -> XRobotsTagMetricsSnapshot {
        let Self { inner } = self;
        let mut snap: XRobotsTagMetricsSnapshot = XRobotsTagMetricsSnapshot::default();
        for stripe in inner.telemetry.iter() {
            snap.requests_checked += stripe.requests_checked.load(Ordering::Relaxed);
            snap.responses_checked += stripe.responses_checked.load(Ordering::Relaxed);
            snap.headers_applied += stripe.headers_applied.load(Ordering::Relaxed);
            snap.staging_host_matches += stripe.staging_host_matches.load(Ordering::Relaxed);
            snap.path_rule_matches += stripe.path_rule_matches.load(Ordering::Relaxed);
            snap.extension_rule_matches += stripe.extension_rule_matches.load(Ordering::Relaxed);
            snap.preserved_existing += stripe.preserved_existing.load(Ordering::Relaxed);
            snap.bypassed += stripe.bypassed.load(Ordering::Relaxed);
        }
        snap
    }
}

/// Process-wide lifecycle controller and `Context` summary accessors for [`XRobotsTagPlugin`].
impl XRobotsTagPlugin {
    /// Compiles `config` and installs the process-wide [`XRobotsTagEngine`] once.
    ///
    /// # Arguments
    ///
    /// - `XRobotsTagConfig` - Declarative `X-Robots-Tag` configuration.
    ///
    /// # Returns
    ///
    /// - `XRobotsTagResult<XRobotsTagEngine>` - Installed engine handle or validation/duplicate error.
    pub fn init(config: XRobotsTagConfig) -> XRobotsTagResult<XRobotsTagEngine> {
        let engine: XRobotsTagEngine = XRobotsTagEngine::compile(config)?;
        X_ROBOTS_TAG_ENGINE
            .set(engine.clone())
            .map_err(|_: XRobotsTagEngine| XRobotsTagError::AlreadyInitialized)?;
        Ok(engine)
    }

    /// Returns a cloned handle to the globally installed [`XRobotsTagEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<XRobotsTagEngine>` - Global engine handle, or `None`.
    #[inline(always)]
    pub fn engine() -> Option<XRobotsTagEngine> {
        X_ROBOTS_TAG_ENGINE.get().cloned()
    }

    /// Returns aggregated telemetry for the globally installed [`XRobotsTagEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<XRobotsTagMetricsSnapshot>` - Aggregated telemetry snapshot, or `None`.
    pub fn metrics() -> Option<XRobotsTagMetricsSnapshot> {
        X_ROBOTS_TAG_ENGINE.get().map(XRobotsTagEngine::metrics)
    }

    /// Reads the per-request [`XRobotsTagSummary`] stored in `ctx`, if present.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Request/response context.
    ///
    /// # Returns
    ///
    /// - `Option<XRobotsTagSummary>` - Stored evaluation summary, or `None`.
    #[inline(always)]
    pub fn summary(ctx: &Context) -> Option<XRobotsTagSummary> {
        load_summary(ctx)
    }
}

/// Implements [`ServerHook`] for [`XRobotsTagRequestHook`] with a zero-future synchronous fast path.
impl ServerHook for XRobotsTagRequestHook {
    /// Constructs [`XRobotsTagRequestHook`].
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

    /// Synchronously resolves the active `X-Robots-Tag` rule without allocating an async future.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = X_ROBOTS_TAG_ENGINE.get() else {
            return Some(Status::Continue);
        };
        let _: XRobotsTagSummary = engine.process_request_sync(ctx);
        Some(Status::Continue)
    }

    /// Resolves the active `X-Robots-Tag` rule when invoked asynchronously.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always `Status::Continue`.
    async fn handle(self, _: &mut Stream, ctx: &mut Context) -> Status {
        let Some(engine) = X_ROBOTS_TAG_ENGINE.get() else {
            return Status::Continue;
        };
        let _: XRobotsTagSummary = engine.process_request_sync(ctx);
        Status::Continue
    }
}

/// Implements [`ServerHook`] for [`XRobotsTagResponseHook`] with a zero-future synchronous fast path.
impl ServerHook for XRobotsTagResponseHook {
    /// Constructs [`XRobotsTagResponseHook`].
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

    /// Synchronously stamps pre-frozen `X-Robots-Tag` headers without allocating an async future.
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
        let Some(engine) = X_ROBOTS_TAG_ENGINE.get() else {
            return Some(Status::Continue);
        };
        let _: XRobotsTagSummary = engine.process_response_sync(ctx);
        Some(Status::Continue)
    }

    /// Stamps pre-frozen `X-Robots-Tag` headers when invoked asynchronously.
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
        let Some(engine) = X_ROBOTS_TAG_ENGINE.get() else {
            return Status::Continue;
        };
        let _: XRobotsTagSummary = engine.process_response_sync(ctx);
        Status::Continue
    }
}
