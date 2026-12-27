use super::*;

/// Implements [`Display`] for [`StrictOriginCheckError`].
impl Display for StrictOriginCheckError {
    /// Formats a human-readable validation or lifecycle error description.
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
            Self::InvalidTrustedOrigin(origin) => {
                write!(f, "{ERR_INVALID_TRUSTED_ORIGIN}{origin}")
            }
            Self::InvalidPathRule(rule) => write!(f, "{ERR_INVALID_PATH_RULE}{rule}"),
            Self::InvalidRejectStatus(code) => write!(f, "{ERR_INVALID_REJECT_STATUS}{code}"),
            Self::InvalidHeaderValue(val) => write!(f, "{ERR_INVALID_HEADER_VALUE}{val}"),
            Self::EmptyMethodMask => f.write_str(ERR_EMPTY_METHOD_MASK),
            Self::AlreadyInitialized => f.write_str(ERR_ALREADY_INITIALIZED),
        }
    }
}

/// Implements [`Error`] for [`StrictOriginCheckError`].
impl Error for StrictOriginCheckError {}

/// Inherent helpers for [`OriginScheme`].
impl OriginScheme {
    /// Returns the lowercase canonical scheme token (`"http"` or `"https"`).
    ///
    /// # Returns
    ///
    /// - `&'static str` - Canonical lowercase scheme token.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http => SCHEME_HTTP,
            Self::Https => SCHEME_HTTPS,
        }
    }

    /// Returns the default TCP port for this scheme (`80` for HTTP, `443` for HTTPS).
    ///
    /// # Returns
    ///
    /// - `u16` - Default TCP port number.
    #[must_use]
    pub fn default_port(self) -> u16 {
        match self {
            Self::Http => DEFAULT_HTTP_PORT,
            Self::Https => DEFAULT_HTTPS_PORT,
        }
    }
}

/// Inherent helpers for [`FetchSiteToken`].
impl FetchSiteToken {
    /// Returns the canonical W3C `Sec-Fetch-Site` token string.
    ///
    /// # Returns
    ///
    /// - `&'static str` - Canonical lowercase token.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SameOrigin => TOKEN_SITE_SAME_ORIGIN,
            Self::SameSite => TOKEN_SITE_SAME_SITE,
            Self::CrossSite => TOKEN_SITE_CROSS_SITE,
            Self::None => TOKEN_SITE_NONE,
            Self::Unknown => TOKEN_UNKNOWN,
        }
    }
}

/// Inherent helpers for [`StrictOriginCheckDecision`].
impl StrictOriginCheckDecision {
    /// Returns `true` when this decision allows the request to proceed.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` for any `Allow*` variant, `false` for any `Block*` variant.
    #[must_use]
    pub fn is_allowed(self) -> bool {
        match self {
            Self::AllowDisabled => true,
            Self::AllowSafeMethod => true,
            Self::AllowExcludedPath => true,
            Self::AllowBypassed => true,
            Self::AllowSameOrigin => true,
            Self::AllowTrustedOrigin => true,
            Self::AllowSameSite => true,
            Self::AllowNonBrowser => true,
            Self::AllowMissingOrigin => true,
            Self::BlockNullOrigin => false,
            Self::BlockCrossSiteFetch => false,
            Self::BlockUntrustedOrigin => false,
            Self::BlockInvalidOrigin => false,
            Self::BlockUntrustedReferer => false,
            Self::BlockInvalidReferer => false,
            Self::BlockMissingOrigin => false,
        }
    }

    /// Returns the canonical diagnostic `X-Origin-Check-Action` label for this decision.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether `monitor_only` suppressed enforcement for a block decision.
    ///
    /// # Returns
    ///
    /// - `&'static str` - Action header token.
    #[must_use]
    pub fn action_label(self, monitor_only: bool) -> &'static str {
        match self {
            Self::AllowDisabled => ACTION_ALLOW_DISABLED,
            Self::AllowSafeMethod => ACTION_ALLOW_SAFE_METHOD,
            Self::AllowExcludedPath => ACTION_ALLOW_EXCLUDED,
            Self::AllowBypassed => ACTION_ALLOW_BYPASSED,
            Self::AllowSameOrigin => ACTION_ALLOW_SAME_ORIGIN,
            Self::AllowTrustedOrigin => ACTION_ALLOW_TRUSTED_ORIGIN,
            Self::AllowSameSite => ACTION_ALLOW_SAME_SITE,
            Self::AllowNonBrowser => ACTION_ALLOW_NON_BROWSER,
            Self::AllowMissingOrigin => ACTION_ALLOW_MISSING,
            _ => {
                if monitor_only {
                    ACTION_MONITOR_VIOLATION
                } else {
                    ACTION_BLOCKED
                }
            }
        }
    }
}

/// Implements [`Default`] for [`StrictOriginCheckConfig`] using [`StrictOriginCheckPreset::StrictSameOrigin`].
impl Default for StrictOriginCheckConfig {
    /// Returns the default strict same-origin configuration.
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self::from_preset(StrictOriginCheckPreset::StrictSameOrigin)
    }
}

/// Declarative builders and presets for [`StrictOriginCheckConfig`].
impl StrictOriginCheckConfig {
    /// Creates a [`StrictOriginCheckConfig`] initialized from one of the 5 enterprise presets.
    ///
    /// # Arguments
    ///
    /// - `StrictOriginCheckPreset` - Predefined security profile.
    ///
    /// # Returns
    ///
    /// - `Self` - Preset configuration ready for optional customization.
    #[must_use]
    pub fn from_preset(preset: StrictOriginCheckPreset) -> Self {
        let mut cfg: Self = Self {
            enabled: true,
            checked_methods: METHOD_BIT_UNSAFE_DEFAULT,
            trusted_origins: Vec::new(),
            allow_same_site: false,
            require_origin_on_unsafe: true,
            allow_missing_when_non_browser: false,
            allow_referer_fallback: true,
            trust_proxy_headers: false,
            default_scheme: None,
            excluded_paths: Vec::new(),
            excluded_prefixes: Vec::new(),
            monitor_only: false,
            inject_vary: true,
            emit_action_header: false,
            reject_status: DEFAULT_STRICT_ORIGIN_REJECT_STATUS,
            reject_content_type: DEFAULT_STRICT_ORIGIN_REJECT_CONTENT_TYPE.to_owned(),
            reject_body: DEFAULT_STRICT_ORIGIN_REJECT_BODY.to_owned(),
        };
        match preset {
            StrictOriginCheckPreset::StrictSameOrigin => {}
            StrictOriginCheckPreset::SameSiteWithTrustedOrigins => {
                let _: &mut Self = cfg.set_allow_same_site(true);
            }
            StrictOriginCheckPreset::BrowserMutationsOnly => {
                let _: &mut Self = cfg.set_allow_missing_when_non_browser(true);
            }
            StrictOriginCheckPreset::AuditOnly => {
                let _: &mut Self = cfg.set_monitor_only(true);
                let _: &mut Self = cfg.set_emit_action_header(true);
            }
            StrictOriginCheckPreset::Disabled => {
                let _: &mut Self = cfg.set_enabled(false);
                let _: &mut Self = cfg.set_inject_vary(false);
            }
        }
        cfg
    }

    /// Appends a trusted exact origin (`https://app.example.com`) or wildcard subdomain rule (`https://*.example.com`).
    ///
    /// # Arguments
    ///
    /// - `&str` - Trusted origin pattern.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - Builder reference for chaining.
    pub fn add_trusted_origin(&mut self, origin: &str) -> &mut Self {
        self.get_mut_trusted_origins().push(origin.to_owned());
        self
    }

    /// Appends an exact path excluded from origin verification.
    ///
    /// # Arguments
    ///
    /// - `&str` - Exact normalized path starting with `/`.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - Builder reference for chaining.
    pub fn add_excluded_path(&mut self, path: &str) -> &mut Self {
        self.get_mut_excluded_paths().push(path.to_owned());
        self
    }

    /// Appends a segment-bounded path prefix excluded from origin verification.
    ///
    /// # Arguments
    ///
    /// - `&str` - Path prefix starting with `/`.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - Builder reference for chaining.
    pub fn add_excluded_prefix(&mut self, prefix: &str) -> &mut Self {
        self.get_mut_excluded_prefixes().push(prefix.to_owned());
        self
    }
}

/// Inherent bitset helpers for [`PrefixMask256`].
impl PrefixMask256 {
    /// Marks `byte` present in this 256-bit prefilter mask.
    ///
    /// # Arguments
    ///
    /// - `u8` - Leading path byte after `/`.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn insert(&mut self, byte: u8) {
        let Self { bits } = self;
        let lane: usize = usize::from(byte >> 6);
        let shift: u32 = u32::from(byte & 63);
        bits[lane] |= 1u64 << shift;
    }

    /// Returns whether `byte` is present in this 256-bit prefilter mask.
    ///
    /// # Arguments
    ///
    /// - `u8` - Leading path byte after `/`.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when at least one configured prefix starts with `byte` after `/`.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn contains(self, byte: u8) -> bool {
        let Self { bits } = self;
        let lane: usize = usize::from(byte >> 6);
        let shift: u32 = u32::from(byte & 63);
        (bits[lane] & (1u64 << shift)) != 0
    }
}

/// Inherent methods for [`StrictOriginCheckEngine`].
impl StrictOriginCheckEngine {
    /// Validates and compiles a declarative [`StrictOriginCheckConfig`] into an immutable hot-path engine.
    ///
    /// # Arguments
    ///
    /// - `&StrictOriginCheckConfig` - Declarative plugin configuration.
    ///
    /// # Returns
    ///
    /// - `Result<Self, StrictOriginCheckError>` - Compiled engine or validation error.
    pub fn compile(config: &StrictOriginCheckConfig) -> Result<Self, StrictOriginCheckError> {
        let enabled: bool = config.get_enabled();
        let checked_methods: u16 = config.get_checked_methods();
        if enabled && checked_methods == 0 {
            return Err(StrictOriginCheckError::EmptyMethodMask);
        }
        let reject_status: usize = config.get_reject_status();
        if !(REJECT_STATUS_MIN..=REJECT_STATUS_MAX).contains(&reject_status) {
            return Err(StrictOriginCheckError::InvalidRejectStatus(reject_status));
        }
        let ct_trimmed: &str = config.get_reject_content_type().trim();
        if ct_trimmed.is_empty() || !is_safe_ascii_bytes(ct_trimmed.as_bytes(), true) {
            return Err(StrictOriginCheckError::InvalidHeaderValue(
                config.get_reject_content_type().clone(),
            ));
        }
        let mut exact_trusted_list: Vec<Box<str>> = Vec::new();
        let mut wildcard_rules: Vec<CompiledWildcardOrigin> = Vec::new();
        let mut trusted_exact_len_mask: u64 = 0;
        for raw_origin in config.get_trusted_origins() {
            let (exact_opt, wild_opt): (Option<Box<str>>, Option<CompiledWildcardOrigin>) =
                compile_trusted_origin_entry(raw_origin)?;
            if let Some(exact) = exact_opt {
                trusted_exact_len_mask |= length_mask_bit(exact.len());
                if !exact_trusted_list
                    .iter()
                    .map(Box::as_ref)
                    .any(|item: &str| item == exact.as_ref())
                {
                    exact_trusted_list.push(exact);
                }
            }
            if let Some(wild) = wild_opt {
                wildcard_rules.push(wild);
            }
        }
        let (trusted_exact_small, trusted_exact_set): ExactStrPartition =
            if exact_trusted_list.len() <= EXACT_LINEAR_THRESHOLD {
                (exact_trusted_list.into_boxed_slice(), None)
            } else {
                let mut set: HashSetXxHash3_64<Box<str>> =
                    HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
                for item in exact_trusted_list {
                    let _: bool = set.insert(item);
                }
                (Box::new([]), Some(set))
            };
        let mut excluded_exact_list: Vec<Box<str>> = Vec::new();
        let mut excluded_root_exact: bool = false;
        let mut excluded_exact_mask: PrefixMask256 = PrefixMask256::default();
        let mut excluded_exact_len_mask: u64 = 0;
        for raw_path in config.get_excluded_paths() {
            let norm: String = normalize_path_rule(raw_path)?;
            if norm.as_str() == ROOT_PATH {
                excluded_root_exact = true;
            } else {
                let nb: &[u8] = norm.as_bytes();
                excluded_exact_mask.insert(nb[1]);
                excluded_exact_len_mask |= length_mask_bit(nb.len());
                if !excluded_exact_list
                    .iter()
                    .map(Box::as_ref)
                    .any(|item: &str| item == norm.as_str())
                {
                    excluded_exact_list.push(norm.into_boxed_str());
                }
            }
        }
        let (excluded_exact_small, excluded_exact_set): ExactStrPartition =
            if excluded_exact_list.len() <= EXACT_LINEAR_THRESHOLD {
                (excluded_exact_list.into_boxed_slice(), None)
            } else {
                let mut set: HashSetXxHash3_64<Box<str>> =
                    HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
                for item in excluded_exact_list {
                    let _: bool = set.insert(item);
                }
                (Box::new([]), Some(set))
            };
        let mut excluded_prefix_list: Vec<String> = Vec::new();
        let mut excluded_prefix_mask: PrefixMask256 = PrefixMask256::default();
        let mut excluded_root_prefix: bool = false;
        for raw_prefix in config.get_excluded_prefixes() {
            let norm: String = normalize_path_rule(raw_prefix)?;
            if norm.as_str() == ROOT_PATH {
                excluded_root_prefix = true;
            } else {
                let first_after_slash: u8 = norm.as_bytes()[1];
                excluded_prefix_mask.insert(first_after_slash);
                if !excluded_prefix_list
                    .iter()
                    .any(|item: &String| item.as_str() == norm.as_str())
                {
                    excluded_prefix_list.push(norm);
                }
            }
        }
        excluded_prefix_list
            .sort_by(|a: &String, b: &String| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        let excluded_prefix_list: Vec<Box<str>> = excluded_prefix_list
            .into_iter()
            .map(String::into_boxed_str)
            .collect();
        let has_exclusions: bool = excluded_root_exact
            || !excluded_exact_small.is_empty()
            || excluded_exact_set.is_some()
            || excluded_root_prefix
            || !excluded_prefix_list.is_empty();
        let inject_vary: bool = config.get_inject_vary();
        let emit_action_header: bool = config.get_emit_action_header();
        let (prebuilt_reject_wire, prebuilt_reject_head_wire): (Box<[u8]>, Box<[u8]>) =
            build_frozen_reject_wires(
                reject_status,
                ct_trimmed,
                config.get_reject_body(),
                inject_vary,
                emit_action_header,
            );
        let stripes: Box<TelemetryStripeArray> = Box::new(from_fn(|_: usize| {
            StrictOriginCheckTelemetryStripe::default()
        }));
        Ok(Self {
            inner: Arc::new(StrictOriginCheckEngineInner {
                enabled,
                checked_methods,
                allow_same_site: config.get_allow_same_site(),
                require_origin_on_unsafe: config.get_require_origin_on_unsafe(),
                allow_missing_when_non_browser: config.get_allow_missing_when_non_browser(),
                allow_referer_fallback: config.get_allow_referer_fallback(),
                trust_proxy_headers: config.get_trust_proxy_headers(),
                default_scheme: config.try_get_default_scheme(),
                monitor_only: config.get_monitor_only(),
                inject_vary,
                emit_action_header,
                reject_status,
                reject_content_type: Box::from(ct_trimmed),
                reject_body: config.get_reject_body().clone().into_boxed_str(),
                trusted_exact_len_mask,
                trusted_exact_small,
                trusted_exact_set,
                trusted_wildcards: wildcard_rules.into_boxed_slice(),
                has_exclusions,
                excluded_root_exact,
                excluded_exact_mask,
                excluded_exact_len_mask,
                excluded_exact_small,
                excluded_exact_set,
                excluded_prefix_mask,
                excluded_root_prefix,
                excluded_prefixes: excluded_prefix_list.into_boxed_slice(),
                prebuilt_reject_wire,
                prebuilt_reject_head_wire,
                stripes,
            }),
        })
    }

    /// Returns whether this engine is enabled.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when enabled.
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        let Self { inner } = self;
        inner.enabled
    }

    /// Returns whether `monitor_only` audit mode is enabled.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when audit-only mode is active.
    #[must_use]
    pub fn is_monitor_only(&self) -> bool {
        let Self { inner } = self;
        inner.monitor_only
    }

    /// Evaluates a [`Request`] against the compiled strict origin policy and records telemetry.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    ///
    /// # Returns
    ///
    /// - `StrictOriginCheckSummary` - Decision, extracted origin metadata, and enforcement status.
    #[must_use]
    pub fn evaluate(&self, request: &Request) -> StrictOriginCheckSummary {
        let Self { inner } = self;
        let stripe: &StrictOriginCheckTelemetryStripe =
            &inner.stripes[current_telemetry_stripe_index()];
        stripe.total_requests.fetch_add(1, Ordering::Relaxed);
        if !inner.enabled {
            stripe.allowed_disabled.fetch_add(1, Ordering::Relaxed);
            return StrictOriginCheckSummary {
                decision: StrictOriginCheckDecision::AllowDisabled,
                ..StrictOriginCheckSummary::default()
            };
        }
        let method_bit: u16 = method_to_bit(request.get_method());
        if (inner.checked_methods & method_bit) == 0 {
            stripe.allowed_safe_method.fetch_add(1, Ordering::Relaxed);
            return StrictOriginCheckSummary {
                decision: StrictOriginCheckDecision::AllowSafeMethod,
                ..StrictOriginCheckSummary::default()
            };
        }
        if inner.has_exclusions && self.is_path_excluded(request.get_path()) {
            stripe.allowed_excluded.fetch_add(1, Ordering::Relaxed);
            return StrictOriginCheckSummary {
                decision: StrictOriginCheckDecision::AllowExcludedPath,
                ..StrictOriginCheckSummary::default()
            };
        }
        let extracted: ExtractedOriginHeaders<'_> =
            extract_origin_headers(request, inner.trust_proxy_headers);
        let target_host: Option<&str> = if inner.trust_proxy_headers {
            extracted
                .forwarded_host
                .map(first_forwarded_token)
                .filter(|val: &&str| !val.is_empty())
                .or(extracted.host)
        } else {
            extracted.host
        };
        let mut summary: StrictOriginCheckSummary =
            self.classify_extracted(extracted, target_host, stripe);
        let is_violation: bool = !summary.get_decision().is_allowed();
        if is_violation {
            if inner.monitor_only {
                let _: &mut StrictOriginCheckSummary = summary.set_monitor_only(true);
                stripe.blocked_monitor_only.fetch_add(1, Ordering::Relaxed);
            } else {
                let _: &mut StrictOriginCheckSummary = summary.set_blocked(true);
                stripe.blocked_enforced.fetch_add(1, Ordering::Relaxed);
            }
        }
        summary
    }

    /// Records the decision-specific telemetry counter and finalizes `summary.decision`.
    ///
    /// # Arguments
    ///
    /// - `StrictOriginCheckSummary` - Summary accumulator to finalize.
    /// - `StrictOriginCheckDecision` - Evaluated policy decision.
    /// - `&AtomicU64` - Decision-specific stripe counter to increment.
    ///
    /// # Returns
    ///
    /// - `StrictOriginCheckSummary` - Finalized summary.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    fn finalize_decision(
        mut summary: StrictOriginCheckSummary,
        decision: StrictOriginCheckDecision,
        counter: &AtomicU64,
    ) -> StrictOriginCheckSummary {
        counter.fetch_add(1, Ordering::Relaxed);
        let _: &mut StrictOriginCheckSummary = summary.set_decision(decision);
        summary
    }

    /// Evaluates pure origin policy rules over single-pass extracted headers.
    ///
    /// # Arguments
    ///
    /// - `ExtractedOriginHeaders<'_>` - Single-pass extracted headers.
    /// - `Option<&str>` - Derived target authority (`X-Forwarded-Host` or `Host`).
    /// - `&StrictOriginCheckTelemetryStripe` - Active thread telemetry stripe.
    ///
    /// # Returns
    ///
    /// - `StrictOriginCheckSummary` - Populated decision and origin metadata.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    fn classify_extracted(
        &self,
        extracted: ExtractedOriginHeaders<'_>,
        target_host: Option<&str>,
        stripe: &StrictOriginCheckTelemetryStripe,
    ) -> StrictOriginCheckSummary {
        let Self { inner } = self;
        let mut summary: StrictOriginCheckSummary = StrictOriginCheckSummary {
            decision: StrictOriginCheckDecision::AllowDisabled,
            fetch_site: extracted.fetch_site,
            effective_origin: None,
            target_host: target_host.map(str::to_owned),
            used_referer: false,
            monitor_only: false,
            blocked: false,
            bypassed: false,
            vary_injected: false,
        };
        if let Some(raw_origin) = extracted.origin {
            let trimmed: &str = raw_origin.trim();
            if trimmed.is_empty()
                || eq_ignore_ascii_case_simd(trimmed.as_bytes(), ORIGIN_NULL_LITERAL.as_bytes())
            {
                return Self::finalize_decision(
                    summary,
                    StrictOriginCheckDecision::BlockNullOrigin,
                    &stripe.blocked_null_origin,
                );
            }
            let Some(parts) = parse_origin_parts(trimmed, false) else {
                return Self::finalize_decision(
                    summary,
                    StrictOriginCheckDecision::BlockInvalidOrigin,
                    &stripe.blocked_invalid_origin,
                );
            };
            let mut stack: OriginStackBuf = [const { MaybeUninit::uninit() }; ORIGIN_STACK_CAP];
            let norm_opt: Option<&str> =
                format_normalized_origin_into(parts.0, parts.1, parts.2, &mut stack);
            let _: &mut StrictOriginCheckSummary =
                summary.set_effective_origin(norm_opt.map(str::to_owned));
            if self.matches_trusted_origin(parts, norm_opt) {
                return Self::finalize_decision(
                    summary,
                    StrictOriginCheckDecision::AllowTrustedOrigin,
                    &stripe.allowed_trusted_origin,
                );
            }
            if origin_matches_target(
                parts,
                target_host,
                extracted.forwarded_proto,
                inner.default_scheme,
            ) {
                if extracted.fetch_site == Some(FetchSiteToken::CrossSite) {
                    return Self::finalize_decision(
                        summary,
                        StrictOriginCheckDecision::BlockCrossSiteFetch,
                        &stripe.blocked_cross_site_fetch,
                    );
                }
                return Self::finalize_decision(
                    summary,
                    StrictOriginCheckDecision::AllowSameOrigin,
                    &stripe.allowed_same_origin,
                );
            }
            if inner.allow_same_site && extracted.fetch_site == Some(FetchSiteToken::SameSite) {
                return Self::finalize_decision(
                    summary,
                    StrictOriginCheckDecision::AllowSameSite,
                    &stripe.allowed_same_site,
                );
            }
            return Self::finalize_decision(
                summary,
                StrictOriginCheckDecision::BlockUntrustedOrigin,
                &stripe.blocked_untrusted_origin,
            );
        }
        if let Some(site) = extracted.fetch_site {
            match site {
                FetchSiteToken::CrossSite => {
                    if inner.allow_referer_fallback
                        && let Some(raw_ref) = extracted.referer
                        && let Some(parts) = parse_origin_parts(raw_ref, true)
                    {
                        let mut stack: OriginStackBuf =
                            [const { MaybeUninit::uninit() }; ORIGIN_STACK_CAP];
                        let norm_opt: Option<&str> =
                            format_normalized_origin_into(parts.0, parts.1, parts.2, &mut stack);
                        if self.matches_trusted_origin(parts, norm_opt) {
                            let _: &mut StrictOriginCheckSummary = summary.set_used_referer(true);
                            let _: &mut StrictOriginCheckSummary =
                                summary.set_effective_origin(norm_opt.map(str::to_owned));
                            return Self::finalize_decision(
                                summary,
                                StrictOriginCheckDecision::AllowTrustedOrigin,
                                &stripe.allowed_trusted_origin,
                            );
                        }
                    }
                    return Self::finalize_decision(
                        summary,
                        StrictOriginCheckDecision::BlockCrossSiteFetch,
                        &stripe.blocked_cross_site_fetch,
                    );
                }
                FetchSiteToken::Unknown => {
                    return Self::finalize_decision(
                        summary,
                        StrictOriginCheckDecision::BlockCrossSiteFetch,
                        &stripe.blocked_cross_site_fetch,
                    );
                }
                FetchSiteToken::SameOrigin => {
                    if inner.allow_referer_fallback
                        && let Some(raw_ref) = extracted.referer
                    {
                        return self.classify_referer(
                            raw_ref,
                            target_host,
                            extracted,
                            summary,
                            stripe,
                        );
                    }
                    return Self::finalize_decision(
                        summary,
                        StrictOriginCheckDecision::AllowSameOrigin,
                        &stripe.allowed_same_origin,
                    );
                }
                FetchSiteToken::SameSite => {
                    if inner.allow_same_site {
                        return Self::finalize_decision(
                            summary,
                            StrictOriginCheckDecision::AllowSameSite,
                            &stripe.allowed_same_site,
                        );
                    }
                    if inner.allow_referer_fallback
                        && let Some(raw_ref) = extracted.referer
                    {
                        return self.classify_referer(
                            raw_ref,
                            target_host,
                            extracted,
                            summary,
                            stripe,
                        );
                    }
                    return Self::finalize_decision(
                        summary,
                        StrictOriginCheckDecision::BlockCrossSiteFetch,
                        &stripe.blocked_cross_site_fetch,
                    );
                }
                FetchSiteToken::None => {
                    if inner.allow_referer_fallback
                        && let Some(raw_ref) = extracted.referer
                    {
                        return self.classify_referer(
                            raw_ref,
                            target_host,
                            extracted,
                            summary,
                            stripe,
                        );
                    }
                    if inner.require_origin_on_unsafe {
                        return Self::finalize_decision(
                            summary,
                            StrictOriginCheckDecision::BlockMissingOrigin,
                            &stripe.blocked_missing_origin,
                        );
                    }
                    return Self::finalize_decision(
                        summary,
                        StrictOriginCheckDecision::AllowMissingOrigin,
                        &stripe.allowed_missing,
                    );
                }
            }
        }
        if inner.allow_referer_fallback
            && let Some(raw_ref) = extracted.referer
        {
            return self.classify_referer(raw_ref, target_host, extracted, summary, stripe);
        }
        if !inner.require_origin_on_unsafe {
            return Self::finalize_decision(
                summary,
                StrictOriginCheckDecision::AllowMissingOrigin,
                &stripe.allowed_missing,
            );
        }
        if inner.allow_missing_when_non_browser && !extracted.has_cookie {
            return Self::finalize_decision(
                summary,
                StrictOriginCheckDecision::AllowNonBrowser,
                &stripe.allowed_non_browser,
            );
        }
        Self::finalize_decision(
            summary,
            StrictOriginCheckDecision::BlockMissingOrigin,
            &stripe.blocked_missing_origin,
        )
    }

    /// Evaluates a fallback `Referer` header when `Origin` is absent.
    ///
    /// # Arguments
    ///
    /// - `&str` - Raw `Referer` header value.
    /// - `Option<&str>` - Derived target authority.
    /// - `ExtractedOriginHeaders<'_>` - Extracted request headers.
    /// - `StrictOriginCheckSummary` - Summary accumulator to finalize.
    /// - `&StrictOriginCheckTelemetryStripe` - Active thread telemetry stripe.
    ///
    /// # Returns
    ///
    /// - `StrictOriginCheckSummary` - Finalized summary with `Referer` verdict.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    fn classify_referer(
        &self,
        raw_ref: &str,
        target_host: Option<&str>,
        extracted: ExtractedOriginHeaders<'_>,
        mut summary: StrictOriginCheckSummary,
        stripe: &StrictOriginCheckTelemetryStripe,
    ) -> StrictOriginCheckSummary {
        let Self { inner } = self;
        let _: &mut StrictOriginCheckSummary = summary.set_used_referer(true);
        let Some(parts) = parse_origin_parts(raw_ref, true) else {
            return Self::finalize_decision(
                summary,
                StrictOriginCheckDecision::BlockInvalidReferer,
                &stripe.blocked_invalid_referer,
            );
        };
        let mut stack: OriginStackBuf = [const { MaybeUninit::uninit() }; ORIGIN_STACK_CAP];
        let norm_opt: Option<&str> =
            format_normalized_origin_into(parts.0, parts.1, parts.2, &mut stack);
        let _: &mut StrictOriginCheckSummary =
            summary.set_effective_origin(norm_opt.map(str::to_owned));
        if self.matches_trusted_origin(parts, norm_opt) {
            return Self::finalize_decision(
                summary,
                StrictOriginCheckDecision::AllowTrustedOrigin,
                &stripe.allowed_trusted_origin,
            );
        }
        if origin_matches_target(
            parts,
            target_host,
            extracted.forwarded_proto,
            inner.default_scheme,
        ) {
            return Self::finalize_decision(
                summary,
                StrictOriginCheckDecision::AllowSameOrigin,
                &stripe.allowed_same_origin,
            );
        }
        Self::finalize_decision(
            summary,
            StrictOriginCheckDecision::BlockUntrustedReferer,
            &stripe.blocked_untrusted_referer,
        )
    }

    /// Checks whether a parsed origin matches any configured exact or wildcard trusted origin.
    ///
    /// # Arguments
    ///
    /// - `ParsedOriginParts<'_>` - Candidate `(scheme, host, normalized_port)`.
    /// - `Option<&str>` - Preformatted normalized lowercase origin string, if within stack capacity.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when matched.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    fn matches_trusted_origin(
        &self,
        candidate: ParsedOriginParts<'_>,
        normalized: Option<&str>,
    ) -> bool {
        let Self { inner } = self;
        if let Some(norm) = normalized
            && (inner.trusted_exact_len_mask & length_mask_bit(norm.len())) != 0
        {
            if let Some(ref set) = inner.trusted_exact_set {
                if set.contains(norm) {
                    return true;
                }
            } else {
                for entry in inner.trusted_exact_small.iter() {
                    if entry.as_ref() == norm {
                        return true;
                    }
                }
            }
        }
        let (scheme, host, port): ParsedOriginParts<'_> = candidate;
        let host_bytes: &[u8] = host.as_bytes();
        for rule in inner.trusted_wildcards.iter() {
            if rule.scheme != scheme || rule.port != port {
                continue;
            }
            let suffix_bytes: &[u8] = rule.dot_suffix.as_bytes();
            if host_bytes.len() > suffix_bytes.len() {
                let tail: &[u8] = &host_bytes[host_bytes.len() - suffix_bytes.len()..];
                if eq_ignore_ascii_case_simd(tail, suffix_bytes) {
                    return true;
                }
            }
        }
        false
    }

    /// Checks whether `raw_path` matches any compiled exact path or segment-bounded prefix exclusion.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when excluded.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    fn is_path_excluded(&self, raw_path: &str) -> bool {
        let Self { inner } = self;
        if inner.excluded_root_prefix {
            return true;
        }
        let normalized: &str = normalize_request_path(raw_path);
        let nb: &[u8] = normalized.as_bytes();
        let len: usize = nb.len();
        if len <= 1 {
            return inner.excluded_root_exact;
        }
        let first_after_slash: u8 = nb[1];
        if (inner.excluded_exact_len_mask & length_mask_bit(len)) != 0
            && inner.excluded_exact_mask.contains(first_after_slash)
        {
            if let Some(ref set) = inner.excluded_exact_set {
                if set.contains(normalized) {
                    return true;
                }
            } else {
                for entry in inner.excluded_exact_small.iter() {
                    if entry.as_ref() == normalized {
                        return true;
                    }
                }
            }
        }
        if !inner.excluded_prefixes.is_empty()
            && inner.excluded_prefix_mask.contains(first_after_slash)
        {
            for prefix in inner.excluded_prefixes.iter() {
                if path_matches_segment_prefix(normalized, prefix.as_ref()) {
                    return true;
                }
            }
        }
        false
    }

    /// Evaluates a request synchronously on the zero-future hot path.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when allowed or `monitor_only`; `None` when enforcement requires async wire rejection.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn process_request_sync(&self, ctx: &mut Context) -> Option<Status> {
        let Self { inner } = self;
        if !inner.enabled {
            let stripe: &StrictOriginCheckTelemetryStripe =
                &inner.stripes[current_telemetry_stripe_index()];
            stripe.total_requests.fetch_add(1, Ordering::Relaxed);
            stripe.allowed_disabled.fetch_add(1, Ordering::Relaxed);
            return Some(Status::Continue);
        }
        if find_summary_ref(ctx).is_some_and(StrictOriginCheckSummary::get_bypassed) {
            return Some(Status::Continue);
        }
        let summary: StrictOriginCheckSummary = self.evaluate(ctx.get_request());
        let blocked: bool = summary.get_blocked();
        set_summary_attr_reusing_slot(ctx, summary);
        if !blocked {
            return Some(Status::Continue);
        }
        store_reject_pending(ctx);
        None
    }

    /// Completes asynchronous request hook dispatch, emitting a frozen HTTP/1.1 or H2/H3 rejection when blocked.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - [`Status::Reject`] after sending the rejection response, or [`Status::Continue`].
    pub(crate) async fn process_request_async(
        &self,
        stream: &mut Stream,
        ctx: &mut Context,
    ) -> Status {
        if take_reject_pending(ctx) {
            self.send_reject(stream, ctx).await;
            return Status::Reject;
        }
        if self.process_request_sync(ctx).is_some() {
            return Status::Continue;
        }
        let _: bool = take_reject_pending(ctx);
        self.send_reject(stream, ctx).await;
        Status::Reject
    }

    /// Sends the rejection response via frozen HTTP/1.1 wire frames (full or `HEAD`) or HTTP/2 and HTTP/3 framing.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    pub(crate) async fn send_reject(&self, stream: &mut Stream, ctx: &mut Context) {
        let Self { inner } = self;
        if ctx.get_request().get_version().is_http1_1() {
            let wire: &[u8] = if ctx.get_request().get_method().is_head() {
                &inner.prebuilt_reject_head_wire
            } else {
                &inner.prebuilt_reject_wire
            };
            let _: Result<(), ResponseError> = stream.try_send(wire).await;
            return;
        }
        let response: &mut Response = ctx.get_mut_response();
        let _: &mut Response = response
            .set_status_code(inner.reject_status)
            .set_header(CONTENT_TYPE, inner.reject_content_type.as_ref())
            .set_body(inner.reject_body.as_ref());
        if inner.inject_vary {
            let _: bool = merge_strict_origin_vary(response);
        }
        if inner.emit_action_header {
            set_response_header_case_insensitive(
                response.get_mut_headers(),
                RESP_HDR_ACTION_LOWER,
                ACTION_BLOCKED,
            );
        }
        let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
    }

    /// Runs the synchronous response phase, stamping `Vary: Origin, Sec-Fetch-Site` and optional `X-Origin-Check-Action`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always [`Status::Continue`].
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn process_response_sync(&self, ctx: &mut Context) -> Status {
        let Self { inner } = self;
        if !inner.enabled {
            return Status::Continue;
        }
        let stripe: &StrictOriginCheckTelemetryStripe =
            &inner.stripes[current_telemetry_stripe_index()];
        let mut vary_changed: bool = false;
        if inner.inject_vary && merge_strict_origin_vary(ctx.get_mut_response()) {
            vary_changed = true;
            stripe.vary_injected.fetch_add(1, Ordering::Relaxed);
        }
        if let Some((decision, monitor_only)) = inspect_and_mark_vary_in_place(ctx, vary_changed)
            && inner.emit_action_header
        {
            let label: &'static str = decision.action_label(monitor_only);
            set_response_header_case_insensitive(
                ctx.get_mut_response().get_mut_headers(),
                RESP_HDR_ACTION_LOWER,
                label,
            );
            stripe
                .action_headers_written
                .fetch_add(1, Ordering::Relaxed);
        }
        Status::Continue
    }

    /// Aggregates all 32 cache-line-aligned atomic telemetry stripes into a point-in-time snapshot.
    ///
    /// # Returns
    ///
    /// - `StrictOriginCheckMetricsSnapshot` - Summed telemetry counters across all stripes.
    #[must_use]
    pub fn metrics(&self) -> StrictOriginCheckMetricsSnapshot {
        let Self { inner } = self;
        let mut snap: StrictOriginCheckMetricsSnapshot =
            StrictOriginCheckMetricsSnapshot::default();
        for stripe in inner.stripes.iter() {
            snap.total_requests += stripe.total_requests.load(Ordering::Relaxed);
            snap.allowed_disabled += stripe.allowed_disabled.load(Ordering::Relaxed);
            snap.allowed_safe_method += stripe.allowed_safe_method.load(Ordering::Relaxed);
            snap.allowed_excluded += stripe.allowed_excluded.load(Ordering::Relaxed);
            snap.allowed_same_origin += stripe.allowed_same_origin.load(Ordering::Relaxed);
            snap.allowed_trusted_origin += stripe.allowed_trusted_origin.load(Ordering::Relaxed);
            snap.allowed_same_site += stripe.allowed_same_site.load(Ordering::Relaxed);
            snap.allowed_non_browser += stripe.allowed_non_browser.load(Ordering::Relaxed);
            snap.allowed_missing += stripe.allowed_missing.load(Ordering::Relaxed);
            snap.blocked_enforced += stripe.blocked_enforced.load(Ordering::Relaxed);
            snap.blocked_monitor_only += stripe.blocked_monitor_only.load(Ordering::Relaxed);
            snap.blocked_null_origin += stripe.blocked_null_origin.load(Ordering::Relaxed);
            snap.blocked_cross_site_fetch +=
                stripe.blocked_cross_site_fetch.load(Ordering::Relaxed);
            snap.blocked_untrusted_origin +=
                stripe.blocked_untrusted_origin.load(Ordering::Relaxed);
            snap.blocked_invalid_origin += stripe.blocked_invalid_origin.load(Ordering::Relaxed);
            snap.blocked_untrusted_referer +=
                stripe.blocked_untrusted_referer.load(Ordering::Relaxed);
            snap.blocked_invalid_referer += stripe.blocked_invalid_referer.load(Ordering::Relaxed);
            snap.blocked_missing_origin += stripe.blocked_missing_origin.load(Ordering::Relaxed);
            snap.vary_injected += stripe.vary_injected.load(Ordering::Relaxed);
            snap.action_headers_written += stripe.action_headers_written.load(Ordering::Relaxed);
        }
        snap
    }
}

/// Process-wide lifecycle controller and per-request [`Context`] helper namespace.
impl StrictOriginCheckPlugin {
    /// Compiles `config` and installs it as the process-wide singleton engine.
    ///
    /// # Arguments
    ///
    /// - `StrictOriginCheckConfig` - Declarative plugin configuration.
    ///
    /// # Returns
    ///
    /// - `Result<StrictOriginCheckEngine, StrictOriginCheckError>` - Installed engine handle or error.
    pub fn init(
        config: StrictOriginCheckConfig,
    ) -> Result<StrictOriginCheckEngine, StrictOriginCheckError> {
        let engine: StrictOriginCheckEngine = StrictOriginCheckEngine::compile(&config)?;
        GLOBAL_ENGINE
            .set(engine.clone())
            .map_err(|_: StrictOriginCheckEngine| StrictOriginCheckError::AlreadyInitialized)?;
        Ok(engine)
    }

    /// Returns a clone of the installed process-wide engine, if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<StrictOriginCheckEngine>` - Installed engine handle, or `None`.
    #[must_use]
    pub fn engine() -> Option<StrictOriginCheckEngine> {
        GLOBAL_ENGINE.get().cloned()
    }

    /// Reads the [`StrictOriginCheckSummary`] stashed on `ctx`, if present.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<StrictOriginCheckSummary>` - Cloned summary if recorded.
    #[must_use]
    pub fn summary(ctx: &Context) -> Option<StrictOriginCheckSummary> {
        read_summary_attr(ctx)
    }

    /// Marks the active request bypassed so [`StrictOriginCheckRequestHook`] skips enforcement.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    pub fn bypass_request(ctx: &mut Context) {
        let mut summary: StrictOriginCheckSummary = read_summary_attr(ctx).unwrap_or_default();
        let _: &mut StrictOriginCheckSummary =
            summary.set_decision(StrictOriginCheckDecision::AllowBypassed);
        let _: &mut StrictOriginCheckSummary = summary.set_bypassed(true);
        let _: &mut StrictOriginCheckSummary = summary.set_blocked(false);
        set_summary_attr_reusing_slot(ctx, summary);
    }

    /// Normalizes an HTTP `Origin` value (`scheme://host[:non-default-port]`), lowercasing scheme and host and stripping `:80`/`:443`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Raw `Origin` header value.
    ///
    /// # Returns
    ///
    /// - `Option<String>` - Normalized origin string, or `None` if invalid.
    #[must_use]
    pub fn normalize_origin(raw: &str) -> Option<String> {
        let parts: ParsedOriginParts<'_> = parse_origin_parts(raw, false)?;
        let mut stack: OriginStackBuf = [const { MaybeUninit::uninit() }; ORIGIN_STACK_CAP];
        format_normalized_origin_into(parts.0, parts.1, parts.2, &mut stack).map(str::to_owned)
    }

    /// Extracts and normalizes the origin (`scheme://host[:non-default-port]`) from a `Referer` URL.
    ///
    /// # Arguments
    ///
    /// - `&str` - Raw `Referer` header value.
    ///
    /// # Returns
    ///
    /// - `Option<String>` - Normalized origin string, or `None` if malformed.
    #[must_use]
    pub fn extract_referer_origin(raw: &str) -> Option<String> {
        let parts: ParsedOriginParts<'_> = parse_origin_parts(raw, true)?;
        let mut stack: OriginStackBuf = [const { MaybeUninit::uninit() }; ORIGIN_STACK_CAP];
        format_normalized_origin_into(parts.0, parts.1, parts.2, &mut stack).map(str::to_owned)
    }
}

/// Implements [`ServerHook`] for [`StrictOriginCheckRequestHook`] at priority `-155`.
impl ServerHook for StrictOriginCheckRequestHook {
    /// Creates a zero-sized request hook instance.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Zero-future synchronous request fast path.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when allowed/uninitialized, or `None` to trigger async wire rejection.
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = GLOBAL_ENGINE.get() else {
            return Some(Status::Continue);
        };
        engine.process_request_sync(ctx)
    }

    /// Executes the request hook asynchronously when a wire rejection must be transmitted.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - [`Status::Reject`] on enforced violation, or [`Status::Continue`].
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(engine) = GLOBAL_ENGINE.get() else {
            return Status::Continue;
        };
        engine.process_request_async(stream, ctx).await
    }
}

/// Implements [`ServerHook`] for [`StrictOriginCheckResponseHook`] at priority `-11`.
impl ServerHook for StrictOriginCheckResponseHook {
    /// Creates a zero-sized response hook instance.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Zero-future synchronous response fast path stamping `Vary` and optional `X-Origin-Check-Action`.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = GLOBAL_ENGINE.get() else {
            return Some(Status::Continue);
        };
        Some(engine.process_response_sync(ctx))
    }

    /// Executes the response phase asynchronously when invoked via the [`ServerHook`] trait.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always [`Status::Continue`].
    async fn handle(self, _: &mut Stream, ctx: &mut Context) -> Status {
        let Some(engine) = GLOBAL_ENGINE.get() else {
            return Status::Continue;
        };
        engine.process_response_sync(ctx)
    }
}
