use super::*;

/// Implements [`Display`] for [`LinkCanonicalError`].
impl Display for LinkCanonicalError {
    /// Formats a human-readable validation or lifecycle error message.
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
            Self::InvalidBaseOrigin(val) => write!(f, "{ERR_INVALID_BASE_ORIGIN}{val}"),
            Self::InvalidCanonicalHost(val) => write!(f, "{ERR_INVALID_CANONICAL_HOST}{val}"),
            Self::InvalidPathRule(val) => write!(f, "{ERR_INVALID_PATH_RULE}{val}"),
            Self::InvalidExplicitUrl(val) => write!(f, "{ERR_INVALID_EXPLICIT_URL}{val}"),
            Self::InvalidQueryParam(val) => write!(f, "{ERR_INVALID_QUERY_PARAM}{val}"),
            Self::InvalidStatusRange(min, max) => {
                write!(f, "{ERR_INVALID_STATUS_RANGE}{min}..={max}")
            }
            Self::AlreadyInitialized => f.write_str(ERR_ALREADY_INITIALIZED),
        }
    }
}

/// Implements [`Error`] for [`LinkCanonicalError`].
impl Error for LinkCanonicalError {}

/// Inherent helpers for [`LinkCanonicalSource`].
impl LinkCanonicalSource {
    /// Returns the pre-frozen static `X-Canonical-Source` diagnostic header value.
    ///
    /// # Returns
    ///
    /// - `&'static str` - Pre-frozen source label.
    #[must_use]
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Default => SOURCE_DEFAULT,
            Self::PathRule => SOURCE_PATH_RULE,
            Self::ExplicitUrl => SOURCE_EXPLICIT_URL,
            Self::ManualOverride => SOURCE_MANUAL_OVERRIDE,
            Self::AuditOnly => SOURCE_AUDIT_ONLY,
            Self::Bypassed => SOURCE_BYPASSED,
        }
    }
}

/// Inherent helpers for [`QueryParamMode`].
impl QueryParamMode {
    /// Constructs a [`QueryParamMode::StripDenylist`] initialized with [`DEFAULT_TRACKING_PARAMS`].
    ///
    /// # Returns
    ///
    /// - `Self` - Denylist mode populated with common marketing and analytics query parameters.
    #[must_use]
    pub fn default_tracking_denylist() -> Self {
        let params: Vec<String> = DEFAULT_TRACKING_PARAMS
            .iter()
            .map(|param: &&str| (*param).to_owned())
            .collect();
        Self::StripDenylist(params)
    }
}

/// Inherent helpers for [`CompiledParamFilter`].
impl CompiledParamFilter {
    /// Checks an already-lowercased parameter name against exact and prefix sets.
    ///
    /// # Arguments
    ///
    /// - `&str` - Lowercased parameter name.
    /// - `bool` - Whether the exact filter precheck passed.
    /// - `bool` - Whether the prefix filter precheck passed.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when matched.
    #[inline]
    fn matches_lower(&self, lowered: &str, may_exact: bool, may_prefix: bool) -> bool {
        let Self {
            exact, prefixes, ..
        } = self;
        if may_exact && exact.contains(lowered) {
            return true;
        }
        if may_prefix {
            for prefix in prefixes.iter() {
                if lowered.starts_with(prefix.as_ref()) {
                    return true;
                }
            }
        }
        false
    }

    /// Reports whether `name` matches any exact name or wildcard prefix in this filter (case-insensitive).
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming query parameter name.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `name` matches the compiled filter.
    #[inline]
    pub(crate) fn matches(&self, name: &str) -> bool {
        let Self {
            exact_first_mask,
            exact_len_mask,
            prefix_first_mask,
            prefixes,
            ..
        } = self;
        let bytes: &[u8] = name.as_bytes();
        if bytes.is_empty() {
            return false;
        }
        let first_lower: u8 = bytes[0].to_ascii_lowercase();
        let may_exact: bool = (*exact_len_mask & len_mask_bit(bytes.len())) != 0
            && bitset_contains(exact_first_mask, first_lower);
        let may_prefix: bool =
            !prefixes.is_empty() && bitset_contains(prefix_first_mask, first_lower);
        if !may_exact && !may_prefix {
            return false;
        }
        let has_upper: bool = bytes.iter().any(|b: &u8| b.is_ascii_uppercase());
        if !has_upper {
            return self.matches_lower(name, may_exact, may_prefix);
        }
        if bytes.len() <= STACK_PARAM_LOWER_CAP {
            let mut stack: [MaybeUninit<u8>; STACK_PARAM_LOWER_CAP] =
                [const { MaybeUninit::uninit() }; STACK_PARAM_LOWER_CAP];
            let dst: *mut u8 = stack.as_mut_ptr().cast::<u8>();
            let mut idx: usize = 0;
            while idx < bytes.len() {
                // SAFETY: `idx < bytes.len() <= STACK_PARAM_LOWER_CAP`.
                unsafe {
                    dst.add(idx).write(bytes[idx].to_ascii_lowercase());
                }
                idx += 1;
            }
            // SAFETY: Lowercasing ASCII bytes of a valid `&str` preserves valid UTF-8.
            let lowered: &str =
                unsafe { from_utf8_unchecked(from_raw_parts(dst.cast_const(), bytes.len())) };
            return self.matches_lower(lowered, may_exact, may_prefix);
        }
        let lowered: String = name.to_ascii_lowercase();
        self.matches_lower(lowered.as_str(), may_exact, may_prefix)
    }
}

/// Implements [`Default`] for [`LinkCanonicalPolicy`], returning [`LinkCanonicalPreset::StrictSeoHttps`].
impl Default for LinkCanonicalPolicy {
    /// Returns the default strict HTTPS SEO canonical policy.
    ///
    /// # Returns
    ///
    /// - `Self` - Default strict SEO policy.
    fn default() -> Self {
        Self::from_preset(LinkCanonicalPreset::StrictSeoHttps)
    }
}

/// Inherent constructors and helpers for [`LinkCanonicalPolicy`].
impl LinkCanonicalPolicy {
    /// Materializes the canonical policy corresponding to a curated [`LinkCanonicalPreset`].
    ///
    /// # Arguments
    ///
    /// - `LinkCanonicalPreset` - Preset profile to materialize.
    ///
    /// # Returns
    ///
    /// - `Self` - Materialized canonical policy.
    #[must_use]
    pub fn from_preset(preset: LinkCanonicalPreset) -> Self {
        match preset {
            LinkCanonicalPreset::StrictSeoHttps => Self {
                base_origin: None,
                canonical_host: None,
                explicit_canonical_url: None,
                force_https: true,
                lowercase_path: false,
                trailing_slash_mode: TrailingSlashMode::Strip,
                query_param_mode: QueryParamMode::StripAll,
                content_type_filter: LinkCanonicalContentTypeFilter::All,
                min_status: DEFAULT_MIN_STATUS,
                max_status: DEFAULT_MAX_STATUS,
                overwrite_existing: false,
                audit_only: false,
                bypass: false,
            },
            LinkCanonicalPreset::StripTrackingParams => Self {
                base_origin: None,
                canonical_host: None,
                explicit_canonical_url: None,
                force_https: true,
                lowercase_path: false,
                trailing_slash_mode: TrailingSlashMode::Preserve,
                query_param_mode: QueryParamMode::default_tracking_denylist(),
                content_type_filter: LinkCanonicalContentTypeFilter::All,
                min_status: DEFAULT_MIN_STATUS,
                max_status: DEFAULT_MAX_STATUS,
                overwrite_existing: false,
                audit_only: false,
                bypass: false,
            },
            LinkCanonicalPreset::NonHtmlAssetsOnly => Self {
                base_origin: None,
                canonical_host: None,
                explicit_canonical_url: None,
                force_https: true,
                lowercase_path: false,
                trailing_slash_mode: TrailingSlashMode::Preserve,
                query_param_mode: QueryParamMode::StripAll,
                content_type_filter: LinkCanonicalContentTypeFilter::NonHtmlOnly,
                min_status: DEFAULT_MIN_STATUS,
                max_status: DEFAULT_MAX_STATUS,
                overwrite_existing: false,
                audit_only: false,
                bypass: false,
            },
            LinkCanonicalPreset::AuditOnly => Self {
                base_origin: None,
                canonical_host: None,
                explicit_canonical_url: None,
                force_https: true,
                lowercase_path: false,
                trailing_slash_mode: TrailingSlashMode::Strip,
                query_param_mode: QueryParamMode::StripAll,
                content_type_filter: LinkCanonicalContentTypeFilter::All,
                min_status: DEFAULT_MIN_STATUS,
                max_status: DEFAULT_MAX_STATUS,
                overwrite_existing: false,
                audit_only: true,
                bypass: false,
            },
            LinkCanonicalPreset::Disabled => Self {
                base_origin: None,
                canonical_host: None,
                explicit_canonical_url: None,
                force_https: false,
                lowercase_path: false,
                trailing_slash_mode: TrailingSlashMode::Preserve,
                query_param_mode: QueryParamMode::StripAll,
                content_type_filter: LinkCanonicalContentTypeFilter::All,
                min_status: DEFAULT_MIN_STATUS,
                max_status: DEFAULT_MAX_STATUS,
                overwrite_existing: false,
                audit_only: false,
                bypass: true,
            },
        }
    }

    /// Returns a bypass policy suppressing canonical URL construction and header stamping.
    ///
    /// # Returns
    ///
    /// - `Self` - Bypass policy.
    #[must_use]
    pub fn bypassed() -> Self {
        Self::from_preset(LinkCanonicalPreset::Disabled)
    }

    /// Validates and compiles this policy into an immutable [`CompiledCanonicalPolicy`].
    ///
    /// # Returns
    ///
    /// - `Result<CompiledCanonicalPolicy, LinkCanonicalError>` - Compiled policy or validation error.
    pub(crate) fn compile(&self) -> Result<CompiledCanonicalPolicy, LinkCanonicalError> {
        let min_status: u16 = self.get_min_status();
        let max_status: u16 = self.get_max_status();
        let invalid_bounds: bool = min_status < 100 || max_status > 599;
        if invalid_bounds || min_status > max_status {
            return Err(LinkCanonicalError::InvalidStatusRange(
                min_status, max_status,
            ));
        }
        let base_origin: Option<Arc<str>> = match self.try_get_base_origin() {
            Some(raw) => Some(normalize_base_origin(raw)?),
            None => None,
        };
        let canonical_host: Option<Arc<str>> = match self.try_get_canonical_host() {
            Some(raw) => Some(normalize_canonical_host(raw)?),
            None => None,
        };
        let explicit_url_and_header: Option<(Arc<str>, Arc<str>)> =
            match self.try_get_explicit_canonical_url() {
                Some(raw) => Some(validate_explicit_canonical_url(raw)?),
                None => None,
            };
        let query_mode: CompiledQueryMode = match self.get_query_param_mode() {
            QueryParamMode::StripAll => CompiledQueryMode::StripAll,
            QueryParamMode::KeepAllowlist(list) => {
                CompiledQueryMode::KeepAllowlist(compile_param_filter(list)?)
            }
            QueryParamMode::StripDenylist(list) => {
                CompiledQueryMode::StripDenylist(compile_param_filter(list)?)
            }
            QueryParamMode::PreserveAll => CompiledQueryMode::PreserveAll,
        };
        Ok(CompiledCanonicalPolicy {
            base_origin,
            canonical_host,
            explicit_url_and_header,
            force_https: self.get_force_https(),
            lowercase_path: self.get_lowercase_path(),
            trailing_slash_mode: self.get_trailing_slash_mode(),
            query_mode,
            content_type_filter: self.get_content_type_filter(),
            min_status,
            max_status,
            overwrite_existing: self.get_overwrite_existing(),
            audit_only: self.get_audit_only(),
            bypass: self.get_bypass(),
        })
    }
}

/// Inherent constructors for [`LinkCanonicalPathRule`].
impl LinkCanonicalPathRule {
    /// Creates an exact-match path rule applying `policy` when the normalized request path equals `pattern`.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Exact path pattern (must start with `/`).
    /// - `LinkCanonicalPolicy` - Canonical policy for matching requests.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed exact path rule.
    #[must_use]
    pub fn exact(pattern: impl Into<String>, policy: LinkCanonicalPolicy) -> Self {
        Self {
            pattern: pattern.into(),
            match_kind: LinkCanonicalPathMatch::Exact,
            policy,
        }
    }

    /// Creates a segment-bounded prefix rule applying `policy` to `pattern` and descendants under `pattern/`.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Segment-bounded prefix pattern (must start with `/`).
    /// - `LinkCanonicalPolicy` - Canonical policy for matching requests.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed prefix path rule.
    #[must_use]
    pub fn prefix(pattern: impl Into<String>, policy: LinkCanonicalPolicy) -> Self {
        Self {
            pattern: pattern.into(),
            match_kind: LinkCanonicalPathMatch::Prefix,
            policy,
        }
    }
}

/// Implements [`Default`] for [`LinkCanonicalSummary`].
impl Default for LinkCanonicalSummary {
    /// Returns an empty default summary ready for population during request evaluation.
    ///
    /// # Returns
    ///
    /// - `Self` - Default empty summary.
    fn default() -> Self {
        Self {
            canonical_url: None,
            link_header_value: None,
            source: LinkCanonicalSource::Default,
            bypassed: false,
            matched_rule: false,
            audit_only: false,
            stamped: false,
            merged_existing_link: false,
            skipped_status: false,
            skipped_content_type: false,
            skipped_existing_canonical: false,
            rejected_unsafe_input: false,
        }
    }
}

/// Implements [`Default`] for [`LinkCanonicalConfig`], returning [`LinkCanonicalPreset::StrictSeoHttps`].
impl Default for LinkCanonicalConfig {
    /// Returns the default strict HTTPS SEO configuration.
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self::from_preset(LinkCanonicalPreset::StrictSeoHttps)
    }
}

/// Inherent constructors for [`LinkCanonicalConfig`].
impl LinkCanonicalConfig {
    /// Builds a declarative [`LinkCanonicalConfig`] from a curated [`LinkCanonicalPreset`].
    ///
    /// # Arguments
    ///
    /// - `LinkCanonicalPreset` - Curated preset profile.
    ///
    /// # Returns
    ///
    /// - `Self` - Materialized configuration.
    #[must_use]
    pub fn from_preset(preset: LinkCanonicalPreset) -> Self {
        let enabled: bool = !matches!(preset, LinkCanonicalPreset::Disabled);
        let emit_source_header: bool = matches!(preset, LinkCanonicalPreset::AuditOnly);
        Self {
            enabled,
            default_policy: LinkCanonicalPolicy::from_preset(preset),
            emit_source_header,
            excluded_paths: Vec::new(),
            excluded_prefixes: Vec::new(),
            path_rules: Vec::new(),
        }
    }
}

/// Implements [`Debug`] for [`LinkCanonicalEngine`].
impl Debug for LinkCanonicalEngine {
    /// Formats a concise diagnostic view of [`LinkCanonicalEngine`].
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
        let rule_count: usize = inner.exact_rules.len()
            + inner.prefix_rules.len()
            + usize::from(inner.root_exact_rule.is_some())
            + usize::from(inner.root_prefix_rule.is_some());
        f.debug_struct(ENGINE_DEBUG_NAME)
            .field(ENGINE_DEBUG_FIELD_ENABLED, &inner.enabled)
            .field(ENGINE_DEBUG_FIELD_SOURCE_HEADER, &inner.emit_source_header)
            .field(ENGINE_DEBUG_FIELD_RULES, &rule_count)
            .finish()
    }
}

/// Inherent compilation, evaluation, response stamping, and telemetry methods for [`LinkCanonicalEngine`].
impl LinkCanonicalEngine {
    /// Validates and compiles a [`LinkCanonicalConfig`] into an immutable [`LinkCanonicalEngine`].
    ///
    /// # Arguments
    ///
    /// - `LinkCanonicalConfig` - Declarative canonical link configuration.
    ///
    /// # Returns
    ///
    /// - `Result<Self, LinkCanonicalError>` - Compiled engine or validation error.
    pub fn new(config: LinkCanonicalConfig) -> Result<Self, LinkCanonicalError> {
        let default_policy: CompiledCanonicalPolicy = config.get_default_policy().compile()?;
        let mut excluded_exact_mask: ByteBitset256 = [0u64; 4];
        let mut excluded_exact_len_mask: u64 = 0;
        let mut excluded_root_exact: bool = false;
        let mut excluded_paths: HashSetXxHash3_64<Box<str>> =
            HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
        for raw_path in config.get_excluded_paths() {
            let norm: Box<str> = normalize_path_pattern(raw_path)?;
            if norm.as_ref() == ROOT_PATH {
                excluded_root_exact = true;
            } else {
                bitset_set(&mut excluded_exact_mask, norm.as_bytes()[1]);
                excluded_exact_len_mask |= len_mask_bit(norm.len());
                let _: bool = excluded_paths.insert(norm);
            }
        }
        let mut excluded_prefix_mask: ByteBitset256 = [0u64; 4];
        let mut excluded_root_prefix: bool = false;
        let mut excluded_prefix_vec: Vec<Arc<str>> = Vec::new();
        for raw_prefix in config.get_excluded_prefixes() {
            let norm: Box<str> = normalize_path_pattern(raw_prefix)?;
            if norm.as_ref() == ROOT_PATH {
                excluded_root_prefix = true;
            } else {
                bitset_set(&mut excluded_prefix_mask, norm.as_bytes()[1]);
                excluded_prefix_vec.push(Arc::from(norm.as_ref()));
            }
        }
        excluded_prefix_vec.sort_unstable_by_key(|a: &Arc<str>| Reverse(a.len()));
        let mut exact_rule_mask: ByteBitset256 = [0u64; 4];
        let mut exact_rule_len_mask: u64 = 0;
        let mut root_exact_rule: Option<CompiledCanonicalPolicy> = None;
        let mut exact_rules: HashMapXxHash3_64<Box<str>, CompiledCanonicalPolicy> =
            HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
        let mut prefix_rule_mask: ByteBitset256 = [0u64; 4];
        let mut root_prefix_rule: Option<CompiledCanonicalPolicy> = None;
        let mut prefix_rule_vec: Vec<CompiledPrefixCanonicalRule> = Vec::new();
        for rule in config.get_path_rules() {
            let norm: Box<str> = normalize_path_pattern(rule.get_pattern())?;
            let compiled_policy: CompiledCanonicalPolicy = rule.get_policy().compile()?;
            match rule.get_match_kind() {
                LinkCanonicalPathMatch::Exact => {
                    if norm.as_ref() == ROOT_PATH {
                        root_exact_rule = Some(compiled_policy);
                    } else {
                        bitset_set(&mut exact_rule_mask, norm.as_bytes()[1]);
                        exact_rule_len_mask |= len_mask_bit(norm.len());
                        let _: Option<CompiledCanonicalPolicy> =
                            exact_rules.insert(norm, compiled_policy);
                    }
                }
                LinkCanonicalPathMatch::Prefix => {
                    if norm.as_ref() == ROOT_PATH {
                        root_prefix_rule = Some(compiled_policy);
                    } else {
                        bitset_set(&mut prefix_rule_mask, norm.as_bytes()[1]);
                        prefix_rule_vec.push(CompiledPrefixCanonicalRule {
                            prefix: norm,
                            policy: compiled_policy,
                        });
                    }
                }
            }
        }
        prefix_rule_vec
            .sort_unstable_by_key(|a: &CompiledPrefixCanonicalRule| Reverse(a.prefix.len()));
        let has_path_logic: bool = excluded_root_exact
            || !excluded_paths.is_empty()
            || excluded_root_prefix
            || !excluded_prefix_vec.is_empty()
            || root_exact_rule.is_some()
            || !exact_rules.is_empty()
            || root_prefix_rule.is_some()
            || !prefix_rule_vec.is_empty();
        let telemetry: Box<[LinkCanonicalTelemetryStripe; TELEMETRY_STRIPES]> =
            Box::new(from_fn(|_: usize| LinkCanonicalTelemetryStripe::default()));
        Ok(Self {
            inner: Arc::new(LinkCanonicalEngineInner {
                enabled: config.get_enabled(),
                default_policy,
                emit_source_header: config.get_emit_source_header(),
                excluded_exact_mask,
                excluded_exact_len_mask,
                excluded_root_exact,
                excluded_paths,
                excluded_prefix_mask,
                excluded_root_prefix,
                excluded_prefixes: excluded_prefix_vec.into_boxed_slice(),
                exact_rule_mask,
                exact_rule_len_mask,
                root_exact_rule,
                exact_rules,
                prefix_rule_mask,
                root_prefix_rule,
                prefix_rules: prefix_rule_vec.into_boxed_slice(),
                has_path_logic,
                telemetry,
            }),
        })
    }

    /// Reports whether this engine is globally enabled.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when canonical resolution and stamping are active.
    #[must_use]
    #[inline]
    pub fn is_enabled(&self) -> bool {
        let Self { inner } = self;
        inner.enabled
    }

    /// Resolves the effective policy for `path` using 256-bit prefilter masks and segment-bounded rules.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `ResolvedCanonicalPolicy<'_>` - `(policy, bypassed, matched_rule)`.
    #[inline]
    fn resolve_path_policy(&self, path: &str) -> ResolvedCanonicalPolicy<'_> {
        let Self { inner } = self;
        if !inner.has_path_logic {
            let bypassed: bool = inner.default_policy.bypass;
            return (&inner.default_policy, bypassed, false);
        }
        let norm: &str = normalize_request_path(path);
        let is_root: bool = norm == ROOT_PATH;
        let first_byte: u8 = if is_root { 0 } else { norm.as_bytes()[1] };
        if inner.excluded_root_prefix {
            return (&inner.default_policy, true, false);
        }
        if is_root {
            if inner.excluded_root_exact {
                return (&inner.default_policy, true, false);
            }
            if let Some(ref rule) = inner.root_exact_rule {
                return (rule, rule.bypass, true);
            }
            if let Some(ref rule) = inner.root_prefix_rule {
                return (rule, rule.bypass, true);
            }
            return (&inner.default_policy, inner.default_policy.bypass, false);
        }
        if (inner.excluded_exact_len_mask & len_mask_bit(norm.len())) != 0
            && bitset_contains(&inner.excluded_exact_mask, first_byte)
            && inner.excluded_paths.contains(norm)
        {
            return (&inner.default_policy, true, false);
        }
        if bitset_contains(&inner.excluded_prefix_mask, first_byte) {
            for prefix in inner.excluded_prefixes.iter() {
                if segment_prefix_matches(norm, prefix) {
                    return (&inner.default_policy, true, false);
                }
            }
        }
        if (inner.exact_rule_len_mask & len_mask_bit(norm.len())) != 0
            && bitset_contains(&inner.exact_rule_mask, first_byte)
            && let Some(rule) = inner.exact_rules.get(norm)
        {
            return (rule, rule.bypass, true);
        }
        if bitset_contains(&inner.prefix_rule_mask, first_byte) {
            for entry in inner.prefix_rules.iter() {
                if segment_prefix_matches(norm, &entry.prefix) {
                    return (&entry.policy, entry.policy.bypass, true);
                }
            }
        }
        if let Some(ref rule) = inner.root_prefix_rule {
            return (rule, rule.bypass, true);
        }
        (&inner.default_policy, inner.default_policy.bypass, false)
    }

    /// Evaluates the incoming request, resolves its canonical URL, and stashes [`LinkCanonicalSummary`] in [`Context`].
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always [`Status::Continue`].
    pub fn evaluate_request(&self, ctx: &mut Context) -> Status {
        let Self { inner } = self;
        if !inner.enabled {
            return Status::Continue;
        }
        let stripe: &LinkCanonicalTelemetryStripe = &inner.telemetry[current_stripe_index()];
        stripe.total_requests.fetch_add(1, Ordering::Relaxed);
        let (policy, bypassed, matched_rule): ResolvedCanonicalPolicy<'_> =
            self.resolve_path_policy(ctx.get_request().get_path().as_str());
        if matched_rule {
            stripe.path_rule_matches.fetch_add(1, Ordering::Relaxed);
        }
        if bypassed {
            stripe.requests_bypassed.fetch_add(1, Ordering::Relaxed);
            mutate_summary_slot_in_place(ctx, &mut |s: &mut LinkCanonicalSummary| {
                assign_summary_fields(
                    s,
                    None,
                    None,
                    LinkCanonicalSource::Bypassed,
                    [matched_rule, false, true, false],
                );
            });
            return Status::Continue;
        }
        if let Some((ref explicit_url, ref explicit_header)) = policy.explicit_url_and_header {
            let src: LinkCanonicalSource = if policy.audit_only {
                LinkCanonicalSource::AuditOnly
            } else {
                LinkCanonicalSource::ExplicitUrl
            };
            mutate_summary_slot_in_place(ctx, &mut |s: &mut LinkCanonicalSummary| {
                assign_summary_fields(
                    s,
                    Some(explicit_url.as_ref()),
                    Some(explicit_header.as_ref()),
                    src,
                    [matched_rule, policy.audit_only, false, false],
                );
            });
            return Status::Continue;
        }
        let mut url_stack: [MaybeUninit<u8>; STACK_CANONICAL_BUF_CAP] =
            [const { MaybeUninit::uninit() }; STACK_CANONICAL_BUF_CAP];
        let mut hdr_stack: [MaybeUninit<u8>; STACK_CANONICAL_BUF_CAP] =
            [const { MaybeUninit::uninit() }; STACK_CANONICAL_BUF_CAP];
        let mut url_len: usize = 0;
        let mut hdr_len: usize = 0;
        let mut heap_pair: Option<(String, String)> = None;
        let (built_ok, was_sanitized, rejected_unsafe): (bool, bool, bool) =
            build_canonical_url_and_header_with(ctx, policy, &mut |u: &str, h: &str| {
                if h.len() <= STACK_CANONICAL_BUF_CAP {
                    // SAFETY: `u.len() < h.len() <= STACK_CANONICAL_BUF_CAP`.
                    unsafe {
                        copy_nonoverlapping(
                            u.as_ptr(),
                            url_stack.as_mut_ptr().cast::<u8>(),
                            u.len(),
                        );
                        copy_nonoverlapping(
                            h.as_ptr(),
                            hdr_stack.as_mut_ptr().cast::<u8>(),
                            h.len(),
                        );
                    }
                    url_len = u.len();
                    hdr_len = h.len();
                } else {
                    heap_pair = Some((u.to_owned(), h.to_owned()));
                }
            });
        if was_sanitized {
            stripe
                .unsafe_inputs_sanitized
                .fetch_add(1, Ordering::Relaxed);
        }
        if built_ok {
            let src: LinkCanonicalSource = if policy.audit_only {
                LinkCanonicalSource::AuditOnly
            } else if matched_rule {
                LinkCanonicalSource::PathRule
            } else {
                LinkCanonicalSource::Default
            };
            if let Some((ref u, ref h)) = heap_pair {
                mutate_summary_slot_in_place(ctx, &mut |s: &mut LinkCanonicalSummary| {
                    assign_summary_fields(
                        s,
                        Some(u.as_str()),
                        Some(h.as_str()),
                        src,
                        [matched_rule, policy.audit_only, false, false],
                    );
                });
            } else {
                // SAFETY: `url_stack[..url_len]` and `hdr_stack[..hdr_len]` were copied from valid `&str`s.
                let (u_str, h_str): (&str, &str) = unsafe {
                    (
                        from_utf8_unchecked(from_raw_parts(
                            url_stack.as_ptr().cast::<u8>(),
                            url_len,
                        )),
                        from_utf8_unchecked(from_raw_parts(
                            hdr_stack.as_ptr().cast::<u8>(),
                            hdr_len,
                        )),
                    )
                };
                mutate_summary_slot_in_place(ctx, &mut |s: &mut LinkCanonicalSummary| {
                    assign_summary_fields(
                        s,
                        Some(u_str),
                        Some(h_str),
                        src,
                        [matched_rule, policy.audit_only, false, false],
                    );
                });
            }
        } else {
            mutate_summary_slot_in_place(ctx, &mut |s: &mut LinkCanonicalSummary| {
                assign_summary_fields(
                    s,
                    None,
                    None,
                    LinkCanonicalSource::Bypassed,
                    [matched_rule, policy.audit_only, true, rejected_unsafe],
                );
            });
        }
        Status::Continue
    }

    /// Evaluates response status, `Content-Type`, and existing `Link` headers, stamping or merging
    /// the RFC 6596 canonical `Link` header when eligible.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request/response context.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the canonical `Link` header was written or merged onto the response.
    pub fn apply_response(&self, ctx: &mut Context) -> bool {
        let Self { inner } = self;
        if !inner.enabled {
            return false;
        }
        let stripe: &LinkCanonicalTelemetryStripe = &inner.telemetry[current_stripe_index()];
        stripe.responses_checked.fetch_add(1, Ordering::Relaxed);
        let (policy, policy_bypassed, matched_rule): ResolvedCanonicalPolicy<'_> =
            self.resolve_path_policy(ctx.get_request().get_path().as_str());
        let mut stack_link: [MaybeUninit<u8>; STACK_CANONICAL_BUF_CAP] =
            [const { MaybeUninit::uninit() }; STACK_CANONICAL_BUF_CAP];
        let mut stack_link_len: usize = 0;
        let mut heap_link: Option<String> = None;
        let mut has_summary: bool = false;
        let mut bypassed: bool = false;
        let mut audit_only: bool = policy.audit_only;
        let source: LinkCanonicalSource;
        let mut has_link_value: bool = false;
        if let Some(s) = get_summary_ref(ctx) {
            has_summary = true;
            bypassed = s.get_bypassed();
            audit_only = s.get_audit_only();
            source = s.get_source();
            if let Some(link_str) = s.try_get_link_header_value() {
                has_link_value = true;
                if link_str.len() <= STACK_CANONICAL_BUF_CAP {
                    // SAFETY: `link_str.len() <= STACK_CANONICAL_BUF_CAP`.
                    unsafe {
                        copy_nonoverlapping(
                            link_str.as_ptr(),
                            stack_link.as_mut_ptr().cast::<u8>(),
                            link_str.len(),
                        );
                    }
                    stack_link_len = link_str.len();
                } else {
                    heap_link = Some(link_str.clone());
                }
            }
        } else {
            if policy_bypassed {
                stripe.responses_bypassed.fetch_add(1, Ordering::Relaxed);
                return false;
            }
            if let Some((ref _explicit_url, ref explicit_header)) = policy.explicit_url_and_header {
                has_link_value = true;
                source = if policy.audit_only {
                    LinkCanonicalSource::AuditOnly
                } else {
                    LinkCanonicalSource::ExplicitUrl
                };
                if explicit_header.len() <= STACK_CANONICAL_BUF_CAP {
                    // SAFETY: `explicit_header.len() <= STACK_CANONICAL_BUF_CAP`.
                    unsafe {
                        copy_nonoverlapping(
                            explicit_header.as_ptr(),
                            stack_link.as_mut_ptr().cast::<u8>(),
                            explicit_header.len(),
                        );
                    }
                    stack_link_len = explicit_header.len();
                } else {
                    heap_link = Some(explicit_header.to_string());
                }
            } else {
                let (built_ok, was_sanitized, _rejected_unsafe): (bool, bool, bool) =
                    build_canonical_url_and_header_with(ctx, policy, &mut |_u: &str, h: &str| {
                        has_link_value = true;
                        if h.len() <= STACK_CANONICAL_BUF_CAP {
                            // SAFETY: `h.len() <= STACK_CANONICAL_BUF_CAP`.
                            unsafe {
                                copy_nonoverlapping(
                                    h.as_ptr(),
                                    stack_link.as_mut_ptr().cast::<u8>(),
                                    h.len(),
                                );
                            }
                            stack_link_len = h.len();
                        } else {
                            heap_link = Some(h.to_owned());
                        }
                    });
                if was_sanitized {
                    stripe
                        .unsafe_inputs_sanitized
                        .fetch_add(1, Ordering::Relaxed);
                }
                if built_ok {
                    source = if policy.audit_only {
                        LinkCanonicalSource::AuditOnly
                    } else if matched_rule {
                        LinkCanonicalSource::PathRule
                    } else {
                        LinkCanonicalSource::Default
                    };
                } else {
                    bypassed = true;
                    source = LinkCanonicalSource::Bypassed;
                }
            }
        }
        if bypassed || !has_link_value {
            stripe.responses_bypassed.fetch_add(1, Ordering::Relaxed);
            if inner.emit_source_header {
                set_response_header_in_place(
                    ctx.get_mut_response().get_mut_headers(),
                    HEADER_X_CANONICAL_SOURCE,
                    source.as_str(),
                );
                stripe
                    .source_headers_written
                    .fetch_add(1, Ordering::Relaxed);
            }
            return false;
        }
        let status_code: usize = ctx.get_response().get_status_code();
        if status_code < usize::from(policy.min_status)
            || status_code > usize::from(policy.max_status)
        {
            stripe
                .responses_skipped_status
                .fetch_add(1, Ordering::Relaxed);
            if has_summary {
                mutate_summary_slot_in_place(ctx, &mut |s: &mut LinkCanonicalSummary| {
                    s.set_skipped_status(true);
                });
            }
            return false;
        }
        let need_ct_check: bool = !matches!(
            policy.content_type_filter,
            LinkCanonicalContentTypeFilter::All
        );
        let need_link_scan: bool = !policy.overwrite_existing;
        let (has_link, has_canonical, ct_class): ResponseLinkInspection =
            inspect_response_link_headers(
                ctx.get_response().get_headers(),
                need_ct_check,
                need_link_scan,
            );
        let ct_allowed: bool = match policy.content_type_filter {
            LinkCanonicalContentTypeFilter::All => true,
            LinkCanonicalContentTypeFilter::HtmlAndDocs => ct_class == 1 || ct_class == 2,
            LinkCanonicalContentTypeFilter::NonHtmlOnly => ct_class != 1,
        };
        if !ct_allowed {
            stripe
                .responses_skipped_content_type
                .fetch_add(1, Ordering::Relaxed);
            if has_summary {
                mutate_summary_slot_in_place(ctx, &mut |s: &mut LinkCanonicalSummary| {
                    s.set_skipped_content_type(true);
                });
            }
            return false;
        }
        if audit_only {
            stripe.responses_audit_only.fetch_add(1, Ordering::Relaxed);
            if inner.emit_source_header {
                set_response_header_in_place(
                    ctx.get_mut_response().get_mut_headers(),
                    HEADER_X_CANONICAL_SOURCE,
                    LinkCanonicalSource::AuditOnly.as_str(),
                );
                stripe
                    .source_headers_written
                    .fetch_add(1, Ordering::Relaxed);
            }
            return false;
        }
        if has_canonical {
            stripe
                .responses_skipped_existing
                .fetch_add(1, Ordering::Relaxed);
            if has_summary {
                mutate_summary_slot_in_place(ctx, &mut |s: &mut LinkCanonicalSummary| {
                    s.set_skipped_existing_canonical(true);
                });
            }
            return false;
        }
        let link_slice: &str = match heap_link {
            Some(ref owned) => owned.as_str(),
            // SAFETY: `stack_link[..stack_link_len]` was copied from a valid `&str`.
            None => unsafe {
                from_utf8_unchecked(from_raw_parts(
                    stack_link.as_ptr().cast::<u8>(),
                    stack_link_len,
                ))
            },
        };
        let headers: &mut ResponseHeaders = ctx.get_mut_response().get_mut_headers();
        let mut merged: bool = false;
        if has_link {
            if policy.overwrite_existing {
                set_response_header_in_place(headers, HEADER_LINK, link_slice);
                stripe
                    .existing_links_overwritten
                    .fetch_add(1, Ordering::Relaxed);
            } else {
                merge_link_header_in_place(headers, link_slice);
                stripe.existing_links_merged.fetch_add(1, Ordering::Relaxed);
                merged = true;
            }
        } else {
            set_response_header_in_place(headers, HEADER_LINK, link_slice);
        }
        if inner.emit_source_header {
            set_response_header_in_place(headers, HEADER_X_CANONICAL_SOURCE, source.as_str());
            stripe
                .source_headers_written
                .fetch_add(1, Ordering::Relaxed);
        }
        stripe.responses_stamped.fetch_add(1, Ordering::Relaxed);
        if has_summary {
            mutate_summary_slot_in_place(ctx, &mut |s: &mut LinkCanonicalSummary| {
                s.set_stamped(true);
                s.set_merged_existing_link(merged);
            });
        }
        true
    }

    /// Aggregates all 32 atomic telemetry stripes into a point-in-time [`LinkCanonicalMetricsSnapshot`].
    ///
    /// # Returns
    ///
    /// - `LinkCanonicalMetricsSnapshot` - Aggregated telemetry counters.
    #[must_use]
    pub fn metrics(&self) -> LinkCanonicalMetricsSnapshot {
        let Self { inner } = self;
        let mut snap: LinkCanonicalMetricsSnapshot = LinkCanonicalMetricsSnapshot::default();
        for stripe in inner.telemetry.iter() {
            snap.total_requests += stripe.total_requests.load(Ordering::Relaxed);
            snap.requests_bypassed += stripe.requests_bypassed.load(Ordering::Relaxed);
            snap.path_rule_matches += stripe.path_rule_matches.load(Ordering::Relaxed);
            snap.unsafe_inputs_sanitized += stripe.unsafe_inputs_sanitized.load(Ordering::Relaxed);
            snap.responses_checked += stripe.responses_checked.load(Ordering::Relaxed);
            snap.responses_bypassed += stripe.responses_bypassed.load(Ordering::Relaxed);
            snap.responses_skipped_status +=
                stripe.responses_skipped_status.load(Ordering::Relaxed);
            snap.responses_skipped_content_type += stripe
                .responses_skipped_content_type
                .load(Ordering::Relaxed);
            snap.responses_skipped_existing +=
                stripe.responses_skipped_existing.load(Ordering::Relaxed);
            snap.responses_audit_only += stripe.responses_audit_only.load(Ordering::Relaxed);
            snap.responses_stamped += stripe.responses_stamped.load(Ordering::Relaxed);
            snap.existing_links_merged += stripe.existing_links_merged.load(Ordering::Relaxed);
            snap.existing_links_overwritten +=
                stripe.existing_links_overwritten.load(Ordering::Relaxed);
            snap.source_headers_written += stripe.source_headers_written.load(Ordering::Relaxed);
        }
        snap
    }

    /// Resets all 32 atomic telemetry stripes back to zero.
    pub fn reset_metrics(&self) {
        let Self { inner } = self;
        for stripe in inner.telemetry.iter() {
            stripe.total_requests.store(0, Ordering::Relaxed);
            stripe.requests_bypassed.store(0, Ordering::Relaxed);
            stripe.path_rule_matches.store(0, Ordering::Relaxed);
            stripe.unsafe_inputs_sanitized.store(0, Ordering::Relaxed);
            stripe.responses_checked.store(0, Ordering::Relaxed);
            stripe.responses_bypassed.store(0, Ordering::Relaxed);
            stripe.responses_skipped_status.store(0, Ordering::Relaxed);
            stripe
                .responses_skipped_content_type
                .store(0, Ordering::Relaxed);
            stripe
                .responses_skipped_existing
                .store(0, Ordering::Relaxed);
            stripe.responses_audit_only.store(0, Ordering::Relaxed);
            stripe.responses_stamped.store(0, Ordering::Relaxed);
            stripe.existing_links_merged.store(0, Ordering::Relaxed);
            stripe
                .existing_links_overwritten
                .store(0, Ordering::Relaxed);
            stripe.source_headers_written.store(0, Ordering::Relaxed);
        }
    }
}

/// Process-wide lifecycle controller and per-request [`Context`] helper namespace.
impl LinkCanonicalPlugin {
    /// Initializes the process-wide [`LinkCanonicalEngine`] once for the middleware hooks.
    ///
    /// # Arguments
    ///
    /// - `LinkCanonicalConfig` - Declarative plugin configuration.
    ///
    /// # Returns
    ///
    /// - `Result<LinkCanonicalEngine, LinkCanonicalError>` - Cloned engine handle or error.
    pub fn init(config: LinkCanonicalConfig) -> Result<LinkCanonicalEngine, LinkCanonicalError> {
        let engine: LinkCanonicalEngine = LinkCanonicalEngine::new(config)?;
        GLOBAL_ENGINE
            .set(engine.clone())
            .map_err(|_: LinkCanonicalEngine| LinkCanonicalError::AlreadyInitialized)?;
        Ok(engine)
    }

    /// Returns a reference to the initialized global [`LinkCanonicalEngine`], if configured.
    ///
    /// # Returns
    ///
    /// - `Option<&'static LinkCanonicalEngine>` - Global engine reference.
    #[must_use]
    pub fn engine() -> Option<&'static LinkCanonicalEngine> {
        GLOBAL_ENGINE.get()
    }

    /// Reads the per-request [`LinkCanonicalSummary`] stored in [`Context`], if present.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<LinkCanonicalSummary>` - Cloned summary if stashed on this request.
    #[must_use]
    pub fn get_summary(ctx: &Context) -> Option<LinkCanonicalSummary> {
        get_summary_ref(ctx).cloned()
    }

    /// Marks the current request as bypassed so the response hook leaves `Link` headers untouched.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    pub fn bypass_for_request(ctx: &mut Context) {
        let mut summary: LinkCanonicalSummary = Self::get_summary(ctx).unwrap_or_default();
        summary.set_bypassed(true);
        summary.set_source(LinkCanonicalSource::Bypassed);
        set_context_attr_reusing_slot(ctx, ATTR_MAP_KEY_SUMMARY, Arc::new(summary));
    }

    /// Dynamically overrides the canonical URL for the current request after validating URL safety.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    /// - `&str` - Validated absolute `http://` or `https://` canonical URL.
    ///
    /// # Returns
    ///
    /// - `Result<(), LinkCanonicalError>` - `Ok(())` when stored, or [`LinkCanonicalError::InvalidExplicitUrl`].
    pub fn override_url_for_request(
        ctx: &mut Context,
        url: &str,
    ) -> Result<(), LinkCanonicalError> {
        let (canonical_url, link_header): (Arc<str>, Arc<str>) =
            validate_explicit_canonical_url(url)?;
        let mut summary: LinkCanonicalSummary = Self::get_summary(ctx).unwrap_or_default();
        summary.set_canonical_url(Some(canonical_url.to_string()));
        summary.set_link_header_value(Some(link_header.to_string()));
        summary.set_source(LinkCanonicalSource::ManualOverride);
        summary.set_bypassed(false);
        summary.set_rejected_unsafe_input(false);
        set_context_attr_reusing_slot(ctx, ATTR_MAP_KEY_SUMMARY, Arc::new(summary));
        Ok(())
    }
}

/// Implements [`ServerHook`] for [`LinkCanonicalRequestHook`] (`#[request_middleware(-148)]`).
impl ServerHook for LinkCanonicalRequestHook {
    /// Synchronously resolves path exclusions, path rules, and canonical URL with zero future overhead.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    fn try_handle_sync(_stream: &mut Stream, ctx: &mut Context) -> Option<Status> {
        if let Some(engine) = GLOBAL_ENGINE.get() {
            return Some(engine.evaluate_request(ctx));
        }
        Some(Status::Continue)
    }

    /// Constructs [`LinkCanonicalRequestHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Request hook instance.
    async fn new(_stream: &mut Stream, _ctx: &mut Context) -> Self {
        Self
    }

    /// Fallback async request handler delegating directly to [`Self::try_handle_sync`].
    ///
    /// # Arguments
    ///
    /// - `Self` - Request hook instance.
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always [`Status::Continue`].
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let _: Option<Status> = Self::try_handle_sync(stream, ctx);
        Status::Continue
    }
}

/// Implements [`ServerHook`] for [`LinkCanonicalResponseHook`] (`#[response_middleware(-18)]`).
impl ServerHook for LinkCanonicalResponseHook {
    /// Synchronously stamps or merges the canonical `Link` header with zero future overhead.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane request/response context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    fn try_handle_sync(_stream: &mut Stream, ctx: &mut Context) -> Option<Status> {
        if let Some(engine) = GLOBAL_ENGINE.get() {
            let _: bool = engine.apply_response(ctx);
        }
        Some(Status::Continue)
    }

    /// Constructs [`LinkCanonicalResponseHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Response hook instance.
    async fn new(_stream: &mut Stream, _ctx: &mut Context) -> Self {
        Self
    }

    /// Fallback async response handler delegating directly to [`Self::try_handle_sync`].
    ///
    /// # Arguments
    ///
    /// - `Self` - Response hook instance.
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always [`Status::Continue`].
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let _: Option<Status> = Self::try_handle_sync(stream, ctx);
        Status::Continue
    }
}
