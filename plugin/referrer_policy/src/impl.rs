use super::*;

/// Inherent implementation of [`ReferrerPolicyDirective`].
impl ReferrerPolicyDirective {
    /// Returns the canonical lowercase W3C token string for this directive.
    ///
    /// # Returns
    ///
    /// - `&'static str` - Canonical W3C Referrer Policy token.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::NoReferrer => DIRECTIVE_NO_REFERRER,
            Self::NoReferrerWhenDowngrade => DIRECTIVE_NO_REFERRER_WHEN_DOWNGRADE,
            Self::Origin => DIRECTIVE_ORIGIN,
            Self::OriginWhenCrossOrigin => DIRECTIVE_ORIGIN_WHEN_CROSS_ORIGIN,
            Self::SameOrigin => DIRECTIVE_SAME_ORIGIN,
            Self::StrictOrigin => DIRECTIVE_STRICT_ORIGIN,
            Self::StrictOriginWhenCrossOrigin => DIRECTIVE_STRICT_ORIGIN_WHEN_CROSS_ORIGIN,
            Self::UnsafeUrl => DIRECTIVE_UNSAFE_URL,
        }
    }

    /// Parses a W3C Referrer Policy directive token (case-insensitive, surrounding ASCII whitespace trimmed).
    ///
    /// # Arguments
    ///
    /// - `&str` - Candidate directive token.
    ///
    /// # Returns
    ///
    /// - `Option<Self>` - Parsed directive variant, or `None` if unrecognized.
    #[must_use]
    pub fn parse(token: &str) -> Option<Self> {
        let trimmed: &str = token.trim();
        if trimmed.eq_ignore_ascii_case(DIRECTIVE_NO_REFERRER) {
            Some(Self::NoReferrer)
        } else if trimmed.eq_ignore_ascii_case(DIRECTIVE_NO_REFERRER_WHEN_DOWNGRADE) {
            Some(Self::NoReferrerWhenDowngrade)
        } else if trimmed.eq_ignore_ascii_case(DIRECTIVE_ORIGIN) {
            Some(Self::Origin)
        } else if trimmed.eq_ignore_ascii_case(DIRECTIVE_ORIGIN_WHEN_CROSS_ORIGIN) {
            Some(Self::OriginWhenCrossOrigin)
        } else if trimmed.eq_ignore_ascii_case(DIRECTIVE_SAME_ORIGIN) {
            Some(Self::SameOrigin)
        } else if trimmed.eq_ignore_ascii_case(DIRECTIVE_STRICT_ORIGIN) {
            Some(Self::StrictOrigin)
        } else if trimmed.eq_ignore_ascii_case(DIRECTIVE_STRICT_ORIGIN_WHEN_CROSS_ORIGIN) {
            Some(Self::StrictOriginWhenCrossOrigin)
        } else if trimmed.eq_ignore_ascii_case(DIRECTIVE_UNSAFE_URL) {
            Some(Self::UnsafeUrl)
        } else {
            None
        }
    }
}

/// Implements [`Display`] for [`ReferrerPolicyDirective`].
impl Display for ReferrerPolicyDirective {
    /// Formats the directive as its canonical W3C token.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Inherent implementation of [`ReferrerPolicyPreset`].
impl ReferrerPolicyPreset {
    /// Expands this preset into its ordered W3C directive fallback chain.
    ///
    /// # Returns
    ///
    /// - `Vec<ReferrerPolicyDirective>` - Ordered directives represented by this preset.
    #[must_use]
    pub fn directives(self) -> Vec<ReferrerPolicyDirective> {
        match self {
            Self::StrictPrivacy => vec![ReferrerPolicyDirective::NoReferrer],
            Self::BalancedDefault => vec![ReferrerPolicyDirective::StrictOriginWhenCrossOrigin],
            Self::SameOriginOnly => vec![ReferrerPolicyDirective::SameOrigin],
            Self::LegacyFallback => vec![
                ReferrerPolicyDirective::NoReferrerWhenDowngrade,
                ReferrerPolicyDirective::StrictOriginWhenCrossOrigin,
            ],
        }
    }
}

/// Implements [`Display`] for [`ReferrerPolicyError`].
impl Display for ReferrerPolicyError {
    /// Formats a human-readable diagnostic for this Referrer Policy error.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyDirectives => f.write_str(ERR_EMPTY_DIRECTIVES),
            Self::InvalidPathRule(rule) => write!(f, "{ERR_INVALID_PATH_RULE}{rule}"),
            Self::InvalidOrigin(origin) => write!(f, "{ERR_INVALID_ORIGIN}{origin}"),
            Self::InvalidRejectStatus(status) => write!(f, "{ERR_INVALID_STATUS}{status}"),
            Self::InvalidHeaderValue(val) => write!(f, "{ERR_INVALID_HEADER_VAL}{val}"),
            Self::EmptyMethodMask => f.write_str(ERR_EMPTY_METHOD_MASK),
            Self::AlreadyInitialized => f.write_str(ERR_ALREADY_INITIALIZED),
        }
    }
}

/// Implements [`Error`] for [`ReferrerPolicyError`].
impl Error for ReferrerPolicyError {}

/// Inherent constructors for [`ReferrerPolicyPathRule`].
impl ReferrerPolicyPathRule {
    /// Creates an exact-path rule overriding `Referrer-Policy` with `directives`.
    ///
    /// # Arguments
    ///
    /// - `P` - Exact path starting with `/`.
    /// - `Vec<ReferrerPolicyDirective>` - Ordered directive fallback chain.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed exact-path rule.
    #[must_use]
    pub fn exact<P>(pattern: P, directives: Vec<ReferrerPolicyDirective>) -> Self
    where
        P: Into<String>,
    {
        Self {
            pattern: pattern.into(),
            match_kind: ReferrerPolicyPathMatch::Exact,
            directives,
            skip: false,
        }
    }

    /// Creates a segment-bounded prefix rule overriding `Referrer-Policy` with `directives`.
    ///
    /// # Arguments
    ///
    /// - `P` - Prefix path starting with `/`.
    /// - `Vec<ReferrerPolicyDirective>` - Ordered directive fallback chain.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed prefix rule.
    #[must_use]
    pub fn prefix<P>(pattern: P, directives: Vec<ReferrerPolicyDirective>) -> Self
    where
        P: Into<String>,
    {
        Self {
            pattern: pattern.into(),
            match_kind: ReferrerPolicyPathMatch::Prefix,
            directives,
            skip: false,
        }
    }

    /// Creates an exact-path rule that suppresses emitting `Referrer-Policy`.
    ///
    /// # Arguments
    ///
    /// - `P` - Exact path starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed exact-path skip rule.
    #[must_use]
    pub fn skip_exact<P>(pattern: P) -> Self
    where
        P: Into<String>,
    {
        Self {
            pattern: pattern.into(),
            match_kind: ReferrerPolicyPathMatch::Exact,
            directives: Vec::new(),
            skip: true,
        }
    }

    /// Creates a segment-bounded prefix rule that suppresses emitting `Referrer-Policy`.
    ///
    /// # Arguments
    ///
    /// - `P` - Prefix path starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed prefix skip rule.
    #[must_use]
    pub fn skip_prefix<P>(pattern: P) -> Self
    where
        P: Into<String>,
    {
        Self {
            pattern: pattern.into(),
            match_kind: ReferrerPolicyPathMatch::Prefix,
            directives: Vec::new(),
            skip: true,
        }
    }
}

/// Inherent constructors for [`ReferrerGuardPathRule`].
impl ReferrerGuardPathRule {
    /// Creates an exact-path inbound `Referer` guard scope rule.
    ///
    /// # Arguments
    ///
    /// - `P` - Exact path starting with `/`.
    /// - `u16` - HTTP method bitmask (`METHOD_BIT_*`).
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed exact-path guard rule.
    #[must_use]
    pub fn exact<P>(pattern: P, methods: u16) -> Self
    where
        P: Into<String>,
    {
        Self {
            pattern: pattern.into(),
            match_kind: ReferrerPolicyPathMatch::Exact,
            methods,
        }
    }

    /// Creates a segment-bounded prefix inbound `Referer` guard scope rule.
    ///
    /// # Arguments
    ///
    /// - `P` - Prefix path starting with `/`.
    /// - `u16` - HTTP method bitmask (`METHOD_BIT_*`).
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed prefix guard rule.
    #[must_use]
    pub fn prefix<P>(pattern: P, methods: u16) -> Self
    where
        P: Into<String>,
    {
        Self {
            pattern: pattern.into(),
            match_kind: ReferrerPolicyPathMatch::Prefix,
            methods,
        }
    }
}

/// Implements [`Default`] for [`ReferrerPolicyConfig`].
impl Default for ReferrerPolicyConfig {
    /// Builds the balanced default configuration (`strict-origin-when-cross-origin`, guard disabled).
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self::from_preset(ReferrerPolicyPreset::BalancedDefault)
    }
}

/// Inherent builders and helpers for [`ReferrerPolicyConfig`].
impl ReferrerPolicyConfig {
    /// Constructs a configuration initialized from a curated [`ReferrerPolicyPreset`].
    ///
    /// # Arguments
    ///
    /// - `ReferrerPolicyPreset` - Base Referrer Policy preset.
    ///
    /// # Returns
    ///
    /// - `Self` - Preset configuration ready for further customization or compilation.
    #[must_use]
    pub fn from_preset(preset: ReferrerPolicyPreset) -> Self {
        Self {
            directives: preset.directives(),
            path_rules: Vec::new(),
            skip_if_present: false,
            only_on_html_or_redirect: false,
            guard_mode: ReferrerGuardMode::Disabled,
            allowed_origins: Vec::new(),
            allow_missing_referer: true,
            allow_same_host: true,
            guard_paths: Vec::new(),
            reject_status: DEFAULT_GUARD_REJECT_STATUS,
            reject_content_type: DEFAULT_GUARD_REJECT_CONTENT_TYPE.to_owned(),
            reject_body: DEFAULT_GUARD_REJECT_BODY.to_owned(),
        }
    }

    /// Appends a [`ReferrerPolicyPathRule`] to this configuration.
    ///
    /// # Arguments
    ///
    /// - `ReferrerPolicyPathRule` - Path-scoped directive override or skip rule.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - Mutable reference for builder chaining.
    pub fn add_path_rule(&mut self, rule: ReferrerPolicyPathRule) -> &mut Self {
        self.get_mut_path_rules().push(rule);
        self
    }

    /// Appends an allowed inbound `Referer` origin (`scheme://host[:port]`) to this configuration.
    ///
    /// # Arguments
    ///
    /// - `O` - Origin string (validated and normalized during compilation).
    ///
    /// # Returns
    ///
    /// - `&mut Self` - Mutable reference for builder chaining.
    pub fn add_allowed_origin<O>(&mut self, origin: O) -> &mut Self
    where
        O: Into<String>,
    {
        self.get_mut_allowed_origins().push(origin.into());
        self
    }

    /// Appends a [`ReferrerGuardPathRule`] scoping where the inbound `Referer` guard runs.
    ///
    /// # Arguments
    ///
    /// - `ReferrerGuardPathRule` - Path/method guard selector rule.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - Mutable reference for builder chaining.
    pub fn add_guard_path(&mut self, rule: ReferrerGuardPathRule) -> &mut Self {
        self.get_mut_guard_paths().push(rule);
        self
    }
}

/// Implements [`Debug`] for [`ReferrerPolicyEngine`].
impl Debug for ReferrerPolicyEngine {
    /// Formats a concise diagnostic summary of the compiled engine state.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let Self { inner } = self;
        f.debug_struct(DEBUG_ENGINE_NAME)
            .field(DEBUG_FIELD_HEADER, &inner.default_header)
            .field(DEBUG_FIELD_GUARD_MODE, &inner.guard_mode)
            .field(
                DEBUG_FIELD_PATH_RULES,
                &(inner.exact_policy_small.len()
                    + inner.exact_policy_rules.len()
                    + inner.prefix_policy_rules.len()),
            )
            .field(
                DEBUG_FIELD_ALLOWED_ORIGINS,
                &(inner.allowed_origins_small.len() + inner.allowed_origins.len()),
            )
            .finish()
    }
}

/// Inherent compilation, evaluation, and telemetry methods for [`ReferrerPolicyEngine`].
impl ReferrerPolicyEngine {
    /// Compiles a validated [`ReferrerPolicyConfig`] into an immutable zero-allocation engine.
    ///
    /// # Arguments
    ///
    /// - `ReferrerPolicyConfig` - Declarative Referrer Policy and guard configuration.
    ///
    /// # Returns
    ///
    /// - `Result<Self, ReferrerPolicyError>` - Compiled engine or validation error.
    pub fn compile(config: ReferrerPolicyConfig) -> Result<Self, ReferrerPolicyError> {
        let default_header: Arc<str> = compile_directives(config.get_directives())?;
        let reject_status: usize = config.get_reject_status();
        if !(MIN_REJECT_STATUS..=MAX_REJECT_STATUS).contains(&reject_status) {
            return Err(ReferrerPolicyError::InvalidRejectStatus(reject_status));
        }
        let reject_ct: &str = config.get_reject_content_type().as_str();
        if !is_safe_header_value(reject_ct.as_bytes()) {
            return Err(ReferrerPolicyError::InvalidHeaderValue(
                reject_ct.to_owned(),
            ));
        }
        let mut exact_policy_rules: HashMap<Box<str>, Option<Arc<str>>> = HashMap::new();
        let mut prefix_policy_vec: Vec<CompiledPolicyPrefixRule> = Vec::new();
        for rule in config.get_path_rules() {
            let norm_path: Box<str> = normalize_path_pattern(rule.get_pattern())?;
            let compiled_header: Option<Arc<str>> = if rule.get_skip() {
                None
            } else {
                Some(compile_directives(rule.get_directives())?)
            };
            match rule.get_match_kind() {
                ReferrerPolicyPathMatch::Exact => {
                    let _: Option<Option<Arc<str>>> =
                        exact_policy_rules.insert(norm_path, compiled_header);
                }
                ReferrerPolicyPathMatch::Prefix => {
                    if let Some(existing) = prefix_policy_vec
                        .iter_mut()
                        .find(|item: &&mut CompiledPolicyPrefixRule| item.prefix == norm_path)
                    {
                        existing.header = compiled_header;
                    } else {
                        prefix_policy_vec.push(CompiledPolicyPrefixRule {
                            prefix: norm_path,
                            header: compiled_header,
                        });
                    }
                }
            }
        }
        prefix_policy_vec.sort_by(
            |a: &CompiledPolicyPrefixRule, b: &CompiledPolicyPrefixRule| {
                b.prefix.len().cmp(&a.prefix.len())
            },
        );
        let mut exact_policy_len_mask: u64 = 0;
        let mut exact_policy_has_long: bool = false;
        for key in exact_policy_rules.keys() {
            if key.len() <= MAX_LEN_BITMASK {
                exact_policy_len_mask |= 1u64 << key.len();
            } else {
                exact_policy_has_long = true;
            }
        }
        let exact_policy_small: Box<[CompiledExactPolicyRule]> =
            if exact_policy_rules.len() <= SMALL_TABLE_LIMIT {
                exact_policy_rules
                    .drain()
                    .map(
                        |(path, header): (Box<str>, Option<Arc<str>>)| CompiledExactPolicyRule {
                            path,
                            header,
                        },
                    )
                    .collect::<Vec<CompiledExactPolicyRule>>()
                    .into_boxed_slice()
            } else {
                Box::new([])
            };
        let mut prefix_policy_second_mask: [u64; 4] = [0u64; 4];
        let mut prefix_policy_has_root: bool = false;
        for rule in &prefix_policy_vec {
            if rule.prefix.as_ref() == ROOT_PATH {
                prefix_policy_has_root = true;
            } else {
                set_byte_mask_bit(&mut prefix_policy_second_mask, rule.prefix.as_bytes()[1]);
            }
        }
        let has_policy_rules: bool = !exact_policy_small.is_empty()
            || !exact_policy_rules.is_empty()
            || !prefix_policy_vec.is_empty();
        let mut allowed_origins: HashSet<Box<str>> =
            HashSet::with_capacity(config.get_allowed_origins().len());
        for origin in config.get_allowed_origins() {
            let Some(normalized) = extract_normalized_origin(origin, true) else {
                return Err(ReferrerPolicyError::InvalidOrigin(origin.clone()));
            };
            let _: bool = allowed_origins.insert(normalized.into_boxed_str());
        }
        let allowed_origins_small: Box<[Box<str>]> = if allowed_origins.len() <= SMALL_TABLE_LIMIT {
            allowed_origins
                .drain()
                .collect::<Vec<_>>()
                .into_boxed_slice()
        } else {
            Box::new([])
        };
        let mut exact_guard_paths: HashMap<Box<str>, u16> = HashMap::new();
        let mut prefix_guard_vec: Vec<CompiledGuardPrefixRule> = Vec::new();
        for rule in config.get_guard_paths() {
            if rule.get_methods() == 0 {
                return Err(ReferrerPolicyError::EmptyMethodMask);
            }
            let norm_path: Box<str> = normalize_path_pattern(rule.get_pattern())?;
            match rule.get_match_kind() {
                ReferrerPolicyPathMatch::Exact => {
                    let entry: &mut u16 = exact_guard_paths.entry(norm_path).or_insert(0);
                    *entry |= rule.get_methods();
                }
                ReferrerPolicyPathMatch::Prefix => {
                    if let Some(existing) = prefix_guard_vec
                        .iter_mut()
                        .find(|item: &&mut CompiledGuardPrefixRule| item.prefix == norm_path)
                    {
                        existing.methods |= rule.get_methods();
                    } else {
                        prefix_guard_vec.push(CompiledGuardPrefixRule {
                            prefix: norm_path,
                            methods: rule.get_methods(),
                        });
                    }
                }
            }
        }
        prefix_guard_vec.sort_by(|a: &CompiledGuardPrefixRule, b: &CompiledGuardPrefixRule| {
            b.prefix.len().cmp(&a.prefix.len())
        });
        let mut exact_guard_len_mask: u64 = 0;
        let mut exact_guard_has_long: bool = false;
        for key in exact_guard_paths.keys() {
            if key.len() <= MAX_LEN_BITMASK {
                exact_guard_len_mask |= 1u64 << key.len();
            } else {
                exact_guard_has_long = true;
            }
        }
        let exact_guard_small: Box<[(Box<str>, u16)]> =
            if exact_guard_paths.len() <= SMALL_TABLE_LIMIT {
                exact_guard_paths
                    .drain()
                    .collect::<Vec<_>>()
                    .into_boxed_slice()
            } else {
                Box::new([])
            };
        let mut prefix_guard_second_mask: [u64; 4] = [0u64; 4];
        let mut prefix_guard_has_root: bool = false;
        for rule in &prefix_guard_vec {
            if rule.prefix.as_ref() == ROOT_PATH {
                prefix_guard_has_root = true;
            } else {
                set_byte_mask_bit(&mut prefix_guard_second_mask, rule.prefix.as_bytes()[1]);
            }
        }
        let has_guard_path_scope: bool = !exact_guard_small.is_empty()
            || !exact_guard_paths.is_empty()
            || !prefix_guard_vec.is_empty();
        let reject_body: Box<[u8]> = config
            .get_reject_body()
            .as_bytes()
            .to_vec()
            .into_boxed_slice();
        let prebuilt_reject_wire: Box<[u8]> =
            build_prebuilt_reject_wire(reject_status, reject_ct, &default_header, &reject_body);
        let telemetry: Box<[ReferrerPolicyTelemetryStripe; TELEMETRY_STRIPES]> =
            Box::new(from_fn(|_: usize| ReferrerPolicyTelemetryStripe::default()));
        Ok(Self {
            inner: Arc::new(ReferrerPolicyEngineInner {
                default_header,
                exact_policy_small,
                exact_policy_rules,
                exact_policy_len_mask,
                exact_policy_has_long,
                prefix_policy_rules: prefix_policy_vec.into_boxed_slice(),
                prefix_policy_second_mask,
                prefix_policy_has_root,
                has_policy_rules,
                skip_if_present: config.get_skip_if_present(),
                only_on_html_or_redirect: config.get_only_on_html_or_redirect(),
                guard_mode: config.get_guard_mode(),
                allowed_origins_small,
                allowed_origins,
                allow_missing_referer: config.get_allow_missing_referer(),
                allow_same_host: config.get_allow_same_host(),
                exact_guard_small,
                exact_guard_paths,
                exact_guard_len_mask,
                exact_guard_has_long,
                prefix_guard_paths: prefix_guard_vec.into_boxed_slice(),
                prefix_guard_second_mask,
                prefix_guard_has_root,
                has_guard_path_scope,
                reject_status,
                reject_content_type: reject_ct.into(),
                reject_body,
                prebuilt_reject_wire,
                telemetry,
            }),
        })
    }

    /// Returns the precompiled default `Referrer-Policy` header string.
    ///
    /// # Returns
    ///
    /// - `&str` - Frozen default header string.
    #[must_use]
    pub fn default_header(&self) -> &str {
        let Self { inner } = self;
        &inner.default_header
    }

    /// Aggregates a lock-free telemetry snapshot across all 32 cache-line-aligned atomic stripes.
    ///
    /// # Returns
    ///
    /// - `ReferrerPolicyMetricsSnapshot` - Summed counters across all worker stripes.
    #[must_use]
    pub fn metrics(&self) -> ReferrerPolicyMetricsSnapshot {
        let Self { inner } = self;
        let mut snap: ReferrerPolicyMetricsSnapshot = ReferrerPolicyMetricsSnapshot::default();
        for stripe in inner.telemetry.iter() {
            snap.total_requests += stripe.total_requests.load(Ordering::Relaxed);
            snap.headers_written += stripe.headers_written.load(Ordering::Relaxed);
            snap.skipped_existing += stripe.skipped_existing.load(Ordering::Relaxed);
            snap.skipped_content_type += stripe.skipped_content_type.load(Ordering::Relaxed);
            snap.skipped_path_rule += stripe.skipped_path_rule.load(Ordering::Relaxed);
            snap.override_applied += stripe.override_applied.load(Ordering::Relaxed);
            snap.referer_parsed += stripe.referer_parsed.load(Ordering::Relaxed);
            snap.referer_missing += stripe.referer_missing.load(Ordering::Relaxed);
            snap.referer_invalid += stripe.referer_invalid.load(Ordering::Relaxed);
            snap.guard_allowed += stripe.guard_allowed.load(Ordering::Relaxed);
            snap.guard_blocked_enforced += stripe.guard_blocked_enforced.load(Ordering::Relaxed);
            snap.guard_blocked_report_only +=
                stripe.guard_blocked_report_only.load(Ordering::Relaxed);
            snap.fast_path_hits += stripe.fast_path_hits.load(Ordering::Relaxed);
        }
        snap
    }

    /// Resets all 32 telemetry stripes to zero.
    pub fn reset_metrics(&self) {
        let Self { inner } = self;
        for stripe in inner.telemetry.iter() {
            stripe.total_requests.store(0, Ordering::Relaxed);
            stripe.headers_written.store(0, Ordering::Relaxed);
            stripe.skipped_existing.store(0, Ordering::Relaxed);
            stripe.skipped_content_type.store(0, Ordering::Relaxed);
            stripe.skipped_path_rule.store(0, Ordering::Relaxed);
            stripe.override_applied.store(0, Ordering::Relaxed);
            stripe.referer_parsed.store(0, Ordering::Relaxed);
            stripe.referer_missing.store(0, Ordering::Relaxed);
            stripe.referer_invalid.store(0, Ordering::Relaxed);
            stripe.guard_allowed.store(0, Ordering::Relaxed);
            stripe.guard_blocked_enforced.store(0, Ordering::Relaxed);
            stripe.guard_blocked_report_only.store(0, Ordering::Relaxed);
            stripe.fast_path_hits.store(0, Ordering::Relaxed);
        }
    }

    /// Resolves the compiled `Referrer-Policy` header for `path` (`None` means skip emission).
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `Option<&str>` - Frozen compiled header value, or `None` when suppressed by a skip rule.
    #[must_use]
    pub fn resolve_policy_for_path(&self, path: &str) -> Option<&str> {
        let Self { inner } = self;
        if !inner.has_policy_rules {
            return Some(&inner.default_header);
        }
        let lookup: &str = normalize_lookup_path(path);
        let len: usize = lookup.len();
        let exact_may_match: bool = if len <= MAX_LEN_BITMASK {
            (inner.exact_policy_len_mask & (1u64 << len)) != 0
        } else {
            inner.exact_policy_has_long
        };
        if exact_may_match {
            if !inner.exact_policy_small.is_empty() {
                for rule in inner.exact_policy_small.iter() {
                    if rule.path.len() == len && rule.path.as_ref() == lookup {
                        return rule.header.as_deref();
                    }
                }
            } else if let Some(exact) = inner.exact_policy_rules.get(lookup) {
                return exact.as_deref();
            }
        }
        if !inner.prefix_policy_rules.is_empty() {
            let prefix_may_match: bool = inner.prefix_policy_has_root
                || (len >= 2
                    && test_byte_mask_bit(&inner.prefix_policy_second_mask, lookup.as_bytes()[1]));
            if prefix_may_match {
                for rule in inner.prefix_policy_rules.iter() {
                    if matches_segment_prefix(lookup, &rule.prefix) {
                        return rule.header.as_deref();
                    }
                }
            }
        }
        Some(&inner.default_header)
    }

    /// Reports whether the inbound `Referer` guard applies to `(path, method)`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    /// - `&Method` - Incoming HTTP method.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the guard must evaluate this request.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn is_guard_scoped(&self, path: &str, method: &Method) -> bool {
        let Self { inner } = self;
        if !inner.has_guard_path_scope {
            return true;
        }
        let bit: u16 = method_to_bit(method);
        let lookup: &str = normalize_lookup_path(path);
        let len: usize = lookup.len();
        let exact_may_match: bool = if len <= MAX_LEN_BITMASK {
            (inner.exact_guard_len_mask & (1u64 << len)) != 0
        } else {
            inner.exact_guard_has_long
        };
        if exact_may_match {
            if !inner.exact_guard_small.is_empty() {
                for (key, mask) in inner.exact_guard_small.iter() {
                    if key.len() == len && key.as_ref() == lookup {
                        return (*mask & bit) != 0;
                    }
                }
            } else if let Some(&mask) = inner.exact_guard_paths.get(lookup) {
                return (mask & bit) != 0;
            }
        }
        if !inner.prefix_guard_paths.is_empty() {
            let prefix_may_match: bool = inner.prefix_guard_has_root
                || (len >= 2
                    && test_byte_mask_bit(&inner.prefix_guard_second_mask, lookup.as_bytes()[1]));
            if prefix_may_match {
                for rule in inner.prefix_guard_paths.iter() {
                    if matches_segment_prefix(lookup, &rule.prefix) {
                        return (rule.methods & bit) != 0;
                    }
                }
            }
        }
        false
    }

    /// Reports whether `origin` is present in the compiled allowed-origins set.
    ///
    /// # Arguments
    ///
    /// - `&str` - Normalized lowercase origin (`scheme://host[:port]`).
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `origin` is explicitly allowlisted.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn is_allowed_origin(&self, origin: &str) -> bool {
        let Self { inner } = self;
        if !inner.allowed_origins_small.is_empty() {
            let len: usize = origin.len();
            for item in inner.allowed_origins_small.iter() {
                if item.len() == len && item.as_ref() == origin {
                    return true;
                }
            }
            return false;
        }
        !inner.allowed_origins.is_empty() && inner.allowed_origins.contains(origin)
    }

    /// Evaluates the request phase synchronously: parses inbound `Referer`, resets stale keep-alive
    /// plugin context, and enforces the optional inbound `Referer` origin guard.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` to continue request handling, or `false` when [`ReferrerGuardMode::Enforce`] rejected the request.
    pub fn evaluate_request(&self, ctx: &mut Context) -> bool {
        let Self { inner } = self;
        let stripe: &ReferrerPolicyTelemetryStripe = &inner.telemetry[current_stripe_index()];
        stripe.total_requests.fetch_add(1, Ordering::Relaxed);
        if inner.guard_mode == ReferrerGuardMode::Disabled
            && find_request_header_front(
                ctx.get_request().get_headers(),
                REFERER_REQUEST_HEADER_NAME,
            )
            .is_none()
        {
            stripe.referer_missing.fetch_add(1, Ordering::Relaxed);
            stripe.fast_path_hits.fetch_add(1, Ordering::Relaxed);
            if find_attr_ref::<ReferrerPolicyContext>(ctx, ATTR_REFERRER_POLICY_MAP_KEY).is_some() {
                store_request_context_str(ctx, None, ReferrerGuardDecision::GuardDisabled);
            }
            return true;
        }
        self.evaluate_request_slow(ctx, stripe)
    }

    /// Evaluates requests that carry a `Referer` header or have the inbound `Referer` guard enabled.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    /// - `&ReferrerPolicyTelemetryStripe` - Active thread telemetry stripe.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` to continue request handling, or `false` when [`ReferrerGuardMode::Enforce`] rejected the request.
    #[inline(never)]
    pub(crate) fn evaluate_request_slow(
        &self,
        ctx: &mut Context,
        stripe: &ReferrerPolicyTelemetryStripe,
    ) -> bool {
        let Self { inner } = self;
        let mut stack_buf: [MaybeUninit<u8>; ORIGIN_STACK_CAP] =
            [MaybeUninit::uninit(); ORIGIN_STACK_CAP];
        let raw_referer: Option<&str> =
            find_request_header_front(ctx.get_request().get_headers(), REFERER_REQUEST_HEADER_NAME);
        let (parsed_origin, referer_present): (Option<Cow<'_, str>>, bool) = match raw_referer {
            Some(ref_val) if !ref_val.trim().is_empty() => {
                match extract_normalized_origin_into(ref_val, false, &mut stack_buf) {
                    Some(origin) => {
                        stripe.referer_parsed.fetch_add(1, Ordering::Relaxed);
                        (Some(origin), true)
                    }
                    None => {
                        stripe.referer_invalid.fetch_add(1, Ordering::Relaxed);
                        (None, true)
                    }
                }
            }
            _ => {
                stripe.referer_missing.fetch_add(1, Ordering::Relaxed);
                (None, false)
            }
        };
        if inner.guard_mode == ReferrerGuardMode::Disabled {
            stripe.fast_path_hits.fetch_add(1, Ordering::Relaxed);
            if parsed_origin.is_some()
                || find_attr_ref::<ReferrerPolicyContext>(ctx, ATTR_REFERRER_POLICY_MAP_KEY)
                    .is_some()
            {
                store_request_context_str(
                    ctx,
                    parsed_origin.as_deref(),
                    ReferrerGuardDecision::GuardDisabled,
                );
            }
            return true;
        }
        let path: &str = ctx.get_request().get_path().as_str();
        let method: &Method = ctx.get_request().get_method();
        if !self.is_guard_scoped(path, method) {
            stripe.guard_allowed.fetch_add(1, Ordering::Relaxed);
            store_request_context_str(
                ctx,
                parsed_origin.as_deref(),
                ReferrerGuardDecision::AllowedExempt,
            );
            return true;
        }
        let decision: ReferrerGuardDecision = if !referer_present {
            if inner.allow_missing_referer {
                ReferrerGuardDecision::AllowedMissing
            } else if inner.guard_mode == ReferrerGuardMode::Enforce {
                ReferrerGuardDecision::BlockedEnforced
            } else {
                ReferrerGuardDecision::BlockedReportOnly
            }
        } else if let Some(origin) = parsed_origin.as_deref() {
            let req_host: &str = ctx.get_request().get_host().as_str();
            if inner.allow_same_host && origin_matches_request_host(origin, req_host) {
                ReferrerGuardDecision::AllowedSameHost
            } else if self.is_allowed_origin(origin) {
                ReferrerGuardDecision::AllowedOrigin
            } else if inner.guard_mode == ReferrerGuardMode::Enforce {
                ReferrerGuardDecision::BlockedEnforced
            } else {
                ReferrerGuardDecision::BlockedReportOnly
            }
        } else if inner.guard_mode == ReferrerGuardMode::Enforce {
            ReferrerGuardDecision::BlockedEnforced
        } else {
            ReferrerGuardDecision::BlockedReportOnly
        };
        store_request_context_str(ctx, parsed_origin.as_deref(), decision);
        match decision {
            ReferrerGuardDecision::BlockedEnforced => {
                stripe
                    .guard_blocked_enforced
                    .fetch_add(1, Ordering::Relaxed);
                false
            }
            ReferrerGuardDecision::BlockedReportOnly => {
                stripe
                    .guard_blocked_report_only
                    .fetch_add(1, Ordering::Relaxed);
                true
            }
            _ => {
                stripe.guard_allowed.fetch_add(1, Ordering::Relaxed);
                true
            }
        }
    }

    /// Applies the resolved `Referrer-Policy` response header synchronously on `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context containing the outgoing [`Response`].
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `Referrer-Policy` was written onto the response.
    pub fn apply_response(&self, ctx: &mut Context) -> bool {
        let Self { inner } = self;
        let stripe: &ReferrerPolicyTelemetryStripe = &inner.telemetry[current_stripe_index()];
        if inner.skip_if_present && has_referrer_policy_header(ctx.get_response().get_headers()) {
            stripe.skipped_existing.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        if inner.only_on_html_or_redirect && !is_html_or_redirect_response(ctx.get_response()) {
            stripe.skipped_content_type.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let override_val: Option<Arc<str>> =
            find_attr_ref::<ReferrerPolicyContext>(ctx, ATTR_REFERRER_POLICY_MAP_KEY)
                .and_then(|state: &ReferrerPolicyContext| state.try_get_override_header().clone());
        if let Some(custom_header) = override_val {
            write_referrer_policy_header(ctx.get_mut_response(), &custom_header);
            stripe.override_applied.fetch_add(1, Ordering::Relaxed);
            stripe.headers_written.fetch_add(1, Ordering::Relaxed);
            return true;
        }
        let path: &str = ctx.get_request().get_path().as_str();
        let Some(policy_header) = self.resolve_policy_for_path(path) else {
            stripe.skipped_path_rule.fetch_add(1, Ordering::Relaxed);
            return false;
        };
        write_referrer_policy_header(ctx.get_mut_response(), policy_header);
        stripe.headers_written.fetch_add(1, Ordering::Relaxed);
        true
    }
}

/// Inherent lifecycle and per-request [`Context`] helpers for [`ReferrerPolicyPlugin`].
impl ReferrerPolicyPlugin {
    /// Compiles `config` and installs the global [`ReferrerPolicyEngine`] once per process.
    ///
    /// # Arguments
    ///
    /// - `ReferrerPolicyConfig` - Declarative plugin configuration.
    ///
    /// # Returns
    ///
    /// - `Result<ReferrerPolicyEngine, ReferrerPolicyError>` - Installed engine handle or error.
    pub fn init(config: ReferrerPolicyConfig) -> Result<ReferrerPolicyEngine, ReferrerPolicyError> {
        let engine: ReferrerPolicyEngine = ReferrerPolicyEngine::compile(config)?;
        Self::init_with_engine(engine.clone())?;
        Ok(engine)
    }

    /// Installs an already-compiled [`ReferrerPolicyEngine`] as the process-wide engine.
    ///
    /// # Arguments
    ///
    /// - `ReferrerPolicyEngine` - Compiled engine instance.
    ///
    /// # Returns
    ///
    /// - `Result<(), ReferrerPolicyError>` - `Ok(())` on first install, or [`ReferrerPolicyError::AlreadyInitialized`].
    pub fn init_with_engine(engine: ReferrerPolicyEngine) -> Result<(), ReferrerPolicyError> {
        GLOBAL_ENGINE
            .set(engine)
            .map_err(|_: ReferrerPolicyEngine| ReferrerPolicyError::AlreadyInitialized)
    }

    /// Returns a cloned handle to the globally installed engine, if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<ReferrerPolicyEngine>` - Global engine handle or `None`.
    #[must_use]
    pub fn engine() -> Option<ReferrerPolicyEngine> {
        GLOBAL_ENGINE.get().cloned()
    }

    /// Reports whether the global engine has been initialized.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` after [`Self::init`] or [`Self::init_with_engine`] succeeds.
    #[must_use]
    pub fn is_initialized() -> bool {
        GLOBAL_ENGINE.get().is_some()
    }

    /// Returns aggregated telemetry metrics from the globally installed engine, if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<ReferrerPolicyMetricsSnapshot>` - Telemetry snapshot or `None`.
    #[must_use]
    pub fn metrics() -> Option<ReferrerPolicyMetricsSnapshot> {
        GLOBAL_ENGINE.get().map(ReferrerPolicyEngine::metrics)
    }

    /// Overrides the `Referrer-Policy` response header dynamically for the current request.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    /// - `&[ReferrerPolicyDirective]` - Non-empty ordered directive fallback chain.
    ///
    /// # Returns
    ///
    /// - `Result<(), ReferrerPolicyError>` - `Ok(())` on success, or [`ReferrerPolicyError::EmptyDirectives`].
    pub fn override_referrer_policy(
        ctx: &mut Context,
        directives: &[ReferrerPolicyDirective],
    ) -> Result<(), ReferrerPolicyError> {
        let compiled: Arc<str> = compile_directives(directives)?;
        if let Some(slot) = find_attr_slot_mut(ctx, ATTR_REFERRER_POLICY_MAP_KEY)
            && let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<ReferrerPolicyContext>()
        {
            existing.set_override_header(Some(compiled));
            return Ok(());
        }
        let mut state: ReferrerPolicyContext =
            find_attr_ref::<ReferrerPolicyContext>(ctx, ATTR_REFERRER_POLICY_MAP_KEY)
                .cloned()
                .unwrap_or_default();
        state.set_override_header(Some(compiled));
        let _: Option<ArcAnySendSync> = ctx
            .get_mut_attributes()
            .insert(ATTR_REFERRER_POLICY_MAP_KEY.to_owned(), Arc::new(state));
        Ok(())
    }

    /// Returns the normalized inbound `Referer` origin (`scheme://host[:port]`) extracted for `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<String>` - Normalized inbound `Referer` origin, if present and valid.
    #[must_use]
    pub fn get_inbound_referer_origin(ctx: &Context) -> Option<String> {
        find_attr_ref::<ReferrerPolicyContext>(ctx, ATTR_REFERRER_POLICY_MAP_KEY).and_then(
            |state: &ReferrerPolicyContext| state.try_get_inbound_referer_origin().clone(),
        )
    }

    /// Returns the inbound `Referer` guard evaluation decision recorded for `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<ReferrerGuardDecision>` - Recorded guard decision, if evaluated.
    #[must_use]
    pub fn get_guard_decision(ctx: &Context) -> Option<ReferrerGuardDecision> {
        find_attr_ref::<ReferrerPolicyContext>(ctx, ATTR_REFERRER_POLICY_MAP_KEY)
            .map(|state: &ReferrerPolicyContext| state.get_guard_decision())
    }
}

/// Implements [`ServerHook`] for [`ReferrerPolicyRequestHook`] (`#[request_middleware(-132)]`).
impl ServerHook for ReferrerPolicyRequestHook {
    /// Constructs the zero-sized request middleware hook.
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

    /// Zero-future synchronous fast path evaluating inbound `Referer` without heap or future overhead.
    ///
    /// Returns `Some(Status::Continue)` immediately for allowed/disabled/report-only requests, or
    /// stages [`ReferrerGuardRejectMarker`] and returns `None` so [`Self::handle`] transmits the rejection.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Synchronous continuation decision, or `None` to dispatch async rejection.
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = GLOBAL_ENGINE.get() else {
            return Some(Status::Continue);
        };
        if engine.evaluate_request(ctx) {
            Some(Status::Continue)
        } else {
            let _: Option<ArcAnySendSync> = ctx.get_mut_attributes().insert(
                ATTR_REFERRER_REJECT_MAP_KEY.to_owned(),
                Arc::new(ReferrerGuardRejectMarker),
            );
            None
        }
    }

    /// Handles request evaluation asynchronously or completes a rejection staged by [`Self::try_handle_sync`].
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Continue` when allowed, or `Status::Reject` after sending rejection.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(engine) = GLOBAL_ENGINE.get() else {
            return Status::Continue;
        };
        let staged: bool =
            find_attr_ref::<ReferrerGuardRejectMarker>(ctx, ATTR_REFERRER_REJECT_MAP_KEY).is_some();
        if staged {
            remove_attr_by_map_key(ctx, ATTR_REFERRER_REJECT_MAP_KEY);
            send_guard_rejection(&engine.inner, stream, ctx).await;
            return Status::Reject;
        }
        if engine.evaluate_request(ctx) {
            Status::Continue
        } else {
            send_guard_rejection(&engine.inner, stream, ctx).await;
            Status::Reject
        }
    }
}

/// Implements [`ServerHook`] for [`ReferrerPolicyResponseHook`] (`#[response_middleware(-34)]`).
impl ServerHook for ReferrerPolicyResponseHook {
    /// Constructs the zero-sized response middleware hook.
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

    /// Zero-future synchronous fast path emitting the precompiled `Referrer-Policy` header.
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
        if let Some(engine) = GLOBAL_ENGINE.get() {
            let _: bool = engine.apply_response(ctx);
        }
        Some(Status::Continue)
    }

    /// Fallback async path delegating to [`ReferrerPolicyEngine::apply_response`].
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always `Status::Continue`.
    async fn handle(self, _: &mut Stream, ctx: &mut Context) -> Status {
        if let Some(engine) = GLOBAL_ENGINE.get() {
            let _: bool = engine.apply_response(ctx);
        }
        Status::Continue
    }
}
