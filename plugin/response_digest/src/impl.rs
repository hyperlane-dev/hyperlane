use super::*;

/// Implements [`Display`] for [`ResponseDigestError`].
impl Display for ResponseDigestError {
    /// Formats a human-readable description of the configuration or lifecycle error.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting result.
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPathRule(raw) => write!(formatter, "invalid path rule: {raw}"),
            Self::InvalidContentType(raw) => write!(formatter, "invalid content-type: {raw}"),
            Self::InvalidStatusCode(code) => write!(formatter, "invalid HTTP status code: {code}"),
            Self::InvalidBodyBounds(min, max) => {
                write!(
                    formatter,
                    "min_body_bytes ({min}) exceeds max_body_bytes ({max})"
                )
            }
            Self::InvalidRuleName(raw) => write!(formatter, "invalid rule name: {raw}"),
            Self::AlreadyInitialized => formatter.write_str(ERR_ALREADY_INITIALIZED),
        }
    }
}

/// Implements [`Error`] for [`ResponseDigestError`].
impl Error for ResponseDigestError {}

/// Inherent helpers for [`PrefixMask256`].
impl PrefixMask256 {
    /// Records the first byte after `/` for a non-root normalized prefix.
    ///
    /// # Arguments
    ///
    /// - `u8` - Leading path segment byte.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn insert(&mut self, byte: u8) {
        let Self { bits } = self;
        let lane: usize = usize::from(byte >> 6);
        let shift: u32 = u32::from(byte & 63);
        bits[lane] |= 1u64 << shift;
    }

    /// Tests whether `byte` was recorded in this 256-bit prefilter mask.
    ///
    /// # Arguments
    ///
    /// - `u8` - Leading path segment byte.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when at least one prefix starts with `/<byte>`.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn contains(&self, byte: u8) -> bool {
        let Self { bits } = self;
        let lane: usize = usize::from(byte >> 6);
        let shift: u32 = u32::from(byte & 63);
        ((bits[lane] >> shift) & 1) != 0
    }
}

/// Inherent helpers for [`StatusMask512`].
impl StatusMask512 {
    /// Sets the bit corresponding to an HTTP status code in `100..=599`.
    ///
    /// # Arguments
    ///
    /// - `u16` - Validated HTTP status code (`100..=599`).
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn insert(&mut self, status_code: u16) {
        let Self { bits } = self;
        let offset: usize = usize::from(status_code - STATUS_MIN);
        let lane: usize = offset >> 6;
        let shift: u32 = (offset & 63) as u32;
        bits[lane] |= 1u64 << shift;
    }

    /// Checks in O(1) whether `status_code` is enabled in this 512-bit status bitmask.
    ///
    /// # Arguments
    ///
    /// - `usize` - Outgoing HTTP status code.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `status_code` is in `100..=599` and its bit is set.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn contains(&self, status_code: usize) -> bool {
        if !(usize::from(STATUS_MIN)..=usize::from(STATUS_MAX)).contains(&status_code) {
            return false;
        }
        let Self { bits } = self;
        let offset: usize = status_code - usize::from(STATUS_MIN);
        let lane: usize = offset >> 6;
        let shift: u32 = (offset & 63) as u32;
        ((bits[lane] >> shift) & 1) != 0
    }
}

/// Implements [`Default`] for [`ResponseDigestPolicy`].
impl Default for ResponseDigestPolicy {
    /// Builds the default SHA-256 `Repr-Digest` policy.
    ///
    /// # Returns
    ///
    /// - `Self` - Default policy instance.
    fn default() -> Self {
        Self {
            algorithm: ResponseDigestAlgorithm::Sha256,
            emit_repr_digest: true,
            emit_content_digest: false,
            honor_want_headers: true,
            negotiated_only: false,
            overwrite_existing: false,
            monitor_only: false,
            bypass: false,
            eligible_status_codes: DEFAULT_ELIGIBLE_STATUS_CODES.to_vec(),
            allowed_content_types: Vec::new(),
            excluded_content_types: Vec::new(),
            min_body_bytes: DEFAULT_MIN_BODY_BYTES,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
        }
    }
}

/// Implements [`Default`] for [`ResponseDigestConfig`].
impl Default for ResponseDigestConfig {
    /// Builds the default enabled [`ResponseDigestConfig`] matching [`ResponseDigestPreset::Sha256ReprDigest`].
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self::from_preset(ResponseDigestPreset::Sha256ReprDigest)
    }
}

/// Curated enterprise constructors and builders for [`ResponseDigestConfig`].
impl ResponseDigestConfig {
    /// Constructs a [`ResponseDigestConfig`] from one of the five curated [`ResponseDigestPreset`] profiles.
    ///
    /// # Arguments
    ///
    /// - `ResponseDigestPreset` - Preset profile to apply.
    ///
    /// # Returns
    ///
    /// - `Self` - Configured [`ResponseDigestConfig`].
    pub fn from_preset(preset: ResponseDigestPreset) -> Self {
        let mut policy: ResponseDigestPolicy = ResponseDigestPolicy::default();
        let enabled: bool = match preset {
            ResponseDigestPreset::Sha256ReprDigest => true,
            ResponseDigestPreset::DualContentAndRepr => {
                policy.set_emit_repr_digest(true);
                policy.set_emit_content_digest(true);
                true
            }
            ResponseDigestPreset::Sha512HighAssurance => {
                policy.set_algorithm(ResponseDigestAlgorithm::Sha512);
                policy.set_emit_repr_digest(true);
                policy.set_emit_content_digest(true);
                true
            }
            ResponseDigestPreset::NegotiatedOnly => {
                policy.set_emit_repr_digest(true);
                policy.set_emit_content_digest(true);
                policy.set_honor_want_headers(true);
                policy.set_negotiated_only(true);
                true
            }
            ResponseDigestPreset::Disabled => false,
        };
        Self {
            enabled,
            default_policy: policy,
            emit_rule_header: false,
            excluded_paths: Vec::new(),
            excluded_prefixes: Vec::new(),
            path_rules: Vec::new(),
        }
    }
}

/// Convenience constructors for [`ResponseDigestPathRule`].
impl ResponseDigestPathRule {
    /// Creates an exact-path override rule.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Diagnostic rule name.
    /// - `impl Into<String>` - Exact path starting with `/`.
    /// - `ResponseDigestPolicy` - Policy applied to matching requests.
    ///
    /// # Returns
    ///
    /// - `Self` - New exact-path rule.
    pub fn exact(
        name: impl Into<String>,
        pattern: impl Into<String>,
        policy: ResponseDigestPolicy,
    ) -> Self {
        Self {
            name: name.into(),
            pattern: pattern.into(),
            match_kind: ResponseDigestPathMatch::Exact,
            policy,
        }
    }

    /// Creates a segment-bounded prefix override rule.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Diagnostic rule name.
    /// - `impl Into<String>` - Segment-bounded prefix starting with `/`.
    /// - `ResponseDigestPolicy` - Policy applied to matching requests.
    ///
    /// # Returns
    ///
    /// - `Self` - New prefix rule.
    pub fn prefix(
        name: impl Into<String>,
        pattern: impl Into<String>,
        policy: ResponseDigestPolicy,
    ) -> Self {
        Self {
            name: name.into(),
            pattern: pattern.into(),
            match_kind: ResponseDigestPathMatch::Prefix,
            policy,
        }
    }
}

/// Implements [`Debug`] for [`ResponseDigestEngine`].
impl Debug for ResponseDigestEngine {
    /// Formats summary configuration metadata for [`ResponseDigestEngine`].
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting result.
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        let Self { inner } = self;
        let exact_count: usize = usize::from(inner.exact_root_rule.is_some())
            + inner.exact_rules_small.len()
            + inner.exact_rules.as_ref().map_or(0, HashMapXxHash3_64::len);
        formatter
            .debug_struct(DEBUG_ENGINE_NAME)
            .field(DEBUG_FIELD_ENABLED, &inner.enabled)
            .field(DEBUG_FIELD_EMIT_RULE_HEADER, &inner.emit_rule_header)
            .field(DEBUG_FIELD_EXACT_RULES, &exact_count)
            .field(DEBUG_FIELD_PREFIX_RULES, &inner.prefix_rules.len())
            .finish()
    }
}

/// Core compilation, negotiation, digest computation, and telemetry methods for [`ResponseDigestEngine`].
impl ResponseDigestEngine {
    /// Compiles and validates a [`ResponseDigestConfig`] into an immutable zero-allocation engine.
    ///
    /// # Arguments
    ///
    /// - `&ResponseDigestConfig` - Declarative plugin configuration.
    ///
    /// # Returns
    ///
    /// - `Result<Self, ResponseDigestError>` - Compiled engine or validation error.
    pub fn compile(config: &ResponseDigestConfig) -> Result<Self, ResponseDigestError> {
        let default_policy: CompiledDigestPolicy = compile_policy(config.get_default_policy())?;
        let mut excluded_root_exact: bool = false;
        let mut excluded_exact_mask: PrefixMask256 = PrefixMask256::default();
        let mut excluded_exact_len_mask: u64 = 0;
        let mut excluded_exact_vec: Vec<Box<str>> =
            Vec::with_capacity(config.get_excluded_paths().len());
        for raw in config.get_excluded_paths() {
            let norm: String = normalize_path_pattern(raw)?;
            if norm == ROOT_PATH {
                excluded_root_exact = true;
            } else {
                let nb: &[u8] = norm.as_bytes();
                excluded_exact_mask.insert(nb[1]);
                excluded_exact_len_mask |= length_mask_bit(nb.len());
                let boxed: Box<str> = norm.into_boxed_str();
                if !excluded_exact_vec.contains(&boxed) {
                    excluded_exact_vec.push(boxed);
                }
            }
        }
        let (excluded_exact_small, excluded_exact_set): ExactPathPartition =
            if excluded_exact_vec.len() <= EXACT_SMALL_LIMIT {
                (excluded_exact_vec.into_boxed_slice(), None)
            } else {
                let mut set: HashSetXxHash3_64<Box<str>> =
                    HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
                for item in excluded_exact_vec {
                    let _: bool = set.insert(item);
                }
                (Box::from([]), Some(set))
            };
        let mut excluded_prefixes_vec: Vec<Arc<str>> =
            Vec::with_capacity(config.get_excluded_prefixes().len());
        let mut excluded_prefix_mask: PrefixMask256 = PrefixMask256::default();
        let mut excluded_root_prefix: bool = false;
        for raw in config.get_excluded_prefixes() {
            let norm: String = normalize_path_pattern(raw)?;
            if norm == ROOT_PATH {
                excluded_root_prefix = true;
            } else {
                excluded_prefix_mask.insert(norm.as_bytes()[1]);
            }
            excluded_prefixes_vec.push(Arc::from(norm));
        }
        excluded_prefixes_vec.sort_by_key(|p: &Arc<str>| Reverse(p.len()));
        let has_exclusions: bool = excluded_root_exact
            || !excluded_exact_small.is_empty()
            || excluded_exact_set.is_some()
            || !excluded_prefixes_vec.is_empty();
        let mut exact_root_rule: Option<CompiledExactRule> = None;
        let mut exact_rule_mask: PrefixMask256 = PrefixMask256::default();
        let mut exact_rule_len_mask: u64 = 0;
        let mut exact_rules_map: HashMapXxHash3_64<Box<str>, CompiledExactRule> =
            HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
        let mut prefix_rules_vec: Vec<CompiledPrefixRule> = Vec::new();
        let mut rule_prefix_mask: PrefixMask256 = PrefixMask256::default();
        let mut has_root_prefix_rule: bool = false;
        for rule in config.get_path_rules() {
            let name: Arc<str> = validate_rule_name(rule.get_name())?;
            let pattern: String = normalize_path_pattern(rule.get_pattern())?;
            let compiled_policy: CompiledDigestPolicy = compile_policy(rule.get_policy())?;
            match rule.get_match_kind() {
                ResponseDigestPathMatch::Exact => {
                    if pattern == ROOT_PATH {
                        exact_root_rule = Some(CompiledExactRule {
                            name,
                            policy: compiled_policy,
                        });
                    } else {
                        let pb: &[u8] = pattern.as_bytes();
                        exact_rule_mask.insert(pb[1]);
                        exact_rule_len_mask |= length_mask_bit(pb.len());
                        let _: Option<CompiledExactRule> = exact_rules_map.insert(
                            pattern.into_boxed_str(),
                            CompiledExactRule {
                                name,
                                policy: compiled_policy,
                            },
                        );
                    }
                }
                ResponseDigestPathMatch::Prefix => {
                    if pattern == ROOT_PATH {
                        has_root_prefix_rule = true;
                    } else {
                        rule_prefix_mask.insert(pattern.as_bytes()[1]);
                    }
                    prefix_rules_vec.push(CompiledPrefixRule {
                        name,
                        prefix: pattern.into_boxed_str(),
                        policy: compiled_policy,
                    });
                }
            }
        }
        let (exact_rules_small, exact_rules): ExactRulePartition = if exact_rules_map.len()
            <= EXACT_SMALL_LIMIT
        {
            let small: Vec<(Box<str>, CompiledExactRule)> = exact_rules_map.into_iter().collect();
            (small.into_boxed_slice(), None)
        } else {
            (Box::from([]), Some(exact_rules_map))
        };
        prefix_rules_vec.sort_by_key(|rule: &CompiledPrefixRule| Reverse(rule.prefix.len()));
        let inner: ResponseDigestEngineInner = ResponseDigestEngineInner {
            enabled: config.get_enabled(),
            emit_rule_header: config.get_emit_rule_header(),
            default_policy,
            has_exclusions,
            excluded_root_exact,
            excluded_exact_mask,
            excluded_exact_len_mask,
            excluded_exact_small,
            excluded_exact_set,
            excluded_prefixes: excluded_prefixes_vec.into_boxed_slice(),
            excluded_prefix_mask,
            excluded_root_prefix,
            exact_root_rule,
            exact_rule_mask,
            exact_rule_len_mask,
            exact_rules_small,
            exact_rules,
            prefix_rules: prefix_rules_vec.into_boxed_slice(),
            rule_prefix_mask,
            has_root_prefix_rule,
            stripes: from_fn(|_: usize| ResponseDigestTelemetryStripe::default()),
        };
        Ok(Self {
            inner: Arc::new(inner),
        })
    }

    /// Checks whether a normalized request path matches any configured exclusion.
    ///
    /// # Arguments
    ///
    /// - `&str` - Normalized request path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the path is excluded.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    fn is_path_excluded(&self, path: &str) -> bool {
        let Self { inner } = self;
        if !inner.has_exclusions {
            return false;
        }
        let bytes: &[u8] = path.as_bytes();
        let len: usize = bytes.len();
        if len <= 1 {
            if inner.excluded_root_exact || inner.excluded_root_prefix {
                return true;
            }
            return false;
        }
        if (inner.excluded_exact_len_mask & length_mask_bit(len)) != 0
            && inner.excluded_exact_mask.contains(bytes[1])
        {
            if let Some(ref set) = inner.excluded_exact_set {
                if set.contains(path) {
                    return true;
                }
            } else {
                for candidate in inner.excluded_exact_small.iter() {
                    if candidate.as_ref() == path {
                        return true;
                    }
                }
            }
        }
        if inner.excluded_prefixes.is_empty() {
            return false;
        }
        if inner.excluded_root_prefix {
            return true;
        }
        if !inner.excluded_prefix_mask.contains(bytes[1]) {
            return false;
        }
        inner
            .excluded_prefixes
            .iter()
            .any(|prefix: &Arc<str>| path_matches_prefix(path, prefix.as_ref()))
    }

    /// Resolves the effective rule name and [`CompiledDigestPolicy`] for `path`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Normalized request path.
    ///
    /// # Returns
    ///
    /// - `ResolvedPolicy<'_>` - `(rule_name, policy, matched_custom_rule)`.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    fn resolve_policy(&self, path: &str) -> ResolvedPolicy<'_> {
        let Self { inner } = self;
        let bytes: &[u8] = path.as_bytes();
        let len: usize = bytes.len();
        if len <= 1 {
            if let Some(ref exact) = inner.exact_root_rule {
                return (exact.name.as_ref(), &exact.policy, true);
            }
        } else if (inner.exact_rule_len_mask & length_mask_bit(len)) != 0
            && inner.exact_rule_mask.contains(bytes[1])
        {
            if let Some(ref map) = inner.exact_rules {
                if let Some(exact) = map.get(path) {
                    return (exact.name.as_ref(), &exact.policy, true);
                }
            } else {
                for (pat, exact) in inner.exact_rules_small.iter() {
                    if pat.as_ref() == path {
                        return (exact.name.as_ref(), &exact.policy, true);
                    }
                }
            }
        }
        if !inner.prefix_rules.is_empty() {
            let can_match: bool = inner.has_root_prefix_rule
                || (len >= 2 && inner.rule_prefix_mask.contains(bytes[1]));
            if can_match {
                for rule in inner.prefix_rules.iter() {
                    if path_matches_prefix(path, rule.prefix.as_ref()) {
                        return (rule.name.as_ref(), &rule.policy, true);
                    }
                }
            }
        }
        (DEFAULT_RULE_LABEL, &inner.default_policy, false)
    }

    /// Executes the request phase: matches path rules, parses `Want-*` headers, and stashes [`ResponseDigestSummary`].
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always [`Status::Continue`].
    pub fn process_request(&self, ctx: &mut Context) -> Status {
        let Self { inner } = self;
        let stripe: &ResponseDigestTelemetryStripe = &inner.stripes[current_stripe_idx()];
        stripe.total_requests.fetch_add(1, Ordering::Relaxed);
        if !inner.enabled {
            stripe.requests_bypassed.fetch_add(1, Ordering::Relaxed);
            with_summary_slot_mut(ctx, |summary: &mut ResponseDigestSummary| {
                assign_str_reusing(&mut summary.rule_name, RULE_LABEL_BYPASSED);
                summary.want_repr = WantDigestPreference::default();
                summary.want_content = WantDigestPreference::default();
                summary.bypassed = true;
                summary.matched_rule = false;
                summary.monitor_only = false;
                summary.repr_digest_emitted = false;
                summary.content_digest_emitted = false;
                summary.repr_digest_value = None;
                summary.content_digest_value = None;
                summary.body_bytes = 0;
                summary.skip_reason = ResponseDigestSkipReason::Disabled;
            });
            return Status::Continue;
        }
        let path: &str = normalize_request_path(ctx.get_request().get_path().as_str());
        if self.is_path_excluded(path) {
            stripe.requests_bypassed.fetch_add(1, Ordering::Relaxed);
            with_summary_slot_mut(ctx, |summary: &mut ResponseDigestSummary| {
                assign_str_reusing(&mut summary.rule_name, RULE_LABEL_BYPASSED);
                summary.want_repr = WantDigestPreference::default();
                summary.want_content = WantDigestPreference::default();
                summary.bypassed = true;
                summary.matched_rule = false;
                summary.monitor_only = false;
                summary.repr_digest_emitted = false;
                summary.content_digest_emitted = false;
                summary.repr_digest_value = None;
                summary.content_digest_value = None;
                summary.body_bytes = 0;
                summary.skip_reason = ResponseDigestSkipReason::Bypassed;
            });
            return Status::Continue;
        }
        let (rule_name, policy, matched_rule): ResolvedPolicy<'_> = self.resolve_policy(path);
        if matched_rule {
            stripe.path_rule_matches.fetch_add(1, Ordering::Relaxed);
        }
        if policy.bypass {
            stripe.requests_bypassed.fetch_add(1, Ordering::Relaxed);
            with_summary_slot_mut(ctx, |summary: &mut ResponseDigestSummary| {
                assign_str_reusing(&mut summary.rule_name, rule_name);
                summary.want_repr = WantDigestPreference::default();
                summary.want_content = WantDigestPreference::default();
                summary.bypassed = true;
                summary.matched_rule = matched_rule;
                summary.monitor_only = false;
                summary.repr_digest_emitted = false;
                summary.content_digest_emitted = false;
                summary.repr_digest_value = None;
                summary.content_digest_value = None;
                summary.body_bytes = 0;
                summary.skip_reason = ResponseDigestSkipReason::Bypassed;
            });
            return Status::Continue;
        }
        let ((want_repr, want_content), saw_want): (ParsedWantPair, bool) =
            if policy.honor_want_headers {
                parse_request_want_headers(ctx.get_request().get_headers())
            } else {
                (
                    (
                        WantDigestPreference::default(),
                        WantDigestPreference::default(),
                    ),
                    false,
                )
            };
        if saw_want {
            stripe.want_headers_parsed.fetch_add(1, Ordering::Relaxed);
        }
        let monitor_only: bool = policy.monitor_only;
        with_summary_slot_mut(ctx, |summary: &mut ResponseDigestSummary| {
            assign_str_reusing(&mut summary.rule_name, rule_name);
            summary.want_repr = want_repr;
            summary.want_content = want_content;
            summary.bypassed = false;
            summary.matched_rule = matched_rule;
            summary.monitor_only = monitor_only;
            summary.repr_digest_emitted = false;
            summary.content_digest_emitted = false;
            summary.repr_digest_value = None;
            summary.content_digest_value = None;
            summary.body_bytes = 0;
            summary.skip_reason = ResponseDigestSkipReason::None;
        });
        Status::Continue
    }

    /// Executes the response phase: checks eligibility, hashes the response body on stack buffers, and stamps headers.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always [`Status::Continue`].
    pub fn process_response(&self, ctx: &mut Context) -> Status {
        let Self { inner } = self;
        let stripe: &ResponseDigestTelemetryStripe = &inner.stripes[current_stripe_idx()];
        stripe.responses_checked.fetch_add(1, Ordering::Relaxed);
        if !inner.enabled {
            stripe.responses_bypassed.fetch_add(1, Ordering::Relaxed);
            return Status::Continue;
        }
        let existing_meta: Option<(bool, WantDigestPreference, WantDigestPreference)> =
            find_summary_ref(ctx).map(|s: &ResponseDigestSummary| {
                (s.get_bypassed(), s.get_want_repr(), s.get_want_content())
            });
        if let Some((true, _, _)) = existing_meta {
            stripe.responses_bypassed.fetch_add(1, Ordering::Relaxed);
            if inner.emit_rule_header {
                set_response_header_case_insensitive(
                    ctx.get_mut_response().get_mut_headers(),
                    HEADER_X_RESPONSE_DIGEST_RULE,
                    RULE_LABEL_BYPASSED,
                    true,
                );
                stripe.rule_headers_written.fetch_add(1, Ordering::Relaxed);
            }
            return Status::Continue;
        }
        let path: &str = normalize_request_path(ctx.get_request().get_path().as_str());
        if existing_meta.is_none() && self.is_path_excluded(path) {
            stripe.responses_bypassed.fetch_add(1, Ordering::Relaxed);
            if inner.emit_rule_header {
                set_response_header_case_insensitive(
                    ctx.get_mut_response().get_mut_headers(),
                    HEADER_X_RESPONSE_DIGEST_RULE,
                    RULE_LABEL_BYPASSED,
                    true,
                );
                stripe.rule_headers_written.fetch_add(1, Ordering::Relaxed);
            }
            return Status::Continue;
        }
        let (rule_name, policy, matched_rule): ResolvedPolicy<'_> = self.resolve_policy(path);
        if policy.bypass {
            stripe.responses_bypassed.fetch_add(1, Ordering::Relaxed);
            if inner.emit_rule_header {
                set_response_header_case_insensitive(
                    ctx.get_mut_response().get_mut_headers(),
                    HEADER_X_RESPONSE_DIGEST_RULE,
                    RULE_LABEL_BYPASSED,
                    true,
                );
                stripe.rule_headers_written.fetch_add(1, Ordering::Relaxed);
            }
            return Status::Continue;
        }
        let (want_repr, want_content): ParsedWantPair = match existing_meta {
            Some((_, wr, wc)) => (wr, wc),
            None => {
                if policy.honor_want_headers {
                    parse_request_want_headers(ctx.get_request().get_headers()).0
                } else {
                    (
                        WantDigestPreference::default(),
                        WantDigestPreference::default(),
                    )
                }
            }
        };
        let status_code: usize = ctx.get_response().get_status_code();
        if !policy.status_mask.contains(status_code) {
            stripe
                .responses_skipped_status
                .fetch_add(1, Ordering::Relaxed);
            with_summary_slot_mut(ctx, |summary: &mut ResponseDigestSummary| {
                assign_str_reusing(&mut summary.rule_name, rule_name);
                summary.want_repr = want_repr;
                summary.want_content = want_content;
                summary.bypassed = false;
                summary.matched_rule = matched_rule;
                summary.monitor_only = policy.monitor_only;
                summary.repr_digest_emitted = false;
                summary.content_digest_emitted = false;
                summary.repr_digest_value = None;
                summary.content_digest_value = None;
                summary.body_bytes = 0;
                summary.skip_reason = ResponseDigestSkipReason::StatusNotEligible;
            });
            return Status::Continue;
        }
        let (ct_ok, has_existing_repr, has_existing_content, has_mixed_case_digest): (
            bool,
            bool,
            bool,
            bool,
        ) = {
            let (raw_ct, has_repr, has_content, has_mixed): ResponseHeaderScan<'_> =
                inspect_response_headers_single_pass(ctx.get_response().get_headers());
            (
                is_content_type_str_eligible(policy, raw_ct),
                has_repr,
                has_content,
                has_mixed,
            )
        };
        if !ct_ok {
            stripe
                .responses_skipped_content_type
                .fetch_add(1, Ordering::Relaxed);
            with_summary_slot_mut(ctx, |summary: &mut ResponseDigestSummary| {
                assign_str_reusing(&mut summary.rule_name, rule_name);
                summary.want_repr = want_repr;
                summary.want_content = want_content;
                summary.bypassed = false;
                summary.matched_rule = matched_rule;
                summary.monitor_only = policy.monitor_only;
                summary.repr_digest_emitted = false;
                summary.content_digest_emitted = false;
                summary.repr_digest_value = None;
                summary.content_digest_value = None;
                summary.body_bytes = 0;
                summary.skip_reason = ResponseDigestSkipReason::ContentTypeNotEligible;
            });
            return Status::Continue;
        }
        let body_len: usize = ctx.get_response().get_body().len();
        if body_len < policy.min_body_bytes {
            stripe
                .responses_skipped_body_bounds
                .fetch_add(1, Ordering::Relaxed);
            with_summary_slot_mut(ctx, |summary: &mut ResponseDigestSummary| {
                assign_str_reusing(&mut summary.rule_name, rule_name);
                summary.want_repr = want_repr;
                summary.want_content = want_content;
                summary.bypassed = false;
                summary.matched_rule = matched_rule;
                summary.monitor_only = policy.monitor_only;
                summary.repr_digest_emitted = false;
                summary.content_digest_emitted = false;
                summary.repr_digest_value = None;
                summary.content_digest_value = None;
                summary.body_bytes = body_len;
                summary.skip_reason = ResponseDigestSkipReason::BodyTooSmall;
            });
            return Status::Continue;
        }
        if body_len > policy.max_body_bytes {
            stripe
                .responses_skipped_body_bounds
                .fetch_add(1, Ordering::Relaxed);
            with_summary_slot_mut(ctx, |summary: &mut ResponseDigestSummary| {
                assign_str_reusing(&mut summary.rule_name, rule_name);
                summary.want_repr = want_repr;
                summary.want_content = want_content;
                summary.bypassed = false;
                summary.matched_rule = matched_rule;
                summary.monitor_only = policy.monitor_only;
                summary.repr_digest_emitted = false;
                summary.content_digest_emitted = false;
                summary.repr_digest_value = None;
                summary.content_digest_value = None;
                summary.body_bytes = body_len;
                summary.skip_reason = ResponseDigestSkipReason::BodyTooLarge;
            });
            return Status::Continue;
        }
        let repr_algs_raw: AlgDecision =
            resolve_algorithms(policy, want_repr, policy.emit_repr_digest);
        let content_algs_raw: AlgDecision =
            resolve_algorithms(policy, want_content, policy.emit_content_digest);
        if !repr_algs_raw.0 && !repr_algs_raw.1 && !content_algs_raw.0 && !content_algs_raw.1 {
            stripe
                .responses_skipped_unnegotiated
                .fetch_add(1, Ordering::Relaxed);
            with_summary_slot_mut(ctx, |summary: &mut ResponseDigestSummary| {
                assign_str_reusing(&mut summary.rule_name, rule_name);
                summary.want_repr = want_repr;
                summary.want_content = want_content;
                summary.bypassed = false;
                summary.matched_rule = matched_rule;
                summary.monitor_only = policy.monitor_only;
                summary.repr_digest_emitted = false;
                summary.content_digest_emitted = false;
                summary.repr_digest_value = None;
                summary.content_digest_value = None;
                summary.body_bytes = body_len;
                summary.skip_reason = ResponseDigestSkipReason::NoNegotiatedAlgorithm;
            });
            return Status::Continue;
        }
        let repr_algs: AlgDecision = if !policy.overwrite_existing && has_existing_repr {
            (false, false)
        } else {
            repr_algs_raw
        };
        let content_algs: AlgDecision = if !policy.overwrite_existing && has_existing_content {
            (false, false)
        } else {
            content_algs_raw
        };
        if !repr_algs.0 && !repr_algs.1 && !content_algs.0 && !content_algs.1 {
            stripe
                .responses_skipped_existing
                .fetch_add(1, Ordering::Relaxed);
            with_summary_slot_mut(ctx, |summary: &mut ResponseDigestSummary| {
                assign_str_reusing(&mut summary.rule_name, rule_name);
                summary.want_repr = want_repr;
                summary.want_content = want_content;
                summary.bypassed = false;
                summary.matched_rule = matched_rule;
                summary.monitor_only = policy.monitor_only;
                summary.repr_digest_emitted = false;
                summary.content_digest_emitted = false;
                summary.repr_digest_value = None;
                summary.content_digest_value = None;
                summary.body_bytes = body_len;
                summary.skip_reason = ResponseDigestSkipReason::ExistingHeaderPreserved;
            });
            return Status::Continue;
        }
        let need_sha256: bool = repr_algs.0 || content_algs.0;
        let need_sha512: bool = repr_algs.1 || content_algs.1;
        let mut sha256_stack: Sha256B64Stack = [MaybeUninit::uninit(); SHA256_B64_LEN];
        let mut sha512_stack: Sha512B64Stack = [MaybeUninit::uninit(); SHA512_B64_LEN];
        let sha256_b64: Option<&[u8]> = if need_sha256 {
            stripe.sha256_computed.fetch_add(1, Ordering::Relaxed);
            Some(compute_sha256_b64_into(
                ctx.get_response().get_body().as_slice(),
                &mut sha256_stack,
            ))
        } else {
            None
        };
        let sha512_b64: Option<&[u8]> = if need_sha512 {
            stripe.sha512_computed.fetch_add(1, Ordering::Relaxed);
            Some(compute_sha512_b64_into(
                ctx.get_response().get_body().as_slice(),
                &mut sha512_stack,
            ))
        } else {
            None
        };
        let mut repr_buf: DigestHeaderStack = [MaybeUninit::uninit(); DIGEST_HEADER_STACK_CAP];
        let repr_val: Option<&str> = if repr_algs.0 || repr_algs.1 {
            Some(format_digest_header_into(
                if repr_algs.0 { sha256_b64 } else { None },
                if repr_algs.1 { sha512_b64 } else { None },
                &mut repr_buf,
            ))
        } else {
            None
        };
        let mut content_buf: DigestHeaderStack = [MaybeUninit::uninit(); DIGEST_HEADER_STACK_CAP];
        let content_val: Option<&str> = if content_algs == repr_algs {
            repr_val
        } else if content_algs.0 || content_algs.1 {
            Some(format_digest_header_into(
                if content_algs.0 { sha256_b64 } else { None },
                if content_algs.1 { sha512_b64 } else { None },
                &mut content_buf,
            ))
        } else {
            None
        };
        if policy.monitor_only {
            stripe
                .responses_monitor_only
                .fetch_add(1, Ordering::Relaxed);
            if inner.emit_rule_header {
                set_response_header_case_insensitive(
                    ctx.get_mut_response().get_mut_headers(),
                    HEADER_X_RESPONSE_DIGEST_RULE,
                    RULE_LABEL_MONITOR_ONLY,
                    true,
                );
                stripe.rule_headers_written.fetch_add(1, Ordering::Relaxed);
            }
            with_summary_slot_mut(ctx, |summary: &mut ResponseDigestSummary| {
                assign_str_reusing(&mut summary.rule_name, rule_name);
                summary.want_repr = want_repr;
                summary.want_content = want_content;
                summary.bypassed = false;
                summary.matched_rule = matched_rule;
                summary.monitor_only = true;
                summary.repr_digest_emitted = false;
                summary.content_digest_emitted = false;
                assign_opt_str_reusing(&mut summary.repr_digest_value, repr_val);
                assign_opt_str_reusing(&mut summary.content_digest_value, content_val);
                summary.body_bytes = body_len;
                summary.skip_reason = ResponseDigestSkipReason::MonitorOnly;
            });
            return Status::Continue;
        }
        let resp_headers: &mut ResponseHeaders = ctx.get_mut_response().get_mut_headers();
        let repr_emitted: bool = if let Some(val) = repr_val {
            set_response_header_case_insensitive(
                resp_headers,
                HEADER_REPR_DIGEST,
                val,
                has_mixed_case_digest,
            );
            stripe.repr_digests_emitted.fetch_add(1, Ordering::Relaxed);
            true
        } else {
            false
        };
        let content_emitted: bool = if let Some(val) = content_val {
            set_response_header_case_insensitive(
                resp_headers,
                HEADER_CONTENT_DIGEST,
                val,
                has_mixed_case_digest,
            );
            stripe
                .content_digests_emitted
                .fetch_add(1, Ordering::Relaxed);
            true
        } else {
            false
        };
        if inner.emit_rule_header {
            set_response_header_case_insensitive(
                resp_headers,
                HEADER_X_RESPONSE_DIGEST_RULE,
                rule_name,
                true,
            );
            stripe.rule_headers_written.fetch_add(1, Ordering::Relaxed);
        }
        with_summary_slot_mut(ctx, |summary: &mut ResponseDigestSummary| {
            assign_str_reusing(&mut summary.rule_name, rule_name);
            summary.want_repr = want_repr;
            summary.want_content = want_content;
            summary.bypassed = false;
            summary.matched_rule = matched_rule;
            summary.monitor_only = false;
            summary.repr_digest_emitted = repr_emitted;
            summary.content_digest_emitted = content_emitted;
            assign_opt_str_reusing(&mut summary.repr_digest_value, repr_val);
            assign_opt_str_reusing(&mut summary.content_digest_value, content_val);
            summary.body_bytes = body_len;
            summary.skip_reason = ResponseDigestSkipReason::None;
        });
        Status::Continue
    }

    /// Aggregates all 32 cache-line-aligned atomic telemetry stripes into a point-in-time snapshot.
    ///
    /// # Returns
    ///
    /// - `ResponseDigestMetricsSnapshot` - Aggregated telemetry counters.
    pub fn metrics(&self) -> ResponseDigestMetricsSnapshot {
        let Self { inner } = self;
        let mut snap: ResponseDigestMetricsSnapshot = ResponseDigestMetricsSnapshot::default();
        for stripe in inner.stripes.iter() {
            snap.total_requests += stripe.total_requests.load(Ordering::Relaxed);
            snap.requests_bypassed += stripe.requests_bypassed.load(Ordering::Relaxed);
            snap.path_rule_matches += stripe.path_rule_matches.load(Ordering::Relaxed);
            snap.want_headers_parsed += stripe.want_headers_parsed.load(Ordering::Relaxed);
            snap.responses_checked += stripe.responses_checked.load(Ordering::Relaxed);
            snap.responses_bypassed += stripe.responses_bypassed.load(Ordering::Relaxed);
            snap.responses_skipped_status +=
                stripe.responses_skipped_status.load(Ordering::Relaxed);
            snap.responses_skipped_content_type += stripe
                .responses_skipped_content_type
                .load(Ordering::Relaxed);
            snap.responses_skipped_body_bounds +=
                stripe.responses_skipped_body_bounds.load(Ordering::Relaxed);
            snap.responses_skipped_existing +=
                stripe.responses_skipped_existing.load(Ordering::Relaxed);
            snap.responses_skipped_unnegotiated += stripe
                .responses_skipped_unnegotiated
                .load(Ordering::Relaxed);
            snap.responses_monitor_only += stripe.responses_monitor_only.load(Ordering::Relaxed);
            snap.repr_digests_emitted += stripe.repr_digests_emitted.load(Ordering::Relaxed);
            snap.content_digests_emitted += stripe.content_digests_emitted.load(Ordering::Relaxed);
            snap.sha256_computed += stripe.sha256_computed.load(Ordering::Relaxed);
            snap.sha512_computed += stripe.sha512_computed.load(Ordering::Relaxed);
            snap.rule_headers_written += stripe.rule_headers_written.load(Ordering::Relaxed);
        }
        snap
    }
}

/// Process-wide lifecycle controller and per-request [`Context`] helper namespace.
impl ResponseDigestPlugin {
    /// Compiles `config` and installs it as the process-wide singleton engine.
    ///
    /// # Arguments
    ///
    /// - `ResponseDigestConfig` - Declarative plugin configuration.
    ///
    /// # Returns
    ///
    /// - `Result<ResponseDigestEngine, ResponseDigestError>` - Installed engine handle, or validation/already-initialized error.
    pub fn init(config: ResponseDigestConfig) -> Result<ResponseDigestEngine, ResponseDigestError> {
        let engine: ResponseDigestEngine = ResponseDigestEngine::compile(&config)?;
        GLOBAL_ENGINE
            .set(engine.clone())
            .map_err(|_: ResponseDigestEngine| ResponseDigestError::AlreadyInitialized)?;
        Ok(engine)
    }

    /// Returns a clone of the installed process-wide engine, if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<ResponseDigestEngine>` - Installed engine handle, or `None`.
    pub fn engine() -> Option<ResponseDigestEngine> {
        GLOBAL_ENGINE.get().cloned()
    }

    /// Reads the [`ResponseDigestSummary`] stashed on `ctx`, if present.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<ResponseDigestSummary>` - Cloned summary if available.
    pub fn summary(ctx: &Context) -> Option<ResponseDigestSummary> {
        read_summary_attr(ctx)
    }

    /// Marks the active request bypassed so the response phase leaves its headers untouched.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    pub fn bypass_request(ctx: &mut Context) {
        let mut summary: ResponseDigestSummary = read_summary_attr(ctx).unwrap_or_default();
        summary.set_rule_name(RULE_LABEL_BYPASSED.to_owned());
        summary.set_bypassed(true);
        summary.set_skip_reason(ResponseDigestSkipReason::Bypassed);
        set_summary_attr_reusing_slot(ctx, summary);
    }

    /// Computes a standalone RFC 9530 `sha-256=:<base64>:` structured-field member for `body`.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Representation or content bytes.
    ///
    /// # Returns
    ///
    /// - `String` - Formatted `sha-256=:<base64>:` header value.
    pub fn compute_sha256_field(body: &[u8]) -> String {
        let mut b64_stack: Sha256B64Stack = [const { MaybeUninit::uninit() }; SHA256_B64_LEN];
        let b64: &[u8] = compute_sha256_b64_into(body, &mut b64_stack);
        let mut header_stack: DigestHeaderStack =
            [const { MaybeUninit::uninit() }; DIGEST_HEADER_STACK_CAP];
        format_digest_header_into(Some(b64), None, &mut header_stack).to_owned()
    }

    /// Computes a standalone RFC 9530 `sha-512=:<base64>:` structured-field member for `body`.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Representation or content bytes.
    ///
    /// # Returns
    ///
    /// - `String` - Formatted `sha-512=:<base64>:` header value.
    pub fn compute_sha512_field(body: &[u8]) -> String {
        let mut b64_stack: Sha512B64Stack = [const { MaybeUninit::uninit() }; SHA512_B64_LEN];
        let b64: &[u8] = compute_sha512_b64_into(body, &mut b64_stack);
        let mut header_stack: DigestHeaderStack =
            [const { MaybeUninit::uninit() }; DIGEST_HEADER_STACK_CAP];
        format_digest_header_into(None, Some(b64), &mut header_stack).to_owned()
    }
}

/// Implements [`ServerHook`] for [`ResponseDigestRequestHook`] at priority `-152`.
impl ServerHook for ResponseDigestRequestHook {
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
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = GLOBAL_ENGINE.get() else {
            return Some(Status::Continue);
        };
        Some(engine.process_request(ctx))
    }

    /// Runs the request phase when invoked through the async [`ServerHook`] trait.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always [`Status::Continue`].
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        Self::try_handle_sync(stream, ctx).unwrap_or(Status::Continue)
    }
}

/// Implements [`ServerHook`] for [`ResponseDigestResponseHook`] at priority `-14`.
impl ServerHook for ResponseDigestResponseHook {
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

    /// Zero-future synchronous response fast path.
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
        Some(engine.process_response(ctx))
    }

    /// Runs the response phase when invoked through the async [`ServerHook`] trait.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always [`Status::Continue`].
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        Self::try_handle_sync(stream, ctx).unwrap_or(Status::Continue)
    }
}
