use super::*;

/// Human-readable error formatting for [`CrossOriginIsolationError`].
impl Display for CrossOriginIsolationError {
    /// Formats `self` as a concise English diagnostic message.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting result.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPath(path) => write!(f, "{ERR_INVALID_PATH}{path}"),
            Self::InvalidReportToEndpoint(ep) => write!(f, "{ERR_INVALID_REPORT_TO}{ep}"),
            Self::DuplicateRule(pattern) => write!(f, "{ERR_DUPLICATE_RULE}{pattern}"),
            Self::AlreadyInitialized => f.write_str(ERR_ALREADY_INITIALIZED),
        }
    }
}

/// Standard error trait marker for [`CrossOriginIsolationError`].
impl Error for CrossOriginIsolationError {}

/// Static wire-token helpers for [`CoopPolicy`].
impl CoopPolicy {
    /// Returns the canonical W3C `Cross-Origin-Opener-Policy` wire directive string.
    ///
    /// # Returns
    ///
    /// - `&'static str` - Canonical lowercase directive token.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnsafeNone => COOP_UNSAFE_NONE,
            Self::SameOriginAllowPopups => COOP_SAME_ORIGIN_ALLOW_POPUPS,
            Self::SameOrigin => COOP_SAME_ORIGIN,
            Self::NoopenerAllowPopups => COOP_NOOPENER_ALLOW_POPUPS,
        }
    }
}

/// Static wire-token helpers for [`CoepPolicy`].
impl CoepPolicy {
    /// Returns the canonical W3C `Cross-Origin-Embedder-Policy` wire directive string.
    ///
    /// # Returns
    ///
    /// - `&'static str` - Canonical lowercase directive token.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnsafeNone => COEP_UNSAFE_NONE,
            Self::RequireCorp => COEP_REQUIRE_CORP,
            Self::Credentialless => COEP_CREDENTIALLESS,
        }
    }
}

/// Static wire-token helpers for [`CorpPolicy`].
impl CorpPolicy {
    /// Returns the canonical Fetch `Cross-Origin-Resource-Policy` wire directive string.
    ///
    /// # Returns
    ///
    /// - `&'static str` - Canonical lowercase directive token.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SameSite => CORP_SAME_SITE,
            Self::SameOrigin => CORP_SAME_ORIGIN,
            Self::CrossOrigin => CORP_CROSS_ORIGIN,
        }
    }
}

/// Constructors and fluent builders for [`CrossOriginIsolationPolicy`].
impl CrossOriginIsolationPolicy {
    /// Builds a [`CrossOriginIsolationPolicy`] from a built-in [`CrossOriginIsolationPreset`].
    ///
    /// # Arguments
    ///
    /// - `CrossOriginIsolationPreset` - Deployment preset.
    ///
    /// # Returns
    ///
    /// - `Self` - Pre-populated policy ready for optional customization.
    pub fn from_preset(preset: CrossOriginIsolationPreset) -> Self {
        match preset {
            CrossOriginIsolationPreset::StrictSabIsolation => Self {
                coop: Some(CoopPolicy::SameOrigin),
                coep: Some(CoepPolicy::RequireCorp),
                corp: Some(CorpPolicy::SameOrigin),
                origin_agent_cluster: true,
                coop_report_only: None,
                coep_report_only: None,
                report_to: None,
                only_on_html: false,
            },
            CrossOriginIsolationPreset::CredentiallessIsolation => Self {
                coop: Some(CoopPolicy::SameOrigin),
                coep: Some(CoepPolicy::Credentialless),
                corp: Some(CorpPolicy::SameOrigin),
                origin_agent_cluster: true,
                coop_report_only: None,
                coep_report_only: None,
                report_to: None,
                only_on_html: false,
            },
            CrossOriginIsolationPreset::ReportOnlyAudit => Self {
                coop: None,
                coep: None,
                corp: None,
                origin_agent_cluster: false,
                coop_report_only: Some(CoopPolicy::SameOrigin),
                coep_report_only: Some(CoepPolicy::RequireCorp),
                report_to: None,
                only_on_html: false,
            },
            CrossOriginIsolationPreset::Disabled => Self::default(),
        }
    }

    /// Sets the enforced `Cross-Origin-Opener-Policy` directive.
    ///
    /// # Arguments
    ///
    /// - `CoopPolicy` - COOP directive.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_coop(mut self, coop: CoopPolicy) -> Self {
        self.set_coop(Some(coop));
        self
    }

    /// Clears the enforced `Cross-Origin-Opener-Policy` directive.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn without_coop(mut self) -> Self {
        self.set_coop(None);
        self
    }

    /// Sets the enforced `Cross-Origin-Embedder-Policy` directive.
    ///
    /// # Arguments
    ///
    /// - `CoepPolicy` - COEP directive.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_coep(mut self, coep: CoepPolicy) -> Self {
        self.set_coep(Some(coep));
        self
    }

    /// Clears the enforced `Cross-Origin-Embedder-Policy` directive.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn without_coep(mut self) -> Self {
        self.set_coep(None);
        self
    }

    /// Sets the `Cross-Origin-Resource-Policy` directive.
    ///
    /// # Arguments
    ///
    /// - `CorpPolicy` - CORP directive.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_corp(mut self, corp: CorpPolicy) -> Self {
        self.set_corp(Some(corp));
        self
    }

    /// Clears the `Cross-Origin-Resource-Policy` directive.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn without_corp(mut self) -> Self {
        self.set_corp(None);
        self
    }

    /// Configures whether `Origin-Agent-Cluster: ?1` is emitted.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to emit `Origin-Agent-Cluster: ?1`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_origin_agent_cluster(mut self, enabled: bool) -> Self {
        self.set_origin_agent_cluster(enabled);
        self
    }

    /// Sets the `Cross-Origin-Opener-Policy-Report-Only` audit directive.
    ///
    /// # Arguments
    ///
    /// - `CoopPolicy` - COOP-Report-Only directive.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_coop_report_only(mut self, coop: CoopPolicy) -> Self {
        self.set_coop_report_only(Some(coop));
        self
    }

    /// Sets the `Cross-Origin-Embedder-Policy-Report-Only` audit directive.
    ///
    /// # Arguments
    ///
    /// - `CoepPolicy` - COEP-Report-Only directive.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_coep_report_only(mut self, coep: CoepPolicy) -> Self {
        self.set_coep_report_only(Some(coep));
        self
    }

    /// Sets the Reporting API `report-to="<endpoint>"` group token appended to COOP/COEP headers.
    ///
    /// # Arguments
    ///
    /// - `S` - RFC 7230 endpoint token string.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_report_to<S>(mut self, endpoint: S) -> Self
    where
        S: Into<String>,
    {
        self.set_report_to(Some(endpoint.into()));
        self
    }

    /// Configures whether document-scoped headers (COOP, COEP, Report-Only, `Origin-Agent-Cluster`) apply only to HTML responses.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to gate document headers on `text/html` / `application/xhtml+xml`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_only_on_html(mut self, only_on_html: bool) -> Self {
        self.set_only_on_html(only_on_html);
        self
    }
}

/// Constructors for path-scoped [`CrossOriginIsolationRule`] overrides.
impl CrossOriginIsolationRule {
    /// Creates an exact-path override rule (`O(1)` lookup).
    ///
    /// # Arguments
    ///
    /// - `P` - Exact path starting with `/`.
    /// - `CrossOriginIsolationPolicy` - Policy applied to matching requests.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed exact-path rule.
    pub fn exact<P>(pattern: P, policy: CrossOriginIsolationPolicy) -> Self
    where
        P: Into<String>,
    {
        Self {
            pattern: pattern.into(),
            match_kind: CrossOriginIsolationPathMatch::Exact,
            policy,
        }
    }

    /// Creates a segment-bounded prefix override rule (longest-prefix priority).
    ///
    /// # Arguments
    ///
    /// - `P` - Path prefix starting with `/`.
    /// - `CrossOriginIsolationPolicy` - Policy applied to matching requests.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed prefix rule.
    pub fn prefix<P>(pattern: P, policy: CrossOriginIsolationPolicy) -> Self
    where
        P: Into<String>,
    {
        Self {
            pattern: pattern.into(),
            match_kind: CrossOriginIsolationPathMatch::Prefix,
            policy,
        }
    }
}

/// Default configuration using [`CrossOriginIsolationPreset::StrictSabIsolation`].
impl Default for CrossOriginIsolationConfig {
    /// Creates a default [`CrossOriginIsolationConfig`] with [`CrossOriginIsolationPreset::StrictSabIsolation`].
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self {
            default_policy: CrossOriginIsolationPolicy::from_preset(
                CrossOriginIsolationPreset::StrictSabIsolation,
            ),
            rules: Vec::new(),
            skip_if_present: false,
        }
    }
}

/// Constructors and fluent builders for [`CrossOriginIsolationConfig`].
impl CrossOriginIsolationConfig {
    /// Creates a configuration whose default policy is initialized from `preset`.
    ///
    /// # Arguments
    ///
    /// - `CrossOriginIsolationPreset` - Built-in isolation preset.
    ///
    /// # Returns
    ///
    /// - `Self` - Configuration initialized from `preset`.
    pub fn from_preset(preset: CrossOriginIsolationPreset) -> Self {
        Self {
            default_policy: CrossOriginIsolationPolicy::from_preset(preset),
            rules: Vec::new(),
            skip_if_present: false,
        }
    }

    /// Replaces the default fallback [`CrossOriginIsolationPolicy`].
    ///
    /// # Arguments
    ///
    /// - `CrossOriginIsolationPolicy` - Default policy for unmatched paths.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_default_policy(mut self, policy: CrossOriginIsolationPolicy) -> Self {
        self.set_default_policy(policy);
        self
    }

    /// Appends a path override [`CrossOriginIsolationRule`].
    ///
    /// # Arguments
    ///
    /// - `CrossOriginIsolationRule` - Exact or prefix override rule.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_rule(mut self, rule: CrossOriginIsolationRule) -> Self {
        self.get_mut_rules().push(rule);
        self
    }

    /// Appends an exact-path override rule.
    ///
    /// # Arguments
    ///
    /// - `P` - Exact request path starting with `/`.
    /// - `CrossOriginIsolationPolicy` - Override policy.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_exact_rule<P>(self, pattern: P, policy: CrossOriginIsolationPolicy) -> Self
    where
        P: Into<String>,
    {
        self.with_rule(CrossOriginIsolationRule::exact(pattern, policy))
    }

    /// Appends a segment-bounded prefix override rule.
    ///
    /// # Arguments
    ///
    /// - `P` - Prefix path starting with `/`.
    /// - `CrossOriginIsolationPolicy` - Override policy.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_prefix_rule<P>(self, pattern: P, policy: CrossOriginIsolationPolicy) -> Self
    where
        P: Into<String>,
    {
        self.with_rule(CrossOriginIsolationRule::prefix(pattern, policy))
    }

    /// Configures whether existing isolation headers on the response skip overwriting.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to preserve headers already set by routes or earlier middleware.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_skip_if_present(mut self, skip: bool) -> Self {
        self.set_skip_if_present(skip);
        self
    }
}

/// Core compilation, matching, response injection, and telemetry methods for [`CrossOriginIsolationEngine`].
impl CrossOriginIsolationEngine {
    /// Validates and compiles a [`CrossOriginIsolationConfig`] into an immutable zero-allocation hot-path engine.
    ///
    /// # Arguments
    ///
    /// - `CrossOriginIsolationConfig` - Declarative configuration.
    ///
    /// # Returns
    ///
    /// - `CrossOriginIsolationResult<Self>` - Compiled engine or validation error.
    pub fn compile(config: CrossOriginIsolationConfig) -> CrossOriginIsolationResult<Self> {
        let mut policies: Vec<CompiledPolicy> = Vec::with_capacity(config.get_rules().len() + 1);
        policies.push(compile_policy(config.get_default_policy(), 0, false)?);
        let mut exact_map: HashMapXxHash3_64<Box<str>, usize> =
            HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
        let mut exact_root_idx: Option<usize> = None;
        let mut exact_mask: [u64; 4] = [0u64; 4];
        let mut exact_len_mask: u64 = 0;
        let mut exact_has_long: bool = false;
        let mut prefix_seen: HashMapXxHash3_64<Box<str>, ()> =
            HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
        let mut prefix_rules: Vec<CompiledPrefixRule> = Vec::new();
        for rule in config.get_rules() {
            let norm_path: Box<str> = normalize_rule_path(rule.get_pattern())?;
            let policy_idx: usize = policies.len();
            let compiled: CompiledPolicy = compile_policy(rule.get_policy(), policy_idx, true)?;
            match rule.get_match_kind() {
                CrossOriginIsolationPathMatch::Exact => {
                    if exact_map.contains_key(norm_path.as_ref()) {
                        return Err(CrossOriginIsolationError::DuplicateRule(
                            norm_path.into_string(),
                        ));
                    }
                    let nb: &[u8] = norm_path.as_bytes();
                    if nb.len() <= 1 {
                        exact_root_idx = Some(policy_idx);
                    } else {
                        bitset256_set(&mut exact_mask, nb[1]);
                        if nb.len() < 64 {
                            exact_len_mask |= 1u64 << nb.len();
                        } else {
                            exact_has_long = true;
                        }
                    }
                    let _: Option<usize> = exact_map.insert(norm_path, policy_idx);
                }
                CrossOriginIsolationPathMatch::Prefix => {
                    if prefix_seen.contains_key(norm_path.as_ref()) {
                        return Err(CrossOriginIsolationError::DuplicateRule(
                            norm_path.into_string(),
                        ));
                    }
                    let _: Option<()> = prefix_seen.insert(norm_path.clone(), ());
                    prefix_rules.push(CompiledPrefixRule {
                        prefix: norm_path,
                        policy_idx,
                    });
                }
            }
            policies.push(compiled);
        }
        prefix_rules.sort_by(|a: &CompiledPrefixRule, b: &CompiledPrefixRule| {
            b.prefix.len().cmp(&a.prefix.len())
        });
        let mut prefix_has_root: bool = false;
        let mut prefix_mask: [u64; 4] = [0u64; 4];
        let mut prefix_min_len: usize = usize::MAX;
        for rule in &prefix_rules {
            let rb: &[u8] = rule.prefix.as_bytes();
            if rb.len() <= 1 {
                prefix_has_root = true;
            } else {
                bitset256_set(&mut prefix_mask, rb[1]);
                if rb.len() < prefix_min_len {
                    prefix_min_len = rb.len();
                }
            }
        }
        let has_exact: bool = !exact_map.is_empty();
        let has_prefixes: bool = !prefix_rules.is_empty();
        let telemetry: Box<[CrossOriginIsolationTelemetryStripe; TELEMETRY_STRIPES]> =
            Box::new(from_fn(|_: usize| {
                CrossOriginIsolationTelemetryStripe::default()
            }));
        Ok(Self {
            inner: Arc::new(CrossOriginIsolationEngineInner {
                policies: policies.into_boxed_slice(),
                exact_map,
                exact_root_idx,
                exact_mask,
                exact_len_mask,
                exact_has_long,
                prefix_rules: prefix_rules.into_boxed_slice(),
                prefix_has_root,
                prefix_mask,
                prefix_min_len,
                has_exact,
                has_prefixes,
                skip_if_present: config.get_skip_if_present(),
                telemetry,
            }),
        })
    }

    /// Validates whether `endpoint` is a safe RFC 7230 `report-to` Reporting API token.
    ///
    /// # Arguments
    ///
    /// - `&str` - Candidate endpoint group name.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `endpoint` is valid.
    pub fn validate_report_to_endpoint(endpoint: &str) -> bool {
        is_valid_report_to_endpoint(endpoint)
    }

    /// Resolves the active policy index for `raw_path` (`0` = default, `1..` = override).
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming HTTP request path.
    ///
    /// # Returns
    ///
    /// - `usize` - Matching policy index in `self.inner.policies`.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn match_policy_idx(&self, raw_path: &str) -> usize {
        let Self { inner } = self;
        if !inner.has_exact && !inner.has_prefixes {
            return 0;
        }
        let path: &str = normalize_request_path(raw_path);
        let bytes: &[u8] = path.as_bytes();
        if inner.has_exact {
            if bytes.len() <= 1 {
                if let Some(idx) = inner.exact_root_idx {
                    return idx;
                }
            } else if bitset256_contains(&inner.exact_mask, bytes[1]) {
                let len_ok: bool = if bytes.len() < 64 {
                    ((inner.exact_len_mask >> bytes.len()) & 1) != 0
                } else {
                    inner.exact_has_long
                };
                if len_ok && let Some(&idx) = inner.exact_map.get(path) {
                    return idx;
                }
            }
        }
        if inner.has_prefixes {
            let may_match: bool = if inner.prefix_has_root {
                true
            } else {
                bytes.len() >= inner.prefix_min_len
                    && bitset256_contains(&inner.prefix_mask, bytes[1])
            };
            if may_match {
                for rule in inner.prefix_rules.iter() {
                    if matches_segment_prefix(path, rule.prefix.as_ref()) {
                        return rule.policy_idx;
                    }
                }
            }
        }
        0
    }

    /// Materializes a [`CrossOriginIsolationDecision`] descriptor from compiled policy slot `idx`.
    ///
    /// # Arguments
    ///
    /// - `usize` - Policy index inside `self.inner.policies`.
    ///
    /// # Returns
    ///
    /// - `CrossOriginIsolationDecision` - Materialized policy decision.
    pub(crate) fn build_decision(&self, idx: usize) -> CrossOriginIsolationDecision {
        let Self { inner } = self;
        let compiled: &CompiledPolicy = &inner.policies[idx];
        CrossOriginIsolationDecision {
            coop_header: compiled.coop_header.as_deref().map(str::to_owned),
            coep_header: compiled.coep_header.as_deref().map(str::to_owned),
            corp_header: compiled.corp_header.as_deref().map(str::to_owned),
            coop_report_only_header: compiled
                .coop_report_only_header
                .as_deref()
                .map(str::to_owned),
            coep_report_only_header: compiled
                .coep_report_only_header
                .as_deref()
                .map(str::to_owned),
            origin_agent_cluster: compiled.origin_agent_cluster,
            is_cross_origin_isolated: compiled.is_cross_origin_isolated,
            matched_override: idx != 0,
        }
    }

    /// Resolves the [`CrossOriginIsolationDecision`] applicable to `path` without touching a [`Context`].
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming HTTP request path.
    ///
    /// # Returns
    ///
    /// - `CrossOriginIsolationDecision` - Resolved policy decision for `path`.
    pub fn resolve_path(&self, path: &str) -> CrossOriginIsolationDecision {
        let idx: usize = self.match_policy_idx(path);
        self.build_decision(idx)
    }

    /// Synchronously evaluates the incoming request in `ctx`, stashing the zero-alloc policy slot for the response phase.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the matched policy enables `self.crossOriginIsolated` (`SharedArrayBuffer`).
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub fn evaluate_request(&self, ctx: &mut Context) -> bool {
        let Self { inner } = self;
        let stripe: &CrossOriginIsolationTelemetryStripe = &inner.telemetry[current_stripe_idx()];
        stripe.requests_evaluated.fetch_add(1, Ordering::Relaxed);
        let idx: usize = self.match_policy_idx(ctx.get_request().get_path());
        let compiled: &CompiledPolicy = &inner.policies[idx];
        set_context_attr_reusing_slot(ctx, ATTR_MAP_KEY_DECISION, &compiled.slot_attr);
        compiled.is_cross_origin_isolated
    }

    /// Records telemetry for a full-header policy emission using the coalesced default-policy fast path.
    ///
    /// # Arguments
    ///
    /// - `&CrossOriginIsolationTelemetryStripe` - Calling thread's telemetry stripe.
    /// - `&CompiledPolicy` - Matched compiled policy.
    /// - `usize` - Policy index (`0` = default policy).
    #[inline(always)]
    fn record_full_policy_telemetry(
        stripe: &CrossOriginIsolationTelemetryStripe,
        compiled: &CompiledPolicy,
        policy_idx: usize,
    ) {
        if policy_idx == 0 {
            stripe.default_full_hits.fetch_add(1, Ordering::Relaxed);
            return;
        }
        stripe.responses_processed.fetch_add(1, Ordering::Relaxed);
        if compiled.corp_header.is_some() {
            stripe.corp_injected.fetch_add(1, Ordering::Relaxed);
        }
        if compiled.coop_header.is_some() {
            stripe.coop_injected.fetch_add(1, Ordering::Relaxed);
        }
        if compiled.coep_header.is_some() {
            stripe.coep_injected.fetch_add(1, Ordering::Relaxed);
        }
        if compiled.origin_agent_cluster {
            stripe.oac_injected.fetch_add(1, Ordering::Relaxed);
        }
        if compiled.report_only_count > 0 {
            stripe
                .report_only_injected
                .fetch_add(compiled.report_only_count, Ordering::Relaxed);
        }
    }

    /// Synchronously injects pre-formatted Cross-Origin Isolation headers onto the response in `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request/response context.
    ///
    /// # Returns
    ///
    /// - `usize` - Number of isolation headers written onto the response.
    #[inline]
    pub fn apply_response(&self, ctx: &mut Context) -> usize {
        let Self { inner } = self;
        let stripe: &CrossOriginIsolationTelemetryStripe = &inner.telemetry[current_stripe_idx()];
        let policy_idx: usize = find_policy_slot(ctx)
            .map(|slot: MatchedPolicySlot| slot.policy_idx)
            .unwrap_or_else(|| self.match_policy_idx(ctx.get_request().get_path()));
        let compiled: &CompiledPolicy = &inner.policies[policy_idx];
        if compiled.is_empty {
            stripe.responses_processed.fetch_add(1, Ordering::Relaxed);
            return 0;
        }
        let skip_if_present: bool = inner.skip_if_present;
        let response: &mut Response = ctx.get_mut_response();
        if response.get_headers().is_empty() {
            let headers: &mut ResponseHeaders = response.get_mut_headers();
            if !compiled.has_document_headers || !compiled.only_on_html {
                let count: usize = compiled.all_headers.len();
                if headers.capacity() < count {
                    headers.reserve(count);
                }
                for (name, val) in compiled.all_headers.iter() {
                    insert_new_header(headers, name, val.as_ref());
                }
                Self::record_full_policy_telemetry(stripe, compiled, policy_idx);
                return count;
            }
            stripe.responses_processed.fetch_add(1, Ordering::Relaxed);
            stripe.skipped_non_html.fetch_add(1, Ordering::Relaxed);
            if let Some(corp) = compiled.corp_header.as_deref() {
                insert_new_header(headers, HEADER_CORP, corp);
                stripe.corp_injected.fetch_add(1, Ordering::Relaxed);
                return 1;
            }
            return 0;
        }
        let headers: &mut ResponseHeaders = response.get_mut_headers();
        let mut written: usize = 0;
        let mut skipped_present: u64 = 0;
        if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
            let emit_docs: bool = if !compiled.has_document_headers {
                false
            } else if compiled.only_on_html {
                if response_is_html(headers) {
                    true
                } else {
                    stripe.skipped_non_html.fetch_add(1, Ordering::Relaxed);
                    false
                }
            } else {
                true
            };
            let mut found_mask: u8 = 0;
            let mut report_only_count: u64 = 0;
            let mut corp_w: bool = false;
            let mut coop_w: bool = false;
            let mut coep_w: bool = false;
            let mut oac_w: bool = false;
            for (k, existing) in headers.iter_mut() {
                let klen: usize = k.len();
                let ks: &str = k.as_str();
                match klen {
                    20 if emit_docs && ks == HEADER_ORIGIN_AGENT_CLUSTER => {
                        found_mask |= COI_BIT_OAC;
                        if compiled.origin_agent_cluster
                            && update_isolation_deque(
                                existing,
                                VALUE_ORIGIN_AGENT_CLUSTER_ENABLED,
                                skip_if_present,
                                &mut skipped_present,
                            )
                        {
                            written += 1;
                            oac_w = true;
                        }
                    }
                    26 if emit_docs && ks == HEADER_COOP => {
                        found_mask |= COI_BIT_COOP;
                        if let Some(coop) = compiled.coop_header.as_deref()
                            && update_isolation_deque(
                                existing,
                                coop,
                                skip_if_present,
                                &mut skipped_present,
                            )
                        {
                            written += 1;
                            coop_w = true;
                        }
                    }
                    28 => {
                        if ks == HEADER_CORP {
                            found_mask |= COI_BIT_CORP;
                            if let Some(corp) = compiled.corp_header.as_deref()
                                && update_isolation_deque(
                                    existing,
                                    corp,
                                    skip_if_present,
                                    &mut skipped_present,
                                )
                            {
                                written += 1;
                                corp_w = true;
                            }
                        } else if emit_docs && ks == HEADER_COEP {
                            found_mask |= COI_BIT_COEP;
                            if let Some(coep) = compiled.coep_header.as_deref()
                                && update_isolation_deque(
                                    existing,
                                    coep,
                                    skip_if_present,
                                    &mut skipped_present,
                                )
                            {
                                written += 1;
                                coep_w = true;
                            }
                        }
                    }
                    38 if emit_docs && ks == HEADER_COOP_REPORT_ONLY => {
                        found_mask |= COI_BIT_COOP_RO;
                        if let Some(coop_ro) = compiled.coop_report_only_header.as_deref()
                            && update_isolation_deque(
                                existing,
                                coop_ro,
                                skip_if_present,
                                &mut skipped_present,
                            )
                        {
                            written += 1;
                            report_only_count += 1;
                        }
                    }
                    40 if emit_docs && ks == HEADER_COEP_REPORT_ONLY => {
                        found_mask |= COI_BIT_COEP_RO;
                        if let Some(coep_ro) = compiled.coep_report_only_header.as_deref()
                            && update_isolation_deque(
                                existing,
                                coep_ro,
                                skip_if_present,
                                &mut skipped_present,
                            )
                        {
                            written += 1;
                            report_only_count += 1;
                        }
                    }
                    _ => {}
                }
            }
            if found_mask == 0 && (!compiled.has_document_headers || emit_docs) {
                let count: usize = compiled.all_headers.len();
                if headers.capacity() < headers.len() + count {
                    headers.reserve(count);
                }
                for (name, val) in compiled.all_headers.iter() {
                    insert_new_header(headers, name, val.as_ref());
                }
                Self::record_full_policy_telemetry(stripe, compiled, policy_idx);
                return count;
            }
            if (found_mask & COI_BIT_CORP) == 0
                && let Some(corp) = compiled.corp_header.as_deref()
            {
                insert_new_header(headers, HEADER_CORP, corp);
                written += 1;
                corp_w = true;
            }
            if emit_docs {
                if (found_mask & COI_BIT_COOP) == 0
                    && let Some(coop) = compiled.coop_header.as_deref()
                {
                    insert_new_header(headers, HEADER_COOP, coop);
                    written += 1;
                    coop_w = true;
                }
                if (found_mask & COI_BIT_COEP) == 0
                    && let Some(coep) = compiled.coep_header.as_deref()
                {
                    insert_new_header(headers, HEADER_COEP, coep);
                    written += 1;
                    coep_w = true;
                }
                if (found_mask & COI_BIT_OAC) == 0 && compiled.origin_agent_cluster {
                    insert_new_header(
                        headers,
                        HEADER_ORIGIN_AGENT_CLUSTER,
                        VALUE_ORIGIN_AGENT_CLUSTER_ENABLED,
                    );
                    written += 1;
                    oac_w = true;
                }
                if (found_mask & COI_BIT_COOP_RO) == 0
                    && let Some(coop_ro) = compiled.coop_report_only_header.as_deref()
                {
                    insert_new_header(headers, HEADER_COOP_REPORT_ONLY, coop_ro);
                    written += 1;
                    report_only_count += 1;
                }
                if (found_mask & COI_BIT_COEP_RO) == 0
                    && let Some(coep_ro) = compiled.coep_report_only_header.as_deref()
                {
                    insert_new_header(headers, HEADER_COEP_REPORT_ONLY, coep_ro);
                    written += 1;
                    report_only_count += 1;
                }
            }
            if policy_idx == 0
                && skipped_present == 0
                && (!compiled.has_document_headers || emit_docs)
            {
                stripe.default_full_hits.fetch_add(1, Ordering::Relaxed);
                return written;
            }
            stripe.responses_processed.fetch_add(1, Ordering::Relaxed);
            if corp_w {
                stripe.corp_injected.fetch_add(1, Ordering::Relaxed);
            }
            if coop_w {
                stripe.coop_injected.fetch_add(1, Ordering::Relaxed);
            }
            if coep_w {
                stripe.coep_injected.fetch_add(1, Ordering::Relaxed);
            }
            if oac_w {
                stripe.oac_injected.fetch_add(1, Ordering::Relaxed);
            }
            if report_only_count > 0 {
                stripe
                    .report_only_injected
                    .fetch_add(report_only_count, Ordering::Relaxed);
            }
            if skipped_present > 0 {
                stripe
                    .skipped_present
                    .fetch_add(skipped_present, Ordering::Relaxed);
            }
            return written;
        }
        stripe.responses_processed.fetch_add(1, Ordering::Relaxed);
        if let Some(corp) = compiled.corp_header.as_deref()
            && write_isolation_header(
                headers,
                HEADER_CORP,
                corp,
                skip_if_present,
                &mut skipped_present,
            )
        {
            written += 1;
            stripe.corp_injected.fetch_add(1, Ordering::Relaxed);
        }
        if compiled.has_document_headers {
            if compiled.only_on_html && !response_is_html(headers) {
                stripe.skipped_non_html.fetch_add(1, Ordering::Relaxed);
            } else {
                if let Some(coop) = compiled.coop_header.as_deref()
                    && write_isolation_header(
                        headers,
                        HEADER_COOP,
                        coop,
                        skip_if_present,
                        &mut skipped_present,
                    )
                {
                    written += 1;
                    stripe.coop_injected.fetch_add(1, Ordering::Relaxed);
                }
                if let Some(coep) = compiled.coep_header.as_deref()
                    && write_isolation_header(
                        headers,
                        HEADER_COEP,
                        coep,
                        skip_if_present,
                        &mut skipped_present,
                    )
                {
                    written += 1;
                    stripe.coep_injected.fetch_add(1, Ordering::Relaxed);
                }
                if compiled.origin_agent_cluster
                    && write_isolation_header(
                        headers,
                        HEADER_ORIGIN_AGENT_CLUSTER,
                        VALUE_ORIGIN_AGENT_CLUSTER_ENABLED,
                        skip_if_present,
                        &mut skipped_present,
                    )
                {
                    written += 1;
                    stripe.oac_injected.fetch_add(1, Ordering::Relaxed);
                }
                let mut report_only_count: u64 = 0;
                if let Some(coop_ro) = compiled.coop_report_only_header.as_deref()
                    && write_isolation_header(
                        headers,
                        HEADER_COOP_REPORT_ONLY,
                        coop_ro,
                        skip_if_present,
                        &mut skipped_present,
                    )
                {
                    written += 1;
                    report_only_count += 1;
                }
                if let Some(coep_ro) = compiled.coep_report_only_header.as_deref()
                    && write_isolation_header(
                        headers,
                        HEADER_COEP_REPORT_ONLY,
                        coep_ro,
                        skip_if_present,
                        &mut skipped_present,
                    )
                {
                    written += 1;
                    report_only_count += 1;
                }
                if report_only_count > 0 {
                    stripe
                        .report_only_injected
                        .fetch_add(report_only_count, Ordering::Relaxed);
                }
            }
        }
        if skipped_present > 0 {
            stripe
                .skipped_present
                .fetch_add(skipped_present, Ordering::Relaxed);
        }
        written
    }

    /// Aggregates all 32 cache-line-aligned atomic telemetry stripes into a point-in-time snapshot.
    ///
    /// # Returns
    ///
    /// - `CrossOriginIsolationMetricsSnapshot` - Aggregated telemetry counters.
    pub fn metrics(&self) -> CrossOriginIsolationMetricsSnapshot {
        let Self { inner } = self;
        let mut snap: CrossOriginIsolationMetricsSnapshot =
            CrossOriginIsolationMetricsSnapshot::default();
        let mut default_hits: u64 = 0;
        for stripe in inner.telemetry.iter() {
            snap.requests_evaluated += stripe.requests_evaluated.load(Ordering::Relaxed);
            default_hits += stripe.default_full_hits.load(Ordering::Relaxed);
            snap.responses_processed += stripe.responses_processed.load(Ordering::Relaxed);
            snap.coop_injected += stripe.coop_injected.load(Ordering::Relaxed);
            snap.coep_injected += stripe.coep_injected.load(Ordering::Relaxed);
            snap.corp_injected += stripe.corp_injected.load(Ordering::Relaxed);
            snap.oac_injected += stripe.oac_injected.load(Ordering::Relaxed);
            snap.report_only_injected += stripe.report_only_injected.load(Ordering::Relaxed);
            snap.skipped_non_html += stripe.skipped_non_html.load(Ordering::Relaxed);
            snap.skipped_present += stripe.skipped_present.load(Ordering::Relaxed);
        }
        if default_hits > 0 {
            let p0: &CompiledPolicy = &inner.policies[0];
            snap.responses_processed += default_hits;
            if p0.corp_header.is_some() {
                snap.corp_injected += default_hits;
            }
            if p0.coop_header.is_some() {
                snap.coop_injected += default_hits;
            }
            if p0.coep_header.is_some() {
                snap.coep_injected += default_hits;
            }
            if p0.origin_agent_cluster {
                snap.oac_injected += default_hits;
            }
            if p0.report_only_count > 0 {
                snap.report_only_injected += default_hits * p0.report_only_count;
            }
        }
        snap
    }

    /// Resets all 32 atomic telemetry stripes back to zero.
    pub fn reset_metrics(&self) {
        let Self { inner } = self;
        for stripe in inner.telemetry.iter() {
            stripe.requests_evaluated.store(0, Ordering::Relaxed);
            stripe.default_full_hits.store(0, Ordering::Relaxed);
            stripe.responses_processed.store(0, Ordering::Relaxed);
            stripe.coop_injected.store(0, Ordering::Relaxed);
            stripe.coep_injected.store(0, Ordering::Relaxed);
            stripe.corp_injected.store(0, Ordering::Relaxed);
            stripe.oac_injected.store(0, Ordering::Relaxed);
            stripe.report_only_injected.store(0, Ordering::Relaxed);
            stripe.skipped_non_html.store(0, Ordering::Relaxed);
            stripe.skipped_present.store(0, Ordering::Relaxed);
        }
    }
}

/// Process-wide lifecycle controller and [`Context`] inspection APIs for [`CrossOriginIsolationPlugin`].
impl CrossOriginIsolationPlugin {
    /// Compiles `config` and installs it as the process-wide global [`CrossOriginIsolationEngine`].
    ///
    /// # Arguments
    ///
    /// - `CrossOriginIsolationConfig` - Declarative cross-origin isolation configuration.
    ///
    /// # Returns
    ///
    /// - `CrossOriginIsolationResult<CrossOriginIsolationEngine>` - Cloned handle to the installed engine, or an error.
    pub fn init(
        config: CrossOriginIsolationConfig,
    ) -> CrossOriginIsolationResult<CrossOriginIsolationEngine> {
        let engine: CrossOriginIsolationEngine = CrossOriginIsolationEngine::compile(config)?;
        Self::init_with_engine(engine.clone())?;
        Ok(engine)
    }

    /// Installs a pre-compiled [`CrossOriginIsolationEngine`] as the global engine.
    ///
    /// # Arguments
    ///
    /// - `CrossOriginIsolationEngine` - Pre-compiled engine handle.
    ///
    /// # Returns
    ///
    /// - `CrossOriginIsolationResult<()>` - `Ok(())` on first initialization, or [`CrossOriginIsolationError::AlreadyInitialized`].
    pub fn init_with_engine(engine: CrossOriginIsolationEngine) -> CrossOriginIsolationResult<()> {
        GLOBAL_COI_ENGINE
            .set(engine)
            .map_err(|_: CrossOriginIsolationEngine| CrossOriginIsolationError::AlreadyInitialized)
    }

    /// Reports whether the global [`CrossOriginIsolationEngine`] has been initialized.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` after [`CrossOriginIsolationPlugin::init`] succeeds.
    pub fn is_initialized() -> bool {
        GLOBAL_COI_ENGINE.get().is_some()
    }

    /// Returns a cloned handle to the globally installed [`CrossOriginIsolationEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<CrossOriginIsolationEngine>` - Installed global engine handle, or `None`.
    pub fn engine() -> Option<CrossOriginIsolationEngine> {
        GLOBAL_COI_ENGINE.get().cloned()
    }

    /// Returns the aggregated telemetry snapshot of the globally installed engine, if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<CrossOriginIsolationMetricsSnapshot>` - Aggregated telemetry snapshot, or `None`.
    pub fn metrics() -> Option<CrossOriginIsolationMetricsSnapshot> {
        GLOBAL_COI_ENGINE
            .get()
            .map(CrossOriginIsolationEngine::metrics)
    }

    /// Reads the matched [`CrossOriginIsolationDecision`] attached to `ctx` using the global engine.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<CrossOriginIsolationDecision>` - Resolved decision metadata, or `None`.
    pub fn get_decision(ctx: &Context) -> Option<CrossOriginIsolationDecision> {
        let engine: &CrossOriginIsolationEngine = GLOBAL_COI_ENGINE.get()?;
        Self::get_decision_with_engine(ctx, engine)
    }

    /// Reads the matched [`CrossOriginIsolationDecision`] attached to `ctx` using an explicit [`CrossOriginIsolationEngine`].
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    /// - `&CrossOriginIsolationEngine` - Engine that evaluated `ctx`.
    ///
    /// # Returns
    ///
    /// - `Option<CrossOriginIsolationDecision>` - Resolved decision metadata, or `None`.
    pub fn get_decision_with_engine(
        ctx: &Context,
        engine: &CrossOriginIsolationEngine,
    ) -> Option<CrossOriginIsolationDecision> {
        let slot: MatchedPolicySlot = find_policy_slot(ctx)?;
        Some(engine.build_decision(slot.policy_idx))
    }
}

/// Implements [`ServerHook`] for [`CrossOriginIsolationRequestHook`] (`#[request_middleware(-133)]`).
impl ServerHook for CrossOriginIsolationRequestHook {
    /// Synchronously resolves the request's isolation policy with zero future allocation.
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
        if let Some(engine) = GLOBAL_COI_ENGINE.get() {
            let _: bool = engine.evaluate_request(ctx);
        }
        Some(Status::Continue)
    }

    /// Constructs [`CrossOriginIsolationRequestHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    async fn new(_stream: &mut Stream, _ctx: &mut Context) -> Self {
        Self
    }

    /// Fallback async request handler delegating directly to [`Self::try_handle_sync`].
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always `Status::Continue`.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let _: Option<Status> = Self::try_handle_sync(stream, ctx);
        Status::Continue
    }
}

/// Implements [`ServerHook`] for [`CrossOriginIsolationResponseHook`] (`#[response_middleware(-33)]`).
impl ServerHook for CrossOriginIsolationResponseHook {
    /// Synchronously injects pre-formatted Cross-Origin Isolation headers with zero future allocation.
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
        if let Some(engine) = GLOBAL_COI_ENGINE.get() {
            let _: usize = engine.apply_response(ctx);
        }
        Some(Status::Continue)
    }

    /// Constructs [`CrossOriginIsolationResponseHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    async fn new(_stream: &mut Stream, _ctx: &mut Context) -> Self {
        Self
    }

    /// Fallback async response handler delegating directly to [`Self::try_handle_sync`].
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always `Status::Continue`.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let _: Option<Status> = Self::try_handle_sync(stream, ctx);
        Status::Continue
    }
}
