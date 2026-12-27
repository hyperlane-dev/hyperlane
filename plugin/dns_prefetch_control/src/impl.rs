use super::*;

/// Implements [`Display`] for [`DnsPrefetchControlError`].
impl Display for DnsPrefetchControlError {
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
            Self::InvalidPathRule(pattern) => write!(f, "{ERR_INVALID_PATH_RULE}{pattern}"),
            Self::InvalidProfileLabel(label) => write!(f, "{ERR_INVALID_PROFILE_LABEL}{label}"),
            Self::AlreadyInitialized => f.write_str(ERR_ALREADY_INITIALIZED),
        }
    }
}

/// Implements [`Error`] for [`DnsPrefetchControlError`].
impl Error for DnsPrefetchControlError {}

/// Inherent helpers for [`DnsPrefetchMode`].
impl DnsPrefetchMode {
    /// Returns the pre-frozen static header value string (`"off"` or `"on"`).
    ///
    /// # Returns
    ///
    /// - `&'static str` - Pre-frozen header value.
    #[must_use]
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => VALUE_DNS_PREFETCH_OFF,
            Self::On => VALUE_DNS_PREFETCH_ON,
        }
    }
}

/// Inherent helpers for [`CrossDomainPolicy`].
impl CrossDomainPolicy {
    /// Returns the pre-frozen static `X-Permitted-Cross-Domain-Policies` header value.
    ///
    /// # Returns
    ///
    /// - `&'static str` - Pre-frozen header value.
    #[must_use]
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => VALUE_CROSS_DOMAIN_NONE,
            Self::MasterOnly => VALUE_CROSS_DOMAIN_MASTER_ONLY,
            Self::ByContentType => VALUE_CROSS_DOMAIN_BY_CONTENT_TYPE,
            Self::ByFtpFilename => VALUE_CROSS_DOMAIN_BY_FTP_FILENAME,
            Self::All => VALUE_CROSS_DOMAIN_ALL,
            Self::ByContentOnly => VALUE_CROSS_DOMAIN_BY_CONTENT_ONLY,
        }
    }
}

/// Implements [`Default`] for [`DnsPrefetchControlPolicy`], returning the strict privacy policy.
impl Default for DnsPrefetchControlPolicy {
    /// Returns the default [`DnsPrefetchControlPreset::StrictPrivacy`] header policy.
    ///
    /// # Returns
    ///
    /// - `Self` - Default strict privacy policy.
    fn default() -> Self {
        Self::from_preset(DnsPrefetchControlPreset::StrictPrivacy)
    }
}

/// Inherent constructors and helpers for [`DnsPrefetchControlPolicy`].
impl DnsPrefetchControlPolicy {
    /// Materializes the header policy corresponding to a curated [`DnsPrefetchControlPreset`].
    ///
    /// # Arguments
    ///
    /// - `DnsPrefetchControlPreset` - Preset profile to materialize.
    ///
    /// # Returns
    ///
    /// - `Self` - Materialized header policy.
    #[must_use]
    pub const fn from_preset(preset: DnsPrefetchControlPreset) -> Self {
        match preset {
            DnsPrefetchControlPreset::StrictPrivacy => Self {
                dns_prefetch: Some(DnsPrefetchMode::Off),
                cross_domain_policy: Some(CrossDomainPolicy::None),
                enable_download_options: true,
                enable_nosniff: false,
                enable_origin_agent_cluster: false,
                html_only: false,
                overwrite_existing: false,
                bypass: false,
            },
            DnsPrefetchControlPreset::PerformancePrefetch => Self {
                dns_prefetch: Some(DnsPrefetchMode::On),
                cross_domain_policy: Some(CrossDomainPolicy::None),
                enable_download_options: true,
                enable_nosniff: false,
                enable_origin_agent_cluster: false,
                html_only: false,
                overwrite_existing: false,
                bypass: false,
            },
            DnsPrefetchControlPreset::EnterpriseFullBundle => Self {
                dns_prefetch: Some(DnsPrefetchMode::Off),
                cross_domain_policy: Some(CrossDomainPolicy::None),
                enable_download_options: true,
                enable_nosniff: true,
                enable_origin_agent_cluster: true,
                html_only: false,
                overwrite_existing: true,
                bypass: false,
            },
            DnsPrefetchControlPreset::MinimalOff => Self {
                dns_prefetch: Some(DnsPrefetchMode::Off),
                cross_domain_policy: None,
                enable_download_options: false,
                enable_nosniff: false,
                enable_origin_agent_cluster: false,
                html_only: false,
                overwrite_existing: false,
                bypass: false,
            },
            DnsPrefetchControlPreset::Disabled => Self {
                dns_prefetch: None,
                cross_domain_policy: None,
                enable_download_options: false,
                enable_nosniff: false,
                enable_origin_agent_cluster: false,
                html_only: false,
                overwrite_existing: false,
                bypass: true,
            },
        }
    }

    /// Creates a bypass policy that skips all managed header stamping.
    ///
    /// # Returns
    ///
    /// - `Self` - Bypass policy.
    #[must_use]
    pub const fn bypassed() -> Self {
        Self::from_preset(DnsPrefetchControlPreset::Disabled)
    }

    /// Reports whether this policy enables at least one managed response header.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when not bypassed and at least one header toggle is active.
    #[must_use]
    #[inline]
    pub fn has_any_header(&self) -> bool {
        !self.get_bypass()
            && (self.get_dns_prefetch().is_some()
                || self.get_cross_domain_policy().is_some()
                || self.get_enable_download_options()
                || self.get_enable_nosniff()
                || self.get_enable_origin_agent_cluster())
    }
}

/// Inherent constructors for [`DnsPrefetchControlPathRule`].
impl DnsPrefetchControlPathRule {
    /// Creates an exact-path policy override rule.
    ///
    /// # Arguments
    ///
    /// - `P` - Normalized request path starting with `/`.
    /// - `DnsPrefetchControlPolicy` - Hardening policy applied to matching requests.
    ///
    /// # Returns
    ///
    /// - `Self` - Configured exact-path rule.
    #[must_use]
    pub fn exact<P>(pattern: P, policy: DnsPrefetchControlPolicy) -> Self
    where
        P: Into<String>,
    {
        Self {
            pattern: pattern.into(),
            match_kind: DnsPrefetchPathMatch::Exact,
            policy,
            profile_name: None,
        }
    }

    /// Creates a segment-bounded prefix policy override rule.
    ///
    /// # Arguments
    ///
    /// - `P` - Normalized path prefix starting with `/`.
    /// - `DnsPrefetchControlPolicy` - Hardening policy applied to matching requests.
    ///
    /// # Returns
    ///
    /// - `Self` - Configured prefix rule.
    #[must_use]
    pub fn prefix<P>(pattern: P, policy: DnsPrefetchControlPolicy) -> Self
    where
        P: Into<String>,
    {
        Self {
            pattern: pattern.into(),
            match_kind: DnsPrefetchPathMatch::Prefix,
            policy,
            profile_name: None,
        }
    }

    /// Attaches an optional diagnostic `X-Hardening-Profile` label to this path rule.
    ///
    /// # Arguments
    ///
    /// - `L` - Diagnostic profile label.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    #[must_use]
    pub fn with_profile_name<L>(mut self, label: L) -> Self
    where
        L: Into<String>,
    {
        self.set_profile_name(Some(label.into()));
        self
    }
}

/// Implements [`Default`] for [`DnsPrefetchControlSummary`].
impl Default for DnsPrefetchControlSummary {
    /// Returns a default summary carrying the default strict privacy policy.
    ///
    /// # Returns
    ///
    /// - `Self` - Default resolution summary.
    fn default() -> Self {
        Self {
            policy: DnsPrefetchControlPolicy::default(),
            bypassed: false,
            matched_rule: false,
            skipped_non_html: false,
            headers_stamped: 0,
            profile_name: None,
        }
    }
}

/// Implements [`Default`] for [`DnsPrefetchControlConfig`], returning [`DnsPrefetchControlPreset::StrictPrivacy`].
impl Default for DnsPrefetchControlConfig {
    /// Returns the default [`DnsPrefetchControlPreset::StrictPrivacy`] configuration.
    ///
    /// # Returns
    ///
    /// - `Self` - Default strict privacy configuration.
    fn default() -> Self {
        Self::from_preset(DnsPrefetchControlPreset::StrictPrivacy)
    }
}

/// Inherent builder methods for [`DnsPrefetchControlConfig`].
impl DnsPrefetchControlConfig {
    /// Builds a configuration from a curated [`DnsPrefetchControlPreset`].
    ///
    /// # Arguments
    ///
    /// - `DnsPrefetchControlPreset` - Preset profile to materialize.
    ///
    /// # Returns
    ///
    /// - `Self` - Materialized configuration.
    #[must_use]
    pub fn from_preset(preset: DnsPrefetchControlPreset) -> Self {
        let profile_label: &str = match preset {
            DnsPrefetchControlPreset::StrictPrivacy => PROFILE_STRICT_PRIVACY,
            DnsPrefetchControlPreset::PerformancePrefetch => PROFILE_PERFORMANCE_PREFETCH,
            DnsPrefetchControlPreset::EnterpriseFullBundle => PROFILE_ENTERPRISE_FULL_BUNDLE,
            DnsPrefetchControlPreset::MinimalOff => PROFILE_MINIMAL_OFF,
            DnsPrefetchControlPreset::Disabled => PROFILE_DISABLED,
        };
        Self {
            enabled: preset != DnsPrefetchControlPreset::Disabled,
            default_policy: DnsPrefetchControlPolicy::from_preset(preset),
            emit_profile_header: false,
            default_profile_name: profile_label.to_owned(),
            excluded_paths: Vec::new(),
            excluded_prefixes: Vec::new(),
            path_rules: Vec::new(),
        }
    }

    /// Sets the `X-DNS-Prefetch-Control` mode on the default policy.
    ///
    /// # Arguments
    ///
    /// - `Option<DnsPrefetchMode>` - Mode to emit, or `None` to omit.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_dns_prefetch(mut self, mode: Option<DnsPrefetchMode>) -> Self {
        let mut policy: DnsPrefetchControlPolicy = self.get_default_policy();
        policy.set_dns_prefetch(mode);
        self.set_default_policy(policy);
        self
    }

    /// Sets the `X-Permitted-Cross-Domain-Policies` value on the default policy.
    ///
    /// # Arguments
    ///
    /// - `Option<CrossDomainPolicy>` - Policy value to emit, or `None` to omit.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_cross_domain_policy(mut self, policy_val: Option<CrossDomainPolicy>) -> Self {
        let mut policy: DnsPrefetchControlPolicy = self.get_default_policy();
        policy.set_cross_domain_policy(policy_val);
        self.set_default_policy(policy);
        self
    }

    /// Toggles `X-Download-Options: noopen` on the default policy.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether to emit `X-Download-Options: noopen`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_download_options(mut self, enabled: bool) -> Self {
        let mut policy: DnsPrefetchControlPolicy = self.get_default_policy();
        policy.set_enable_download_options(enabled);
        self.set_default_policy(policy);
        self
    }

    /// Toggles `X-Content-Type-Options: nosniff` on the default policy.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether to emit `X-Content-Type-Options: nosniff`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_nosniff(mut self, enabled: bool) -> Self {
        let mut policy: DnsPrefetchControlPolicy = self.get_default_policy();
        policy.set_enable_nosniff(enabled);
        self.set_default_policy(policy);
        self
    }

    /// Toggles `Origin-Agent-Cluster: ?1` on the default policy.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether to emit `Origin-Agent-Cluster: ?1`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_origin_agent_cluster(mut self, enabled: bool) -> Self {
        let mut policy: DnsPrefetchControlPolicy = self.get_default_policy();
        policy.set_enable_origin_agent_cluster(enabled);
        self.set_default_policy(policy);
        self
    }

    /// Toggles `html_only` response gating on the default policy.
    ///
    /// # Arguments
    ///
    /// - `bool` - When `true`, stamps headers only on `text/html` and `application/xhtml+xml` responses.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_html_only(mut self, enabled: bool) -> Self {
        let mut policy: DnsPrefetchControlPolicy = self.get_default_policy();
        policy.set_html_only(enabled);
        self.set_default_policy(policy);
        self
    }

    /// Toggles `overwrite_existing` behavior on the default policy.
    ///
    /// # Arguments
    ///
    /// - `bool` - When `true`, replaces pre-existing managed headers.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_overwrite_existing(mut self, overwrite: bool) -> Self {
        let mut policy: DnsPrefetchControlPolicy = self.get_default_policy();
        policy.set_overwrite_existing(overwrite);
        self.set_default_policy(policy);
        self
    }

    /// Enables or disables the diagnostic `X-Hardening-Profile` response header.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether to emit `X-Hardening-Profile`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_emit_profile_header(mut self, emit: bool) -> Self {
        self.set_emit_profile_header(emit);
        self
    }

    /// Sets the default diagnostic profile label emitted via `X-Hardening-Profile`.
    ///
    /// # Arguments
    ///
    /// - `L` - Valid non-empty ASCII token/field-value label.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_default_profile_name<L>(mut self, label: L) -> Self
    where
        L: Into<String>,
    {
        self.set_default_profile_name(label.into());
        self
    }

    /// Adds an exact path exclusion bypassing all header stamping.
    ///
    /// # Arguments
    ///
    /// - `P` - Normalized exact request path starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn add_excluded_path<P>(mut self, path: P) -> Self
    where
        P: Into<String>,
    {
        self.get_mut_excluded_paths().push(path.into());
        self
    }

    /// Adds a segment-bounded prefix exclusion bypassing all header stamping.
    ///
    /// # Arguments
    ///
    /// - `P` - Normalized path prefix starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn add_excluded_prefix<P>(mut self, prefix: P) -> Self
    where
        P: Into<String>,
    {
        self.get_mut_excluded_prefixes().push(prefix.into());
        self
    }

    /// Appends a path-scoped policy override rule.
    ///
    /// # Arguments
    ///
    /// - `DnsPrefetchControlPathRule` - Exact or segment-bounded prefix override rule.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn add_path_rule(mut self, rule: DnsPrefetchControlPathRule) -> Self {
        self.get_mut_path_rules().push(rule);
        self
    }

    /// Validates and compiles this configuration into a [`DnsPrefetchControlEngine`].
    ///
    /// # Returns
    ///
    /// - `Result<DnsPrefetchControlEngine, DnsPrefetchControlError>` - Compiled engine or validation error.
    pub fn build(self) -> Result<DnsPrefetchControlEngine, DnsPrefetchControlError> {
        DnsPrefetchControlEngine::new(self)
    }
}

/// Implements [`Debug`] for [`DnsPrefetchControlEngine`].
impl Debug for DnsPrefetchControlEngine {
    /// Formats a concise summary of the compiled engine state.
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
            .field(ENGINE_DEBUG_FIELD_PROFILE, &inner.default_profile_name)
            .field(ENGINE_DEBUG_FIELD_RULES, &rule_count)
            .finish()
    }
}

/// Inherent implementation of [`DnsPrefetchControlEngine`].
impl DnsPrefetchControlEngine {
    /// Validates and compiles a [`DnsPrefetchControlConfig`] into an immutable zero-allocation engine.
    ///
    /// # Arguments
    ///
    /// - `DnsPrefetchControlConfig` - Declarative plugin configuration.
    ///
    /// # Returns
    ///
    /// - `Result<Self, DnsPrefetchControlError>` - Compiled engine or validation error.
    pub fn new(config: DnsPrefetchControlConfig) -> Result<Self, DnsPrefetchControlError> {
        let enabled: bool = config.get_enabled();
        let default_policy: DnsPrefetchControlPolicy = config.get_default_policy();
        let emit_profile_header: bool = config.get_emit_profile_header();
        let default_profile_name: Arc<str> =
            validate_profile_label(config.get_default_profile_name().as_str())?;
        let mut excluded_exact_mask: ByteBitset256 = [0u64; 4];
        let mut excluded_exact_len_mask: u64 = 0;
        let mut excluded_root_exact: bool = false;
        let mut excluded_paths: HashSetXxHash3_64<Box<str>> =
            HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
        for raw in config.get_excluded_paths().iter() {
            let norm: Box<str> = normalize_path_pattern(raw.as_str())?;
            if &*norm == ROOT_PATH {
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
        for raw in config.get_excluded_prefixes().iter() {
            let norm: Box<str> = normalize_path_pattern(raw.as_str())?;
            if &*norm == ROOT_PATH {
                excluded_root_prefix = true;
            } else {
                bitset_set(&mut excluded_prefix_mask, norm.as_bytes()[1]);
                excluded_prefix_vec.push(Arc::from(&*norm));
            }
        }
        excluded_prefix_vec.sort_unstable_by(|a: &Arc<str>, b: &Arc<str>| {
            b.len().cmp(&a.len()).then_with(|| a.cmp(b))
        });
        excluded_prefix_vec.dedup();
        let mut exact_rule_mask: ByteBitset256 = [0u64; 4];
        let mut exact_rule_len_mask: u64 = 0;
        let mut root_exact_rule: Option<CompiledPolicyRule> = None;
        let mut exact_rules: HashMapXxHash3_64<Box<str>, CompiledPolicyRule> =
            HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
        let mut prefix_rule_mask: ByteBitset256 = [0u64; 4];
        let mut root_prefix_rule: Option<CompiledPolicyRule> = None;
        let mut prefix_rule_vec: Vec<CompiledPrefixPolicyRule> = Vec::new();
        for rule in config.get_path_rules().iter() {
            let norm: Box<str> = normalize_path_pattern(rule.get_pattern().as_str())?;
            let profile_name: Option<Arc<str>> = match rule.try_get_profile_name() {
                Some(label) => Some(validate_profile_label(label.as_str())?),
                None => None,
            };
            let compiled: CompiledPolicyRule = CompiledPolicyRule {
                policy: rule.get_policy(),
                profile_name,
            };
            match rule.get_match_kind() {
                DnsPrefetchPathMatch::Exact => {
                    if &*norm == ROOT_PATH {
                        root_exact_rule = Some(compiled);
                    } else {
                        bitset_set(&mut exact_rule_mask, norm.as_bytes()[1]);
                        exact_rule_len_mask |= len_mask_bit(norm.len());
                        let _: Option<CompiledPolicyRule> = exact_rules.insert(norm, compiled);
                    }
                }
                DnsPrefetchPathMatch::Prefix => {
                    if &*norm == ROOT_PATH {
                        root_prefix_rule = Some(compiled);
                    } else {
                        bitset_set(&mut prefix_rule_mask, norm.as_bytes()[1]);
                        prefix_rule_vec.push(CompiledPrefixPolicyRule {
                            prefix: norm,
                            rule: compiled,
                        });
                    }
                }
            }
        }
        prefix_rule_vec.sort_by(
            |a: &CompiledPrefixPolicyRule, b: &CompiledPrefixPolicyRule| {
                b.prefix.len().cmp(&a.prefix.len())
            },
        );
        let has_path_logic: bool = excluded_root_exact
            || excluded_root_prefix
            || !excluded_paths.is_empty()
            || !excluded_prefix_vec.is_empty()
            || root_exact_rule.is_some()
            || root_prefix_rule.is_some()
            || !exact_rules.is_empty()
            || !prefix_rule_vec.is_empty();
        let telemetry: Box<[DnsPrefetchTelemetryStripe; TELEMETRY_STRIPES]> =
            Box::new(from_fn(|_: usize| DnsPrefetchTelemetryStripe::default()));
        Ok(Self {
            inner: Arc::new(DnsPrefetchControlEngineInner {
                enabled,
                default_policy,
                emit_profile_header,
                default_profile_name,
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

    /// Resolves the effective hardening policy, bypass status, and profile label for a request path.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `ResolvedPathDecision<'_>` - `(policy, bypassed, matched_rule, profile_name)`.
    #[inline]
    pub(crate) fn resolve_path(&self, raw_path: &str) -> ResolvedPathDecision<'_> {
        let Self { inner } = self;
        if !inner.has_path_logic {
            let bypassed: bool = inner.default_policy.get_bypass();
            let profile: Option<&str> = inner
                .emit_profile_header
                .then_some(inner.default_profile_name.as_ref());
            return (inner.default_policy, bypassed, false, profile);
        }
        let path: &str = normalize_request_path(raw_path);
        let is_root: bool = path == ROOT_PATH;
        let first_seg_byte: Option<u8> = if is_root {
            None
        } else {
            path.as_bytes().get(1).copied()
        };
        if inner.excluded_root_prefix || (is_root && inner.excluded_root_exact) {
            return (DnsPrefetchControlPolicy::bypassed(), true, false, None);
        }
        let path_len_bit: u64 = len_mask_bit(path.len());
        if let Some(byte) = first_seg_byte {
            if (inner.excluded_exact_len_mask & path_len_bit) != 0
                && bitset_contains(&inner.excluded_exact_mask, byte)
                && inner.excluded_paths.contains(path)
            {
                return (DnsPrefetchControlPolicy::bypassed(), true, false, None);
            }
            if bitset_contains(&inner.excluded_prefix_mask, byte) {
                for pref in inner.excluded_prefixes.iter() {
                    if segment_prefix_matches(path, pref) {
                        return (DnsPrefetchControlPolicy::bypassed(), true, false, None);
                    }
                }
            }
        }
        let exact_hit: Option<&CompiledPolicyRule> = if is_root {
            inner.root_exact_rule.as_ref()
        } else {
            first_seg_byte.and_then(|byte: u8| {
                if (inner.exact_rule_len_mask & path_len_bit) != 0
                    && bitset_contains(&inner.exact_rule_mask, byte)
                {
                    inner.exact_rules.get(path)
                } else {
                    None
                }
            })
        };
        if let Some(rule) = exact_hit {
            let profile: Option<&str> = if inner.emit_profile_header {
                Some(
                    rule.profile_name
                        .as_deref()
                        .unwrap_or(inner.default_profile_name.as_ref()),
                )
            } else {
                None
            };
            return (rule.policy, rule.policy.get_bypass(), true, profile);
        }
        let prefix_hit: Option<&CompiledPolicyRule> = first_seg_byte
            .and_then(|byte: u8| {
                if bitset_contains(&inner.prefix_rule_mask, byte) {
                    inner
                        .prefix_rules
                        .iter()
                        .find(|entry: &&CompiledPrefixPolicyRule| {
                            segment_prefix_matches(path, &entry.prefix)
                        })
                        .map(|entry: &CompiledPrefixPolicyRule| &entry.rule)
                } else {
                    None
                }
            })
            .or(inner.root_prefix_rule.as_ref());
        if let Some(rule) = prefix_hit {
            let profile: Option<&str> = if inner.emit_profile_header {
                Some(
                    rule.profile_name
                        .as_deref()
                        .unwrap_or(inner.default_profile_name.as_ref()),
                )
            } else {
                None
            };
            return (rule.policy, rule.policy.get_bypass(), true, profile);
        }
        let bypassed: bool = inner.default_policy.get_bypass();
        let profile: Option<&str> = inner
            .emit_profile_header
            .then_some(inner.default_profile_name.as_ref());
        (inner.default_policy, bypassed, false, profile)
    }

    /// Evaluates the request phase, resolves exclusions/path rules, updates telemetry, and stashes
    /// [`DnsPrefetchControlSummary`] inside keep-alive [`Context`] slots.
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
        let stripe: &DnsPrefetchTelemetryStripe = &inner.telemetry[current_stripe_index()];
        stripe.total_requests.fetch_add(1, Ordering::Relaxed);
        if !inner.enabled {
            stripe.requests_bypassed.fetch_add(1, Ordering::Relaxed);
            return Status::Continue;
        }
        let (policy, bypassed, matched_rule, profile_opt): (
            DnsPrefetchControlPolicy,
            bool,
            bool,
            Option<&str>,
        ) = self.resolve_path(ctx.get_request().get_path().as_str());
        if bypassed {
            stripe.requests_bypassed.fetch_add(1, Ordering::Relaxed);
        }
        if matched_rule {
            stripe.path_rule_matches.fetch_add(1, Ordering::Relaxed);
        }
        stash_summary_in_place(ctx, policy, bypassed, matched_rule, profile_opt);
        Status::Continue
    }

    /// Applies the resolved browser-hardening response header bundle in a single pass.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request/response context.
    ///
    /// # Returns
    ///
    /// - `u8` - Number of managed response headers stamped onto the response.
    pub fn apply_response(&self, ctx: &mut Context) -> u8 {
        let Self { inner } = self;
        let stripe: &DnsPrefetchTelemetryStripe = &inner.telemetry[current_stripe_index()];
        stripe.responses_checked.fetch_add(1, Ordering::Relaxed);
        if !inner.enabled {
            stripe.responses_bypassed.fetch_add(1, Ordering::Relaxed);
            return 0;
        }
        let (policy, bypassed, profile_owned): (DnsPrefetchControlPolicy, bool, Option<String>) =
            if let Some(summary) = find_summary_ref(ctx) {
                let pol: DnsPrefetchControlPolicy = summary.get_policy();
                let byp: bool = summary.get_bypassed();
                let prof: Option<String> = if inner.emit_profile_header && !byp {
                    summary.try_get_profile_name().clone()
                } else {
                    None
                };
                (pol, byp, prof)
            } else {
                let (pol, byp, _, prof_ref): ResolvedPathDecision<'_> =
                    self.resolve_path(ctx.get_request().get_path().as_str());
                let prof: Option<String> = if inner.emit_profile_header && !byp {
                    prof_ref.map(str::to_owned)
                } else {
                    None
                };
                (pol, byp, prof)
            };
        let emit_profile: bool = inner.emit_profile_header && !bypassed;
        if bypassed || (!policy.has_any_header() && !emit_profile) {
            stripe.responses_bypassed.fetch_add(1, Ordering::Relaxed);
            return 0;
        }
        let headers: &mut ResponseHeaders = ctx.get_mut_response().get_mut_headers();
        let need_html_check: bool = policy.get_html_only();
        let need_presence_check: bool = !policy.get_overwrite_existing();
        let profile_label: &str = profile_owned
            .as_deref()
            .unwrap_or(inner.default_profile_name.as_ref());
        let mut stamped: u8 = 0;
        let mut preserved: u64 = 0;
        if !need_html_check && headers.capacity() <= SMALL_HEADER_MAP_LIMIT {
            let mut handled: u8 = 0;
            if !headers.is_empty() {
                for (name, values) in headers.iter_mut() {
                    match name.len() {
                        18 => {
                            if policy.get_enable_download_options()
                                && name.eq_ignore_ascii_case(HEADER_X_DOWNLOAD_OPTIONS)
                            {
                                handled |= PRESENT_DOWNLOAD_OPTIONS;
                                apply_header_slot(
                                    values,
                                    VALUE_DOWNLOAD_OPTIONS_NOOPEN,
                                    need_presence_check,
                                    &stripe.download_options_written,
                                    &mut stamped,
                                    &mut preserved,
                                );
                            }
                        }
                        19 => {
                            if emit_profile && name.eq_ignore_ascii_case(HEADER_X_HARDENING_PROFILE)
                            {
                                handled |= PRESENT_HARDENING_PROFILE;
                                apply_header_slot(
                                    values,
                                    profile_label,
                                    need_presence_check,
                                    &stripe.profile_header_written,
                                    &mut stamped,
                                    &mut preserved,
                                );
                            }
                        }
                        20 => {
                            if policy.get_enable_origin_agent_cluster()
                                && name.eq_ignore_ascii_case(HEADER_ORIGIN_AGENT_CLUSTER)
                            {
                                handled |= PRESENT_ORIGIN_AGENT_CLUSTER;
                                apply_header_slot(
                                    values,
                                    VALUE_ORIGIN_AGENT_CLUSTER_TRUE,
                                    need_presence_check,
                                    &stripe.origin_agent_cluster_written,
                                    &mut stamped,
                                    &mut preserved,
                                );
                            }
                        }
                        22 => {
                            if let Some(mode) = policy.get_dns_prefetch()
                                && name.eq_ignore_ascii_case(HEADER_X_DNS_PREFETCH_CONTROL)
                            {
                                handled |= PRESENT_DNS_PREFETCH;
                                apply_header_slot(
                                    values,
                                    mode.as_str(),
                                    need_presence_check,
                                    &stripe.dns_prefetch_written,
                                    &mut stamped,
                                    &mut preserved,
                                );
                            } else if policy.get_enable_nosniff()
                                && name.eq_ignore_ascii_case(HEADER_X_CONTENT_TYPE_OPTIONS)
                            {
                                handled |= PRESENT_NOSNIFF;
                                apply_header_slot(
                                    values,
                                    VALUE_CONTENT_TYPE_OPTIONS_NOSNIFF,
                                    need_presence_check,
                                    &stripe.nosniff_written,
                                    &mut stamped,
                                    &mut preserved,
                                );
                            }
                        }
                        33 => {
                            if let Some(cdp) = policy.get_cross_domain_policy()
                                && name
                                    .eq_ignore_ascii_case(HEADER_X_PERMITTED_CROSS_DOMAIN_POLICIES)
                            {
                                handled |= PRESENT_CROSS_DOMAIN;
                                apply_header_slot(
                                    values,
                                    cdp.as_str(),
                                    need_presence_check,
                                    &stripe.cross_domain_written,
                                    &mut stamped,
                                    &mut preserved,
                                );
                            }
                        }
                        _ => {}
                    }
                }
            }
            if let Some(mode) = policy.get_dns_prefetch()
                && (handled & PRESENT_DNS_PREFETCH) == 0
            {
                insert_header_new(headers, HEADER_X_DNS_PREFETCH_CONTROL, mode.as_str());
                stripe.dns_prefetch_written.fetch_add(1, Ordering::Relaxed);
                stamped += 1;
            }
            if let Some(cdp) = policy.get_cross_domain_policy()
                && (handled & PRESENT_CROSS_DOMAIN) == 0
            {
                insert_header_new(
                    headers,
                    HEADER_X_PERMITTED_CROSS_DOMAIN_POLICIES,
                    cdp.as_str(),
                );
                stripe.cross_domain_written.fetch_add(1, Ordering::Relaxed);
                stamped += 1;
            }
            if policy.get_enable_download_options() && (handled & PRESENT_DOWNLOAD_OPTIONS) == 0 {
                insert_header_new(
                    headers,
                    HEADER_X_DOWNLOAD_OPTIONS,
                    VALUE_DOWNLOAD_OPTIONS_NOOPEN,
                );
                stripe
                    .download_options_written
                    .fetch_add(1, Ordering::Relaxed);
                stamped += 1;
            }
            if policy.get_enable_nosniff() && (handled & PRESENT_NOSNIFF) == 0 {
                insert_header_new(
                    headers,
                    HEADER_X_CONTENT_TYPE_OPTIONS,
                    VALUE_CONTENT_TYPE_OPTIONS_NOSNIFF,
                );
                stripe.nosniff_written.fetch_add(1, Ordering::Relaxed);
                stamped += 1;
            }
            if policy.get_enable_origin_agent_cluster()
                && (handled & PRESENT_ORIGIN_AGENT_CLUSTER) == 0
            {
                insert_header_new(
                    headers,
                    HEADER_ORIGIN_AGENT_CLUSTER,
                    VALUE_ORIGIN_AGENT_CLUSTER_TRUE,
                );
                stripe
                    .origin_agent_cluster_written
                    .fetch_add(1, Ordering::Relaxed);
                stamped += 1;
            }
            if emit_profile && (handled & PRESENT_HARDENING_PROFILE) == 0 {
                insert_header_new(headers, HEADER_X_HARDENING_PROFILE, profile_label);
                stripe
                    .profile_header_written
                    .fetch_add(1, Ordering::Relaxed);
                stamped += 1;
            }
        } else {
            let (present, is_html): ResponseHeaderInspection =
                inspect_response_headers(headers, need_html_check, need_presence_check);
            if need_html_check && !is_html {
                stripe
                    .responses_skipped_non_html
                    .fetch_add(1, Ordering::Relaxed);
                update_summary_outcome_in_place(ctx, true, 0);
                return 0;
            }
            if let Some(mode) = policy.get_dns_prefetch() {
                if need_presence_check && (present & PRESENT_DNS_PREFETCH) != 0 {
                    preserved += 1;
                } else {
                    set_response_header_in_place(
                        headers,
                        HEADER_X_DNS_PREFETCH_CONTROL,
                        mode.as_str(),
                    );
                    stripe.dns_prefetch_written.fetch_add(1, Ordering::Relaxed);
                    stamped += 1;
                }
            }
            if let Some(cdp) = policy.get_cross_domain_policy() {
                if need_presence_check && (present & PRESENT_CROSS_DOMAIN) != 0 {
                    preserved += 1;
                } else {
                    set_response_header_in_place(
                        headers,
                        HEADER_X_PERMITTED_CROSS_DOMAIN_POLICIES,
                        cdp.as_str(),
                    );
                    stripe.cross_domain_written.fetch_add(1, Ordering::Relaxed);
                    stamped += 1;
                }
            }
            if policy.get_enable_download_options() {
                if need_presence_check && (present & PRESENT_DOWNLOAD_OPTIONS) != 0 {
                    preserved += 1;
                } else {
                    set_response_header_in_place(
                        headers,
                        HEADER_X_DOWNLOAD_OPTIONS,
                        VALUE_DOWNLOAD_OPTIONS_NOOPEN,
                    );
                    stripe
                        .download_options_written
                        .fetch_add(1, Ordering::Relaxed);
                    stamped += 1;
                }
            }
            if policy.get_enable_nosniff() {
                if need_presence_check && (present & PRESENT_NOSNIFF) != 0 {
                    preserved += 1;
                } else {
                    set_response_header_in_place(
                        headers,
                        HEADER_X_CONTENT_TYPE_OPTIONS,
                        VALUE_CONTENT_TYPE_OPTIONS_NOSNIFF,
                    );
                    stripe.nosniff_written.fetch_add(1, Ordering::Relaxed);
                    stamped += 1;
                }
            }
            if policy.get_enable_origin_agent_cluster() {
                if need_presence_check && (present & PRESENT_ORIGIN_AGENT_CLUSTER) != 0 {
                    preserved += 1;
                } else {
                    set_response_header_in_place(
                        headers,
                        HEADER_ORIGIN_AGENT_CLUSTER,
                        VALUE_ORIGIN_AGENT_CLUSTER_TRUE,
                    );
                    stripe
                        .origin_agent_cluster_written
                        .fetch_add(1, Ordering::Relaxed);
                    stamped += 1;
                }
            }
            if emit_profile {
                if need_presence_check && (present & PRESENT_HARDENING_PROFILE) != 0 {
                    preserved += 1;
                } else {
                    set_response_header_in_place(
                        headers,
                        HEADER_X_HARDENING_PROFILE,
                        profile_label,
                    );
                    stripe
                        .profile_header_written
                        .fetch_add(1, Ordering::Relaxed);
                    stamped += 1;
                }
            }
        }
        if preserved > 0 {
            stripe
                .existing_headers_preserved
                .fetch_add(preserved, Ordering::Relaxed);
        }
        if stamped > 0 {
            stripe.responses_stamped.fetch_add(1, Ordering::Relaxed);
        }
        update_summary_outcome_in_place(ctx, false, stamped);
        stamped
    }

    /// Aggregates all 32 atomic telemetry stripes into a point-in-time [`DnsPrefetchControlMetricsSnapshot`].
    ///
    /// # Returns
    ///
    /// - `DnsPrefetchControlMetricsSnapshot` - Aggregated telemetry counters.
    #[must_use]
    pub fn metrics(&self) -> DnsPrefetchControlMetricsSnapshot {
        let Self { inner } = self;
        let mut snap: DnsPrefetchControlMetricsSnapshot =
            DnsPrefetchControlMetricsSnapshot::default();
        for stripe in inner.telemetry.iter() {
            snap.total_requests += stripe.total_requests.load(Ordering::Relaxed);
            snap.requests_bypassed += stripe.requests_bypassed.load(Ordering::Relaxed);
            snap.path_rule_matches += stripe.path_rule_matches.load(Ordering::Relaxed);
            snap.responses_checked += stripe.responses_checked.load(Ordering::Relaxed);
            snap.responses_bypassed += stripe.responses_bypassed.load(Ordering::Relaxed);
            snap.responses_skipped_non_html +=
                stripe.responses_skipped_non_html.load(Ordering::Relaxed);
            snap.responses_stamped += stripe.responses_stamped.load(Ordering::Relaxed);
            snap.dns_prefetch_written += stripe.dns_prefetch_written.load(Ordering::Relaxed);
            snap.cross_domain_written += stripe.cross_domain_written.load(Ordering::Relaxed);
            snap.download_options_written +=
                stripe.download_options_written.load(Ordering::Relaxed);
            snap.nosniff_written += stripe.nosniff_written.load(Ordering::Relaxed);
            snap.origin_agent_cluster_written +=
                stripe.origin_agent_cluster_written.load(Ordering::Relaxed);
            snap.profile_header_written += stripe.profile_header_written.load(Ordering::Relaxed);
            snap.existing_headers_preserved +=
                stripe.existing_headers_preserved.load(Ordering::Relaxed);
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
            stripe.responses_checked.store(0, Ordering::Relaxed);
            stripe.responses_bypassed.store(0, Ordering::Relaxed);
            stripe
                .responses_skipped_non_html
                .store(0, Ordering::Relaxed);
            stripe.responses_stamped.store(0, Ordering::Relaxed);
            stripe.dns_prefetch_written.store(0, Ordering::Relaxed);
            stripe.cross_domain_written.store(0, Ordering::Relaxed);
            stripe.download_options_written.store(0, Ordering::Relaxed);
            stripe.nosniff_written.store(0, Ordering::Relaxed);
            stripe
                .origin_agent_cluster_written
                .store(0, Ordering::Relaxed);
            stripe.profile_header_written.store(0, Ordering::Relaxed);
            stripe
                .existing_headers_preserved
                .store(0, Ordering::Relaxed);
        }
    }
}

/// Process-wide lifecycle controller and per-request [`Context`] helper namespace.
impl DnsPrefetchControlPlugin {
    /// Initializes the process-wide [`DnsPrefetchControlEngine`] once for the middleware hooks.
    ///
    /// # Arguments
    ///
    /// - `DnsPrefetchControlConfig` - Declarative plugin configuration.
    ///
    /// # Returns
    ///
    /// - `Result<DnsPrefetchControlEngine, DnsPrefetchControlError>` - Cloned engine handle or error.
    pub fn init(
        config: DnsPrefetchControlConfig,
    ) -> Result<DnsPrefetchControlEngine, DnsPrefetchControlError> {
        let engine: DnsPrefetchControlEngine = DnsPrefetchControlEngine::new(config)?;
        GLOBAL_ENGINE
            .set(engine.clone())
            .map_err(|_: DnsPrefetchControlEngine| DnsPrefetchControlError::AlreadyInitialized)?;
        Ok(engine)
    }

    /// Returns a reference to the initialized global [`DnsPrefetchControlEngine`], if configured.
    ///
    /// # Returns
    ///
    /// - `Option<&'static DnsPrefetchControlEngine>` - Global engine reference.
    #[must_use]
    pub fn engine() -> Option<&'static DnsPrefetchControlEngine> {
        GLOBAL_ENGINE.get()
    }

    /// Reads the per-request [`DnsPrefetchControlSummary`] stored in [`Context`], if present.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<DnsPrefetchControlSummary>` - Cloned summary if stashed on this request.
    #[must_use]
    pub fn get_summary(ctx: &Context) -> Option<DnsPrefetchControlSummary> {
        find_summary_ref(ctx).cloned()
    }

    /// Marks the current request as bypassed so the response hook leaves headers untouched.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    pub fn bypass_for_request(ctx: &mut Context) {
        mutate_or_insert_summary(ctx, |summary: &mut DnsPrefetchControlSummary| {
            summary.set_bypassed(true);
        });
    }

    /// Overrides the effective [`DnsPrefetchControlPolicy`] for the current request.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    /// - `DnsPrefetchControlPolicy` - Replacement hardening policy for this request.
    pub fn override_policy_for_request(ctx: &mut Context, policy: DnsPrefetchControlPolicy) {
        mutate_or_insert_summary(ctx, |summary: &mut DnsPrefetchControlSummary| {
            summary.set_policy(policy);
            summary.set_bypassed(policy.get_bypass());
        });
    }
}

/// Implements [`ServerHook`] for [`DnsPrefetchControlRequestHook`] (`#[request_middleware(-146)]`).
impl ServerHook for DnsPrefetchControlRequestHook {
    /// Synchronously resolves path exclusions and policy overrides with zero future overhead.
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

    /// Constructs [`DnsPrefetchControlRequestHook`].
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

/// Implements [`ServerHook`] for [`DnsPrefetchControlResponseHook`] (`#[response_middleware(-20)]`).
impl ServerHook for DnsPrefetchControlResponseHook {
    /// Synchronously stamps the browser-hardening response header bundle with zero future overhead.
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
            let _: u8 = engine.apply_response(ctx);
        }
        Some(Status::Continue)
    }

    /// Constructs [`DnsPrefetchControlResponseHook`].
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
