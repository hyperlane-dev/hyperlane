use super::*;

/// Implements [`Display`] for [`JsonDepthGuardError`].
impl Display for JsonDepthGuardError {
    /// Formats a human-readable error description.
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
            Self::InvalidMaxDepth(d) => write!(f, "{ERR_INVALID_MAX_DEPTH}{d}"),
            Self::InvalidMaxPayloadBytes(n) => write!(f, "{ERR_INVALID_MAX_PAYLOAD_BYTES}{n}"),
            Self::InvalidRejectStatus(s) => write!(f, "{ERR_INVALID_REJECT_STATUS}{s}"),
            Self::InvalidPath(p) => write!(f, "{ERR_INVALID_PATH}{p}"),
            Self::DuplicatePathRule(p) => write!(f, "{ERR_DUPLICATE_PATH_RULE}{p}"),
            Self::AlreadyInitialized => f.write_str(ERR_ALREADY_INITIALIZED),
        }
    }
}

/// Marks [`JsonDepthGuardError`] as a standard error type.
impl Error for JsonDepthGuardError {}

/// Implements [`Default`] for [`JsonDepthLimits`].
impl Default for JsonDepthLimits {
    /// Constructs default RFC 8259 JSON structural and DoS limits.
    ///
    /// # Returns
    ///
    /// - `Self` - Default limits (`depth = 32`, `256` keys/object, `4096` total keys, `1 MiB` payload).
    fn default() -> Self {
        Self {
            max_depth: DEFAULT_MAX_JSON_DEPTH,
            max_keys_per_object: DEFAULT_MAX_KEYS_PER_OBJECT,
            max_total_keys: DEFAULT_MAX_TOTAL_KEYS,
            max_array_items: DEFAULT_MAX_ARRAY_ITEMS,
            max_string_bytes: DEFAULT_MAX_STRING_BYTES,
            max_payload_bytes: DEFAULT_MAX_PAYLOAD_BYTES,
            reject_duplicate_keys: false,
            strict_syntax: true,
        }
    }
}

/// Fluent builder methods for [`JsonDepthLimits`].
impl JsonDepthLimits {
    /// Sets maximum allowed `{`/`[` nesting depth (`1..=256`).
    ///
    /// # Arguments
    ///
    /// - `u16` - Maximum nesting depth.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated limits.
    #[inline]
    #[must_use]
    pub fn with_max_depth(mut self, max_depth: u16) -> Self {
        self.set_max_depth(max_depth);
        self
    }

    /// Sets maximum allowed keys inside any single JSON object (`0` disables cap).
    ///
    /// # Arguments
    ///
    /// - `u32` - Maximum keys per object.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated limits.
    #[inline]
    #[must_use]
    pub fn with_max_keys_per_object(mut self, max_keys_per_object: u32) -> Self {
        self.set_max_keys_per_object(max_keys_per_object);
        self
    }

    /// Sets maximum total keys across the entire JSON document (`0` disables cap).
    ///
    /// # Arguments
    ///
    /// - `u32` - Maximum total keys.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated limits.
    #[inline]
    #[must_use]
    pub fn with_max_total_keys(mut self, max_total_keys: u32) -> Self {
        self.set_max_total_keys(max_total_keys);
        self
    }

    /// Sets maximum items inside any single JSON array (`0` disables cap).
    ///
    /// # Arguments
    ///
    /// - `u32` - Maximum array items.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated limits.
    #[inline]
    #[must_use]
    pub fn with_max_array_items(mut self, max_array_items: u32) -> Self {
        self.set_max_array_items(max_array_items);
        self
    }

    /// Sets maximum raw content byte length of any single JSON string literal (`0` disables cap).
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum string bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated limits.
    #[inline]
    #[must_use]
    pub fn with_max_string_bytes(mut self, max_string_bytes: usize) -> Self {
        self.set_max_string_bytes(max_string_bytes);
        self
    }

    /// Sets maximum raw JSON payload byte length (`>= 2`).
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum payload bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated limits.
    #[inline]
    #[must_use]
    pub fn with_max_payload_bytes(mut self, max_payload_bytes: usize) -> Self {
        self.set_max_payload_bytes(max_payload_bytes);
        self
    }

    /// Enables or disables strict duplicate-key detection within JSON objects.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether duplicate keys are rejected.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated limits.
    #[inline]
    #[must_use]
    pub fn with_reject_duplicate_keys(mut self, reject_duplicate_keys: bool) -> Self {
        self.set_reject_duplicate_keys(reject_duplicate_keys);
        self
    }

    /// Enables or disables strict RFC 8259 escape and control-character validation.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether strict syntax validation is enabled.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated limits.
    #[inline]
    #[must_use]
    pub fn with_strict_syntax(mut self, strict_syntax: bool) -> Self {
        self.set_strict_syntax(strict_syntax);
        self
    }

    /// Validates that `max_depth` and `max_payload_bytes` are within supported bounds.
    ///
    /// # Returns
    ///
    /// - `Result<(), JsonDepthGuardError>` - `Ok(())` when valid, or validation error.
    pub(crate) fn validate(&self) -> Result<(), JsonDepthGuardError> {
        let max_depth: u16 = self.get_max_depth();
        if max_depth == 0 || max_depth > MAX_SUPPORTED_JSON_DEPTH {
            return Err(JsonDepthGuardError::InvalidMaxDepth(max_depth));
        }
        let max_payload: usize = self.get_max_payload_bytes();
        if max_payload < MIN_PAYLOAD_BYTES {
            return Err(JsonDepthGuardError::InvalidMaxPayloadBytes(max_payload));
        }
        Ok(())
    }
}

/// Constructors and fluent builders for [`JsonDepthPathRule`].
impl JsonDepthPathRule {
    /// Creates a segment-bounded prefix override rule for `prefix`.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Path prefix (leading `/`).
    ///
    /// # Returns
    ///
    /// - `Self` - Enabled prefix rule inheriting global defaults.
    #[must_use]
    pub fn prefix(prefix: impl Into<String>) -> Self {
        Self {
            prefix: prefix.into(),
            exact: false,
            enabled: true,
            limits: None,
            monitor_only: None,
        }
    }

    /// Creates an exact normalized path override rule for `path`.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Exact normalized path (leading `/`).
    ///
    /// # Returns
    ///
    /// - `Self` - Enabled exact path rule inheriting global defaults.
    #[must_use]
    pub fn exact(path: impl Into<String>) -> Self {
        Self {
            prefix: path.into(),
            exact: true,
            enabled: true,
            limits: None,
            monitor_only: None,
        }
    }

    /// Sets whether JSON inspection is enabled on routes matching this rule.
    ///
    /// # Arguments
    ///
    /// - `bool` - Enable flag.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    #[inline]
    #[must_use]
    pub fn with_enabled(mut self, enabled: bool) -> Self {
        self.set_enabled(enabled);
        self
    }

    /// Sets custom [`JsonDepthLimits`] applied on routes matching this rule.
    ///
    /// # Arguments
    ///
    /// - `JsonDepthLimits` - Per-route structural limits.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    #[inline]
    #[must_use]
    pub fn with_limits(mut self, limits: JsonDepthLimits) -> Self {
        self.set_limits(Some(limits));
        self
    }

    /// Sets a per-route `monitor_only` override.
    ///
    /// # Arguments
    ///
    /// - `bool` - Per-route `monitor_only` setting.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    #[inline]
    #[must_use]
    pub fn with_monitor_only(mut self, monitor_only: bool) -> Self {
        self.set_monitor_only(Some(monitor_only));
        self
    }
}

/// Implements [`Default`] for [`JsonDepthGuardConfig`].
impl Default for JsonDepthGuardConfig {
    /// Constructs the default [`JsonDepthGuardConfig`] (`StrictApi`-aligned defaults).
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self {
            enabled: true,
            monitor_only: false,
            limits: JsonDepthLimits::default(),
            path_rules: Vec::new(),
            excluded_paths: Vec::new(),
            excluded_prefixes: Vec::new(),
            require_json_content_type: true,
            emit_headers: false,
            reject_status_code: STATUS_UNPROCESSABLE_ENTITY,
            too_large_status_code: STATUS_PAYLOAD_TOO_LARGE,
            malformed_status_code: STATUS_BAD_REQUEST,
        }
    }
}

/// Presets and fluent configuration builders for [`JsonDepthGuardConfig`].
impl JsonDepthGuardConfig {
    /// Constructs a [`JsonDepthGuardConfig`] from a curated enterprise [`JsonDepthGuardPreset`].
    ///
    /// # Arguments
    ///
    /// - `JsonDepthGuardPreset` - Enterprise deployment preset.
    ///
    /// # Returns
    ///
    /// - `Self` - Configured preset.
    #[must_use]
    pub fn from_preset(preset: JsonDepthGuardPreset) -> Self {
        match preset {
            JsonDepthGuardPreset::StrictApi => Self::strict_api(),
            JsonDepthGuardPreset::GraphqlJsonPayload => Self::graphql_json_payload(),
            JsonDepthGuardPreset::WebhookLenient => Self::webhook_lenient(),
            JsonDepthGuardPreset::PciZeroDupKeys => Self::pci_zero_dup_keys(),
            JsonDepthGuardPreset::MonitorAudit => Self::monitor_audit(),
        }
    }

    /// Enterprise preset #1: strict REST JSON API guard (`depth <= 16`, `256 KiB` cap).
    ///
    /// # Returns
    ///
    /// - `Self` - Strict API configuration.
    #[must_use]
    pub fn strict_api() -> Self {
        Self::default().with_limits(JsonDepthLimits {
            max_depth: PRESET_STRICT_MAX_DEPTH,
            max_keys_per_object: PRESET_STRICT_KEYS_PER_OBJ,
            max_total_keys: PRESET_STRICT_TOTAL_KEYS,
            max_array_items: PRESET_STRICT_ARRAY_ITEMS,
            max_string_bytes: PRESET_STRICT_STRING_BYTES,
            max_payload_bytes: PRESET_STRICT_PAYLOAD_BYTES,
            reject_duplicate_keys: false,
            strict_syntax: true,
        })
    }

    /// Enterprise preset #2: GraphQL-over-JSON payload guard (`depth <= 24`, large query strings, `512 KiB` cap).
    ///
    /// # Returns
    ///
    /// - `Self` - GraphQL JSON payload configuration.
    #[must_use]
    pub fn graphql_json_payload() -> Self {
        Self::default().with_limits(JsonDepthLimits {
            max_depth: PRESET_GQL_MAX_DEPTH,
            max_keys_per_object: PRESET_GQL_KEYS_PER_OBJ,
            max_total_keys: PRESET_GQL_TOTAL_KEYS,
            max_array_items: PRESET_GQL_ARRAY_ITEMS,
            max_string_bytes: PRESET_GQL_STRING_BYTES,
            max_payload_bytes: PRESET_GQL_PAYLOAD_BYTES,
            reject_duplicate_keys: true,
            strict_syntax: true,
        })
    }

    /// Enterprise preset #3: lenient third-party webhook ingestion profile (`depth <= 64`, `4 MiB` cap).
    ///
    /// # Returns
    ///
    /// - `Self` - Webhook-lenient configuration.
    #[must_use]
    pub fn webhook_lenient() -> Self {
        Self::default().with_limits(JsonDepthLimits {
            max_depth: PRESET_WEBHOOK_MAX_DEPTH,
            max_keys_per_object: PRESET_WEBHOOK_KEYS_PER_OBJ,
            max_total_keys: PRESET_WEBHOOK_TOTAL_KEYS,
            max_array_items: PRESET_WEBHOOK_ARRAY_ITEMS,
            max_string_bytes: PRESET_WEBHOOK_STRING_BYTES,
            max_payload_bytes: PRESET_WEBHOOK_PAYLOAD_BYTES,
            reject_duplicate_keys: false,
            strict_syntax: true,
        })
    }

    /// Enterprise preset #4: PCI-DSS / financial API guard with tight depth (`<= 12`) and duplicate-key rejection.
    ///
    /// # Returns
    ///
    /// - `Self` - PCI zero-duplicate-keys configuration.
    #[must_use]
    pub fn pci_zero_dup_keys() -> Self {
        Self::default()
            .with_emit_headers(true)
            .with_limits(JsonDepthLimits {
                max_depth: PRESET_PCI_MAX_DEPTH,
                max_keys_per_object: PRESET_PCI_KEYS_PER_OBJ,
                max_total_keys: PRESET_PCI_TOTAL_KEYS,
                max_array_items: PRESET_PCI_ARRAY_ITEMS,
                max_string_bytes: PRESET_PCI_STRING_BYTES,
                max_payload_bytes: PRESET_PCI_PAYLOAD_BYTES,
                reject_duplicate_keys: true,
                strict_syntax: true,
            })
    }

    /// Enterprise preset #5: non-blocking audit profile (`monitor_only = true`, headers emitted, dup-key audit).
    ///
    /// # Returns
    ///
    /// - `Self` - Monitor audit configuration.
    #[must_use]
    pub fn monitor_audit() -> Self {
        Self::strict_api()
            .with_monitor_only(true)
            .with_emit_headers(true)
            .with_limits(
                Self::strict_api()
                    .get_limits()
                    .with_reject_duplicate_keys(true),
            )
    }

    /// Enables or disables the plugin globally.
    ///
    /// # Arguments
    ///
    /// - `bool` - Global enable flag.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[inline]
    #[must_use]
    pub fn with_enabled(mut self, enabled: bool) -> Self {
        self.set_enabled(enabled);
        self
    }

    /// Enables or disables global `monitor_only` dry-run mode.
    ///
    /// # Arguments
    ///
    /// - `bool` - Monitor-only toggle.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[inline]
    #[must_use]
    pub fn with_monitor_only(mut self, monitor_only: bool) -> Self {
        self.set_monitor_only(monitor_only);
        self
    }

    /// Replaces the default [`JsonDepthLimits`].
    ///
    /// # Arguments
    ///
    /// - `JsonDepthLimits` - Default structural and DoS limits.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[inline]
    #[must_use]
    pub fn with_limits(mut self, limits: JsonDepthLimits) -> Self {
        self.set_limits(limits);
        self
    }

    /// Appends one per-route [`JsonDepthPathRule`] override.
    ///
    /// # Arguments
    ///
    /// - `JsonDepthPathRule` - Route override rule.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_path_rule(mut self, rule: JsonDepthPathRule) -> Self {
        self.get_mut_path_rules().push(rule);
        self
    }

    /// Adds an exact normalized path exclusion.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Excluded exact path.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_excluded_path(mut self, path: impl Into<String>) -> Self {
        self.get_mut_excluded_paths().push(path.into());
        self
    }

    /// Adds a segment-bounded path prefix exclusion.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Excluded path prefix.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_excluded_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.get_mut_excluded_prefixes().push(prefix.into());
        self
    }

    /// Configures whether a JSON `Content-Type` header is required to trigger scanning.
    ///
    /// # Arguments
    ///
    /// - `bool` - When `true`, skips non-JSON requests; when `false`, scans any non-empty body.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[inline]
    #[must_use]
    pub fn with_require_json_content_type(mut self, require: bool) -> Self {
        self.set_require_json_content_type(require);
        self
    }

    /// Enables or disables `X-Json-Guard-Depth` and `X-Json-Guard-Decision` response headers.
    ///
    /// # Arguments
    ///
    /// - `bool` - Header emission toggle.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[inline]
    #[must_use]
    pub fn with_emit_headers(mut self, emit: bool) -> Self {
        self.set_emit_headers(emit);
        self
    }

    /// Sets the HTTP status code emitted for structural/budget/duplicate-key violations (`400`, `413`, or `422`).
    ///
    /// # Arguments
    ///
    /// - `usize` - HTTP status code.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[inline]
    #[must_use]
    pub fn with_reject_status_code(mut self, status: usize) -> Self {
        self.set_reject_status_code(status);
        self
    }

    /// Sets the HTTP status code emitted when `max_payload_bytes` is exceeded (`400`, `413`, or `422`).
    ///
    /// # Arguments
    ///
    /// - `usize` - HTTP status code.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[inline]
    #[must_use]
    pub fn with_too_large_status_code(mut self, status: usize) -> Self {
        self.set_too_large_status_code(status);
        self
    }

    /// Sets the HTTP status code emitted for malformed syntax/escape/control-char violations (`400`, `413`, or `422`).
    ///
    /// # Arguments
    ///
    /// - `usize` - HTTP status code.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[inline]
    #[must_use]
    pub fn with_malformed_status_code(mut self, status: usize) -> Self {
        self.set_malformed_status_code(status);
        self
    }
}

/// Implements [`Debug`] for [`JsonDepthGuardEngine`].
impl Debug for JsonDepthGuardEngine {
    /// Formats a concise diagnostic summary of the compiled engine.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting result.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let Self { inner } = self;
        f.debug_struct(DEBUG_ENGINE_NAME)
            .field(DEBUG_FIELD_ENABLED, &inner.enabled)
            .field(DEBUG_FIELD_MONITOR_ONLY, &inner.policies[0].monitor_only)
            .field(DEBUG_FIELD_MAX_DEPTH, &inner.policies[0].limits.max_depth)
            .field(DEBUG_FIELD_PATH_RULES, &(inner.policies.len() - 1))
            .finish()
    }
}

/// Internal lookup, evaluation, and telemetry helpers on [`JsonDepthGuardEngineInner`].
impl JsonDepthGuardEngineInner {
    /// Returns the calling thread's cache-line-isolated telemetry stripe.
    ///
    /// # Returns
    ///
    /// - `&JsonDepthTelemetryStripe` - Active worker telemetry stripe.
    #[inline(always)]
    pub(crate) fn stripe(&self) -> &JsonDepthTelemetryStripe {
        let Self { telemetry, .. } = self;
        &telemetry[current_telemetry_stripe()]
    }

    /// Checks whether normalized `path` is excluded via exact path or segment-bounded prefix rules.
    ///
    /// # Arguments
    ///
    /// - `&str` - Normalized incoming request path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when excluded.
    #[inline(always)]
    pub(crate) fn is_excluded(&self, path: &str) -> bool {
        let Self {
            has_exclusions,
            excluded_exact,
            excluded_exact_mask,
            excluded_exact_len_mask,
            excluded_exact_has_root,
            excluded_prefixes,
            excluded_prefix_mask,
            excluded_prefix_min_len,
            excluded_prefix_has_root,
            ..
        } = self;
        if !*has_exclusions {
            return false;
        }
        let pb: &[u8] = path.as_bytes();
        let plen: usize = pb.len();
        if !excluded_exact.0.is_empty() || excluded_exact.1.is_some() {
            let exact_possible: bool = if plen <= 1 {
                *excluded_exact_has_root
            } else {
                (*excluded_exact_len_mask & length_mask_bit(plen)) != 0
                    && mask256_contains(excluded_exact_mask, pb[1])
            };
            if exact_possible {
                if let Some(set) = excluded_exact.1.as_ref() {
                    if set.contains(path) {
                        return true;
                    }
                } else {
                    for exact in excluded_exact.0.iter() {
                        if exact.as_ref() == path {
                            return true;
                        }
                    }
                }
            }
        }
        if !excluded_prefixes.is_empty() {
            let prefix_possible: bool = *excluded_prefix_has_root
                || (plen >= *excluded_prefix_min_len
                    && mask256_contains(excluded_prefix_mask, pb[1]));
            if prefix_possible {
                for prefix in excluded_prefixes.iter() {
                    if matches_segment_prefix(path, prefix.as_ref()) {
                        return true;
                    }
                }
            }
        }
        false
    }

    /// Resolves the active [`CompiledPathPolicy`] for normalized `path` (exact > longest prefix > default).
    ///
    /// # Arguments
    ///
    /// - `&str` - Normalized incoming request path.
    ///
    /// # Returns
    ///
    /// - `&CompiledPathPolicy` - Matched compiled route policy or default policy.
    #[inline(always)]
    pub(crate) fn resolve_policy(&self, path: &str) -> &CompiledPathPolicy {
        let Self {
            policies,
            has_path_rules,
            exact_rules,
            exact_rule_mask,
            exact_rule_len_mask,
            exact_rule_root_idx,
            prefix_rules,
            prefix_rule_mask,
            prefix_rule_min_len,
            prefix_rule_has_root,
            ..
        } = self;
        if !*has_path_rules {
            return &policies[0];
        }
        let pb: &[u8] = path.as_bytes();
        let plen: usize = pb.len();
        if !exact_rules.0.is_empty() || exact_rules.1.is_some() || exact_rule_root_idx.is_some() {
            if plen <= 1 {
                if let Some(idx) = *exact_rule_root_idx {
                    return &policies[idx];
                }
            } else if (*exact_rule_len_mask & length_mask_bit(plen)) != 0
                && mask256_contains(exact_rule_mask, pb[1])
            {
                if let Some(map) = exact_rules.1.as_ref() {
                    if let Some(&idx) = map.get(path) {
                        return &policies[idx];
                    }
                } else {
                    for (pat, idx) in exact_rules.0.iter() {
                        if pat.as_ref() == path {
                            return &policies[*idx];
                        }
                    }
                }
            }
        }
        if !prefix_rules.is_empty() {
            let prefix_possible: bool = *prefix_rule_has_root
                || (plen >= *prefix_rule_min_len && mask256_contains(prefix_rule_mask, pb[1]));
            if prefix_possible {
                for rule in prefix_rules.iter() {
                    if matches_segment_prefix(path, rule.prefix.as_ref()) {
                        return &policies[rule.policy_idx];
                    }
                }
            }
        }
        &policies[0]
    }
}

/// Compilation, evaluation, response telemetry, and statistics APIs for [`JsonDepthGuardEngine`].
impl JsonDepthGuardEngine {
    /// Validates and compiles a [`JsonDepthGuardConfig`] into an immutable lock-free engine.
    ///
    /// # Arguments
    ///
    /// - `JsonDepthGuardConfig` - Declarative JSON depth guard configuration.
    ///
    /// # Returns
    ///
    /// - `Result<Self, JsonDepthGuardError>` - Compiled engine or validation error.
    pub fn compile(config: JsonDepthGuardConfig) -> Result<Self, JsonDepthGuardError> {
        config.get_limits().validate()?;
        let reject_status: usize = config.get_reject_status_code();
        if !is_allowed_reject_status(reject_status) {
            return Err(JsonDepthGuardError::InvalidRejectStatus(reject_status));
        }
        let too_large_status: usize = config.get_too_large_status_code();
        if !is_allowed_reject_status(too_large_status) {
            return Err(JsonDepthGuardError::InvalidRejectStatus(too_large_status));
        }
        let malformed_status: usize = config.get_malformed_status_code();
        if !is_allowed_reject_status(malformed_status) {
            return Err(JsonDepthGuardError::InvalidRejectStatus(malformed_status));
        }
        let default_limits: JsonDepthLimits = config.get_limits();
        let default_monitor: bool = config.get_monitor_only();
        let mut policies: Vec<CompiledPathPolicy> =
            Vec::with_capacity(1 + config.get_path_rules().len());
        policies.push(CompiledPathPolicy {
            enabled: config.get_enabled(),
            monitor_only: default_monitor,
            limits: default_limits,
        });
        let mut exact_entries: Vec<(String, usize)> = Vec::new();
        let mut exact_rule_mask: ByteMask256 = [0u64; 4];
        let mut exact_rule_len_mask: u64 = 0;
        let mut exact_rule_root_idx: Option<usize> = None;
        let mut prefix_rules: Vec<CompiledPrefixRule> = Vec::new();
        let mut seen_exact: HashSetXxHash3_64<String> =
            HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
        let mut seen_prefix: HashSetXxHash3_64<String> =
            HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
        for rule in config.get_path_rules() {
            let norm: String = normalize_config_path(rule.get_prefix())?;
            let effective_limits: JsonDepthLimits = rule.get_limits().unwrap_or(default_limits);
            effective_limits.validate()?;
            let policy_idx: usize = policies.len();
            policies.push(CompiledPathPolicy {
                enabled: rule.get_enabled(),
                monitor_only: rule.get_monitor_only().unwrap_or(default_monitor),
                limits: effective_limits,
            });
            if rule.get_exact() {
                if !seen_exact.insert(norm.clone()) {
                    return Err(JsonDepthGuardError::DuplicatePathRule(norm));
                }
                let nb: &[u8] = norm.as_bytes();
                if nb.len() <= 1 {
                    exact_rule_root_idx = Some(policy_idx);
                } else {
                    mask256_insert(&mut exact_rule_mask, nb[1]);
                    exact_rule_len_mask |= length_mask_bit(nb.len());
                    exact_entries.push((norm, policy_idx));
                }
            } else {
                if !seen_prefix.insert(norm.clone()) {
                    return Err(JsonDepthGuardError::DuplicatePathRule(norm));
                }
                prefix_rules.push(CompiledPrefixRule {
                    prefix: norm.into_boxed_str(),
                    policy_idx,
                });
            }
        }
        prefix_rules.sort_by(|a: &CompiledPrefixRule, b: &CompiledPrefixRule| {
            b.prefix
                .len()
                .cmp(&a.prefix.len())
                .then_with(|| a.prefix.cmp(&b.prefix))
        });
        let mut prefix_rule_mask: ByteMask256 = [0u64; 4];
        let mut prefix_rule_min_len: usize = usize::MAX;
        let mut prefix_rule_has_root: bool = false;
        for rule in &prefix_rules {
            let rb: &[u8] = rule.prefix.as_bytes();
            if rb.len() <= 1 {
                prefix_rule_has_root = true;
            } else {
                mask256_insert(&mut prefix_rule_mask, rb[1]);
                prefix_rule_min_len = prefix_rule_min_len.min(rb.len());
            }
        }
        let exact_rules: CompiledExactRules = if exact_entries.len() > EXACT_SMALL_THRESHOLD {
            let mut map: HashMap<String, usize> = HashMap::with_capacity(exact_entries.len());
            for (k, v) in exact_entries {
                let _: Option<usize> = map.insert(k, v);
            }
            (Box::new([]), Some(map))
        } else {
            let small: Vec<(Box<str>, usize)> = exact_entries
                .into_iter()
                .map(|(k, v): (String, usize)| (k.into_boxed_str(), v))
                .collect();
            (small.into_boxed_slice(), None)
        };
        let has_path_rules: bool = !exact_rules.0.is_empty()
            || exact_rules.1.is_some()
            || exact_rule_root_idx.is_some()
            || !prefix_rules.is_empty();
        let mut excl_exact_list: Vec<String> =
            Vec::with_capacity(config.get_excluded_paths().len());
        let mut excluded_exact_mask: ByteMask256 = [0u64; 4];
        let mut excluded_exact_len_mask: u64 = 0;
        let mut excluded_exact_has_root: bool = false;
        for raw in config.get_excluded_paths() {
            let norm: String = normalize_config_path(raw)?;
            let nb: &[u8] = norm.as_bytes();
            if nb.len() <= 1 {
                excluded_exact_has_root = true;
            } else {
                mask256_insert(&mut excluded_exact_mask, nb[1]);
                excluded_exact_len_mask |= length_mask_bit(nb.len());
            }
            excl_exact_list.push(norm);
        }
        let excluded_exact: CompiledExactExclusions =
            if excl_exact_list.len() > EXACT_SMALL_THRESHOLD {
                let mut set: HashSetXxHash3_64<String> =
                    HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
                for p in excl_exact_list {
                    let _: bool = set.insert(p);
                }
                (Box::new([]), Some(set))
            } else {
                let small: Vec<Box<str>> = excl_exact_list
                    .into_iter()
                    .map(String::into_boxed_str)
                    .collect();
                (small.into_boxed_slice(), None)
            };
        let mut excluded_prefixes_raw: Vec<String> =
            Vec::with_capacity(config.get_excluded_prefixes().len());
        let mut excluded_prefix_mask: ByteMask256 = [0u64; 4];
        let mut excluded_prefix_min_len: usize = usize::MAX;
        let mut excluded_prefix_has_root: bool = false;
        for raw in config.get_excluded_prefixes() {
            let norm: String = normalize_config_path(raw)?;
            let nb: &[u8] = norm.as_bytes();
            if nb.len() <= 1 {
                excluded_prefix_has_root = true;
            } else {
                mask256_insert(&mut excluded_prefix_mask, nb[1]);
                excluded_prefix_min_len = excluded_prefix_min_len.min(nb.len());
            }
            excluded_prefixes_raw.push(norm);
        }
        excluded_prefixes_raw
            .sort_by(|a: &String, b: &String| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        let excluded_prefixes: Vec<Box<str>> = excluded_prefixes_raw
            .into_iter()
            .map(String::into_boxed_str)
            .collect();
        let has_exclusions: bool = !excluded_exact.0.is_empty()
            || excluded_exact.1.is_some()
            || !excluded_prefixes.is_empty();
        let frozen_wires: [FrozenWirePair; VIOLATION_VARIANT_COUNT] = from_fn(|idx: usize| {
            let viol: JsonDepthViolation = violation_from_index(idx);
            let status: usize =
                violation_status_code(viol, reject_status, too_large_status, malformed_status);
            build_frozen_wire_pair(status, violation_body(viol))
        });
        let skipped_summary_arc: ArcAnySendSync = Arc::new(JsonDepthGuardSummary {
            decision: JsonDepthDecision::Skipped,
            violation: None,
            max_depth_seen: 0,
            total_keys: 0,
            payload_bytes: 0,
            monitor_only: false,
            bypassed: false,
        });
        let bypassed_summary_arc: ArcAnySendSync = Arc::new(JsonDepthGuardSummary {
            decision: JsonDepthDecision::Bypassed,
            violation: None,
            max_depth_seen: 0,
            total_keys: 0,
            payload_bytes: 0,
            monitor_only: false,
            bypassed: true,
        });
        let telemetry: Box<[JsonDepthTelemetryStripe; TELEMETRY_STRIPES]> =
            Box::new(from_fn(|_: usize| JsonDepthTelemetryStripe::default()));
        Ok(Self {
            inner: Arc::new(JsonDepthGuardEngineInner {
                enabled: config.get_enabled(),
                require_json_content_type: config.get_require_json_content_type(),
                emit_headers: config.get_emit_headers(),
                reject_status_code: reject_status,
                too_large_status_code: too_large_status,
                malformed_status_code: malformed_status,
                policies: policies.into_boxed_slice(),
                has_path_rules,
                exact_rules,
                exact_rule_mask,
                exact_rule_len_mask,
                exact_rule_root_idx,
                prefix_rules: prefix_rules.into_boxed_slice(),
                prefix_rule_mask,
                prefix_rule_min_len,
                prefix_rule_has_root,
                has_exclusions,
                excluded_exact,
                excluded_exact_mask,
                excluded_exact_len_mask,
                excluded_exact_has_root,
                excluded_prefixes: excluded_prefixes.into_boxed_slice(),
                excluded_prefix_mask,
                excluded_prefix_min_len,
                excluded_prefix_has_root,
                frozen_wires,
                skipped_summary_arc,
                bypassed_summary_arc,
                telemetry,
            }),
        })
    }

    /// Evaluates the incoming request synchronously with zero heap allocation on the hot path.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Result<JsonDepthGuardSummary, JsonDepthGuardSummary>` - `Ok(summary)` to continue or `Err(summary)` when blocked.
    #[inline]
    pub fn evaluate_request(
        &self,
        ctx: &mut Context,
    ) -> Result<JsonDepthGuardSummary, JsonDepthGuardSummary> {
        let Self { inner } = self;
        let stripe: &JsonDepthTelemetryStripe = inner.stripe();
        stripe.total_requests.fetch_add(1, Ordering::Relaxed);
        if !inner.enabled {
            stripe.skipped.fetch_add(1, Ordering::Relaxed);
            store_summary_ref(ctx, &inner.skipped_summary_arc);
            return Ok(JsonDepthGuardSummary {
                decision: JsonDepthDecision::Skipped,
                ..JsonDepthGuardSummary::default()
            });
        }
        if let Some(existing) = load_summary(ctx)
            && existing.get_bypassed()
        {
            stripe.bypassed.fetch_add(1, Ordering::Relaxed);
            return Ok(existing);
        }
        let path: &str = normalize_request_path(ctx.get_request().get_path().as_str());
        if inner.is_excluded(path) {
            stripe.bypassed.fetch_add(1, Ordering::Relaxed);
            store_summary_ref(ctx, &inner.bypassed_summary_arc);
            return Ok(JsonDepthGuardSummary {
                decision: JsonDepthDecision::Bypassed,
                bypassed: true,
                ..JsonDepthGuardSummary::default()
            });
        }
        let policy: &CompiledPathPolicy = inner.resolve_policy(path);
        if !policy.enabled {
            stripe.bypassed.fetch_add(1, Ordering::Relaxed);
            store_summary_ref(ctx, &inner.bypassed_summary_arc);
            return Ok(JsonDepthGuardSummary {
                decision: JsonDepthDecision::Bypassed,
                bypassed: true,
                ..JsonDepthGuardSummary::default()
            });
        }
        let body: &[u8] = ctx.get_request().get_body();
        if inner.require_json_content_type {
            let ct_is_json: bool =
                request_content_type(ctx.get_request()).is_some_and(is_json_content_type);
            if !ct_is_json || body.is_empty() {
                stripe.skipped.fetch_add(1, Ordering::Relaxed);
                store_summary_ref(ctx, &inner.skipped_summary_arc);
                return Ok(JsonDepthGuardSummary {
                    decision: JsonDepthDecision::Skipped,
                    ..JsonDepthGuardSummary::default()
                });
            }
        } else if body.is_empty() {
            stripe.skipped.fetch_add(1, Ordering::Relaxed);
            store_summary_ref(ctx, &inner.skipped_summary_arc);
            return Ok(JsonDepthGuardSummary {
                decision: JsonDepthDecision::Skipped,
                ..JsonDepthGuardSummary::default()
            });
        }
        let scan: JsonScanMetrics = scan_json_payload(body, policy.limits);
        stripe
            .total_bytes_scanned
            .fetch_add(scan.payload_bytes as u64, Ordering::Relaxed);
        let Some(viol) = scan.violation else {
            stripe.allowed.fetch_add(1, Ordering::Relaxed);
            let summary: JsonDepthGuardSummary = JsonDepthGuardSummary {
                decision: JsonDepthDecision::Allow,
                violation: None,
                max_depth_seen: scan.max_depth_seen,
                total_keys: scan.total_keys,
                payload_bytes: scan.payload_bytes,
                monitor_only: policy.monitor_only,
                bypassed: false,
            };
            store_summary(ctx, summary);
            return Ok(summary);
        };
        stripe.violations[violation_index(viol)].fetch_add(1, Ordering::Relaxed);
        if policy.monitor_only {
            stripe.monitored.fetch_add(1, Ordering::Relaxed);
            let summary: JsonDepthGuardSummary = JsonDepthGuardSummary {
                decision: JsonDepthDecision::Monitored,
                violation: Some(viol),
                max_depth_seen: scan.max_depth_seen,
                total_keys: scan.total_keys,
                payload_bytes: scan.payload_bytes,
                monitor_only: true,
                bypassed: false,
            };
            store_summary(ctx, summary);
            return Ok(summary);
        }
        stripe.blocked.fetch_add(1, Ordering::Relaxed);
        let summary: JsonDepthGuardSummary = JsonDepthGuardSummary {
            decision: JsonDepthDecision::Blocked,
            violation: Some(viol),
            max_depth_seen: scan.max_depth_seen,
            total_keys: scan.total_keys,
            payload_bytes: scan.payload_bytes,
            monitor_only: false,
            bypassed: false,
        };
        store_summary(ctx, summary);
        Err(summary)
    }

    /// Emits `X-Json-Guard-Depth` and `X-Json-Guard-Decision` telemetry headers onto `ctx` when `emit_headers` is enabled.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when telemetry headers were written.
    #[inline]
    pub fn apply_response(&self, ctx: &mut Context) -> bool {
        let Self { inner } = self;
        if !inner.enabled || !inner.emit_headers {
            return false;
        }
        let Some(summary) = load_summary(ctx) else {
            return false;
        };
        let mut depth_buf: DecimalStackBuf = [const { MaybeUninit::uninit() }; DECIMAL_STACK_CAP];
        let depth_str: &str =
            format_usize_stack(usize::from(summary.get_max_depth_seen()), &mut depth_buf);
        let decision_str: &str = decision_label(summary.get_decision());
        write_guard_response_headers(ctx.get_mut_response(), depth_str, decision_str);
        true
    }

    /// Writes the frozen HTTP/1.1 `400`/`413`/`422` rejection frame (full or `HEAD`) or HTTP/2+ structured response.
    ///
    /// # Arguments
    ///
    /// - `JsonDepthViolation` - Detected JSON guard violation.
    /// - `&mut Stream` - Active Hyperlane client stream.
    /// - `&mut Context` - Active Hyperlane context.
    pub async fn send_rejection(
        &self,
        violation: JsonDepthViolation,
        stream: &mut Stream,
        ctx: &mut Context,
    ) {
        let Self { inner } = self;
        let vidx: usize = violation_index(violation);
        let is_head: bool = ctx.get_request().get_method().is_head();
        if ctx.get_request().get_version().is_http1_1() {
            let wire: &[u8] = if is_head {
                inner.frozen_wires[vidx].1.as_ref()
            } else {
                inner.frozen_wires[vidx].0.as_ref()
            };
            let _: Result<(), ResponseError> = stream.try_send(wire).await;
            return;
        }
        let status: usize = violation_status_code(
            violation,
            inner.reject_status_code,
            inner.too_large_status_code,
            inner.malformed_status_code,
        );
        let body: &str = violation_body(violation);
        let resp: &mut Response = ctx.get_mut_response();
        let _: &mut Response = resp
            .set_status_code(status)
            .set_header(CONTENT_TYPE, CONTENT_TYPE_APPLICATION_JSON);
        if is_head {
            let _: &mut Response = resp.set_body(Vec::new());
        } else {
            let _: &mut Response = resp.set_body(body.as_bytes());
        }
        let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
    }

    /// Aggregates a point-in-time snapshot across all 32 cache-line-aligned atomic telemetry stripes.
    ///
    /// # Returns
    ///
    /// - `JsonDepthGuardStats` - Summed telemetry counters.
    #[must_use]
    pub fn stats(&self) -> JsonDepthGuardStats {
        let Self { inner } = self;
        let mut snap: JsonDepthGuardStats = JsonDepthGuardStats::default();
        for stripe in inner.telemetry.iter() {
            snap.total_requests += stripe.total_requests.load(Ordering::Relaxed);
            snap.allowed += stripe.allowed.load(Ordering::Relaxed);
            snap.skipped += stripe.skipped.load(Ordering::Relaxed);
            snap.bypassed += stripe.bypassed.load(Ordering::Relaxed);
            snap.blocked += stripe.blocked.load(Ordering::Relaxed);
            snap.monitored += stripe.monitored.load(Ordering::Relaxed);
            snap.violations_depth += stripe.violations[0].load(Ordering::Relaxed);
            snap.violations_keys_per_object += stripe.violations[1].load(Ordering::Relaxed);
            snap.violations_total_keys += stripe.violations[2].load(Ordering::Relaxed);
            snap.violations_array_items += stripe.violations[3].load(Ordering::Relaxed);
            snap.violations_string_bytes += stripe.violations[4].load(Ordering::Relaxed);
            snap.violations_payload_bytes += stripe.violations[5].load(Ordering::Relaxed);
            snap.violations_duplicate_key += stripe.violations[6].load(Ordering::Relaxed);
            snap.violations_control_char += stripe.violations[7].load(Ordering::Relaxed);
            snap.violations_escape += stripe.violations[8].load(Ordering::Relaxed);
            snap.violations_syntax += stripe.violations[9].load(Ordering::Relaxed);
            snap.total_bytes_scanned += stripe.total_bytes_scanned.load(Ordering::Relaxed);
        }
        snap
    }
}

/// Process-wide lifecycle controller, standalone scanner, and [`Context`] helper facade.
impl JsonDepthGuardPlugin {
    /// Compiles and installs the process-wide [`JsonDepthGuardEngine`] singleton once before server startup.
    ///
    /// # Arguments
    ///
    /// - `JsonDepthGuardConfig` - Declarative JSON depth guard configuration.
    ///
    /// # Returns
    ///
    /// - `Result<JsonDepthGuardEngine, JsonDepthGuardError>` - Installed engine handle or validation/duplicate error.
    pub fn init(config: JsonDepthGuardConfig) -> Result<JsonDepthGuardEngine, JsonDepthGuardError> {
        let engine: JsonDepthGuardEngine = JsonDepthGuardEngine::compile(config)?;
        GLOBAL_ENGINE
            .set(engine.clone())
            .map_err(|_: JsonDepthGuardEngine| JsonDepthGuardError::AlreadyInitialized)?;
        Ok(engine)
    }

    /// Returns a cloned handle to the globally installed [`JsonDepthGuardEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<JsonDepthGuardEngine>` - Global engine handle or `None`.
    #[inline(always)]
    #[must_use]
    pub fn engine() -> Option<JsonDepthGuardEngine> {
        GLOBAL_ENGINE.get().cloned()
    }

    /// Aggregates telemetry counters from the global engine, or returns zeroed defaults when uninitialized.
    ///
    /// # Returns
    ///
    /// - `JsonDepthGuardStats` - Aggregated telemetry counters.
    #[must_use]
    pub fn stats() -> JsonDepthGuardStats {
        GLOBAL_ENGINE
            .get()
            .map_or_else(JsonDepthGuardStats::default, JsonDepthGuardEngine::stats)
    }

    /// Retrieves the per-request [`JsonDepthGuardSummary`] stored on `ctx`, if present.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<JsonDepthGuardSummary>` - Recorded summary or `None`.
    #[inline(always)]
    #[must_use]
    pub fn summary(ctx: &Context) -> Option<JsonDepthGuardSummary> {
        load_summary(ctx)
    }

    /// Marks the active request in `ctx` to bypass JSON depth/structural scanning.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    #[inline]
    pub fn bypass_request(ctx: &mut Context) {
        store_summary(
            ctx,
            JsonDepthGuardSummary {
                decision: JsonDepthDecision::Bypassed,
                bypassed: true,
                ..JsonDepthGuardSummary::default()
            },
        );
    }

    /// Scans a raw JSON byte slice standalone against `limits` without allocating a DOM.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Raw JSON payload bytes.
    /// - `JsonDepthLimits` - Structural, budget, and syntax limits.
    ///
    /// # Returns
    ///
    /// - `JsonScanMetrics` - Observed structural metrics and first violation, if any.
    #[inline]
    #[must_use]
    pub fn scan_bytes(bytes: &[u8], limits: JsonDepthLimits) -> JsonScanMetrics {
        scan_json_payload(bytes, limits)
    }
}

/// Implements [`ServerHook`] for [`JsonDepthGuardRequestHook`] (`#[request_middleware(-184)]`).
impl ServerHook for JsonDepthGuardRequestHook {
    /// Constructs a zero-sized request hook instance.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Zero-future synchronous fast path avoiding async state machines for uninitialized, skipped,
    /// bypassed, monitored, and allowed JSON requests.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when permitted, or `None` to flush rejection asynchronously.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = GLOBAL_ENGINE.get() else {
            return Some(Status::Continue);
        };
        if engine.evaluate_request(ctx).is_ok() {
            return Some(Status::Continue);
        }
        None
    }

    /// Writes the deferred HTTP/1.1 `400`/`413`/`422` rejection frame (or evaluates directly if invoked async).
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - [`Status::Reject`] on violation, or [`Status::Continue`] when permitted/uninitialized.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(engine) = GLOBAL_ENGINE.get() else {
            return Status::Continue;
        };
        if let Some(summary) = load_summary(ctx)
            && summary.get_decision() == JsonDepthDecision::Blocked
        {
            engine
                .send_rejection(
                    summary
                        .get_violation()
                        .unwrap_or(JsonDepthViolation::MalformedSyntax),
                    stream,
                    ctx,
                )
                .await;
            return Status::Reject;
        }
        if let Err(blocked) = engine.evaluate_request(ctx) {
            engine
                .send_rejection(
                    blocked
                        .get_violation()
                        .unwrap_or(JsonDepthViolation::MalformedSyntax),
                    stream,
                    ctx,
                )
                .await;
            return Status::Reject;
        }
        Status::Continue
    }
}

/// Implements [`ServerHook`] for [`JsonDepthGuardResponseHook`] (`#[response_middleware(-92)]`).
impl ServerHook for JsonDepthGuardResponseHook {
    /// Constructs a zero-sized response hook instance.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Zero-future synchronous fast path emitting optional `X-Json-Guard-Depth` and `X-Json-Guard-Decision` headers.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        if let Some(engine) = GLOBAL_ENGINE.get() {
            let _: bool = engine.apply_response(ctx);
        }
        Some(Status::Continue)
    }

    /// Asynchronous fallback delegating directly to [`JsonDepthGuardEngine::apply_response`].
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always [`Status::Continue`].
    async fn handle(self, _: &mut Stream, ctx: &mut Context) -> Status {
        if let Some(engine) = GLOBAL_ENGINE.get() {
            let _: bool = engine.apply_response(ctx);
        }
        Status::Continue
    }
}
