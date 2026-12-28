use super::*;

/// Human-readable formatting for [`QueryLimitGuardError`].
impl Display for QueryLimitGuardError {
    /// Writes a diagnostic description of the query limit guard error.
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
            Self::InvalidPath(path) => write!(f, "{ERR_INVALID_PATH_PREFIX}{path}"),
            Self::InvalidKey(key) => write!(f, "{ERR_INVALID_KEY_PREFIX}{key}"),
            Self::DuplicatePathRule(path) => write!(f, "{ERR_DUPLICATE_PATH_RULE_PREFIX}{path}"),
            Self::AlreadyInitialized => f.write_str(ERR_ALREADY_INITIALIZED),
        }
    }
}

/// Standard error trait implementation for [`QueryLimitGuardError`].
impl Error for QueryLimitGuardError {}

/// Helper methods for [`QueryLimitGuardViolation`].
impl QueryLimitGuardViolation {
    /// Returns the HTTP status code associated with this violation (`400`, `414`, or `422`).
    ///
    /// # Returns
    ///
    /// - `usize` - HTTP status code.
    #[inline(always)]
    pub fn status_code(self) -> usize {
        violation_meta(self).0
    }
}

/// Helper methods for [`QueryLimitGuardAction`].
impl QueryLimitGuardAction {
    /// Returns the lowercased `X-Query-Guard-Status` header value for this action.
    ///
    /// # Returns
    ///
    /// - `&'static str` - Status header value token.
    #[inline(always)]
    pub fn as_header_value(self) -> &'static str {
        action_status_str(self)
    }
}

/// Builder methods for [`QueryLimitPathRule`].
impl QueryLimitPathRule {
    /// Creates an enabled path override rule for `prefix` inheriting all unset budgets from global defaults.
    ///
    /// # Arguments
    ///
    /// - `S` - Segment-bounded URL path prefix starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - New path override rule.
    pub fn new<S>(prefix: S) -> Self
    where
        S: Into<String>,
    {
        Self {
            prefix: prefix.into(),
            enabled: true,
            monitor_only: None,
            max_query_bytes: None,
            max_param_count: None,
            max_key_bytes: None,
            max_value_bytes: None,
            max_nesting_depth: None,
            duplicate_policy: None,
            reject_control_chars: None,
            reject_malformed_percent: None,
        }
    }

    /// Creates a path rule that bypasses query guard inspection for matching paths.
    ///
    /// # Arguments
    ///
    /// - `S` - Segment-bounded URL path prefix starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Disabled bypass path rule.
    pub fn disabled<S>(prefix: S) -> Self
    where
        S: Into<String>,
    {
        Self::new(prefix).with_enabled(false)
    }

    /// Sets whether guard inspection is active for this path rule.
    ///
    /// # Arguments
    ///
    /// - `bool` - Enable flag.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    pub fn with_enabled(mut self, enabled: bool) -> Self {
        self.set_enabled(enabled);
        self
    }

    /// Overrides the audit-only toggle for matching paths.
    ///
    /// # Arguments
    ///
    /// - `bool` - Per-rule `monitor_only` setting.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    pub fn with_monitor_only(mut self, monitor_only: bool) -> Self {
        self.set_monitor_only(Some(monitor_only));
        self
    }

    /// Overrides the maximum query string byte length (`0` = unlimited).
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum query bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    pub fn with_max_query_bytes(mut self, bytes: usize) -> Self {
        self.set_max_query_bytes(Some(bytes));
        self
    }

    /// Overrides the maximum parameter count (`0` = unlimited).
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum parameter occurrences.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    pub fn with_max_param_count(mut self, count: usize) -> Self {
        self.set_max_param_count(Some(count));
        self
    }

    /// Overrides the maximum single parameter key byte length (`0` = unlimited).
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum key bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    pub fn with_max_key_bytes(mut self, bytes: usize) -> Self {
        self.set_max_key_bytes(Some(bytes));
        self
    }

    /// Overrides the maximum single parameter value byte length (`0` = unlimited).
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum value bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    pub fn with_max_value_bytes(mut self, bytes: usize) -> Self {
        self.set_max_value_bytes(Some(bytes));
        self
    }

    /// Overrides the maximum bracket nesting depth (`0` = unlimited).
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum nesting depth.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    pub fn with_max_nesting_depth(mut self, depth: usize) -> Self {
        self.set_max_nesting_depth(Some(depth));
        self
    }

    /// Overrides the duplicate-key HPP policy for matching paths.
    ///
    /// # Arguments
    ///
    /// - `DuplicateKeyPolicy` - Per-rule HPP policy.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    pub fn with_duplicate_policy(mut self, policy: DuplicateKeyPolicy) -> Self {
        self.set_duplicate_policy(Some(policy));
        self
    }

    /// Overrides control-character smuggling detection for matching paths.
    ///
    /// # Arguments
    ///
    /// - `bool` - Control-character rejection toggle.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    pub fn with_reject_control_chars(mut self, reject: bool) -> Self {
        self.set_reject_control_chars(Some(reject));
        self
    }

    /// Overrides malformed `%XX` percent-encoding detection for matching paths.
    ///
    /// # Arguments
    ///
    /// - `bool` - Malformed percent-encoding rejection toggle.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    pub fn with_reject_malformed_percent(mut self, reject: bool) -> Self {
        self.set_reject_malformed_percent(Some(reject));
        self
    }
}

/// Safe default enterprise query limits for [`QueryLimitGuardConfig`].
impl Default for QueryLimitGuardConfig {
    /// Returns balanced enterprise defaults (`4 KiB` query, `64` params, `128B` key, `1 KiB` value, depth `4`, CTL + `%XX` guards on).
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self {
            enabled: true,
            monitor_only: false,
            max_query_bytes: DEFAULT_MAX_QUERY_BYTES,
            max_param_count: DEFAULT_MAX_PARAM_COUNT,
            max_key_bytes: DEFAULT_MAX_KEY_BYTES,
            max_value_bytes: DEFAULT_MAX_VALUE_BYTES,
            max_nesting_depth: DEFAULT_MAX_NESTING_DEPTH,
            duplicate_policy: DuplicateKeyPolicy::Allow,
            duplicate_allowlist: Vec::new(),
            forbidden_keys: Vec::new(),
            required_keys: Vec::new(),
            reject_control_chars: true,
            reject_malformed_percent: true,
            emit_status_header: false,
            path_rules: Vec::new(),
            excluded_paths: Vec::new(),
            excluded_prefixes: Vec::new(),
        }
    }
}

/// Presets and fluent builder APIs for [`QueryLimitGuardConfig`].
impl QueryLimitGuardConfig {
    /// Constructs a configuration from one of the five curated [`QueryLimitGuardPreset`] profiles.
    ///
    /// # Arguments
    ///
    /// - `QueryLimitGuardPreset` - Enterprise preset profile.
    ///
    /// # Returns
    ///
    /// - `Self` - Preset configuration.
    pub fn preset(preset: QueryLimitGuardPreset) -> Self {
        match preset {
            QueryLimitGuardPreset::StrictApi => Self::strict_api(),
            QueryLimitGuardPreset::HppRejectDuplicates => Self::hpp_reject_duplicates(),
            QueryLimitGuardPreset::SearchLenient => Self::search_lenient(),
            QueryLimitGuardPreset::GatewayEdge => Self::gateway_edge(),
            QueryLimitGuardPreset::MonitorAudit => Self::monitor_audit(),
        }
    }

    /// Strict API preset (`2 KiB` query, `32` params, `64B` key, `512B` value, depth `3`, HPP `Reject`, status header on).
    ///
    /// # Returns
    ///
    /// - `Self` - Strict API configuration.
    pub fn strict_api() -> Self {
        Self::default()
            .with_max_query_bytes(STRICT_MAX_QUERY_BYTES)
            .with_max_param_count(STRICT_MAX_PARAM_COUNT)
            .with_max_key_bytes(STRICT_MAX_KEY_BYTES)
            .with_max_value_bytes(STRICT_MAX_VALUE_BYTES)
            .with_max_nesting_depth(STRICT_MAX_NESTING_DEPTH)
            .with_duplicate_policy(DuplicateKeyPolicy::Reject)
            .with_emit_status_header(true)
    }

    /// Dedicated HTTP Parameter Pollution defense preset rejecting all duplicate keys.
    ///
    /// # Returns
    ///
    /// - `Self` - HPP-reject configuration.
    pub fn hpp_reject_duplicates() -> Self {
        Self::default().with_duplicate_policy(DuplicateKeyPolicy::Reject)
    }

    /// Relaxed search/filter endpoint preset (`8 KiB` query, `128` params, `2 KiB` value, depth `6`, HPP `Allow`).
    ///
    /// # Returns
    ///
    /// - `Self` - Search-lenient configuration.
    pub fn search_lenient() -> Self {
        Self::default()
            .with_max_query_bytes(SEARCH_MAX_QUERY_BYTES)
            .with_max_param_count(SEARCH_MAX_PARAM_COUNT)
            .with_max_value_bytes(SEARCH_MAX_VALUE_BYTES)
            .with_max_nesting_depth(SEARCH_MAX_NESTING_DEPTH)
            .with_duplicate_policy(DuplicateKeyPolicy::Allow)
    }

    /// Gateway edge preset (`4 KiB` query, `48` params, `96B` key, `AllowListedOnly` HPP, status header on).
    ///
    /// # Returns
    ///
    /// - `Self` - Gateway edge configuration.
    pub fn gateway_edge() -> Self {
        Self::default()
            .with_max_param_count(GATEWAY_MAX_PARAM_COUNT)
            .with_max_key_bytes(GATEWAY_MAX_KEY_BYTES)
            .with_duplicate_policy(DuplicateKeyPolicy::AllowListedOnly)
            .with_emit_status_header(true)
    }

    /// Audit-only monitor preset enforcing strict thresholds without rejecting traffic.
    ///
    /// # Returns
    ///
    /// - `Self` - Monitor audit configuration.
    pub fn monitor_audit() -> Self {
        Self::strict_api().with_monitor_only(true)
    }

    /// Enables or disables query limit guard inspection globally.
    ///
    /// # Arguments
    ///
    /// - `bool` - Enable flag.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_enabled(mut self, enabled: bool) -> Self {
        self.set_enabled(enabled);
        self
    }

    /// Enables or disables dry-run audit mode globally.
    ///
    /// # Arguments
    ///
    /// - `bool` - Audit-only toggle.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_monitor_only(mut self, monitor_only: bool) -> Self {
        self.set_monitor_only(monitor_only);
        self
    }

    /// Sets the maximum total query string byte length (`0` = unlimited).
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum query bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_query_bytes(mut self, bytes: usize) -> Self {
        self.set_max_query_bytes(bytes);
        self
    }

    /// Sets the maximum total query parameter occurrences (`0` = unlimited).
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum parameter count.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_param_count(mut self, count: usize) -> Self {
        self.set_max_param_count(count);
        self
    }

    /// Sets the maximum byte length of any single parameter key (`0` = unlimited).
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum key bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_key_bytes(mut self, bytes: usize) -> Self {
        self.set_max_key_bytes(bytes);
        self
    }

    /// Sets the maximum byte length of any single parameter value (`0` = unlimited).
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum value bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_value_bytes(mut self, bytes: usize) -> Self {
        self.set_max_value_bytes(bytes);
        self
    }

    /// Sets the maximum bracket nesting depth such as `a[b][c]` (`0` = unlimited).
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum nesting depth.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_nesting_depth(mut self, depth: usize) -> Self {
        self.set_max_nesting_depth(depth);
        self
    }

    /// Sets the duplicate-key HTTP Parameter Pollution policy.
    ///
    /// # Arguments
    ///
    /// - `DuplicateKeyPolicy` - Duplicate-key handling policy.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_duplicate_policy(mut self, policy: DuplicateKeyPolicy) -> Self {
        self.set_duplicate_policy(policy);
        self
    }

    /// Appends a key allowed to repeat under [`DuplicateKeyPolicy::AllowListedOnly`].
    ///
    /// # Arguments
    ///
    /// - `S` - Allowlisted parameter key name.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_duplicate_allowlist_key<S>(mut self, key: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_duplicate_allowlist().push(key.into());
        self
    }

    /// Sets all keys allowed to repeat under [`DuplicateKeyPolicy::AllowListedOnly`].
    ///
    /// # Arguments
    ///
    /// - `I` - Iterable of allowlisted key names.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_duplicate_allowlist<I, S>(mut self, keys: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.set_duplicate_allowlist(keys.into_iter().map(Into::into).collect());
        self
    }

    /// Appends a forbidden query parameter key unconditionally rejected when present.
    ///
    /// # Arguments
    ///
    /// - `S` - Forbidden parameter key name.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_forbidden_key<S>(mut self, key: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_forbidden_keys().push(key.into());
        self
    }

    /// Sets all forbidden query parameter keys.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterable of forbidden key names.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_forbidden_keys<I, S>(mut self, keys: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.set_forbidden_keys(keys.into_iter().map(Into::into).collect());
        self
    }

    /// Appends a required query parameter key that must be present on non-bypassed requests.
    ///
    /// # Arguments
    ///
    /// - `S` - Required parameter key name.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_required_key<S>(mut self, key: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_required_keys().push(key.into());
        self
    }

    /// Sets all required query parameter keys.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterable of required key names.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_required_keys<I, S>(mut self, keys: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.set_required_keys(keys.into_iter().map(Into::into).collect());
        self
    }

    /// Controls whether C0/NUL/CR/LF/DEL control characters are rejected.
    ///
    /// # Arguments
    ///
    /// - `bool` - Control-character rejection flag.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_reject_control_chars(mut self, reject: bool) -> Self {
        self.set_reject_control_chars(reject);
        self
    }

    /// Controls whether malformed or truncated `%XX` percent-encoding sequences are rejected.
    ///
    /// # Arguments
    ///
    /// - `bool` - Malformed percent-encoding rejection flag.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_reject_malformed_percent(mut self, reject: bool) -> Self {
        self.set_reject_malformed_percent(reject);
        self
    }

    /// Controls whether `X-Query-Guard-Status` is emitted on outgoing responses.
    ///
    /// # Arguments
    ///
    /// - `bool` - Response status header toggle.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_emit_status_header(mut self, emit: bool) -> Self {
        self.set_emit_status_header(emit);
        self
    }

    /// Appends a segment-bounded path override rule.
    ///
    /// # Arguments
    ///
    /// - `QueryLimitPathRule` - Path override rule.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_path_rule(mut self, rule: QueryLimitPathRule) -> Self {
        self.get_mut_path_rules().push(rule);
        self
    }

    /// Appends an exact normalized request path excluded from inspection.
    ///
    /// # Arguments
    ///
    /// - `S` - Exact excluded path starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_excluded_path<S>(mut self, path: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_excluded_paths().push(path.into());
        self
    }

    /// Sets all exact request paths excluded from inspection.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterable of exact paths starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_excluded_paths<I, S>(mut self, paths: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.set_excluded_paths(paths.into_iter().map(Into::into).collect());
        self
    }

    /// Appends a segment-bounded request path prefix excluded from inspection.
    ///
    /// # Arguments
    ///
    /// - `S` - Excluded path prefix starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_excluded_prefix<S>(mut self, prefix: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_excluded_prefixes().push(prefix.into());
        self
    }

    /// Sets all segment-bounded request path prefixes excluded from inspection.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterable of excluded path prefixes starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_excluded_prefixes<I, S>(mut self, prefixes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.set_excluded_prefixes(prefixes.into_iter().map(Into::into).collect());
        self
    }
}

/// Zero-allocation stack-resident `XxHash3_64` open-addressed duplicate-key table.
impl<'a> StackDupKeyTable<'a> {
    /// Creates an empty stack-resident duplicate-key table without initializing slot payloads.
    ///
    /// # Returns
    ///
    /// - `Self` - Empty table.
    #[inline(always)]
    pub(crate) fn new() -> Self {
        Self {
            slots: [const { MaybeUninit::uninit() }; DUP_TABLE_SLOTS],
            occupied_mask: 0,
            inline_len: 0,
            overflow: None,
        }
    }

    /// Inserts `key` and returns `true` if `key` was not previously seen, or `false` if duplicate.
    ///
    /// # Arguments
    ///
    /// - `&'a str` - Borrowed query parameter key slice.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when first occurrence, `false` when duplicate.
    #[inline]
    pub(crate) fn insert_is_new(&mut self, key: &'a str) -> bool {
        let Self {
            slots,
            occupied_mask,
            inline_len,
            overflow,
        } = self;
        if let Some(set) = overflow {
            return set.insert(key);
        }
        let hash: u64 = hash_key_xxh3(key.as_bytes());
        let mut idx: usize = (hash as usize) & DUP_TABLE_MASK;
        while (*occupied_mask & (1u64 << idx)) != 0 {
            // SAFETY: Bit `idx` in `occupied_mask` is set only after `slots[idx].write(...)`.
            let existing_key: &'a str = unsafe { slots[idx].assume_init() };
            if existing_key == key {
                return false;
            }
            idx = (idx + 1) & DUP_TABLE_MASK;
        }
        if *inline_len < DUP_TABLE_MAX_INLINE {
            slots[idx].write(key);
            *occupied_mask |= 1u64 << idx;
            *inline_len += 1;
            return true;
        }
        let mut set: HashSetXxHash3_64<&'a str> = HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
        let mut rem: u64 = *occupied_mask;
        while rem != 0 {
            let bit: usize = rem.trailing_zeros() as usize;
            rem &= rem - 1;
            // SAFETY: Every set bit in `occupied_mask` corresponds to an initialized slot.
            let existing_key: &'a str = unsafe { slots[bit].assume_init() };
            let _: bool = set.insert(existing_key);
        }
        let _: bool = set.insert(key);
        *overflow = Some(set);
        true
    }
}

/// Concise debug summary of [`QueryLimitGuardEngine`].
impl Debug for QueryLimitGuardEngine {
    /// Formats key engine configuration metadata.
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
            .field(DEBUG_FIELD_ENABLED, &inner.default_rule.enabled)
            .field(DEBUG_FIELD_MONITOR_ONLY, &inner.default_rule.monitor_only)
            .field(DEBUG_FIELD_PATH_RULES, &inner.path_rules.len())
            .finish()
    }
}

/// Core compilation, zero-alloc query validation, frozen HTTP/1.1 wire enforcement, and telemetry for [`QueryLimitGuardEngine`].
impl QueryLimitGuardEngine {
    /// Validates and compiles `config` into an immutable zero-allocation [`QueryLimitGuardEngine`].
    ///
    /// # Arguments
    ///
    /// - `QueryLimitGuardConfig` - Declarative configuration.
    ///
    /// # Returns
    ///
    /// - `QueryLimitGuardResult<Self>` - Compiled engine or validation error.
    pub fn compile(config: QueryLimitGuardConfig) -> QueryLimitGuardResult<Self> {
        let default_rule: CompiledQueryRule = CompiledQueryRule {
            prefix: String::new().into_boxed_str(),
            enabled: config.get_enabled(),
            monitor_only: config.get_monitor_only(),
            max_query_bytes: config.get_max_query_bytes(),
            max_param_count: config.get_max_param_count(),
            max_key_bytes: config.get_max_key_bytes(),
            max_value_bytes: config.get_max_value_bytes(),
            max_nesting_depth: config.get_max_nesting_depth(),
            duplicate_policy: config.get_duplicate_policy(),
            reject_control_chars: config.get_reject_control_chars(),
            reject_malformed_percent: config.get_reject_malformed_percent(),
        };
        let mut seen_rule_prefixes: HashSetXxHash3_64<String> =
            HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
        let mut path_rules: Vec<CompiledQueryRule> =
            Vec::with_capacity(config.get_path_rules().len());
        for rule in config.get_path_rules() {
            let norm: String = normalize_path(rule.get_prefix())?;
            if !seen_rule_prefixes.insert(norm.clone()) {
                return Err(QueryLimitGuardError::DuplicatePathRule(norm));
            }
            path_rules.push(CompiledQueryRule {
                prefix: norm.into_boxed_str(),
                enabled: rule.get_enabled(),
                monitor_only: rule.get_monitor_only().unwrap_or(default_rule.monitor_only),
                max_query_bytes: rule
                    .get_max_query_bytes()
                    .unwrap_or(default_rule.max_query_bytes),
                max_param_count: rule
                    .get_max_param_count()
                    .unwrap_or(default_rule.max_param_count),
                max_key_bytes: rule
                    .get_max_key_bytes()
                    .unwrap_or(default_rule.max_key_bytes),
                max_value_bytes: rule
                    .get_max_value_bytes()
                    .unwrap_or(default_rule.max_value_bytes),
                max_nesting_depth: rule
                    .get_max_nesting_depth()
                    .unwrap_or(default_rule.max_nesting_depth),
                duplicate_policy: rule
                    .get_duplicate_policy()
                    .unwrap_or(default_rule.duplicate_policy),
                reject_control_chars: rule
                    .get_reject_control_chars()
                    .unwrap_or(default_rule.reject_control_chars),
                reject_malformed_percent: rule
                    .get_reject_malformed_percent()
                    .unwrap_or(default_rule.reject_malformed_percent),
            });
        }
        path_rules.sort_by_key(|r: &CompiledQueryRule| Reverse(r.prefix.len()));
        let rule_prefixes: Vec<Box<str>> = path_rules
            .iter()
            .map(|r: &CompiledQueryRule| r.prefix.clone())
            .collect();
        let (path_rule_first_mask, has_root_path_rule): PrefixFilterMask =
            build_prefix_mask(&rule_prefixes);

        let mut dup_allow_vec: Vec<String> =
            Vec::with_capacity(config.get_duplicate_allowlist().len());
        for key in config.get_duplicate_allowlist() {
            dup_allow_vec.push(validate_key_name(key)?);
        }
        let (dup_allow_small, dup_allow_set): CompiledStringSet = compile_string_set(dup_allow_vec);
        let has_dup_allowlist: bool = !dup_allow_small.is_empty() || dup_allow_set.is_some();

        let mut forbidden_vec: Vec<String> = Vec::with_capacity(config.get_forbidden_keys().len());
        let mut forbidden_len_mask: u64 = 0;
        for key in config.get_forbidden_keys() {
            let valid: String = validate_key_name(key)?;
            forbidden_len_mask |= len_bit(valid.len());
            forbidden_vec.push(valid);
        }
        let (forbidden_small, forbidden_set): CompiledStringSet = compile_string_set(forbidden_vec);
        let has_forbidden_keys: bool = !forbidden_small.is_empty() || forbidden_set.is_some();

        let mut req_seen: HashSetXxHash3_64<String> =
            HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
        let mut req_vec: Vec<Box<str>> = Vec::with_capacity(config.get_required_keys().len());
        let mut required_len_mask: u64 = 0;
        for key in config.get_required_keys() {
            let valid: String = validate_key_name(key)?;
            if req_seen.insert(valid.clone()) {
                required_len_mask |= len_bit(valid.len());
                req_vec.push(valid.into_boxed_str());
            }
        }
        let required_keys: Box<[Box<str>]> = req_vec.into_boxed_slice();

        let mut excl_exact_vec: Vec<String> = Vec::with_capacity(config.get_excluded_paths().len());
        let mut excluded_exact_len_mask: u64 = 0;
        let mut excluded_first_mask: [u64; 4] = [0u64; 4];
        let mut has_root_exclusion: bool = false;
        for path in config.get_excluded_paths() {
            let norm: String = normalize_path(path)?;
            let nb: &[u8] = norm.as_bytes();
            excluded_exact_len_mask |= len_bit(nb.len());
            if nb.len() == 1 {
                has_root_exclusion = true;
            } else {
                mask256_set(&mut excluded_first_mask, nb[1]);
            }
            excl_exact_vec.push(norm);
        }
        let (excluded_small, excluded_set): CompiledStringSet = compile_string_set(excl_exact_vec);

        let mut excl_pref_seen: HashSetXxHash3_64<String> =
            HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
        let mut excl_pref_vec: Vec<Box<str>> =
            Vec::with_capacity(config.get_excluded_prefixes().len());
        for prefix in config.get_excluded_prefixes() {
            let norm: String = normalize_path(prefix)?;
            if excl_pref_seen.insert(norm.clone()) {
                let nb: &[u8] = norm.as_bytes();
                if nb.len() == 1 {
                    has_root_exclusion = true;
                } else {
                    mask256_set(&mut excluded_first_mask, nb[1]);
                }
                excl_pref_vec.push(norm.into_boxed_str());
            }
        }
        let excluded_prefixes: Box<[Box<str>]> = excl_pref_vec.into_boxed_slice();
        let has_exclusions: bool =
            !excluded_small.is_empty() || excluded_set.is_some() || !excluded_prefixes.is_empty();

        let emit_status_header: bool = config.get_emit_status_header();
        let wire_400: Box<[u8]> =
            bake_wire_frame(WIRE_400_STATUS, BODY_400_JSON, emit_status_header, false);
        let wire_400_head: Box<[u8]> =
            bake_wire_frame(WIRE_400_STATUS, BODY_400_JSON, emit_status_header, true);
        let wire_414: Box<[u8]> =
            bake_wire_frame(WIRE_414_STATUS, BODY_414_JSON, emit_status_header, false);
        let wire_414_head: Box<[u8]> =
            bake_wire_frame(WIRE_414_STATUS, BODY_414_JSON, emit_status_header, true);
        let wire_422: Box<[u8]> =
            bake_wire_frame(WIRE_422_STATUS, BODY_422_JSON, emit_status_header, false);
        let wire_422_head: Box<[u8]> =
            bake_wire_frame(WIRE_422_STATUS, BODY_422_JSON, emit_status_header, true);
        let telemetry: Box<[QueryLimitGuardTelemetryStripe; TELEMETRY_STRIPE_COUNT]> =
            Box::new(from_fn(|_: usize| {
                QueryLimitGuardTelemetryStripe::default()
            }));

        Ok(Self {
            inner: Arc::new(QueryLimitGuardEngineInner {
                default_rule,
                path_rules: path_rules.into_boxed_slice(),
                path_rule_first_mask,
                has_root_path_rule,
                dup_allow_small,
                dup_allow_set,
                has_dup_allowlist,
                forbidden_small,
                forbidden_set,
                forbidden_len_mask,
                has_forbidden_keys,
                required_keys,
                required_len_mask,
                emit_status_header,
                excluded_small,
                excluded_set,
                excluded_exact_len_mask,
                excluded_prefixes,
                excluded_first_mask,
                has_root_exclusion,
                has_exclusions,
                wire_400,
                wire_400_head,
                wire_414,
                wire_414_head,
                wire_422,
                wire_422_head,
                telemetry,
            }),
        })
    }

    /// Checks whether `path` is excluded by exact or segment-bounded prefix rules.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when bypassed.
    #[inline]
    pub(crate) fn is_path_excluded(&self, path: &str) -> bool {
        let Self { inner } = self;
        if !inner.has_exclusions {
            return false;
        }
        let pb: &[u8] = path.as_bytes();
        let plen: usize = pb.len();
        if !inner.has_root_exclusion
            && (plen < 2 || !mask256_contains(&inner.excluded_first_mask, pb[1]))
        {
            return false;
        }
        if (inner.excluded_exact_len_mask & len_bit(plen)) != 0
            && string_set_contains(&inner.excluded_small, &inner.excluded_set, path)
        {
            return true;
        }
        for prefix in inner.excluded_prefixes.iter() {
            if path_matches_prefix(path, prefix.as_ref()) {
                return true;
            }
        }
        false
    }

    /// Resolves the active [`CompiledQueryRule`] for `path` longest-prefix first using the 256-bit prefilter mask.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `&CompiledQueryRule` - Matched path rule or global default rule.
    #[inline]
    pub(crate) fn resolve_rule(&self, path: &str) -> &CompiledQueryRule {
        let Self { inner } = self;
        if inner.path_rules.is_empty() {
            return &inner.default_rule;
        }
        let pb: &[u8] = path.as_bytes();
        if !inner.has_root_path_rule
            && (pb.len() < 2 || !mask256_contains(&inner.path_rule_first_mask, pb[1]))
        {
            return &inner.default_rule;
        }
        for rule in inner.path_rules.iter() {
            if path_matches_prefix(path, rule.prefix.as_ref()) {
                return rule;
            }
        }
        &inner.default_rule
    }

    /// Reports whether `key` is forbidden by the configured denylist.
    ///
    /// # Arguments
    ///
    /// - `&str` - Parameter key name.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when forbidden.
    #[inline(always)]
    pub(crate) fn is_forbidden_key(&self, key: &str) -> bool {
        let Self { inner } = self;
        if !inner.has_forbidden_keys {
            return false;
        }
        if (inner.forbidden_len_mask & len_bit(key.len())) == 0 {
            return false;
        }
        string_set_contains(&inner.forbidden_small, &inner.forbidden_set, key)
    }

    /// Reports whether `key` is explicitly allowed to repeat under [`DuplicateKeyPolicy::AllowListedOnly`].
    ///
    /// # Arguments
    ///
    /// - `&str` - Repeated parameter key name.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when duplicate occurrences are allowlisted.
    #[inline(always)]
    pub(crate) fn is_duplicate_allowed(&self, key: &str) -> bool {
        let Self { inner } = self;
        if !inner.has_dup_allowlist {
            return false;
        }
        string_set_contains(&inner.dup_allow_small, &inner.dup_allow_set, key)
    }

    /// Checks whether a duplicate key violates `policy`.
    ///
    /// # Arguments
    ///
    /// - `DuplicateKeyPolicy` - Active duplicate-key policy.
    /// - `&str` - Repeated key name.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the duplicate key must be rejected.
    #[inline(always)]
    pub(crate) fn is_duplicate_violation(&self, policy: DuplicateKeyPolicy, key: &str) -> bool {
        match policy {
            DuplicateKeyPolicy::Allow => false,
            DuplicateKeyPolicy::Reject => true,
            DuplicateKeyPolicy::AllowListedOnly => !self.is_duplicate_allowed(key),
        }
    }

    /// Marks `key` as seen in the required-keys tracker (stack `u64` bitmask for up to 64 keys).
    ///
    /// # Arguments
    ///
    /// - `&str` - Parameter key name.
    /// - `&mut u64` - Stack bitmask for the first 64 required keys.
    /// - `&mut [bool]` - Overflow presence slice when >64 required keys exist.
    #[inline]
    fn mark_required_key(&self, key: &str, req_mask: &mut u64, req_overflow: &mut [bool]) {
        let Self { inner } = self;
        let klen: usize = key.len();
        if (inner.required_len_mask & len_bit(klen)) == 0 {
            return;
        }
        for (idx, req_key) in inner.required_keys.iter().enumerate() {
            if req_key.len() == klen && req_key.as_ref() == key {
                if idx < REQUIRED_MASK_MAX_KEYS {
                    *req_mask |= 1u64 << idx;
                } else {
                    req_overflow[idx - REQUIRED_MASK_MAX_KEYS] = true;
                }
                return;
            }
        }
    }

    /// Returns `true` when every configured required key was observed during scanning.
    ///
    /// # Arguments
    ///
    /// - `u64` - Observed bitmask for the first 64 required keys.
    /// - `&[bool]` - Overflow presence slice when >64 required keys exist.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when all required keys are present.
    #[inline]
    fn all_required_seen(&self, req_mask: u64, req_overflow: &[bool]) -> bool {
        let Self { inner } = self;
        let total: usize = inner.required_keys.len();
        let low_count: usize = total.min(REQUIRED_MASK_MAX_KEYS);
        let expected_mask: u64 = if low_count == REQUIRED_MASK_MAX_KEYS {
            u64::MAX
        } else {
            (1u64 << low_count) - 1
        };
        if (req_mask & expected_mask) != expected_mask {
            return false;
        }
        for &seen in req_overflow {
            if !seen {
                return false;
            }
        }
        true
    }

    /// Records telemetry counters for a completed [`QueryLimitSummary`] outcome.
    ///
    /// # Arguments
    ///
    /// - `&QueryLimitSummary` - Completed evaluation summary.
    #[inline(always)]
    fn record_telemetry(&self, summary: &QueryLimitSummary) {
        let Self { inner } = self;
        let stripe: &QueryLimitGuardTelemetryStripe = &inner.telemetry[current_stripe_idx()];
        match summary.action {
            QueryLimitGuardAction::Allowed => {
                stripe.allowed_total.fetch_add(1, Ordering::Relaxed);
            }
            QueryLimitGuardAction::Monitored => {
                stripe.monitored_total.fetch_add(1, Ordering::Relaxed);
            }
            QueryLimitGuardAction::Bypassed => {
                stripe.bypassed_total.fetch_add(1, Ordering::Relaxed);
            }
            QueryLimitGuardAction::Rejected => {
                let violation: QueryLimitGuardViolation = summary
                    .violation
                    .unwrap_or(QueryLimitGuardViolation::TooManyParams);
                match violation.status_code() {
                    414 => {
                        stripe.rejected_414_total.fetch_add(1, Ordering::Relaxed);
                    }
                    400 => {
                        stripe.rejected_400_total.fetch_add(1, Ordering::Relaxed);
                    }
                    _ => {
                        stripe.rejected_422_total.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }
    }

    /// Evaluates a raw HTTP query string (with or without leading `?`) in a single zero-allocation pass.
    ///
    /// Uses 16-byte SIMD delimiter/hazard scanning and a stack-allocated 64-slot `XxHash3_64`
    /// duplicate-key table (zero heap allocations for up to 48 distinct keys).
    ///
    /// # Arguments
    ///
    /// - `&str` - Request path used for exclusion and path-rule resolution.
    /// - `&str` - Raw query string slice (leading `?` is stripped automatically if present).
    ///
    /// # Returns
    ///
    /// - `QueryLimitSummary` - Detailed evaluation verdict and counters.
    pub fn validate_raw_query(&self, path: &str, raw_query: &str) -> QueryLimitSummary {
        let Self { inner } = self;
        if self.is_path_excluded(path) {
            return QueryLimitSummary {
                action: QueryLimitGuardAction::Bypassed,
                ..QueryLimitSummary::default()
            };
        }
        let rule: &CompiledQueryRule = self.resolve_rule(path);
        if !rule.enabled {
            return QueryLimitSummary {
                action: QueryLimitGuardAction::Bypassed,
                ..QueryLimitSummary::default()
            };
        }
        let query: &str = if raw_query.as_bytes().first().copied() == Some(BYTE_QUESTION) {
            &raw_query[1..]
        } else {
            raw_query
        };
        let bytes: &[u8] = query.as_bytes();
        let query_bytes: usize = bytes.len();
        if rule.max_query_bytes > 0 && query_bytes > rule.max_query_bytes {
            return self.finalize_violation(
                rule,
                query_bytes,
                0,
                0,
                0,
                QueryLimitGuardViolation::QueryTooLong,
            );
        }
        if query_bytes == 0 {
            if !inner.required_keys.is_empty() {
                return self.finalize_violation(
                    rule,
                    0,
                    0,
                    0,
                    0,
                    QueryLimitGuardViolation::MissingRequiredKey,
                );
            }
            return QueryLimitSummary {
                action: QueryLimitGuardAction::Allowed,
                ..QueryLimitSummary::default()
            };
        }

        let track_dups: bool = rule.duplicate_policy != DuplicateKeyPolicy::Allow;
        let mut dup_table: StackDupKeyTable<'_> = StackDupKeyTable::new();
        let has_required: bool = !inner.required_keys.is_empty();
        let mut req_mask: u64 = 0;
        let mut req_overflow: Vec<bool> = if inner.required_keys.len() > REQUIRED_MASK_MAX_KEYS {
            vec![false; inner.required_keys.len() - REQUIRED_MASK_MAX_KEYS]
        } else {
            Vec::new()
        };

        let mut param_count: usize = 0;
        let mut max_observed_depth: usize = 0;
        let mut duplicate_count: usize = 0;
        let mut pos: usize = 0;

        while pos < query_bytes {
            let pair_start: usize = pos;
            let mut eq_pos: Option<usize> = None;
            let mut key_depth: usize = 0;
            let mut scan: usize = pos;

            while scan < query_bytes {
                let rel: usize = find_query_special_simd(&bytes[scan..]);
                scan += rel;
                if scan >= query_bytes {
                    break;
                }
                let b: u8 = bytes[scan];
                if b == BYTE_AMP {
                    break;
                }
                if b == BYTE_EQ {
                    if eq_pos.is_none() {
                        eq_pos = Some(scan);
                    }
                    scan += 1;
                    continue;
                }
                if b < BYTE_SPACE || b == BYTE_DEL {
                    if rule.reject_control_chars {
                        return self.finalize_violation(
                            rule,
                            query_bytes,
                            param_count + 1,
                            max_observed_depth,
                            duplicate_count,
                            QueryLimitGuardViolation::ControlCharDetected,
                        );
                    }
                    scan += 1;
                    continue;
                }
                if b == BYTE_PERCENT {
                    if rule.reject_malformed_percent
                        && (scan + 2 >= query_bytes
                            || HEX_DIGIT_LUT[bytes[scan + 1] as usize] == 0
                            || HEX_DIGIT_LUT[bytes[scan + 2] as usize] == 0)
                    {
                        return self.finalize_violation(
                            rule,
                            query_bytes,
                            param_count + 1,
                            max_observed_depth,
                            duplicate_count,
                            QueryLimitGuardViolation::MalformedPercentEncoding,
                        );
                    }
                    scan += 1;
                    continue;
                }
                if b == BYTE_LBRACKET && eq_pos.is_none() {
                    key_depth += 1;
                    if rule.max_nesting_depth > 0 && key_depth > rule.max_nesting_depth {
                        return self.finalize_violation(
                            rule,
                            query_bytes,
                            param_count + 1,
                            key_depth,
                            duplicate_count,
                            QueryLimitGuardViolation::NestingDepthExceeded,
                        );
                    }
                }
                scan += 1;
            }

            let pair_end: usize = scan;
            pos = if scan < query_bytes { scan + 1 } else { scan };
            if pair_end == pair_start {
                continue;
            }

            param_count += 1;
            if key_depth > max_observed_depth {
                max_observed_depth = key_depth;
            }
            if rule.max_param_count > 0 && param_count > rule.max_param_count {
                return self.finalize_violation(
                    rule,
                    query_bytes,
                    param_count,
                    max_observed_depth,
                    duplicate_count,
                    QueryLimitGuardViolation::TooManyParams,
                );
            }

            let (key_str, val_len): (&str, usize) = match eq_pos {
                Some(eq) => (&query[pair_start..eq], pair_end - (eq + 1)),
                None => (&query[pair_start..pair_end], 0),
            };
            if rule.max_key_bytes > 0 && key_str.len() > rule.max_key_bytes {
                return self.finalize_violation(
                    rule,
                    query_bytes,
                    param_count,
                    max_observed_depth,
                    duplicate_count,
                    QueryLimitGuardViolation::KeyTooLong,
                );
            }
            if rule.max_value_bytes > 0 && val_len > rule.max_value_bytes {
                return self.finalize_violation(
                    rule,
                    query_bytes,
                    param_count,
                    max_observed_depth,
                    duplicate_count,
                    QueryLimitGuardViolation::ValueTooLong,
                );
            }
            if self.is_forbidden_key(key_str) {
                return self.finalize_violation(
                    rule,
                    query_bytes,
                    param_count,
                    max_observed_depth,
                    duplicate_count,
                    QueryLimitGuardViolation::ForbiddenKeyDetected,
                );
            }
            if has_required {
                self.mark_required_key(key_str, &mut req_mask, &mut req_overflow);
            }
            if track_dups && !dup_table.insert_is_new(key_str) {
                duplicate_count += 1;
                if self.is_duplicate_violation(rule.duplicate_policy, key_str) {
                    return self.finalize_violation(
                        rule,
                        query_bytes,
                        param_count,
                        max_observed_depth,
                        duplicate_count,
                        QueryLimitGuardViolation::DuplicateKeyRejected,
                    );
                }
            }
        }

        if has_required && !self.all_required_seen(req_mask, &req_overflow) {
            return self.finalize_violation(
                rule,
                query_bytes,
                param_count,
                max_observed_depth,
                duplicate_count,
                QueryLimitGuardViolation::MissingRequiredKey,
            );
        }

        QueryLimitSummary {
            query_bytes,
            param_count,
            max_observed_depth,
            duplicate_count,
            action: QueryLimitGuardAction::Allowed,
            violation: None,
        }
    }

    /// Evaluates a parsed Hyperlane [`Request`] against all configured query limits and HPP policies.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    ///
    /// # Returns
    ///
    /// - `QueryLimitSummary` - Detailed evaluation verdict and counters.
    pub fn evaluate_parsed_request(&self, request: &Request) -> QueryLimitSummary {
        let Self { inner } = self;
        let path: &str = request.get_path();
        if self.is_path_excluded(path) {
            return QueryLimitSummary {
                action: QueryLimitGuardAction::Bypassed,
                ..QueryLimitSummary::default()
            };
        }
        let rule: &CompiledQueryRule = self.resolve_rule(path);
        if !rule.enabled {
            return QueryLimitSummary {
                action: QueryLimitGuardAction::Bypassed,
                ..QueryLimitSummary::default()
            };
        }
        let querys: &RequestQuerys = request.get_querys();
        if querys.is_empty() {
            if !inner.required_keys.is_empty() {
                return self.finalize_violation(
                    rule,
                    0,
                    0,
                    0,
                    0,
                    QueryLimitGuardViolation::MissingRequiredKey,
                );
            }
            return QueryLimitSummary {
                action: QueryLimitGuardAction::Allowed,
                ..QueryLimitSummary::default()
            };
        }

        let has_required: bool = !inner.required_keys.is_empty();
        let mut req_mask: u64 = 0;
        let mut req_overflow: Vec<bool> = if inner.required_keys.len() > REQUIRED_MASK_MAX_KEYS {
            vec![false; inner.required_keys.len() - REQUIRED_MASK_MAX_KEYS]
        } else {
            Vec::new()
        };

        let mut query_bytes: usize = 0;
        let mut param_count: usize = 0;
        let mut max_observed_depth: usize = 0;
        let mut duplicate_count: usize = 0;

        for (key, vals) in querys {
            let key_len: usize = key.len();
            if rule.max_key_bytes > 0 && key_len > rule.max_key_bytes {
                return self.finalize_violation(
                    rule,
                    query_bytes,
                    param_count + 1,
                    max_observed_depth,
                    duplicate_count,
                    QueryLimitGuardViolation::KeyTooLong,
                );
            }
            if self.is_forbidden_key(key.as_str()) {
                return self.finalize_violation(
                    rule,
                    query_bytes,
                    param_count + 1,
                    max_observed_depth,
                    duplicate_count,
                    QueryLimitGuardViolation::ForbiddenKeyDetected,
                );
            }
            match inspect_key_hazards(
                key.as_bytes(),
                rule.reject_control_chars,
                rule.reject_malformed_percent,
                rule.max_nesting_depth,
            ) {
                Ok(depth) => {
                    if depth > max_observed_depth {
                        max_observed_depth = depth;
                    }
                }
                Err(violation) => {
                    return self.finalize_violation(
                        rule,
                        query_bytes,
                        param_count + 1,
                        max_observed_depth,
                        duplicate_count,
                        violation,
                    );
                }
            }
            if has_required {
                self.mark_required_key(key.as_str(), &mut req_mask, &mut req_overflow);
            }

            let occurrences: usize = vals.len().max(1);
            if occurrences > 1 {
                let dups: usize = occurrences - 1;
                duplicate_count += dups;
                if self.is_duplicate_violation(rule.duplicate_policy, key.as_str()) {
                    return self.finalize_violation(
                        rule,
                        query_bytes,
                        param_count + occurrences,
                        max_observed_depth,
                        duplicate_count,
                        QueryLimitGuardViolation::DuplicateKeyRejected,
                    );
                }
            }

            if vals.is_empty() {
                if param_count > 0 {
                    query_bytes += 1;
                }
                query_bytes += key_len;
                param_count += 1;
                if rule.max_param_count > 0 && param_count > rule.max_param_count {
                    return self.finalize_violation(
                        rule,
                        query_bytes,
                        param_count,
                        max_observed_depth,
                        duplicate_count,
                        QueryLimitGuardViolation::TooManyParams,
                    );
                }
                if rule.max_query_bytes > 0 && query_bytes > rule.max_query_bytes {
                    return self.finalize_violation(
                        rule,
                        query_bytes,
                        param_count,
                        max_observed_depth,
                        duplicate_count,
                        QueryLimitGuardViolation::QueryTooLong,
                    );
                }
            } else {
                for val in vals {
                    let val_len: usize = val.len();
                    if rule.max_value_bytes > 0 && val_len > rule.max_value_bytes {
                        return self.finalize_violation(
                            rule,
                            query_bytes,
                            param_count + 1,
                            max_observed_depth,
                            duplicate_count,
                            QueryLimitGuardViolation::ValueTooLong,
                        );
                    }
                    if let Err(violation) = inspect_value_hazards(
                        val.as_bytes(),
                        rule.reject_control_chars,
                        rule.reject_malformed_percent,
                    ) {
                        return self.finalize_violation(
                            rule,
                            query_bytes,
                            param_count + 1,
                            max_observed_depth,
                            duplicate_count,
                            violation,
                        );
                    }
                    if param_count > 0 {
                        query_bytes += 1;
                    }
                    query_bytes += key_len + 1 + val_len;
                    param_count += 1;
                    if rule.max_param_count > 0 && param_count > rule.max_param_count {
                        return self.finalize_violation(
                            rule,
                            query_bytes,
                            param_count,
                            max_observed_depth,
                            duplicate_count,
                            QueryLimitGuardViolation::TooManyParams,
                        );
                    }
                    if rule.max_query_bytes > 0 && query_bytes > rule.max_query_bytes {
                        return self.finalize_violation(
                            rule,
                            query_bytes,
                            param_count,
                            max_observed_depth,
                            duplicate_count,
                            QueryLimitGuardViolation::QueryTooLong,
                        );
                    }
                }
            }
        }

        if has_required && !self.all_required_seen(req_mask, &req_overflow) {
            return self.finalize_violation(
                rule,
                query_bytes,
                param_count,
                max_observed_depth,
                duplicate_count,
                QueryLimitGuardViolation::MissingRequiredKey,
            );
        }

        QueryLimitSummary {
            query_bytes,
            param_count,
            max_observed_depth,
            duplicate_count,
            action: QueryLimitGuardAction::Allowed,
            violation: None,
        }
    }

    /// Constructs a rejected or monitored [`QueryLimitSummary`] based on `rule.monitor_only`.
    ///
    /// # Arguments
    ///
    /// - `&CompiledQueryRule` - Active compiled rule.
    /// - `usize` - Evaluated query bytes.
    /// - `usize` - Evaluated parameter count.
    /// - `usize` - Maximum observed nesting depth.
    /// - `usize` - Duplicate occurrences observed.
    /// - `QueryLimitGuardViolation` - Detected violation.
    ///
    /// # Returns
    ///
    /// - `QueryLimitSummary` - Finalized summary.
    #[inline(always)]
    fn finalize_violation(
        &self,
        rule: &CompiledQueryRule,
        query_bytes: usize,
        param_count: usize,
        max_observed_depth: usize,
        duplicate_count: usize,
        violation: QueryLimitGuardViolation,
    ) -> QueryLimitSummary {
        let action: QueryLimitGuardAction = if rule.monitor_only {
            QueryLimitGuardAction::Monitored
        } else {
            QueryLimitGuardAction::Rejected
        };
        QueryLimitSummary {
            query_bytes,
            param_count,
            max_observed_depth,
            duplicate_count,
            action,
            violation: Some(violation),
        }
    }

    /// Returns the frozen HTTP/1.1 rejection wire frame matching `violation` and `is_head`.
    ///
    /// # Arguments
    ///
    /// - `QueryLimitGuardViolation` - Detected violation.
    /// - `bool` - Whether the originating request method is `HEAD`.
    ///
    /// # Returns
    ///
    /// - `&[u8]` - Frozen pre-serialized HTTP/1.1 wire bytes.
    #[inline(always)]
    pub(crate) fn frozen_wire_for(
        &self,
        violation: QueryLimitGuardViolation,
        is_head: bool,
    ) -> &[u8] {
        let Self { inner } = self;
        match (violation.status_code(), is_head) {
            (414, false) => inner.wire_414.as_ref(),
            (414, true) => inner.wire_414_head.as_ref(),
            (400, false) => inner.wire_400.as_ref(),
            (400, true) => inner.wire_400_head.as_ref(),
            (_, false) => inner.wire_422.as_ref(),
            (_, true) => inner.wire_422_head.as_ref(),
        }
    }

    /// Populates a structured `400`, `414`, or `422` response on `ctx.response` for HTTP/2 and HTTP/3 fallback.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    /// - `QueryLimitGuardViolation` - Detected violation.
    #[cold]
    #[inline(never)]
    pub fn apply_rejection_response(&self, ctx: &mut Context, violation: QueryLimitGuardViolation) {
        let Self { inner } = self;
        let is_head: bool = ctx.get_request().get_method().is_head();
        let (status, body): RejectionMeta = violation_meta(violation);
        let response: &mut Response = ctx.get_mut_response();
        response
            .set_status_code(status)
            .set_header(CONTENT_TYPE, REJECT_CONTENT_TYPE);
        if inner.emit_status_header {
            set_status_header_reused(response, STATUS_HEADER_REJECTED);
        }
        if is_head {
            response.set_body(Vec::new());
        } else {
            response.set_body(body.as_bytes());
        }
    }

    /// Evaluates `ctx` synchronously, updates telemetry and keep-alive summary slot, and returns the hook disposition.
    ///
    /// Returns `Some(Status::Continue)` for allowed, monitored, or bypassed requests,
    /// `Some(Status::Reject)` for rejected non-HTTP/1.1 requests, or `None` when HTTP/1.1
    /// should flush the frozen wire frame asynchronously in [`QueryLimitGuardRequestHook::handle`].
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Synchronous hook outcome or `None` to defer to async H1.1 wire flush.
    #[inline]
    pub fn process_request_sync(&self, ctx: &mut Context) -> Option<Status> {
        let summary: QueryLimitSummary = self.evaluate_parsed_request(ctx.get_request());
        self.record_telemetry(&summary);
        store_summary_reuse(ctx, summary);
        if summary.action == QueryLimitGuardAction::Rejected {
            let violation: QueryLimitGuardViolation = summary
                .violation
                .unwrap_or(QueryLimitGuardViolation::TooManyParams);
            if ctx.get_request().get_version().is_http1_1() {
                stash_reject_pending(ctx, violation);
                return None;
            }
            self.apply_rejection_response(ctx, violation);
            return Some(Status::Reject);
        }
        Some(Status::Continue)
    }

    /// Emits `X-Query-Guard-Status` on `ctx.response` when enabled and a request summary is present.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request/response context.
    #[inline]
    pub fn process_response_sync(&self, ctx: &mut Context) {
        let Self { inner } = self;
        if !inner.emit_status_header {
            return;
        }
        let Some(summary) = read_summary(ctx) else {
            return;
        };
        set_status_header_reused(ctx.get_mut_response(), action_status_str(summary.action));
        inner.telemetry[current_stripe_idx()]
            .status_headers_emitted
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Aggregates a point-in-time telemetry snapshot across all 32 cache-line-aligned atomic stripes.
    ///
    /// # Returns
    ///
    /// - `QueryLimitGuardMetricsSnapshot` - Aggregated telemetry counters.
    pub fn metrics(&self) -> QueryLimitGuardMetricsSnapshot {
        let Self { inner } = self;
        let mut snap: QueryLimitGuardMetricsSnapshot = QueryLimitGuardMetricsSnapshot::default();
        for stripe in inner.telemetry.iter() {
            snap.allowed_total += stripe.allowed_total.load(Ordering::Relaxed);
            snap.monitored_total += stripe.monitored_total.load(Ordering::Relaxed);
            snap.rejected_400_total += stripe.rejected_400_total.load(Ordering::Relaxed);
            snap.rejected_414_total += stripe.rejected_414_total.load(Ordering::Relaxed);
            snap.rejected_422_total += stripe.rejected_422_total.load(Ordering::Relaxed);
            snap.bypassed_total += stripe.bypassed_total.load(Ordering::Relaxed);
            snap.status_headers_emitted += stripe.status_headers_emitted.load(Ordering::Relaxed);
        }
        snap.total_requests = snap
            .allowed_total
            .saturating_add(snap.monitored_total)
            .saturating_add(snap.rejected_400_total)
            .saturating_add(snap.rejected_414_total)
            .saturating_add(snap.rejected_422_total)
            .saturating_add(snap.bypassed_total);
        snap
    }

    /// Resets all 32 cache-line-aligned telemetry stripes to zero.
    pub fn reset_metrics(&self) {
        let Self { inner } = self;
        for stripe in inner.telemetry.iter() {
            stripe.allowed_total.store(0, Ordering::Relaxed);
            stripe.monitored_total.store(0, Ordering::Relaxed);
            stripe.rejected_400_total.store(0, Ordering::Relaxed);
            stripe.rejected_414_total.store(0, Ordering::Relaxed);
            stripe.rejected_422_total.store(0, Ordering::Relaxed);
            stripe.bypassed_total.store(0, Ordering::Relaxed);
            stripe.status_headers_emitted.store(0, Ordering::Relaxed);
        }
    }
}

/// Process-wide lifecycle, summary retrieval, and telemetry helpers for [`QueryLimitGuardPlugin`].
impl QueryLimitGuardPlugin {
    /// Compiles `config` and installs the global [`QueryLimitGuardEngine`] once before server startup.
    ///
    /// # Arguments
    ///
    /// - `QueryLimitGuardConfig` - Declarative guard configuration.
    ///
    /// # Returns
    ///
    /// - `QueryLimitGuardResult<QueryLimitGuardEngine>` - Cloned handle to the installed engine or error.
    pub fn init(config: QueryLimitGuardConfig) -> QueryLimitGuardResult<QueryLimitGuardEngine> {
        let engine: QueryLimitGuardEngine = QueryLimitGuardEngine::compile(config)?;
        QUERY_LIMIT_GUARD_ENGINE
            .set(engine.clone())
            .map_err(|_: QueryLimitGuardEngine| QueryLimitGuardError::AlreadyInitialized)?;
        Ok(engine)
    }

    /// Returns the globally installed [`QueryLimitGuardEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<&'static QueryLimitGuardEngine>` - Engine reference or `None`.
    #[inline(always)]
    pub fn get() -> Option<&'static QueryLimitGuardEngine> {
        QUERY_LIMIT_GUARD_ENGINE.get()
    }

    /// Reports whether [`QueryLimitGuardPlugin::init`] has installed a global engine.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when initialized.
    #[inline(always)]
    pub fn is_initialized() -> bool {
        QUERY_LIMIT_GUARD_ENGINE.get().is_some()
    }

    /// Reads the [`QueryLimitSummary`] attached to `ctx` by [`QueryLimitGuardRequestHook`].
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<QueryLimitSummary>` - Stored summary when present.
    #[inline(always)]
    pub fn summary(ctx: &Context) -> Option<QueryLimitSummary> {
        read_summary(ctx)
    }

    /// Returns aggregated global telemetry counters, or zeros when uninitialized.
    ///
    /// # Returns
    ///
    /// - `QueryLimitGuardMetricsSnapshot` - Aggregated telemetry snapshot.
    pub fn metrics() -> QueryLimitGuardMetricsSnapshot {
        QUERY_LIMIT_GUARD_ENGINE.get().map_or_else(
            QueryLimitGuardMetricsSnapshot::default,
            QueryLimitGuardEngine::metrics,
        )
    }

    /// Resets global telemetry counters when initialized.
    pub fn reset_metrics() {
        if let Some(engine) = QUERY_LIMIT_GUARD_ENGINE.get() {
            engine.reset_metrics();
        }
    }
}

/// Implements [`ServerHook`] for [`QueryLimitGuardRequestHook`].
impl ServerHook for QueryLimitGuardRequestHook {
    /// Constructs a per-request [`QueryLimitGuardRequestHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    #[inline(always)]
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Zero-future synchronous request validation fast path.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Synchronous continuation/rejection or `None` for async H1.1 wire flush.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = QueryLimitGuardPlugin::get() else {
            return Some(Status::Continue);
        };
        engine.process_request_sync(ctx)
    }

    /// Async fallback flushing a frozen HTTP/1.1 `400`/`414`/`422` wire frame on rejected requests.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Reject` after flushing wire frame, or `Status::Continue`.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(engine) = QueryLimitGuardPlugin::get() else {
            return Status::Continue;
        };
        if let Some(violation) = take_reject_pending(ctx) {
            let is_head: bool = ctx.get_request().get_method().is_head();
            let wire: &[u8] = engine.frozen_wire_for(violation, is_head);
            let _: Result<(), ResponseError> = send_h1_wire_frame(stream, wire).await;
            return Status::Reject;
        }
        match engine.process_request_sync(ctx) {
            Some(status) => status,
            None => {
                let violation: QueryLimitGuardViolation =
                    take_reject_pending(ctx).unwrap_or(QueryLimitGuardViolation::TooManyParams);
                let is_head: bool = ctx.get_request().get_method().is_head();
                let wire: &[u8] = engine.frozen_wire_for(violation, is_head);
                let _: Result<(), ResponseError> = send_h1_wire_frame(stream, wire).await;
                Status::Reject
            }
        }
    }
}

/// Implements [`ServerHook`] for [`QueryLimitGuardResponseHook`].
impl ServerHook for QueryLimitGuardResponseHook {
    /// Constructs a per-response [`QueryLimitGuardResponseHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    #[inline(always)]
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Zero-future synchronous response status header emitter.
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
        if let Some(engine) = QueryLimitGuardPlugin::get() {
            engine.process_response_sync(ctx);
        }
        Some(Status::Continue)
    }

    /// Async fallback delegating directly to [`Self::try_handle_sync`].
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
    #[inline(always)]
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        Self::try_handle_sync(stream, ctx).unwrap_or(Status::Continue)
    }
}
