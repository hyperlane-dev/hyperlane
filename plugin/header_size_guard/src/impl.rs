use super::*;

/// Human-readable formatting for [`HeaderSizeGuardError`].
impl Display for HeaderSizeGuardError {
    /// Formats the configuration or initialization error message.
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
            Self::InvalidPath(path) => {
                f.write_str(ERR_INVALID_PATH)?;
                f.write_str(path)
            }
            Self::InvalidHeaderName(name) => {
                f.write_str(ERR_INVALID_HEADER_NAME)?;
                f.write_str(name)
            }
            Self::AlreadyInitialized => f.write_str(ERR_ALREADY_INITIALIZED),
        }
    }
}

/// Marks [`HeaderSizeGuardError`] as a standard error type.
impl Error for HeaderSizeGuardError {}

/// HTTP status code helper for [`HeaderSizeGuardViolation`].
impl HeaderSizeGuardViolation {
    /// Returns the RFC 9110 HTTP status code corresponding to this violation (`431`, `414`, or `400`).
    ///
    /// # Returns
    ///
    /// - `usize` - HTTP rejection status code.
    #[inline]
    pub fn status_code(self) -> usize {
        rejection_meta_for_violation(self).0
    }
}

/// Constructors and fluent builders for [`HeaderSizeGuardPathRule`].
impl HeaderSizeGuardPathRule {
    /// Creates an active segment-bounded path rule inheriting all unspecified budgets from the global config.
    ///
    /// # Arguments
    ///
    /// - `P` - Segment-bounded URL prefix starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - New path rule.
    pub fn new<P>(prefix: P) -> Self
    where
        P: Into<String>,
    {
        Self {
            prefix: prefix.into(),
            enabled: true,
            monitor_only: None,
            max_header_count: None,
            max_header_name_bytes: None,
            max_header_value_bytes: None,
            max_total_header_bytes: None,
            max_cookie_bytes: None,
            max_uri_bytes: None,
            max_query_bytes: None,
            reject_control_chars: None,
        }
    }

    /// Creates a disabled path rule that cleanly bypasses guard inspection for matching paths.
    ///
    /// # Arguments
    ///
    /// - `P` - Segment-bounded URL prefix starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Disabled bypass path rule.
    pub fn disabled<P>(prefix: P) -> Self
    where
        P: Into<String>,
    {
        let mut rule: Self = Self::new(prefix);
        rule.set_enabled(false);
        rule
    }

    /// Overrides `monitor_only` audit mode for this path prefix.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether matching requests audit without rejecting.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    pub fn with_monitor_only(mut self, monitor_only: bool) -> Self {
        self.set_monitor_only(Some(monitor_only));
        self
    }

    /// Overrides `max_header_count` for this path prefix (`0` = unlimited).
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum header count.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    pub fn with_max_header_count(mut self, max_count: usize) -> Self {
        self.set_max_header_count(Some(max_count));
        self
    }

    /// Overrides `max_header_name_bytes` for this path prefix (`0` = unlimited).
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum single header name byte length.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    pub fn with_max_header_name_bytes(mut self, max_bytes: usize) -> Self {
        self.set_max_header_name_bytes(Some(max_bytes));
        self
    }

    /// Overrides `max_header_value_bytes` for this path prefix (`0` = unlimited).
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum single header value byte length.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    pub fn with_max_header_value_bytes(mut self, max_bytes: usize) -> Self {
        self.set_max_header_value_bytes(Some(max_bytes));
        self
    }

    /// Overrides `max_total_header_bytes` for this path prefix (`0` = unlimited).
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum cumulative header bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    pub fn with_max_total_header_bytes(mut self, max_bytes: usize) -> Self {
        self.set_max_total_header_bytes(Some(max_bytes));
        self
    }

    /// Overrides `max_cookie_bytes` for this path prefix (`0` = unlimited).
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum cumulative `Cookie` header bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    pub fn with_max_cookie_bytes(mut self, max_bytes: usize) -> Self {
        self.set_max_cookie_bytes(Some(max_bytes));
        self
    }

    /// Overrides `max_uri_bytes` for this path prefix (`0` = unlimited).
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum request URI bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    pub fn with_max_uri_bytes(mut self, max_bytes: usize) -> Self {
        self.set_max_uri_bytes(Some(max_bytes));
        self
    }

    /// Overrides `max_query_bytes` for this path prefix (`0` = unlimited).
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum request query bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    pub fn with_max_query_bytes(mut self, max_bytes: usize) -> Self {
        self.set_max_query_bytes(Some(max_bytes));
        self
    }

    /// Overrides control-character smuggling detection for this path prefix.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether to reject control characters.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    pub fn with_reject_control_chars(mut self, reject: bool) -> Self {
        self.set_reject_control_chars(Some(reject));
        self
    }
}

/// Default construction for [`HeaderSizeGuardConfig`].
impl Default for HeaderSizeGuardConfig {
    /// Constructs the [`HeaderSizeGuardPreset::StandardApi`] default configuration.
    ///
    /// # Returns
    ///
    /// - `Self` - Standard API configuration.
    fn default() -> Self {
        Self::from_preset(HeaderSizeGuardPreset::StandardApi)
    }
}

/// Preset constructors and fluent builders for [`HeaderSizeGuardConfig`].
impl HeaderSizeGuardConfig {
    /// Builds a curated [`HeaderSizeGuardConfig`] from `preset`.
    ///
    /// # Arguments
    ///
    /// - `HeaderSizeGuardPreset` - Security budget preset.
    ///
    /// # Returns
    ///
    /// - `Self` - Pre-populated configuration.
    pub fn from_preset(preset: HeaderSizeGuardPreset) -> Self {
        match preset {
            HeaderSizeGuardPreset::StandardApi => Self {
                enabled: true,
                monitor_only: false,
                max_header_count: DEFAULT_MAX_HEADER_COUNT,
                max_header_name_bytes: DEFAULT_MAX_HEADER_NAME_BYTES,
                max_header_value_bytes: DEFAULT_MAX_HEADER_VALUE_BYTES,
                max_total_header_bytes: DEFAULT_MAX_TOTAL_HEADER_BYTES,
                max_cookie_bytes: DEFAULT_MAX_COOKIE_BYTES,
                max_uri_bytes: DEFAULT_MAX_URI_BYTES,
                max_query_bytes: DEFAULT_MAX_QUERY_BYTES,
                reject_control_chars: true,
                exempt_headers: Vec::new(),
                emit_diagnostic_headers: false,
                path_rules: Vec::new(),
                excluded_paths: Vec::new(),
                excluded_prefixes: Vec::new(),
            },
            HeaderSizeGuardPreset::StrictEdge => Self {
                enabled: true,
                monitor_only: false,
                max_header_count: STRICT_MAX_HEADER_COUNT,
                max_header_name_bytes: STRICT_MAX_HEADER_NAME_BYTES,
                max_header_value_bytes: STRICT_MAX_HEADER_VALUE_BYTES,
                max_total_header_bytes: STRICT_MAX_TOTAL_HEADER_BYTES,
                max_cookie_bytes: STRICT_MAX_COOKIE_BYTES,
                max_uri_bytes: STRICT_MAX_URI_BYTES,
                max_query_bytes: STRICT_MAX_QUERY_BYTES,
                reject_control_chars: true,
                exempt_headers: Vec::new(),
                emit_diagnostic_headers: true,
                path_rules: Vec::new(),
                excluded_paths: Vec::new(),
                excluded_prefixes: Vec::new(),
            },
            HeaderSizeGuardPreset::LargeCookieWeb => Self {
                enabled: true,
                monitor_only: false,
                max_header_count: LARGE_WEB_MAX_HEADER_COUNT,
                max_header_name_bytes: LARGE_WEB_MAX_HEADER_NAME_BYTES,
                max_header_value_bytes: LARGE_WEB_MAX_HEADER_VALUE_BYTES,
                max_total_header_bytes: LARGE_WEB_MAX_TOTAL_HEADER_BYTES,
                max_cookie_bytes: LARGE_WEB_MAX_COOKIE_BYTES,
                max_uri_bytes: LARGE_WEB_MAX_URI_BYTES,
                max_query_bytes: LARGE_WEB_MAX_QUERY_BYTES,
                reject_control_chars: true,
                exempt_headers: Vec::new(),
                emit_diagnostic_headers: false,
                path_rules: Vec::new(),
                excluded_paths: Vec::new(),
                excluded_prefixes: Vec::new(),
            },
            HeaderSizeGuardPreset::AuditOnly => {
                let mut cfg: Self = Self::from_preset(HeaderSizeGuardPreset::StandardApi);
                cfg.set_monitor_only(true);
                cfg.set_emit_diagnostic_headers(true);
                cfg
            }
            HeaderSizeGuardPreset::Disabled => {
                let mut cfg: Self = Self::from_preset(HeaderSizeGuardPreset::StandardApi);
                cfg.set_enabled(false);
                cfg
            }
        }
    }

    /// Enables or disables header and URI budget enforcement.
    ///
    /// # Arguments
    ///
    /// - `bool` - Guard enablement flag.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_enabled(mut self, enabled: bool) -> Self {
        self.set_enabled(enabled);
        self
    }

    /// Enables or disables `monitor_only` audit mode.
    ///
    /// # Arguments
    ///
    /// - `bool` - When `true`, records violations without rejecting.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_monitor_only(mut self, monitor_only: bool) -> Self {
        self.set_monitor_only(monitor_only);
        self
    }

    /// Sets the maximum permitted request header field count (`0` = unlimited).
    ///
    /// # Arguments
    ///
    /// - `usize` - Header count limit.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_header_count(mut self, max_count: usize) -> Self {
        self.set_max_header_count(max_count);
        self
    }

    /// Sets the maximum permitted single header name byte length (`0` = unlimited).
    ///
    /// # Arguments
    ///
    /// - `usize` - Header name byte limit.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_header_name_bytes(mut self, max_bytes: usize) -> Self {
        self.set_max_header_name_bytes(max_bytes);
        self
    }

    /// Sets the maximum permitted single header value byte length (`0` = unlimited).
    ///
    /// # Arguments
    ///
    /// - `usize` - Header value byte limit.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_header_value_bytes(mut self, max_bytes: usize) -> Self {
        self.set_max_header_value_bytes(max_bytes);
        self
    }

    /// Sets the maximum permitted cumulative header byte budget (`0` = unlimited).
    ///
    /// # Arguments
    ///
    /// - `usize` - Cumulative header byte limit.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_total_header_bytes(mut self, max_bytes: usize) -> Self {
        self.set_max_total_header_bytes(max_bytes);
        self
    }

    /// Sets the maximum permitted cumulative `Cookie` header byte budget (`0` = unlimited).
    ///
    /// # Arguments
    ///
    /// - `usize` - Cumulative `Cookie` byte limit.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_cookie_bytes(mut self, max_bytes: usize) -> Self {
        self.set_max_cookie_bytes(max_bytes);
        self
    }

    /// Sets the maximum permitted request URI byte length (`0` = unlimited).
    ///
    /// # Arguments
    ///
    /// - `usize` - Request URI byte limit.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_uri_bytes(mut self, max_bytes: usize) -> Self {
        self.set_max_uri_bytes(max_bytes);
        self
    }

    /// Sets the maximum permitted request query string byte length (`0` = unlimited).
    ///
    /// # Arguments
    ///
    /// - `usize` - Request query byte limit.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_query_bytes(mut self, max_bytes: usize) -> Self {
        self.set_max_query_bytes(max_bytes);
        self
    }

    /// Enables or disables SIMD control-character smuggling detection.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether to reject `NUL`/`CR`/`LF`/C0/`DEL` bytes with `400`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_reject_control_chars(mut self, reject: bool) -> Self {
        self.set_reject_control_chars(reject);
        self
    }

    /// Adds a case-insensitive header name exempt from `max_header_value_bytes`.
    ///
    /// # Arguments
    ///
    /// - `S` - Header name token (for example `"Authorization"`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_exempt_header<S>(mut self, header_name: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_exempt_headers().push(header_name.into());
        self
    }

    /// Enables or disables emitting `X-Header-Budget-Used` and `X-Header-Guard-Action` response headers.
    ///
    /// # Arguments
    ///
    /// - `bool` - Diagnostic response header enablement flag.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_emit_diagnostic_headers(mut self, emit: bool) -> Self {
        self.set_emit_diagnostic_headers(emit);
        self
    }

    /// Adds a segment-bounded path budget override rule.
    ///
    /// # Arguments
    ///
    /// - `HeaderSizeGuardPathRule` - Per-prefix budget override rule.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_path_rule(mut self, rule: HeaderSizeGuardPathRule) -> Self {
        self.get_mut_path_rules().push(rule);
        self
    }

    /// Adds an exact request path excluded from guard inspection.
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

    /// Adds a segment-bounded path prefix excluded from guard inspection.
    ///
    /// # Arguments
    ///
    /// - `P` - Path prefix starting with `/`.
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

/// Compact debug formatting for [`HeaderSizeGuardEngine`].
impl Debug for HeaderSizeGuardEngine {
    /// Formats summary configuration metadata for [`HeaderSizeGuardEngine`].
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
        let exempt_count: usize = if let Some(ref set) = inner.exempt_headers_set {
            set.len()
        } else {
            inner.exempt_headers_small.len()
        };
        f.debug_struct(DEBUG_ENGINE_NAME)
            .field(DEBUG_FIELD_ENABLED, &inner.default_rule.enabled)
            .field(DEBUG_FIELD_MONITOR_ONLY, &inner.default_rule.monitor_only)
            .field(DEBUG_FIELD_RULE_COUNT, &inner.path_rules.len())
            .field(DEBUG_FIELD_EXEMPT_HEADERS, &exempt_count)
            .finish()
    }
}

/// Core compilation, budget evaluation, wire emission, and telemetry for [`HeaderSizeGuardEngine`].
impl HeaderSizeGuardEngine {
    /// Compiles a validated zero-allocation [`HeaderSizeGuardEngine`] from `config`.
    ///
    /// # Arguments
    ///
    /// - `HeaderSizeGuardConfig` - Declarative guard configuration.
    ///
    /// # Returns
    ///
    /// - `Result<Self, HeaderSizeGuardError>` - Compiled engine or validation error.
    pub fn compile(config: HeaderSizeGuardConfig) -> Result<Self, HeaderSizeGuardError> {
        let default_rule: CompiledBudgetRule = CompiledBudgetRule {
            prefix: Box::from(""),
            enabled: config.get_enabled(),
            monitor_only: config.get_monitor_only(),
            max_header_count: compile_budget_limit(config.get_max_header_count()),
            max_header_name_bytes: compile_budget_limit(config.get_max_header_name_bytes()),
            max_header_value_bytes: compile_budget_limit(config.get_max_header_value_bytes()),
            max_total_header_bytes: compile_budget_limit(config.get_max_total_header_bytes()),
            max_cookie_bytes: compile_budget_limit(config.get_max_cookie_bytes()),
            max_uri_bytes: compile_budget_limit(config.get_max_uri_bytes()),
            max_query_bytes: compile_budget_limit(config.get_max_query_bytes()),
            reject_control_chars: config.get_reject_control_chars(),
        };
        let mut compiled_rules: Vec<CompiledBudgetRule> =
            Vec::with_capacity(config.get_path_rules().len());
        for rule in config.get_path_rules() {
            let prefix: String = normalize_config_path(rule.get_prefix())?;
            compiled_rules.push(CompiledBudgetRule {
                prefix: prefix.into_boxed_str(),
                enabled: rule.get_enabled(),
                monitor_only: rule.get_monitor_only().unwrap_or(default_rule.monitor_only),
                max_header_count: rule
                    .get_max_header_count()
                    .map_or(default_rule.max_header_count, compile_budget_limit),
                max_header_name_bytes: rule
                    .get_max_header_name_bytes()
                    .map_or(default_rule.max_header_name_bytes, compile_budget_limit),
                max_header_value_bytes: rule
                    .get_max_header_value_bytes()
                    .map_or(default_rule.max_header_value_bytes, compile_budget_limit),
                max_total_header_bytes: rule
                    .get_max_total_header_bytes()
                    .map_or(default_rule.max_total_header_bytes, compile_budget_limit),
                max_cookie_bytes: rule
                    .get_max_cookie_bytes()
                    .map_or(default_rule.max_cookie_bytes, compile_budget_limit),
                max_uri_bytes: rule
                    .get_max_uri_bytes()
                    .map_or(default_rule.max_uri_bytes, compile_budget_limit),
                max_query_bytes: rule
                    .get_max_query_bytes()
                    .map_or(default_rule.max_query_bytes, compile_budget_limit),
                reject_control_chars: rule
                    .get_reject_control_chars()
                    .unwrap_or(default_rule.reject_control_chars),
            });
        }
        compiled_rules.sort_by(|a: &CompiledBudgetRule, b: &CompiledBudgetRule| {
            b.prefix.len().cmp(&a.prefix.len())
        });
        let rule_prefixes: Vec<&str> = compiled_rules
            .iter()
            .map(|r: &CompiledBudgetRule| r.prefix.as_ref())
            .collect();
        let (path_rule_first_mask, has_root_path_rule): PrefixFilterMask =
            build_prefix_filter_mask(&rule_prefixes);
        let mut exempt_headers_vec: Vec<String> =
            Vec::with_capacity(config.get_exempt_headers().len());
        for raw_hdr in config.get_exempt_headers() {
            let lower: String = normalize_header_name(raw_hdr)?;
            if !exempt_headers_vec
                .iter()
                .any(|existing: &String| existing.as_str() == lower.as_str())
            {
                exempt_headers_vec.push(lower);
            }
        }
        let has_exempt_headers: bool = !exempt_headers_vec.is_empty();
        let (exempt_headers_small, exempt_headers_set): CompiledStringSet =
            compile_string_set(exempt_headers_vec, EXEMPT_HEADER_LINEAR_THRESHOLD);
        let mut excluded_exact_vec: Vec<String> =
            Vec::with_capacity(config.get_excluded_paths().len());
        for raw_path in config.get_excluded_paths() {
            let norm: String = normalize_config_path(raw_path)?;
            if !excluded_exact_vec
                .iter()
                .any(|existing: &String| existing.as_str() == norm.as_str())
            {
                excluded_exact_vec.push(norm);
            }
        }
        let mut excluded_prefix_vec: Vec<String> =
            Vec::with_capacity(config.get_excluded_prefixes().len());
        for raw_pre in config.get_excluded_prefixes() {
            let norm: String = normalize_config_path(raw_pre)?;
            if !excluded_prefix_vec
                .iter()
                .any(|existing: &String| existing.as_str() == norm.as_str())
            {
                excluded_prefix_vec.push(norm);
            }
        }
        let excluded_all_refs: Vec<&str> = excluded_exact_vec
            .iter()
            .chain(excluded_prefix_vec.iter())
            .map(String::as_str)
            .collect();
        let (excluded_first_mask, has_root_exclusion): PrefixFilterMask =
            build_prefix_filter_mask(&excluded_all_refs);
        let has_exclusions: bool = !excluded_all_refs.is_empty();
        let mut excluded_exact_len_mask: u64 = 0;
        for exact in excluded_exact_vec.iter() {
            excluded_exact_len_mask |= 1u64 << exact.len().min(63);
        }
        let (excluded_small, excluded_set): CompiledStringSet =
            compile_string_set(excluded_exact_vec, EXACT_LINEAR_THRESHOLD);
        let excluded_prefixes: Box<[Box<str>]> = excluded_prefix_vec
            .into_iter()
            .map(String::into_boxed_str)
            .collect::<Vec<Box<str>>>()
            .into_boxed_slice();
        let wire_431: Box<[u8]> =
            build_frozen_wire(WIRE_STATUS_431, DEFAULT_REJECT_431_BODY, false);
        let wire_431_head: Box<[u8]> =
            build_frozen_wire(WIRE_STATUS_431, DEFAULT_REJECT_431_BODY, true);
        let wire_414: Box<[u8]> =
            build_frozen_wire(WIRE_STATUS_414, DEFAULT_REJECT_414_BODY, false);
        let wire_414_head: Box<[u8]> =
            build_frozen_wire(WIRE_STATUS_414, DEFAULT_REJECT_414_BODY, true);
        let wire_400: Box<[u8]> =
            build_frozen_wire(WIRE_STATUS_400, DEFAULT_REJECT_400_BODY, false);
        let wire_400_head: Box<[u8]> =
            build_frozen_wire(WIRE_STATUS_400, DEFAULT_REJECT_400_BODY, true);
        let telemetry: Box<[HeaderSizeGuardTelemetryStripe; TELEMETRY_STRIPE_COUNT]> =
            Box::new(from_fn(|_: usize| {
                HeaderSizeGuardTelemetryStripe::default()
            }));
        Ok(Self {
            inner: Arc::new(HeaderSizeGuardEngineInner {
                default_rule,
                path_rules: compiled_rules.into_boxed_slice(),
                path_rule_first_mask,
                has_root_path_rule,
                exempt_headers_small,
                exempt_headers_set,
                has_exempt_headers,
                emit_diagnostic_headers: config.get_emit_diagnostic_headers(),
                excluded_small,
                excluded_set,
                excluded_exact_len_mask,
                excluded_prefixes,
                excluded_first_mask,
                has_root_exclusion,
                has_exclusions,
                wire_431,
                wire_431_head,
                wire_414,
                wire_414_head,
                wire_400,
                wire_400_head,
                telemetry,
            }),
        })
    }

    /// Reports whether `path` is excluded by exact path or segment-bounded prefix exclusions.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `path` bypasses inspection.
    #[inline]
    pub fn is_path_excluded(&self, path: &str) -> bool {
        let Self { inner } = self;
        if !inner.has_exclusions
            || !filter_mask_may_match(path, &inner.excluded_first_mask, inner.has_root_exclusion)
        {
            return false;
        }
        if (inner.excluded_exact_len_mask & (1u64 << path.len().min(63))) != 0 {
            if let Some(ref set) = inner.excluded_set {
                if set.contains(path) {
                    return true;
                }
            } else {
                for exact in inner.excluded_small.iter() {
                    if exact.as_ref() == path {
                        return true;
                    }
                }
            }
        }
        for pre in inner.excluded_prefixes.iter() {
            if path_matches_prefix(path, pre.as_ref()) {
                return true;
            }
        }
        false
    }

    /// Reports whether lowercased header name `name` is exempt from `max_header_value_bytes`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming header name.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `name` matches a configured exempt header.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    fn is_header_value_exempt(&self, name: &str) -> bool {
        let Self { inner } = self;
        if !inner.has_exempt_headers {
            return false;
        }
        if let Some(ref set) = inner.exempt_headers_set {
            return set.contains(name);
        }
        for exempt in inner.exempt_headers_small.iter() {
            if exempt.as_ref().eq_ignore_ascii_case(name) {
                return true;
            }
        }
        false
    }

    /// Resolves the effective [`CompiledBudgetRule`] for `path` (longest-prefix path rule or default).
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `&CompiledBudgetRule` - Active compiled budget rule.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    fn resolve_rule(&self, path: &str) -> &CompiledBudgetRule {
        let Self { inner } = self;
        if !inner.path_rules.is_empty()
            && filter_mask_may_match(path, &inner.path_rule_first_mask, inner.has_root_path_rule)
        {
            for rule in inner.path_rules.iter() {
                if path_matches_prefix(path, &rule.prefix) {
                    return rule;
                }
            }
        }
        &inner.default_rule
    }

    /// Evaluates all configured URI, query, header, cookie, and control-character budgets on `request`.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    ///
    /// # Returns
    ///
    /// - `HeaderBudgetSummary` - Evaluated metrics, action, and optional violation.
    #[inline]
    pub fn evaluate_request(&self, request: &Request) -> HeaderBudgetSummary {
        let path: &str = request.get_path().as_str();
        if self.is_path_excluded(path) {
            return HeaderBudgetSummary {
                action: HeaderSizeGuardAction::Bypassed,
                ..HeaderBudgetSummary::default()
            };
        }
        let rule: &CompiledBudgetRule = self.resolve_rule(path);
        if !rule.enabled {
            return HeaderBudgetSummary {
                action: HeaderSizeGuardAction::Bypassed,
                ..HeaderBudgetSummary::default()
            };
        }
        let check_ctl: bool = rule.reject_control_chars;
        let path_bytes: &[u8] = path.as_bytes();
        let mut violation: Option<HeaderSizeGuardViolation> = None;
        if check_ctl && has_forbidden_uri_ctl(path_bytes) {
            violation = Some(HeaderSizeGuardViolation::ControlCharDetected);
        }
        let (query_bytes, query_ctl): (usize, bool) =
            measure_query_bytes(request.get_querys(), check_ctl && violation.is_none());
        if violation.is_none() && query_ctl {
            violation = Some(HeaderSizeGuardViolation::ControlCharDetected);
        }
        let uri_bytes: usize = if query_bytes > 0 {
            path_bytes.len() + 1 + query_bytes
        } else {
            path_bytes.len()
        };
        if violation.is_none() && query_bytes > rule.max_query_bytes {
            violation = Some(HeaderSizeGuardViolation::QueryTooLong);
        }
        if violation.is_none() && uri_bytes > rule.max_uri_bytes {
            violation = Some(HeaderSizeGuardViolation::UriTooLong);
        }
        let headers: &RequestHeaders = request.get_headers();
        let mut header_count: usize = 0;
        let mut total_header_bytes: usize = 0;
        let mut cookie_bytes: usize = 0;
        for (name, values) in headers {
            let name_bytes: &[u8] = name.as_bytes();
            let name_len: usize = name_bytes.len();
            if violation.is_none() && check_ctl && has_forbidden_header_ctl(name_bytes) {
                violation = Some(HeaderSizeGuardViolation::ControlCharDetected);
            }
            if violation.is_none() && name_len > rule.max_header_name_bytes {
                violation = Some(HeaderSizeGuardViolation::HeaderNameTooLong);
            }
            let is_cookie: bool =
                name_len == COOKIE_HEADER_LEN && is_cookie_header_name_6(name_bytes);
            for val in values {
                let val_bytes: &[u8] = val.as_bytes();
                let val_len: usize = val_bytes.len();
                header_count += 1;
                total_header_bytes += name_len + val_len + HEADER_LINE_WIRE_OVERHEAD;
                if is_cookie {
                    cookie_bytes += val_len;
                }
                if violation.is_none() {
                    if check_ctl && has_forbidden_header_ctl(val_bytes) {
                        violation = Some(HeaderSizeGuardViolation::ControlCharDetected);
                    } else if header_count > rule.max_header_count {
                        violation = Some(HeaderSizeGuardViolation::HeaderCountExceeded);
                    } else if val_len > rule.max_header_value_bytes
                        && !self.is_header_value_exempt(name.as_str())
                    {
                        violation = Some(HeaderSizeGuardViolation::HeaderValueTooLong);
                    } else if is_cookie && cookie_bytes > rule.max_cookie_bytes {
                        violation = Some(HeaderSizeGuardViolation::CookieBytesExceeded);
                    } else if total_header_bytes > rule.max_total_header_bytes {
                        violation = Some(HeaderSizeGuardViolation::TotalHeaderBytesExceeded);
                    }
                }
            }
        }
        let action: HeaderSizeGuardAction = match violation {
            None => HeaderSizeGuardAction::Allowed,
            Some(_) if rule.monitor_only => HeaderSizeGuardAction::Monitored,
            Some(_) => HeaderSizeGuardAction::Rejected,
        };
        HeaderBudgetSummary {
            header_count,
            total_header_bytes,
            cookie_bytes,
            uri_bytes,
            query_bytes,
            action,
            violation,
        }
    }

    /// Evaluates `ctx` synchronously, updates telemetry and keep-alive `Context` summary, and stages rejections.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when allowed/monitored/bypassed, or `None` when a rejection must flush asynchronously.
    #[inline]
    pub fn process_request_sync(&self, ctx: &mut Context) -> Option<Status> {
        let Self { inner } = self;
        let stripe: &HeaderSizeGuardTelemetryStripe = &inner.telemetry[current_telemetry_stripe()];
        let summary: HeaderBudgetSummary = self.evaluate_request(ctx.get_request());
        store_budget_summary(ctx, summary);
        match summary.action {
            HeaderSizeGuardAction::Allowed => {
                stripe.allowed_total.fetch_add(1, Ordering::Relaxed);
                Some(Status::Continue)
            }
            HeaderSizeGuardAction::Monitored => {
                stripe.monitored_total.fetch_add(1, Ordering::Relaxed);
                Some(Status::Continue)
            }
            HeaderSizeGuardAction::Bypassed => {
                stripe.bypassed_total.fetch_add(1, Ordering::Relaxed);
                Some(Status::Continue)
            }
            HeaderSizeGuardAction::Rejected => {
                let violation: HeaderSizeGuardViolation = summary
                    .violation
                    .unwrap_or(HeaderSizeGuardViolation::TotalHeaderBytesExceeded);
                match rejection_meta_for_violation(violation).0 {
                    STATUS_414_CODE => {
                        stripe.rejected_414_total.fetch_add(1, Ordering::Relaxed);
                    }
                    STATUS_400_CODE => {
                        stripe.rejected_400_total.fetch_add(1, Ordering::Relaxed);
                    }
                    _ => {
                        stripe.rejected_431_total.fetch_add(1, Ordering::Relaxed);
                    }
                }
                stash_guard_reject(ctx, violation);
                None
            }
        }
    }

    /// Applies optional diagnostic `X-Header-Budget-Used` and `X-Header-Guard-Action` response headers onto `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when diagnostic headers were emitted; `false` on zero-alloc skip.
    #[inline]
    pub fn process_response_sync(&self, ctx: &mut Context) -> bool {
        let Self { inner } = self;
        if !inner.emit_diagnostic_headers {
            return false;
        }
        let Some(summary) = read_budget_summary(ctx) else {
            return false;
        };
        let mut num_buf: MaybeUninit<[u8; USIZE_STACK_BUF_LEN]> = MaybeUninit::uninit();
        let used_str: &str = format_usize_stack(summary.total_header_bytes, &mut num_buf);
        let action_str: &str = action_header_label(summary.action);
        let response: &mut Response = ctx.get_mut_response();
        if response.get_headers().is_empty() {
            response.set_headers_batch(&[
                (HEADER_X_HEADER_BUDGET_USED, used_str),
                (HEADER_X_HEADER_GUARD_ACTION, action_str),
            ]);
        } else {
            upsert_diagnostic_headers_fast(response, used_str, action_str);
        }
        inner.telemetry[current_telemetry_stripe()]
            .diagnostic_headers_emitted
            .fetch_add(1, Ordering::Relaxed);
        true
    }

    /// Transmits a rejection response using frozen HTTP/1.1 wire frames (full or `HEAD`) or structured H2/H3 fallback.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request/response context.
    /// - `HeaderSizeGuardViolation` - Detected violation determining status code and wire frame.
    #[cold]
    #[inline(never)]
    pub(crate) async fn send_rejection(
        &self,
        stream: &mut Stream,
        ctx: &mut Context,
        violation: HeaderSizeGuardViolation,
    ) {
        let Self { inner } = self;
        let is_head: bool = ctx.get_request().get_method().is_head();
        let (status_code, body): RejectionMeta = rejection_meta_for_violation(violation);
        if ctx.get_request().get_version().is_http1_1()
            && ctx.get_response().get_headers().is_empty()
        {
            let wire: &[u8] = match status_code {
                STATUS_414_CODE => {
                    if is_head {
                        &inner.wire_414_head
                    } else {
                        &inner.wire_414
                    }
                }
                STATUS_400_CODE => {
                    if is_head {
                        &inner.wire_400_head
                    } else {
                        &inner.wire_400
                    }
                }
                _ => {
                    if is_head {
                        &inner.wire_431_head
                    } else {
                        &inner.wire_431
                    }
                }
            };
            let _: Result<(), ResponseError> = stream.try_send(wire).await;
            return;
        }
        let response: &mut Response = ctx.get_mut_response();
        response
            .set_status_code(status_code)
            .set_header(CONTENT_TYPE, DEFAULT_REJECT_CONTENT_TYPE)
            .set_body(body);
        if is_head {
            let _: Result<(), ResponseError> = stream.try_send_response_head(response).await;
        } else {
            let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
        }
    }

    /// Captures a lock-free aggregated snapshot across all 32 cache-line-aligned telemetry stripes.
    ///
    /// # Returns
    ///
    /// - `HeaderSizeGuardMetricsSnapshot` - Aggregated telemetry counters.
    #[inline]
    pub fn metrics(&self) -> HeaderSizeGuardMetricsSnapshot {
        let Self { inner } = self;
        let mut snap: HeaderSizeGuardMetricsSnapshot = HeaderSizeGuardMetricsSnapshot::default();
        for stripe in inner.telemetry.iter() {
            snap.allowed_total += stripe.allowed_total.load(Ordering::Relaxed);
            snap.monitored_total += stripe.monitored_total.load(Ordering::Relaxed);
            snap.rejected_431_total += stripe.rejected_431_total.load(Ordering::Relaxed);
            snap.rejected_414_total += stripe.rejected_414_total.load(Ordering::Relaxed);
            snap.rejected_400_total += stripe.rejected_400_total.load(Ordering::Relaxed);
            snap.bypassed_total += stripe.bypassed_total.load(Ordering::Relaxed);
            snap.diagnostic_headers_emitted +=
                stripe.diagnostic_headers_emitted.load(Ordering::Relaxed);
        }
        snap.total_requests = snap.allowed_total
            + snap.monitored_total
            + snap.rejected_431_total
            + snap.rejected_414_total
            + snap.rejected_400_total
            + snap.bypassed_total;
        snap
    }
}

/// Process-wide lifecycle controller and [`Context`] helper facade for [`HeaderSizeGuardPlugin`].
impl HeaderSizeGuardPlugin {
    /// Compiles and installs the process-wide [`HeaderSizeGuardEngine`] singleton once.
    ///
    /// # Arguments
    ///
    /// - `HeaderSizeGuardConfig` - Declarative guard configuration.
    ///
    /// # Returns
    ///
    /// - `Result<HeaderSizeGuardEngine, HeaderSizeGuardError>` - Installed global engine handle or error.
    pub fn init(
        config: HeaderSizeGuardConfig,
    ) -> Result<HeaderSizeGuardEngine, HeaderSizeGuardError> {
        let engine: HeaderSizeGuardEngine = HeaderSizeGuardEngine::compile(config)?;
        HEADER_SIZE_GUARD_ENGINE
            .set(engine.clone())
            .map_err(|_: HeaderSizeGuardEngine| HeaderSizeGuardError::AlreadyInitialized)?;
        Ok(engine)
    }

    /// Returns the installed process-wide [`HeaderSizeGuardEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<&'static HeaderSizeGuardEngine>` - Global engine reference, or `None`.
    #[inline]
    pub fn get() -> Option<&'static HeaderSizeGuardEngine> {
        HEADER_SIZE_GUARD_ENGINE.get()
    }

    /// Reads the per-request [`HeaderBudgetSummary`] recorded on `ctx`, if evaluated.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<HeaderBudgetSummary>` - Recorded header budget summary.
    #[inline]
    pub fn summary(ctx: &Context) -> Option<HeaderBudgetSummary> {
        read_budget_summary(ctx)
    }

    /// Returns the live telemetry snapshot of the installed global engine, if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<HeaderSizeGuardMetricsSnapshot>` - Aggregated telemetry counters.
    #[inline]
    pub fn metrics() -> Option<HeaderSizeGuardMetricsSnapshot> {
        Self::get().map(HeaderSizeGuardEngine::metrics)
    }
}

/// Implements [`ServerHook`] for [`HeaderSizeGuardRequestHook`] (`#[request_middleware(-140)]`).
impl ServerHook for HeaderSizeGuardRequestHook {
    /// Constructs a per-request [`HeaderSizeGuardRequestHook`].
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

    /// Synchronously evaluates request header/URI budgets without creating an async future on allowed requests.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when uninitialized or permitted; `None` when a rejection must flush asynchronously.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = HeaderSizeGuardPlugin::get() else {
            return Some(Status::Continue);
        };
        engine.process_request_sync(ctx)
    }

    /// Evaluates request budgets and flushes `431`/`414`/`400` rejections onto `stream`.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Continue` when permitted; `Status::Reject` when blocked.
    #[inline(always)]
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(engine) = HeaderSizeGuardPlugin::get() else {
            return Status::Continue;
        };
        if let Some(violation) = take_guard_reject(ctx) {
            engine.send_rejection(stream, ctx, violation).await;
            return Status::Reject;
        }
        match engine.process_request_sync(ctx) {
            Some(status) => status,
            None => {
                let violation: HeaderSizeGuardViolation = take_guard_reject(ctx)
                    .unwrap_or(HeaderSizeGuardViolation::TotalHeaderBytesExceeded);
                engine.send_rejection(stream, ctx, violation).await;
                Status::Reject
            }
        }
    }
}

/// Implements [`ServerHook`] for [`HeaderSizeGuardResponseHook`] (`#[response_middleware(-26)]`).
impl ServerHook for HeaderSizeGuardResponseHook {
    /// Constructs a per-response [`HeaderSizeGuardResponseHook`].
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

    /// Synchronously emits optional diagnostic budget response headers with zero-alloc skip when disabled.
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
        let Some(engine) = HeaderSizeGuardPlugin::get() else {
            return Some(Status::Continue);
        };
        let _: bool = engine.process_response_sync(ctx);
        Some(Status::Continue)
    }

    /// Emits optional diagnostic budget response headers.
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
