use super::*;

/// Human-readable formatting for [`OpenRedirectGuardError`].
impl Display for OpenRedirectGuardError {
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
            Self::InvalidHost(host) => {
                f.write_str(ERR_INVALID_HOST)?;
                f.write_str(host)
            }
            Self::InvalidParamName(param) => {
                f.write_str(ERR_INVALID_PARAM_NAME)?;
                f.write_str(param)
            }
            Self::InvalidHeaderName(name) => {
                f.write_str(ERR_INVALID_HEADER_NAME)?;
                f.write_str(name)
            }
            Self::InvalidFallbackPath(path) => {
                f.write_str(ERR_INVALID_FALLBACK_PATH)?;
                f.write_str(path)
            }
            Self::AlreadyInitialized => f.write_str(ERR_ALREADY_INITIALIZED),
        }
    }
}

/// Marks [`OpenRedirectGuardError`] as a standard error type.
impl Error for OpenRedirectGuardError {}

/// Constructors and fluent builders for [`OpenRedirectGuardPathRule`].
impl OpenRedirectGuardPathRule {
    /// Creates an active segment-bounded path rule inheriting unspecified policy fields from the global config.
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
            mode: None,
            allow_same_origin: None,
            allow_relative_paths: None,
            require_https_for_absolute: None,
            inspect_request_queries: None,
            inspect_response_location: None,
            fallback_path: None,
        }
    }

    /// Creates a disabled path rule that cleanly bypasses open-redirect checks for matching paths.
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

    /// Overrides the enforcement mode for this path prefix.
    ///
    /// # Arguments
    ///
    /// - `OpenRedirectGuardMode` - Enforcement action mode.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    pub fn with_mode(mut self, mode: OpenRedirectGuardMode) -> Self {
        self.set_mode(Some(mode));
        self
    }

    /// Overrides `allow_same_origin` for this path prefix.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether same-origin absolute redirects are permitted.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    pub fn with_allow_same_origin(mut self, allow: bool) -> Self {
        self.set_allow_same_origin(Some(allow));
        self
    }

    /// Overrides `allow_relative_paths` for this path prefix.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether safe relative redirect paths are permitted.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    pub fn with_allow_relative_paths(mut self, allow: bool) -> Self {
        self.set_allow_relative_paths(Some(allow));
        self
    }

    /// Overrides `require_https_for_absolute` for this path prefix.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether absolute redirects must use `https:`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    pub fn with_require_https_for_absolute(mut self, require: bool) -> Self {
        self.set_require_https_for_absolute(Some(require));
        self
    }

    /// Overrides `inspect_request_queries` for this path prefix.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether request redirect query parameters are inspected.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    pub fn with_inspect_request_queries(mut self, inspect: bool) -> Self {
        self.set_inspect_request_queries(Some(inspect));
        self
    }

    /// Overrides `inspect_response_location` for this path prefix.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether `3xx` response `Location` headers are inspected.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    pub fn with_inspect_response_location(mut self, inspect: bool) -> Self {
        self.set_inspect_response_location(Some(inspect));
        self
    }

    /// Overrides the safe fallback path used in `SanitizeFallback` mode for this prefix.
    ///
    /// # Arguments
    ///
    /// - `P` - Safe relative fallback path starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    pub fn with_fallback_path<P>(mut self, fallback: P) -> Self
    where
        P: Into<String>,
    {
        self.set_fallback_path(Some(fallback.into()));
        self
    }
}

/// Default construction for [`OpenRedirectGuardConfig`].
impl Default for OpenRedirectGuardConfig {
    /// Constructs the [`OpenRedirectGuardPreset::StandardWeb`] default configuration.
    ///
    /// # Returns
    ///
    /// - `Self` - Standard web configuration.
    fn default() -> Self {
        Self::from_preset(OpenRedirectGuardPreset::StandardWeb)
    }
}

/// Preset constructors and fluent builders for [`OpenRedirectGuardConfig`].
impl OpenRedirectGuardConfig {
    /// Builds a curated [`OpenRedirectGuardConfig`] from `preset`.
    ///
    /// # Arguments
    ///
    /// - `OpenRedirectGuardPreset` - Security preset.
    ///
    /// # Returns
    ///
    /// - `Self` - Pre-populated configuration.
    pub fn from_preset(preset: OpenRedirectGuardPreset) -> Self {
        let default_params: Vec<String> = DEFAULT_REDIRECT_QUERY_PARAMS
            .iter()
            .map(|&s: &&str| s.to_owned())
            .collect();
        match preset {
            OpenRedirectGuardPreset::StandardWeb => Self {
                enabled: true,
                mode: OpenRedirectGuardMode::Block,
                allow_same_origin: true,
                allow_relative_paths: true,
                require_https_for_absolute: false,
                inspect_request_queries: true,
                inspect_response_location: true,
                inspect_referer_header: false,
                query_params: default_params,
                inspect_headers: Vec::new(),
                allowed_hosts: Vec::new(),
                fallback_path: DEFAULT_SAFE_FALLBACK_PATH.to_owned(),
                reject_status_code: STATUS_400_CODE,
                emit_diagnostic_header: false,
                path_rules: Vec::new(),
                excluded_paths: Vec::new(),
                excluded_prefixes: Vec::new(),
            },
            OpenRedirectGuardPreset::StrictSameOrigin => Self {
                enabled: true,
                mode: OpenRedirectGuardMode::Block,
                allow_same_origin: true,
                allow_relative_paths: true,
                require_https_for_absolute: true,
                inspect_request_queries: true,
                inspect_response_location: true,
                inspect_referer_header: true,
                query_params: default_params,
                inspect_headers: Vec::new(),
                allowed_hosts: Vec::new(),
                fallback_path: DEFAULT_SAFE_FALLBACK_PATH.to_owned(),
                reject_status_code: STATUS_403_CODE,
                emit_diagnostic_header: true,
                path_rules: Vec::new(),
                excluded_paths: Vec::new(),
                excluded_prefixes: Vec::new(),
            },
            OpenRedirectGuardPreset::MultiDomainSso => Self {
                enabled: true,
                mode: OpenRedirectGuardMode::SanitizeFallback,
                allow_same_origin: true,
                allow_relative_paths: true,
                require_https_for_absolute: true,
                inspect_request_queries: true,
                inspect_response_location: true,
                inspect_referer_header: false,
                query_params: default_params,
                inspect_headers: Vec::new(),
                allowed_hosts: Vec::new(),
                fallback_path: DEFAULT_SAFE_FALLBACK_PATH.to_owned(),
                reject_status_code: STATUS_400_CODE,
                emit_diagnostic_header: true,
                path_rules: Vec::new(),
                excluded_paths: Vec::new(),
                excluded_prefixes: Vec::new(),
            },
            OpenRedirectGuardPreset::AuditOnly => {
                let mut cfg: Self = Self::from_preset(OpenRedirectGuardPreset::StandardWeb);
                cfg.set_mode(OpenRedirectGuardMode::MonitorOnly);
                cfg.set_emit_diagnostic_header(true);
                cfg
            }
            OpenRedirectGuardPreset::Disabled => {
                let mut cfg: Self = Self::from_preset(OpenRedirectGuardPreset::StandardWeb);
                cfg.set_enabled(false);
                cfg
            }
        }
    }

    /// Enables or disables open-redirect validation.
    ///
    /// # Arguments
    ///
    /// - `bool` - Enablement flag.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_enabled(mut self, enabled: bool) -> Self {
        self.set_enabled(enabled);
        self
    }

    /// Sets the enforcement mode (`Block`, `SanitizeFallback`, or `MonitorOnly`).
    ///
    /// # Arguments
    ///
    /// - `OpenRedirectGuardMode` - Enforcement action mode.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_mode(mut self, mode: OpenRedirectGuardMode) -> Self {
        self.set_mode(mode);
        self
    }

    /// Configures whether absolute redirects matching the incoming `Host` header are permitted.
    ///
    /// # Arguments
    ///
    /// - `bool` - Same-origin allowance flag.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_allow_same_origin(mut self, allow: bool) -> Self {
        self.set_allow_same_origin(allow);
        self
    }

    /// Configures whether safe relative redirect paths are permitted.
    ///
    /// # Arguments
    ///
    /// - `bool` - Relative path allowance flag.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_allow_relative_paths(mut self, allow: bool) -> Self {
        self.set_allow_relative_paths(allow);
        self
    }

    /// Configures whether absolute redirect URLs must use `https:`.
    ///
    /// # Arguments
    ///
    /// - `bool` - HTTPS-only flag for absolute redirects.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_require_https_for_absolute(mut self, require: bool) -> Self {
        self.set_require_https_for_absolute(require);
        self
    }

    /// Enables or disables request-phase redirect query parameter validation.
    ///
    /// # Arguments
    ///
    /// - `bool` - Query validation toggle.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_inspect_request_queries(mut self, inspect: bool) -> Self {
        self.set_inspect_request_queries(inspect);
        self
    }

    /// Enables or disables response-phase `3xx` `Location` header validation.
    ///
    /// # Arguments
    ///
    /// - `bool` - Response `Location` validation toggle.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_inspect_response_location(mut self, inspect: bool) -> Self {
        self.set_inspect_response_location(inspect);
        self
    }

    /// Enables or disables `Referer` request header validation.
    ///
    /// # Arguments
    ///
    /// - `bool` - `Referer` validation toggle.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_inspect_referer_header(mut self, inspect: bool) -> Self {
        self.set_inspect_referer_header(inspect);
        self
    }

    /// Replaces the list of redirect query parameter names inspected during request validation.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator of query parameter names.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_query_params<I, S>(mut self, params: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.set_query_params(params.into_iter().map(Into::into).collect());
        self
    }

    /// Appends a single redirect query parameter name to the inspection list.
    ///
    /// # Arguments
    ///
    /// - `S` - Query parameter name.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_query_param<S>(mut self, param: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_query_params().push(param.into());
        self
    }

    /// Adds a case-insensitive request header name whose value is validated as a redirect target.
    ///
    /// # Arguments
    ///
    /// - `S` - HTTP header name (for example `"X-Redirect-Target"`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_inspect_header<S>(mut self, header_name: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_inspect_headers().push(header_name.into());
        self
    }

    /// Adds an exact hostname (`"app.example.com"`) or wildcard subdomain (`"*.example.com"`) to the allowlist.
    ///
    /// # Arguments
    ///
    /// - `S` - Host allowlist pattern.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_allowed_host<S>(mut self, host: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_allowed_hosts().push(host.into());
        self
    }

    /// Sets the safe relative fallback path written into `Location` in `SanitizeFallback` mode.
    ///
    /// # Arguments
    ///
    /// - `P` - Safe relative path starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_fallback_path<P>(mut self, path: P) -> Self
    where
        P: Into<String>,
    {
        self.set_fallback_path(path.into());
        self
    }

    /// Sets the HTTP rejection status code (`400` or `403`).
    ///
    /// # Arguments
    ///
    /// - `usize` - Rejection HTTP status code (`403` emits `403 Forbidden`; all others emit `400 Bad Request`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_reject_status_code(mut self, status_code: usize) -> Self {
        self.set_reject_status_code(status_code);
        self
    }

    /// Enables or disables emitting the `X-Open-Redirect-Guard` response diagnostic header.
    ///
    /// # Arguments
    ///
    /// - `bool` - Diagnostic header toggle.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_emit_diagnostic_header(mut self, emit: bool) -> Self {
        self.set_emit_diagnostic_header(emit);
        self
    }

    /// Adds a segment-bounded path override rule.
    ///
    /// # Arguments
    ///
    /// - `OpenRedirectGuardPathRule` - Per-prefix override rule.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_path_rule(mut self, rule: OpenRedirectGuardPathRule) -> Self {
        self.get_mut_path_rules().push(rule);
        self
    }

    /// Adds an exact request path excluded from open-redirect inspection.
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

    /// Adds a segment-bounded path prefix excluded from open-redirect inspection.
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

/// Compact debug formatting for [`OpenRedirectGuardEngine`].
impl Debug for OpenRedirectGuardEngine {
    /// Formats summary configuration metadata for [`OpenRedirectGuardEngine`].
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
        let exact_hosts: usize = if let Some(ref set) = inner.allowed_hosts_set {
            set.len()
        } else {
            inner.allowed_hosts_small.len()
        };
        let total_hosts: usize = exact_hosts + inner.allowed_host_suffixes.len();
        f.debug_struct(DEBUG_ENGINE_NAME)
            .field(DEBUG_FIELD_ENABLED, &inner.default_rule.enabled)
            .field(DEBUG_FIELD_MODE, &inner.default_rule.mode)
            .field(DEBUG_FIELD_ALLOWED_HOSTS, &total_hosts)
            .field(DEBUG_FIELD_RULE_COUNT, &inner.path_rules.len())
            .finish()
    }
}

/// Core compilation, target validation, request/response hooks, wire emission, and telemetry for [`OpenRedirectGuardEngine`].
impl OpenRedirectGuardEngine {
    /// Compiles a validated zero-allocation [`OpenRedirectGuardEngine`] from `config`.
    ///
    /// # Arguments
    ///
    /// - `OpenRedirectGuardConfig` - Declarative open-redirect guard configuration.
    ///
    /// # Returns
    ///
    /// - `Result<Self, OpenRedirectGuardError>` - Compiled engine or validation error.
    pub fn compile(config: OpenRedirectGuardConfig) -> Result<Self, OpenRedirectGuardError> {
        let default_fallback: String = validate_fallback_path(config.get_fallback_path())?;
        let default_rule: CompiledRedirectRule = CompiledRedirectRule {
            prefix: Box::from(""),
            enabled: config.get_enabled(),
            mode: config.get_mode(),
            allow_same_origin: config.get_allow_same_origin(),
            allow_relative_paths: config.get_allow_relative_paths(),
            require_https_for_absolute: config.get_require_https_for_absolute(),
            inspect_request_queries: config.get_inspect_request_queries(),
            inspect_response_location: config.get_inspect_response_location(),
            fallback_path: default_fallback.into_boxed_str(),
        };
        let mut compiled_rules: Vec<CompiledRedirectRule> =
            Vec::with_capacity(config.get_path_rules().len());
        for rule in config.get_path_rules() {
            let prefix: String = normalize_config_path(rule.get_prefix())?;
            let fallback: Box<str> = match rule.get_fallback_path() {
                Some(raw_fb) => validate_fallback_path(&raw_fb)?.into_boxed_str(),
                None => default_rule.fallback_path.clone(),
            };
            compiled_rules.push(CompiledRedirectRule {
                prefix: prefix.into_boxed_str(),
                enabled: rule.get_enabled(),
                mode: rule.get_mode().unwrap_or(default_rule.mode),
                allow_same_origin: rule
                    .get_allow_same_origin()
                    .unwrap_or(default_rule.allow_same_origin),
                allow_relative_paths: rule
                    .get_allow_relative_paths()
                    .unwrap_or(default_rule.allow_relative_paths),
                require_https_for_absolute: rule
                    .get_require_https_for_absolute()
                    .unwrap_or(default_rule.require_https_for_absolute),
                inspect_request_queries: rule
                    .get_inspect_request_queries()
                    .unwrap_or(default_rule.inspect_request_queries),
                inspect_response_location: rule
                    .get_inspect_response_location()
                    .unwrap_or(default_rule.inspect_response_location),
                fallback_path: fallback,
            });
        }
        compiled_rules.sort_by(|a: &CompiledRedirectRule, b: &CompiledRedirectRule| {
            b.prefix.len().cmp(&a.prefix.len())
        });
        let rule_prefixes: Vec<&str> = compiled_rules
            .iter()
            .map(|r: &CompiledRedirectRule| r.prefix.as_ref())
            .collect();
        let (path_rule_first_mask, has_root_path_rule): PrefixFilterMask =
            build_prefix_filter_mask(&rule_prefixes);
        let mut params_vec: Vec<String> = Vec::with_capacity(config.get_query_params().len());
        for raw_param in config.get_query_params() {
            let lower: String = normalize_param_name(raw_param)?;
            if !params_vec
                .iter()
                .any(|existing: &String| existing.as_str() == lower.as_str())
            {
                params_vec.push(lower);
            }
        }
        let has_query_params: bool = !params_vec.is_empty();
        let query_param_first_mask: [u64; 4] = build_ci_first_byte_mask(&params_vec);
        let mut query_param_len_mask: u64 = 0;
        for name in &params_vec {
            query_param_len_mask |= 1u64 << (name.len().min(63) as u32);
        }
        let (query_params_small, query_params_set): CompiledStringSet =
            compile_string_set(params_vec, LINEAR_SET_THRESHOLD);
        let mut headers_vec: Vec<String> =
            Vec::with_capacity(config.get_inspect_headers().len() + 1);
        if config.get_inspect_referer_header() {
            headers_vec.push(REFERER.to_owned());
        }
        for raw_hdr in config.get_inspect_headers() {
            let lower: String = normalize_header_name(raw_hdr)?;
            if !headers_vec
                .iter()
                .any(|existing: &String| existing.as_str() == lower.as_str())
            {
                headers_vec.push(lower);
            }
        }
        let inspect_headers: Box<[Box<str>]> = headers_vec
            .into_iter()
            .map(String::into_boxed_str)
            .collect::<Vec<Box<str>>>()
            .into_boxed_slice();
        let mut exact_hosts_vec: Vec<String> = Vec::new();
        let mut wildcard_suffixes_vec: Vec<String> = Vec::new();
        for raw_host in config.get_allowed_hosts() {
            let (norm, is_wildcard): NormalizedHostPattern = normalize_allowed_host(raw_host)?;
            if is_wildcard {
                if !wildcard_suffixes_vec
                    .iter()
                    .any(|existing: &String| existing.as_str() == norm.as_str())
                {
                    wildcard_suffixes_vec.push(norm);
                }
            } else if !exact_hosts_vec
                .iter()
                .any(|existing: &String| existing.as_str() == norm.as_str())
            {
                exact_hosts_vec.push(norm);
            }
        }
        let has_allowed_hosts: bool =
            !exact_hosts_vec.is_empty() || !wildcard_suffixes_vec.is_empty();
        let (allowed_hosts_small, allowed_hosts_set): CompiledStringSet =
            compile_string_set(exact_hosts_vec, LINEAR_SET_THRESHOLD);
        let allowed_host_suffixes: Box<[Box<str>]> = wildcard_suffixes_vec
            .into_iter()
            .map(String::into_boxed_str)
            .collect::<Vec<Box<str>>>()
            .into_boxed_slice();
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
        let (excluded_small, excluded_set): CompiledStringSet =
            compile_string_set(excluded_exact_vec, LINEAR_SET_THRESHOLD);
        let excluded_prefixes: Box<[Box<str>]> = excluded_prefix_vec
            .into_iter()
            .map(String::into_boxed_str)
            .collect::<Vec<Box<str>>>()
            .into_boxed_slice();
        let (reject_status_code, reject_body): RejectionMeta =
            rejection_meta_for_status(config.get_reject_status_code());
        let wire_status: &str = if reject_status_code == STATUS_403_CODE {
            WIRE_STATUS_403
        } else {
            WIRE_STATUS_400
        };
        let wire_reject: Box<[u8]> = build_frozen_wire(wire_status, reject_body, false);
        let wire_reject_head: Box<[u8]> = build_frozen_wire(wire_status, reject_body, true);
        let telemetry: Box<[OpenRedirectTelemetryStripe; TELEMETRY_STRIPE_COUNT]> =
            Box::new(from_fn(|_: usize| OpenRedirectTelemetryStripe::default()));
        Ok(Self {
            inner: Arc::new(OpenRedirectGuardEngineInner {
                default_rule,
                path_rules: compiled_rules.into_boxed_slice(),
                path_rule_first_mask,
                has_root_path_rule,
                query_params_small,
                query_params_set,
                query_param_first_mask,
                query_param_len_mask,
                has_query_params,
                inspect_headers,
                allowed_hosts_small,
                allowed_hosts_set,
                allowed_host_suffixes,
                has_allowed_hosts,
                reject_status_code,
                emit_diagnostic_header: config.get_emit_diagnostic_header(),
                excluded_small,
                excluded_set,
                excluded_prefixes,
                excluded_first_mask,
                has_root_exclusion,
                has_exclusions,
                wire_reject,
                wire_reject_head,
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
        for pre in inner.excluded_prefixes.iter() {
            if path_matches_prefix(path, pre.as_ref()) {
                return true;
            }
        }
        false
    }

    /// Resolves the effective [`CompiledRedirectRule`] for `path` (longest-prefix rule or default).
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `&CompiledRedirectRule` - Active compiled policy rule.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    fn resolve_rule(&self, path: &str) -> &CompiledRedirectRule {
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

    /// Reports whether query parameter `key` matches any configured redirect query parameter name.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming query parameter key.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `key` must be validated as a redirect target.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    fn is_redirect_query_param(&self, key: &str) -> bool {
        let Self { inner } = self;
        let bytes: &[u8] = key.as_bytes();
        if bytes.is_empty() {
            return false;
        }
        if (inner.query_param_len_mask & (1u64 << (bytes.len().min(63) as u32))) == 0 {
            return false;
        }
        let first: u8 = bytes[0];
        if (inner.query_param_first_mask[(first >> 6) as usize] & (1u64 << (first & 63))) == 0 {
            return false;
        }
        if let Some(ref set) = inner.query_params_set {
            if set.contains(key) {
                return true;
            }
            if bytes.len() <= MAX_NAME_LEN {
                let mut stack: [MaybeUninit<u8>; MAX_NAME_LEN] =
                    [MaybeUninit::uninit(); MAX_NAME_LEN];
                let dst: *mut u8 = stack.as_mut_ptr().cast::<u8>();
                let lower: &str = unsafe {
                    for (i, &b) in bytes.iter().enumerate() {
                        dst.add(i).write(b.to_ascii_lowercase());
                    }
                    from_utf8_unchecked(from_raw_parts(dst.cast_const(), bytes.len()))
                };
                return set.contains(lower);
            }
            return false;
        }
        for param in inner.query_params_small.iter() {
            if param.as_ref().eq_ignore_ascii_case(key) {
                return true;
            }
        }
        false
    }

    /// Reports whether normalized hostname `host` is permitted by `allowed_hosts` or same-origin `request_host`.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Normalized destination hostname bytes.
    /// - `&CompiledRedirectRule` - Active compiled policy rule.
    /// - `Option<&str>` - Optional incoming HTTP `Host` header value.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the destination host is trusted.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    fn is_host_trusted(
        &self,
        host: &[u8],
        rule: &CompiledRedirectRule,
        request_host: Option<&str>,
    ) -> bool {
        let Self { inner } = self;
        if rule.allow_same_origin
            && let Some(req_host_raw) = request_host
            && let Some(req_host) = extract_host_from_authority(req_host_raw.trim().as_bytes())
            && host.eq_ignore_ascii_case(req_host)
        {
            return true;
        }
        if !inner.has_allowed_hosts {
            return false;
        }
        let mut lower_buf: [MaybeUninit<u8>; MAX_HOST_LEN] = [MaybeUninit::uninit(); MAX_HOST_LEN];
        let dst: *mut u8 = lower_buf.as_mut_ptr().cast::<u8>();
        let lower_host: &str = unsafe {
            for (i, &b) in host.iter().enumerate() {
                dst.add(i).write(b.to_ascii_lowercase());
            }
            from_utf8_unchecked(from_raw_parts(dst.cast_const(), host.len()))
        };
        if let Some(ref set) = inner.allowed_hosts_set {
            if set.contains(lower_host) {
                return true;
            }
        } else {
            for exact in inner.allowed_hosts_small.iter() {
                if exact.as_ref() == lower_host {
                    return true;
                }
            }
        }
        for suffix in inner.allowed_host_suffixes.iter() {
            let suf: &str = suffix.as_ref();
            if lower_host.len() > suf.len() && lower_host.ends_with(suf) {
                return true;
            }
        }
        false
    }

    /// Validates a structural URL prefix slice against `rule` and optional `request_host`.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Structural URL prefix slice (before `?`/`#`).
    /// - `&CompiledRedirectRule` - Active compiled policy rule.
    /// - `Option<&str>` - Incoming `Host` header value, if present.
    ///
    /// # Returns
    ///
    /// - `TargetValidationResult` - `Ok(())` when safe, or the detected [`OpenRedirectViolation`].
    #[inline]
    fn validate_structural_prefix(
        &self,
        prefix: &[u8],
        rule: &CompiledRedirectRule,
        request_host: Option<&str>,
    ) -> TargetValidationResult {
        if prefix.is_empty() {
            return if rule.allow_relative_paths {
                Ok(())
            } else {
                Err(OpenRedirectViolation::RelativePathDisallowed)
            };
        }
        if prefix[0] == BYTE_BACKSLASH
            || (prefix[0] == BYTE_SLASH
                && prefix.len() >= 2
                && (prefix[1] == BYTE_SLASH || prefix[1] == BYTE_BACKSLASH))
        {
            return Err(OpenRedirectViolation::ProtocolRelative);
        }
        let mut scheme_colon: Option<usize> = None;
        if prefix[0].is_ascii_alphabetic() {
            let mut i: usize = 1;
            while i < prefix.len() {
                let b: u8 = prefix[i];
                if b == BYTE_COLON {
                    scheme_colon = Some(i);
                    break;
                }
                if !SCHEME_CHAR_LUT[b as usize] {
                    break;
                }
                i += 1;
            }
        }
        let Some(colon_pos) = scheme_colon else {
            return if rule.allow_relative_paths {
                Ok(())
            } else {
                Err(OpenRedirectViolation::RelativePathDisallowed)
            };
        };
        let scheme: &[u8] = &prefix[..colon_pos];
        let is_https: bool = scheme.eq_ignore_ascii_case(SCHEME_HTTPS.as_bytes());
        let is_http: bool = !is_https && scheme.eq_ignore_ascii_case(SCHEME_HTTP.as_bytes());
        if !is_https && !is_http {
            return Err(OpenRedirectViolation::DangerousScheme);
        }
        let after_colon: &[u8] = &prefix[colon_pos + 1..];
        if after_colon.len() < 2 || after_colon[0] != BYTE_SLASH || after_colon[1] != BYTE_SLASH {
            return Err(OpenRedirectViolation::ProtocolRelative);
        }
        if is_http && rule.require_https_for_absolute {
            return Err(OpenRedirectViolation::InsecureScheme);
        }
        let after_slashes: &[u8] = &after_colon[2..];
        let auth_end: usize = after_slashes
            .iter()
            .position(|&b: &u8| b == BYTE_SLASH || b == BYTE_BACKSLASH)
            .unwrap_or(after_slashes.len());
        let authority: &[u8] = &after_slashes[..auth_end];
        if authority.contains(&BYTE_AT) {
            return Err(OpenRedirectViolation::UserinfoSpoofing);
        }
        if auth_end < after_slashes.len() && after_slashes[auth_end] == BYTE_BACKSLASH {
            return Err(OpenRedirectViolation::ProtocolRelative);
        }
        let Some(host) = extract_host_from_authority(authority) else {
            return Err(OpenRedirectViolation::UntrustedHost);
        };
        if self.is_host_trusted(host, rule, request_host) {
            Ok(())
        } else {
            Err(OpenRedirectViolation::UntrustedHost)
        }
    }

    /// Cold-outlined two-pass percent-decoding validator keeping 2KB stack buffers off the hot path.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Raw redirect target bytes containing at least one `'%'`.
    /// - `&CompiledRedirectRule` - Active compiled policy rule.
    /// - `Option<&str>` - Incoming `Host` header value, if present.
    ///
    /// # Returns
    ///
    /// - `TargetValidationResult` - `Ok(())` when safe, or the detected [`OpenRedirectViolation`].
    #[cold]
    #[inline(never)]
    fn validate_percent_target_cold(
        &self,
        raw_bytes: &[u8],
        rule: &CompiledRedirectRule,
        request_host: Option<&str>,
    ) -> TargetValidationResult {
        if has_percent_encoded_ctl(raw_bytes) {
            return Err(OpenRedirectViolation::ControlCharOrCrlf);
        }
        let raw_prefix: &[u8] = target_structural_prefix(raw_bytes);
        if raw_prefix.len() > DECODE_STACK_CAP {
            return Err(OpenRedirectViolation::ControlCharOrCrlf);
        }
        let mut buf_a: [u8; DECODE_STACK_CAP] = [0u8; DECODE_STACK_CAP];
        let (len1, changed1): (usize, bool) = percent_decode_pass(raw_prefix, &mut buf_a);
        let mut buf_b: [u8; DECODE_STACK_CAP] = [0u8; DECODE_STACK_CAP];
        let decoded: &[u8] = if changed1 {
            let (len2, _): (usize, bool) = percent_decode_pass(&buf_a[..len1], &mut buf_b);
            &buf_b[..len2]
        } else {
            &buf_a[..len1]
        };
        if (scan_target_flags_simd(decoded) & FLAG_CTL_OR_SPACE) != 0 {
            return Err(OpenRedirectViolation::ControlCharOrCrlf);
        }
        let prefix: &[u8] = target_structural_prefix(decoded);
        self.validate_structural_prefix(prefix, rule, request_host)
    }

    /// Validates a single redirect target slice against `rule` and optional same-origin `request_host`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Raw redirect target value.
    /// - `&CompiledRedirectRule` - Effective compiled rule.
    /// - `Option<&str>` - Incoming `Host` header value, if present.
    ///
    /// # Returns
    ///
    /// - `TargetValidationResult` - `Ok(())` when safe, or the first detected [`OpenRedirectViolation`].
    #[inline]
    fn validate_target_with_rule(
        &self,
        raw_target: &str,
        rule: &CompiledRedirectRule,
        request_host: Option<&str>,
    ) -> TargetValidationResult {
        let raw_bytes: &[u8] = raw_target.as_bytes();
        if raw_bytes.is_empty() {
            return if rule.allow_relative_paths {
                Ok(())
            } else {
                Err(OpenRedirectViolation::RelativePathDisallowed)
            };
        }
        let flags: u8 = scan_target_flags_simd(raw_bytes);
        if (flags & FLAG_CTL_OR_SPACE) != 0 {
            return Err(OpenRedirectViolation::ControlCharOrCrlf);
        }
        if raw_bytes[0] == BYTE_SLASH
            && (raw_bytes.len() == 1
                || (raw_bytes[1] != BYTE_SLASH && raw_bytes[1] != BYTE_BACKSLASH))
            && (flags & ((FLAG_PERCENT | FLAG_BACKSLASH) | FLAG_COLON)) == 0
        {
            return if rule.allow_relative_paths {
                Ok(())
            } else {
                Err(OpenRedirectViolation::RelativePathDisallowed)
            };
        }
        if (flags & FLAG_PERCENT) != 0 {
            return self.validate_percent_target_cold(raw_bytes, rule, request_host);
        }
        let prefix: &[u8] = target_structural_prefix(raw_bytes);
        self.validate_structural_prefix(prefix, rule, request_host)
    }

    /// Validates a redirect target URL or path against the engine's default policy and optional `request_host`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Candidate redirect target string.
    /// - `Option<&str>` - Optional incoming HTTP `Host` header for same-origin checks.
    ///
    /// # Returns
    ///
    /// - `Result<(), OpenRedirectViolation>` - `Ok(())` when safe, or the detected violation.
    #[inline]
    pub fn validate_target(
        &self,
        raw_target: &str,
        request_host: Option<&str>,
    ) -> Result<(), OpenRedirectViolation> {
        let Self { inner } = self;
        self.validate_target_with_rule(raw_target, &inner.default_rule, request_host)
    }

    /// Evaluates all configured redirect query parameters and headers on `request`.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    ///
    /// # Returns
    ///
    /// - `OpenRedirectGuardSummary` - Evaluated outcome, optional violation, and target count.
    #[inline]
    pub fn evaluate_request(&self, request: &Request) -> OpenRedirectGuardSummary {
        let Self { inner } = self;
        let path: &str = request.get_path().as_str();
        if self.is_path_excluded(path) {
            return OpenRedirectGuardSummary {
                outcome: OpenRedirectOutcome::Bypassed,
                ..OpenRedirectGuardSummary::default()
            };
        }
        let rule: &CompiledRedirectRule = self.resolve_rule(path);
        if !rule.enabled {
            return OpenRedirectGuardSummary {
                outcome: OpenRedirectOutcome::Bypassed,
                ..OpenRedirectGuardSummary::default()
            };
        }
        let headers: &RequestHeaders = request.get_headers();
        let mut request_host_cached: Option<Option<&str>> = None;
        let mut checked_targets: usize = 0;
        let mut violation: Option<OpenRedirectViolation> = None;
        if rule.inspect_request_queries && inner.has_query_params {
            let querys: &RequestQuerys = request.get_querys();
            if !querys.is_empty() {
                for (key, vals) in querys {
                    if !self.is_redirect_query_param(key.as_str()) {
                        continue;
                    }
                    for val in vals {
                        checked_targets += 1;
                        if violation.is_none() {
                            let req_host: Option<&str> = match request_host_cached {
                                Some(cached) => cached,
                                None => {
                                    let resolved: Option<&str> =
                                        find_request_header_back(headers, HOST);
                                    request_host_cached = Some(resolved);
                                    resolved
                                }
                            };
                            if let Err(v) =
                                self.validate_target_with_rule(val.as_str(), rule, req_host)
                            {
                                violation = Some(v);
                            }
                        }
                    }
                }
            }
        }
        if !inner.inspect_headers.is_empty() && !headers.is_empty() {
            for hdr_name in inner.inspect_headers.iter() {
                if let Some(val) = find_request_header_back(headers, hdr_name.as_ref()) {
                    checked_targets += 1;
                    if violation.is_none() {
                        let req_host: Option<&str> = match request_host_cached {
                            Some(cached) => cached,
                            None => {
                                let resolved: Option<&str> =
                                    find_request_header_back(headers, HOST);
                                request_host_cached = Some(resolved);
                                resolved
                            }
                        };
                        if let Err(v) = self.validate_target_with_rule(val, rule, req_host) {
                            violation = Some(v);
                        }
                    }
                }
            }
        }
        let outcome: OpenRedirectOutcome = match violation {
            None => OpenRedirectOutcome::Allowed,
            Some(_) => match rule.mode {
                OpenRedirectGuardMode::MonitorOnly => OpenRedirectOutcome::Monitored,
                OpenRedirectGuardMode::Block | OpenRedirectGuardMode::SanitizeFallback => {
                    OpenRedirectOutcome::BlockedRequest
                }
            },
        };
        OpenRedirectGuardSummary {
            outcome,
            violation,
            checked_request_targets: checked_targets,
            checked_response_location: false,
        }
    }

    /// Evaluates `ctx` synchronously during the request phase, updating telemetry and staging blocks.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when allowed/monitored/bypassed; `None` when a request rejection must flush asynchronously.
    #[inline]
    pub fn process_request_sync(&self, ctx: &mut Context) -> Option<Status> {
        let Self { inner } = self;
        let stripe: &OpenRedirectTelemetryStripe = &inner.telemetry[current_telemetry_stripe()];
        stripe.requests_checked.fetch_add(1, Ordering::Relaxed);
        let summary: OpenRedirectGuardSummary = self.evaluate_request(ctx.get_request());
        store_guard_summary(ctx, summary);
        match summary.outcome {
            OpenRedirectOutcome::BlockedRequest => {
                stripe.blocked_requests.fetch_add(1, Ordering::Relaxed);
                stash_guard_reject(ctx);
                None
            }
            OpenRedirectOutcome::Monitored => {
                stripe.monitored_violations.fetch_add(1, Ordering::Relaxed);
                Some(Status::Continue)
            }
            _ => Some(Status::Continue),
        }
    }

    /// Inspects `3xx` `Location` headers synchronously during response phase, applying `Block`/`SanitizeFallback`/`MonitorOnly` and optional diagnostic header.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the response was modified (`BlockedResponse`, `SanitizedResponse`, or diagnostic header emitted).
    #[inline]
    pub fn process_response_sync(&self, ctx: &mut Context) -> bool {
        let Self { inner } = self;
        let status: usize = ctx.get_response().get_status_code();
        let is_redir: bool = is_redirect_status(status);
        if !is_redir && !inner.emit_diagnostic_header {
            return false;
        }
        let path: &str = ctx.get_request().get_path().as_str();
        let mut summary: OpenRedirectGuardSummary = read_guard_summary(ctx).unwrap_or_default();
        let mut mutated: bool = false;
        if is_redir
            && summary.outcome != OpenRedirectOutcome::Bypassed
            && !self.is_path_excluded(path)
        {
            let rule: &CompiledRedirectRule = self.resolve_rule(path);
            if rule.enabled && rule.inspect_response_location {
                let stripe: &OpenRedirectTelemetryStripe =
                    &inner.telemetry[current_telemetry_stripe()];
                stripe.responses_checked.fetch_add(1, Ordering::Relaxed);
                let loc_check: Option<TargetValidationResult> =
                    find_response_header_back(ctx.get_response().get_headers(), LOCATION).map(
                        |loc: &str| {
                            let req_host: Option<&str> =
                                find_request_header_back(ctx.get_request().get_headers(), HOST);
                            self.validate_target_with_rule(loc, rule, req_host)
                        },
                    );
                if let Some(res) = loc_check {
                    summary.checked_response_location = true;
                    if let Err(v) = res {
                        summary.violation = Some(v);
                        match rule.mode {
                            OpenRedirectGuardMode::Block => {
                                summary.outcome = OpenRedirectOutcome::BlockedResponse;
                                stripe.blocked_responses.fetch_add(1, Ordering::Relaxed);
                                let (code, body): RejectionMeta =
                                    rejection_meta_for_status(inner.reject_status_code);
                                let response: &mut Response = ctx.get_mut_response();
                                let _: Option<_> = response.get_mut_headers().remove(LOCATION);
                                response
                                    .set_status_code(code)
                                    .set_header(CONTENT_TYPE, DEFAULT_REJECT_CONTENT_TYPE)
                                    .set_body(body);
                                mutated = true;
                            }
                            OpenRedirectGuardMode::SanitizeFallback => {
                                summary.outcome = OpenRedirectOutcome::SanitizedResponse;
                                stripe.sanitized_responses.fetch_add(1, Ordering::Relaxed);
                                upsert_response_header_fast(
                                    ctx.get_mut_response(),
                                    LOCATION,
                                    rule.fallback_path.as_ref(),
                                );
                                mutated = true;
                            }
                            OpenRedirectGuardMode::MonitorOnly => {
                                summary.outcome = OpenRedirectOutcome::Monitored;
                                stripe.monitored_violations.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                    store_guard_summary(ctx, summary);
                }
            }
        }
        if inner.emit_diagnostic_header {
            let mut diag_buf: MaybeUninit<[u8; DIAG_HEADER_STACK_CAP]> = MaybeUninit::uninit();
            let diag_val: &str =
                format_diagnostic_header_stack(summary.outcome, summary.violation, &mut diag_buf);
            upsert_response_header_fast(
                ctx.get_mut_response(),
                HEADER_X_OPEN_REDIRECT_GUARD,
                diag_val,
            );
            mutated = true;
        }
        mutated
    }

    /// Transmits a request-phase rejection using frozen HTTP/1.1 wire frames (full or `HEAD`) or H2/H3 fallback.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request/response context.
    pub(crate) async fn send_rejection(&self, stream: &mut Stream, ctx: &mut Context) {
        let Self { inner } = self;
        let is_head: bool = ctx.get_request().get_method().is_head();
        if ctx.get_request().get_version().is_http1_1()
            && ctx.get_response().get_headers().is_empty()
        {
            let wire: &[u8] = if is_head {
                &inner.wire_reject_head
            } else {
                &inner.wire_reject
            };
            let _: Result<(), ResponseError> = stream.try_send(wire).await;
            return;
        }
        let (status_code, body): RejectionMeta =
            rejection_meta_for_status(inner.reject_status_code);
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
    /// - `OpenRedirectGuardMetricsSnapshot` - Aggregated telemetry counters.
    #[inline]
    pub fn metrics(&self) -> OpenRedirectGuardMetricsSnapshot {
        let Self { inner } = self;
        let mut snap: OpenRedirectGuardMetricsSnapshot =
            OpenRedirectGuardMetricsSnapshot::default();
        for stripe in inner.telemetry.iter() {
            snap.requests_checked += stripe.requests_checked.load(Ordering::Relaxed);
            snap.responses_checked += stripe.responses_checked.load(Ordering::Relaxed);
            snap.blocked_requests += stripe.blocked_requests.load(Ordering::Relaxed);
            snap.blocked_responses += stripe.blocked_responses.load(Ordering::Relaxed);
            snap.sanitized_responses += stripe.sanitized_responses.load(Ordering::Relaxed);
            snap.monitored_violations += stripe.monitored_violations.load(Ordering::Relaxed);
        }
        snap
    }
}

/// Process-wide lifecycle controller and [`Context`] helper facade for [`OpenRedirectGuardPlugin`].
impl OpenRedirectGuardPlugin {
    /// Compiles and installs the process-wide [`OpenRedirectGuardEngine`] singleton once.
    ///
    /// # Arguments
    ///
    /// - `OpenRedirectGuardConfig` - Declarative open-redirect guard configuration.
    ///
    /// # Returns
    ///
    /// - `Result<OpenRedirectGuardEngine, OpenRedirectGuardError>` - Installed global engine handle or error.
    pub fn init(
        config: OpenRedirectGuardConfig,
    ) -> Result<OpenRedirectGuardEngine, OpenRedirectGuardError> {
        let engine: OpenRedirectGuardEngine = OpenRedirectGuardEngine::compile(config)?;
        OPEN_REDIRECT_GUARD_ENGINE
            .set(engine.clone())
            .map_err(|_: OpenRedirectGuardEngine| OpenRedirectGuardError::AlreadyInitialized)?;
        Ok(engine)
    }

    /// Returns the installed process-wide [`OpenRedirectGuardEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<&'static OpenRedirectGuardEngine>` - Global engine reference, or `None`.
    #[inline]
    pub fn get() -> Option<&'static OpenRedirectGuardEngine> {
        OPEN_REDIRECT_GUARD_ENGINE.get()
    }

    /// Reads the per-request [`OpenRedirectGuardSummary`] recorded on `ctx`, if evaluated.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<OpenRedirectGuardSummary>` - Recorded open-redirect guard summary.
    #[inline]
    pub fn summary(ctx: &Context) -> Option<OpenRedirectGuardSummary> {
        read_guard_summary(ctx)
    }

    /// Returns the live telemetry snapshot of the installed global engine, if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<OpenRedirectGuardMetricsSnapshot>` - Aggregated telemetry counters.
    #[inline]
    pub fn metrics() -> Option<OpenRedirectGuardMetricsSnapshot> {
        Self::get().map(OpenRedirectGuardEngine::metrics)
    }
}

/// Implements [`ServerHook`] for [`OpenRedirectGuardRequestHook`] (`#[request_middleware(-143)]`).
impl ServerHook for OpenRedirectGuardRequestHook {
    /// Constructs a per-request [`OpenRedirectGuardRequestHook`].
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

    /// Synchronously validates redirect query parameters and headers without creating an async future on safe requests.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when uninitialized or safe; `None` when a rejection must flush asynchronously.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = OpenRedirectGuardPlugin::get() else {
            return Some(Status::Continue);
        };
        engine.process_request_sync(ctx)
    }

    /// Validates redirect parameters and flushes `400`/`403` rejections onto `stream`.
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
        let Some(engine) = OpenRedirectGuardPlugin::get() else {
            return Status::Continue;
        };
        if take_guard_reject(ctx) {
            engine.send_rejection(stream, ctx).await;
            return Status::Reject;
        }
        match engine.process_request_sync(ctx) {
            Some(status) => status,
            None => {
                let _: bool = take_guard_reject(ctx);
                engine.send_rejection(stream, ctx).await;
                Status::Reject
            }
        }
    }
}

/// Implements [`ServerHook`] for [`OpenRedirectGuardResponseHook`] (`#[response_middleware(-23)]`).
impl ServerHook for OpenRedirectGuardResponseHook {
    /// Constructs a per-response [`OpenRedirectGuardResponseHook`].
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

    /// Synchronously validates `3xx` `Location` headers and emits optional diagnostic headers.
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
        let Some(engine) = OpenRedirectGuardPlugin::get() else {
            return Some(Status::Continue);
        };
        let _: bool = engine.process_response_sync(ctx);
        Some(Status::Continue)
    }

    /// Validates `3xx` `Location` headers and emits optional diagnostic headers.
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
