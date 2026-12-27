use super::*;

/// Implements [`Display`] for [`SsrfGuardError`].
impl Display for SsrfGuardError {
    /// Formats a human-readable error message for [`SsrfGuardError`].
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Destination formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting result.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPath(path) => write!(f, "{ERR_INVALID_PATH}{path}"),
            Self::InvalidHostPattern(host) => write!(f, "{ERR_INVALID_HOST_PATTERN}{host}"),
            Self::InvalidParamName(param) => write!(f, "{ERR_INVALID_PARAM_NAME}{param}"),
            Self::InvalidHeaderName(header) => write!(f, "{ERR_INVALID_HEADER_NAME}{header}"),
            Self::InvalidMaxUrlLength(len) => write!(f, "{ERR_INVALID_MAX_URL_LENGTH}{len}"),
            Self::DuplicateRule(pattern) => write!(f, "{ERR_DUPLICATE_RULE}{pattern}"),
            Self::AlreadyInitialized => f.write_str(ERR_ALREADY_INITIALIZED),
        }
    }
}

/// Implements [`Error`] for [`SsrfGuardError`].
impl Error for SsrfGuardError {}

/// Inherent status helpers for [`SsrfGuardRejectStatus`].
impl SsrfGuardRejectStatus {
    /// Returns the numeric HTTP status code (`400` or `403`).
    ///
    /// # Returns
    ///
    /// - `u16` - Numeric HTTP status code.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub const fn as_u16(self) -> u16 {
        match self {
            Self::BadRequest400 => 400,
            Self::Forbidden403 => 403,
        }
    }

    /// Returns the matching [`HttpStatus`] variant for HTTP/2 and HTTP/3 structured responses.
    ///
    /// # Returns
    ///
    /// - `HttpStatus` - `HttpStatus::BadRequest` or `HttpStatus::Forbidden`.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub const fn to_http_status(self) -> HttpStatus {
        match self {
            Self::BadRequest400 => HttpStatus::BadRequest,
            Self::Forbidden403 => HttpStatus::Forbidden,
        }
    }
}

/// Inherent diagnostic header value helpers for [`SsrfGuardOutcome`].
impl SsrfGuardOutcome {
    /// Returns the frozen static `X-SSRF-Guard` header token corresponding to this outcome.
    ///
    /// # Returns
    ///
    /// - `&'static str` - `"allow"`, `"monitor"`, `"block"`, or `"bypass"`.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub const fn as_header_value(self) -> &'static str {
        match self {
            Self::Allowed => VALUE_SSRF_GUARD_ALLOW,
            Self::Monitored => VALUE_SSRF_GUARD_MONITOR,
            Self::Blocked => VALUE_SSRF_GUARD_BLOCK,
            Self::Bypassed => VALUE_SSRF_GUARD_BYPASS,
        }
    }
}

/// Implements [`Default`] for [`SsrfGuardPolicy`] using [`SsrfGuardPreset::StrictCloudEdge`].
impl Default for SsrfGuardPolicy {
    /// Returns the default `StrictCloudEdge` OWASP SSRF guard policy.
    ///
    /// # Returns
    ///
    /// - `Self` - Default strict cloud edge policy.
    fn default() -> Self {
        Self::from_preset(SsrfGuardPreset::StrictCloudEdge)
    }
}

/// Inherent preset constructors and fluent builders for [`SsrfGuardPolicy`].
impl SsrfGuardPolicy {
    /// Constructs an [`SsrfGuardPolicy`] from a built-in [`SsrfGuardPreset`].
    ///
    /// # Arguments
    ///
    /// - `SsrfGuardPreset` - Desired OWASP SSRF security posture preset.
    ///
    /// # Returns
    ///
    /// - `Self` - Populated policy matching `preset`.
    pub fn from_preset(preset: SsrfGuardPreset) -> Self {
        let default_params: Vec<String> = DEFAULT_SSRF_QUERY_PARAMS
            .iter()
            .map(|p: &&str| (*p).to_owned())
            .collect();
        let default_headers: Vec<String> = DEFAULT_SSRF_HEADERS
            .iter()
            .map(|h: &&str| (*h).to_owned())
            .collect();
        match preset {
            SsrfGuardPreset::StrictCloudEdge => Self {
                enabled: true,
                monitor_only: false,
                reject_status: SsrfGuardRejectStatus::Forbidden403,
                enforced_methods: METHOD_MASK_ALL,
                allow_http: false,
                allow_private_ips: false,
                allow_loopback: false,
                block_cloud_metadata: true,
                block_userinfo: true,
                max_url_length: DEFAULT_MAX_URL_LENGTH,
                allowed_ports: vec![DEFAULT_HTTPS_PORT],
                allowed_hosts: Vec::new(),
                blocked_hosts: Vec::new(),
                query_params: default_params,
                header_names: default_headers,
                emit_guard_header: true,
            },
            SsrfGuardPreset::WebhookStandard => Self {
                enabled: true,
                monitor_only: false,
                reject_status: SsrfGuardRejectStatus::BadRequest400,
                enforced_methods: METHOD_MASK_ALL,
                allow_http: true,
                allow_private_ips: false,
                allow_loopback: false,
                block_cloud_metadata: true,
                block_userinfo: true,
                max_url_length: DEFAULT_MAX_URL_LENGTH,
                allowed_ports: vec![DEFAULT_HTTP_PORT, DEFAULT_HTTPS_PORT],
                allowed_hosts: Vec::new(),
                blocked_hosts: Vec::new(),
                query_params: default_params,
                header_names: default_headers,
                emit_guard_header: false,
            },
            SsrfGuardPreset::InternalMesh => Self {
                enabled: true,
                monitor_only: false,
                reject_status: SsrfGuardRejectStatus::Forbidden403,
                enforced_methods: METHOD_MASK_ALL,
                allow_http: true,
                allow_private_ips: true,
                allow_loopback: false,
                block_cloud_metadata: true,
                block_userinfo: true,
                max_url_length: DEFAULT_MAX_URL_LENGTH,
                allowed_ports: Vec::new(),
                allowed_hosts: Vec::new(),
                blocked_hosts: Vec::new(),
                query_params: default_params,
                header_names: default_headers,
                emit_guard_header: false,
            },
            SsrfGuardPreset::AuditOnly => Self {
                enabled: true,
                monitor_only: true,
                reject_status: SsrfGuardRejectStatus::Forbidden403,
                enforced_methods: METHOD_MASK_ALL,
                allow_http: true,
                allow_private_ips: false,
                allow_loopback: false,
                block_cloud_metadata: true,
                block_userinfo: true,
                max_url_length: DEFAULT_MAX_URL_LENGTH,
                allowed_ports: Vec::new(),
                allowed_hosts: Vec::new(),
                blocked_hosts: Vec::new(),
                query_params: default_params,
                header_names: default_headers,
                emit_guard_header: true,
            },
            SsrfGuardPreset::Disabled => Self {
                enabled: false,
                monitor_only: false,
                reject_status: SsrfGuardRejectStatus::Forbidden403,
                enforced_methods: METHOD_MASK_ALL,
                allow_http: true,
                allow_private_ips: true,
                allow_loopback: true,
                block_cloud_metadata: false,
                block_userinfo: false,
                max_url_length: DEFAULT_MAX_URL_LENGTH,
                allowed_ports: Vec::new(),
                allowed_hosts: Vec::new(),
                blocked_hosts: Vec::new(),
                query_params: Vec::new(),
                header_names: Vec::new(),
                emit_guard_header: false,
            },
        }
    }

    /// Enables or disables SSRF inspection for this policy.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to enable inspection; `false` to bypass transparently.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_enabled(mut self, enabled: bool) -> Self {
        self.set_enabled(enabled);
        self
    }

    /// Enables or disables non-blocking `monitor_only` audit mode.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to record `Monitored` telemetry without rejecting requests.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_monitor_only(mut self, monitor_only: bool) -> Self {
        self.set_monitor_only(monitor_only);
        self
    }

    /// Configures the HTTP error status emitted when blocking threats (`400` or `403`).
    ///
    /// # Arguments
    ///
    /// - `SsrfGuardRejectStatus` - Desired rejection status.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_reject_status(mut self, status: SsrfGuardRejectStatus) -> Self {
        self.set_reject_status(status);
        self
    }

    /// Configures the bitmask of HTTP methods enforced by this policy.
    ///
    /// # Arguments
    ///
    /// - `u16` - Bitmask of [`METHOD_BIT_*`](crate::METHOD_BIT_GET) flags.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_enforced_methods(mut self, mask: u16) -> Self {
        self.set_enforced_methods(mask);
        self
    }

    /// Controls whether plaintext `http:` target URLs are allowed alongside `https:`.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to allow both `http:` and `https:`; `false` for HTTPS-only.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_allow_http(mut self, allow: bool) -> Self {
        self.set_allow_http(allow);
        self
    }

    /// Controls whether RFC 1918 / RFC 6598 CGNAT / IPv6 ULA / `*.internal` targets are allowed.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to allow private IP targets.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_allow_private_ips(mut self, allow: bool) -> Self {
        self.set_allow_private_ips(allow);
        self
    }

    /// Controls whether loopback (`127.0.0.0/8`, `::1`, `localhost`, `*.localhost`) targets are allowed.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to allow loopback targets.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_allow_loopback(mut self, allow: bool) -> Self {
        self.set_allow_loopback(allow);
        self
    }

    /// Controls blocking of cloud instance metadata endpoints (AWS/GCP/Azure/Alibaba/Tencent IMDS).
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to block cloud metadata endpoints.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_block_cloud_metadata(mut self, block: bool) -> Self {
        self.set_block_cloud_metadata(block);
        self
    }

    /// Controls blocking of `@` userinfo authority spoofing inside target URLs.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to block userinfo in URL authorities.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_block_userinfo(mut self, block: bool) -> Self {
        self.set_block_userinfo(block);
        self
    }

    /// Sets the maximum permitted target URL byte length (`1..=65536`).
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum allowed target URL length in bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_max_url_length(mut self, max_len: usize) -> Self {
        self.set_max_url_length(max_len);
        self
    }

    /// Replaces the permitted target port list (empty allows any valid port `1..=65535`).
    ///
    /// # Arguments
    ///
    /// - `Vec<u16>` - Allowed target TCP ports.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_allowed_ports(mut self, ports: Vec<u16>) -> Self {
        self.set_allowed_ports(ports);
        self
    }

    /// Appends an exact or wildcard (`"*.example.com"`) entry to `allowed_hosts`.
    ///
    /// # Arguments
    ///
    /// - `H` - Allowed host pattern.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_allowed_host<H>(mut self, host: H) -> Self
    where
        H: Into<String>,
    {
        self.get_mut_allowed_hosts().push(host.into());
        self
    }

    /// Appends an exact or wildcard (`"*.evil.test"`) entry to `blocked_hosts`.
    ///
    /// # Arguments
    ///
    /// - `H` - Blocked host pattern.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_blocked_host<H>(mut self, host: H) -> Self
    where
        H: Into<String>,
    {
        self.get_mut_blocked_hosts().push(host.into());
        self
    }

    /// Replaces the list of URL-bearing query parameters inspected on requests.
    ///
    /// # Arguments
    ///
    /// - `Vec<String>` - Query parameter names to inspect.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_query_params(mut self, params: Vec<String>) -> Self {
        self.set_query_params(params);
        self
    }

    /// Replaces the list of URL-bearing request headers inspected on requests.
    ///
    /// # Arguments
    ///
    /// - `Vec<String>` - Request header names to inspect.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_header_names(mut self, headers: Vec<String>) -> Self {
        self.set_header_names(headers);
        self
    }

    /// Enables or disables diagnostic `X-SSRF-Guard` response header emission.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to emit `X-SSRF-Guard`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_emit_guard_header(mut self, emit: bool) -> Self {
        self.set_emit_guard_header(emit);
        self
    }
}

/// Inherent constructors for [`SsrfGuardPathRule`].
impl SsrfGuardPathRule {
    /// Creates an exact-path override rule mapping `pattern` to `policy`.
    ///
    /// # Arguments
    ///
    /// - `P` - Exact path starting with `/`.
    /// - `SsrfGuardPolicy` - Override policy.
    ///
    /// # Returns
    ///
    /// - `Self` - Exact path rule.
    pub fn exact<P>(pattern: P, policy: SsrfGuardPolicy) -> Self
    where
        P: Into<String>,
    {
        Self {
            pattern: pattern.into(),
            match_kind: SsrfGuardPathMatch::Exact,
            policy,
        }
    }

    /// Creates a segment-bounded prefix override rule mapping `prefix` to `policy`.
    ///
    /// # Arguments
    ///
    /// - `P` - Segment-bounded prefix starting with `/`.
    /// - `SsrfGuardPolicy` - Override policy.
    ///
    /// # Returns
    ///
    /// - `Self` - Prefix path rule.
    pub fn prefix<P>(prefix: P, policy: SsrfGuardPolicy) -> Self
    where
        P: Into<String>,
    {
        Self {
            pattern: prefix.into(),
            match_kind: SsrfGuardPathMatch::Prefix,
            policy,
        }
    }
}

/// Implements [`Default`] for [`SsrfGuardConfig`].
impl Default for SsrfGuardConfig {
    /// Returns a default `StrictCloudEdge` configuration with no overrides/exclusions and `skip_if_present = true`.
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self {
            default_policy: SsrfGuardPolicy::default(),
            rules: Vec::new(),
            excluded_paths: Vec::new(),
            excluded_prefixes: Vec::new(),
            skip_if_present: true,
        }
    }
}

/// Inherent constructors, builders, and standalone URL validators for [`SsrfGuardConfig`].
impl SsrfGuardConfig {
    /// Creates a configuration from a built-in [`SsrfGuardPreset`].
    ///
    /// # Arguments
    ///
    /// - `SsrfGuardPreset` - Desired default preset.
    ///
    /// # Returns
    ///
    /// - `Self` - New configuration with `preset` as `default_policy`.
    pub fn from_preset(preset: SsrfGuardPreset) -> Self {
        Self {
            default_policy: SsrfGuardPolicy::from_preset(preset),
            ..Self::default()
        }
    }

    /// Replaces the default fallback [`SsrfGuardPolicy`].
    ///
    /// # Arguments
    ///
    /// - `SsrfGuardPolicy` - Default policy applied when no path rule matches.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_default_policy(mut self, policy: SsrfGuardPolicy) -> Self {
        self.set_default_policy(policy);
        self
    }

    /// Appends an exact or prefix [`SsrfGuardPathRule`] override.
    ///
    /// # Arguments
    ///
    /// - `SsrfGuardPathRule` - Path-scoped override rule.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_rule(mut self, rule: SsrfGuardPathRule) -> Self {
        self.get_mut_rules().push(rule);
        self
    }

    /// Appends an exact-path override rule.
    ///
    /// # Arguments
    ///
    /// - `P` - Exact path starting with `/`.
    /// - `SsrfGuardPolicy` - Override policy.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_exact_rule<P>(self, pattern: P, policy: SsrfGuardPolicy) -> Self
    where
        P: Into<String>,
    {
        self.with_rule(SsrfGuardPathRule::exact(pattern, policy))
    }

    /// Appends a segment-bounded prefix override rule.
    ///
    /// # Arguments
    ///
    /// - `P` - Segment-bounded path prefix starting with `/`.
    /// - `SsrfGuardPolicy` - Override policy.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_prefix_rule<P>(self, prefix: P, policy: SsrfGuardPolicy) -> Self
    where
        P: Into<String>,
    {
        self.with_rule(SsrfGuardPathRule::prefix(prefix, policy))
    }

    /// Appends an exact request path bypassed without SSRF inspection.
    ///
    /// # Arguments
    ///
    /// - `P` - Exact path starting with `/`.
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

    /// Appends a segment-bounded request path prefix bypassed without SSRF inspection.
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

    /// Controls whether an existing `X-SSRF-Guard` response header is preserved rather than overwritten.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to skip overwriting an already present `X-SSRF-Guard` header.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_skip_if_present(mut self, skip: bool) -> Self {
        self.set_skip_if_present(skip);
        self
    }

    /// Standalone pure-function target URL validator against `self.default_policy` for outbound fetch guards.
    ///
    /// # Arguments
    ///
    /// - `&str` - Candidate outbound target URL to validate.
    ///
    /// # Returns
    ///
    /// - `SsrfGuardResult<SsrfGuardInspection>` - Inspection result or policy compilation error.
    pub fn validate_target_url(&self, raw_url: &str) -> SsrfGuardResult<SsrfGuardInspection> {
        let compiled: CompiledPolicy = compile_policy(self.get_default_policy(), 0, false)?;
        if !compiled.enabled {
            return Ok(SsrfGuardInspection {
                allowed: true,
                threat: None,
                port: None,
                is_https: false,
            });
        }
        Ok(inspect_url_compiled(raw_url, &compiled))
    }

    /// Ergonomic alias for [`Self::validate_target_url`].
    ///
    /// # Arguments
    ///
    /// - `&str` - Candidate outbound target URL to inspect.
    ///
    /// # Returns
    ///
    /// - `SsrfGuardResult<SsrfGuardInspection>` - Inspection result or policy compilation error.
    pub fn inspect_url(&self, raw_url: &str) -> SsrfGuardResult<SsrfGuardInspection> {
        self.validate_target_url(raw_url)
    }
}

/// Internal evaluation and response helpers for [`SsrfGuardEngineInner`].
impl SsrfGuardEngineInner {
    /// Checks whether normalized `norm_path` is excluded via `excluded_exact` or `excluded_prefixes`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Normalized incoming request path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when excluded from inspection.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn is_excluded_path(&self, norm_path: &str) -> bool {
        let Self {
            has_exclusions,
            has_root_excluded_exact,
            excluded_exact_len_mask,
            excluded_exact_byte1_mask,
            excluded_exact,
            excluded_prefixes,
            min_excluded_prefix_len,
            excluded_prefix_byte1_mask,
            has_root_excluded_prefix,
            ..
        } = self;
        if !*has_exclusions {
            return false;
        }
        let pb: &[u8] = norm_path.as_bytes();
        let len: usize = pb.len();
        if len <= 1 {
            return *has_root_excluded_exact || *has_root_excluded_prefix;
        }
        let b1: u8 = pb[1];
        if (*excluded_exact_len_mask & length_mask_bit(len)) != 0
            && mask256_contains(excluded_exact_byte1_mask, b1)
        {
            for p in excluded_exact.iter() {
                if p.as_ref() == norm_path {
                    return true;
                }
            }
        }
        if excluded_prefixes.is_empty() {
            return false;
        }
        if !*has_root_excluded_prefix
            && (len < *min_excluded_prefix_len || !mask256_contains(excluded_prefix_byte1_mask, b1))
        {
            return false;
        }
        for prefix in excluded_prefixes.iter() {
            if matches_segment_prefix(norm_path, prefix.as_ref()) {
                return true;
            }
        }
        false
    }

    /// Resolves the active `(policy_idx, matched_override)` for normalized `norm_path` (exact > longest prefix > default).
    ///
    /// # Arguments
    ///
    /// - `&str` - Normalized incoming HTTP request path.
    ///
    /// # Returns
    ///
    /// - `PolicyLookupResult` - `(policy_idx, matched_override)`.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn resolve_policy_index(&self, norm_path: &str) -> PolicyLookupResult {
        let Self {
            has_exact,
            has_prefixes,
            exact_root_idx,
            exact_len_mask,
            exact_byte1_mask,
            exact_map,
            prefix_rules,
            min_prefix_rule_len,
            prefix_rule_byte1_mask,
            has_root_prefix_rule,
            ..
        } = self;
        let pb: &[u8] = norm_path.as_bytes();
        let len: usize = pb.len();
        if *has_exact {
            if len <= 1 {
                if let Some(idx) = *exact_root_idx {
                    return (idx, true);
                }
            } else if (*exact_len_mask & length_mask_bit(len)) != 0
                && mask256_contains(exact_byte1_mask, pb[1])
                && let Some(&idx) = exact_map.get(norm_path)
            {
                return (idx, true);
            }
        }
        if *has_prefixes {
            let should_scan: bool = *has_root_prefix_rule
                || (len >= *min_prefix_rule_len && mask256_contains(prefix_rule_byte1_mask, pb[1]));
            if should_scan {
                for rule in prefix_rules.iter() {
                    if matches_segment_prefix(norm_path, rule.prefix.as_ref()) {
                        return (rule.policy_idx, true);
                    }
                }
            }
        }
        (0, false)
    }

    /// Evaluates `ctx` against compiled OWASP SSRF guard rules.
    ///
    /// Returns `Ok(Status::Continue)` when allowed, monitored, or bypassed; `Ok(Status::Reject)` when
    /// an HTTP/2+ structured error response was populated; or `Err(Arc<[u8]>)` with frozen HTTP/1.1
    /// `400`/`403` wire bytes ready for zero-copy streaming.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Result<Status, Arc<[u8]>>` - Synchronous status or frozen HTTP/1.1 rejection wire frame.
    pub(crate) fn evaluate_internal(&self, ctx: &mut Context) -> Result<Status, Arc<[u8]>> {
        let Self {
            policies,
            telemetry,
            ..
        } = self;
        let stripe: &SsrfGuardTelemetryStripe = &telemetry[current_stripe_idx()];
        stripe.requests_evaluated.fetch_add(1, Ordering::Relaxed);
        let norm_path: &str = normalize_lookup_path(ctx.get_request().get_path().as_str());
        if self.is_excluded_path(norm_path) {
            stripe.bypassed.fetch_add(1, Ordering::Relaxed);
            set_context_attr_reusing_slot_ref(
                ctx,
                ATTR_MAP_KEY_SUMMARY,
                &policies[0].bypass_slot_attr,
            );
            return Ok(Status::Continue);
        }
        let (policy_idx, matched_override): PolicyLookupResult =
            self.resolve_policy_index(norm_path);
        let policy: &CompiledPolicy = &policies[policy_idx];
        let method_bit: u16 = method_to_bit(ctx.get_request().get_method());
        if !policy.enabled || (policy.enforced_methods & method_bit) == 0 {
            stripe.bypassed.fetch_add(1, Ordering::Relaxed);
            set_context_attr_reusing_slot_ref(ctx, ATTR_MAP_KEY_SUMMARY, &policy.bypass_slot_attr);
            return Ok(Status::Continue);
        }
        let (threat_opt, inspected_targets): RequestInspectResult =
            inspect_request_targets(ctx.get_request(), policy);
        if inspected_targets > 0 {
            stripe
                .targets_inspected
                .fetch_add(inspected_targets as u64, Ordering::Relaxed);
        }
        let Some(threat) = threat_opt else {
            stripe.allowed.fetch_add(1, Ordering::Relaxed);
            if inspected_targets < policy.allow_target_slots.len() {
                set_context_attr_reusing_slot_ref(
                    ctx,
                    ATTR_MAP_KEY_SUMMARY,
                    &policy.allow_target_slots[inspected_targets],
                );
            } else {
                set_context_attr_reusing_slot(
                    ctx,
                    ATTR_MAP_KEY_SUMMARY,
                    Arc::new(SsrfGuardContextSlot {
                        policy_idx,
                        summary: SsrfGuardSummary {
                            outcome: SsrfGuardOutcome::Allowed,
                            threat: None,
                            inspected_targets,
                            reject_status: None,
                            matched_override,
                        },
                    }),
                );
            }
            return Ok(Status::Continue);
        };
        record_threat_metric(stripe, threat);
        if policy.monitor_only {
            stripe.monitored.fetch_add(1, Ordering::Relaxed);
            let summary: SsrfGuardSummary = SsrfGuardSummary {
                outcome: SsrfGuardOutcome::Monitored,
                threat: Some(threat),
                inspected_targets,
                reject_status: None,
                matched_override,
            };
            set_context_attr_reusing_slot(
                ctx,
                ATTR_MAP_KEY_SUMMARY,
                Arc::new(SsrfGuardContextSlot {
                    policy_idx,
                    summary,
                }),
            );
            return Ok(Status::Continue);
        }
        stripe.blocked_total.fetch_add(1, Ordering::Relaxed);
        let status_u16: u16 = policy.reject_status.as_u16();
        let summary: SsrfGuardSummary = SsrfGuardSummary {
            outcome: SsrfGuardOutcome::Blocked,
            threat: Some(threat),
            inspected_targets,
            reject_status: Some(status_u16),
            matched_override,
        };
        set_context_attr_reusing_slot(
            ctx,
            ATTR_MAP_KEY_SUMMARY,
            Arc::new(SsrfGuardContextSlot {
                policy_idx,
                summary,
            }),
        );
        if policy.emit_guard_header {
            stripe.guard_header_injected.fetch_add(1, Ordering::Relaxed);
        }
        let is_head: bool = ctx.get_request().get_method().is_head();
        let is_http1: bool = matches!(
            ctx.get_request().get_version(),
            HttpVersion::Http1_1 | HttpVersion::Http1_0
        );
        if is_http1 {
            return Err(if is_head {
                Arc::clone(&policy.wire_reject_head)
            } else {
                Arc::clone(&policy.wire_reject_full)
            });
        }
        let body: &[u8] = match policy.reject_status {
            SsrfGuardRejectStatus::BadRequest400 => REJECT_400_BODY,
            SsrfGuardRejectStatus::Forbidden403 => REJECT_403_BODY,
        };
        let response: &mut Response = ctx.get_mut_response();
        response.set_status_code(policy.reject_status.to_http_status().code());
        response.set_header(CONTENT_TYPE, REJECT_CONTENT_TYPE);
        if policy.emit_guard_header {
            response.set_header(HEADER_X_SSRF_GUARD, VALUE_SSRF_GUARD_BLOCK);
        }
        if !is_head {
            response.set_body(body);
        }
        Ok(Status::Reject)
    }

    /// Injects the optional diagnostic `X-SSRF-Guard` header onto passthrough responses in `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request/response context.
    ///
    /// # Returns
    ///
    /// - `usize` - `1` when `X-SSRF-Guard` was written, or `0` when disabled/skipped.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn apply_response_internal(&self, ctx: &mut Context) -> usize {
        let Self {
            policies,
            skip_if_present,
            telemetry,
            ..
        } = self;
        let Some(slot) = find_context_attr_ref(ctx, ATTR_MAP_KEY_SUMMARY)
            .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<SsrfGuardContextSlot>())
            .copied()
        else {
            return 0;
        };
        let policy: &CompiledPolicy = &policies[slot.policy_idx];
        if !policy.emit_guard_header {
            return 0;
        }
        let headers: &mut ResponseHeaders = ctx.get_mut_response().get_mut_headers();
        let value: &str = slot.summary.get_outcome().as_header_value();
        if write_response_header(headers, HEADER_X_SSRF_GUARD, value, *skip_if_present) {
            let stripe: &SsrfGuardTelemetryStripe = &telemetry[current_stripe_idx()];
            stripe.guard_header_injected.fetch_add(1, Ordering::Relaxed);
            return 1;
        }
        0
    }
}

/// Inherent compilation, standalone validation, middleware evaluation, and telemetry APIs for [`SsrfGuardEngine`].
impl SsrfGuardEngine {
    /// Compiles and validates `config` into an immutable zero-allocation-hot-path [`SsrfGuardEngine`].
    ///
    /// # Arguments
    ///
    /// - `SsrfGuardConfig` - Declarative OWASP SSRF guard configuration.
    ///
    /// # Returns
    ///
    /// - `SsrfGuardResult<Self>` - Compiled engine handle or validation error.
    pub fn compile(config: SsrfGuardConfig) -> SsrfGuardResult<Self> {
        let mut policies: Vec<CompiledPolicy> = Vec::with_capacity(config.get_rules().len() + 1);
        policies.push(compile_policy(config.get_default_policy(), 0, false)?);
        let mut exact_map: HashMapXxHash3_64<Box<str>, usize> =
            HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
        let mut exact_root_idx: Option<usize> = None;
        let mut exact_len_mask: u64 = 0;
        let mut exact_byte1_mask: [u64; 4] = [0u64; 4];
        let mut prefix_rules: Vec<CompiledPrefixRule> = Vec::new();
        let mut min_prefix_rule_len: usize = usize::MAX;
        let mut prefix_rule_byte1_mask: [u64; 4] = [0u64; 4];
        let mut has_root_prefix_rule: bool = false;
        for rule in config.get_rules() {
            let norm: Box<str> = normalize_rule_path(rule.get_pattern().as_str())?;
            let policy_idx: usize = policies.len();
            match rule.get_match_kind() {
                SsrfGuardPathMatch::Exact => {
                    if norm.as_ref() == ROOT_PATH {
                        if exact_root_idx.is_some() {
                            return Err(SsrfGuardError::DuplicateRule(norm.into_string()));
                        }
                        policies.push(compile_policy(rule.get_policy(), policy_idx, true)?);
                        exact_root_idx = Some(policy_idx);
                    } else {
                        if exact_map.contains_key(norm.as_ref()) {
                            return Err(SsrfGuardError::DuplicateRule(norm.into_string()));
                        }
                        policies.push(compile_policy(rule.get_policy(), policy_idx, true)?);
                        let nb: &[u8] = norm.as_bytes();
                        exact_len_mask |= length_mask_bit(nb.len());
                        mask256_set(&mut exact_byte1_mask, nb[1]);
                        let _: Option<usize> = exact_map.insert(norm, policy_idx);
                    }
                }
                SsrfGuardPathMatch::Prefix => {
                    if prefix_rules
                        .iter()
                        .any(|existing: &CompiledPrefixRule| existing.prefix == norm)
                    {
                        return Err(SsrfGuardError::DuplicateRule(norm.into_string()));
                    }
                    policies.push(compile_policy(rule.get_policy(), policy_idx, true)?);
                    let nb: &[u8] = norm.as_bytes();
                    if norm.as_ref() == ROOT_PATH {
                        has_root_prefix_rule = true;
                    } else {
                        if nb.len() < min_prefix_rule_len {
                            min_prefix_rule_len = nb.len();
                        }
                        mask256_set(&mut prefix_rule_byte1_mask, nb[1]);
                    }
                    prefix_rules.push(CompiledPrefixRule {
                        prefix: norm,
                        policy_idx,
                    });
                }
            }
        }
        prefix_rules.sort_by(|a: &CompiledPrefixRule, b: &CompiledPrefixRule| {
            b.prefix.len().cmp(&a.prefix.len())
        });
        let mut excluded_exact: Vec<Box<str>> =
            Vec::with_capacity(config.get_excluded_paths().len());
        let mut has_root_excluded_exact: bool = false;
        let mut excluded_exact_len_mask: u64 = 0;
        let mut excluded_exact_byte1_mask: [u64; 4] = [0u64; 4];
        for raw_path in config.get_excluded_paths() {
            let norm: Box<str> = normalize_rule_path(raw_path.as_str())?;
            let nb: &[u8] = norm.as_bytes();
            if norm.as_ref() == ROOT_PATH {
                has_root_excluded_exact = true;
            } else {
                excluded_exact_len_mask |= length_mask_bit(nb.len());
                mask256_set(&mut excluded_exact_byte1_mask, nb[1]);
                excluded_exact.push(norm);
            }
        }
        let mut excluded_prefixes: Vec<Box<str>> =
            Vec::with_capacity(config.get_excluded_prefixes().len());
        let mut min_excluded_prefix_len: usize = usize::MAX;
        let mut excluded_prefix_byte1_mask: [u64; 4] = [0u64; 4];
        let mut has_root_excluded_prefix: bool = false;
        for raw_prefix in config.get_excluded_prefixes() {
            let norm: Box<str> = normalize_rule_path(raw_prefix.as_str())?;
            let nb: &[u8] = norm.as_bytes();
            if norm.as_ref() == ROOT_PATH {
                has_root_excluded_prefix = true;
            } else {
                if nb.len() < min_excluded_prefix_len {
                    min_excluded_prefix_len = nb.len();
                }
                mask256_set(&mut excluded_prefix_byte1_mask, nb[1]);
            }
            excluded_prefixes.push(norm);
        }
        let has_exact: bool = exact_root_idx.is_some() || !exact_map.is_empty();
        let has_prefixes: bool = !prefix_rules.is_empty();
        let has_exclusions: bool =
            has_root_excluded_exact || !excluded_exact.is_empty() || !excluded_prefixes.is_empty();
        let telemetry: Box<[SsrfGuardTelemetryStripe; TELEMETRY_STRIPES]> =
            Box::new(from_fn(|_: usize| SsrfGuardTelemetryStripe::default()));
        Ok(Self {
            inner: Arc::new(SsrfGuardEngineInner {
                policies: policies.into_boxed_slice(),
                exact_map,
                exact_root_idx,
                exact_len_mask,
                exact_byte1_mask,
                prefix_rules: prefix_rules.into_boxed_slice(),
                has_exact,
                has_prefixes,
                min_prefix_rule_len,
                prefix_rule_byte1_mask,
                has_root_prefix_rule,
                has_exclusions,
                has_root_excluded_exact,
                excluded_exact_len_mask,
                excluded_exact_byte1_mask,
                excluded_exact: excluded_exact.into_boxed_slice(),
                excluded_prefixes: excluded_prefixes.into_boxed_slice(),
                min_excluded_prefix_len,
                excluded_prefix_byte1_mask,
                has_root_excluded_prefix,
                skip_if_present: config.get_skip_if_present(),
                telemetry,
            }),
        })
    }

    /// Validates a standalone outbound `raw_url` against the compiled default policy without mutating telemetry.
    ///
    /// # Arguments
    ///
    /// - `&str` - Candidate outbound target URL.
    ///
    /// # Returns
    ///
    /// - `SsrfGuardInspection` - Pure inspection outcome describing allow/block, threat, port, and scheme.
    #[inline]
    pub fn validate_target_url(&self, raw_url: &str) -> SsrfGuardInspection {
        let Self { inner } = self;
        let policy: &CompiledPolicy = &inner.policies[0];
        if !policy.enabled {
            return SsrfGuardInspection {
                allowed: true,
                threat: None,
                port: None,
                is_https: false,
            };
        }
        inspect_url_compiled(raw_url, policy)
    }

    /// Ergonomic alias for [`Self::validate_target_url`].
    ///
    /// # Arguments
    ///
    /// - `&str` - Candidate outbound target URL.
    ///
    /// # Returns
    ///
    /// - `SsrfGuardInspection` - Pure inspection outcome.
    #[inline]
    pub fn inspect_url(&self, raw_url: &str) -> SsrfGuardInspection {
        self.validate_target_url(raw_url)
    }

    /// Evaluates incoming request SSRF protection on `ctx`.
    ///
    /// Returns `Ok(Status::Continue)` when allowed/monitored/bypassed, `Ok(Status::Reject)` for HTTP/2+
    /// structured rejections, or `Err(Vec<u8>)` containing the frozen HTTP/1.1 `400`/`403` wire frame.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Result<Status, Vec<u8>>` - Pipeline status or serialized HTTP/1.1 wire bytes.
    pub fn evaluate_request(&self, ctx: &mut Context) -> Result<Status, Vec<u8>> {
        let Self { inner } = self;
        inner
            .evaluate_internal(ctx)
            .map_err(|wire: Arc<[u8]>| wire.to_vec())
    }

    /// Evaluates `ctx` and flushes any HTTP/1.1 or HTTP/2+ rejection directly onto `stream`.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client transport stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Continue` to proceed or `Status::Reject` after sending rejection.
    pub async fn handle_request(&self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Self { inner } = self;
        match inner.evaluate_internal(ctx) {
            Ok(status) => {
                if status == Status::Reject {
                    let is_head: bool = ctx.get_request().get_method().is_head();
                    let resp: &mut Response = ctx.get_mut_response();
                    let _: Result<(), ResponseError> = if is_head {
                        stream.try_send_response_head(resp).await
                    } else {
                        stream.try_send_response(resp).await
                    };
                }
                status
            }
            Err(wire) => {
                let _: Result<(), ResponseError> = stream.try_send(wire.as_ref()).await;
                let _: Result<(), ResponseError> = stream.try_flush().await;
                Status::Reject
            }
        }
    }

    /// Injects the configured `X-SSRF-Guard` diagnostic header onto passthrough responses in `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request/response context.
    ///
    /// # Returns
    ///
    /// - `usize` - Number of diagnostic headers written (`0` or `1`).
    #[inline]
    pub fn apply_response_headers(&self, ctx: &mut Context) -> usize {
        let Self { inner } = self;
        inner.apply_response_internal(ctx)
    }

    /// Aggregates all 32 cache-line-aligned atomic telemetry stripes into an [`SsrfGuardMetricsSnapshot`].
    ///
    /// # Returns
    ///
    /// - `SsrfGuardMetricsSnapshot` - Aggregated point-in-time telemetry snapshot.
    pub fn metrics(&self) -> SsrfGuardMetricsSnapshot {
        let Self { inner } = self;
        let mut snap: SsrfGuardMetricsSnapshot = SsrfGuardMetricsSnapshot::default();
        for stripe in inner.telemetry.iter() {
            snap.requests_evaluated += stripe.requests_evaluated.load(Ordering::Relaxed);
            snap.targets_inspected += stripe.targets_inspected.load(Ordering::Relaxed);
            snap.allowed += stripe.allowed.load(Ordering::Relaxed);
            snap.monitored += stripe.monitored.load(Ordering::Relaxed);
            snap.blocked_total += stripe.blocked_total.load(Ordering::Relaxed);
            snap.bypassed += stripe.bypassed.load(Ordering::Relaxed);
            snap.threat_scheme += stripe.threat_scheme.load(Ordering::Relaxed);
            snap.threat_userinfo += stripe.threat_userinfo.load(Ordering::Relaxed);
            snap.threat_injection += stripe.threat_injection.load(Ordering::Relaxed);
            snap.threat_cloud_metadata += stripe.threat_cloud_metadata.load(Ordering::Relaxed);
            snap.threat_loopback += stripe.threat_loopback.load(Ordering::Relaxed);
            snap.threat_link_local += stripe.threat_link_local.load(Ordering::Relaxed);
            snap.threat_private_ip += stripe.threat_private_ip.load(Ordering::Relaxed);
            snap.threat_reserved_ip += stripe.threat_reserved_ip.load(Ordering::Relaxed);
            snap.threat_host_or_port += stripe.threat_host_or_port.load(Ordering::Relaxed);
            snap.threat_malformed_or_long +=
                stripe.threat_malformed_or_long.load(Ordering::Relaxed);
            snap.guard_header_injected += stripe.guard_header_injected.load(Ordering::Relaxed);
        }
        snap
    }

    /// Resets all 32 atomic telemetry stripes back to zero.
    pub fn reset_metrics(&self) {
        let Self { inner } = self;
        for stripe in inner.telemetry.iter() {
            stripe.requests_evaluated.store(0, Ordering::Relaxed);
            stripe.targets_inspected.store(0, Ordering::Relaxed);
            stripe.allowed.store(0, Ordering::Relaxed);
            stripe.monitored.store(0, Ordering::Relaxed);
            stripe.blocked_total.store(0, Ordering::Relaxed);
            stripe.bypassed.store(0, Ordering::Relaxed);
            stripe.threat_scheme.store(0, Ordering::Relaxed);
            stripe.threat_userinfo.store(0, Ordering::Relaxed);
            stripe.threat_injection.store(0, Ordering::Relaxed);
            stripe.threat_cloud_metadata.store(0, Ordering::Relaxed);
            stripe.threat_loopback.store(0, Ordering::Relaxed);
            stripe.threat_link_local.store(0, Ordering::Relaxed);
            stripe.threat_private_ip.store(0, Ordering::Relaxed);
            stripe.threat_reserved_ip.store(0, Ordering::Relaxed);
            stripe.threat_host_or_port.store(0, Ordering::Relaxed);
            stripe.threat_malformed_or_long.store(0, Ordering::Relaxed);
            stripe.guard_header_injected.store(0, Ordering::Relaxed);
        }
    }
}

/// Inherent global lifecycle, context inspection, standalone validation, and telemetry APIs for [`SsrfGuardPlugin`].
impl SsrfGuardPlugin {
    /// Compiles and installs the global [`SsrfGuardEngine`] once before starting the server.
    ///
    /// # Arguments
    ///
    /// - `SsrfGuardConfig` - Configuration to compile and install.
    ///
    /// # Returns
    ///
    /// - `SsrfGuardResult<SsrfGuardEngine>` - Cloned engine handle or error.
    pub fn init(config: SsrfGuardConfig) -> SsrfGuardResult<SsrfGuardEngine> {
        let engine: SsrfGuardEngine = SsrfGuardEngine::compile(config)?;
        GLOBAL_SSRF_GUARD_ENGINE
            .set(engine.clone())
            .map_err(|_: SsrfGuardEngine| SsrfGuardError::AlreadyInitialized)?;
        Ok(engine)
    }

    /// Reports whether [`SsrfGuardPlugin::init`] has installed a global engine.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` after a successful [`Self::init`] call.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub fn is_initialized() -> bool {
        GLOBAL_SSRF_GUARD_ENGINE.get().is_some()
    }

    /// Returns a cloned handle to the global [`SsrfGuardEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<SsrfGuardEngine>` - Installed engine handle, or `None`.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub fn engine() -> Option<SsrfGuardEngine> {
        GLOBAL_SSRF_GUARD_ENGINE.get().cloned()
    }

    /// Reads the [`SsrfGuardSummary`] recorded on `ctx` by [`SsrfGuardRequestHook`], if any.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<SsrfGuardSummary>` - Recorded evaluation summary, if present.
    #[inline]
    pub fn get_summary(ctx: &Context) -> Option<SsrfGuardSummary> {
        find_context_attr_ref(ctx, ATTR_MAP_KEY_SUMMARY)
            .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<SsrfGuardContextSlot>())
            .map(|slot: &SsrfGuardContextSlot| slot.summary)
    }

    /// Validates an outbound `raw_url` against the globally installed engine, or allows when uninitialized.
    ///
    /// # Arguments
    ///
    /// - `&str` - Candidate outbound target URL.
    ///
    /// # Returns
    ///
    /// - `SsrfGuardInspection` - Inspection result.
    #[inline]
    pub fn validate_target_url(raw_url: &str) -> SsrfGuardInspection {
        match GLOBAL_SSRF_GUARD_ENGINE.get() {
            Some(engine) => engine.validate_target_url(raw_url),
            None => SsrfGuardInspection {
                allowed: true,
                threat: None,
                port: None,
                is_https: false,
            },
        }
    }

    /// Aggregates global telemetry metrics, or returns zeroed defaults when uninitialized.
    ///
    /// # Returns
    ///
    /// - `SsrfGuardMetricsSnapshot` - Aggregated global metrics.
    pub fn metrics() -> SsrfGuardMetricsSnapshot {
        GLOBAL_SSRF_GUARD_ENGINE
            .get()
            .map_or_else(SsrfGuardMetricsSnapshot::default, SsrfGuardEngine::metrics)
    }

    /// Resets global telemetry counters when initialized.
    pub fn reset_metrics() {
        if let Some(engine) = GLOBAL_SSRF_GUARD_ENGINE.get() {
            engine.reset_metrics();
        }
    }
}

/// Implements [`ServerHook`] for [`SsrfGuardRequestHook`] (`#[request_middleware(-144)]`).
impl ServerHook for SsrfGuardRequestHook {
    /// Zero-future synchronous fast path for uninitialized, clean, monitored, bypassed, and HTTP/2+ requests.
    ///
    /// Only defers to [`Self::handle`] when a frozen HTTP/1.1 `400`/`403` wire frame must be flushed
    /// asynchronously onto `stream`.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client transport stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Synchronous continuation/rejection, or `None` to flush asynchronously.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    fn try_handle_sync(_stream: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = GLOBAL_SSRF_GUARD_ENGINE.get() else {
            return Some(Status::Continue);
        };
        match engine.inner.evaluate_internal(ctx) {
            Ok(status) => Some(status),
            Err(wire) => {
                stash_pending_wire(ctx, wire);
                None
            }
        }
    }

    /// Constructs the request hook, consuming any staged HTTP/1.1 rejection wire frame from `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client transport stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed request hook.
    async fn new(_stream: &mut Stream, ctx: &mut Context) -> Self {
        Self {
            pending_wire: take_pending_wire(ctx),
        }
    }

    /// Flushes a staged HTTP/1.1 rejection wire frame or evaluates directly on async fallback.
    ///
    /// # Arguments
    ///
    /// - `Self` - Constructed request hook.
    /// - `&mut Stream` - Active client transport stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Reject` after blocking, or `Status::Continue`.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Self { pending_wire } = self;
        if let Some(wire) = pending_wire {
            let _: Result<(), ResponseError> = stream.try_send(wire.as_ref()).await;
            let _: Result<(), ResponseError> = stream.try_flush().await;
            return Status::Reject;
        }
        let Some(engine) = GLOBAL_SSRF_GUARD_ENGINE.get() else {
            return Status::Continue;
        };
        engine.handle_request(stream, ctx).await
    }
}

/// Implements [`ServerHook`] for [`SsrfGuardResponseHook`] (`#[response_middleware(-22)]`).
impl ServerHook for SsrfGuardResponseHook {
    /// Zero-future synchronous fast path injecting the optional `X-SSRF-Guard` diagnostic header.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client transport stream.
    /// - `&mut Context` - Active Hyperlane request/response context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    fn try_handle_sync(_stream: &mut Stream, ctx: &mut Context) -> Option<Status> {
        if let Some(engine) = GLOBAL_SSRF_GUARD_ENGINE.get() {
            let _: usize = engine.apply_response_headers(ctx);
        }
        Some(Status::Continue)
    }

    /// Constructs the response hook instance.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client transport stream.
    /// - `&mut Context` - Active Hyperlane request/response context.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed response hook.
    async fn new(_stream: &mut Stream, _ctx: &mut Context) -> Self {
        Self
    }

    /// Fallback async entry point injecting the diagnostic `X-SSRF-Guard` response header.
    ///
    /// # Arguments
    ///
    /// - `Self` - Constructed response hook.
    /// - `&mut Stream` - Active client transport stream.
    /// - `&mut Context` - Active Hyperlane request/response context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always `Status::Continue`.
    async fn handle(self, _stream: &mut Stream, ctx: &mut Context) -> Status {
        if let Some(engine) = GLOBAL_SSRF_GUARD_ENGINE.get() {
            let _: usize = engine.apply_response_headers(ctx);
        }
        Status::Continue
    }
}
