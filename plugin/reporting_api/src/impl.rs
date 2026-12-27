use super::*;

/// Implements [`Display`] for [`ReportingApiError`].
impl Display for ReportingApiError {
    /// Formats a human-readable diagnostic describing this reporting configuration error.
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
            Self::InvalidEndpointName(val) => write!(f, "{ERR_PREFIX_ENDPOINT_NAME}{val}"),
            Self::InvalidEndpointUrl(val) => write!(f, "{ERR_PREFIX_ENDPOINT_URL}{val}"),
            Self::DuplicateEndpointName(val) => write!(f, "{ERR_PREFIX_DUPLICATE_ENDPOINT}{val}"),
            Self::InvalidNelReportTo(val) => write!(f, "{ERR_PREFIX_NEL_REPORT_TO}{val}"),
            Self::InvalidNelFraction(val) => write!(f, "{ERR_PREFIX_NEL_FRACTION}{val}"),
            Self::InvalidNelHeaderName(val) => write!(f, "{ERR_PREFIX_NEL_HEADER}{val}"),
            Self::InvalidPathPrefix(val) => write!(f, "{ERR_PREFIX_PATH_PREFIX}{val}"),
            Self::InvalidIngestPath(val) => write!(f, "{ERR_PREFIX_INGEST_PATH}{val}"),
            Self::InvalidMaxBodyBytes => f.write_str(ERR_MSG_MAX_BODY_BYTES),
            Self::AlreadyInitialized => f.write_str(ERR_MSG_ALREADY_INITIALIZED),
        }
    }
}

/// Implements [`Error`] for [`ReportingApiError`].
impl Error for ReportingApiError {}

/// Classification helpers for [`BrowserReportKind`].
impl BrowserReportKind {
    /// Parses a W3C report `type` string into its strongly typed [`BrowserReportKind`].
    ///
    /// # Arguments
    ///
    /// - `&str` - Raw browser report `type` value.
    ///
    /// # Returns
    ///
    /// - `Self` - Recognized variant or [`BrowserReportKind::Custom`].
    #[inline]
    pub fn from_report_type(raw: &str) -> Self {
        match raw {
            REPORT_TYPE_CSP => Self::CspViolation,
            REPORT_TYPE_NEL => Self::Nel,
            REPORT_TYPE_DEPRECATION => Self::Deprecation,
            REPORT_TYPE_INTERVENTION => Self::Intervention,
            REPORT_TYPE_CRASH => Self::Crash,
            REPORT_TYPE_COOP => Self::Coop,
            REPORT_TYPE_COEP => Self::Coep,
            REPORT_TYPE_PERMISSIONS_POLICY => Self::PermissionsPolicyViolation,
            REPORT_TYPE_DOCUMENT_POLICY => Self::DocumentPolicyViolation,
            REPORT_TYPE_INTEGRITY => Self::IntegrityViolation,
            other => Self::Custom(other.to_owned()),
        }
    }

    /// Returns the canonical W3C report `type` token for this variant.
    ///
    /// # Returns
    ///
    /// - `&str` - Canonical report `type` string.
    #[inline]
    pub fn as_str(&self) -> &str {
        match self {
            Self::CspViolation => REPORT_TYPE_CSP,
            Self::Nel => REPORT_TYPE_NEL,
            Self::Deprecation => REPORT_TYPE_DEPRECATION,
            Self::Intervention => REPORT_TYPE_INTERVENTION,
            Self::Crash => REPORT_TYPE_CRASH,
            Self::Coop => REPORT_TYPE_COOP,
            Self::Coep => REPORT_TYPE_COEP,
            Self::PermissionsPolicyViolation => REPORT_TYPE_PERMISSIONS_POLICY,
            Self::DocumentPolicyViolation => REPORT_TYPE_DOCUMENT_POLICY,
            Self::IntegrityViolation => REPORT_TYPE_INTEGRITY,
            Self::Custom(name) => name.as_str(),
        }
    }
}

/// Constructors for [`ReportingEndpoint`].
impl ReportingEndpoint {
    /// Creates a named HTTPS reporting endpoint entry.
    ///
    /// # Arguments
    ///
    /// - `N` - RFC 8941 Structured Field key name (for example `"default"` or `"csp-endpoint"`).
    /// - `U` - Collector `https://` URL.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed reporting endpoint.
    pub fn new<N, U>(name: N, url: U) -> Self
    where
        N: Into<String>,
        U: Into<String>,
    {
        Self {
            name: name.into(),
            url: url.into(),
        }
    }
}

/// Implements [`Default`] for [`NelConfig`].
impl Default for NelConfig {
    /// Returns a standard 24-hour NEL configuration targeting the `"default"` group with `failure_fraction = 1.0`.
    ///
    /// # Returns
    ///
    /// - `Self` - Default NEL policy.
    fn default() -> Self {
        Self::new(DEFAULT_ENDPOINT_NAME, DEFAULT_NEL_MAX_AGE_SECS)
    }
}

/// Fluent builder methods for [`NelConfig`].
impl NelConfig {
    /// Creates a new [`NelConfig`] targeting `report_to` with `max_age` seconds and `failure_fraction = 1.0`.
    ///
    /// # Arguments
    ///
    /// - `S` - Reporting endpoint group name.
    /// - `u64` - Policy lifetime in seconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Configured NEL policy.
    pub fn new<S>(report_to: S, max_age: u64) -> Self
    where
        S: Into<String>,
    {
        Self {
            report_to: report_to.into(),
            max_age,
            include_subdomains: false,
            success_fraction: NEL_ZERO_FRACTION,
            failure_fraction: DEFAULT_NEL_FAILURE_FRACTION,
            request_headers: Vec::new(),
            response_headers: Vec::new(),
        }
    }

    /// Creates a policy-clearing [`NelConfig`] that emits `{"max_age":0}`.
    ///
    /// # Returns
    ///
    /// - `Self` - Disabled NEL policy clearing previously stored browser policies.
    pub fn disabled() -> Self {
        Self {
            report_to: String::new(),
            max_age: 0,
            include_subdomains: false,
            success_fraction: NEL_ZERO_FRACTION,
            failure_fraction: DEFAULT_NEL_FAILURE_FRACTION,
            request_headers: Vec::new(),
            response_headers: Vec::new(),
        }
    }

    /// Enables or disables `include_subdomains`.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether subdomains inherit this NEL policy.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated NEL policy.
    pub fn with_include_subdomains(mut self, include_subdomains: bool) -> Self {
        self.set_include_subdomains(include_subdomains);
        self
    }

    /// Sets `success_fraction` (`0.0..=1.0`).
    ///
    /// # Arguments
    ///
    /// - `f64` - Sampling rate for successful network requests.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated NEL policy.
    pub fn with_success_fraction(mut self, success_fraction: f64) -> Self {
        self.set_success_fraction(success_fraction);
        self
    }

    /// Sets `failure_fraction` (`0.0..=1.0`).
    ///
    /// # Arguments
    ///
    /// - `f64` - Sampling rate for failed network requests.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated NEL policy.
    pub fn with_failure_fraction(mut self, failure_fraction: f64) -> Self {
        self.set_failure_fraction(failure_fraction);
        self
    }

    /// Appends a request header name eligible for NEL report inclusion.
    ///
    /// # Arguments
    ///
    /// - `S` - RFC 9110 HTTP header token name.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated NEL policy.
    pub fn with_request_header<S>(mut self, header: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_request_headers().push(header.into());
        self
    }

    /// Appends a response header name eligible for NEL report inclusion.
    ///
    /// # Arguments
    ///
    /// - `S` - RFC 9110 HTTP header token name.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated NEL policy.
    pub fn with_response_header<S>(mut self, header: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_response_headers().push(header.into());
        self
    }
}

/// Fluent builder methods for [`ReportingPathRule`].
impl ReportingPathRule {
    /// Creates a new path override rule anchored at `path_prefix`.
    ///
    /// # Arguments
    ///
    /// - `S` - Segment-bounded path prefix starting with `'/'`.
    ///
    /// # Returns
    ///
    /// - `Self` - Empty path override rule.
    pub fn new<S>(path_prefix: S) -> Self
    where
        S: Into<String>,
    {
        Self {
            path_prefix: path_prefix.into(),
            endpoints: Vec::new(),
            nel: None,
            bypass: false,
        }
    }

    /// Creates a bypass path rule suppressing `Reporting-Endpoints` and `NEL` injection under `path_prefix`.
    ///
    /// # Arguments
    ///
    /// - `S` - Segment-bounded path prefix starting with `'/'`.
    ///
    /// # Returns
    ///
    /// - `Self` - Bypass path rule.
    pub fn bypass<S>(path_prefix: S) -> Self
    where
        S: Into<String>,
    {
        Self {
            path_prefix: path_prefix.into(),
            endpoints: Vec::new(),
            nel: None,
            bypass: true,
        }
    }

    /// Appends a reporting endpoint override to this path rule.
    ///
    /// # Arguments
    ///
    /// - `ReportingEndpoint` - Named HTTPS reporting endpoint.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    pub fn with_endpoint(mut self, endpoint: ReportingEndpoint) -> Self {
        self.get_mut_endpoints().push(endpoint);
        self
    }

    /// Sets the `NEL` override policy for this path rule.
    ///
    /// # Arguments
    ///
    /// - `NelConfig` - Override NEL policy.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    pub fn with_nel(mut self, nel: NelConfig) -> Self {
        self.set_nel(Some(nel));
        self
    }
}

/// Implements [`Default`] for [`ReportingApiConfig`].
impl Default for ReportingApiConfig {
    /// Returns an empty secure-by-default [`ReportingApiConfig`] with `only_on_https = true` and `skip_if_present = true`.
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self {
            endpoints: Vec::new(),
            nel: None,
            ingest_path: None,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            max_stored_reports: DEFAULT_MAX_STORED_REPORTS,
            only_on_https: true,
            trust_forwarded_proto: true,
            skip_if_present: true,
            path_rules: Vec::new(),
        }
    }
}

/// Fluent builder and preset constructors for [`ReportingApiConfig`].
impl ReportingApiConfig {
    /// Builds a [`ReportingApiConfig`] from a predefined [`ReportingApiPreset`] and collector base URL.
    ///
    /// For [`ReportingApiPreset::Disabled`], `collector_url` is ignored and a policy-clearing NEL header is configured.
    ///
    /// # Arguments
    ///
    /// - `ReportingApiPreset` - Predefined security/reporting preset.
    /// - `&str` - Collector HTTPS URL (used by `Standard` and `StrictSecurity` presets).
    ///
    /// # Returns
    ///
    /// - `Self` - Preset-configured [`ReportingApiConfig`].
    pub fn from_preset(preset: ReportingApiPreset, collector_url: &str) -> Self {
        match preset {
            ReportingApiPreset::Standard => Self::default()
                .with_endpoint(ReportingEndpoint::new(DEFAULT_ENDPOINT_NAME, collector_url))
                .with_nel(NelConfig::new(
                    DEFAULT_ENDPOINT_NAME,
                    DEFAULT_NEL_MAX_AGE_SECS,
                )),
            ReportingApiPreset::StrictSecurity => Self::default()
                .with_endpoint(ReportingEndpoint::new(DEFAULT_ENDPOINT_NAME, collector_url))
                .with_endpoint(ReportingEndpoint::new(CSP_ENDPOINT_NAME, collector_url))
                .with_endpoint(ReportingEndpoint::new(NEL_ENDPOINT_NAME, collector_url))
                .with_nel(
                    NelConfig::new(NEL_ENDPOINT_NAME, STRICT_NEL_MAX_AGE_SECS)
                        .with_include_subdomains(true)
                        .with_success_fraction(STRICT_NEL_SUCCESS_FRACTION)
                        .with_failure_fraction(DEFAULT_NEL_FAILURE_FRACTION),
                ),
            ReportingApiPreset::Disabled => Self::default().with_nel(NelConfig::disabled()),
        }
    }

    /// Appends a default [`ReportingEndpoint`] to emit in `Reporting-Endpoints`.
    ///
    /// # Arguments
    ///
    /// - `ReportingEndpoint` - Named HTTPS reporting endpoint.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_endpoint(mut self, endpoint: ReportingEndpoint) -> Self {
        self.get_mut_endpoints().push(endpoint);
        self
    }

    /// Sets the default [`NelConfig`] emitted in the `NEL` response header.
    ///
    /// # Arguments
    ///
    /// - `NelConfig` - NEL policy.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_nel(mut self, nel: NelConfig) -> Self {
        self.set_nel(Some(nel));
        self
    }

    /// Enables the built-in browser report ingestion endpoint at `path` (for example `"/_reports"`).
    ///
    /// # Arguments
    ///
    /// - `S` - Exact collector endpoint path starting with `'/'`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_ingest_path<S>(mut self, path: S) -> Self
    where
        S: Into<String>,
    {
        self.set_ingest_path(Some(path.into()));
        self
    }

    /// Sets the maximum collector request body size in bytes (`413 Payload Too Large` when exceeded).
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum body size in bytes (`>= 1`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_body_bytes(mut self, max_body_bytes: usize) -> Self {
        self.set_max_body_bytes(max_body_bytes);
        self
    }

    /// Sets the maximum number of recent [`BrowserReport`] entries retained in the ring buffer.
    ///
    /// # Arguments
    ///
    /// - `usize` - Ring-buffer capacity (`0` disables in-memory retention).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_stored_reports(mut self, max_stored_reports: usize) -> Self {
        self.set_max_stored_reports(max_stored_reports);
        self
    }

    /// Enables or disables the HTTPS secure-context requirement for header injection.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to inject headers only on HTTPS requests.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_only_on_https(mut self, only_on_https: bool) -> Self {
        self.set_only_on_https(only_on_https);
        self
    }

    /// Controls whether reverse-proxy HTTPS headers (`X-Forwarded-Proto`, `Forwarded`, etc.) are trusted.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to trust forwarded scheme headers.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_trust_forwarded_proto(mut self, trust_forwarded_proto: bool) -> Self {
        self.set_trust_forwarded_proto(trust_forwarded_proto);
        self
    }

    /// Controls whether existing route-supplied `Reporting-Endpoints` / `NEL` headers are preserved.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to skip overwriting existing headers.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_skip_if_present(mut self, skip_if_present: bool) -> Self {
        self.set_skip_if_present(skip_if_present);
        self
    }

    /// Appends a segment-bounded [`ReportingPathRule`] override.
    ///
    /// # Arguments
    ///
    /// - `ReportingPathRule` - Path override rule.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_path_rule(mut self, rule: ReportingPathRule) -> Self {
        self.get_mut_path_rules().push(rule);
        self
    }
}

/// Compilation helpers for [`CompiledReportingPolicy`].
impl CompiledReportingPolicy {
    /// Validates and precompiles endpoints and optional NEL policy into frozen strings.
    ///
    /// # Arguments
    ///
    /// - `&[ReportingEndpoint]` - Reporting endpoints list.
    /// - `Option<&NelConfig>` - Optional NEL configuration.
    /// - `bool` - Whether this policy bypasses all header mutations.
    ///
    /// # Returns
    ///
    /// - `Result<Self, ReportingApiError>` - Precompiled frozen header policy.
    pub(crate) fn compile(
        endpoints: &[ReportingEndpoint],
        nel: Option<&NelConfig>,
        bypass: bool,
    ) -> Result<Self, ReportingApiError> {
        if bypass {
            return Ok(Self {
                bypass: true,
                endpoints_header: None,
                nel_header: None,
            });
        }
        let endpoints_header: Option<Box<str>> = compile_endpoints_header(endpoints)?;
        let nel_header: Option<Box<str>> = match nel {
            Some(cfg) => Some(compile_nel_header(cfg)?),
            None => None,
        };
        Ok(Self {
            bypass: false,
            endpoints_header,
            nel_header,
        })
    }
}

/// Core compilation, report ingestion, header injection, and telemetry for [`ReportingApiEngine`].
impl ReportingApiEngine {
    /// Validates and compiles a [`ReportingApiConfig`] without an external [`ReportSink`].
    ///
    /// # Arguments
    ///
    /// - `ReportingApiConfig` - Declarative Reporting API & NEL configuration.
    ///
    /// # Returns
    ///
    /// - `Result<Self, ReportingApiError>` - Compiled immutable engine or validation error.
    pub fn compile(config: ReportingApiConfig) -> Result<Self, ReportingApiError> {
        Self::compile_with_sink(config, None)
    }

    /// Validates and compiles a [`ReportingApiConfig`] with an optional [`ReportSink`] callback.
    ///
    /// # Arguments
    ///
    /// - `ReportingApiConfig` - Declarative Reporting API & NEL configuration.
    /// - `Option<Arc<dyn ReportSink>>` - Optional SIEM/metrics callback invoked on ingested batches.
    ///
    /// # Returns
    ///
    /// - `Result<Self, ReportingApiError>` - Compiled immutable engine or validation error.
    pub fn compile_with_sink(
        config: ReportingApiConfig,
        sink: Option<Arc<dyn ReportSink>>,
    ) -> Result<Self, ReportingApiError> {
        let ReportingApiConfig {
            endpoints,
            nel,
            ingest_path,
            max_body_bytes,
            max_stored_reports,
            only_on_https,
            trust_forwarded_proto,
            skip_if_present,
            path_rules,
        } = config;
        if max_body_bytes == 0 {
            return Err(ReportingApiError::InvalidMaxBodyBytes);
        }
        let compiled_ingest_path: Option<Box<str>> = match ingest_path {
            Some(raw) => Some(normalize_ingest_path(&raw)?),
            None => None,
        };
        let default_policy: CompiledReportingPolicy =
            CompiledReportingPolicy::compile(&endpoints, nel.as_ref(), false)?;
        let mut compiled_rules: Vec<CompiledReportingPathRule> =
            Vec::with_capacity(path_rules.len());
        for rule in path_rules {
            let ReportingPathRule {
                path_prefix,
                endpoints: rule_endpoints,
                nel: rule_nel,
                bypass,
            } = rule;
            let prefix: Box<str> = normalize_path_prefix(&path_prefix)?;
            let policy: CompiledReportingPolicy =
                CompiledReportingPolicy::compile(&rule_endpoints, rule_nel.as_ref(), bypass)?;
            compiled_rules.push(CompiledReportingPathRule { prefix, policy });
        }
        compiled_rules.sort_by(
            |a: &CompiledReportingPathRule, b: &CompiledReportingPathRule| {
                b.prefix.len().cmp(&a.prefix.len())
            },
        );
        let mut path_rule_min_len: usize = usize::MAX;
        let mut path_rule_has_root: bool = false;
        for rule in &compiled_rules {
            let bytes: &[u8] = rule.prefix.as_bytes();
            if bytes.len() <= 1 {
                path_rule_has_root = true;
                continue;
            }
            if bytes.len() < path_rule_min_len {
                path_rule_min_len = bytes.len();
            }
        }
        let mut path_rule_mask: [u64; 4] = [0u64; 4];
        for rule in &compiled_rules {
            let bytes: &[u8] = rule.prefix.as_bytes();
            if bytes.len() > 1 {
                let b: usize = prefix_filter_bit(bytes, path_rule_min_len);
                path_rule_mask[b >> 6] |= 1u64 << (b & 63);
            }
        }
        let telemetry: Box<[ReportingApiTelemetryStripe; TELEMETRY_STRIPE_COUNT]> =
            Box::new(from_fn(|_: usize| ReportingApiTelemetryStripe::default()));
        Ok(Self {
            inner: Arc::new(ReportingApiEngineInner {
                default_policy,
                path_rules: compiled_rules.into_boxed_slice(),
                path_rule_mask,
                path_rule_min_len,
                path_rule_has_root,
                ingest_path: compiled_ingest_path,
                max_body_bytes,
                max_stored_reports,
                only_on_https,
                trust_forwarded_proto,
                skip_if_present,
                recent_reports: RwLock::new(VecDeque::with_capacity(max_stored_reports.min(64))),
                sink,
                telemetry,
            }),
        })
    }

    /// Returns the precompiled default `Reporting-Endpoints` header value, if configured.
    ///
    /// # Returns
    ///
    /// - `Option<&str>` - Frozen `Reporting-Endpoints` header value.
    #[inline(always)]
    pub fn reporting_endpoints_header(&self) -> Option<&str> {
        let Self { inner } = self;
        inner.default_policy.endpoints_header.as_deref()
    }

    /// Returns the precompiled default `NEL` JSON header value, if configured.
    ///
    /// # Returns
    ///
    /// - `Option<&str>` - Frozen `NEL` JSON header value.
    #[inline(always)]
    pub fn nel_header(&self) -> Option<&str> {
        let Self { inner } = self;
        inner.default_policy.nel_header.as_deref()
    }

    /// Returns the configured normalized ingestion endpoint path, if enabled.
    ///
    /// # Returns
    ///
    /// - `Option<&str>` - Collector endpoint path.
    #[inline(always)]
    pub fn ingest_path(&self) -> Option<&str> {
        let Self { inner } = self;
        inner.ingest_path.as_deref()
    }

    /// Returns a cloned snapshot of all [`BrowserReport`] entries currently retained in the ring buffer.
    ///
    /// # Returns
    ///
    /// - `Vec<BrowserReport>` - Recent browser reports ordered oldest to newest.
    pub fn recent_reports(&self) -> Vec<BrowserReport> {
        let Self { inner } = self;
        let guard: RwLockReadGuard<'_, VecDeque<BrowserReport>> = inner
            .recent_reports
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        guard.iter().cloned().collect()
    }

    /// Clears all retained [`BrowserReport`] entries from the ring buffer.
    pub fn clear_reports(&self) {
        let Self { inner } = self;
        let mut guard: RwLockWriteGuard<'_, VecDeque<BrowserReport>> = inner
            .recent_reports
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        guard.clear();
    }

    /// Resolves the active [`CompiledReportingPolicy`] for `path` (longest-prefix match first).
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `&CompiledReportingPolicy` - Active policy for `path`.
    #[inline]
    fn resolve_policy(&self, path: &str) -> &CompiledReportingPolicy {
        let Self { inner } = self;
        if inner.path_rules.is_empty() {
            return &inner.default_policy;
        }
        if !inner.path_rule_has_root {
            let bytes: &[u8] = path.as_bytes();
            if bytes.len() < inner.path_rule_min_len {
                return &inner.default_policy;
            }
            let b: usize = prefix_filter_bit(bytes, inner.path_rule_min_len);
            if (inner.path_rule_mask[b >> 6] & (1u64 << (b & 63))) == 0 {
                return &inner.default_policy;
            }
        }
        for rule in inner.path_rules.iter() {
            if path_matches_prefix(path, &rule.prefix) {
                return &rule.policy;
            }
        }
        &inner.default_policy
    }

    /// Evaluates an incoming request and directly returns an [`IngestResponseKind`] if handled by the collector.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    ///
    /// # Returns
    ///
    /// - `Option<IngestResponseKind>` - `None` when regular traffic should continue, or `Some(kind)` for collector requests.
    #[inline]
    pub(crate) fn evaluate_ingest_direct(&self, request: &Request) -> Option<IngestResponseKind> {
        let Self { inner } = self;
        let stripe: &ReportingApiTelemetryStripe = &inner.telemetry[current_telemetry_stripe()];
        stripe.total_requests.fetch_add(1, Ordering::Relaxed);
        let ingest_path: &str = inner.ingest_path.as_deref()?;
        let req_path: &str = request.get_path();
        if req_path.len() != ingest_path.len() || req_path != ingest_path {
            return None;
        }
        Some(self.process_ingest_request(request, stripe))
    }

    /// Evaluates an incoming request synchronously for optional report ingestion.
    ///
    /// Returns `Some(Status::Continue)` immediately when the request path does not match
    /// `ingest_path` (sub-2ns skip), or `None` after staging a collector response (`204`/`400`/`405`/`413`/`415`).
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` on non-collector traffic, or `None` when handled by the collector.
    #[inline]
    pub fn evaluate_request_sync(&self, ctx: &mut Context) -> Option<Status> {
        let Some(kind) = self.evaluate_ingest_direct(ctx.get_request()) else {
            return Some(Status::Continue);
        };
        store_pending_ingest(ctx, kind);
        None
    }

    /// Processes a matched collector request, enforcing method, `Content-Type`, body limit, and JSON decoding.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming collector HTTP request.
    /// - `&ReportingApiTelemetryStripe` - Calling thread's telemetry stripe.
    ///
    /// # Returns
    ///
    /// - `IngestResponseKind` - HTTP response classification to emit.
    #[cold]
    #[inline(never)]
    fn process_ingest_request(
        &self,
        request: &Request,
        stripe: &ReportingApiTelemetryStripe,
    ) -> IngestResponseKind {
        let Self { inner } = self;
        if !request.get_method().is_post() {
            return IngestResponseKind::MethodNotAllowed405;
        }
        let body: &[u8] = request.get_body();
        if body.len() > inner.max_body_bytes {
            stripe.reports_rejected_size.fetch_add(1, Ordering::Relaxed);
            return IngestResponseKind::PayloadTooLarge413;
        }
        let (cl_opt, ct_opt): IngestHeaderPair<'_> = extract_ingest_headers(request.get_headers());
        if let Some(cl_raw) = cl_opt
            && let Some(declared_len) = parse_usize_ascii(cl_raw)
            && declared_len > inner.max_body_bytes
        {
            stripe.reports_rejected_size.fetch_add(1, Ordering::Relaxed);
            return IngestResponseKind::PayloadTooLarge413;
        }
        let Some(raw_ct) = ct_opt else {
            stripe.reports_rejected_type.fetch_add(1, Ordering::Relaxed);
            return IngestResponseKind::UnsupportedMediaType415;
        };
        let essence: &str = media_type_essence(raw_ct);
        let is_reports_json: bool = essence.eq_ignore_ascii_case(CONTENT_TYPE_REPORTS_JSON);
        let is_csp_report: bool = essence.eq_ignore_ascii_case(CONTENT_TYPE_CSP_REPORT);
        if !is_reports_json && !is_csp_report {
            stripe.reports_rejected_type.fetch_add(1, Ordering::Relaxed);
            return IngestResponseKind::UnsupportedMediaType415;
        }
        let now_ms: u64 = current_unix_ms();
        let parsed: Option<Vec<BrowserReport>> = if is_reports_json {
            parse_reports_json_batch(body, now_ms)
        } else {
            parse_legacy_csp_report(body, now_ms)
        };
        let Some(reports) = parsed else {
            stripe
                .reports_rejected_parse
                .fetch_add(1, Ordering::Relaxed);
            return IngestResponseKind::BadRequest400;
        };
        stripe
            .reports_ingested
            .fetch_add(reports.len() as u64, Ordering::Relaxed);
        if let Some(ref sink) = inner.sink {
            sink.on_reports(&reports);
        }
        if inner.max_stored_reports > 0 {
            let mut guard: RwLockWriteGuard<'_, VecDeque<BrowserReport>> = inner
                .recent_reports
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            for report in reports {
                if guard.len() >= inner.max_stored_reports {
                    let _: Option<BrowserReport> = guard.pop_front();
                }
                guard.push_back(report);
            }
        }
        IngestResponseKind::Accepted204
    }

    /// Emits a staged collector response onto `stream` using frozen HTTP/1.1 wire bytes or structured H2/H3 fallback.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client transport stream.
    /// - `&mut Context` - Active request context.
    /// - `IngestResponseKind` - Preclassified collector response kind.
    pub(crate) async fn emit_ingest_response(
        stream: &mut Stream,
        ctx: &mut Context,
        kind: IngestResponseKind,
    ) {
        if ctx.get_request().get_version().is_http1_1() {
            let wire: &[u8] = match kind {
                IngestResponseKind::Accepted204 => WIRE_204_NO_CONTENT,
                IngestResponseKind::BadRequest400 => WIRE_400_BAD_REQUEST,
                IngestResponseKind::MethodNotAllowed405 => WIRE_405_METHOD_NOT_ALLOWED,
                IngestResponseKind::PayloadTooLarge413 => WIRE_413_PAYLOAD_TOO_LARGE,
                IngestResponseKind::UnsupportedMediaType415 => WIRE_415_UNSUPPORTED_MEDIA_TYPE,
            };
            let _: Result<(), ResponseError> = stream.try_send(wire).await;
            let _: Result<(), ResponseError> = stream.try_flush().await;
            return;
        }
        let resp: &mut Response = ctx.get_mut_response();
        match kind {
            IngestResponseKind::Accepted204 => {
                resp.set_status_code(HttpStatus::NoContent.code())
                    .set_body(Vec::new());
            }
            IngestResponseKind::BadRequest400 => {
                resp.set_status_code(HttpStatus::BadRequest.code())
                    .set_header(CONTENT_TYPE, ERROR_CONTENT_TYPE_JSON)
                    .set_body(BODY_400_INVALID_PAYLOAD);
            }
            IngestResponseKind::MethodNotAllowed405 => {
                resp.set_status_code(HttpStatus::MethodNotAllowed.code())
                    .set_header(HEADER_ALLOW, METHOD_POST_STR)
                    .set_header(CONTENT_TYPE, ERROR_CONTENT_TYPE_JSON)
                    .set_body(BODY_405_METHOD_NOT_ALLOWED);
            }
            IngestResponseKind::PayloadTooLarge413 => {
                resp.set_status_code(HttpStatus::PayloadTooLarge.code())
                    .set_header(CONTENT_TYPE, ERROR_CONTENT_TYPE_JSON)
                    .set_body(BODY_413_PAYLOAD_TOO_LARGE);
            }
            IngestResponseKind::UnsupportedMediaType415 => {
                resp.set_status_code(HttpStatus::UnsupportedMediaType.code())
                    .set_header(CONTENT_TYPE, ERROR_CONTENT_TYPE_JSON)
                    .set_body(BODY_415_UNSUPPORTED_MEDIA_TYPE);
            }
        }
        let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
    }

    /// Injects frozen `Reporting-Endpoints` and `NEL` headers onto `ctx.response` synchronously.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request/response context.
    #[inline]
    pub fn apply_response(&self, ctx: &mut Context) {
        let Self { inner } = self;
        if inner.only_on_https && !is_https_request(ctx.get_request(), inner.trust_forwarded_proto)
        {
            inner.telemetry[current_telemetry_stripe()]
                .skipped_insecure
                .fetch_add(1, Ordering::Relaxed);
            return;
        }
        let policy: &CompiledReportingPolicy = self.resolve_policy(ctx.get_request().get_path());
        if policy.bypass {
            return;
        }
        let skip_if_present: bool = inner.skip_if_present;
        let resp: &mut Response = ctx.get_mut_response();
        if resp.get_headers().is_empty() {
            let mut batch: [(&str, &str); 2] = [("", ""); 2];
            let mut batch_len: usize = 0;
            let stripe: &ReportingApiTelemetryStripe = &inner.telemetry[current_telemetry_stripe()];
            if let Some(endpoints_hdr) = policy.endpoints_header.as_deref() {
                batch[batch_len] = (HEADER_REPORTING_ENDPOINTS, endpoints_hdr);
                batch_len += 1;
                stripe.endpoints_injected.fetch_add(1, Ordering::Relaxed);
            }
            if let Some(nel_hdr) = policy.nel_header.as_deref() {
                batch[batch_len] = (HEADER_NEL, nel_hdr);
                batch_len += 1;
                stripe.nel_injected.fetch_add(1, Ordering::Relaxed);
            }
            if batch_len > 0 {
                let _: &mut Response = resp.set_headers_batch(&batch[..batch_len]);
            }
            return;
        }
        let (ep_written, nel_written): (bool, bool) = upsert_reporting_headers_in_place(
            resp,
            policy.endpoints_header.as_deref(),
            policy.nel_header.as_deref(),
            skip_if_present,
        );
        if ep_written || nel_written {
            let stripe: &ReportingApiTelemetryStripe = &inner.telemetry[current_telemetry_stripe()];
            if ep_written {
                stripe.endpoints_injected.fetch_add(1, Ordering::Relaxed);
            }
            if nel_written {
                stripe.nel_injected.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Aggregates all 32 cache-line-aligned atomic telemetry stripes into a single snapshot.
    ///
    /// # Returns
    ///
    /// - `ReportingApiMetricsSnapshot` - Aggregated telemetry counters.
    pub fn metrics(&self) -> ReportingApiMetricsSnapshot {
        let Self { inner } = self;
        let mut snap: ReportingApiMetricsSnapshot = ReportingApiMetricsSnapshot::default();
        for stripe in inner.telemetry.iter() {
            snap.total_requests += stripe.total_requests.load(Ordering::Relaxed);
            snap.reports_ingested += stripe.reports_ingested.load(Ordering::Relaxed);
            snap.reports_rejected_size += stripe.reports_rejected_size.load(Ordering::Relaxed);
            snap.reports_rejected_type += stripe.reports_rejected_type.load(Ordering::Relaxed);
            snap.reports_rejected_parse += stripe.reports_rejected_parse.load(Ordering::Relaxed);
            snap.endpoints_injected += stripe.endpoints_injected.load(Ordering::Relaxed);
            snap.nel_injected += stripe.nel_injected.load(Ordering::Relaxed);
            snap.skipped_insecure += stripe.skipped_insecure.load(Ordering::Relaxed);
        }
        snap
    }

    /// Resets all 32 telemetry stripes back to zero.
    pub fn reset_metrics(&self) {
        let Self { inner } = self;
        for stripe in inner.telemetry.iter() {
            stripe.total_requests.store(0, Ordering::Relaxed);
            stripe.reports_ingested.store(0, Ordering::Relaxed);
            stripe.reports_rejected_size.store(0, Ordering::Relaxed);
            stripe.reports_rejected_type.store(0, Ordering::Relaxed);
            stripe.reports_rejected_parse.store(0, Ordering::Relaxed);
            stripe.endpoints_injected.store(0, Ordering::Relaxed);
            stripe.nel_injected.store(0, Ordering::Relaxed);
            stripe.skipped_insecure.store(0, Ordering::Relaxed);
        }
    }
}

/// Process-wide lifecycle controller for [`ReportingApiPlugin`].
impl ReportingApiPlugin {
    /// Compiles and installs the global [`ReportingApiEngine`] once before server startup.
    ///
    /// # Arguments
    ///
    /// - `ReportingApiConfig` - Reporting API & NEL configuration.
    ///
    /// # Returns
    ///
    /// - `Result<ReportingApiEngine, ReportingApiError>` - Installed engine handle or error.
    pub fn init(config: ReportingApiConfig) -> Result<ReportingApiEngine, ReportingApiError> {
        Self::init_with_sink(config, None)
    }

    /// Compiles and installs the global [`ReportingApiEngine`] with an optional [`ReportSink`] callback.
    ///
    /// # Arguments
    ///
    /// - `ReportingApiConfig` - Reporting API & NEL configuration.
    /// - `Option<Arc<dyn ReportSink>>` - Optional SIEM/metrics report callback.
    ///
    /// # Returns
    ///
    /// - `Result<ReportingApiEngine, ReportingApiError>` - Installed engine handle or error.
    pub fn init_with_sink(
        config: ReportingApiConfig,
        sink: Option<Arc<dyn ReportSink>>,
    ) -> Result<ReportingApiEngine, ReportingApiError> {
        let engine: ReportingApiEngine = ReportingApiEngine::compile_with_sink(config, sink)?;
        REPORTING_API_ENGINE
            .set(engine.clone())
            .map_err(|_: ReportingApiEngine| ReportingApiError::AlreadyInitialized)?;
        Ok(engine)
    }

    /// Reports whether [`ReportingApiPlugin::init`] has installed a global engine.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when initialized.
    #[inline(always)]
    pub fn is_initialized() -> bool {
        REPORTING_API_ENGINE.get().is_some()
    }

    /// Returns a cloned handle to the global [`ReportingApiEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<ReportingApiEngine>` - Global engine handle or `None`.
    #[inline(always)]
    pub fn engine() -> Option<ReportingApiEngine> {
        REPORTING_API_ENGINE.get().cloned()
    }

    /// Returns recent ingested browser reports from the global engine (empty when uninitialized).
    ///
    /// # Returns
    ///
    /// - `Vec<BrowserReport>` - Recent browser reports.
    pub fn recent_reports() -> Vec<BrowserReport> {
        REPORTING_API_ENGINE
            .get()
            .map_or_else(Vec::new, ReportingApiEngine::recent_reports)
    }

    /// Returns aggregated telemetry metrics from the global engine (zeros when uninitialized).
    ///
    /// # Returns
    ///
    /// - `ReportingApiMetricsSnapshot` - Aggregated telemetry snapshot.
    pub fn metrics() -> ReportingApiMetricsSnapshot {
        REPORTING_API_ENGINE.get().map_or_else(
            ReportingApiMetricsSnapshot::default,
            ReportingApiEngine::metrics,
        )
    }

    /// Resets global telemetry counters when initialized.
    pub fn reset_metrics() {
        if let Some(engine) = REPORTING_API_ENGINE.get() {
            engine.reset_metrics();
        }
    }
}

/// Implements [`ServerHook`] for [`ReportingApiRequestHook`].
impl ServerHook for ReportingApiRequestHook {
    /// Zero-future synchronous fast path skipping non-collector traffic in `<2ns`.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active transport stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` for regular requests, or `None` when a collector response is staged.
    #[inline(always)]
    fn try_handle_sync(_stream: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = REPORTING_API_ENGINE.get() else {
            return Some(Status::Continue);
        };
        engine.evaluate_request_sync(ctx)
    }

    /// Constructs the request hook for asynchronous collector wire emission.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active transport stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    async fn new(_stream: &mut Stream, _ctx: &mut Context) -> Self {
        Self
    }

    /// Emits a staged collector response (`204`/`400`/`405`/`413`/`415`) and rejects downstream routing.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active transport stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - [`Status::Reject`] after emitting a collector response, or [`Status::Continue`] otherwise.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(engine) = REPORTING_API_ENGINE.get() else {
            return Status::Continue;
        };
        if let Some(kind) = take_pending_ingest(ctx) {
            ReportingApiEngine::emit_ingest_response(stream, ctx, kind).await;
            return Status::Reject;
        }
        let Some(kind) = engine.evaluate_ingest_direct(ctx.get_request()) else {
            return Status::Continue;
        };
        ReportingApiEngine::emit_ingest_response(stream, ctx, kind).await;
        Status::Reject
    }
}

/// Implements [`ServerHook`] for [`ReportingApiResponseHook`].
impl ServerHook for ReportingApiResponseHook {
    /// Zero-future synchronous fast path injecting frozen `Reporting-Endpoints` and `NEL` headers.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active transport stream.
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[inline(always)]
    fn try_handle_sync(_stream: &mut Stream, ctx: &mut Context) -> Option<Status> {
        if let Some(engine) = REPORTING_API_ENGINE.get() {
            engine.apply_response(ctx);
        }
        Some(Status::Continue)
    }

    /// Constructs the response hook for direct async invocation fallback.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active transport stream.
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    async fn new(_stream: &mut Stream, _ctx: &mut Context) -> Self {
        Self
    }

    /// Fallback async hook handler injecting frozen `Reporting-Endpoints` and `NEL` headers.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active transport stream.
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always [`Status::Continue`].
    async fn handle(self, _stream: &mut Stream, ctx: &mut Context) -> Status {
        if let Some(engine) = REPORTING_API_ENGINE.get() {
            engine.apply_response(ctx);
        }
        Status::Continue
    }
}
