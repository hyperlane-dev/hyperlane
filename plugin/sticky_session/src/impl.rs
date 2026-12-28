use super::*;

/// Formats [`StickySessionError`] for human-readable diagnostics.
impl Display for StickySessionError {
    /// Writes a descriptive configuration or lifecycle error message.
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
            Self::EmptyBackends => f.write_str(ERR_EMPTY_BACKENDS),
            Self::TooManyBackends => f.write_str(ERR_TOO_MANY_BACKENDS),
            Self::InvalidBackendId(id) => write!(f, "{ERR_INVALID_BACKEND_ID}{id}"),
            Self::DuplicateBackendId(id) => write!(f, "{ERR_DUPLICATE_BACKEND_ID}{id}"),
            Self::InvalidBackendWeight(id) => write!(f, "{ERR_INVALID_BACKEND_WEIGHT}{id}"),
            Self::WeakSigningKey => f.write_str(ERR_WEAK_SIGNING_KEY),
            Self::InvalidCookieName(name) => write!(f, "{ERR_INVALID_COOKIE_NAME}{name}"),
            Self::CookieHardeningViolation => f.write_str(ERR_COOKIE_HARDENING),
            Self::InvalidHeaderName(name) => write!(f, "{ERR_INVALID_HEADER_NAME}{name}"),
            Self::InvalidPath(path) => write!(f, "{ERR_INVALID_PATH}{path}"),
            Self::InvalidTtl => f.write_str(ERR_INVALID_TTL),
            Self::AlreadyInitialized => f.write_str(ERR_ALREADY_INITIALIZED),
        }
    }
}

/// Marks [`StickySessionError`] as a standard error type.
impl Error for StickySessionError {}

/// Constructors and fluent builders for [`StickyBackend`].
impl StickyBackend {
    /// Creates a healthy, non-draining backend with unit weight (`1`).
    ///
    /// # Arguments
    ///
    /// - `S` - Unique backend identifier (`[a-zA-Z0-9_-]`, 1..=64 bytes).
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed backend descriptor.
    pub fn new<S>(id: S) -> Self
    where
        S: Into<String>,
    {
        Self {
            id: id.into(),
            weight: 1,
            healthy: true,
            draining: false,
        }
    }

    /// Sets the relative consistent-hash traffic weight (`1..=1000`).
    ///
    /// # Arguments
    ///
    /// - `u16` - Relative weight.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated backend descriptor.
    pub fn with_weight(mut self, weight: u16) -> Self {
        self.set_weight(weight);
        self
    }

    /// Sets the initial health status.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` for healthy, `false` for unhealthy.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated backend descriptor.
    pub fn with_healthy(mut self, healthy: bool) -> Self {
        self.set_healthy(healthy);
        self
    }

    /// Sets the initial drain flag.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to mark the backend as draining.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated backend descriptor.
    pub fn with_draining(mut self, draining: bool) -> Self {
        self.set_draining(draining);
        self
    }
}

/// Default construction for [`StickySessionConfig`].
impl Default for StickySessionConfig {
    /// Builds a default [`StickySessionConfig`] matching [`StickySessionPreset::StandardWeb`].
    ///
    /// Callers must supply backends and a primary signing key (`>= 16` bytes) before compiling.
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self {
            enabled: true,
            monitor_only: false,
            backends: Vec::new(),
            primary_key: Vec::new(),
            secondary_key: None,
            cookie_name: DEFAULT_COOKIE_NAME.to_owned(),
            cookie_path: DEFAULT_COOKIE_PATH.to_owned(),
            cookie_domain: None,
            ttl_secs: DEFAULT_TTL_SECS,
            renew_window_secs: DEFAULT_RENEW_WINDOW_SECS,
            http_only: true,
            secure: true,
            same_site: StickySameSite::Lax,
            allow_draining_affinity: true,
            inject_upstream_header: true,
            upstream_header: DEFAULT_UPSTREAM_HEADER.to_owned(),
            fallback: AffinityFallback::ClientIp,
            excluded_paths: Vec::new(),
            excluded_prefixes: Vec::new(),
            emit_vary_cookie: true,
            emit_diagnostic_header: false,
            diagnostic_header: DEFAULT_DIAGNOSTIC_HEADER.to_owned(),
        }
    }
}

/// Enterprise presets and fluent builders for [`StickySessionConfig`].
impl StickySessionConfig {
    /// Builds a [`StickySessionConfig`] from one of the five curated [`StickySessionPreset`] profiles.
    ///
    /// # Arguments
    ///
    /// - `StickySessionPreset` - Enterprise preset selector.
    ///
    /// # Returns
    ///
    /// - `Self` - Preconfigured settings ready for backends and signing keys.
    pub fn from_preset(preset: StickySessionPreset) -> Self {
        match preset {
            StickySessionPreset::StandardWeb => Self::standard_web(),
            StickySessionPreset::StrictSecureApi => Self::strict_secure_api(),
            StickySessionPreset::WeightedCanaryPool => Self::weighted_canary_pool(),
            StickySessionPreset::KeyRotationReady => Self::key_rotation_ready(),
            StickySessionPreset::MonitorAudit => Self::monitor_audit(),
        }
    }

    /// Standard web affinity preset (`hl_sticky`, `HttpOnly`, `Secure`, `SameSite=Lax`, 1h TTL, 15m renew, `ClientIp`, `Vary: Cookie`).
    ///
    /// # Returns
    ///
    /// - `Self` - Standard web sticky-session configuration.
    pub fn standard_web() -> Self {
        Self::default()
    }

    /// Strict API preset (`__Host-hl_sticky`, `HttpOnly`, `Secure`, `SameSite=Strict`, `Path=/`, 30m TTL, 5m renew, tenant header/IP fallback).
    ///
    /// # Returns
    ///
    /// - `Self` - Strict secure API sticky-session configuration.
    pub fn strict_secure_api() -> Self {
        Self::default()
            .with_cookie_name(STRICT_HOST_COOKIE_NAME)
            .with_cookie_path(DEFAULT_COOKIE_PATH)
            .with_cookie_domain(None::<String>)
            .with_ttl_secs(STRICT_API_TTL_SECS)
            .with_renew_window_secs(STRICT_API_RENEW_WINDOW_SECS)
            .with_http_only(true)
            .with_secure(true)
            .with_same_site(StickySameSite::Strict)
            .with_fallback(AffinityFallback::HeaderOrClientIp(
                STRICT_API_AFFINITY_HEADER.to_owned(),
            ))
    }

    /// Weighted canary pool preset (`hl_canary_sticky`, `SameSite=Lax`, 2h TTL, 30m renew, `RoundRobin` fallback, diagnostic header enabled).
    ///
    /// # Returns
    ///
    /// - `Self` - Weighted canary pool configuration.
    pub fn weighted_canary_pool() -> Self {
        Self::default()
            .with_cookie_name(CANARY_COOKIE_NAME)
            .with_ttl_secs(CANARY_TTL_SECS)
            .with_renew_window_secs(CANARY_RENEW_WINDOW_SECS)
            .with_fallback(AffinityFallback::RoundRobin)
            .with_emit_diagnostic_header(true)
    }

    /// Dual-key rotation preset ready for zero-downtime primary/secondary HMAC key rollover with diagnostic visibility.
    ///
    /// # Returns
    ///
    /// - `Self` - Key-rotation-ready sticky-session configuration.
    pub fn key_rotation_ready() -> Self {
        Self::default().with_emit_diagnostic_header(true)
    }

    /// Non-blocking audit preset recording affinity decisions, failovers, and invalid cookies without mutating request/response headers.
    ///
    /// # Returns
    ///
    /// - `Self` - Monitor-audit sticky-session configuration.
    pub fn monitor_audit() -> Self {
        Self::default()
            .with_monitor_only(true)
            .with_emit_vary_cookie(false)
            .with_emit_diagnostic_header(true)
    }

    /// Enables or disables sticky-session processing globally.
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

    /// Enables or disables dry-run `monitor_only` observation mode.
    ///
    /// # Arguments
    ///
    /// - `bool` - Monitor-only toggle.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_monitor_only(mut self, monitor_only: bool) -> Self {
        self.set_monitor_only(monitor_only);
        self
    }

    /// Sets the upstream backend pool participating in consistent hashing.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator of [`StickyBackend`] descriptors.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_backends<I>(mut self, backends: I) -> Self
    where
        I: IntoIterator<Item = StickyBackend>,
    {
        self.set_backends(backends.into_iter().collect());
        self
    }

    /// Sets the primary HMAC-SHA256 signing and verification key (`>= 16` bytes).
    ///
    /// # Arguments
    ///
    /// - `K` - Primary key bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_primary_key<K>(mut self, key: K) -> Self
    where
        K: Into<Vec<u8>>,
    {
        self.set_primary_key(key.into());
        self
    }

    /// Sets an optional secondary HMAC-SHA256 verification key for zero-downtime key rotation (`>= 16` bytes).
    ///
    /// # Arguments
    ///
    /// - `Option<K>` - Secondary verification key bytes, or `None`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_secondary_key<K>(mut self, key: Option<K>) -> Self
    where
        K: Into<Vec<u8>>,
    {
        self.set_secondary_key(key.map(Into::into));
        self
    }

    /// Sets the sticky affinity cookie name.
    ///
    /// # Arguments
    ///
    /// - `S` - Cookie name string.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_cookie_name<S>(mut self, name: S) -> Self
    where
        S: Into<String>,
    {
        self.set_cookie_name(name.into());
        self
    }

    /// Sets the `Path` attribute emitted on `Set-Cookie`.
    ///
    /// # Arguments
    ///
    /// - `S` - Cookie path (must start with `/`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_cookie_path<S>(mut self, path: S) -> Self
    where
        S: Into<String>,
    {
        self.set_cookie_path(path.into());
        self
    }

    /// Sets the optional `Domain` attribute emitted on `Set-Cookie`.
    ///
    /// # Arguments
    ///
    /// - `Option<S>` - Cookie domain or `None` for host-only cookies.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_cookie_domain<S>(mut self, domain: Option<S>) -> Self
    where
        S: Into<String>,
    {
        self.set_cookie_domain(domain.map(Into::into));
        self
    }

    /// Sets the cookie lifetime (`Max-Age`) in seconds (`>= 1`).
    ///
    /// # Arguments
    ///
    /// - `u64` - TTL in seconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_ttl_secs(mut self, ttl_secs: u64) -> Self {
        self.set_ttl_secs(ttl_secs);
        self
    }

    /// Sets the sliding renewal window in seconds (`0` disables renewal; must be `< ttl_secs`).
    ///
    /// # Arguments
    ///
    /// - `u64` - Sliding renewal window in seconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_renew_window_secs(mut self, renew_window_secs: u64) -> Self {
        self.set_renew_window_secs(renew_window_secs);
        self
    }

    /// Sets whether issued cookies include the `HttpOnly` attribute.
    ///
    /// # Arguments
    ///
    /// - `bool` - `HttpOnly` toggle.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_http_only(mut self, http_only: bool) -> Self {
        self.set_http_only(http_only);
        self
    }

    /// Sets whether issued cookies include the `Secure` attribute.
    ///
    /// # Arguments
    ///
    /// - `bool` - `Secure` toggle.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_secure(mut self, secure: bool) -> Self {
        self.set_secure(secure);
        self
    }

    /// Sets the `SameSite` policy emitted on issued cookies.
    ///
    /// # Arguments
    ///
    /// - `StickySameSite` - `SameSite` attribute policy.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_same_site(mut self, same_site: StickySameSite) -> Self {
        self.set_same_site(same_site);
        self
    }

    /// Sets whether existing valid cookies continue pinning to healthy draining backends.
    ///
    /// # Arguments
    ///
    /// - `bool` - Allow draining affinity toggle.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_allow_draining_affinity(mut self, allow: bool) -> Self {
        self.set_allow_draining_affinity(allow);
        self
    }

    /// Sets whether the request hook injects the selected backend ID into request headers.
    ///
    /// # Arguments
    ///
    /// - `bool` - Injection toggle.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_inject_upstream_header(mut self, inject: bool) -> Self {
        self.set_inject_upstream_header(inject);
        self
    }

    /// Sets the request header name receiving the selected upstream backend ID.
    ///
    /// # Arguments
    ///
    /// - `S` - Request header name.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_upstream_header<S>(mut self, header: S) -> Self
    where
        S: Into<String>,
    {
        self.set_upstream_header(header.into());
        self
    }

    /// Sets the fallback consistent-hash affinity key strategy.
    ///
    /// # Arguments
    ///
    /// - `AffinityFallback` - Fallback affinity strategy.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_fallback(mut self, fallback: AffinityFallback) -> Self {
        self.set_fallback(fallback);
        self
    }

    /// Sets exact request paths excluded from sticky-session processing.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator of exact paths starting with `/`.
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

    /// Sets segment-bounded request path prefixes excluded from sticky-session processing.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator of path prefixes starting with `/`.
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

    /// Sets whether the response hook merges `Cookie` into the `Vary` header.
    ///
    /// # Arguments
    ///
    /// - `bool` - `Vary: Cookie` toggle.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_emit_vary_cookie(mut self, emit: bool) -> Self {
        self.set_emit_vary_cookie(emit);
        self
    }

    /// Sets whether the response hook emits the optional diagnostic action header.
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

    /// Sets the diagnostic response header name.
    ///
    /// # Arguments
    ///
    /// - `S` - Diagnostic header name.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_diagnostic_header<S>(mut self, header: S) -> Self
    where
        S: Into<String>,
    {
        self.set_diagnostic_header(header.into());
        self
    }
}

/// Formats [`StickySessionEngine`] concisely without exposing raw HMAC key material.
impl Debug for StickySessionEngine {
    /// Writes redacted engine metadata for diagnostics.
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
            .field(DEBUG_FIELD_ENABLED, &inner.enabled)
            .field(DEBUG_FIELD_MONITOR_ONLY, &inner.monitor_only)
            .field(DEBUG_FIELD_BACKEND_COUNT, &inner.backends.len())
            .field(DEBUG_FIELD_TTL_SECS, &inner.ttl_secs)
            .finish()
    }
}

/// Core compilation, cookie signing/verification, consistent hashing, and request/response processing for [`StickySessionEngine`].
impl StickySessionEngine {
    /// Validates and compiles `config` into an immutable zero-allocation [`StickySessionEngine`].
    ///
    /// # Arguments
    ///
    /// - `StickySessionConfig` - Declarative sticky-session configuration.
    ///
    /// # Returns
    ///
    /// - `Result<Self, StickySessionError>` - Compiled engine or validation error.
    pub fn compile(config: StickySessionConfig) -> Result<Self, StickySessionError> {
        let raw_backends: &[StickyBackend] = config.get_backends();
        if raw_backends.is_empty() {
            return Err(StickySessionError::EmptyBackends);
        }
        if raw_backends.len() > MAX_BACKENDS {
            return Err(StickySessionError::TooManyBackends);
        }
        if config.get_primary_key().len() < MIN_SIGNING_KEY_LEN {
            return Err(StickySessionError::WeakSigningKey);
        }
        if let Some(ref sec_key) = config.get_secondary_key()
            && sec_key.len() < MIN_SIGNING_KEY_LEN
        {
            return Err(StickySessionError::WeakSigningKey);
        }
        if config.get_ttl_secs() == 0 || config.get_renew_window_secs() >= config.get_ttl_secs() {
            return Err(StickySessionError::InvalidTtl);
        }
        let cookie_name: &str = config.get_cookie_name();
        if !is_valid_http_token(cookie_name) {
            return Err(StickySessionError::InvalidCookieName(
                cookie_name.to_owned(),
            ));
        }
        let cookie_path: &str = config.get_cookie_path();
        if !is_valid_path(cookie_path) {
            return Err(StickySessionError::InvalidPath(cookie_path.to_owned()));
        }
        if let Some(ref domain) = config.get_cookie_domain()
            && !is_valid_cookie_domain(domain)
        {
            return Err(StickySessionError::InvalidPath(domain.clone()));
        }
        if cookie_name.starts_with(HOST_COOKIE_PREFIX)
            && (!config.get_secure()
                || cookie_path != ROOT_PATH
                || config.get_cookie_domain().is_some())
        {
            return Err(StickySessionError::CookieHardeningViolation);
        }
        if cookie_name.starts_with(SECURE_COOKIE_PREFIX) && !config.get_secure() {
            return Err(StickySessionError::CookieHardeningViolation);
        }
        if config.get_same_site() == StickySameSite::None && !config.get_secure() {
            return Err(StickySessionError::CookieHardeningViolation);
        }
        let upstream_header: &str = config.get_upstream_header();
        if !is_valid_http_token(upstream_header) {
            return Err(StickySessionError::InvalidHeaderName(
                upstream_header.to_owned(),
            ));
        }
        let diagnostic_header: &str = config.get_diagnostic_header();
        if !is_valid_http_token(diagnostic_header) {
            return Err(StickySessionError::InvalidHeaderName(
                diagnostic_header.to_owned(),
            ));
        }
        let fallback: CompiledAffinityFallback = match config.get_fallback() {
            AffinityFallback::ClientIp => CompiledAffinityFallback::ClientIp,
            AffinityFallback::RoundRobin => CompiledAffinityFallback::RoundRobin,
            AffinityFallback::Header(h) => {
                if !is_valid_http_token(h) {
                    return Err(StickySessionError::InvalidHeaderName(h.clone()));
                }
                CompiledAffinityFallback::Header(h.to_ascii_lowercase())
            }
            AffinityFallback::HeaderOrClientIp(h) => {
                if !is_valid_http_token(h) {
                    return Err(StickySessionError::InvalidHeaderName(h.clone()));
                }
                CompiledAffinityFallback::HeaderOrClientIp(h.to_ascii_lowercase())
            }
        };
        for p in config.get_excluded_paths() {
            if !is_valid_path(p) {
                return Err(StickySessionError::InvalidPath(p.clone()));
            }
        }
        for p in config.get_excluded_prefixes() {
            if !is_valid_path(p) {
                return Err(StickySessionError::InvalidPath(p.clone()));
            }
        }
        let mut seen_ids: HashSetXxHash3_64<String> =
            HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
        let mut compiled_backends: Vec<CompiledBackend> = Vec::with_capacity(raw_backends.len());
        let first_weight: u16 = raw_backends[0].get_weight();
        let mut uniform_weights: bool = true;
        for b in raw_backends {
            let id: &str = b.get_id();
            if !is_valid_backend_id(id) {
                return Err(StickySessionError::InvalidBackendId(id.to_owned()));
            }
            if !seen_ids.insert(id.to_owned()) {
                return Err(StickySessionError::DuplicateBackendId(id.to_owned()));
            }
            let w: u16 = b.get_weight();
            if w == 0 || w > MAX_BACKEND_WEIGHT {
                return Err(StickySessionError::InvalidBackendWeight(id.to_owned()));
            }
            if w != first_weight {
                uniform_weights = false;
            }
            let mut flags: u8 = 0;
            if b.get_healthy() {
                flags |= BACKEND_FLAG_HEALTHY;
            }
            if b.get_draining() {
                flags |= BACKEND_FLAG_DRAINING;
            }
            compiled_backends.push(CompiledBackend {
                id: id.to_owned().into_boxed_str(),
                id_hash: wyhash64(id.as_bytes()),
                weight: u32::from(w),
                flags: AtomicU8::new(flags),
            });
        }
        let backend_index: Option<HashMapXxHash3_64<String, usize>> =
            if compiled_backends.len() > BACKEND_SMALL_MAX {
                let mut map: HashMapXxHash3_64<String, usize> =
                    HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
                for (idx, b) in compiled_backends.iter().enumerate() {
                    let _: Option<usize> = map.insert(b.id.as_ref().to_owned(), idx);
                }
                Some(map)
            } else {
                None
            };
        let backends: Box<[CompiledBackend]> = compiled_backends.into_boxed_slice();
        let (steady_buckets, steady_has_eligible): SteadyBucketTable =
            build_steady_buckets(&backends, uniform_weights);
        let primary_hmac: HmacSha256Midstate = build_hmac_midstate(config.get_primary_key());
        let secondary_hmac: Option<HmacSha256Midstate> = config
            .get_secondary_key()
            .as_deref()
            .map(build_hmac_midstate);
        let set_cookie_attrs: Box<str> = build_set_cookie_attrs(&config);
        let (
            (excluded_small, excluded_set),
            (excluded_first_mask, min_excluded_len, max_excluded_len),
        ): (CompiledExcludedPaths, ExactExclusionMeta) =
            compile_exact_exclusions(config.get_excluded_paths());
        let (
            excluded_prefixes,
            (excluded_prefix_mask, has_root_excluded_prefix, min_excluded_prefix_len),
        ): (Box<[Box<str>]>, PrefixExclusionMeta) =
            compile_prefix_exclusions(config.get_excluded_prefixes());
        let has_exclusions: bool =
            !excluded_small.is_empty() || excluded_set.is_some() || !excluded_prefixes.is_empty();
        let telemetry: Box<[StickyTelemetryStripe; TELEMETRY_STRIPES]> =
            Box::new(from_fn(|_: usize| StickyTelemetryStripe::default()));
        Ok(Self {
            inner: Arc::new(StickySessionEngineInner {
                enabled: config.get_enabled(),
                monitor_only: config.get_monitor_only(),
                backends,
                backend_index,
                steady_buckets,
                steady_has_eligible,
                pool_state_epoch: AtomicU64::new(0),
                uniform_weights,
                primary_hmac,
                secondary_hmac,
                cookie_name: cookie_name.to_owned().into_boxed_str(),
                set_cookie_attrs,
                ttl_secs: config.get_ttl_secs(),
                renew_window_secs: config.get_renew_window_secs(),
                allow_draining_affinity: config.get_allow_draining_affinity(),
                inject_upstream_header: config.get_inject_upstream_header(),
                upstream_header_lower: upstream_header.to_ascii_lowercase().into_boxed_str(),
                fallback,
                rr_counter: AtomicU64::new(0),
                has_exclusions,
                excluded_small,
                excluded_set,
                excluded_first_mask,
                min_excluded_len,
                max_excluded_len,
                excluded_prefixes,
                excluded_prefix_mask,
                has_root_excluded_prefix,
                min_excluded_prefix_len,
                emit_vary_cookie: config.get_emit_vary_cookie(),
                emit_diagnostic_header: config.get_emit_diagnostic_header(),
                diagnostic_header: diagnostic_header.to_ascii_lowercase().into_boxed_str(),
                telemetry,
            }),
        })
    }

    /// Resolves a backend slot index by identifier using linear scan for small pools and `XxHash3_64` otherwise.
    ///
    /// # Arguments
    ///
    /// - `&str` - Backend identifier.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Backend slot index when present.
    #[inline]
    pub(crate) fn find_backend_index(&self, id: &str) -> Option<usize> {
        let Self { inner } = self;
        if let Some(ref map) = inner.backend_index {
            return map.get(id).copied();
        }
        let id_len: usize = id.len();
        let mut idx: usize = 0;
        while idx < inner.backends.len() {
            let candidate: &str = inner.backends[idx].id.as_ref();
            if candidate.len() == id_len && candidate == id {
                return Some(idx);
            }
            idx += 1;
        }
        None
    }

    /// Updates a backend's live health state atomically (`O(1)` lock-free).
    ///
    /// # Arguments
    ///
    /// - `&str` - Backend identifier.
    /// - `bool` - `true` to mark healthy, `false` to mark unhealthy (triggering automatic failover).
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the backend exists and was updated.
    pub fn set_backend_health(&self, backend_id: &str, healthy: bool) -> bool {
        let Some(idx) = self.find_backend_index(backend_id) else {
            return false;
        };
        let Self { inner } = self;
        let flags: &AtomicU8 = &inner.backends[idx].flags;
        if healthy {
            let _: u8 = flags.fetch_or(BACKEND_FLAG_HEALTHY, Ordering::Release);
        } else {
            let _: u8 = flags.fetch_and(!BACKEND_FLAG_HEALTHY, Ordering::Release);
        }
        let _: u64 = inner.pool_state_epoch.fetch_add(1, Ordering::Release);
        true
    }

    /// Updates a backend's live drain state atomically (`O(1)` lock-free).
    ///
    /// Draining backends stop receiving new consistent-hash assignments while optionally continuing
    /// to serve existing pinned sessions when `allow_draining_affinity` is enabled.
    ///
    /// # Arguments
    ///
    /// - `&str` - Backend identifier.
    /// - `bool` - `true` to start draining, `false` to resume normal traffic.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the backend exists and was updated.
    pub fn set_backend_draining(&self, backend_id: &str, draining: bool) -> bool {
        let Some(idx) = self.find_backend_index(backend_id) else {
            return false;
        };
        let Self { inner } = self;
        let flags: &AtomicU8 = &inner.backends[idx].flags;
        if draining {
            let _: u8 = flags.fetch_or(BACKEND_FLAG_DRAINING, Ordering::Release);
        } else {
            let _: u8 = flags.fetch_and(!BACKEND_FLAG_DRAINING, Ordering::Release);
        }
        let _: u64 = inner.pool_state_epoch.fetch_add(1, Ordering::Release);
        true
    }

    /// Reports the current `(healthy, draining)` flags for `backend_id`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Backend identifier.
    ///
    /// # Returns
    ///
    /// - `Option<(bool, bool)>` - `(healthy, draining)` when found, or `None`.
    pub fn backend_status(&self, backend_id: &str) -> Option<(bool, bool)> {
        let idx: usize = self.find_backend_index(backend_id)?;
        let Self { inner } = self;
        let flags: u8 = inner.backends[idx].flags.load(Ordering::Acquire);
        Some((
            (flags & BACKEND_FLAG_HEALTHY) != 0,
            (flags & BACKEND_FLAG_DRAINING) != 0,
        ))
    }

    /// Reports whether `path` is excluded by exact or segment-bounded prefix rules.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when excluded.
    #[inline]
    pub fn is_path_excluded(&self, path: &str) -> bool {
        let Self { inner } = self;
        if !inner.has_exclusions {
            return false;
        }
        let pb: &[u8] = path.as_bytes();
        let plen: usize = pb.len();
        let b1: u8 = if plen >= 2 { pb[1] } else { 0 };
        if plen >= inner.min_excluded_len
            && plen <= inner.max_excluded_len
            && (plen == 1 || mask256_contains(&inner.excluded_first_mask, b1))
        {
            if let Some(ref set) = inner.excluded_set {
                if set.contains(path) {
                    return true;
                }
            } else {
                for exact in inner.excluded_small.iter() {
                    if exact.len() == plen && exact.as_ref() == path {
                        return true;
                    }
                }
            }
        }
        if !inner.excluded_prefixes.is_empty()
            && plen >= inner.min_excluded_prefix_len
            && (inner.has_root_excluded_prefix || mask256_contains(&inner.excluded_prefix_mask, b1))
        {
            for prefix in inner.excluded_prefixes.iter() {
                if path_matches_prefix(path, prefix.as_ref()) {
                    return true;
                }
            }
        }
        false
    }

    /// Signs a compact sticky cookie value `<backend_id>.<exp_unix_secs>.<sig_b64url>` with the primary HMAC key.
    ///
    /// # Arguments
    ///
    /// - `&str` - Target backend identifier (`[a-zA-Z0-9_-]`, 1..=64 bytes).
    /// - `u64` - Cookie expiration Unix epoch seconds.
    ///
    /// # Returns
    ///
    /// - `Option<String>` - Signed cookie value, or `None` if `backend_id` is invalid.
    pub fn sign_cookie_value(&self, backend_id: &str, exp_unix_secs: u64) -> Option<String> {
        if !is_valid_backend_id(backend_id) {
            return None;
        }
        let Self { inner } = self;
        Some(format_signed_cookie_value(
            backend_id,
            exp_unix_secs,
            &inner.primary_hmac,
        ))
    }

    /// Verifies a raw sticky cookie value `<backend_id>.<exp_unix_secs>.<sig_b64url>` against primary and secondary keys.
    ///
    /// # Arguments
    ///
    /// - `&str` - Raw cookie value extracted from the `Cookie` header.
    /// - `u64` - Current Unix epoch timestamp in seconds.
    ///
    /// # Returns
    ///
    /// - `CookieVerifyOutcome` - Verification outcome including backend index and key rotation status.
    #[inline]
    pub(crate) fn verify_cookie_value(
        &self,
        raw_value: &str,
        now_unix_secs: u64,
    ) -> CookieVerifyOutcome {
        let bytes: &[u8] = raw_value.as_bytes();
        let dot1: usize = match find_byte_simd(bytes, BYTE_DOT) {
            Some(pos) if pos > 0 && pos <= MAX_BACKEND_ID_LEN => pos,
            _ => return CookieVerifyOutcome::Invalid,
        };
        let rest_after_id: &[u8] = &bytes[dot1 + 1..];
        let dot2_rel: usize = match find_byte_simd(rest_after_id, BYTE_DOT) {
            Some(pos) if pos > 0 => pos,
            _ => return CookieVerifyOutcome::Invalid,
        };
        let dot2: usize = dot1 + 1 + dot2_rel;
        let sig_slice: &[u8] = &bytes[dot2 + 1..];
        let Some(provided_digest) = decode_b64url_32(sig_slice) else {
            return CookieVerifyOutcome::Invalid;
        };
        let exp_bytes: &[u8] = &bytes[dot1 + 1..dot2];
        let Some(exp_unix_secs) = parse_u64_strict(exp_bytes) else {
            return CookieVerifyOutcome::Invalid;
        };
        let signed_payload: &[u8] = &bytes[..dot2];
        let Self { inner } = self;
        let primary_expected: Sha256Digest =
            hmac_sha256_with_midstate(&inner.primary_hmac, signed_payload);
        let matched_primary: bool = constant_time_eq_32(&provided_digest, &primary_expected);
        let matched_secondary: bool = if !matched_primary
            && let Some(ref sec_hmac) = inner.secondary_hmac
        {
            let sec_expected: Sha256Digest = hmac_sha256_with_midstate(sec_hmac, signed_payload);
            constant_time_eq_32(&provided_digest, &sec_expected)
        } else {
            false
        };
        if !matched_primary && !matched_secondary {
            return CookieVerifyOutcome::Invalid;
        }
        if exp_unix_secs <= now_unix_secs {
            return CookieVerifyOutcome::Expired;
        }
        let backend_id: &str = &raw_value[..dot1];
        let Some(backend_idx) = self.find_backend_index(backend_id) else {
            return CookieVerifyOutcome::BackendRemoved;
        };
        if matched_primary {
            CookieVerifyOutcome::ValidPrimary {
                backend_idx,
                exp_unix_secs,
            }
        } else {
            CookieVerifyOutcome::ValidSecondary {
                backend_idx,
                exp_unix_secs,
            }
        }
    }

    /// Selects a healthy backend via `O(1)` steady-state bucket lookup or dynamic Weighted Rendezvous failover.
    ///
    /// # Arguments
    ///
    /// - `u64` - Client affinity hash.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Selected backend index, or `None` when all backends are unhealthy.
    #[inline]
    pub(crate) fn select_backend(&self, affinity_hash: u64) -> Option<usize> {
        let Self { inner } = self;
        if inner.pool_state_epoch.load(Ordering::Acquire) == 0 {
            if !inner.steady_has_eligible {
                return None;
            }
            let slot: usize = (affinity_hash as usize) & CONSISTENT_BUCKET_MASK;
            return Some(usize::from(inner.steady_buckets[slot]));
        }
        select_rendezvous_backend(&inner.backends, affinity_hash, inner.uniform_weights, true)
            .or_else(|| {
                select_rendezvous_backend(
                    &inner.backends,
                    affinity_hash,
                    inner.uniform_weights,
                    false,
                )
            })
    }

    /// Computes the fallback client affinity hash from configured header, peer IP, or atomic round-robin counter.
    ///
    /// # Arguments
    ///
    /// - `Option<&str>` - Extracted fallback header value, if configured and present.
    /// - `Option<SocketAddr>` - Client socket address, if available.
    ///
    /// # Returns
    ///
    /// - `u64` - 64-bit affinity hash.
    #[inline]
    pub(crate) fn compute_fallback_hash(
        &self,
        fallback_header: Option<&str>,
        peer_addr: Option<SocketAddr>,
    ) -> u64 {
        let Self { inner } = self;
        match inner.fallback {
            CompiledAffinityFallback::ClientIp => {
                if let Some(addr) = peer_addr {
                    hash_ip_addr(addr.ip())
                } else {
                    let seq: u64 = inner.rr_counter.fetch_add(1, Ordering::Relaxed);
                    splitmix64(seq.wrapping_mul(SPLITMIX_GAMMA))
                }
            }
            CompiledAffinityFallback::Header(_) => {
                if let Some(val) = fallback_header
                    && !val.trim().is_empty()
                {
                    wyhash64(val.trim().as_bytes())
                } else {
                    let seq: u64 = inner.rr_counter.fetch_add(1, Ordering::Relaxed);
                    splitmix64(seq.wrapping_mul(SPLITMIX_GAMMA))
                }
            }
            CompiledAffinityFallback::HeaderOrClientIp(_) => {
                if let Some(val) = fallback_header
                    && !val.trim().is_empty()
                {
                    wyhash64(val.trim().as_bytes())
                } else if let Some(addr) = peer_addr {
                    hash_ip_addr(addr.ip())
                } else {
                    let seq: u64 = inner.rr_counter.fetch_add(1, Ordering::Relaxed);
                    splitmix64(seq.wrapping_mul(SPLITMIX_GAMMA))
                }
            }
            CompiledAffinityFallback::RoundRobin => {
                let seq: u64 = inner.rr_counter.fetch_add(1, Ordering::Relaxed);
                splitmix64(seq.wrapping_mul(SPLITMIX_GAMMA))
            }
        }
    }

    /// Evaluates one incoming request at timestamp `now_unix_secs` without allocating heap strings.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    /// - `Option<SocketAddr>` - Optional peer socket address.
    /// - `u64` - Current Unix epoch seconds.
    ///
    /// # Returns
    ///
    /// - `EvaluatedSticky` - Zero-allocation evaluation summary and response instructions.
    #[inline]
    pub(crate) fn evaluate_at(
        &self,
        req: &Request,
        peer_addr: Option<SocketAddr>,
        now_unix_secs: u64,
    ) -> EvaluatedSticky {
        let Self { inner } = self;
        let stripe: &StickyTelemetryStripe = &inner.telemetry[current_stripe_idx()];
        let _: u64 = stripe.total_requests.fetch_add(1, Ordering::Relaxed);
        if !inner.enabled || self.is_path_excluded(req.get_path()) {
            let _: u64 = stripe.bypassed.fetch_add(1, Ordering::Relaxed);
            return EvaluatedSticky {
                action: StickySessionAction::Bypassed,
                failover_reason: StickyFailoverReason::None,
                backend_idx: None,
                expires_at_unix_secs: 0,
                cookie_issued: false,
                key_rotated: false,
                monitor_only: inner.monitor_only,
                plan: PendingStickyResponsePlan {
                    bypassed: true,
                    emit_cookie: false,
                    backend_idx: 0,
                    exp_unix_secs: 0,
                    action: StickySessionAction::Bypassed,
                },
            };
        }
        let fb_header_name: Option<&str> = match inner.fallback {
            CompiledAffinityFallback::Header(ref name) => Some(name.as_str()),
            CompiledAffinityFallback::HeaderOrClientIp(ref name) => Some(name.as_str()),
            CompiledAffinityFallback::ClientIp | CompiledAffinityFallback::RoundRobin => None,
        };
        let scanned: ScannedStickyHeaders<'_> =
            scan_sticky_headers(req, inner.cookie_name.as_bytes(), fb_header_name);
        let mut failover_reason: StickyFailoverReason = StickyFailoverReason::None;
        if let Some(raw_cookie) = scanned.cookie_value {
            match self.verify_cookie_value(raw_cookie, now_unix_secs) {
                CookieVerifyOutcome::ValidPrimary {
                    backend_idx,
                    exp_unix_secs,
                } => {
                    let flags: u8 = inner.backends[backend_idx].flags.load(Ordering::Acquire);
                    let healthy: bool = (flags & BACKEND_FLAG_HEALTHY) != 0;
                    let draining: bool = (flags & BACKEND_FLAG_DRAINING) != 0;
                    if healthy && (!draining || inner.allow_draining_affinity) {
                        let _: u64 = stripe.pinned_hits.fetch_add(1, Ordering::Relaxed);
                        let remaining: u64 = exp_unix_secs.saturating_sub(now_unix_secs);
                        let should_renew: bool =
                            inner.renew_window_secs > 0 && remaining <= inner.renew_window_secs;
                        let (action, final_exp, emit_cookie): (StickySessionAction, u64, bool) =
                            if should_renew {
                                let _: u64 = stripe.renewals.fetch_add(1, Ordering::Relaxed);
                                (
                                    StickySessionAction::Renewed,
                                    now_unix_secs.saturating_add(inner.ttl_secs),
                                    !inner.monitor_only,
                                )
                            } else {
                                (StickySessionAction::Pinned, exp_unix_secs, false)
                            };
                        if inner.monitor_only {
                            let _: u64 =
                                stripe.monitor_observations.fetch_add(1, Ordering::Relaxed);
                        }
                        let idx_u16: u16 = backend_idx as u16;
                        return EvaluatedSticky {
                            action,
                            failover_reason: StickyFailoverReason::None,
                            backend_idx: Some(idx_u16),
                            expires_at_unix_secs: final_exp,
                            cookie_issued: emit_cookie,
                            key_rotated: false,
                            monitor_only: inner.monitor_only,
                            plan: PendingStickyResponsePlan {
                                bypassed: false,
                                emit_cookie,
                                backend_idx: idx_u16,
                                exp_unix_secs: final_exp,
                                action,
                            },
                        };
                    }
                    failover_reason = if !healthy {
                        StickyFailoverReason::BackendUnhealthy
                    } else {
                        StickyFailoverReason::BackendDraining
                    };
                }
                CookieVerifyOutcome::ValidSecondary {
                    backend_idx,
                    exp_unix_secs: _,
                } => {
                    let flags: u8 = inner.backends[backend_idx].flags.load(Ordering::Acquire);
                    let healthy: bool = (flags & BACKEND_FLAG_HEALTHY) != 0;
                    let draining: bool = (flags & BACKEND_FLAG_DRAINING) != 0;
                    if healthy && (!draining || inner.allow_draining_affinity) {
                        let _: u64 = stripe.pinned_hits.fetch_add(1, Ordering::Relaxed);
                        let _: u64 = stripe.key_rotations.fetch_add(1, Ordering::Relaxed);
                        if inner.monitor_only {
                            let _: u64 =
                                stripe.monitor_observations.fetch_add(1, Ordering::Relaxed);
                        }
                        let new_exp: u64 = now_unix_secs.saturating_add(inner.ttl_secs);
                        let emit_cookie: bool = !inner.monitor_only;
                        let idx_u16: u16 = backend_idx as u16;
                        return EvaluatedSticky {
                            action: StickySessionAction::Rotated,
                            failover_reason: StickyFailoverReason::None,
                            backend_idx: Some(idx_u16),
                            expires_at_unix_secs: new_exp,
                            cookie_issued: emit_cookie,
                            key_rotated: true,
                            monitor_only: inner.monitor_only,
                            plan: PendingStickyResponsePlan {
                                bypassed: false,
                                emit_cookie,
                                backend_idx: idx_u16,
                                exp_unix_secs: new_exp,
                                action: StickySessionAction::Rotated,
                            },
                        };
                    }
                    failover_reason = if !healthy {
                        StickyFailoverReason::BackendUnhealthy
                    } else {
                        StickyFailoverReason::BackendDraining
                    };
                }
                CookieVerifyOutcome::Invalid => {
                    let _: u64 = stripe.invalid_cookies.fetch_add(1, Ordering::Relaxed);
                    failover_reason = StickyFailoverReason::InvalidCookie;
                }
                CookieVerifyOutcome::Expired => {
                    let _: u64 = stripe.expired_cookies.fetch_add(1, Ordering::Relaxed);
                    failover_reason = StickyFailoverReason::ExpiredCookie;
                }
                CookieVerifyOutcome::BackendRemoved => {
                    failover_reason = StickyFailoverReason::BackendRemoved;
                }
            }
        }
        let affinity_hash: u64 = self.compute_fallback_hash(scanned.fallback_header, peer_addr);
        let Some(selected_idx) = self.select_backend(affinity_hash) else {
            let _: u64 = stripe.no_healthy_backend.fetch_add(1, Ordering::Relaxed);
            if inner.monitor_only {
                let _: u64 = stripe.monitor_observations.fetch_add(1, Ordering::Relaxed);
            }
            return EvaluatedSticky {
                action: StickySessionAction::NoHealthyBackend,
                failover_reason: StickyFailoverReason::PoolExhausted,
                backend_idx: None,
                expires_at_unix_secs: 0,
                cookie_issued: false,
                key_rotated: false,
                monitor_only: inner.monitor_only,
                plan: PendingStickyResponsePlan {
                    bypassed: false,
                    emit_cookie: false,
                    backend_idx: 0,
                    exp_unix_secs: 0,
                    action: StickySessionAction::NoHealthyBackend,
                },
            };
        };
        let is_failover: bool = failover_reason != StickyFailoverReason::None;
        let action: StickySessionAction = if is_failover {
            let _: u64 = stripe.failovers.fetch_add(1, Ordering::Relaxed);
            StickySessionAction::Failover
        } else {
            let _: u64 = stripe.new_assignments.fetch_add(1, Ordering::Relaxed);
            StickySessionAction::Assigned
        };
        if inner.monitor_only {
            let _: u64 = stripe.monitor_observations.fetch_add(1, Ordering::Relaxed);
        }
        let new_exp: u64 = now_unix_secs.saturating_add(inner.ttl_secs);
        let emit_cookie: bool = !inner.monitor_only;
        let idx_u16: u16 = selected_idx as u16;
        EvaluatedSticky {
            action,
            failover_reason,
            backend_idx: Some(idx_u16),
            expires_at_unix_secs: new_exp,
            cookie_issued: emit_cookie,
            key_rotated: false,
            monitor_only: inner.monitor_only,
            plan: PendingStickyResponsePlan {
                bypassed: false,
                emit_cookie,
                backend_idx: idx_u16,
                exp_unix_secs: new_exp,
                action,
            },
        }
    }

    /// Evaluates one standalone [`Request`] at the current wall-clock time without mutating any [`Context`].
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    /// - `Option<SocketAddr>` - Optional peer socket address.
    ///
    /// # Returns
    ///
    /// - `StickySessionSummary` - Affinity evaluation summary.
    pub fn evaluate(&self, req: &Request, peer_addr: Option<SocketAddr>) -> StickySessionSummary {
        let Self { inner } = self;
        let eval: EvaluatedSticky = self.evaluate_at(req, peer_addr, current_unix_secs());
        let backend_id: String = eval.backend_idx.map_or_else(String::new, |idx: u16| {
            inner.backends[usize::from(idx)].id.as_ref().to_owned()
        });
        StickySessionSummary {
            action: eval.action,
            failover_reason: eval.failover_reason,
            backend_id,
            expires_at_unix_secs: eval.expires_at_unix_secs,
            cookie_issued: eval.cookie_issued,
            key_rotated: eval.key_rotated,
            monitor_only: eval.monitor_only,
        }
    }

    /// Runs the request phase on `ctx` with an explicit peer address and Unix timestamp `now_unix_secs`.
    ///
    /// # Arguments
    ///
    /// - `Option<SocketAddr>` - Optional peer socket address for `ClientIp` affinity fallback.
    /// - `&mut Context` - Active request context.
    /// - `u64` - Current Unix epoch timestamp in seconds.
    #[inline]
    pub fn apply_request_with_peer_at(
        &self,
        peer_addr: Option<SocketAddr>,
        ctx: &mut Context,
        now_unix_secs: u64,
    ) {
        let Self { inner } = self;
        let eval: EvaluatedSticky = self.evaluate_at(ctx.get_request(), peer_addr, now_unix_secs);
        let backend_id: &str = eval
            .backend_idx
            .map_or("", |idx: u16| inner.backends[usize::from(idx)].id.as_ref());
        if !eval.plan.bypassed
            && !inner.monitor_only
            && inner.inject_upstream_header
            && !backend_id.is_empty()
        {
            set_request_header_value(
                ctx.get_mut_request(),
                inner.upstream_header_lower.as_ref(),
                backend_id,
            );
        }
        stash_evaluated_in_place(ctx, eval, backend_id);
    }

    /// Runs the request phase on `ctx` using the peer address from `stream` and current wall-clock time.
    ///
    /// # Arguments
    ///
    /// - `&Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    #[inline]
    pub fn apply_request(&self, stream: &Stream, ctx: &mut Context) {
        self.apply_request_with_peer_at(stream.get_peer_addr().ok(), ctx, current_unix_secs());
    }

    /// Runs the response phase on `ctx`, emitting signed `Set-Cookie`, merging `Vary: Cookie`, and stamping optional diagnostics.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    #[inline]
    pub fn apply_response(&self, ctx: &mut Context) {
        let Self { inner } = self;
        if !inner.enabled {
            return;
        }
        let Some(plan) = load_response_plan(ctx) else {
            return;
        };
        let stripe: &StickyTelemetryStripe = &inner.telemetry[current_stripe_idx()];
        if plan.bypassed {
            if inner.emit_diagnostic_header {
                ctx.get_mut_response()
                    .set_header(inner.diagnostic_header.as_ref(), action_label(plan.action));
            }
            return;
        }
        if plan.emit_cookie {
            let backend_id: &str = inner.backends[usize::from(plan.backend_idx)].id.as_ref();
            let set_cookie_val: String = format_set_cookie_header(
                inner.cookie_name.as_ref(),
                backend_id,
                plan.exp_unix_secs,
                &inner.primary_hmac,
                inner.set_cookie_attrs.as_ref(),
            );
            ctx.get_mut_response()
                .set_header(SET_COOKIE, set_cookie_val);
            let _: u64 = stripe.cookies_issued.fetch_add(1, Ordering::Relaxed);
        }
        if inner.emit_vary_cookie
            && !inner.monitor_only
            && merge_vary_cookie(ctx.get_mut_response())
        {
            let _: u64 = stripe.vary_headers_merged.fetch_add(1, Ordering::Relaxed);
        }
        if inner.emit_diagnostic_header {
            ctx.get_mut_response()
                .set_header(inner.diagnostic_header.as_ref(), action_label(plan.action));
        }
    }

    /// Aggregates all 32 lock-free telemetry stripes into a point-in-time [`StickySessionStats`] snapshot.
    ///
    /// # Returns
    ///
    /// - `StickySessionStats` - Aggregated telemetry counters.
    pub fn stats(&self) -> StickySessionStats {
        let Self { inner } = self;
        let mut out: StickySessionStats = StickySessionStats::default();
        for stripe in inner.telemetry.iter() {
            out.total_requests = out
                .total_requests
                .wrapping_add(stripe.total_requests.load(Ordering::Relaxed));
            out.bypassed = out
                .bypassed
                .wrapping_add(stripe.bypassed.load(Ordering::Relaxed));
            out.pinned_hits = out
                .pinned_hits
                .wrapping_add(stripe.pinned_hits.load(Ordering::Relaxed));
            out.new_assignments = out
                .new_assignments
                .wrapping_add(stripe.new_assignments.load(Ordering::Relaxed));
            out.failovers = out
                .failovers
                .wrapping_add(stripe.failovers.load(Ordering::Relaxed));
            out.renewals = out
                .renewals
                .wrapping_add(stripe.renewals.load(Ordering::Relaxed));
            out.key_rotations = out
                .key_rotations
                .wrapping_add(stripe.key_rotations.load(Ordering::Relaxed));
            out.invalid_cookies = out
                .invalid_cookies
                .wrapping_add(stripe.invalid_cookies.load(Ordering::Relaxed));
            out.expired_cookies = out
                .expired_cookies
                .wrapping_add(stripe.expired_cookies.load(Ordering::Relaxed));
            out.no_healthy_backend = out
                .no_healthy_backend
                .wrapping_add(stripe.no_healthy_backend.load(Ordering::Relaxed));
            out.cookies_issued = out
                .cookies_issued
                .wrapping_add(stripe.cookies_issued.load(Ordering::Relaxed));
            out.vary_headers_merged = out
                .vary_headers_merged
                .wrapping_add(stripe.vary_headers_merged.load(Ordering::Relaxed));
            out.monitor_observations = out
                .monitor_observations
                .wrapping_add(stripe.monitor_observations.load(Ordering::Relaxed));
        }
        out
    }

    /// Resets all 32 telemetry stripes to zero.
    pub fn reset_stats(&self) {
        let Self { inner } = self;
        for stripe in inner.telemetry.iter() {
            stripe.total_requests.store(0, Ordering::Relaxed);
            stripe.bypassed.store(0, Ordering::Relaxed);
            stripe.pinned_hits.store(0, Ordering::Relaxed);
            stripe.new_assignments.store(0, Ordering::Relaxed);
            stripe.failovers.store(0, Ordering::Relaxed);
            stripe.renewals.store(0, Ordering::Relaxed);
            stripe.key_rotations.store(0, Ordering::Relaxed);
            stripe.invalid_cookies.store(0, Ordering::Relaxed);
            stripe.expired_cookies.store(0, Ordering::Relaxed);
            stripe.no_healthy_backend.store(0, Ordering::Relaxed);
            stripe.cookies_issued.store(0, Ordering::Relaxed);
            stripe.vary_headers_merged.store(0, Ordering::Relaxed);
            stripe.monitor_observations.store(0, Ordering::Relaxed);
        }
    }
}

/// Process-wide lifecycle, context access, and telemetry APIs for [`StickySessionPlugin`].
impl StickySessionPlugin {
    /// Compiles and installs `config` into the process-wide singleton once.
    ///
    /// # Arguments
    ///
    /// - `StickySessionConfig` - Sticky-session configuration.
    ///
    /// # Returns
    ///
    /// - `Result<StickySessionEngine, StickySessionError>` - Installed engine handle or error.
    pub fn init(config: StickySessionConfig) -> Result<StickySessionEngine, StickySessionError> {
        let engine: StickySessionEngine = StickySessionEngine::compile(config)?;
        GLOBAL_STICKY_SESSION_ENGINE
            .set(engine.clone())
            .map_err(|_: StickySessionEngine| StickySessionError::AlreadyInitialized)?;
        Ok(engine)
    }

    /// Returns the initialized global [`StickySessionEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<&'static StickySessionEngine>` - Global engine reference or `None`.
    #[inline(always)]
    pub fn get() -> Option<&'static StickySessionEngine> {
        GLOBAL_STICKY_SESSION_ENGINE.get()
    }

    /// Reads the [`StickySessionSummary`] stashed in `ctx`, if present.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Option<StickySessionSummary>` - Cloned summary if present.
    #[inline]
    pub fn summary(ctx: &Context) -> Option<StickySessionSummary> {
        find_summary_ref(ctx).cloned()
    }

    /// Returns the aggregated [`StickySessionStats`] of the global engine, if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<StickySessionStats>` - Telemetry snapshot or `None`.
    pub fn stats() -> Option<StickySessionStats> {
        Self::get().map(StickySessionEngine::stats)
    }
}

/// Implements [`ServerHook`] for [`StickySessionRequestHook`] with zero-future `try_handle_sync`.
impl ServerHook for StickySessionRequestHook {
    /// Constructs a per-request [`StickySessionRequestHook`].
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

    /// Synchronously evaluates sticky cookies, selects consistent-hash backends, and injects upstream affinity headers without async futures.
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
    fn try_handle_sync(stream: &mut Stream, ctx: &mut Context) -> Option<Status> {
        if let Some(engine) = StickySessionPlugin::get() {
            engine.apply_request(stream, ctx);
        }
        Some(Status::Continue)
    }

    /// Async fallback delegating directly to the synchronous request phase.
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
        if let Some(engine) = StickySessionPlugin::get() {
            engine.apply_request(stream, ctx);
        }
        Status::Continue
    }
}

/// Implements [`ServerHook`] for [`StickySessionResponseHook`] with zero-future `try_handle_sync`.
impl ServerHook for StickySessionResponseHook {
    /// Constructs a per-response [`StickySessionResponseHook`].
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

    /// Synchronously emits signed `Set-Cookie`, merges `Vary: Cookie`, and stamps optional diagnostic headers without async futures.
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
        if let Some(engine) = StickySessionPlugin::get() {
            engine.apply_response(ctx);
        }
        Some(Status::Continue)
    }

    /// Async fallback delegating directly to the synchronous response phase.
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
    async fn handle(self, _: &mut Stream, ctx: &mut Context) -> Status {
        if let Some(engine) = StickySessionPlugin::get() {
            engine.apply_response(ctx);
        }
        Status::Continue
    }
}
