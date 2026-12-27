use super::*;

/// Formats [`JwksVerifierError`] into a human-readable error message.
impl Display for JwksVerifierError {
    /// Writes a human-readable description of `self` to `f`.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Target output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlreadyInitialized => f.write_str("jwks verifier plugin already initialized"),
            Self::EmptyAlgorithmAllowlist => {
                f.write_str("allowed_algorithms_mask must enable at least one algorithm")
            }
            Self::InvalidMaxTokenBytes => f.write_str("max_token_bytes must be greater than zero"),
            Self::InvalidHeaderOrRealm(val) => write!(f, "invalid header, cookie, or realm: {val}"),
            Self::InvalidBypassPath(val) => write!(f, "invalid bypass path or prefix: {val}"),
            Self::InvalidJwksJson(msg) => write!(f, "invalid jwks json: {msg}"),
            Self::InvalidJwkMaterial(msg) => write!(f, "invalid jwk key material: {msg}"),
        }
    }
}

/// Marks [`JwksVerifierError`] as a standard error type.
impl Error for JwksVerifierError {}

/// Inherent parsing and bitmask helpers for [`JwksAlgorithm`].
impl JwksAlgorithm {
    /// Parses a standard JWS `alg` header string (`HS256`, `RS256`, `PS256`, `ES256`, `EdDSA`).
    ///
    /// # Arguments
    ///
    /// - `&str` - Raw JWS `alg` claim value.
    ///
    /// # Returns
    ///
    /// - `Option<Self>` - Parsed algorithm variant, or `None` if unsupported.
    #[inline]
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            ALG_STR_HS256 => Some(Self::Hs256),
            ALG_STR_RS256 => Some(Self::Rs256),
            ALG_STR_PS256 => Some(Self::Ps256),
            ALG_STR_ES256 => Some(Self::Es256),
            ALG_STR_EDDSA => Some(Self::EdDsa),
            _ => None,
        }
    }

    /// Returns the canonical JWS `alg` string for `self`.
    ///
    /// # Returns
    ///
    /// - `&'static str` - Canonical JWS algorithm identifier.
    #[inline(always)]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hs256 => ALG_STR_HS256,
            Self::Rs256 => ALG_STR_RS256,
            Self::Ps256 => ALG_STR_PS256,
            Self::Es256 => ALG_STR_ES256,
            Self::EdDsa => ALG_STR_EDDSA,
        }
    }

    /// Returns the single-bit allowlist flag (`ALG_BIT_*`) corresponding to `self`.
    ///
    /// # Returns
    ///
    /// - `u8` - Bitmask flag.
    #[inline(always)]
    #[must_use]
    pub const fn bit(self) -> u8 {
        match self {
            Self::Hs256 => ALG_BIT_HS256,
            Self::Rs256 => ALG_BIT_RS256,
            Self::Ps256 => ALG_BIT_PS256,
            Self::Es256 => ALG_BIT_ES256,
            Self::EdDsa => ALG_BIT_EDDSA,
        }
    }
}

/// Inherent diagnostic helpers for [`JwksVerifyOutcome`].
impl JwksVerifyOutcome {
    /// Returns the canonical `X-JWKS-Status` header value for `self`.
    ///
    /// # Returns
    ///
    /// - `&'static str` - Canonical diagnostic status label.
    #[inline(always)]
    #[must_use]
    pub const fn diagnostic_label(self) -> &'static str {
        match self {
            Self::Bypassed => DIAG_STATUS_BYPASSED,
            Self::Verified => DIAG_STATUS_VERIFIED,
            Self::VerifiedCached => DIAG_STATUS_CACHED,
            Self::VerifiedGraceKey => DIAG_STATUS_GRACE,
            Self::Rejected => DIAG_STATUS_REJECTED,
            Self::MonitorOnlyRejected => DIAG_STATUS_MONITOR_REJECTED,
        }
    }
}

/// Inherent HTTP status mapping helpers for [`JwksRejectReason`].
impl JwksRejectReason {
    /// Returns the RFC 6750 HTTP status code (`401` or `403`) associated with `self`.
    ///
    /// # Returns
    ///
    /// - `u16` - HTTP status code (`401` or `403`).
    #[inline(always)]
    #[must_use]
    pub const fn http_status_code(self) -> u16 {
        match self {
            Self::MissingScope | Self::MissingRequiredClaim => 403,
            _ => 401,
        }
    }

    /// Classifies `self` into one of the three prebuilt frozen rejection wire buckets.
    ///
    /// # Returns
    ///
    /// - `WireRejectBucket` - Frozen wire frame selector.
    #[inline(always)]
    pub(crate) const fn wire_bucket(self) -> WireRejectBucket {
        match self {
            Self::MissingToken => WireRejectBucket::UnauthorizedMissing,
            Self::MissingScope | Self::MissingRequiredClaim => WireRejectBucket::ForbiddenScope,
            _ => WireRejectBucket::UnauthorizedInvalid,
        }
    }

    /// Reports whether `self` represents an `alg: none` or key-confusion security guard hit.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` for [`Self::AlgNoneForbidden`] or [`Self::AlgorithmConfusion`].
    #[inline(always)]
    pub(crate) const fn is_alg_confusion(self) -> bool {
        matches!(self, Self::AlgNoneForbidden | Self::AlgorithmConfusion)
    }
}

/// Default configuration for [`JwksVerifierConfig`] (equivalent to [`JwksVerifierPreset::Oauth2Oidc`]).
impl Default for JwksVerifierConfig {
    /// Returns the default OAuth 2.0 / OIDC JWKS verification configuration.
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self::from_preset(JwksVerifierPreset::Oauth2Oidc)
    }
}

/// Declarative presets and fluent builders for [`JwksVerifierConfig`].
impl JwksVerifierConfig {
    /// Builds a curated enterprise configuration from `preset`.
    ///
    /// # Arguments
    ///
    /// - `JwksVerifierPreset` - Production preset selector.
    ///
    /// # Returns
    ///
    /// - `Self` - Pre-configured [`JwksVerifierConfig`].
    #[must_use]
    pub fn from_preset(preset: JwksVerifierPreset) -> Self {
        match preset {
            JwksVerifierPreset::StrictApi => Self {
                enabled: true,
                allowed_algorithms_mask: (ALG_BIT_RS256 | ALG_BIT_ES256) | ALG_BIT_EDDSA,
                allowed_issuers: Vec::new(),
                allowed_audiences: Vec::new(),
                required_scopes: Vec::new(),
                required_claims: Vec::new(),
                require_exp: true,
                require_subject: true,
                require_kid: true,
                clock_skew_secs: 30,
                max_token_age_secs: 0,
                rotation_grace_secs: 120,
                max_token_bytes: DEFAULT_MAX_TOKEN_BYTES,
                token_cache_ttl_secs: DEFAULT_TOKEN_CACHE_TTL_SECS,
                token_cache_max_entries: DEFAULT_TOKEN_CACHE_MAX_ENTRIES,
                extract_bearer_header: true,
                custom_token_header: None,
                token_cookie_name: None,
                bypass_paths: Vec::new(),
                bypass_prefixes: Vec::new(),
                bypass_methods_mask: METHOD_BIT_OPTIONS,
                emit_www_authenticate: true,
                www_authenticate_realm: DEFAULT_WWW_AUTH_REALM.to_owned(),
                emit_diagnostic_headers: false,
                monitor_only: false,
                initial_jwks_json: None,
            },
            JwksVerifierPreset::Oauth2Oidc => Self {
                enabled: true,
                allowed_algorithms_mask: ALG_MASK_ASYMMETRIC,
                allowed_issuers: Vec::new(),
                allowed_audiences: Vec::new(),
                required_scopes: Vec::new(),
                required_claims: Vec::new(),
                require_exp: true,
                require_subject: false,
                require_kid: true,
                clock_skew_secs: DEFAULT_CLOCK_SKEW_SECS,
                max_token_age_secs: 0,
                rotation_grace_secs: DEFAULT_ROTATION_GRACE_SECS,
                max_token_bytes: DEFAULT_MAX_TOKEN_BYTES,
                token_cache_ttl_secs: DEFAULT_TOKEN_CACHE_TTL_SECS,
                token_cache_max_entries: DEFAULT_TOKEN_CACHE_MAX_ENTRIES,
                extract_bearer_header: true,
                custom_token_header: None,
                token_cookie_name: None,
                bypass_paths: Vec::new(),
                bypass_prefixes: Vec::new(),
                bypass_methods_mask: METHOD_BIT_OPTIONS,
                emit_www_authenticate: true,
                www_authenticate_realm: DEFAULT_WWW_AUTH_REALM.to_owned(),
                emit_diagnostic_headers: false,
                monitor_only: false,
                initial_jwks_json: None,
            },
            JwksVerifierPreset::ServiceMesh => Self {
                enabled: true,
                allowed_algorithms_mask: (ALG_BIT_EDDSA | ALG_BIT_ES256) | ALG_BIT_HS256,
                allowed_issuers: Vec::new(),
                allowed_audiences: Vec::new(),
                required_scopes: Vec::new(),
                required_claims: Vec::new(),
                require_exp: true,
                require_subject: true,
                require_kid: true,
                clock_skew_secs: 15,
                max_token_age_secs: 3600,
                rotation_grace_secs: 60,
                max_token_bytes: DEFAULT_MAX_TOKEN_BYTES,
                token_cache_ttl_secs: 15,
                token_cache_max_entries: DEFAULT_TOKEN_CACHE_MAX_ENTRIES,
                extract_bearer_header: true,
                custom_token_header: Some(DEFAULT_SERVICE_MESH_HEADER.to_owned()),
                token_cookie_name: None,
                bypass_paths: Vec::new(),
                bypass_prefixes: Vec::new(),
                bypass_methods_mask: 0,
                emit_www_authenticate: true,
                www_authenticate_realm: DEFAULT_WWW_AUTH_REALM.to_owned(),
                emit_diagnostic_headers: true,
                monitor_only: false,
                initial_jwks_json: None,
            },
            JwksVerifierPreset::MultiTenant => Self {
                enabled: true,
                allowed_algorithms_mask: (ALG_BIT_RS256 | ALG_BIT_ES256) | ALG_BIT_EDDSA,
                allowed_issuers: Vec::new(),
                allowed_audiences: Vec::new(),
                required_scopes: Vec::new(),
                required_claims: Vec::new(),
                require_exp: true,
                require_subject: true,
                require_kid: true,
                clock_skew_secs: DEFAULT_CLOCK_SKEW_SECS,
                max_token_age_secs: 0,
                rotation_grace_secs: 600,
                max_token_bytes: DEFAULT_MAX_TOKEN_BYTES,
                token_cache_ttl_secs: DEFAULT_TOKEN_CACHE_TTL_SECS,
                token_cache_max_entries: DEFAULT_TOKEN_CACHE_MAX_ENTRIES,
                extract_bearer_header: true,
                custom_token_header: None,
                token_cookie_name: None,
                bypass_paths: Vec::new(),
                bypass_prefixes: Vec::new(),
                bypass_methods_mask: METHOD_BIT_OPTIONS,
                emit_www_authenticate: true,
                www_authenticate_realm: DEFAULT_WWW_AUTH_REALM.to_owned(),
                emit_diagnostic_headers: true,
                monitor_only: false,
                initial_jwks_json: None,
            },
            JwksVerifierPreset::MonitorAudit => Self {
                enabled: true,
                allowed_algorithms_mask: ALG_MASK_ALL,
                allowed_issuers: Vec::new(),
                allowed_audiences: Vec::new(),
                required_scopes: Vec::new(),
                required_claims: Vec::new(),
                require_exp: true,
                require_subject: false,
                require_kid: false,
                clock_skew_secs: DEFAULT_CLOCK_SKEW_SECS,
                max_token_age_secs: 0,
                rotation_grace_secs: DEFAULT_ROTATION_GRACE_SECS,
                max_token_bytes: DEFAULT_MAX_TOKEN_BYTES,
                token_cache_ttl_secs: DEFAULT_TOKEN_CACHE_TTL_SECS,
                token_cache_max_entries: DEFAULT_TOKEN_CACHE_MAX_ENTRIES,
                extract_bearer_header: true,
                custom_token_header: None,
                token_cookie_name: None,
                bypass_paths: Vec::new(),
                bypass_prefixes: Vec::new(),
                bypass_methods_mask: METHOD_BIT_OPTIONS,
                emit_www_authenticate: true,
                www_authenticate_realm: DEFAULT_WWW_AUTH_REALM.to_owned(),
                emit_diagnostic_headers: true,
                monitor_only: true,
                initial_jwks_json: None,
            },
        }
    }

    /// Sets the global enable toggle.
    ///
    /// # Arguments
    ///
    /// - `bool` - Enable state.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_enabled(mut self, enabled: bool) -> Self {
        let _: &mut Self = self.set_enabled(enabled);
        self
    }

    /// Sets the allowed JWS algorithm bitmask.
    ///
    /// # Arguments
    ///
    /// - `u8` - Bitmask of `ALG_BIT_*` flags.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_allowed_algorithms_mask(mut self, mask: u8) -> Self {
        let _: &mut Self = self.set_allowed_algorithms_mask(mask);
        self
    }

    /// Adds an allowed `iss` issuer string.
    ///
    /// # Arguments
    ///
    /// - `S` - Allowed issuer identifier.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_allowed_issuer<S>(mut self, issuer: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_allowed_issuers().push(issuer.into());
        self
    }

    /// Adds an allowed `aud` audience string.
    ///
    /// # Arguments
    ///
    /// - `S` - Allowed audience identifier.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_allowed_audience<S>(mut self, audience: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_allowed_audiences().push(audience.into());
        self
    }

    /// Adds a required OAuth2/OIDC scope.
    ///
    /// # Arguments
    ///
    /// - `S` - Required scope token.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_required_scope<S>(mut self, scope: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_required_scopes().push(scope.into());
        self
    }

    /// Adds a required exact custom claim `(name, expected_value)`.
    ///
    /// # Arguments
    ///
    /// - `K` - Claim name.
    /// - `V` - Expected canonical string value.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_required_claim<K, V>(mut self, name: K, value: V) -> Self
    where
        K: Into<String>,
        V: Into<String>,
    {
        self.get_mut_required_claims()
            .push((name.into(), value.into()));
        self
    }

    /// Sets whether the `exp` claim is required.
    ///
    /// # Arguments
    ///
    /// - `bool` - Require `exp` claim.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_require_exp(mut self, require_exp: bool) -> Self {
        let _: &mut Self = self.set_require_exp(require_exp);
        self
    }

    /// Sets whether a non-empty `sub` claim is required.
    ///
    /// # Arguments
    ///
    /// - `bool` - Require `sub` claim.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_require_subject(mut self, require_subject: bool) -> Self {
        let _: &mut Self = self.set_require_subject(require_subject);
        self
    }

    /// Sets whether a non-empty `kid` header parameter is required.
    ///
    /// # Arguments
    ///
    /// - `bool` - Require `kid` header.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_require_kid(mut self, require_kid: bool) -> Self {
        let _: &mut Self = self.set_require_kid(require_kid);
        self
    }

    /// Sets the clock skew tolerance in seconds.
    ///
    /// # Arguments
    ///
    /// - `u64` - Clock skew tolerance in seconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_clock_skew_secs(mut self, secs: u64) -> Self {
        let _: &mut Self = self.set_clock_skew_secs(secs);
        self
    }

    /// Sets the maximum token age in seconds relative to `iat` (`0` disables max-age enforcement).
    ///
    /// # Arguments
    ///
    /// - `u64` - Maximum token age in seconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_max_token_age_secs(mut self, secs: u64) -> Self {
        let _: &mut Self = self.set_max_token_age_secs(secs);
        self
    }

    /// Sets the retired-key rotation grace window in seconds.
    ///
    /// # Arguments
    ///
    /// - `u64` - Grace window duration in seconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_rotation_grace_secs(mut self, secs: u64) -> Self {
        let _: &mut Self = self.set_rotation_grace_secs(secs);
        self
    }

    /// Sets the maximum accepted raw JWT byte length.
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum raw token bytes (`>= 1`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_max_token_bytes(mut self, bytes: usize) -> Self {
        let _: &mut Self = self.set_max_token_bytes(bytes);
        self
    }

    /// Sets the verified-token cache TTL in seconds (`0` disables token caching).
    ///
    /// # Arguments
    ///
    /// - `u64` - Cache TTL in seconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_token_cache_ttl_secs(mut self, secs: u64) -> Self {
        let _: &mut Self = self.set_token_cache_ttl_secs(secs);
        self
    }

    /// Sets the maximum total cached verified-token entries across all 64 shards.
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum cached token count.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_token_cache_max_entries(mut self, max_entries: usize) -> Self {
        let _: &mut Self = self.set_token_cache_max_entries(max_entries);
        self
    }

    /// Enables or disables `Authorization: Bearer` token extraction.
    ///
    /// # Arguments
    ///
    /// - `bool` - Enable Bearer extraction.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_extract_bearer_header(mut self, enabled: bool) -> Self {
        let _: &mut Self = self.set_extract_bearer_header(enabled);
        self
    }

    /// Configures a custom request header name for raw JWT extraction.
    ///
    /// # Arguments
    ///
    /// - `S` - Custom HTTP header name.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_custom_token_header<S>(mut self, header: S) -> Self
    where
        S: Into<String>,
    {
        let _: &mut Self = self.set_custom_token_header(Some(header.into()));
        self
    }

    /// Configures a cookie name checked inside `Cookie` headers for JWT extraction.
    ///
    /// # Arguments
    ///
    /// - `S` - Cookie name.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_token_cookie_name<S>(mut self, cookie: S) -> Self
    where
        S: Into<String>,
    {
        let _: &mut Self = self.set_token_cookie_name(Some(cookie.into()));
        self
    }

    /// Adds an exact normalized request path bypassed from JWT verification.
    ///
    /// # Arguments
    ///
    /// - `S` - Exact bypass path starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_bypass_path<S>(mut self, path: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_bypass_paths().push(path.into());
        self
    }

    /// Adds a segment-bounded path prefix bypassed from JWT verification.
    ///
    /// # Arguments
    ///
    /// - `S` - Bypass prefix starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_bypass_prefix<S>(mut self, prefix: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_bypass_prefixes().push(prefix.into());
        self
    }

    /// Sets the HTTP method bypass bitmask (`METHOD_BIT_*`).
    ///
    /// # Arguments
    ///
    /// - `u16` - Method bypass bitmask.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_bypass_methods_mask(mut self, mask: u16) -> Self {
        let _: &mut Self = self.set_bypass_methods_mask(mask);
        self
    }

    /// Enables or disables `WWW-Authenticate` header emission on `401`/`403` rejections.
    ///
    /// # Arguments
    ///
    /// - `bool` - Enable `WWW-Authenticate`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_emit_www_authenticate(mut self, emit: bool) -> Self {
        let _: &mut Self = self.set_emit_www_authenticate(emit);
        self
    }

    /// Sets the `WWW-Authenticate` Bearer realm string.
    ///
    /// # Arguments
    ///
    /// - `S` - Realm string.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_www_authenticate_realm<S>(mut self, realm: S) -> Self
    where
        S: Into<String>,
    {
        let _: &mut Self = self.set_www_authenticate_realm(realm.into());
        self
    }

    /// Enables or disables `X-JWKS-Status` and `X-JWKS-Kid` diagnostic response headers.
    ///
    /// # Arguments
    ///
    /// - `bool` - Enable diagnostic headers.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_emit_diagnostic_headers(mut self, emit: bool) -> Self {
        let _: &mut Self = self.set_emit_diagnostic_headers(emit);
        self
    }

    /// Enables or disables `monitor_only` audit mode.
    ///
    /// # Arguments
    ///
    /// - `bool` - Enable non-blocking audit mode.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_monitor_only(mut self, monitor_only: bool) -> Self {
        let _: &mut Self = self.set_monitor_only(monitor_only);
        self
    }

    /// Supplies an initial JWKS JSON document loaded during [`JwksVerifierEngine::compile`].
    ///
    /// # Arguments
    ///
    /// - `S` - JWKS JSON document (`{"keys":[...]}`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_initial_jwks_json<S>(mut self, jwks_json: S) -> Self
    where
        S: Into<String>,
    {
        let _: &mut Self = self.set_initial_jwks_json(Some(jwks_json.into()));
        self
    }
}

/// Formats [`JwksVerifierEngine`] metadata for diagnostic debugging.
impl Debug for JwksVerifierEngine {
    /// Writes a compact debug representation of `self`.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Target formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let Self { inner } = self;
        f.debug_struct("JwksVerifierEngine")
            .field("enabled", &inner.enabled)
            .field("allowed_algorithms_mask", &inner.allowed_algorithms_mask)
            .field("monitor_only", &inner.monitor_only)
            .finish()
    }
}

/// Internal hot-path evaluation, caching, and wire-emission helpers for [`JwksVerifierEngineInner`].
impl JwksVerifierEngineInner {
    /// Returns the calling thread's cache-line-isolated telemetry stripe.
    ///
    /// # Returns
    ///
    /// - `&JwksTelemetryStripe` - Active telemetry stripe.
    #[inline(always)]
    pub(crate) fn stripe(&self) -> &JwksTelemetryStripe {
        let Self { telemetry, .. } = self;
        &telemetry[current_telemetry_stripe()]
    }

    /// Reports whether `(path, method)` matches a configured bypass rule using 256-bit prefilters.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    /// - `&Method` - Incoming HTTP request method.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when verification is bypassed.
    #[inline]
    pub(crate) fn is_bypassed(&self, path: &str, method: &Method) -> bool {
        let Self {
            bypass_methods_mask,
            has_path_bypasses,
            bypass_exact_small,
            bypass_exact_set,
            bypass_exact_mask,
            bypass_exact_root,
            bypass_exact_min_len,
            bypass_exact_max_len,
            bypass_prefixes,
            bypass_prefix_mask,
            bypass_prefix_root,
            bypass_prefix_min_len,
            ..
        } = self;
        if *bypass_methods_mask != 0 && (*bypass_methods_mask & method_to_bit(method)) != 0 {
            return true;
        }
        if !*has_path_bypasses {
            return false;
        }
        if *bypass_prefix_root {
            return true;
        }
        let pb: &[u8] = path.as_bytes();
        let plen: usize = pb.len();
        if plen == 1 && pb[0] == BYTE_SLASH {
            return *bypass_exact_root;
        }
        if plen >= *bypass_exact_min_len
            && plen <= *bypass_exact_max_len
            && mask256_contains(bypass_exact_mask, pb[1])
        {
            if let Some(set) = bypass_exact_set {
                if set.contains(path) {
                    return true;
                }
            } else {
                for exact in bypass_exact_small.iter() {
                    if exact.len() == plen && exact.as_bytes() == pb {
                        return true;
                    }
                }
            }
        }
        if !bypass_prefixes.is_empty()
            && plen >= *bypass_prefix_min_len
            && mask256_contains(bypass_prefix_mask, pb[1])
        {
            for prefix in bypass_prefixes.iter() {
                if matches_segment_prefix(path, prefix.as_ref()) {
                    return true;
                }
            }
        }
        false
    }

    /// Looks up a live verified-token cache entry in the 64-shard token cache.
    ///
    /// # Arguments
    ///
    /// - `u64` - `XxHash3_64` hash of `token_bytes`.
    /// - `&[u8]` - Raw JWT token bytes for collision-proof verification.
    /// - `u64` - Current UNIX epoch timestamp in seconds.
    ///
    /// # Returns
    ///
    /// - `Option<JwksVerifiedClaims>` - Cached verified claims if live and valid.
    #[inline]
    pub(crate) fn lookup_token_cache(
        &self,
        token_hash: u64,
        token_bytes: &[u8],
        now_secs: u64,
    ) -> Option<JwksVerifiedClaims> {
        let Self {
            token_cache_ttl_secs,
            token_shards,
            ..
        } = self;
        if *token_cache_ttl_secs == 0 {
            return None;
        }
        let shard: &TokenCacheShard = &token_shards[shard_index_for_hash(token_hash)];
        let guard: RwLockReadGuard<'_, HashMap<u64, CachedTokenEntry>> =
            shard.entries.read().unwrap_or_else(PoisonError::into_inner);
        let entry: &CachedTokenEntry = guard.get(&token_hash)?;
        if entry.cache_expires_at_secs > now_secs && entry.token_bytes.as_ref() == token_bytes {
            let mut cloned: JwksVerifiedClaims = entry.claims.clone();
            cloned.cached_hit = true;
            return Some(cloned);
        }
        None
    }

    /// Inserts a freshly verified token into its shard of the 64-shard verified-token cache.
    ///
    /// # Arguments
    ///
    /// - `u64` - `XxHash3_64` hash of `token_bytes`.
    /// - `&[u8]` - Raw JWT token bytes.
    /// - `&JwksVerifiedClaims` - Verified claims to cache.
    /// - `u64` - Current UNIX epoch timestamp in seconds.
    pub(crate) fn insert_token_cache(
        &self,
        token_hash: u64,
        token_bytes: &[u8],
        claims: &JwksVerifiedClaims,
        now_secs: u64,
    ) {
        let Self {
            clock_skew_secs,
            token_cache_ttl_secs,
            token_cache_per_shard_cap,
            token_shards,
            cached_token_count,
            ..
        } = self;
        if *token_cache_ttl_secs == 0 || *token_cache_per_shard_cap == 0 {
            return;
        }
        let ttl_deadline: u64 = now_secs.saturating_add(*token_cache_ttl_secs);
        let cache_expires_at_secs: u64 = match claims.get_exp() {
            Some(exp_ts) => ttl_deadline.min(exp_ts.saturating_add(*clock_skew_secs)),
            None => ttl_deadline,
        };
        if cache_expires_at_secs <= now_secs {
            return;
        }
        let shard: &TokenCacheShard = &token_shards[shard_index_for_hash(token_hash)];
        let mut guard: RwLockWriteGuard<'_, HashMap<u64, CachedTokenEntry>> = shard
            .entries
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        if guard.len() >= *token_cache_per_shard_cap && !guard.contains_key(&token_hash) {
            let before: usize = guard.len();
            guard.retain(|_: &u64, entry: &mut CachedTokenEntry| {
                entry.cache_expires_at_secs > now_secs
            });
            let removed: usize = before.saturating_sub(guard.len());
            if removed > 0 {
                let _: usize = cached_token_count.fetch_sub(removed, Ordering::Relaxed);
            }
            if guard.len() >= *token_cache_per_shard_cap {
                let evicted: usize = guard.len();
                guard.clear();
                let _: usize = cached_token_count.fetch_sub(evicted, Ordering::Relaxed);
            }
        }
        let entry: CachedTokenEntry = CachedTokenEntry {
            token_bytes: Box::from(token_bytes),
            claims: claims.clone(),
            cache_expires_at_secs,
            kid: Box::from(claims.get_kid().as_str()),
        };
        if guard.insert(token_hash, entry).is_none() {
            let _: usize = cached_token_count.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Resolves a JWK by `kid` from the 64-shard keyset cache, enforcing the rotation grace window.
    ///
    /// # Arguments
    ///
    /// - `&str` - Key identifier (`kid`).
    /// - `u64` - Current UNIX epoch timestamp in seconds.
    ///
    /// # Returns
    ///
    /// - `Result<(CompiledJwkEntry, bool), JwksRejectReason>` - `(entry, grace_key_used)` or `UnknownKid`/`KeyRetired`.
    pub(crate) fn resolve_jwk_by_kid(
        &self,
        kid: &str,
        now_secs: u64,
    ) -> Result<(CompiledJwkEntry, bool), JwksRejectReason> {
        let Self {
            key_shards,
            rotation_grace_secs,
            ..
        } = self;
        let shard_idx: usize = shard_index_for_hash(xxhash3_bytes(kid.as_bytes()));
        let guard: RwLockReadGuard<'_, HashMap<String, CompiledJwkEntry>> = key_shards[shard_idx]
            .keys
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        let Some(entry) = guard.get(kid) else {
            return Err(JwksRejectReason::UnknownKid);
        };
        if let Some(retired_at) = entry.retired_at_secs {
            if *rotation_grace_secs == 0
                || now_secs > retired_at.saturating_add(*rotation_grace_secs)
            {
                return Err(JwksRejectReason::KeyRetired);
            }
            return Ok((entry.clone(), true));
        }
        Ok((entry.clone(), false))
    }

    /// Resolves an unambiguous JWK when a JWT omits `kid` and `require_kid` is disabled.
    ///
    /// # Arguments
    ///
    /// - `u64` - Current UNIX epoch timestamp in seconds.
    ///
    /// # Returns
    ///
    /// - `Result<(CompiledJwkEntry, bool), JwksRejectReason>` - Single unambiguous key or rejection.
    pub(crate) fn resolve_jwk_without_kid(
        &self,
        now_secs: u64,
    ) -> Result<(CompiledJwkEntry, bool), JwksRejectReason> {
        let Self {
            key_shards,
            rotation_grace_secs,
            ..
        } = self;
        let mut found: Option<(CompiledJwkEntry, bool)> = None;
        for shard in key_shards.iter() {
            let guard: RwLockReadGuard<'_, HashMap<String, CompiledJwkEntry>> =
                shard.keys.read().unwrap_or_else(PoisonError::into_inner);
            for entry in guard.values() {
                let is_grace: bool = match entry.retired_at_secs {
                    Some(retired_at) => {
                        if *rotation_grace_secs == 0
                            || now_secs > retired_at.saturating_add(*rotation_grace_secs)
                        {
                            continue;
                        }
                        true
                    }
                    None => false,
                };
                if found.is_some() {
                    return Err(JwksRejectReason::MissingKid);
                }
                found = Some((entry.clone(), is_grace));
            }
        }
        found.ok_or(JwksRejectReason::UnknownKid)
    }

    /// Selects the frozen HTTP/1.1 rejection wire frame matching `(bucket, is_head)`.
    ///
    /// # Arguments
    ///
    /// - `WireRejectBucket` - Rejection wire category.
    /// - `bool` - `true` for `HEAD` requests.
    ///
    /// # Returns
    ///
    /// - `Arc<[u8]>` - Frozen HTTP/1.1 wire bytes.
    #[inline]
    pub(crate) fn frozen_wire_for(&self, bucket: WireRejectBucket, is_head: bool) -> Arc<[u8]> {
        let Self {
            wire_401_missing_full,
            wire_401_missing_head,
            wire_401_invalid_full,
            wire_401_invalid_head,
            wire_403_full,
            wire_403_head,
            ..
        } = self;
        match (bucket, is_head) {
            (WireRejectBucket::UnauthorizedMissing, false) => Arc::clone(wire_401_missing_full),
            (WireRejectBucket::UnauthorizedMissing, true) => Arc::clone(wire_401_missing_head),
            (WireRejectBucket::UnauthorizedInvalid, false) => Arc::clone(wire_401_invalid_full),
            (WireRejectBucket::UnauthorizedInvalid, true) => Arc::clone(wire_401_invalid_head),
            (WireRejectBucket::ForbiddenScope, false) => Arc::clone(wire_403_full),
            (WireRejectBucket::ForbiddenScope, true) => Arc::clone(wire_403_head),
        }
    }

    /// Populates a structured `401` or `403` response on `resp` for HTTP/2, HTTP/3, or direct evaluation.
    ///
    /// # Arguments
    ///
    /// - `&mut Response` - Target response object.
    /// - `HttpVersion` - Request HTTP protocol version.
    /// - `WireRejectBucket` - Rejection classification.
    /// - `bool` - `true` for `HEAD` (omit body, preserve `Content-Length`).
    #[cold]
    #[inline(never)]
    pub(crate) fn write_structured_reject(
        &self,
        resp: &mut Response,
        version: HttpVersion,
        bucket: WireRejectBucket,
        is_head: bool,
    ) {
        let Self {
            emit_www_authenticate,
            www_auth_missing,
            www_auth_invalid,
            www_auth_forbidden,
            ..
        } = self;
        let (code, body, www_val): (usize, &[u8], &str) = match bucket {
            WireRejectBucket::UnauthorizedMissing => (
                HttpStatus::Unauthorized.code(),
                BODY_401_MISSING,
                www_auth_missing.as_ref(),
            ),
            WireRejectBucket::UnauthorizedInvalid => (
                HttpStatus::Unauthorized.code(),
                BODY_401_INVALID,
                www_auth_invalid.as_ref(),
            ),
            WireRejectBucket::ForbiddenScope => (
                HttpStatus::Forbidden.code(),
                BODY_403_FORBIDDEN,
                www_auth_forbidden.as_ref(),
            ),
        };
        let _: &mut Response = resp
            .reset()
            .set_version(version)
            .set_status_code(code)
            .set_reason_phrase(HttpStatus::phrase(code));
        let headers: &mut ResponseHeaders = resp.get_mut_headers();
        write_response_header_reuse(headers, CONTENT_TYPE, ERROR_CONTENT_TYPE_JSON);
        if *emit_www_authenticate {
            write_response_header_reuse(headers, HEADER_WWW_AUTHENTICATE, www_val);
        }
        if is_head {
            let len_str: String = body.len().to_string();
            write_response_header_reuse(headers, CONTENT_LENGTH, &len_str);
            let _: &mut Response = resp.set_body(Vec::new());
        } else {
            let _: &mut Response = resp.set_body(body);
        }
    }
}

/// Compilation, live keyset rotation, token verification, request/response evaluation, and telemetry APIs for [`JwksVerifierEngine`].
impl JwksVerifierEngine {
    /// Validates and compiles a [`JwksVerifierConfig`] into a 64-shard [`JwksVerifierEngine`].
    ///
    /// # Arguments
    ///
    /// - `JwksVerifierConfig` - Declarative JWKS verifier configuration.
    ///
    /// # Returns
    ///
    /// - `JwksVerifierResult<Self>` - Compiled engine handle or configuration error.
    pub fn compile(config: JwksVerifierConfig) -> JwksVerifierResult<Self> {
        let allowed_algorithms_mask: u8 = config.get_allowed_algorithms_mask() & ALG_MASK_ALL;
        if allowed_algorithms_mask == 0 {
            return Err(JwksVerifierError::EmptyAlgorithmAllowlist);
        }
        if config.get_max_token_bytes() == 0 {
            return Err(JwksVerifierError::InvalidMaxTokenBytes);
        }
        let realm: &str = config.get_www_authenticate_realm().trim();
        if realm.is_empty() || has_invalid_header_bytes(realm.as_bytes(), true) {
            return Err(JwksVerifierError::InvalidHeaderOrRealm(
                config.get_www_authenticate_realm().clone(),
            ));
        }
        let custom_token_header: Option<Box<str>> = match config.try_get_custom_token_header() {
            Some(raw) => {
                let trimmed: &str = raw.trim();
                if trimmed.is_empty() || has_invalid_header_bytes(trimmed.as_bytes(), true) {
                    return Err(JwksVerifierError::InvalidHeaderOrRealm(raw.clone()));
                }
                Some(trimmed.to_ascii_lowercase().into_boxed_str())
            }
            None => None,
        };
        let token_cookie_name: Option<Box<str>> = match config.try_get_token_cookie_name() {
            Some(raw) => {
                let trimmed: &str = raw.trim();
                if trimmed.is_empty()
                    || has_invalid_header_bytes(trimmed.as_bytes(), true)
                    || trimmed.contains(';')
                    || trimmed.contains('=')
                {
                    return Err(JwksVerifierError::InvalidHeaderOrRealm(raw.clone()));
                }
                Some(Box::from(trimmed))
            }
            None => None,
        };
        let mut bypass_exact_mask: ByteMask256 = [0u64; 4];
        let mut bypass_exact_root: bool = false;
        let mut bypass_exact_min_len: usize = usize::MAX;
        let mut bypass_exact_max_len: usize = 0;
        let mut exact_vec: Vec<Box<str>> = Vec::with_capacity(config.get_bypass_paths().len());
        for raw in config.get_bypass_paths() {
            let norm: Box<str> = normalize_bypass_path(raw)?;
            let nb: &[u8] = norm.as_bytes();
            let nlen: usize = nb.len();
            if nlen == 1 {
                bypass_exact_root = true;
            } else {
                if nlen < bypass_exact_min_len {
                    bypass_exact_min_len = nlen;
                }
                if nlen > bypass_exact_max_len {
                    bypass_exact_max_len = nlen;
                }
                mask256_set(&mut bypass_exact_mask, nb[1]);
                exact_vec.push(norm);
            }
        }
        exact_vec.sort_unstable();
        exact_vec.dedup();
        let (bypass_exact_small, bypass_exact_set): BypassExactStorage =
            if exact_vec.len() <= SMALL_BYPASS_PATH_LIMIT {
                (exact_vec.into_boxed_slice(), None)
            } else {
                let set: HashSet<Box<str>> = exact_vec.into_iter().collect();
                (Box::new([]), Some(set))
            };
        let mut bypass_prefix_mask: ByteMask256 = [0u64; 4];
        let mut bypass_prefix_root: bool = false;
        let mut bypass_prefix_min_len: usize = usize::MAX;
        let mut prefix_vec: Vec<String> = Vec::with_capacity(config.get_bypass_prefixes().len());
        for raw in config.get_bypass_prefixes() {
            let norm: Box<str> = normalize_bypass_path(raw)?;
            let nb: &[u8] = norm.as_bytes();
            let nlen: usize = nb.len();
            if nlen == 1 {
                bypass_prefix_root = true;
            } else {
                if nlen < bypass_prefix_min_len {
                    bypass_prefix_min_len = nlen;
                }
                mask256_set(&mut bypass_prefix_mask, nb[1]);
                prefix_vec.push(norm.into_string());
            }
        }
        prefix_vec.sort_by_key(|p: &String| Reverse(p.len()));
        prefix_vec.dedup();
        let bypass_prefixes: Box<[Box<str>]> =
            prefix_vec.into_iter().map(String::into_boxed_str).collect();
        let has_path_bypasses: bool = bypass_exact_root
            || bypass_prefix_root
            || !bypass_exact_small.is_empty()
            || bypass_exact_set.is_some()
            || !bypass_prefixes.is_empty();
        let emit_www: bool = config.get_emit_www_authenticate();
        let www_auth_missing: Box<str> = build_www_authenticate_value(realm, None);
        let www_auth_invalid: Box<str> =
            build_www_authenticate_value(realm, Some(WWW_ERR_INVALID_TOKEN));
        let www_auth_forbidden: Box<str> =
            build_www_authenticate_value(realm, Some(WWW_ERR_INSUFFICIENT_SCOPE));
        let opt_missing: Option<&str> = emit_www.then_some(www_auth_missing.as_ref());
        let opt_invalid: Option<&str> = emit_www.then_some(www_auth_invalid.as_ref());
        let opt_forbidden: Option<&str> = emit_www.then_some(www_auth_forbidden.as_ref());
        let wire_401_missing_full: Arc<[u8]> =
            build_frozen_reject_wire(WIRE_STATUS_401, opt_missing, BODY_401_MISSING, false);
        let wire_401_missing_head: Arc<[u8]> =
            build_frozen_reject_wire(WIRE_STATUS_401, opt_missing, BODY_401_MISSING, true);
        let wire_401_invalid_full: Arc<[u8]> =
            build_frozen_reject_wire(WIRE_STATUS_401, opt_invalid, BODY_401_INVALID, false);
        let wire_401_invalid_head: Arc<[u8]> =
            build_frozen_reject_wire(WIRE_STATUS_401, opt_invalid, BODY_401_INVALID, true);
        let wire_403_full: Arc<[u8]> =
            build_frozen_reject_wire(WIRE_STATUS_403, opt_forbidden, BODY_403_FORBIDDEN, false);
        let wire_403_head: Arc<[u8]> =
            build_frozen_reject_wire(WIRE_STATUS_403, opt_forbidden, BODY_403_FORBIDDEN, true);
        let per_shard_cap: usize = if config.get_token_cache_max_entries() == 0 {
            0
        } else {
            config
                .get_token_cache_max_entries()
                .div_ceil(CACHE_SHARD_COUNT)
        };
        let bypassed_summary_attr: ArcAnySendSync = Arc::new(JwksVerifySummary {
            outcome: JwksVerifyOutcome::Bypassed,
            reject_reason: None,
            kid: None,
            status_code: None,
            grace_key_used: false,
            cached_hit: false,
            monitor_only: config.get_monitor_only(),
        });
        let engine: Self = Self {
            inner: Arc::new(JwksVerifierEngineInner {
                enabled: config.get_enabled(),
                allowed_algorithms_mask,
                allowed_issuers: config
                    .get_allowed_issuers()
                    .iter()
                    .map(|s: &String| Box::from(s.as_str()))
                    .collect::<Vec<Box<str>>>()
                    .into_boxed_slice(),
                allowed_audiences: config
                    .get_allowed_audiences()
                    .iter()
                    .map(|s: &String| Box::from(s.as_str()))
                    .collect::<Vec<Box<str>>>()
                    .into_boxed_slice(),
                required_scopes: config
                    .get_required_scopes()
                    .iter()
                    .map(|s: &String| Box::from(s.as_str()))
                    .collect::<Vec<Box<str>>>()
                    .into_boxed_slice(),
                required_claims: config
                    .get_required_claims()
                    .iter()
                    .map(|(k, v): &(String, String)| (Box::from(k.as_str()), Box::from(v.as_str())))
                    .collect::<Vec<(Box<str>, Box<str>)>>()
                    .into_boxed_slice(),
                require_exp: config.get_require_exp(),
                require_subject: config.get_require_subject(),
                require_kid: config.get_require_kid(),
                clock_skew_secs: config.get_clock_skew_secs(),
                max_token_age_secs: config.get_max_token_age_secs(),
                rotation_grace_secs: config.get_rotation_grace_secs(),
                max_token_bytes: config.get_max_token_bytes(),
                token_cache_ttl_secs: config.get_token_cache_ttl_secs(),
                token_cache_per_shard_cap: per_shard_cap,
                extract_bearer_header: config.get_extract_bearer_header(),
                custom_token_header,
                token_cookie_name,
                bypass_exact_small,
                bypass_exact_set,
                bypass_exact_mask,
                bypass_exact_root,
                bypass_exact_min_len,
                bypass_exact_max_len,
                bypass_prefixes,
                bypass_prefix_mask,
                bypass_prefix_root,
                bypass_prefix_min_len,
                has_path_bypasses,
                bypass_methods_mask: config.get_bypass_methods_mask(),
                emit_www_authenticate: emit_www,
                www_auth_missing,
                www_auth_invalid,
                www_auth_forbidden,
                emit_diagnostic_headers: config.get_emit_diagnostic_headers(),
                monitor_only: config.get_monitor_only(),
                wire_401_missing_full,
                wire_401_missing_head,
                wire_401_invalid_full,
                wire_401_invalid_head,
                wire_403_full,
                wire_403_head,
                bypassed_summary_attr,
                key_shards: Box::new(from_fn(|_: usize| JwksKeyShard::default())),
                token_shards: Box::new(from_fn(|_: usize| TokenCacheShard::default())),
                cached_token_count: AtomicUsize::new(0),
                telemetry: Box::new(from_fn(|_: usize| JwksTelemetryStripe::default())),
            }),
        };
        if let Some(jwks_json) = config.try_get_initial_jwks_json() {
            let _: usize = engine.load_jwks_json(jwks_json)?;
        }
        Ok(engine)
    }

    /// Compiles a [`JwksVerifierEngine`] directly from a curated [`JwksVerifierPreset`].
    ///
    /// # Arguments
    ///
    /// - `JwksVerifierPreset` - Curated enterprise preset.
    ///
    /// # Returns
    ///
    /// - `JwksVerifierResult<Self>` - Compiled engine instance or validation error.
    pub fn from_preset(preset: JwksVerifierPreset) -> JwksVerifierResult<Self> {
        Self::compile(JwksVerifierConfig::from_preset(preset))
    }

    /// Loads and upserts all signature verification keys from a JWKS JSON document into the 64-shard keyset cache.
    ///
    /// # Arguments
    ///
    /// - `&str` - JWKS JSON document (`{"keys":[...]}`).
    ///
    /// # Returns
    ///
    /// - `JwksVerifierResult<usize>` - Number of signature verification keys loaded.
    pub fn load_jwks_json(&self, jwks_json: &str) -> JwksVerifierResult<usize> {
        let Self { inner } = self;
        let entries: Vec<CompiledJwkEntry> = parse_jwks_json(jwks_json)?;
        let count: usize = entries.len();
        for entry in entries {
            let shard_idx: usize = shard_index_for_hash(xxhash3_bytes(entry.kid.as_bytes()));
            let mut guard: RwLockWriteGuard<'_, HashMap<String, CompiledJwkEntry>> = inner
                .key_shards[shard_idx]
                .keys
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            let _: Option<CompiledJwkEntry> = guard.insert(entry.kid.as_ref().to_owned(), entry);
        }
        Ok(count)
    }

    /// Rotates the active JWKS keyset to `jwks_json`, transitioning removed keys into the rotation grace window at `now_secs`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Replacement JWKS JSON document (`{"keys":[...]}`).
    /// - `u64` - Effective rotation timestamp in UNIX seconds.
    ///
    /// # Returns
    ///
    /// - `JwksVerifierResult<usize>` - Number of active keys loaded from `jwks_json`.
    pub fn rotate_jwks_json_at(&self, jwks_json: &str, now_secs: u64) -> JwksVerifierResult<usize> {
        let Self { inner } = self;
        let entries: Vec<CompiledJwkEntry> = parse_jwks_json(jwks_json)?;
        let count: usize = entries.len();
        let mut incoming_kids: HashSet<String> = HashSet::with_capacity(entries.len());
        for entry in entries {
            let kid_owned: String = entry.kid.as_ref().to_owned();
            let _: bool = incoming_kids.insert(kid_owned.clone());
            let shard_idx: usize = shard_index_for_hash(xxhash3_bytes(entry.kid.as_bytes()));
            let mut guard: RwLockWriteGuard<'_, HashMap<String, CompiledJwkEntry>> = inner
                .key_shards[shard_idx]
                .keys
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            let _: Option<CompiledJwkEntry> = guard.insert(kid_owned, entry);
        }
        let mut evicted_kids: HashSet<String> = HashSet::new();
        for shard in inner.key_shards.iter() {
            let mut guard: RwLockWriteGuard<'_, HashMap<String, CompiledJwkEntry>> =
                shard.keys.write().unwrap_or_else(PoisonError::into_inner);
            guard.retain(|kid: &String, entry: &mut CompiledJwkEntry| {
                if incoming_kids.contains(kid) {
                    return true;
                }
                match entry.retired_at_secs {
                    None => {
                        if inner.rotation_grace_secs == 0 {
                            let _: bool = evicted_kids.insert(kid.clone());
                            false
                        } else {
                            entry.retired_at_secs = Some(now_secs);
                            true
                        }
                    }
                    Some(retired_at) => {
                        if now_secs > retired_at.saturating_add(inner.rotation_grace_secs) {
                            let _: bool = evicted_kids.insert(kid.clone());
                            false
                        } else {
                            true
                        }
                    }
                }
            });
        }
        if !evicted_kids.is_empty() {
            for t_shard in inner.token_shards.iter() {
                let mut guard: RwLockWriteGuard<'_, HashMap<u64, CachedTokenEntry>> = t_shard
                    .entries
                    .write()
                    .unwrap_or_else(PoisonError::into_inner);
                let before: usize = guard.len();
                guard.retain(|_: &u64, entry: &mut CachedTokenEntry| {
                    !evicted_kids.contains(entry.kid.as_ref())
                });
                let removed: usize = before.saturating_sub(guard.len());
                if removed > 0 {
                    let _: usize = inner
                        .cached_token_count
                        .fetch_sub(removed, Ordering::Relaxed);
                }
            }
        }
        Ok(count)
    }

    /// Rotates the active JWKS keyset to `jwks_json` using the current system wall clock.
    ///
    /// # Arguments
    ///
    /// - `&str` - Replacement JWKS JSON document (`{"keys":[...]}`).
    ///
    /// # Returns
    ///
    /// - `JwksVerifierResult<usize>` - Number of active keys loaded.
    pub fn rotate_jwks_json(&self, jwks_json: &str) -> JwksVerifierResult<usize> {
        self.rotate_jwks_json_at(jwks_json, current_unix_secs())
    }

    /// Explicitly marks key `kid` as retired at `now_secs` (entering the grace window or removing immediately when grace is `0`).
    ///
    /// # Arguments
    ///
    /// - `&str` - Target key identifier.
    /// - `u64` - Retirement UNIX timestamp in seconds.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `kid` existed and was retired/removed.
    pub fn retire_key_at(&self, kid: &str, now_secs: u64) -> bool {
        let Self { inner } = self;
        let shard_idx: usize = shard_index_for_hash(xxhash3_bytes(kid.as_bytes()));
        let mut guard: RwLockWriteGuard<'_, HashMap<String, CompiledJwkEntry>> = inner.key_shards
            [shard_idx]
            .keys
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        if inner.rotation_grace_secs == 0 {
            let removed: bool = guard.remove(kid).is_some();
            drop(guard);
            if removed {
                self.invalidate_tokens_for_kid(kid);
            }
            return removed;
        }
        if let Some(entry) = guard.get_mut(kid) {
            if entry.retired_at_secs.is_none() {
                entry.retired_at_secs = Some(now_secs);
            }
            return true;
        }
        false
    }

    /// Invalidates all cached verified tokens associated with `kid` across all 64 shards.
    ///
    /// # Arguments
    ///
    /// - `&str` - Key identifier whose cached tokens should be evicted.
    fn invalidate_tokens_for_kid(&self, kid: &str) {
        let Self { inner } = self;
        for shard in inner.token_shards.iter() {
            let mut guard: RwLockWriteGuard<'_, HashMap<u64, CachedTokenEntry>> = shard
                .entries
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            let before: usize = guard.len();
            guard.retain(|_: &u64, entry: &mut CachedTokenEntry| entry.kid.as_ref() != kid);
            let removed: usize = before.saturating_sub(guard.len());
            if removed > 0 {
                let _: usize = inner
                    .cached_token_count
                    .fetch_sub(removed, Ordering::Relaxed);
            }
        }
    }

    /// Purges all retired keys whose grace window elapsed prior to `now_secs`.
    ///
    /// # Arguments
    ///
    /// - `u64` - Reference UNIX timestamp in seconds.
    ///
    /// # Returns
    ///
    /// - `usize` - Number of retired keys purged.
    pub fn purge_expired_keys_at(&self, now_secs: u64) -> usize {
        let Self { inner } = self;
        let mut purged: usize = 0;
        for shard in inner.key_shards.iter() {
            let mut guard: RwLockWriteGuard<'_, HashMap<String, CompiledJwkEntry>> =
                shard.keys.write().unwrap_or_else(PoisonError::into_inner);
            let before: usize = guard.len();
            guard.retain(|_: &String, entry: &mut CompiledJwkEntry| {
                entry.retired_at_secs.is_none_or(|retired_at: u64| {
                    now_secs <= retired_at.saturating_add(inner.rotation_grace_secs)
                })
            });
            purged += before.saturating_sub(guard.len());
        }
        purged
    }

    /// Clears all entries from the 64-shard verified-token cache.
    pub fn clear_token_cache(&self) {
        let Self { inner } = self;
        for shard in inner.token_shards.iter() {
            let mut guard: RwLockWriteGuard<'_, HashMap<u64, CachedTokenEntry>> = shard
                .entries
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            guard.clear();
        }
        inner.cached_token_count.store(0, Ordering::Relaxed);
    }

    /// Verifies a raw compact JWT string against the 64-shard JWKS keyset and claim policy at `now_secs`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Compact JWS/JWT token string (`header.payload.signature`).
    /// - `u64` - Evaluation UNIX epoch timestamp in seconds.
    ///
    /// # Returns
    ///
    /// - `Result<JwksVerifiedClaims, JwksRejectReason>` - Verified claims or specific rejection reason.
    pub fn verify_token_at(
        &self,
        raw_token: &str,
        now_secs: u64,
    ) -> Result<JwksVerifiedClaims, JwksRejectReason> {
        let Self { inner } = self;
        let token_bytes: &[u8] = raw_token.as_bytes();
        if token_bytes.is_empty() || token_bytes.len() > inner.max_token_bytes {
            return Err(JwksRejectReason::MalformedToken);
        }
        let token_hash: u64 = xxhash3_bytes(token_bytes);
        if let Some(cached_claims) = inner.lookup_token_cache(token_hash, token_bytes, now_secs) {
            return Ok(cached_claims);
        }
        let Some((signing_input, header_b64, payload_b64, sig_b64)) =
            split_jwt_three_parts(token_bytes)
        else {
            return Err(JwksRejectReason::MalformedToken);
        };
        let hdr_buf: DecodedStackOrHeap =
            decode_base64url_auto(header_b64).ok_or(JwksRejectReason::MalformedToken)?;
        let hdr_val: Value =
            from_slice(hdr_buf.as_slice()).map_err(|_| JwksRejectReason::MalformedToken)?;
        let hdr_obj: &Map<String, Value> = hdr_val
            .as_object()
            .ok_or(JwksRejectReason::MalformedToken)?;
        let raw_alg: &str = hdr_obj
            .get(FIELD_ALG)
            .and_then(Value::as_str)
            .ok_or(JwksRejectReason::MalformedToken)?;
        if raw_alg.eq_ignore_ascii_case(ALG_STR_NONE) {
            return Err(JwksRejectReason::AlgNoneForbidden);
        }
        let alg: JwksAlgorithm =
            JwksAlgorithm::parse(raw_alg).ok_or(JwksRejectReason::AlgorithmNotAllowed)?;
        if (inner.allowed_algorithms_mask & alg.bit()) == 0 {
            return Err(JwksRejectReason::AlgorithmNotAllowed);
        }
        let kid_opt: Option<String> = hdr_obj
            .get(FIELD_KID)
            .and_then(Value::as_str)
            .filter(|s: &&str| !s.is_empty())
            .map(str::to_owned);
        let (jwk_entry, grace_key_used): (CompiledJwkEntry, bool) = match kid_opt.as_deref() {
            Some(kid) => inner.resolve_jwk_by_kid(kid, now_secs)?,
            None => {
                if inner.require_kid {
                    return Err(JwksRejectReason::MissingKid);
                }
                inner.resolve_jwk_without_kid(now_secs)?
            }
        };
        let sig_buf: DecodedStackOrHeap =
            decode_base64url_auto(sig_b64).ok_or(JwksRejectReason::MalformedToken)?;
        verify_signature_with_key(&jwk_entry, alg, signing_input, sig_buf.as_slice())?;
        let resolved_kid: &str = kid_opt.as_deref().unwrap_or(jwk_entry.kid.as_ref());
        let pay_buf: DecodedStackOrHeap =
            decode_base64url_auto(payload_b64).ok_or(JwksRejectReason::MalformedToken)?;
        let payload_val: Value =
            from_slice(pay_buf.as_slice()).map_err(|_| JwksRejectReason::MalformedToken)?;
        let payload_obj: &Map<String, Value> = payload_val
            .as_object()
            .ok_or(JwksRejectReason::MalformedToken)?;
        let claims: JwksVerifiedClaims = validate_jwt_claims(
            payload_obj,
            inner,
            now_secs,
            resolved_kid,
            alg,
            grace_key_used,
        )?;
        if !grace_key_used {
            inner.insert_token_cache(token_hash, token_bytes, &claims, now_secs);
        }
        Ok(claims)
    }

    /// Verifies a raw compact JWT string against the 64-shard JWKS keyset using the current system clock.
    ///
    /// # Arguments
    ///
    /// - `&str` - Compact JWS/JWT token string.
    ///
    /// # Returns
    ///
    /// - `Result<JwksVerifiedClaims, JwksRejectReason>` - Verified claims or specific rejection reason.
    pub fn verify_token(&self, raw_token: &str) -> Result<JwksVerifiedClaims, JwksRejectReason> {
        self.verify_token_at(raw_token, current_unix_secs())
    }

    /// Evaluates one HTTP request on `ctx`, injecting verified claims and summary attributes (and rejection response on failure).
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request/response context.
    ///
    /// # Returns
    ///
    /// - `JwksVerifySummary` - Final verification decision summary.
    #[inline]
    pub fn evaluate_request(&self, ctx: &mut Context) -> JwksVerifySummary {
        let (summary, _): (JwksVerifySummary, Option<Arc<[u8]>>) =
            self.evaluate_request_internal(ctx, false, current_unix_secs());
        summary
    }

    /// Core request evaluation shared by [`Self::evaluate_request`] and [`JwksVerifierRequestHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request/response context.
    /// - `bool` - When `true`, stages a frozen HTTP/1.1 rejection wire frame instead of mutating `ctx.response`.
    /// - `u64` - Reference UNIX timestamp in seconds.
    ///
    /// # Returns
    ///
    /// - `(JwksVerifySummary, Option<Arc<[u8]>>)` - Summary and optional frozen HTTP/1.1 rejection wire frame.
    pub(crate) fn evaluate_request_internal(
        &self,
        ctx: &mut Context,
        stage_h1_wire: bool,
        now_secs: u64,
    ) -> (JwksVerifySummary, Option<Arc<[u8]>>) {
        let Self { inner } = self;
        let stripe: &JwksTelemetryStripe = inner.stripe();
        let _: u64 = stripe.total_requests.fetch_add(1, Ordering::Relaxed);
        if !inner.enabled {
            let _: u64 = stripe.bypassed.fetch_add(1, Ordering::Relaxed);
            set_attr_reuse_arc(
                ctx,
                ATTR_MAP_KEY_SUMMARY,
                Arc::clone(&inner.bypassed_summary_attr),
            );
            return (
                JwksVerifySummary {
                    outcome: JwksVerifyOutcome::Bypassed,
                    reject_reason: None,
                    kid: None,
                    status_code: None,
                    grace_key_used: false,
                    cached_hit: false,
                    monitor_only: inner.monitor_only,
                },
                None,
            );
        }
        let manual_bypass: bool = find_attr_ref(ctx.get_attributes(), ATTR_MAP_KEY_MANUAL_BYPASS)
            .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<ManualBypassMarker>())
            .is_some_and(|m: &ManualBypassMarker| m.active);
        if manual_bypass
            || inner.is_bypassed(
                ctx.get_request().get_path().as_str(),
                ctx.get_request().get_method(),
            )
        {
            let _: u64 = stripe.bypassed.fetch_add(1, Ordering::Relaxed);
            set_attr_reuse_arc(
                ctx,
                ATTR_MAP_KEY_SUMMARY,
                Arc::clone(&inner.bypassed_summary_attr),
            );
            return (
                JwksVerifySummary {
                    outcome: JwksVerifyOutcome::Bypassed,
                    reject_reason: None,
                    kid: None,
                    status_code: None,
                    grace_key_used: false,
                    cached_hit: false,
                    monitor_only: inner.monitor_only,
                },
                None,
            );
        }
        let verify_result: Result<JwksVerifiedClaims, JwksRejectReason> =
            match extract_request_token(ctx.get_request(), inner) {
                Some(raw_token) => self.verify_token_at(raw_token, now_secs),
                None => Err(JwksRejectReason::MissingToken),
            };
        match verify_result {
            Ok(claims) => {
                let outcome: JwksVerifyOutcome = if claims.get_cached_hit() {
                    let _: u64 = stripe.verified_cached.fetch_add(1, Ordering::Relaxed);
                    JwksVerifyOutcome::VerifiedCached
                } else if claims.get_grace_key_used() {
                    let _: u64 = stripe.verified_grace_key.fetch_add(1, Ordering::Relaxed);
                    JwksVerifyOutcome::VerifiedGraceKey
                } else {
                    let _: u64 = stripe.verified_fresh.fetch_add(1, Ordering::Relaxed);
                    JwksVerifyOutcome::Verified
                };
                let kid_opt: Option<String> = if claims.get_kid().is_empty() {
                    None
                } else {
                    Some(claims.get_kid().clone())
                };
                let summary: JwksVerifySummary = JwksVerifySummary {
                    outcome,
                    reject_reason: None,
                    kid: kid_opt,
                    status_code: None,
                    grace_key_used: claims.get_grace_key_used(),
                    cached_hit: claims.get_cached_hit(),
                    monitor_only: inner.monitor_only,
                };
                set_attr_reuse_typed(ctx, ATTR_MAP_KEY_CLAIMS, claims);
                set_attr_reuse_typed(ctx, ATTR_MAP_KEY_SUMMARY, summary.clone());
                (summary, None)
            }
            Err(reason) => {
                if reason.is_alg_confusion() {
                    let _: u64 = stripe.alg_confusion_blocked.fetch_add(1, Ordering::Relaxed);
                }
                if inner.monitor_only {
                    let _: u64 = stripe.monitor_only_rejected.fetch_add(1, Ordering::Relaxed);
                    let summary: JwksVerifySummary = JwksVerifySummary {
                        outcome: JwksVerifyOutcome::MonitorOnlyRejected,
                        reject_reason: Some(reason),
                        kid: None,
                        status_code: None,
                        grace_key_used: false,
                        cached_hit: false,
                        monitor_only: true,
                    };
                    set_attr_reuse_typed(ctx, ATTR_MAP_KEY_SUMMARY, summary.clone());
                    return (summary, None);
                }
                let status_code: u16 = reason.http_status_code();
                if status_code == 403 {
                    let _: u64 = stripe.rejected_forbidden.fetch_add(1, Ordering::Relaxed);
                } else {
                    let _: u64 = stripe.rejected_unauthorized.fetch_add(1, Ordering::Relaxed);
                }
                let summary: JwksVerifySummary = JwksVerifySummary {
                    outcome: JwksVerifyOutcome::Rejected,
                    reject_reason: Some(reason),
                    kid: None,
                    status_code: Some(status_code),
                    grace_key_used: false,
                    cached_hit: false,
                    monitor_only: false,
                };
                set_attr_reuse_typed(ctx, ATTR_MAP_KEY_SUMMARY, summary.clone());
                let bucket: WireRejectBucket = reason.wire_bucket();
                let is_head: bool = ctx.get_request().get_method().is_head();
                let is_http11: bool = ctx.get_request().get_version().is_http1_1();
                if stage_h1_wire && is_http11 {
                    return (summary, Some(inner.frozen_wire_for(bucket, is_head)));
                }
                let version: HttpVersion = ctx.get_request().get_version().clone();
                inner.write_structured_reject(ctx.get_mut_response(), version, bucket, is_head);
                (summary, None)
            }
        }
    }

    /// Stamps optional `X-JWKS-Status` and `X-JWKS-Kid` diagnostic headers onto outgoing responses.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request/response context.
    #[inline]
    pub fn apply_response(&self, ctx: &mut Context) {
        let Self { inner } = self;
        if !inner.enabled || !inner.emit_diagnostic_headers {
            return;
        }
        let Some((status_label, kid_opt)) =
            find_attr_ref(ctx.get_attributes(), ATTR_MAP_KEY_SUMMARY)
                .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<JwksVerifySummary>())
                .map(|s: &JwksVerifySummary| {
                    (s.get_outcome().diagnostic_label(), s.try_get_kid().clone())
                })
        else {
            return;
        };
        let headers: &mut ResponseHeaders = ctx.get_mut_response().get_mut_headers();
        write_response_header_reuse(headers, HEADER_X_JWKS_STATUS, status_label);
        if let Some(kid) = kid_opt.as_deref() {
            write_response_header_reuse(headers, HEADER_X_JWKS_KID, kid);
        }
        let _: u64 = inner
            .stripe()
            .diagnostic_headers_emitted
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Aggregates a point-in-time telemetry snapshot across all 32 atomic stripes and 64 cache shards.
    ///
    /// # Returns
    ///
    /// - `JwksVerifierMetricsSnapshot` - Aggregated telemetry counts and live shard gauges.
    #[must_use]
    pub fn metrics(&self) -> JwksVerifierMetricsSnapshot {
        let Self { inner } = self;
        let mut snap: JwksVerifierMetricsSnapshot = JwksVerifierMetricsSnapshot::default();
        for stripe in inner.telemetry.iter() {
            snap.total_requests += stripe.total_requests.load(Ordering::Relaxed);
            snap.verified_fresh += stripe.verified_fresh.load(Ordering::Relaxed);
            snap.verified_cached += stripe.verified_cached.load(Ordering::Relaxed);
            snap.verified_grace_key += stripe.verified_grace_key.load(Ordering::Relaxed);
            snap.bypassed += stripe.bypassed.load(Ordering::Relaxed);
            snap.rejected_unauthorized += stripe.rejected_unauthorized.load(Ordering::Relaxed);
            snap.rejected_forbidden += stripe.rejected_forbidden.load(Ordering::Relaxed);
            snap.monitor_only_rejected += stripe.monitor_only_rejected.load(Ordering::Relaxed);
            snap.alg_confusion_blocked += stripe.alg_confusion_blocked.load(Ordering::Relaxed);
            snap.diagnostic_headers_emitted +=
                stripe.diagnostic_headers_emitted.load(Ordering::Relaxed);
        }
        let mut active_keys: usize = 0;
        let mut retired_keys: usize = 0;
        for shard in inner.key_shards.iter() {
            let guard: RwLockReadGuard<'_, HashMap<String, CompiledJwkEntry>> =
                shard.keys.read().unwrap_or_else(PoisonError::into_inner);
            for entry in guard.values() {
                if entry.retired_at_secs.is_some() {
                    retired_keys += 1;
                } else {
                    active_keys += 1;
                }
            }
        }
        snap.active_keys = active_keys;
        snap.retired_keys = retired_keys;
        snap.cached_tokens = inner.cached_token_count.load(Ordering::Relaxed);
        snap
    }
}

/// Process-wide lifecycle controller and [`Context`] inspection helpers for [`JwksVerifierPlugin`].
impl JwksVerifierPlugin {
    /// Compiles `config` and installs the global [`JwksVerifierEngine`] once per process.
    ///
    /// # Arguments
    ///
    /// - `JwksVerifierConfig` - Declarative configuration.
    ///
    /// # Returns
    ///
    /// - `JwksVerifierResult<JwksVerifierEngine>` - Installed engine handle or error.
    pub fn init(config: JwksVerifierConfig) -> JwksVerifierResult<JwksVerifierEngine> {
        let engine: JwksVerifierEngine = JwksVerifierEngine::compile(config)?;
        GLOBAL_JWKS_VERIFIER_ENGINE
            .set(engine.clone())
            .map_err(|_: JwksVerifierEngine| JwksVerifierError::AlreadyInitialized)?;
        Ok(engine)
    }

    /// Compiles `preset` and installs the global [`JwksVerifierEngine`] once per process.
    ///
    /// # Arguments
    ///
    /// - `JwksVerifierPreset` - Curated production preset.
    ///
    /// # Returns
    ///
    /// - `JwksVerifierResult<JwksVerifierEngine>` - Installed engine handle or error.
    pub fn init_preset(preset: JwksVerifierPreset) -> JwksVerifierResult<JwksVerifierEngine> {
        Self::init(JwksVerifierConfig::from_preset(preset))
    }

    /// Reports whether the global [`JwksVerifierEngine`] has been initialized.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` after successful initialization.
    #[inline(always)]
    #[must_use]
    pub fn is_initialized() -> bool {
        GLOBAL_JWKS_VERIFIER_ENGINE.get().is_some()
    }

    /// Returns a cloned handle to the global [`JwksVerifierEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<JwksVerifierEngine>` - Global engine handle or `None`.
    #[inline(always)]
    #[must_use]
    pub fn engine() -> Option<JwksVerifierEngine> {
        GLOBAL_JWKS_VERIFIER_ENGINE.get().cloned()
    }

    /// Aggregates global telemetry metrics, or returns `None` when uninitialized.
    ///
    /// # Returns
    ///
    /// - `Option<JwksVerifierMetricsSnapshot>` - Telemetry snapshot or `None`.
    #[must_use]
    pub fn metrics() -> Option<JwksVerifierMetricsSnapshot> {
        GLOBAL_JWKS_VERIFIER_ENGINE
            .get()
            .map(JwksVerifierEngine::metrics)
    }

    /// Retrieves verified JWT claims injected into `ctx` by [`JwksVerifierRequestHook`], if any.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<JwksVerifiedClaims>` - Verified claims clone, if present.
    #[must_use]
    pub fn get_claims(ctx: &Context) -> Option<JwksVerifiedClaims> {
        find_attr_ref(ctx.get_attributes(), ATTR_MAP_KEY_CLAIMS)
            .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<JwksVerifiedClaims>())
            .cloned()
    }

    /// Retrieves the [`JwksVerifySummary`] injected into `ctx` by [`JwksVerifierRequestHook`], if any.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<JwksVerifySummary>` - Verification summary clone, if present.
    #[must_use]
    pub fn get_summary(ctx: &Context) -> Option<JwksVerifySummary> {
        find_attr_ref(ctx.get_attributes(), ATTR_MAP_KEY_SUMMARY)
            .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<JwksVerifySummary>())
            .cloned()
    }

    /// Marks the current request context to manually bypass JWKS verification.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    pub fn bypass_request(ctx: &mut Context) {
        set_attr_reuse_arc(
            ctx,
            ATTR_MAP_KEY_MANUAL_BYPASS,
            Arc::new(ManualBypassMarker { active: true }),
        );
    }
}

/// Inherent byte-slice accessor for [`DecodedStackOrHeap`].
impl DecodedStackOrHeap {
    /// Borrows the decoded byte slice from stack or heap storage.
    ///
    /// # Returns
    ///
    /// - `&[u8]` - Decoded Base64URL byte slice.
    #[inline(always)]
    pub(crate) fn as_slice(&self) -> &[u8] {
        let Self {
            stack,
            stack_len,
            heap,
        } = self;
        if !heap.is_empty() {
            return heap.as_slice();
        }
        // SAFETY: `decode_base64url_into` initialized `stack[..*stack_len]`.
        unsafe { from_raw_parts(stack.as_ptr().cast::<u8>(), *stack_len) }
    }
}

/// Implements [`ServerHook`] for [`JwksVerifierRequestHook`] (`#[request_middleware(-171)]`).
impl ServerHook for JwksVerifierRequestHook {
    /// Zero-future synchronous fast path for uninitialized, bypassed, verified, monitor-only, and non-HTTP/1.1 requests.
    ///
    /// Defers to [`Self::handle`] only when a frozen HTTP/1.1 `401`/`403` wire frame must be flushed asynchronously.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client transport stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Synchronous continuation/rejection, or `None` for async wire flush.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = GLOBAL_JWKS_VERIFIER_ENGINE.get() else {
            return Some(Status::Continue);
        };
        let (summary, wire_opt): (JwksVerifySummary, Option<Arc<[u8]>>) =
            engine.evaluate_request_internal(ctx, true, current_unix_secs());
        if let Some(wire) = wire_opt {
            stash_pending_wire(ctx, wire);
            return None;
        }
        if summary.get_outcome() == JwksVerifyOutcome::Rejected {
            return Some(Status::Reject);
        }
        Some(Status::Continue)
    }

    /// Constructs the zero-sized request middleware hook.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client transport stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed hook instance.
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Flushes any staged HTTP/1.1 rejection wire frame or evaluates directly on async fallback.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active client transport stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Reject` on rejection, or `Status::Continue`.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        if let Some(wire) = take_pending_wire(ctx) {
            let _: Result<(), ResponseError> = stream.try_send(wire.as_ref()).await;
            let _: Result<(), ResponseError> = stream.try_flush().await;
            return Status::Reject;
        }
        let Some(engine) = GLOBAL_JWKS_VERIFIER_ENGINE.get() else {
            return Status::Continue;
        };
        let (summary, wire_opt): (JwksVerifySummary, Option<Arc<[u8]>>) =
            engine.evaluate_request_internal(ctx, true, current_unix_secs());
        if let Some(wire) = wire_opt {
            let _: Result<(), ResponseError> = stream.try_send(wire.as_ref()).await;
            let _: Result<(), ResponseError> = stream.try_flush().await;
            return Status::Reject;
        }
        if summary.get_outcome() == JwksVerifyOutcome::Rejected {
            return Status::Reject;
        }
        Status::Continue
    }
}

/// Implements [`ServerHook`] for [`JwksVerifierResponseHook`] (`#[response_middleware(-78)]`).
impl ServerHook for JwksVerifierResponseHook {
    /// Zero-future synchronous fast path stamping optional `X-JWKS-Status` and `X-JWKS-Kid` headers.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client transport stream.
    /// - `&mut Context` - Active Hyperlane request/response context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        if let Some(engine) = GLOBAL_JWKS_VERIFIER_ENGINE.get() {
            engine.apply_response(ctx);
        }
        Some(Status::Continue)
    }

    /// Constructs the zero-sized response middleware hook.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client transport stream.
    /// - `&mut Context` - Active Hyperlane request/response context.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed hook instance.
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Fallback async path delegating to [`JwksVerifierEngine::apply_response`].
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active client transport stream.
    /// - `&mut Context` - Active Hyperlane request/response context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always `Status::Continue`.
    async fn handle(self, _: &mut Stream, ctx: &mut Context) -> Status {
        if let Some(engine) = GLOBAL_JWKS_VERIFIER_ENGINE.get() {
            engine.apply_response(ctx);
        }
        Status::Continue
    }
}
