use super::*;

/// Formats [`OriginShieldError`] into human-readable diagnostics.
impl Display for OriginShieldError {
    /// Writes a descriptive error message to `formatter`.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting status.
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidCidr(value) => write!(formatter, "{ERR_MSG_INVALID_CIDR}{value}"),
            Self::InvalidHeaderName(value) => {
                write!(formatter, "{ERR_MSG_INVALID_HEADER_NAME}{value}")
            }
            Self::InvalidHeaderValue(value) => {
                write!(formatter, "{ERR_MSG_INVALID_HEADER_VALUE}{value}")
            }
            Self::InvalidPathRule(value) => {
                write!(formatter, "{ERR_MSG_INVALID_PATH_RULE}{value}")
            }
            Self::InvalidRejectStatus(code) => {
                write!(formatter, "{ERR_MSG_INVALID_REJECT_STATUS}{code}")
            }
            Self::EmptySecret => write!(formatter, "{ERR_MSG_EMPTY_SECRET}"),
            Self::MissingSecret => write!(formatter, "{ERR_MSG_MISSING_SECRET}"),
            Self::MissingCidr => write!(formatter, "{ERR_MSG_MISSING_CIDR}"),
            Self::AlreadyInitialized => write!(formatter, "{ERR_MSG_ALREADY_INITIALIZED}"),
        }
    }
}

/// Marks [`OriginShieldError`] as a standard error type.
impl Error for OriginShieldError {}

/// Provides default per-route rule configuration (exempt exact route).
impl Default for OriginShieldRouteRule {
    /// Returns an exempt exact route rule for `"/healthz"`.
    ///
    /// # Returns
    ///
    /// - `Self` - Default route rule.
    fn default() -> Self {
        Self {
            path: PRESET_HEALTHZ_PATH.to_owned(),
            is_prefix: false,
            mode: OriginShieldMode::Exempt,
            action: None,
            strip_secret_header: None,
        }
    }
}

/// Constructors for [`OriginShieldRouteRule`].
impl OriginShieldRouteRule {
    /// Creates an exact-path policy override rule.
    ///
    /// # Arguments
    ///
    /// - `P` - Exact route path starting with `/`.
    /// - `OriginShieldMode` - Verification mode for matching requests.
    ///
    /// # Returns
    ///
    /// - `Self` - Configured exact-path rule.
    #[must_use]
    pub fn exact<P>(path: P, mode: OriginShieldMode) -> Self
    where
        P: Into<String>,
    {
        Self {
            path: path.into(),
            is_prefix: false,
            mode,
            action: None,
            strip_secret_header: None,
        }
    }

    /// Creates a segment-bounded prefix policy override rule.
    ///
    /// # Arguments
    ///
    /// - `P` - Route prefix starting with `/`.
    /// - `OriginShieldMode` - Verification mode for matching requests.
    ///
    /// # Returns
    ///
    /// - `Self` - Configured segment-bounded prefix rule.
    #[must_use]
    pub fn prefix<P>(path: P, mode: OriginShieldMode) -> Self
    where
        P: Into<String>,
    {
        Self {
            path: path.into(),
            is_prefix: true,
            mode,
            action: None,
            strip_secret_header: None,
        }
    }
}

/// Provides defense-in-depth default origin-shield configuration (`CidrAndSecret`, `Block`, `403`, strip secrets).
impl Default for OriginShieldConfig {
    /// Returns the default [`OriginShieldConfig`].
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self {
            enabled: true,
            mode: OriginShieldMode::CidrAndSecret,
            action: OriginShieldAction::Block,
            trusted_cidrs: Vec::new(),
            allow_loopback: false,
            secret_header: DEFAULT_SECRET_HEADER.to_owned(),
            primary_secret: None,
            secondary_secret: None,
            hmac_enabled: false,
            signature_header: DEFAULT_SIGNATURE_HEADER.to_owned(),
            clock_skew_secs: DEFAULT_CLOCK_SKEW_SECS,
            route_rules: Vec::new(),
            strip_secret_header: true,
            strip_origin_server_headers: Vec::new(),
            emit_shield_status_header: false,
            monitor_only: false,
            reject_status: STATUS_FORBIDDEN,
            reject_content_type: DEFAULT_REJECT_CONTENT_TYPE.to_owned(),
            reject_body: DEFAULT_REJECT_BODY.to_owned(),
        }
    }
}

/// Enterprise preset constructors for [`OriginShieldConfig`].
impl OriginShieldConfig {
    /// Builds an [`OriginShieldConfig`] from one of the five enterprise presets.
    ///
    /// # Arguments
    ///
    /// - `OriginShieldPreset` - Enterprise preset identifier.
    ///
    /// # Returns
    ///
    /// - `Self` - Preset-configured [`OriginShieldConfig`].
    #[must_use]
    pub fn from_preset(preset: OriginShieldPreset) -> Self {
        match preset {
            OriginShieldPreset::CloudflareStrictDualGate => Self::cloudflare_strict_dual_gate(),
            OriginShieldPreset::AwsCloudfrontSecretRotation => {
                Self::aws_cloudfront_secret_rotation()
            }
            OriginShieldPreset::FastlyEdgeCidrAndHmac => Self::fastly_edge_cidr_and_hmac(),
            OriginShieldPreset::Stealth404OriginLock => Self::stealth_404_origin_lock(),
            OriginShieldPreset::MonitorAudit => Self::monitor_audit(),
        }
    }

    /// Enterprise preset locking the origin to Cloudflare IPv4/IPv6 edge CIDRs plus a mandatory shared secret.
    ///
    /// # Returns
    ///
    /// - `Self` - Cloudflare strict dual-gate configuration.
    #[must_use]
    pub fn cloudflare_strict_dual_gate() -> Self {
        let mut cidrs: Vec<String> =
            Vec::with_capacity(CLOUDFLARE_IPV4_CIDRS.len() + CLOUDFLARE_IPV6_CIDRS.len());
        for entry in CLOUDFLARE_IPV4_CIDRS {
            cidrs.push(entry.to_owned());
        }
        for entry in CLOUDFLARE_IPV6_CIDRS {
            cidrs.push(entry.to_owned());
        }
        let mut config: Self = Self::default();
        let _: &mut Self = config
            .set_mode(OriginShieldMode::CidrAndSecret)
            .set_action(OriginShieldAction::Block)
            .set_trusted_cidrs(cidrs)
            .set_allow_loopback(true)
            .set_primary_secret(Some(PRESET_PLACEHOLDER_SECRET.to_owned()))
            .set_strip_secret_header(true)
            .set_strip_origin_server_headers(vec![
                HEADER_SERVER_LOWER.to_owned(),
                HEADER_X_POWERED_BY_LOWER.to_owned(),
            ])
            .set_route_rules(vec![OriginShieldRouteRule::exact(
                PRESET_HEALTHZ_PATH,
                OriginShieldMode::Exempt,
            )]);
        config
    }

    /// Enterprise preset configured for AWS CloudFront `X-Origin-Verify` zero-downtime dual-key secret rotation.
    ///
    /// # Returns
    ///
    /// - `Self` - AWS CloudFront secret-rotation configuration.
    #[must_use]
    pub fn aws_cloudfront_secret_rotation() -> Self {
        let mut config: Self = Self::default();
        let _: &mut Self = config
            .set_mode(OriginShieldMode::SecretOnly)
            .set_action(OriginShieldAction::Block)
            .set_secret_header(HEADER_CLOUDFRONT_VERIFY.to_owned())
            .set_primary_secret(Some(PRESET_PLACEHOLDER_SECRET.to_owned()))
            .set_strip_secret_header(true)
            .set_emit_shield_status_header(true);
        config
    }

    /// Enterprise preset locking the origin to Fastly edge CIDRs plus timestamped HMAC-SHA256 signatures.
    ///
    /// # Returns
    ///
    /// - `Self` - Fastly CIDR + HMAC configuration.
    #[must_use]
    pub fn fastly_edge_cidr_and_hmac() -> Self {
        let mut cidrs: Vec<String> =
            Vec::with_capacity(FASTLY_IPV4_CIDRS.len() + FASTLY_IPV6_CIDRS.len());
        for entry in FASTLY_IPV4_CIDRS {
            cidrs.push(entry.to_owned());
        }
        for entry in FASTLY_IPV6_CIDRS {
            cidrs.push(entry.to_owned());
        }
        let mut config: Self = Self::default();
        let _: &mut Self = config
            .set_mode(OriginShieldMode::CidrAndSecret)
            .set_action(OriginShieldAction::Block)
            .set_trusted_cidrs(cidrs)
            .set_hmac_enabled(true)
            .set_clock_skew_secs(DEFAULT_CLOCK_SKEW_SECS)
            .set_primary_secret(Some(PRESET_PLACEHOLDER_SECRET.to_owned()))
            .set_strip_secret_header(true)
            .set_strip_origin_server_headers(vec![HEADER_SERVER_LOWER.to_owned()]);
        config
    }

    /// Enterprise preset hiding the origin behind a stealth `404 Not Found` response with scrubbed server headers.
    ///
    /// # Returns
    ///
    /// - `Self` - Stealth `404` origin-lock configuration.
    #[must_use]
    pub fn stealth_404_origin_lock() -> Self {
        let mut config: Self = Self::cloudflare_strict_dual_gate();
        let _: &mut Self = config
            .set_reject_status(STATUS_NOT_FOUND)
            .set_reject_body(STEALTH_REJECT_BODY.to_owned())
            .set_emit_shield_status_header(false);
        config
    }

    /// Enterprise dry-run audit preset evaluating dual-gate checks and emitting `X-Origin-Shield` without blocking.
    ///
    /// # Returns
    ///
    /// - `Self` - Monitor-only audit configuration.
    #[must_use]
    pub fn monitor_audit() -> Self {
        let mut config: Self = Self::cloudflare_strict_dual_gate();
        let _: &mut Self = config
            .set_monitor_only(true)
            .set_emit_shield_status_header(true);
        config
    }
}

/// Compiled route override table construction and lookup.
impl CompiledRouteTable {
    /// Compiles validated route rules into exact and descending-length 256-bit-prefiltered prefix tables.
    ///
    /// # Arguments
    ///
    /// - `Vec<OriginShieldRouteRule>` - Raw declarative route override rules.
    ///
    /// # Returns
    ///
    /// - `Result<Self, OriginShieldError>` - Compiled route table or validation error.
    pub(crate) fn compile(rules: Vec<OriginShieldRouteRule>) -> Result<Self, OriginShieldError> {
        let mut exact: Vec<CompiledRouteRule> = Vec::new();
        let mut prefixes: Vec<CompiledRouteRule> = Vec::new();
        let mut mask: [u64; 4] = [0u64; 4];
        let mut has_root_prefix: bool = false;
        for rule in rules {
            let normalized: String = normalize_route_path(rule.get_path())?;
            let compiled: CompiledRouteRule = CompiledRouteRule {
                path: normalized,
                mode: rule.get_mode(),
                action: rule.try_get_action(),
                strip_secret_header: rule.try_get_strip_secret_header(),
            };
            if rule.get_is_prefix() {
                if compiled.path == ROOT_PATH {
                    has_root_prefix = true;
                } else {
                    let first_after_slash: u8 = compiled.path.as_bytes()[1];
                    let word: usize = usize::from(first_after_slash >> 6);
                    let bit: u32 = u32::from(first_after_slash & 63);
                    mask[word] |= 1u64 << bit;
                }
                prefixes.push(compiled);
            } else {
                exact.push(compiled);
            }
        }
        prefixes.sort_by(|a: &CompiledRouteRule, b: &CompiledRouteRule| {
            b.path
                .len()
                .cmp(&a.path.len())
                .then_with(|| a.path.cmp(&b.path))
        });
        Ok(Self {
            exact: exact.into_boxed_slice(),
            prefixes: prefixes.into_boxed_slice(),
            prefix_first_byte_mask: mask,
            has_root_prefix,
        })
    }

    /// Resolves the highest-precedence per-route override rule matching `path`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `Option<&CompiledRouteRule>` - Matching exact or longest segment-bounded prefix rule.
    #[inline]
    pub(crate) fn resolve(&self, path: &str) -> Option<&CompiledRouteRule> {
        let Self {
            exact,
            prefixes,
            prefix_first_byte_mask,
            has_root_prefix,
        } = self;
        for rule in exact.iter() {
            if rule.path.as_str() == path {
                return Some(rule);
            }
        }
        if prefixes.is_empty() {
            return None;
        }
        let bytes: &[u8] = path.as_bytes();
        let may_match_non_root: bool = if bytes.len() >= 2 {
            let first: u8 = bytes[1];
            let word: usize = usize::from(first >> 6);
            let bit: u32 = u32::from(first & 63);
            (prefix_first_byte_mask[word] & (1u64 << bit)) != 0
        } else {
            false
        };
        if !may_match_non_root && !*has_root_prefix {
            return None;
        }
        prefixes
            .iter()
            .find(|rule: &&CompiledRouteRule| matches_segment_prefix(path, rule.path.as_str()))
    }
}

/// Internal helpers on [`OriginShieldEngineInner`].
impl OriginShieldEngineInner {
    /// Returns the current thread's telemetry stripe.
    ///
    /// # Returns
    ///
    /// - `&OriginShieldTelemetryStripe` - Thread-local isolated atomic telemetry stripe.
    #[inline]
    pub(crate) fn telemetry_stripe(&self) -> &OriginShieldTelemetryStripe {
        let Self { telemetry, .. } = self;
        &telemetry[current_telemetry_stripe_index()]
    }

    /// Evaluates whether `peer_ip` belongs to a trusted CIDR or permitted loopback range.
    ///
    /// # Arguments
    ///
    /// - `Option<IpAddr>` - Connecting peer IP address.
    ///
    /// # Returns
    ///
    /// - `(bool, bool)` - `(cidr_matched, matched_via_loopback)`.
    #[inline]
    pub(crate) fn check_peer_cidr(&self, peer_ip: Option<IpAddr>) -> (bool, bool) {
        let Some(raw_ip) = peer_ip else {
            return (false, false);
        };
        let Self {
            v4_table,
            v6_table,
            allow_loopback,
            ..
        } = self;
        let normalized: IpAddr = normalize_peer_ip(raw_ip);
        if *allow_loopback && normalized.is_loopback() {
            return (true, true);
        }
        match normalized {
            IpAddr::V4(v4) => (lookup_v4_dir16(v4_table, u32::from(v4)), false),
            IpAddr::V6(v6) => (lookup_v6(v6_table, u128::from(v6)), false),
        }
    }

    /// Verifies either static shared-secret headers or HMAC-SHA256 timestamped signatures.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    /// - `u64` - Current Unix timestamp in seconds.
    ///
    /// # Returns
    ///
    /// - `SecretCheckOutcome` - Verification result distinguishing primary, secondary, HMAC, invalid, and expired states.
    pub(crate) fn check_request_secret(
        &self,
        request: &Request,
        now_secs: u64,
    ) -> SecretCheckOutcome {
        let Self {
            secret_header,
            primary_secret,
            secondary_secret,
            primary_hmac,
            secondary_hmac,
            hmac_enabled,
            signature_header,
            clock_skew_secs,
            ..
        } = self;
        let headers: &RequestHeaders = request.get_headers();
        if *hmac_enabled {
            let Some(raw_sig) = find_request_header_value(headers, signature_header.as_str())
            else {
                return SecretCheckOutcome::InvalidHmac;
            };
            let Some((ts, provided_digest)) = parse_hmac_sig_header(raw_sig) else {
                return SecretCheckOutcome::InvalidHmac;
            };
            if now_secs.abs_diff(ts) > *clock_skew_secs {
                return SecretCheckOutcome::ExpiredHmac;
            }
            let payload: String = format_canonical_signing_payload(
                ts,
                request.get_method(),
                request.get_path().as_str(),
            );
            let payload_bytes: &[u8] = payload.as_bytes();
            let primary_ok: bool = primary_hmac.as_ref().is_some_and(|key: &Key| {
                let expected: [u8; 32] = compute_hmac_with_key(key, payload_bytes);
                constant_time_eq_bytes(&expected, &provided_digest)
            });
            let secondary_ok: bool = secondary_hmac.as_ref().is_some_and(|key: &Key| {
                let expected: [u8; 32] = compute_hmac_with_key(key, payload_bytes);
                constant_time_eq_bytes(&expected, &provided_digest)
            });
            if primary_ok || secondary_ok {
                return SecretCheckOutcome::ValidHmac;
            }
            return SecretCheckOutcome::InvalidHmac;
        }
        let Some(raw_secret) = find_request_header_value(headers, secret_header.as_str()) else {
            return SecretCheckOutcome::InvalidStatic;
        };
        let provided: &[u8] = raw_secret.as_bytes();
        let primary_ok: bool = primary_secret
            .as_deref()
            .is_some_and(|secret: &[u8]| constant_time_eq_bytes(secret, provided));
        let secondary_ok: bool = secondary_secret
            .as_deref()
            .is_some_and(|secret: &[u8]| constant_time_eq_bytes(secret, provided));
        if primary_ok {
            return SecretCheckOutcome::PrimaryStatic;
        }
        if secondary_ok {
            return SecretCheckOutcome::SecondaryStatic;
        }
        SecretCheckOutcome::InvalidStatic
    }

    /// Emits the blocked rejection response over `stream`, using pre-frozen HTTP/1.1 wire frames
    /// and falling back to [`Context::try_send_response`] for HTTP/2 and HTTP/3.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    pub(crate) async fn emit_blocked_response(&self, stream: &mut Stream, ctx: &mut Context) {
        let Self {
            reject_status,
            reject_content_type,
            reject_body,
            frozen_h1_full,
            frozen_h1_head,
            emit_shield_status_header,
            ..
        } = self;
        let is_head: bool = ctx.get_request().get_method().is_head();
        let is_h11: bool = ctx.get_request().get_version().is_http1_1();
        if is_h11 {
            let wire: &[u8] = if is_head {
                frozen_h1_head
            } else {
                frozen_h1_full
            };
            let _: Result<(), ResponseError> = stream.try_send(wire).await;
            return;
        }
        {
            let response: &mut Response = ctx.get_mut_response();
            let _: &mut Response = response
                .set_status_code(*reject_status)
                .set_header(CONTENT_TYPE, reject_content_type.as_str())
                .set_header(CONTENT_LENGTH, reject_body.len().to_string());
            if *emit_shield_status_header {
                let _: &mut Response =
                    response.set_header(HEADER_ORIGIN_SHIELD, SHIELD_STATUS_REJECTED);
            }
            if !is_head {
                let _: &mut Response = response.set_body(reject_body.as_ref());
            }
        }
        let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
    }
}

/// Public compilation, HMAC helpers, verification, response hygiene, and telemetry API on [`OriginShieldEngine`].
impl OriginShieldEngine {
    /// Compiles and validates an [`OriginShieldConfig`] into an immutable [`OriginShieldEngine`].
    ///
    /// # Arguments
    ///
    /// - `OriginShieldConfig` - Declarative origin-shield configuration.
    ///
    /// # Returns
    ///
    /// - `Result<Self, OriginShieldError>` - Compiled engine or validation error.
    pub fn new(config: OriginShieldConfig) -> Result<Self, OriginShieldError> {
        let reject_status: usize = config.get_reject_status();
        if !(MIN_REJECT_STATUS..=MAX_REJECT_STATUS).contains(&reject_status) {
            return Err(OriginShieldError::InvalidRejectStatus(reject_status));
        }
        let secret_header: String = normalize_header_name(config.get_secret_header())?;
        let signature_header: String = normalize_header_name(config.get_signature_header())?;
        let reject_content_type: String = validate_header_value(config.get_reject_content_type())?;
        let mut strip_origin_server_headers: Vec<String> =
            Vec::with_capacity(config.get_strip_origin_server_headers().len());
        for header in config.get_strip_origin_server_headers().iter() {
            strip_origin_server_headers.push(normalize_header_name(header)?);
        }
        let primary_secret: Option<Box<[u8]>> = match config.try_get_primary_secret().as_deref() {
            Some(secret) => {
                if secret.is_empty() {
                    return Err(OriginShieldError::EmptySecret);
                }
                Some(secret.as_bytes().to_vec().into_boxed_slice())
            }
            None => None,
        };
        let secondary_secret: Option<Box<[u8]>> = match config.try_get_secondary_secret().as_deref()
        {
            Some(secret) => {
                if secret.is_empty() {
                    return Err(OriginShieldError::EmptySecret);
                }
                Some(secret.as_bytes().to_vec().into_boxed_slice())
            }
            None => None,
        };
        let mut v4_raw: Vec<(u32, u32, u8)> = Vec::new();
        let mut v6_raw: Vec<V6Interval> = Vec::new();
        for cidr in config.get_trusted_cidrs().iter() {
            let (v4_opt, v6_opt): (Option<(u32, u32, u8)>, Option<V6Interval>) =
                parse_cidr_entry(cidr)?;
            if let Some(v4_entry) = v4_opt {
                v4_raw.push(v4_entry);
            }
            if let Some(v6_entry) = v6_opt {
                v6_raw.push(v6_entry);
            }
        }
        let route_table: CompiledRouteTable =
            CompiledRouteTable::compile(config.get_route_rules().clone())?;
        let mut needs_secret: bool = mode_requires_secret(config.get_mode());
        let mut needs_cidr: bool = mode_requires_cidr(config.get_mode());
        for rule in route_table.exact.iter().chain(route_table.prefixes.iter()) {
            if mode_requires_secret(rule.mode) {
                needs_secret = true;
            }
            if mode_requires_cidr(rule.mode) {
                needs_cidr = true;
            }
        }
        if config.get_enabled()
            && needs_secret
            && primary_secret.is_none()
            && secondary_secret.is_none()
        {
            return Err(OriginShieldError::MissingSecret);
        }
        if config.get_enabled()
            && needs_cidr
            && v4_raw.is_empty()
            && v6_raw.is_empty()
            && !config.get_allow_loopback()
        {
            return Err(OriginShieldError::MissingCidr);
        }
        let primary_hmac: Option<Key> = primary_secret
            .as_deref()
            .map(|secret: &[u8]| Key::new(HMAC_SHA256, secret));
        let secondary_hmac: Option<Key> = secondary_secret
            .as_deref()
            .map(|secret: &[u8]| Key::new(HMAC_SHA256, secret));
        let v4_table: V4Dir16AllowTable = compile_v4_dir16_table(&v4_raw);
        let v6_table: V6AllowTable = compile_v6_table(v6_raw);
        Ok(Self::from_compiled_parts(
            config,
            CompiledOriginParts {
                secret_header,
                signature_header,
                reject_content_type,
                strip_origin_server_headers,
                primary_secret,
                secondary_secret,
                primary_hmac,
                secondary_hmac,
                v4_table,
                v6_table,
                route_table,
            },
        ))
    }

    /// Assembles a compiled [`OriginShieldEngine`] from pre-validated components.
    ///
    /// # Arguments
    ///
    /// - `OriginShieldConfig` - Validated origin-shield configuration.
    /// - `CompiledOriginParts` - Pre-validated compiled CIDR tables, keys, headers, and route rules.
    ///
    /// # Returns
    ///
    /// - `Self` - Compiled immutable engine.
    fn from_compiled_parts(config: OriginShieldConfig, parts: CompiledOriginParts) -> Self {
        let CompiledOriginParts {
            secret_header,
            signature_header,
            reject_content_type,
            strip_origin_server_headers,
            primary_secret,
            secondary_secret,
            primary_hmac,
            secondary_hmac,
            v4_table,
            v6_table,
            route_table,
        } = parts;
        let reject_status: usize = config.get_reject_status();
        let reject_body: Box<[u8]> = config
            .get_reject_body()
            .as_bytes()
            .to_vec()
            .into_boxed_slice();
        let emit_shield_status_header: bool = config.get_emit_shield_status_header();
        let (frozen_h1_full, frozen_h1_head): (Box<[u8]>, Box<[u8]>) = build_frozen_reject_frames(
            reject_status,
            reject_content_type.as_str(),
            &reject_body,
            emit_shield_status_header,
        );
        let telemetry: TelemetryStripeArray =
            from_fn(|_: usize| OriginShieldTelemetryStripe::default());
        let inner: OriginShieldEngineInner = OriginShieldEngineInner {
            enabled: config.get_enabled(),
            mode: config.get_mode(),
            action: config.get_action(),
            v4_table,
            v6_table,
            allow_loopback: config.get_allow_loopback(),
            secret_header,
            primary_secret,
            secondary_secret,
            primary_hmac,
            secondary_hmac,
            hmac_enabled: config.get_hmac_enabled(),
            signature_header,
            clock_skew_secs: config.get_clock_skew_secs(),
            route_table,
            strip_secret_header: config.get_strip_secret_header(),
            strip_origin_server_headers: strip_origin_server_headers.into_boxed_slice(),
            emit_shield_status_header,
            monitor_only: config.get_monitor_only(),
            reject_status,
            reject_content_type,
            reject_body,
            frozen_h1_full,
            frozen_h1_head,
            telemetry,
        };
        Self {
            inner: Arc::new(inner),
        }
    }

    /// Compiles one of the five enterprise presets directly into an [`OriginShieldEngine`].
    ///
    /// # Arguments
    ///
    /// - `OriginShieldPreset` - Enterprise preset identifier.
    ///
    /// # Returns
    ///
    /// - `Self` - Compiled engine.
    #[must_use]
    pub fn from_preset(preset: OriginShieldPreset) -> Self {
        let config: OriginShieldConfig = OriginShieldConfig::from_preset(preset);
        let mut v4_raw: Vec<(u32, u32, u8)> = Vec::new();
        let mut v6_raw: Vec<V6Interval> = Vec::new();
        for (v4_opt, v6_opt) in config
            .get_trusted_cidrs()
            .iter()
            .filter_map(|cidr: &String| parse_cidr_entry(cidr).ok())
        {
            if let Some(v4_entry) = v4_opt {
                v4_raw.push(v4_entry);
            }
            if let Some(v6_entry) = v6_opt {
                v6_raw.push(v6_entry);
            }
        }
        let secret_header: String = config.get_secret_header().clone();
        let signature_header: String = config.get_signature_header().clone();
        let reject_content_type: String = config.get_reject_content_type().clone();
        let strip_origin_server_headers: Vec<String> =
            config.get_strip_origin_server_headers().clone();
        let primary_secret: Option<Box<[u8]>> = config
            .try_get_primary_secret()
            .as_deref()
            .map(|secret: &str| secret.as_bytes().to_vec().into_boxed_slice());
        let primary_hmac: Option<Key> = primary_secret
            .as_deref()
            .map(|secret: &[u8]| Key::new(HMAC_SHA256, secret));
        let v4_table: V4Dir16AllowTable = compile_v4_dir16_table(&v4_raw);
        let v6_table: V6AllowTable = compile_v6_table(v6_raw);
        let route_rules: Vec<CompiledRouteRule> = config
            .get_route_rules()
            .iter()
            .map(|rule: &OriginShieldRouteRule| CompiledRouteRule {
                path: rule.get_path().clone(),
                mode: rule.get_mode(),
                action: rule.try_get_action(),
                strip_secret_header: rule.try_get_strip_secret_header(),
            })
            .collect();
        let route_table: CompiledRouteTable = CompiledRouteTable {
            exact: route_rules.into_boxed_slice(),
            prefixes: Box::from([]),
            prefix_first_byte_mask: [0u64; 4],
            has_root_prefix: false,
        };
        Self::from_compiled_parts(
            config,
            CompiledOriginParts {
                secret_header,
                signature_header,
                reject_content_type,
                strip_origin_server_headers,
                primary_secret,
                secondary_secret: None,
                primary_hmac,
                secondary_hmac: None,
                v4_table,
                v6_table,
                route_table,
            },
        )
    }

    /// Computes a raw 32-byte HMAC-SHA256 authentication tag for `message` under `secret`.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Shared HMAC secret bytes.
    /// - `&[u8]` - Message payload bytes.
    ///
    /// # Returns
    ///
    /// - `[u8; 32]` - 32-byte HMAC-SHA256 digest.
    #[must_use]
    pub fn compute_hmac_sha256(secret: &[u8], message: &[u8]) -> [u8; 32] {
        let key: Key = Key::new(HMAC_SHA256, secret);
        compute_hmac_with_key(&key, message)
    }

    /// Signs a request using the canonical `t=<unix_secs>,v1=<hex>` HMAC-SHA256 origin-shield format.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Shared HMAC secret bytes.
    /// - `u64` - Unix timestamp in seconds.
    /// - `&Method` - HTTP request method.
    /// - `&str` - HTTP request path.
    ///
    /// # Returns
    ///
    /// - `String` - Formatted `X-Origin-Shield-Sig` header value.
    #[must_use]
    pub fn sign_request_header(
        secret: &[u8],
        timestamp_secs: u64,
        method: &Method,
        path: &str,
    ) -> String {
        let payload: String = format_canonical_signing_payload(timestamp_secs, method, path);
        let digest: [u8; 32] = Self::compute_hmac_sha256(secret, payload.as_bytes());
        let hex_sig: String = encode_hex_32(&digest);
        format!("{SIG_TIMESTAMP_PREFIX}{timestamp_secs},{SIG_V1_PREFIX}{hex_sig}")
    }

    /// Aggregates lock-free telemetry across all 32 cache-line-aligned stripes.
    ///
    /// # Returns
    ///
    /// - `OriginShieldStats` - Point-in-time aggregated telemetry snapshot.
    #[must_use]
    pub fn stats(&self) -> OriginShieldStats {
        let Self { inner } = self;
        let mut stats: OriginShieldStats = OriginShieldStats::default();
        for stripe in inner.telemetry.iter() {
            stats.total_requests += stripe.total_requests.load(Ordering::Relaxed);
            stats.total_responses += stripe.total_responses.load(Ordering::Relaxed);
            stats.verified_requests += stripe.verified_requests.load(Ordering::Relaxed);
            stats.verified_cidr += stripe.verified_cidr.load(Ordering::Relaxed);
            stats.verified_primary_secret += stripe.verified_primary_secret.load(Ordering::Relaxed);
            stats.verified_secondary_secret +=
                stripe.verified_secondary_secret.load(Ordering::Relaxed);
            stats.verified_hmac += stripe.verified_hmac.load(Ordering::Relaxed);
            stats.verified_loopback += stripe.verified_loopback.load(Ordering::Relaxed);
            stats.bypass_disabled += stripe.bypass_disabled.load(Ordering::Relaxed);
            stats.bypass_exempt_route += stripe.bypass_exempt_route.load(Ordering::Relaxed);
            stats.bypass_manual += stripe.bypass_manual.load(Ordering::Relaxed);
            stats.rejected_cidr += stripe.rejected_cidr.load(Ordering::Relaxed);
            stats.rejected_secret += stripe.rejected_secret.load(Ordering::Relaxed);
            stats.rejected_hmac_invalid += stripe.rejected_hmac_invalid.load(Ordering::Relaxed);
            stats.rejected_hmac_expired += stripe.rejected_hmac_expired.load(Ordering::Relaxed);
            stats.blocked_responses += stripe.blocked_responses.load(Ordering::Relaxed);
            stats.tagged_only_requests += stripe.tagged_only_requests.load(Ordering::Relaxed);
            stats.monitor_only_violations += stripe.monitor_only_violations.load(Ordering::Relaxed);
            stats.stripped_request_headers +=
                stripe.stripped_request_headers.load(Ordering::Relaxed);
            stats.stripped_response_headers +=
                stripe.stripped_response_headers.load(Ordering::Relaxed);
        }
        stats
    }

    /// Resets all 32 telemetry stripe counters to zero.
    pub fn reset_stats(&self) {
        let Self { inner } = self;
        for stripe in inner.telemetry.iter() {
            stripe.total_requests.store(0, Ordering::Relaxed);
            stripe.total_responses.store(0, Ordering::Relaxed);
            stripe.verified_requests.store(0, Ordering::Relaxed);
            stripe.verified_cidr.store(0, Ordering::Relaxed);
            stripe.verified_primary_secret.store(0, Ordering::Relaxed);
            stripe.verified_secondary_secret.store(0, Ordering::Relaxed);
            stripe.verified_hmac.store(0, Ordering::Relaxed);
            stripe.verified_loopback.store(0, Ordering::Relaxed);
            stripe.bypass_disabled.store(0, Ordering::Relaxed);
            stripe.bypass_exempt_route.store(0, Ordering::Relaxed);
            stripe.bypass_manual.store(0, Ordering::Relaxed);
            stripe.rejected_cidr.store(0, Ordering::Relaxed);
            stripe.rejected_secret.store(0, Ordering::Relaxed);
            stripe.rejected_hmac_invalid.store(0, Ordering::Relaxed);
            stripe.rejected_hmac_expired.store(0, Ordering::Relaxed);
            stripe.blocked_responses.store(0, Ordering::Relaxed);
            stripe.tagged_only_requests.store(0, Ordering::Relaxed);
            stripe.monitor_only_violations.store(0, Ordering::Relaxed);
            stripe.stripped_request_headers.store(0, Ordering::Relaxed);
            stripe.stripped_response_headers.store(0, Ordering::Relaxed);
        }
    }

    /// Evaluates an incoming request synchronously against peer CIDR, edge secrets, and route rules.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    /// - `Option<IpAddr>` - Connecting peer IP address.
    ///
    /// # Returns
    ///
    /// - `OriginShieldSummary` - Recorded verification decision and audit metadata.
    pub fn evaluate_request(
        &self,
        ctx: &mut Context,
        peer_ip: Option<IpAddr>,
    ) -> OriginShieldSummary {
        self.evaluate_request_at(ctx, peer_ip, current_unix_secs())
    }

    /// Evaluates an incoming request at an explicit Unix timestamp (useful for deterministic clock-skew testing).
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    /// - `Option<IpAddr>` - Connecting peer IP address.
    /// - `u64` - Evaluation timestamp in Unix seconds.
    ///
    /// # Returns
    ///
    /// - `OriginShieldSummary` - Recorded verification decision and audit metadata.
    pub fn evaluate_request_at(
        &self,
        ctx: &mut Context,
        peer_ip: Option<IpAddr>,
        now_secs: u64,
    ) -> OriginShieldSummary {
        let Self { inner } = self;
        let stripe: &OriginShieldTelemetryStripe = inner.telemetry_stripe();
        let _: u64 = stripe.total_requests.fetch_add(1, Ordering::Relaxed);
        let resolved_peer: Option<IpAddr> = ctx
            .try_get_attribute_ref::<IpAddr, &str>(PEER_IP_OVERRIDE_ATTR)
            .copied()
            .or(peer_ip);
        if !inner.enabled {
            let _: u64 = stripe.bypass_disabled.fetch_add(1, Ordering::Relaxed);
            let mut summary: OriginShieldSummary = OriginShieldSummary::default();
            let _: &mut OriginShieldSummary = summary
                .set_decision(OriginShieldDecision::BypassDisabled)
                .set_status_label(SHIELD_STATUS_BYPASS.to_owned())
                .set_applied_mode(inner.mode)
                .set_peer_ip(resolved_peer)
                .set_bypassed(true);
            stash_summary_reusing_slot(ctx, summary.clone());
            return summary;
        }
        let manual_bypass: bool = ctx
            .try_get_attribute_ref::<OriginShieldSummary, &str>(ORIGIN_SHIELD_ATTR)
            .is_some_and(|existing: &OriginShieldSummary| {
                existing.get_decision() == OriginShieldDecision::BypassManual
            });
        if manual_bypass {
            let _: u64 = stripe.bypass_manual.fetch_add(1, Ordering::Relaxed);
            let mut summary: OriginShieldSummary = OriginShieldSummary::default();
            let _: &mut OriginShieldSummary = summary
                .set_decision(OriginShieldDecision::BypassManual)
                .set_status_label(SHIELD_STATUS_BYPASS.to_owned())
                .set_applied_mode(inner.mode)
                .set_peer_ip(resolved_peer)
                .set_bypassed(true);
            stash_summary_reusing_slot(ctx, summary.clone());
            return summary;
        }
        let path: &str = ctx.get_request().get_path().as_str();
        let (effective_mode, effective_action, effective_strip): (
            OriginShieldMode,
            OriginShieldAction,
            bool,
        ) = match inner.route_table.resolve(path) {
            Some(rule) => (
                rule.mode,
                rule.action.unwrap_or(inner.action),
                rule.strip_secret_header
                    .unwrap_or(inner.strip_secret_header),
            ),
            None => (inner.mode, inner.action, inner.strip_secret_header),
        };
        if effective_mode == OriginShieldMode::Exempt {
            let _: u64 = stripe.bypass_exempt_route.fetch_add(1, Ordering::Relaxed);
            let stripped: usize = if effective_strip {
                let headers: &mut RequestHeaders = ctx.get_mut_request().get_mut_headers();
                let s1: usize =
                    strip_request_header_case_insensitive(headers, inner.secret_header.as_str());
                let s2: usize =
                    strip_request_header_case_insensitive(headers, inner.signature_header.as_str());
                s1 + s2
            } else {
                0
            };
            if stripped > 0 {
                let _: u64 = stripe
                    .stripped_request_headers
                    .fetch_add(stripped as u64, Ordering::Relaxed);
            }
            let mut summary: OriginShieldSummary = OriginShieldSummary::default();
            let _: &mut OriginShieldSummary = summary
                .set_decision(OriginShieldDecision::BypassExemptRoute)
                .set_status_label(SHIELD_STATUS_BYPASS.to_owned())
                .set_applied_mode(effective_mode)
                .set_peer_ip(resolved_peer)
                .set_bypassed(true)
                .set_stripped_request_headers(stripped);
            stash_summary_reusing_slot(ctx, summary.clone());
            return summary;
        }
        let check_cidr: bool = mode_requires_cidr(effective_mode);
        let check_secret: bool = mode_requires_secret(effective_mode);
        let (cidr_ok, via_loopback): (bool, bool) = if check_cidr {
            inner.check_peer_cidr(resolved_peer)
        } else {
            (false, false)
        };
        let secret_outcome: SecretCheckOutcome = if check_secret {
            inner.check_request_secret(ctx.get_request(), now_secs)
        } else {
            SecretCheckOutcome::InvalidStatic
        };
        let secret_ok: bool = is_secret_outcome_valid(secret_outcome);
        let used_secondary: bool = secret_outcome == SecretCheckOutcome::SecondaryStatic;
        let used_hmac: bool = secret_outcome == SecretCheckOutcome::ValidHmac;
        let stripped: usize = if effective_strip {
            let headers: &mut RequestHeaders = ctx.get_mut_request().get_mut_headers();
            let s1: usize =
                strip_request_header_case_insensitive(headers, inner.secret_header.as_str());
            let s2: usize =
                strip_request_header_case_insensitive(headers, inner.signature_header.as_str());
            s1 + s2
        } else {
            0
        };
        if stripped > 0 {
            let _: u64 = stripe
                .stripped_request_headers
                .fetch_add(stripped as u64, Ordering::Relaxed);
        }
        let verified: bool = if effective_mode == OriginShieldMode::CidrOnly {
            cidr_ok
        } else if effective_mode == OriginShieldMode::SecretOnly {
            secret_ok
        } else if effective_mode == OriginShieldMode::CidrAndSecret {
            cidr_ok && secret_ok
        } else {
            cidr_ok || secret_ok
        };
        if verified {
            let _: u64 = stripe.verified_requests.fetch_add(1, Ordering::Relaxed);
            if cidr_ok {
                let _: u64 = stripe.verified_cidr.fetch_add(1, Ordering::Relaxed);
                if via_loopback {
                    let _: u64 = stripe.verified_loopback.fetch_add(1, Ordering::Relaxed);
                }
            }
            match secret_outcome {
                SecretCheckOutcome::PrimaryStatic => {
                    let _: u64 = stripe
                        .verified_primary_secret
                        .fetch_add(1, Ordering::Relaxed);
                }
                SecretCheckOutcome::SecondaryStatic => {
                    let _: u64 = stripe
                        .verified_secondary_secret
                        .fetch_add(1, Ordering::Relaxed);
                }
                SecretCheckOutcome::ValidHmac => {
                    let _: u64 = stripe.verified_hmac.fetch_add(1, Ordering::Relaxed);
                }
                _ => {}
            }
            let mut summary: OriginShieldSummary = OriginShieldSummary::default();
            let _: &mut OriginShieldSummary = summary
                .set_decision(OriginShieldDecision::Verified)
                .set_status_label(SHIELD_STATUS_VERIFIED.to_owned())
                .set_applied_mode(effective_mode)
                .set_peer_ip(resolved_peer)
                .set_cidr_matched(cidr_ok)
                .set_secret_matched(secret_ok)
                .set_used_secondary_secret(used_secondary)
                .set_used_hmac(used_hmac)
                .set_monitor_only(inner.monitor_only)
                .set_stripped_request_headers(stripped);
            stash_summary_reusing_slot(ctx, summary.clone());
            return summary;
        }
        let fail_decision: OriginShieldDecision = if check_cidr && !cidr_ok {
            let _: u64 = stripe.rejected_cidr.fetch_add(1, Ordering::Relaxed);
            OriginShieldDecision::RejectedCidr
        } else {
            match secret_outcome {
                SecretCheckOutcome::ExpiredHmac => {
                    let _: u64 = stripe.rejected_hmac_expired.fetch_add(1, Ordering::Relaxed);
                    OriginShieldDecision::RejectedHmacExpired
                }
                SecretCheckOutcome::InvalidHmac => {
                    let _: u64 = stripe.rejected_hmac_invalid.fetch_add(1, Ordering::Relaxed);
                    OriginShieldDecision::RejectedHmacInvalid
                }
                _ => {
                    let _: u64 = stripe.rejected_secret.fetch_add(1, Ordering::Relaxed);
                    OriginShieldDecision::RejectedSecret
                }
            }
        };
        let (final_decision, should_block): (OriginShieldDecision, bool) = if inner.monitor_only {
            let _: u64 = stripe
                .monitor_only_violations
                .fetch_add(1, Ordering::Relaxed);
            (OriginShieldDecision::MonitorViolation, false)
        } else if effective_action == OriginShieldAction::TagOnly {
            let _: u64 = stripe.tagged_only_requests.fetch_add(1, Ordering::Relaxed);
            (fail_decision, false)
        } else {
            let _: u64 = stripe.blocked_responses.fetch_add(1, Ordering::Relaxed);
            (fail_decision, true)
        };
        let mut summary: OriginShieldSummary = OriginShieldSummary::default();
        let _: &mut OriginShieldSummary = summary
            .set_decision(final_decision)
            .set_status_label(SHIELD_STATUS_REJECTED.to_owned())
            .set_applied_mode(effective_mode)
            .set_peer_ip(resolved_peer)
            .set_cidr_matched(cidr_ok)
            .set_secret_matched(secret_ok)
            .set_blocked(should_block)
            .set_monitor_only(inner.monitor_only)
            .set_stripped_request_headers(stripped);
        stash_summary_reusing_slot(ctx, summary.clone());
        summary
    }

    /// Processes outgoing response hygiene (internal server header scrubbing and `X-Origin-Shield` stamping).
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `OriginShieldSummary` - Updated per-request summary.
    pub fn evaluate_response(&self, ctx: &mut Context) -> OriginShieldSummary {
        let Self { inner } = self;
        let stripe: &OriginShieldTelemetryStripe = inner.telemetry_stripe();
        let _: u64 = stripe.total_responses.fetch_add(1, Ordering::Relaxed);
        let mut summary: OriginShieldSummary = ctx
            .try_get_attribute_ref::<OriginShieldSummary, &str>(ORIGIN_SHIELD_ATTR)
            .cloned()
            .unwrap_or_default();
        if !inner.enabled {
            return summary;
        }
        let stripped_resp: usize = strip_response_headers_case_insensitive(
            ctx.get_mut_response().get_mut_headers(),
            &inner.strip_origin_server_headers,
        );
        if stripped_resp > 0 {
            let _: u64 = stripe
                .stripped_response_headers
                .fetch_add(stripped_resp as u64, Ordering::Relaxed);
            let _: &mut OriginShieldSummary = summary.set_stripped_response_headers(stripped_resp);
        }
        if inner.emit_shield_status_header {
            let label: &str = if summary.get_status_label().is_empty() {
                SHIELD_STATUS_BYPASS
            } else {
                summary.get_status_label().as_str()
            };
            let _: &mut Response = ctx
                .get_mut_response()
                .set_header(HEADER_ORIGIN_SHIELD, label);
        }
        stash_summary_reusing_slot(ctx, summary.clone());
        summary
    }

    /// Zero-future synchronous request hook handler returning `None` only when async wire blocking is required.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when admitted/tagged/bypassed, or `None` to emit frozen rejection wire.
    pub(crate) fn process_request_sync(
        &self,
        stream: &mut Stream,
        ctx: &mut Context,
    ) -> Option<Status> {
        let peer_ip: Option<IpAddr> = stream
            .get_peer_addr()
            .ok()
            .map(|addr: SocketAddr| addr.ip());
        let summary: OriginShieldSummary = self.evaluate_request(ctx, peer_ip);
        if summary.get_blocked() {
            let _: &mut Context = ctx.set_attribute(PENDING_BLOCK_ATTR, true);
            return None;
        }
        Some(Status::Continue)
    }

    /// Async request hook path handling frozen wire rejection emission or direct async evaluation.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - [`Status::Reject`] when blocked, or [`Status::Continue`].
    pub(crate) async fn process_request_async(
        &self,
        stream: &mut Stream,
        ctx: &mut Context,
    ) -> Status {
        let pending_block: bool = ctx
            .try_get_attribute_ref::<bool, &str>(PENDING_BLOCK_ATTR)
            .copied()
            .unwrap_or(false);
        let should_block: bool = if pending_block {
            let _: &mut Context = ctx.set_attribute(PENDING_BLOCK_ATTR, false);
            true
        } else {
            let peer_ip: Option<IpAddr> = stream
                .get_peer_addr()
                .ok()
                .map(|addr: SocketAddr| addr.ip());
            self.evaluate_request(ctx, peer_ip).get_blocked()
        };
        if should_block {
            let Self { inner } = self;
            inner.emit_blocked_response(stream, ctx).await;
            return Status::Reject;
        }
        Status::Continue
    }
}

/// Process-wide lifecycle controller and per-request helper methods for [`OriginShieldPlugin`].
impl OriginShieldPlugin {
    /// Compiles `config` and installs the resulting [`OriginShieldEngine`] as the process-wide singleton.
    ///
    /// # Arguments
    ///
    /// - `OriginShieldConfig` - Declarative configuration.
    ///
    /// # Returns
    ///
    /// - `Result<OriginShieldEngine, OriginShieldError>` - Installed engine handle or validation/already-initialized error.
    pub fn init(config: OriginShieldConfig) -> Result<OriginShieldEngine, OriginShieldError> {
        let engine: OriginShieldEngine = OriginShieldEngine::new(config)?;
        Self::init_engine(engine)
    }

    /// Installs an already-compiled [`OriginShieldEngine`] as the process-wide singleton.
    ///
    /// # Arguments
    ///
    /// - `OriginShieldEngine` - Compiled engine instance.
    ///
    /// # Returns
    ///
    /// - `Result<OriginShieldEngine, OriginShieldError>` - Installed engine handle or [`OriginShieldError::AlreadyInitialized`].
    pub fn init_engine(
        engine: OriginShieldEngine,
    ) -> Result<OriginShieldEngine, OriginShieldError> {
        GLOBAL_ENGINE
            .set(engine.clone())
            .map_err(|_: OriginShieldEngine| OriginShieldError::AlreadyInitialized)?;
        Ok(engine)
    }

    /// Installs one of the five enterprise presets as the process-wide singleton.
    ///
    /// # Arguments
    ///
    /// - `OriginShieldPreset` - Enterprise preset identifier.
    ///
    /// # Returns
    ///
    /// - `Result<OriginShieldEngine, OriginShieldError>` - Installed engine handle or [`OriginShieldError::AlreadyInitialized`].
    pub fn init_preset(
        preset: OriginShieldPreset,
    ) -> Result<OriginShieldEngine, OriginShieldError> {
        let engine: OriginShieldEngine = OriginShieldEngine::from_preset(preset);
        Self::init_engine(engine)
    }

    /// Returns a cloned handle to the globally installed [`OriginShieldEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<OriginShieldEngine>` - Installed global engine handle.
    #[inline]
    pub fn engine() -> Option<OriginShieldEngine> {
        GLOBAL_ENGINE.get().cloned()
    }

    /// Retrieves the per-request [`OriginShieldSummary`] recorded on `ctx`, if present.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<OriginShieldSummary>` - Recorded summary for the active request.
    #[inline]
    pub fn summary(ctx: &Context) -> Option<OriginShieldSummary> {
        ctx.try_get_attribute_ref::<OriginShieldSummary, &str>(ORIGIN_SHIELD_ATTR)
            .cloned()
    }

    /// Marks the active request to bypass origin-shield verification.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    #[inline]
    pub fn bypass_request(ctx: &mut Context) {
        let mut summary: OriginShieldSummary = OriginShieldSummary::default();
        let _: &mut OriginShieldSummary = summary
            .set_decision(OriginShieldDecision::BypassManual)
            .set_status_label(SHIELD_STATUS_BYPASS.to_owned())
            .set_bypassed(true);
        stash_summary_reusing_slot(ctx, summary);
    }

    /// Attaches an explicit peer IP address override to `ctx` (for proxy adapters or deterministic testing).
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    /// - `IpAddr` - Peer IP address to evaluate instead of the socket peer address.
    #[inline]
    pub fn set_peer_ip(ctx: &mut Context, peer_ip: IpAddr) {
        let _: &mut Context = ctx.set_attribute(PEER_IP_OVERRIDE_ATTR, peer_ip);
    }

    /// Returns aggregated telemetry counters from the globally installed engine, or zeroes if uninitialized.
    ///
    /// # Returns
    ///
    /// - `OriginShieldStats` - Aggregated global telemetry snapshot.
    #[inline]
    pub fn stats() -> OriginShieldStats {
        match GLOBAL_ENGINE.get() {
            Some(engine) => engine.stats(),
            None => OriginShieldStats::default(),
        }
    }
}

/// Implements [`ServerHook`] for [`OriginShieldRequestHook`] (`#[request_middleware(-169)]`).
impl ServerHook for OriginShieldRequestHook {
    /// Creates a zero-sized request hook instance.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Zero-future synchronous request fast path for verified, bypassed, monitor-only, and tag-only traffic.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when allowed, or `None` when async rejection wire emission is required.
    fn try_handle_sync(stream: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = GLOBAL_ENGINE.get() else {
            return Some(Status::Continue);
        };
        engine.process_request_sync(stream, ctx)
    }

    /// Executes origin-shield verification and emits frozen rejection responses asynchronously when blocked.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - [`Status::Reject`] when blocked, or [`Status::Continue`].
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(engine) = GLOBAL_ENGINE.get() else {
            return Status::Continue;
        };
        engine.process_request_async(stream, ctx).await
    }
}

/// Implements [`ServerHook`] for [`OriginShieldResponseHook`] (`#[response_middleware(-76)]`).
impl ServerHook for OriginShieldResponseHook {
    /// Creates a zero-sized response hook instance.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Zero-future synchronous response fast path stripping internal headers and emitting `X-Origin-Shield`.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = GLOBAL_ENGINE.get() else {
            return Some(Status::Continue);
        };
        let _: OriginShieldSummary = engine.evaluate_response(ctx);
        Some(Status::Continue)
    }

    /// Executes the response hook asynchronously when invoked outside the inline sync fast path.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always [`Status::Continue`].
    async fn handle(self, _: &mut Stream, ctx: &mut Context) -> Status {
        let Some(engine) = GLOBAL_ENGINE.get() else {
            return Status::Continue;
        };
        let _: OriginShieldSummary = engine.evaluate_response(ctx);
        Status::Continue
    }
}
