use super::*;

/// Implements [`Display`] for [`FetchMetadataError`].
impl Display for FetchMetadataError {
    /// Formats a human-readable error message describing the Fetch Metadata failure.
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
            Self::InvalidPathRule(rule) => write!(f, "{ERR_INVALID_PATH_RULE_PREFIX}{rule}"),
            Self::InvalidRejectStatus(code) => {
                write!(f, "{ERR_INVALID_REJECT_STATUS_PREFIX}{code}")
            }
            Self::InvalidHeaderValue(val) => write!(f, "{ERR_INVALID_HEADER_VALUE_PREFIX}{val}"),
            Self::EmptyRuleFilter => f.write_str(ERR_EMPTY_RULE_FILTER),
            Self::AlreadyInitialized => f.write_str(ERR_ALREADY_INITIALIZED),
        }
    }
}

/// Implements [`Error`] for [`FetchMetadataError`].
impl Error for FetchMetadataError {}

/// Inherent implementation of [`FetchSite`].
impl FetchSite {
    /// Parses a `Sec-Fetch-Site` header value using compile-time SIMD ASCII case-insensitive matching.
    ///
    /// # Arguments
    ///
    /// - `&str` - Raw `Sec-Fetch-Site` header string.
    ///
    /// # Returns
    ///
    /// - `Self` - Parsed [`FetchSite`] variant or [`FetchSite::Unknown`].
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        parse_fetch_site_bytes(raw.as_bytes())
    }

    /// Returns the canonical lowercase W3C token string for this [`FetchSite`].
    ///
    /// # Returns
    ///
    /// - `&'static str` - Canonical lowercase token string.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::SameOrigin => TOKEN_SITE_SAME_ORIGIN,
            Self::SameSite => TOKEN_SITE_SAME_SITE,
            Self::CrossSite => TOKEN_SITE_CROSS_SITE,
            Self::None => TOKEN_SITE_NONE,
            Self::Unknown => TOKEN_UNKNOWN,
        }
    }
}

/// Inherent implementation of [`FetchMode`].
impl FetchMode {
    /// Parses a `Sec-Fetch-Mode` header value using compile-time SIMD ASCII case-insensitive matching.
    ///
    /// # Arguments
    ///
    /// - `&str` - Raw `Sec-Fetch-Mode` header string.
    ///
    /// # Returns
    ///
    /// - `Self` - Parsed [`FetchMode`] variant or [`FetchMode::Unknown`].
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        parse_fetch_mode_bytes(raw.as_bytes())
    }

    /// Returns the canonical lowercase W3C token string for this [`FetchMode`].
    ///
    /// # Returns
    ///
    /// - `&'static str` - Canonical lowercase token string.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Navigate => TOKEN_MODE_NAVIGATE,
            Self::Cors => TOKEN_MODE_CORS,
            Self::NoCors => TOKEN_MODE_NO_CORS,
            Self::SameOrigin => TOKEN_MODE_SAME_ORIGIN,
            Self::Websocket => TOKEN_MODE_WEBSOCKET,
            Self::Unknown => TOKEN_UNKNOWN,
        }
    }
}

/// Inherent implementation of [`FetchDest`].
impl FetchDest {
    /// Parses a `Sec-Fetch-Dest` header value using compile-time SIMD ASCII case-insensitive matching.
    ///
    /// # Arguments
    ///
    /// - `&str` - Raw `Sec-Fetch-Dest` header string.
    ///
    /// # Returns
    ///
    /// - `Self` - Parsed [`FetchDest`] variant or [`FetchDest::Unknown`].
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        parse_fetch_dest_bytes(raw.as_bytes())
    }

    /// Returns the canonical lowercase W3C token string for this [`FetchDest`].
    ///
    /// # Returns
    ///
    /// - `&'static str` - Canonical lowercase token string.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Document => TOKEN_DEST_DOCUMENT,
            Self::Object => TOKEN_DEST_OBJECT,
            Self::Embed => TOKEN_DEST_EMBED,
            Self::Iframe => TOKEN_DEST_IFRAME,
            Self::Script => TOKEN_DEST_SCRIPT,
            Self::Image => TOKEN_DEST_IMAGE,
            Self::Style => TOKEN_DEST_STYLE,
            Self::Audio => TOKEN_DEST_AUDIO,
            Self::Video => TOKEN_DEST_VIDEO,
            Self::Font => TOKEN_DEST_FONT,
            Self::Empty => TOKEN_DEST_EMPTY,
            Self::Worker => TOKEN_DEST_WORKER,
            Self::SharedWorker => TOKEN_DEST_SHARED_WORKER,
            Self::ServiceWorker => TOKEN_DEST_SERVICE_WORKER,
            Self::Manifest => TOKEN_DEST_MANIFEST,
            Self::Frame => TOKEN_DEST_FRAME,
            Self::Report => TOKEN_DEST_REPORT,
            Self::Unknown => TOKEN_UNKNOWN,
        }
    }
}

/// Inherent implementation of [`FetchMetadataDecision`].
impl FetchMetadataDecision {
    /// Reports whether this decision allows the request to proceed.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the request is allowed.
    #[must_use]
    pub fn is_allowed(&self) -> bool {
        !self.is_blocked()
    }

    /// Reports whether this decision marks a Fetch Metadata policy violation.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the request violates Fetch Metadata isolation policy.
    #[must_use]
    pub fn is_blocked(&self) -> bool {
        matches!(
            self,
            Self::BlockCrossSite | Self::BlockMissingHeaders | Self::BlockInvalidSite
        )
    }

    /// Returns a stable snake_case identifier for metrics, logs, and diagnostics.
    ///
    /// # Returns
    ///
    /// - `&'static str` - Stable decision label.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::AllowSameOrigin => DECISION_ALLOW_SAME_ORIGIN,
            Self::AllowSameSite => DECISION_ALLOW_SAME_SITE,
            Self::AllowDirectNavigation => DECISION_ALLOW_DIRECT_NAVIGATION,
            Self::AllowNavigation => DECISION_ALLOW_NAVIGATION,
            Self::AllowCorsPreflight => DECISION_ALLOW_CORS_PREFLIGHT,
            Self::AllowMissingHeaders => DECISION_ALLOW_MISSING_HEADERS,
            Self::AllowExemptPath => DECISION_ALLOW_EXEMPT_PATH,
            Self::AllowCustomRule => DECISION_ALLOW_CUSTOM_RULE,
            Self::BlockCrossSite => DECISION_BLOCK_CROSS_SITE,
            Self::BlockMissingHeaders => DECISION_BLOCK_MISSING_HEADERS,
            Self::BlockInvalidSite => DECISION_BLOCK_INVALID_SITE,
        }
    }
}

/// Inherent implementation of [`FetchMetadataHeaders`].
impl FetchMetadataHeaders {
    /// Parses all W3C Fetch Metadata headers directly from an incoming [`Request`].
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    ///
    /// # Returns
    ///
    /// - `Self` - Extracted Fetch Metadata header set.
    #[must_use]
    pub fn from_request(request: &Request) -> Self {
        extract_fetch_metadata_headers(request)
    }
}

/// Inherent implementation of [`FetchMetadataPathRule`].
impl FetchMetadataPathRule {
    /// Creates an exact-path exemption rule matching all HTTP methods by default.
    ///
    /// # Arguments
    ///
    /// - `P` - Exact path starting with `/` (implementing `Into<String>`).
    ///
    /// # Returns
    ///
    /// - `Self` - Exact path exemption rule.
    #[must_use]
    pub fn exact<P>(pattern: P) -> Self
    where
        P: Into<String>,
    {
        Self {
            pattern: pattern.into(),
            match_kind: FetchMetadataPathMatch::Exact,
            methods: METHOD_BIT_ANY,
        }
    }

    /// Creates a segment-bounded prefix exemption rule matching all HTTP methods by default.
    ///
    /// # Arguments
    ///
    /// - `P` - Path prefix starting with `/` (implementing `Into<String>`).
    ///
    /// # Returns
    ///
    /// - `Self` - Segment-bounded prefix exemption rule.
    #[must_use]
    pub fn prefix<P>(pattern: P) -> Self
    where
        P: Into<String>,
    {
        Self {
            pattern: pattern.into(),
            match_kind: FetchMetadataPathMatch::Prefix,
            methods: METHOD_BIT_ANY,
        }
    }

    /// Restricts this exemption rule to the provided HTTP method bitmask (`METHOD_BIT_*`).
    ///
    /// # Arguments
    ///
    /// - `u16` - HTTP method bitmask.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated exemption rule.
    #[must_use]
    pub fn with_methods(mut self, methods: u16) -> Self {
        let _: &mut Self = self.set_methods(methods);
        self
    }
}

/// Implements [`Default`] for [`FetchMetadataAllowRule`].
impl Default for FetchMetadataAllowRule {
    /// Creates a wildcard allow rule matching any HTTP method, mode, destination, and user-activation state.
    ///
    /// # Returns
    ///
    /// - `Self` - Default allow rule.
    fn default() -> Self {
        Self {
            methods: METHOD_BIT_ANY,
            mode: None,
            dest: None,
            require_user: false,
        }
    }
}

/// Inherent implementation of [`FetchMetadataAllowRule`].
impl FetchMetadataAllowRule {
    /// Restricts this cross-site allow rule to the provided HTTP method bitmask (`METHOD_BIT_*`).
    ///
    /// # Arguments
    ///
    /// - `u16` - HTTP method bitmask.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated allow rule.
    #[must_use]
    pub fn with_methods(mut self, methods: u16) -> Self {
        let _: &mut Self = self.set_methods(methods);
        self
    }

    /// Requires a specific `Sec-Fetch-Mode` value for this allow rule to match.
    ///
    /// # Arguments
    ///
    /// - `FetchMode` - Required request mode.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated allow rule.
    #[must_use]
    pub fn with_mode(mut self, mode: FetchMode) -> Self {
        let _: &mut Self = self.set_mode(Some(mode));
        self
    }

    /// Requires a specific `Sec-Fetch-Dest` value for this allow rule to match.
    ///
    /// # Arguments
    ///
    /// - `FetchDest` - Required request destination.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated allow rule.
    #[must_use]
    pub fn with_dest(mut self, dest: FetchDest) -> Self {
        let _: &mut Self = self.set_dest(Some(dest));
        self
    }

    /// Requires `Sec-Fetch-User: ?1` user activation for this allow rule to match.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether user activation is mandatory.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated allow rule.
    #[must_use]
    pub fn with_require_user(mut self, require_user: bool) -> Self {
        let _: &mut Self = self.set_require_user(require_user);
        self
    }
}

/// Implements [`Default`] for [`FetchMetadataConfig`].
impl Default for FetchMetadataConfig {
    /// Creates the recommended W3C Resource Isolation Policy configuration ([`FetchMetadataPreset::StandardNavigation`]).
    ///
    /// # Returns
    ///
    /// - `Self` - Default W3C Fetch Metadata configuration.
    fn default() -> Self {
        Self::from_preset(FetchMetadataPreset::StandardNavigation)
    }
}

/// Inherent implementation of [`FetchMetadataConfig`].
impl FetchMetadataConfig {
    /// Builds a configuration pre-populated from a named [`FetchMetadataPreset`].
    ///
    /// # Arguments
    ///
    /// - `FetchMetadataPreset` - Target security profile preset.
    ///
    /// # Returns
    ///
    /// - `Self` - Preset-configured policy.
    #[must_use]
    pub fn from_preset(preset: FetchMetadataPreset) -> Self {
        let (allow_same_site, allow_top_level_navigation): (bool, bool) = match preset {
            FetchMetadataPreset::Strict | FetchMetadataPreset::ApiOnly => (false, false),
            FetchMetadataPreset::StandardNavigation => (true, true),
        };
        Self {
            mode: FetchMetadataMode::Enforce,
            preset,
            allow_same_site,
            allow_top_level_navigation,
            allow_missing_headers: true,
            allow_cors_preflight: true,
            inject_vary: true,
            exempt_paths: Vec::new(),
            custom_allow_rules: Vec::new(),
            reject_status: DEFAULT_FETCH_METADATA_REJECT_STATUS,
            reject_content_type: DEFAULT_FETCH_METADATA_REJECT_CONTENT_TYPE.to_owned(),
            reject_body: DEFAULT_FETCH_METADATA_REJECT_BODY.to_owned(),
        }
    }

    /// Sets the enforcement mode (`Enforce` or `ReportOnly`).
    ///
    /// # Arguments
    ///
    /// - `FetchMetadataMode` - Desired enforcement mode.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_mode(mut self, mode: FetchMetadataMode) -> Self {
        let _: &mut Self = self.set_mode(mode);
        self
    }

    /// Controls whether `Sec-Fetch-Site: same-site` requests are allowed.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to permit `same-site` requests.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_allow_same_site(mut self, allow: bool) -> Self {
        let _: &mut Self = self.set_allow_same_site(allow);
        self
    }

    /// Controls whether safe cross-site top-level navigations (`GET`/`HEAD`, `navigate`, non-embeddable `dest`) are allowed.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to permit safe top-level navigations.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_allow_top_level_navigation(mut self, allow: bool) -> Self {
        let _: &mut Self = self.set_allow_top_level_navigation(allow);
        self
    }

    /// Controls whether requests omitting `Sec-Fetch-Site` are allowed.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to allow non-Fetch-Metadata clients; `false` to block them.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_allow_missing_headers(mut self, allow: bool) -> Self {
        let _: &mut Self = self.set_allow_missing_headers(allow);
        self
    }

    /// Controls whether CORS preflight `OPTIONS` requests are automatically exempted.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to exempt valid CORS preflights.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_allow_cors_preflight(mut self, allow: bool) -> Self {
        let _: &mut Self = self.set_allow_cors_preflight(allow);
        self
    }

    /// Controls whether [`FetchMetadataResponseHook`] injects/merges `Vary: Sec-Fetch-Dest, Sec-Fetch-Mode, Sec-Fetch-Site`.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to inject/merge `Vary`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_inject_vary(mut self, inject: bool) -> Self {
        let _: &mut Self = self.set_inject_vary(inject);
        self
    }

    /// Appends a path exemption rule (for public assets, webhooks, or OAuth callbacks).
    ///
    /// # Arguments
    ///
    /// - `FetchMetadataPathRule` - Exact or segment-bounded prefix exemption rule.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_exempt_path(mut self, rule: FetchMetadataPathRule) -> Self {
        self.get_mut_exempt_paths().push(rule);
        self
    }

    /// Appends an explicit cross-site allow rule.
    ///
    /// # Arguments
    ///
    /// - `FetchMetadataAllowRule` - Custom cross-site allow rule.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_custom_allow_rule(mut self, rule: FetchMetadataAllowRule) -> Self {
        self.get_mut_custom_allow_rules().push(rule);
        self
    }

    /// Customizes the HTTP rejection status code (`400..=599`), `Content-Type`, and body payload.
    ///
    /// # Arguments
    ///
    /// - `usize` - Rejection HTTP status code (`400..=599`).
    /// - `C` - Rejection `Content-Type` header value (implementing `Into<String>`).
    /// - `B` - Rejection body payload (implementing `Into<String>`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_reject_response<C, B>(mut self, status: usize, content_type: C, body: B) -> Self
    where
        C: Into<String>,
        B: Into<String>,
    {
        let _: &mut Self = self.set_reject_status(status);
        let _: &mut Self = self.set_reject_content_type(content_type.into());
        let _: &mut Self = self.set_reject_body(body.into());
        self
    }
}

/// Inherent implementation of [`FetchMetadataEngine`].
impl FetchMetadataEngine {
    /// Compiles and validates a [`FetchMetadataConfig`] into an immutable zero-allocation hot-path engine.
    ///
    /// # Arguments
    ///
    /// - `FetchMetadataConfig` - Declarative policy configuration.
    ///
    /// # Returns
    ///
    /// - `FetchMetadataResult<Self>` - Compiled engine or validation error.
    pub fn compile(config: FetchMetadataConfig) -> FetchMetadataResult<Self> {
        let reject_status: usize = config.get_reject_status();
        if !(MIN_REJECT_STATUS..=MAX_REJECT_STATUS).contains(&reject_status) {
            return Err(FetchMetadataError::InvalidRejectStatus(reject_status));
        }
        let reject_ct_trimmed: &str = config.get_reject_content_type().trim();
        if reject_ct_trimmed.is_empty() || !is_safe_ascii_bytes(reject_ct_trimmed.as_bytes(), true)
        {
            return Err(FetchMetadataError::InvalidHeaderValue(
                config.get_reject_content_type().clone(),
            ));
        }
        let mut exact_exempt: HashMapXxHash3_64<Box<str>, u16> =
            HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
        let mut prefix_map: HashMap<String, u16> = HashMap::new();
        let mut exempt_methods_union: u16 = 0;
        let mut exempt_first_mask: [u64; 4] = [0u64; 4];
        let mut exempt_has_root: bool = false;
        let mut exact_len_mask: u64 = 0;
        for rule in config.get_exempt_paths() {
            let methods: u16 = rule.get_methods();
            if methods == 0 {
                return Err(FetchMetadataError::EmptyRuleFilter);
            }
            let normalized: String = normalize_path_pattern(rule.get_pattern())?;
            exempt_methods_union |= methods;
            record_exempt_first_byte(&normalized, &mut exempt_first_mask, &mut exempt_has_root);
            match rule.get_match_kind() {
                FetchMetadataPathMatch::Exact => {
                    exact_len_mask |= 1u64 << normalized.len().min(63);
                    let entry: &mut u16 =
                        exact_exempt.entry(normalized.into_boxed_str()).or_insert(0);
                    *entry |= methods;
                }
                FetchMetadataPathMatch::Prefix => {
                    let entry: &mut u16 = prefix_map.entry(normalized).or_insert(0);
                    *entry |= methods;
                }
            }
        }
        let mut prefix_entries: Vec<CompiledPrefixExempt> = prefix_map
            .into_iter()
            .map(|(prefix, methods): (String, u16)| CompiledPrefixExempt {
                prefix: prefix.into_boxed_str(),
                methods,
            })
            .collect();
        prefix_entries.sort_by(
            |left: &CompiledPrefixExempt, right: &CompiledPrefixExempt| {
                right
                    .prefix
                    .len()
                    .cmp(&left.prefix.len())
                    .then_with(|| left.prefix.cmp(&right.prefix))
            },
        );
        let mut custom_allow_rules: Vec<CompiledAllowRule> =
            Vec::with_capacity(config.get_custom_allow_rules().len());
        let mut custom_allow_methods_union: u16 = 0;
        for rule in config.get_custom_allow_rules() {
            let methods: u16 = rule.get_methods();
            if methods == 0 {
                return Err(FetchMetadataError::EmptyRuleFilter);
            }
            custom_allow_methods_union |= methods;
            custom_allow_rules.push(CompiledAllowRule {
                methods,
                mode: rule.get_mode(),
                dest: rule.get_dest(),
                require_user: rule.get_require_user(),
            });
        }
        let (exact_small, exact_exempt): ExactExemptPartition =
            if exact_exempt.len() <= EXACT_LINEAR_THRESHOLD {
                (
                    exact_exempt
                        .into_iter()
                        .collect::<Vec<_>>()
                        .into_boxed_slice(),
                    HashMapXxHash3_64Factory::hash_map_xx_hash3_64(),
                )
            } else {
                (Box::new([]), exact_exempt)
            };
        let inject_vary: bool = config.get_inject_vary();
        let reject_body_bytes: Box<[u8]> = config.get_reject_body().as_bytes().into();
        let prebuilt_reject_wire: Box<[u8]> = build_reject_wire_response(
            reject_status,
            reject_ct_trimmed,
            &reject_body_bytes,
            inject_vary,
            false,
        );
        let prebuilt_reject_wire_head: Box<[u8]> = build_reject_wire_response(
            reject_status,
            reject_ct_trimmed,
            &reject_body_bytes,
            inject_vary,
            true,
        );
        let telemetry: Box<[FetchMetadataTelemetryStripe; TELEMETRY_STRIPES]> =
            Box::new(from_fn(|_: usize| FetchMetadataTelemetryStripe::default()));
        Ok(Self {
            inner: Arc::new(FetchMetadataEngineInner {
                mode: config.get_mode(),
                preset: config.get_preset(),
                allow_same_site: config.get_allow_same_site(),
                allow_top_level_navigation: config.get_allow_top_level_navigation(),
                allow_missing_headers: config.get_allow_missing_headers(),
                allow_cors_preflight: config.get_allow_cors_preflight(),
                inject_vary,
                exact_small,
                exact_exempt,
                exact_len_mask,
                prefix_exempt: prefix_entries.into_boxed_slice(),
                exempt_methods_union,
                exempt_first_mask,
                exempt_has_root,
                custom_allow_rules: custom_allow_rules.into_boxed_slice(),
                custom_allow_methods_union,
                reject_status,
                reject_content_type: reject_ct_trimmed.into(),
                reject_body: reject_body_bytes,
                prebuilt_reject_wire,
                prebuilt_reject_wire_head,
                telemetry,
            }),
        })
    }

    /// Returns the active enforcement mode (`Enforce` or `ReportOnly`).
    ///
    /// # Returns
    ///
    /// - `FetchMetadataMode` - Configured enforcement mode.
    #[must_use]
    pub fn mode(&self) -> FetchMetadataMode {
        let Self { inner } = self;
        inner.mode
    }

    /// Returns the base policy preset used to construct this engine.
    ///
    /// # Returns
    ///
    /// - `FetchMetadataPreset` - Configured preset.
    #[must_use]
    pub fn preset(&self) -> FetchMetadataPreset {
        let Self { inner } = self;
        inner.preset
    }

    /// Evaluates a [`Request`] against the compiled W3C Fetch Metadata policy without heap allocation.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    ///
    /// # Returns
    ///
    /// - `(FetchMetadataDecision, FetchMetadataHeaders)` - Policy decision and parsed header set.
    #[must_use]
    pub fn evaluate(&self, request: &Request) -> (FetchMetadataDecision, FetchMetadataHeaders) {
        let Self { inner } = self;
        let method_bit: u16 = method_to_bit(request.get_method());
        let check_preflight: bool = inner.allow_cors_preflight && method_bit == METHOD_BIT_OPTIONS;
        let (headers, is_preflight): (FetchMetadataHeaders, bool) =
            extract_fetch_metadata_and_preflight(request, check_preflight);
        let decision: FetchMetadataDecision =
            self.classify_request(request, method_bit, headers, is_preflight);
        let stripe: &FetchMetadataTelemetryStripe =
            &inner.telemetry[current_telemetry_stripe_index()];
        match decision {
            FetchMetadataDecision::AllowSameOrigin => {
                stripe.allowed_same_origin.fetch_add(1, Ordering::Relaxed);
            }
            FetchMetadataDecision::AllowSameSite => {
                stripe.allowed_same_site.fetch_add(1, Ordering::Relaxed);
            }
            FetchMetadataDecision::AllowDirectNavigation => {
                stripe.allowed_direct.fetch_add(1, Ordering::Relaxed);
            }
            FetchMetadataDecision::AllowNavigation => {
                stripe.allowed_navigation.fetch_add(1, Ordering::Relaxed);
            }
            FetchMetadataDecision::AllowCorsPreflight => {
                stripe.allowed_preflight.fetch_add(1, Ordering::Relaxed);
            }
            FetchMetadataDecision::AllowMissingHeaders => {
                stripe.allowed_missing.fetch_add(1, Ordering::Relaxed);
            }
            FetchMetadataDecision::AllowExemptPath => {
                stripe.allowed_exempt.fetch_add(1, Ordering::Relaxed);
            }
            FetchMetadataDecision::AllowCustomRule => {
                stripe.allowed_custom.fetch_add(1, Ordering::Relaxed);
            }
            FetchMetadataDecision::BlockCrossSite
            | FetchMetadataDecision::BlockMissingHeaders
            | FetchMetadataDecision::BlockInvalidSite => match inner.mode {
                FetchMetadataMode::Enforce => {
                    stripe.blocked_enforced.fetch_add(1, Ordering::Relaxed);
                }
                FetchMetadataMode::ReportOnly => {
                    stripe.blocked_report_only.fetch_add(1, Ordering::Relaxed);
                }
            },
        }
        (decision, headers)
    }

    /// Evaluates pure policy rules for `request`, `method_bit`, parsed `headers`, and CORS preflight flag.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    /// - `u16` - Precomputed `METHOD_BIT_*` flag for the request method.
    /// - `FetchMetadataHeaders` - Parsed Fetch Metadata headers.
    /// - `bool` - Whether the request carried valid CORS preflight headers.
    ///
    /// # Returns
    ///
    /// - `FetchMetadataDecision` - Policy decision.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    fn classify_request(
        &self,
        request: &Request,
        method_bit: u16,
        headers: FetchMetadataHeaders,
        is_preflight: bool,
    ) -> FetchMetadataDecision {
        let Self { inner } = self;
        if (inner.exempt_methods_union & method_bit) != 0
            && self.is_path_exempt(request.get_path(), method_bit)
        {
            return FetchMetadataDecision::AllowExemptPath;
        }
        if is_preflight {
            return FetchMetadataDecision::AllowCorsPreflight;
        }
        let Some(site) = headers.get_site() else {
            return if inner.allow_missing_headers {
                FetchMetadataDecision::AllowMissingHeaders
            } else {
                FetchMetadataDecision::BlockMissingHeaders
            };
        };
        match site {
            FetchSite::SameOrigin => FetchMetadataDecision::AllowSameOrigin,
            FetchSite::None => FetchMetadataDecision::AllowDirectNavigation,
            FetchSite::SameSite => {
                if inner.allow_same_site {
                    FetchMetadataDecision::AllowSameSite
                } else {
                    self.evaluate_cross_site(method_bit, headers)
                }
            }
            FetchSite::CrossSite => self.evaluate_cross_site(method_bit, headers),
            FetchSite::Unknown => FetchMetadataDecision::BlockInvalidSite,
        }
    }

    /// Evaluates top-level navigation and custom allow rules for cross-site (or disallowed same-site) requests.
    ///
    /// # Arguments
    ///
    /// - `u16` - Precomputed `METHOD_BIT_*` flag.
    /// - `FetchMetadataHeaders` - Parsed Fetch Metadata headers.
    ///
    /// # Returns
    ///
    /// - `FetchMetadataDecision` - Navigation allow, custom rule allow, or cross-site block.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    fn evaluate_cross_site(
        &self,
        method_bit: u16,
        headers: FetchMetadataHeaders,
    ) -> FetchMetadataDecision {
        let Self { inner } = self;
        let is_safe_nav_method: bool = (method_bit & (METHOD_BIT_GET | METHOD_BIT_HEAD)) != 0;
        if inner.allow_top_level_navigation
            && is_safe_nav_method
            && headers.get_mode() == Some(FetchMode::Navigate)
            && !headers.get_dest().is_some_and(is_forbidden_nav_dest)
        {
            return FetchMetadataDecision::AllowNavigation;
        }
        if (inner.custom_allow_methods_union & method_bit) != 0 {
            for rule in &inner.custom_allow_rules {
                if (rule.methods & method_bit) == 0 {
                    continue;
                }
                if let Some(req_mode) = rule.mode
                    && headers.get_mode() != Some(req_mode)
                {
                    continue;
                }
                if let Some(req_dest) = rule.dest
                    && headers.get_dest() != Some(req_dest)
                {
                    continue;
                }
                if rule.require_user && !headers.get_user_activated() {
                    continue;
                }
                return FetchMetadataDecision::AllowCustomRule;
            }
        }
        FetchMetadataDecision::BlockCrossSite
    }

    /// Checks whether `raw_path` and `method_bit` match any compiled exact or segment-bounded prefix exemption.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    /// - `u16` - Precomputed `METHOD_BIT_*` flag.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when exempted.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    fn is_path_exempt(&self, raw_path: &str, method_bit: u16) -> bool {
        let Self { inner } = self;
        let raw_bytes: &[u8] = raw_path.as_bytes();
        let normalized: &str =
            if raw_bytes.len() > 1 && raw_bytes[raw_bytes.len() - 1] == BYTE_SLASH {
                let trimmed: &str = raw_path.trim_end_matches(ROOT_PATH);
                if trimmed.is_empty() {
                    ROOT_PATH
                } else {
                    trimmed
                }
            } else {
                raw_path
            };
        if !inner.exempt_has_root {
            let nbytes: &[u8] = normalized.as_bytes();
            if nbytes.len() < 2
                || (inner.exempt_first_mask[(nbytes[1] >> 6) as usize] & (1u64 << (nbytes[1] & 63)))
                    == 0
            {
                return false;
            }
        }
        if (inner.exact_len_mask & (1u64 << normalized.len().min(63))) != 0 {
            if !inner.exact_small.is_empty() {
                for (pattern, allowed_methods) in inner.exact_small.iter() {
                    if pattern.as_ref() == normalized {
                        if (allowed_methods & method_bit) != 0 {
                            return true;
                        }
                        break;
                    }
                }
            } else if let Some(&allowed_methods) = inner.exact_exempt.get(normalized)
                && (allowed_methods & method_bit) != 0
            {
                return true;
            }
        }
        for entry in &inner.prefix_exempt {
            if (entry.methods & method_bit) != 0
                && prefix_matches_segment(normalized, &entry.prefix)
            {
                return true;
            }
        }
        false
    }

    /// Evaluates a request synchronously on the hot path, staging a rejection marker only when `Enforce` blocks it.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when allowed or `ReportOnly`; `None` when `Enforce` requires wire rejection.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn process_request_sync(&self, ctx: &mut Context) -> Option<Status> {
        let Self { inner } = self;
        let (decision, headers): (FetchMetadataDecision, FetchMetadataHeaders) =
            self.evaluate(ctx.get_request());
        put_fetch_metadata_attrs(ctx, decision, headers);
        if decision.is_allowed() || inner.mode == FetchMetadataMode::ReportOnly {
            return Some(Status::Continue);
        }
        store_reject_pending(ctx);
        None
    }

    /// Completes asynchronous request hook dispatch, sending a prebuilt rejection wire response when blocked.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - [`Status::Reject`] after sending the rejection response, or [`Status::Continue`].
    pub(crate) async fn process_request_async(
        &self,
        stream: &mut Stream,
        ctx: &mut Context,
    ) -> Status {
        let Self { inner } = self;
        if take_reject_pending(ctx) {
            self.send_reject(stream, ctx).await;
            return Status::Reject;
        }
        let (decision, headers): (FetchMetadataDecision, FetchMetadataHeaders) =
            self.evaluate(ctx.get_request());
        put_fetch_metadata_attrs(ctx, decision, headers);
        if decision.is_allowed() || inner.mode == FetchMetadataMode::ReportOnly {
            return Status::Continue;
        }
        self.send_reject(stream, ctx).await;
        Status::Reject
    }

    /// Sends the rejection response via frozen HTTP/1.1 wire bytes (full or `HEAD`) or HTTP/2 and HTTP/3 fallback framing.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    #[cold]
    #[inline(never)]
    pub(crate) async fn send_reject(&self, stream: &mut Stream, ctx: &mut Context) {
        let Self { inner } = self;
        if ctx.get_request().get_version().is_http1_1() {
            let wire: &[u8] = if ctx.get_request().get_method().is_head() {
                &inner.prebuilt_reject_wire_head
            } else {
                &inner.prebuilt_reject_wire
            };
            let _: Result<(), ResponseError> = stream.try_send(wire).await;
            return;
        }
        let response: &mut Response = ctx.get_mut_response();
        let _: &mut Response = response
            .set_status_code(inner.reject_status)
            .set_header(CONTENT_TYPE, &inner.reject_content_type)
            .set_body(&inner.reject_body);
        if inner.inject_vary {
            let _: bool = merge_fetch_metadata_vary(response);
        }
        let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
    }

    /// Synchronously injects or merges `Vary: Sec-Fetch-Dest, Sec-Fetch-Mode, Sec-Fetch-Site` on the response.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always [`Status::Continue`].
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn process_response_sync(&self, ctx: &mut Context) -> Status {
        let Self { inner } = self;
        if inner.inject_vary && merge_fetch_metadata_vary(ctx.get_mut_response()) {
            let stripe: &FetchMetadataTelemetryStripe =
                &inner.telemetry[current_telemetry_stripe_index()];
            stripe.vary_injected.fetch_add(1, Ordering::Relaxed);
        }
        Status::Continue
    }

    /// Aggregates lock-free atomic telemetry counters across all 32 cache-line-aligned stripes.
    ///
    /// # Returns
    ///
    /// - `FetchMetadataMetricsSnapshot` - Summed telemetry snapshot.
    #[must_use]
    pub fn metrics(&self) -> FetchMetadataMetricsSnapshot {
        let Self { inner } = self;
        let mut snap: FetchMetadataMetricsSnapshot = FetchMetadataMetricsSnapshot::default();
        for stripe in inner.telemetry.iter() {
            snap.allowed_same_origin += stripe.allowed_same_origin.load(Ordering::Relaxed);
            snap.allowed_same_site += stripe.allowed_same_site.load(Ordering::Relaxed);
            snap.allowed_direct += stripe.allowed_direct.load(Ordering::Relaxed);
            snap.allowed_navigation += stripe.allowed_navigation.load(Ordering::Relaxed);
            snap.allowed_preflight += stripe.allowed_preflight.load(Ordering::Relaxed);
            snap.allowed_missing += stripe.allowed_missing.load(Ordering::Relaxed);
            snap.allowed_exempt += stripe.allowed_exempt.load(Ordering::Relaxed);
            snap.allowed_custom += stripe.allowed_custom.load(Ordering::Relaxed);
            snap.blocked_enforced += stripe.blocked_enforced.load(Ordering::Relaxed);
            snap.blocked_report_only += stripe.blocked_report_only.load(Ordering::Relaxed);
            snap.vary_injected += stripe.vary_injected.load(Ordering::Relaxed);
        }
        snap.total_requests = snap.allowed_same_origin
            + snap.allowed_same_site
            + snap.allowed_direct
            + snap.allowed_navigation
            + snap.allowed_preflight
            + snap.allowed_missing
            + snap.allowed_exempt
            + snap.allowed_custom
            + snap.blocked_enforced
            + snap.blocked_report_only;
        snap
    }
}

/// Inherent implementation of [`FetchMetadataPlugin`].
impl FetchMetadataPlugin {
    /// Compiles `config` and installs the process-wide singleton [`FetchMetadataEngine`].
    ///
    /// # Arguments
    ///
    /// - `FetchMetadataConfig` - Declarative Fetch Metadata configuration.
    ///
    /// # Returns
    ///
    /// - `FetchMetadataResult<FetchMetadataEngine>` - Installed engine handle or validation/re-init error.
    pub fn init(config: FetchMetadataConfig) -> FetchMetadataResult<FetchMetadataEngine> {
        let engine: FetchMetadataEngine = FetchMetadataEngine::compile(config)?;
        GLOBAL_FETCH_METADATA_ENGINE
            .set(engine.clone())
            .map_err(|_: FetchMetadataEngine| FetchMetadataError::AlreadyInitialized)?;
        Ok(engine)
    }

    /// Returns a cloned handle to the installed process-wide [`FetchMetadataEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<FetchMetadataEngine>` - Cloned engine handle or `None`.
    #[must_use]
    pub fn get() -> Option<FetchMetadataEngine> {
        GLOBAL_FETCH_METADATA_ENGINE.get().cloned()
    }

    /// Reports whether [`FetchMetadataPlugin::init`] has been called in this process.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when initialized.
    #[must_use]
    pub fn is_initialized() -> bool {
        GLOBAL_FETCH_METADATA_ENGINE.get().is_some()
    }

    /// Returns an aggregated telemetry snapshot from the installed engine, if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<FetchMetadataMetricsSnapshot>` - Telemetry snapshot or `None`.
    #[must_use]
    pub fn metrics() -> Option<FetchMetadataMetricsSnapshot> {
        GLOBAL_FETCH_METADATA_ENGINE
            .get()
            .map(FetchMetadataEngine::metrics)
    }

    /// Reads the [`FetchMetadataDecision`] recorded on `ctx` by [`FetchMetadataRequestHook`], if any.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<FetchMetadataDecision>` - Recorded decision or `None`.
    #[must_use]
    pub fn decision(ctx: &Context) -> Option<FetchMetadataDecision> {
        find_attr_ref(ctx.get_attributes(), ATTR_DECISION_MAP_KEY)
            .and_then(|slot: &ArcAnySendSync| slot.downcast_ref::<FetchMetadataDecision>().copied())
    }

    /// Reads the [`FetchMetadataHeaders`] parsed onto `ctx` by [`FetchMetadataRequestHook`], if any.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<FetchMetadataHeaders>` - Parsed headers or `None`.
    #[must_use]
    pub fn headers(ctx: &Context) -> Option<FetchMetadataHeaders> {
        find_attr_ref(ctx.get_attributes(), ATTR_HEADERS_MAP_KEY)
            .and_then(|slot: &ArcAnySendSync| slot.downcast_ref::<FetchMetadataHeaders>().copied())
    }
}

/// Implements [`ServerHook`] for [`FetchMetadataRequestHook`] (`#[request_middleware(-122)]`).
impl ServerHook for FetchMetadataRequestHook {
    /// Executes the zero-future synchronous request fast path when initialized.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane connection stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when unconfigured, allowed, or `ReportOnly`; `None` when blocked under `Enforce`.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        match GLOBAL_FETCH_METADATA_ENGINE.get() {
            Some(engine) => engine.process_request_sync(ctx),
            None => Some(Status::Continue),
        }
    }

    /// Constructs a stateless request hook instance.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane connection stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    #[inline(always)]
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Asynchronous hook completion flushing frozen rejection wire bytes or evaluating direct invocations.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active Hyperlane connection stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Status` - [`Status::Reject`] when blocked; [`Status::Continue`] otherwise.
    #[inline(always)]
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        match GLOBAL_FETCH_METADATA_ENGINE.get() {
            Some(engine) => engine.process_request_async(stream, ctx).await,
            None => Status::Continue,
        }
    }
}

/// Implements [`ServerHook`] for [`FetchMetadataResponseHook`] (`#[response_middleware(-39)]`).
impl ServerHook for FetchMetadataResponseHook {
    /// Executes the zero-future synchronous response fast path injecting or merging `Vary`.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane connection stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        match GLOBAL_FETCH_METADATA_ENGINE.get() {
            Some(engine) => Some(engine.process_response_sync(ctx)),
            None => Some(Status::Continue),
        }
    }

    /// Constructs a stateless response hook instance.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane connection stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    #[inline(always)]
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Asynchronous fallback delegating to [`Self::try_handle_sync`].
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active Hyperlane connection stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always [`Status::Continue`].
    #[inline(always)]
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let _: Option<Status> = Self::try_handle_sync(stream, ctx);
        Status::Continue
    }
}
