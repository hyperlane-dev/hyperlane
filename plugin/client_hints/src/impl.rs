use super::*;

/// Inherent helpers for [`ClientHint`].
impl ClientHint {
    /// Returns the canonical HTTP header token name for this client hint.
    ///
    /// # Returns
    ///
    /// - `&str` - Canonical RFC 8942 header token string.
    #[inline(always)]
    pub fn as_header_name(&self) -> &str {
        match self {
            Self::SecChUa => HINT_SEC_CH_UA,
            Self::SecChUaMobile => HINT_SEC_CH_UA_MOBILE,
            Self::SecChUaPlatform => HINT_SEC_CH_UA_PLATFORM,
            Self::SecChUaPlatformVersion => HINT_SEC_CH_UA_PLATFORM_VERSION,
            Self::SecChUaArch => HINT_SEC_CH_UA_ARCH,
            Self::SecChUaBitness => HINT_SEC_CH_UA_BITNESS,
            Self::SecChUaModel => HINT_SEC_CH_UA_MODEL,
            Self::SecChUaFullVersionList => HINT_SEC_CH_UA_FULL_VERSION_LIST,
            Self::SecChPrefersColorScheme => HINT_SEC_CH_PREFERS_COLOR_SCHEME,
            Self::SecChPrefersReducedMotion => HINT_SEC_CH_PREFERS_REDUCED_MOTION,
            Self::Dpr => HINT_DPR,
            Self::Width => HINT_WIDTH,
            Self::ViewportWidth => HINT_VIEWPORT_WIDTH,
            Self::DeviceMemory => HINT_DEVICE_MEMORY,
            Self::SaveData => HINT_SAVE_DATA,
            Self::Rtt => HINT_RTT,
            Self::Downlink => HINT_DOWNLINK,
            Self::Ect => HINT_ECT,
            Self::Custom(name) => name.as_ref(),
        }
    }

    /// Reports whether this client hint is classified as high-entropy requiring explicit `Accept-CH` opt-in.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` for high-entropy hints; `false` for low-entropy default hints (`Sec-CH-UA`, `Sec-CH-UA-Mobile`, `Sec-CH-UA-Platform`, `Save-Data`).
    #[inline(always)]
    pub fn is_high_entropy(&self) -> bool {
        !matches!(
            self,
            Self::SecChUa | Self::SecChUaMobile | Self::SecChUaPlatform | Self::SaveData
        )
    }

    /// Parses a header token name (case-insensitively) into a known [`ClientHint`] variant or [`ClientHint::Custom`].
    ///
    /// # Arguments
    ///
    /// - `&str` - Candidate HTTP client hint header name.
    ///
    /// # Returns
    ///
    /// - `Option<Self>` - Matched or custom hint, or `None` when the token is syntactically invalid.
    pub fn parse_header_name(name: &str) -> Option<Self> {
        let trimmed: &str = name.trim_ascii();
        if !is_valid_hint_token(trimmed) {
            return None;
        }
        if trimmed.eq_ignore_ascii_case(HINT_SEC_CH_UA) {
            Some(Self::SecChUa)
        } else if trimmed.eq_ignore_ascii_case(HINT_SEC_CH_UA_MOBILE) {
            Some(Self::SecChUaMobile)
        } else if trimmed.eq_ignore_ascii_case(HINT_SEC_CH_UA_PLATFORM) {
            Some(Self::SecChUaPlatform)
        } else if trimmed.eq_ignore_ascii_case(HINT_SEC_CH_UA_PLATFORM_VERSION) {
            Some(Self::SecChUaPlatformVersion)
        } else if trimmed.eq_ignore_ascii_case(HINT_SEC_CH_UA_ARCH) {
            Some(Self::SecChUaArch)
        } else if trimmed.eq_ignore_ascii_case(HINT_SEC_CH_UA_BITNESS) {
            Some(Self::SecChUaBitness)
        } else if trimmed.eq_ignore_ascii_case(HINT_SEC_CH_UA_MODEL) {
            Some(Self::SecChUaModel)
        } else if trimmed.eq_ignore_ascii_case(HINT_SEC_CH_UA_FULL_VERSION_LIST) {
            Some(Self::SecChUaFullVersionList)
        } else if trimmed.eq_ignore_ascii_case(HINT_SEC_CH_PREFERS_COLOR_SCHEME) {
            Some(Self::SecChPrefersColorScheme)
        } else if trimmed.eq_ignore_ascii_case(HINT_SEC_CH_PREFERS_REDUCED_MOTION) {
            Some(Self::SecChPrefersReducedMotion)
        } else if trimmed.eq_ignore_ascii_case(HINT_DPR) {
            Some(Self::Dpr)
        } else if trimmed.eq_ignore_ascii_case(HINT_WIDTH) {
            Some(Self::Width)
        } else if trimmed.eq_ignore_ascii_case(HINT_VIEWPORT_WIDTH) {
            Some(Self::ViewportWidth)
        } else if trimmed.eq_ignore_ascii_case(HINT_DEVICE_MEMORY) {
            Some(Self::DeviceMemory)
        } else if trimmed.eq_ignore_ascii_case(HINT_SAVE_DATA) {
            Some(Self::SaveData)
        } else if trimmed.eq_ignore_ascii_case(HINT_RTT) {
            Some(Self::Rtt)
        } else if trimmed.eq_ignore_ascii_case(HINT_DOWNLINK) {
            Some(Self::Downlink)
        } else if trimmed.eq_ignore_ascii_case(HINT_ECT) {
            Some(Self::Ect)
        } else {
            Some(Self::Custom(Arc::from(trimmed)))
        }
    }
}

/// Formats [`ClientHint`] as its canonical HTTP header token.
impl Display for ClientHint {
    /// Writes the canonical header name to `f`.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_header_name())
    }
}

/// Inherent helpers for [`EffectiveConnectionType`].
impl EffectiveConnectionType {
    /// Returns the lowercase wire token (`"slow-2g"`, `"2g"`, `"3g"`, `"4g"`).
    ///
    /// # Returns
    ///
    /// - `&'static str` - Canonical ECT token.
    #[inline(always)]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Slow2G => ECT_SLOW_2G,
            Self::TwoG => ECT_2G,
            Self::ThreeG => ECT_3G,
            Self::FourG => ECT_4G,
        }
    }

    /// Parses an `ECT` header value (quoted or unquoted, ASCII case-insensitive).
    ///
    /// # Arguments
    ///
    /// - `&str` - Raw `ECT` header value.
    ///
    /// # Returns
    ///
    /// - `Option<Self>` - Parsed connection type, or `None` when unrecognized.
    #[inline]
    pub fn parse(raw: &str) -> Option<Self> {
        let val: &str = unquote_sf_string(raw);
        if val.eq_ignore_ascii_case(ECT_4G) {
            Some(Self::FourG)
        } else if val.eq_ignore_ascii_case(ECT_3G) {
            Some(Self::ThreeG)
        } else if val.eq_ignore_ascii_case(ECT_2G) {
            Some(Self::TwoG)
        } else if val.eq_ignore_ascii_case(ECT_SLOW_2G) {
            Some(Self::Slow2G)
        } else {
            None
        }
    }
}

/// Formats [`EffectiveConnectionType`] as its canonical wire token.
impl Display for EffectiveConnectionType {
    /// Writes the canonical ECT string to `f`.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Inherent helpers for [`ColorSchemePreference`].
impl ColorSchemePreference {
    /// Returns the canonical lowercase preference token (`"light"`, `"dark"`, `"no-preference"`).
    ///
    /// # Returns
    ///
    /// - `&'static str` - Canonical color scheme token.
    #[inline(always)]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Light => COLOR_LIGHT,
            Self::Dark => COLOR_DARK,
            Self::NoPreference => PREF_NO_PREFERENCE,
        }
    }
}

/// Formats [`ColorSchemePreference`] as its canonical preference token.
impl Display for ColorSchemePreference {
    /// Writes the color scheme preference token to `f`.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Inherent helpers for [`ReducedMotionPreference`].
impl ReducedMotionPreference {
    /// Returns the canonical lowercase preference token (`"reduce"`, `"no-preference"`).
    ///
    /// # Returns
    ///
    /// - `&'static str` - Canonical reduced-motion token.
    #[inline(always)]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Reduce => MOTION_REDUCE,
            Self::NoPreference => PREF_NO_PREFERENCE,
        }
    }
}

/// Formats [`ReducedMotionPreference`] as its canonical preference token.
impl Display for ReducedMotionPreference {
    /// Writes the reduced-motion preference token to `f`.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Formats [`ClientHintsError`] as a human-readable error message.
impl Display for ClientHintsError {
    /// Writes the diagnostic description of this error to `f`.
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
            Self::InvalidHintName(name) => write!(f, "{ERR_INVALID_HINT_PREFIX}{name}"),
            Self::InvalidPathPrefix(prefix) => write!(f, "{ERR_INVALID_PATH_PREFIX}{prefix}"),
            Self::AlreadyInitialized => f.write_str(ERR_ALREADY_INITIALIZED),
        }
    }
}

/// Implements [`Error`] for [`ClientHintsError`].
impl Error for ClientHintsError {}

/// Builder constructors for [`ClientHintsPathRule`].
impl ClientHintsPathRule {
    /// Creates a segment-bounded path override rule advertising `accept_ch` hints.
    ///
    /// # Arguments
    ///
    /// - `S` - Path prefix starting with `'/'` (for example `"/images"`).
    /// - `I` - Client hints to advertise in `Accept-CH` for matching paths.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed path override rule.
    pub fn new<S, I>(path_prefix: S, accept_ch: I) -> Self
    where
        S: Into<String>,
        I: IntoIterator<Item = ClientHint>,
    {
        Self {
            path_prefix: path_prefix.into(),
            accept_ch: accept_ch.into_iter().collect(),
            critical_ch: Vec::new(),
            lifetime_secs: None,
            bypass: false,
        }
    }

    /// Creates a bypass path rule suppressing Client Hints response headers and `Vary` merging under `path_prefix`.
    ///
    /// # Arguments
    ///
    /// - `S` - Path prefix starting with `'/'` (for example `"/health"`).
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
            accept_ch: Vec::new(),
            critical_ch: Vec::new(),
            lifetime_secs: None,
            bypass: true,
        }
    }

    /// Configures `Critical-CH` hints for this path override rule.
    ///
    /// # Arguments
    ///
    /// - `I` - Critical client hints.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    pub fn with_critical_ch<I>(mut self, hints: I) -> Self
    where
        I: IntoIterator<Item = ClientHint>,
    {
        self.set_critical_ch(hints.into_iter().collect());
        self
    }

    /// Configures optional legacy `Accept-CH-Lifetime` seconds for this path override rule.
    ///
    /// # Arguments
    ///
    /// - `Option<u64>` - Lifetime duration in seconds, or `None` to omit.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    #[inline]
    pub fn with_lifetime_secs(mut self, secs: Option<u64>) -> Self {
        self.set_lifetime_secs(secs);
        self
    }
}

/// Default RFC 8942 configuration using [`ClientHintsPreset::Standard`].
impl Default for ClientHintsConfig {
    /// Constructs the [`ClientHintsPreset::Standard`] configuration.
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self::standard()
    }
}

/// Preset constructors and fluent builders for [`ClientHintsConfig`].
impl ClientHintsConfig {
    /// Builds a configuration matching `preset`.
    ///
    /// # Arguments
    ///
    /// - `ClientHintsPreset` - Preset policy profile.
    ///
    /// # Returns
    ///
    /// - `Self` - Preset configuration.
    pub fn from_preset(preset: ClientHintsPreset) -> Self {
        match preset {
            ClientHintsPreset::Standard => Self::standard(),
            ClientHintsPreset::ResponsiveMedia => Self::responsive_media(),
            ClientHintsPreset::UserAgentHighEntropy => Self::user_agent_high_entropy(),
            ClientHintsPreset::Minimal => Self::minimal(),
        }
    }

    /// Balanced standard preset advertising low-entropy UA, color scheme, DPR, viewport width, and `Save-Data`.
    ///
    /// # Returns
    ///
    /// - `Self` - Standard Client Hints configuration.
    pub fn standard() -> Self {
        Self {
            accept_ch: vec![
                ClientHint::SecChUa,
                ClientHint::SecChUaMobile,
                ClientHint::SecChUaPlatform,
                ClientHint::SecChPrefersColorScheme,
                ClientHint::Dpr,
                ClientHint::ViewportWidth,
                ClientHint::SaveData,
            ],
            critical_ch: Vec::new(),
            lifetime_secs: None,
            merge_vary: true,
            vary_hints: Vec::new(),
            only_on_https: false,
            trust_forwarded_proto: true,
            skip_if_present: true,
            parse_request_hints: true,
            path_rules: Vec::new(),
        }
    }

    /// Responsive media delivery preset advertising `DPR`, `Width`, `Viewport-Width`, `Device-Memory`, `Save-Data`, `ECT`, `Downlink`, and `RTT`.
    ///
    /// # Returns
    ///
    /// - `Self` - Responsive media Client Hints configuration.
    pub fn responsive_media() -> Self {
        Self {
            accept_ch: vec![
                ClientHint::Dpr,
                ClientHint::Width,
                ClientHint::ViewportWidth,
                ClientHint::DeviceMemory,
                ClientHint::SaveData,
                ClientHint::Ect,
                ClientHint::Downlink,
                ClientHint::Rtt,
            ],
            critical_ch: vec![ClientHint::Dpr, ClientHint::ViewportWidth],
            lifetime_secs: Some(DEFAULT_ACCEPT_CH_LIFETIME_SECS),
            merge_vary: true,
            vary_hints: Vec::new(),
            only_on_https: false,
            trust_forwarded_proto: true,
            skip_if_present: true,
            parse_request_hints: true,
            path_rules: Vec::new(),
        }
    }

    /// High-entropy User-Agent preset advertising all `Sec-CH-UA*` attributes.
    ///
    /// # Returns
    ///
    /// - `Self` - High-entropy User-Agent Client Hints configuration.
    pub fn user_agent_high_entropy() -> Self {
        Self {
            accept_ch: vec![
                ClientHint::SecChUa,
                ClientHint::SecChUaMobile,
                ClientHint::SecChUaPlatform,
                ClientHint::SecChUaPlatformVersion,
                ClientHint::SecChUaArch,
                ClientHint::SecChUaBitness,
                ClientHint::SecChUaModel,
                ClientHint::SecChUaFullVersionList,
            ],
            critical_ch: vec![ClientHint::SecChUaPlatformVersion, ClientHint::SecChUaArch],
            lifetime_secs: None,
            merge_vary: true,
            vary_hints: Vec::new(),
            only_on_https: true,
            trust_forwarded_proto: true,
            skip_if_present: true,
            parse_request_hints: true,
            path_rules: Vec::new(),
        }
    }

    /// Minimal preset advertising `Sec-CH-UA-Mobile`, `Sec-CH-Prefers-Color-Scheme`, and `Save-Data`.
    ///
    /// # Returns
    ///
    /// - `Self` - Minimal Client Hints configuration.
    pub fn minimal() -> Self {
        Self {
            accept_ch: vec![
                ClientHint::SecChUaMobile,
                ClientHint::SecChPrefersColorScheme,
                ClientHint::SaveData,
            ],
            critical_ch: Vec::new(),
            lifetime_secs: None,
            merge_vary: true,
            vary_hints: Vec::new(),
            only_on_https: false,
            trust_forwarded_proto: true,
            skip_if_present: true,
            parse_request_hints: true,
            path_rules: Vec::new(),
        }
    }

    /// Replaces the `Accept-CH` client hints list.
    ///
    /// # Arguments
    ///
    /// - `I` - Client hints to advertise in `Accept-CH`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_accept_ch<I>(mut self, hints: I) -> Self
    where
        I: IntoIterator<Item = ClientHint>,
    {
        self.set_accept_ch(hints.into_iter().collect());
        self
    }

    /// Replaces the `Critical-CH` client hints list.
    ///
    /// # Arguments
    ///
    /// - `I` - Critical client hints (also automatically included in `Accept-CH`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_critical_ch<I>(mut self, hints: I) -> Self
    where
        I: IntoIterator<Item = ClientHint>,
    {
        self.set_critical_ch(hints.into_iter().collect());
        self
    }

    /// Sets optional legacy `Accept-CH-Lifetime` seconds.
    ///
    /// # Arguments
    ///
    /// - `Option<u64>` - Lifetime duration in seconds, or `None` to omit.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[inline]
    pub fn with_lifetime_secs(mut self, secs: Option<u64>) -> Self {
        self.set_lifetime_secs(secs);
        self
    }

    /// Enables or disables automatic deduplicated `Vary` header merging.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to merge negotiated client hints into `Vary`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[inline]
    pub fn with_merge_vary(mut self, enabled: bool) -> Self {
        self.set_merge_vary(enabled);
        self
    }

    /// Sets an explicit subset of hints to merge into `Vary` (empty derives from `accept_ch` + `critical_ch`).
    ///
    /// # Arguments
    ///
    /// - `I` - Explicit `Vary` client hints.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_vary_hints<I>(mut self, hints: I) -> Self
    where
        I: IntoIterator<Item = ClientHint>,
    {
        self.set_vary_hints(hints.into_iter().collect());
        self
    }

    /// Enables or disables the RFC 8942 §3.1 HTTPS-only secure-context guard.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to skip Client Hints header injection on plain HTTP.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[inline]
    pub fn with_only_on_https(mut self, enabled: bool) -> Self {
        self.set_only_on_https(enabled);
        self
    }

    /// Enables or disables trusting `X-Forwarded-Proto`, `Forwarded`, `Front-End-Https`, and `X-Url-Scheme`.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to trust reverse-proxy HTTPS headers.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[inline]
    pub fn with_trust_forwarded_proto(mut self, enabled: bool) -> Self {
        self.set_trust_forwarded_proto(enabled);
        self
    }

    /// Preserves an existing route-supplied `Accept-CH` header when `true`.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to skip injection if `Accept-CH` is already present.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[inline]
    pub fn with_skip_if_present(mut self, enabled: bool) -> Self {
        self.set_skip_if_present(enabled);
        self
    }

    /// Enables or disables parsing incoming request client hints into [`ClientHintsSnapshot`].
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to parse incoming client hint request headers.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[inline]
    pub fn with_parse_request_hints(mut self, enabled: bool) -> Self {
        self.set_parse_request_hints(enabled);
        self
    }

    /// Appends a segment-bounded [`ClientHintsPathRule`] override.
    ///
    /// # Arguments
    ///
    /// - `ClientHintsPathRule` - Path-scoped override or bypass rule.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_path_rule(mut self, rule: ClientHintsPathRule) -> Self {
        self.get_mut_path_rules().push(rule);
        self
    }
}

/// Convenience predicates for [`ClientHintsSnapshot`].
impl ClientHintsSnapshot {
    /// Reports whether zero recognized client hint headers were present on the request.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `hint_count == 0`.
    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.get_hint_count() == 0
    }

    /// Reports whether the client signals data-saving mode, low RAM (`<= 2.0 GiB`), slow ECT (`slow-2g`/`2g`), or high RTT (`>= 300 ms`).
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when lightweight/compressed asset delivery is recommended.
    #[inline]
    pub fn is_low_end_or_constrained(&self) -> bool {
        if self.get_save_data() {
            return true;
        }
        if let Some(mem_gb) = self.get_device_memory_gb()
            && mem_gb <= LOW_MEMORY_THRESHOLD_GB
        {
            return true;
        }
        if matches!(
            self.get_ect(),
            Some(EffectiveConnectionType::Slow2G | EffectiveConnectionType::TwoG)
        ) {
            return true;
        }
        if let Some(rtt) = self.get_rtt_ms()
            && rtt >= HIGH_RTT_THRESHOLD_MS
        {
            return true;
        }
        false
    }
}

/// Inherent compilation, request parsing, response injection, and telemetry methods for [`ClientHintsEngine`].
impl ClientHintsEngine {
    /// Validates and compiles `config` into an immutable, zero-allocation [`ClientHintsEngine`].
    ///
    /// # Arguments
    ///
    /// - `ClientHintsConfig` - Declarative RFC 8942 Client Hints configuration.
    ///
    /// # Returns
    ///
    /// - `Result<Self, ClientHintsError>` - Compiled engine or validation error.
    pub fn compile(config: ClientHintsConfig) -> Result<Self, ClientHintsError> {
        let default_policy: CompiledHintPolicy = compile_hint_policy(
            false,
            config.get_accept_ch(),
            config.get_critical_ch(),
            config.get_vary_hints(),
            config.try_get_lifetime_secs(),
        )?;
        let mut compiled_rules: Vec<CompiledPathRule> =
            Vec::with_capacity(config.get_path_rules().len());
        for rule in config.get_path_rules() {
            let prefix: Box<str> = normalize_path_prefix(rule.get_path_prefix())?;
            let policy: CompiledHintPolicy = compile_hint_policy(
                rule.get_bypass(),
                rule.get_accept_ch(),
                rule.get_critical_ch(),
                &[],
                rule.try_get_lifetime_secs(),
            )?;
            compiled_rules.push(CompiledPathRule { prefix, policy });
        }
        compiled_rules.sort_by(|a: &CompiledPathRule, b: &CompiledPathRule| {
            b.prefix.len().cmp(&a.prefix.len())
        });
        let mut path_rule_mask: [u64; 4] = [0u64; 4];
        let mut path_rule_min_len: usize = usize::MAX;
        let mut path_rule_has_root: bool = false;
        for rule in &compiled_rules {
            let bytes: &[u8] = rule.prefix.as_bytes();
            if bytes.len() <= 1 {
                path_rule_has_root = true;
                continue;
            }
            let b: usize = usize::from(bytes[1]);
            path_rule_mask[b >> 6] |= 1u64 << (b & 63);
            if bytes.len() < path_rule_min_len {
                path_rule_min_len = bytes.len();
            }
        }
        let telemetry: Box<[ClientHintsTelemetryStripe; TELEMETRY_STRIPE_COUNT]> =
            Box::new(from_fn(|_: usize| ClientHintsTelemetryStripe::default()));
        Ok(Self {
            inner: Arc::new(ClientHintsEngineInner {
                default_policy,
                path_rules: compiled_rules.into_boxed_slice(),
                path_rule_mask,
                path_rule_min_len,
                path_rule_has_root,
                merge_vary: config.get_merge_vary(),
                only_on_https: config.get_only_on_https(),
                trust_forwarded_proto: config.get_trust_forwarded_proto(),
                skip_if_present: config.get_skip_if_present(),
                parse_request_hints: config.get_parse_request_hints(),
                telemetry,
            }),
        })
    }

    /// Parses all recognized RFC 8942 Client Hint headers from `request` into `snapshot`, reusing existing string allocations.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    /// - `&mut ClientHintsSnapshot` - Destination snapshot updated in place.
    #[inline]
    pub(crate) fn parse_request_into(&self, request: &Request, snapshot: &mut ClientHintsSnapshot) {
        snapshot.mobile = None;
        snapshot.prefers_color_scheme = None;
        snapshot.prefers_reduced_motion = None;
        snapshot.dpr = None;
        snapshot.width = None;
        snapshot.viewport_width = None;
        snapshot.device_memory_gb = None;
        snapshot.save_data = false;
        snapshot.rtt_ms = None;
        snapshot.downlink_mbps = None;
        snapshot.ect = None;
        snapshot.hint_count = 0;
        let headers: &RequestHeaders = request.get_headers();
        if headers.is_empty() {
            clear_unseen_snapshot_strings(snapshot, 0);
            return;
        }
        let mut count: usize = 0;
        let mut seen_str_mask: u8 = 0;
        for (name, values) in headers.iter() {
            let name_len: usize = name.len();
            if name_len >= 64 || ((HINT_LEN_MASK >> name_len) & 1) == 0 {
                continue;
            }
            let first_byte: u8 = name.as_bytes()[0];
            let alpha_off: u8 = first_byte.wrapping_sub(b'a');
            if alpha_off >= 26 || ((HINT_FIRST_BYTE_MASK >> alpha_off) & 1) == 0 {
                continue;
            }
            let val: &str = values.back().map_or("", String::as_str);
            let ks: &str = name.as_str();
            match name_len {
                3 => {
                    if ks == REQ_DPR {
                        if let Some(dpr) = parse_f32_ascii(val) {
                            snapshot.dpr = Some(dpr);
                            count += 1;
                        }
                    } else if ks == REQ_RTT {
                        if let Some(rtt) = parse_u32_ascii(val) {
                            snapshot.rtt_ms = Some(rtt);
                            count += 1;
                        }
                    } else if ks == REQ_ECT
                        && let Some(ect) = EffectiveConnectionType::parse(val)
                    {
                        snapshot.ect = Some(ect);
                        count += 1;
                    }
                }
                5 if ks == REQ_WIDTH => {
                    if let Some(width) = parse_u32_ascii(val) {
                        snapshot.width = Some(width);
                        count += 1;
                    }
                }
                8 if ks == REQ_DOWNLINK => {
                    if let Some(dl) = parse_f32_ascii(val) {
                        snapshot.downlink_mbps = Some(dl);
                        count += 1;
                    }
                }
                9 => {
                    if ks == REQ_SEC_CH_UA {
                        let trimmed: &str = val.trim_ascii();
                        if !trimmed.is_empty() {
                            assign_opt_str_reuse(&mut snapshot.ua, trimmed);
                            seen_str_mask |= 1 << 0;
                            count += 1;
                        }
                    } else if ks == REQ_SAVE_DATA && val.trim_ascii().eq_ignore_ascii_case(VALUE_ON)
                    {
                        snapshot.save_data = true;
                        count += 1;
                    }
                }
                13 if ks == REQ_DEVICE_MEMORY => {
                    if let Some(mem) = parse_f32_ascii(val) {
                        snapshot.device_memory_gb = Some(mem);
                        count += 1;
                    }
                }
                14 => {
                    if ks == REQ_VIEWPORT_WIDTH {
                        if let Some(vw) = parse_u32_ascii(val) {
                            snapshot.viewport_width = Some(vw);
                            count += 1;
                        }
                    } else if ks == REQ_SEC_CH_UA_ARCH {
                        let unquoted: &str = unquote_sf_string(val);
                        if !unquoted.is_empty() {
                            assign_opt_str_reuse(&mut snapshot.arch, unquoted);
                            seen_str_mask |= 1 << 3;
                            count += 1;
                        }
                    }
                }
                15 if ks == REQ_SEC_CH_UA_MODEL => {
                    let unquoted: &str = unquote_sf_string(val);
                    if !unquoted.is_empty() {
                        assign_opt_str_reuse(&mut snapshot.model, unquoted);
                        seen_str_mask |= 1 << 5;
                        count += 1;
                    }
                }
                16 if ks == REQ_SEC_CH_UA_MOBILE => {
                    if let Some(is_mobile) = parse_sf_bool(val) {
                        snapshot.mobile = Some(is_mobile);
                        count += 1;
                    }
                }
                17 if ks == REQ_SEC_CH_UA_BITNESS => {
                    let unquoted: &str = unquote_sf_string(val);
                    if !unquoted.is_empty() {
                        assign_opt_str_reuse(&mut snapshot.bitness, unquoted);
                        seen_str_mask |= 1 << 4;
                        count += 1;
                    }
                }
                18 if ks == REQ_SEC_CH_UA_PLATFORM => {
                    let unquoted: &str = unquote_sf_string(val);
                    if !unquoted.is_empty() {
                        assign_opt_str_reuse(&mut snapshot.platform, unquoted);
                        seen_str_mask |= 1 << 1;
                        count += 1;
                    }
                }
                26 if ks == REQ_SEC_CH_UA_PLATFORM_VERSION => {
                    let unquoted: &str = unquote_sf_string(val);
                    if !unquoted.is_empty() {
                        assign_opt_str_reuse(&mut snapshot.platform_version, unquoted);
                        seen_str_mask |= 1 << 2;
                        count += 1;
                    }
                }
                27 => {
                    if ks == REQ_SEC_CH_UA_FULL_VERSION_LIST {
                        let trimmed: &str = val.trim_ascii();
                        if !trimmed.is_empty() {
                            assign_opt_str_reuse(&mut snapshot.full_version_list, trimmed);
                            seen_str_mask |= 1 << 6;
                            count += 1;
                        }
                    } else if ks == REQ_SEC_CH_PREFERS_COLOR_SCHEME
                        && let Some(scheme) = parse_color_scheme(val)
                    {
                        snapshot.prefers_color_scheme = Some(scheme);
                        count += 1;
                    }
                }
                29 if ks == REQ_SEC_CH_PREFERS_REDUCED_MOTION => {
                    if let Some(motion) = parse_reduced_motion(val) {
                        snapshot.prefers_reduced_motion = Some(motion);
                        count += 1;
                    }
                }
                _ => {}
            }
        }
        clear_unseen_snapshot_strings(snapshot, seen_str_mask);
        snapshot.hint_count = count;
    }

    /// Parses all recognized RFC 8942 Client Hint headers from `request` into a typed [`ClientHintsSnapshot`].
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    ///
    /// # Returns
    ///
    /// - `ClientHintsSnapshot` - Parsed client hints snapshot.
    pub fn parse_request(&self, request: &Request) -> ClientHintsSnapshot {
        let mut snapshot: ClientHintsSnapshot = ClientHintsSnapshot::default();
        self.parse_request_into(request, &mut snapshot);
        snapshot
    }

    /// Evaluates incoming client hint headers on `ctx`, records telemetry, and attaches [`ClientHintsSnapshot`] when non-empty.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    #[inline]
    pub fn apply_request(&self, ctx: &mut Context) {
        let Self { inner } = self;
        let stripe: &ClientHintsTelemetryStripe = &inner.telemetry[current_telemetry_stripe()];
        stripe.total_requests.fetch_add(1, Ordering::Relaxed);
        if !inner.parse_request_hints || ctx.get_request().get_headers().is_empty() {
            return;
        }
        let has_candidate: bool = ctx.get_request().get_headers().keys().any(|name: &String| {
            let len: usize = name.len();
            if len >= 64 || ((HINT_LEN_MASK >> len) & 1) == 0 {
                return false;
            }
            let off: u8 = name.as_bytes()[0].wrapping_sub(b'a');
            off < 26 && ((HINT_FIRST_BYTE_MASK >> off) & 1) != 0
        });
        if !has_candidate {
            return;
        }
        let taken_opt: Option<ArcAnySendSync> = {
            let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
            let existing: Option<&mut ArcAnySendSync> = if attrs.is_empty() {
                None
            } else if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
                attrs
                    .iter_mut()
                    .find(|(k, _): &(&String, &mut ArcAnySendSync)| {
                        k.as_str() == ATTR_SNAPSHOT_MAP_KEY
                    })
                    .map(|(_, v): (&String, &mut ArcAnySendSync)| v)
            } else {
                attrs.get_mut(ATTR_SNAPSHOT_MAP_KEY)
            };
            existing.map(|slot: &mut ArcAnySendSync| {
                let sentinel: &ArcAnySendSync = EMPTY_ATTR_SENTINEL.get_or_init(|| Arc::new(()));
                replace(slot, Arc::clone(sentinel))
            })
        };
        if let Some(mut slot_arc) = taken_opt {
            if let Some(any_mut) = Arc::get_mut(&mut slot_arc)
                && let Some(existing) = any_mut.downcast_mut::<ClientHintsSnapshot>()
            {
                let req_ref: &Request = ctx.get_request();
                self.parse_request_into(req_ref, existing);
                let cnt: usize = existing.get_hint_count();
                let sd: bool = existing.get_save_data();
                put_snapshot_attr_arc(ctx, slot_arc);
                if cnt > 0 {
                    stripe.hints_parsed.fetch_add(1, Ordering::Relaxed);
                    if sd {
                        stripe.save_data_requests.fetch_add(1, Ordering::Relaxed);
                    }
                }
                return;
            }
            put_snapshot_attr_arc(ctx, slot_arc);
        }
        let snapshot: ClientHintsSnapshot = self.parse_request(ctx.get_request());
        if snapshot.is_empty() {
            return;
        }
        stripe.hints_parsed.fetch_add(1, Ordering::Relaxed);
        if snapshot.get_save_data() {
            stripe.save_data_requests.fetch_add(1, Ordering::Relaxed);
        }
        put_snapshot_attr(ctx, snapshot);
    }

    /// Injects frozen `Accept-CH`, `Critical-CH`, `Accept-CH-Lifetime`, and deduplicated `Vary` headers onto `ctx`'s response.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request/response context.
    #[inline]
    pub fn apply_response(&self, ctx: &mut Context) {
        let Self { inner } = self;
        let stripe: &ClientHintsTelemetryStripe = &inner.telemetry[current_telemetry_stripe()];
        if inner.only_on_https && !is_request_https(ctx.get_request(), inner.trust_forwarded_proto)
        {
            stripe.skipped_insecure.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let mut policy: &CompiledHintPolicy = &inner.default_policy;
        let mut matched_rule: bool = false;
        if !inner.path_rules.is_empty() {
            let path: &str = ctx.get_request().get_path();
            let may_match: bool = if inner.path_rule_has_root {
                true
            } else {
                let bytes: &[u8] = path.as_bytes();
                if bytes.len() < inner.path_rule_min_len {
                    false
                } else {
                    let b: usize = usize::from(bytes[1]);
                    (inner.path_rule_mask[b >> 6] & (1u64 << (b & 63))) != 0
                }
            };
            if may_match {
                for rule in inner.path_rules.iter() {
                    if path_matches_prefix(path, rule.prefix.as_ref()) {
                        policy = &rule.policy;
                        matched_rule = true;
                        break;
                    }
                }
            }
        }
        if matched_rule {
            stripe.path_overridden.fetch_add(1, Ordering::Relaxed);
        }
        if policy.bypass {
            return;
        }
        let response: &mut Response = ctx.get_mut_response();
        if response.get_headers().is_empty() {
            let mut batch: [(&str, &str); 4] = [("", ""); 4];
            let mut batch_len: usize = 0;
            if let Some(ref accept_ch) = policy.accept_ch_header {
                batch[batch_len] = (HEADER_ACCEPT_CH, accept_ch.as_ref());
                batch_len += 1;
                stripe.accept_ch_injected.fetch_add(1, Ordering::Relaxed);
            }
            if let Some(ref critical_ch) = policy.critical_ch_header {
                batch[batch_len] = (HEADER_CRITICAL_CH, critical_ch.as_ref());
                batch_len += 1;
                stripe.critical_ch_injected.fetch_add(1, Ordering::Relaxed);
            }
            if let Some(ref lifetime) = policy.lifetime_header {
                batch[batch_len] = (HEADER_ACCEPT_CH_LIFETIME, lifetime.as_ref());
                batch_len += 1;
            }
            if inner.merge_vary
                && let Some(ref vary_joined) = policy.vary_joined
            {
                batch[batch_len] = (VARY, vary_joined.as_ref());
                batch_len += 1;
                stripe.vary_merged.fetch_add(1, Ordering::Relaxed);
            }
            if batch_len > 0 {
                response.set_headers_batch(&batch[..batch_len]);
            }
            return;
        }
        if response.get_headers().capacity() <= SMALL_MAP_CAP_LIMIT {
            let headers: &mut ResponseHeaders = response.get_mut_headers();
            if inner.skip_if_present {
                for k in headers.keys() {
                    if k.as_str() == HEADER_ACCEPT_CH {
                        return;
                    }
                }
            }
            let mut found_mask: u8 = 0;
            let mut vary_modified: bool = false;
            for (k, vals) in headers.iter_mut() {
                let klen: usize = k.len();
                let ks: &str = k.as_str();
                match klen {
                    4 if ks == VARY => {
                        found_mask |= HDR_BIT_VARY;
                        if inner.merge_vary
                            && let Some(ref vary_joined) = policy.vary_joined
                        {
                            vary_modified = merge_vary_values_single_pass(
                                vals,
                                vary_joined.as_ref(),
                                policy.vary_tokens.as_ref(),
                            );
                        }
                    }
                    9 if ks == HEADER_ACCEPT_CH => {
                        found_mask |= HDR_BIT_ACCEPT_CH;
                        if let Some(ref accept_ch) = policy.accept_ch_header {
                            write_deque_in_place(vals, accept_ch.as_ref());
                            stripe.accept_ch_injected.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    11 if ks == HEADER_CRITICAL_CH => {
                        found_mask |= HDR_BIT_CRITICAL_CH;
                        if let Some(ref critical_ch) = policy.critical_ch_header {
                            write_deque_in_place(vals, critical_ch.as_ref());
                            stripe.critical_ch_injected.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    18 if ks == HEADER_ACCEPT_CH_LIFETIME => {
                        found_mask |= HDR_BIT_LIFETIME;
                        if let Some(ref lifetime) = policy.lifetime_header {
                            write_deque_in_place(vals, lifetime.as_ref());
                        }
                    }
                    _ => {}
                }
            }
            if (found_mask & HDR_BIT_ACCEPT_CH) == 0
                && let Some(ref accept_ch) = policy.accept_ch_header
            {
                let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
                dq.push_back(accept_ch.as_ref().to_owned());
                let _: Option<VecDeque<String>> = headers.insert(HEADER_ACCEPT_CH.to_owned(), dq);
                stripe.accept_ch_injected.fetch_add(1, Ordering::Relaxed);
            }
            if (found_mask & HDR_BIT_CRITICAL_CH) == 0
                && let Some(ref critical_ch) = policy.critical_ch_header
            {
                let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
                dq.push_back(critical_ch.as_ref().to_owned());
                let _: Option<VecDeque<String>> = headers.insert(HEADER_CRITICAL_CH.to_owned(), dq);
                stripe.critical_ch_injected.fetch_add(1, Ordering::Relaxed);
            }
            if (found_mask & HDR_BIT_LIFETIME) == 0
                && let Some(ref lifetime) = policy.lifetime_header
            {
                let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
                dq.push_back(lifetime.as_ref().to_owned());
                let _: Option<VecDeque<String>> =
                    headers.insert(HEADER_ACCEPT_CH_LIFETIME.to_owned(), dq);
            }
            if inner.merge_vary
                && let Some(ref vary_joined) = policy.vary_joined
            {
                if (found_mask & HDR_BIT_VARY) == 0 {
                    let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
                    dq.push_back(vary_joined.as_ref().to_owned());
                    let _: Option<VecDeque<String>> = headers.insert(VARY.to_owned(), dq);
                    vary_modified = true;
                }
                if vary_modified {
                    stripe.vary_merged.fetch_add(1, Ordering::Relaxed);
                }
            }
            return;
        }
        if inner.skip_if_present
            && response_contains_key_compact(response.get_headers(), HEADER_ACCEPT_CH)
        {
            return;
        }
        if let Some(ref accept_ch) = policy.accept_ch_header {
            set_response_header_in_place(response, HEADER_ACCEPT_CH, accept_ch.as_ref());
            stripe.accept_ch_injected.fetch_add(1, Ordering::Relaxed);
        }
        if let Some(ref critical_ch) = policy.critical_ch_header {
            set_response_header_in_place(response, HEADER_CRITICAL_CH, critical_ch.as_ref());
            stripe.critical_ch_injected.fetch_add(1, Ordering::Relaxed);
        }
        if let Some(ref lifetime) = policy.lifetime_header {
            set_response_header_in_place(response, HEADER_ACCEPT_CH_LIFETIME, lifetime.as_ref());
        }
        if inner.merge_vary
            && let Some(ref vary_joined) = policy.vary_joined
            && merge_vary_tokens(response, vary_joined.as_ref(), policy.vary_tokens.as_ref())
        {
            stripe.vary_merged.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Aggregates a consistent point-in-time snapshot across all 32 cache-line-aligned atomic telemetry stripes.
    ///
    /// # Returns
    ///
    /// - `ClientHintsMetricsSnapshot` - Aggregated telemetry counters.
    pub fn metrics(&self) -> ClientHintsMetricsSnapshot {
        let Self { inner } = self;
        let mut total_requests: u64 = 0;
        let mut hints_parsed: u64 = 0;
        let mut save_data_requests: u64 = 0;
        let mut accept_ch_injected: u64 = 0;
        let mut critical_ch_injected: u64 = 0;
        let mut vary_merged: u64 = 0;
        let mut skipped_insecure: u64 = 0;
        let mut path_overridden: u64 = 0;
        for stripe in inner.telemetry.iter() {
            total_requests += stripe.total_requests.load(Ordering::Relaxed);
            hints_parsed += stripe.hints_parsed.load(Ordering::Relaxed);
            save_data_requests += stripe.save_data_requests.load(Ordering::Relaxed);
            accept_ch_injected += stripe.accept_ch_injected.load(Ordering::Relaxed);
            critical_ch_injected += stripe.critical_ch_injected.load(Ordering::Relaxed);
            vary_merged += stripe.vary_merged.load(Ordering::Relaxed);
            skipped_insecure += stripe.skipped_insecure.load(Ordering::Relaxed);
            path_overridden += stripe.path_overridden.load(Ordering::Relaxed);
        }
        ClientHintsMetricsSnapshot {
            total_requests,
            hints_parsed,
            save_data_requests,
            accept_ch_injected,
            critical_ch_injected,
            vary_merged,
            skipped_insecure,
            path_overridden,
        }
    }

    /// Resets all 32 cache-line-aligned atomic telemetry stripes back to zero.
    pub fn reset_metrics(&self) {
        let Self { inner } = self;
        for stripe in inner.telemetry.iter() {
            stripe.total_requests.store(0, Ordering::Relaxed);
            stripe.hints_parsed.store(0, Ordering::Relaxed);
            stripe.save_data_requests.store(0, Ordering::Relaxed);
            stripe.accept_ch_injected.store(0, Ordering::Relaxed);
            stripe.critical_ch_injected.store(0, Ordering::Relaxed);
            stripe.vary_merged.store(0, Ordering::Relaxed);
            stripe.skipped_insecure.store(0, Ordering::Relaxed);
            stripe.path_overridden.store(0, Ordering::Relaxed);
        }
    }
}

/// Process-wide lifecycle facade for [`ClientHintsPlugin`].
impl ClientHintsPlugin {
    /// Compiles a standalone [`ClientHintsEngine`] without installing it globally.
    ///
    /// # Arguments
    ///
    /// - `ClientHintsConfig` - RFC 8942 Client Hints configuration.
    ///
    /// # Returns
    ///
    /// - `Result<ClientHintsEngine, ClientHintsError>` - Compiled engine or validation error.
    #[inline]
    pub fn compile(config: ClientHintsConfig) -> Result<ClientHintsEngine, ClientHintsError> {
        ClientHintsEngine::compile(config)
    }

    /// Compiles and installs `config` into `slot` once.
    ///
    /// # Arguments
    ///
    /// - `&OnceLock<ClientHintsEngine>` - Target initialization slot.
    /// - `ClientHintsConfig` - RFC 8942 Client Hints configuration.
    ///
    /// # Returns
    ///
    /// - `Result<ClientHintsEngine, ClientHintsError>` - Installed engine or error.
    pub fn init_in(
        slot: &OnceLock<ClientHintsEngine>,
        config: ClientHintsConfig,
    ) -> Result<ClientHintsEngine, ClientHintsError> {
        let engine: ClientHintsEngine = ClientHintsEngine::compile(config)?;
        slot.set(engine.clone())
            .map_err(|_: ClientHintsEngine| ClientHintsError::AlreadyInitialized)?;
        Ok(engine)
    }

    /// Compiles and installs the global [`ClientHintsEngine`] once before server startup.
    ///
    /// # Arguments
    ///
    /// - `ClientHintsConfig` - RFC 8942 Client Hints configuration.
    ///
    /// # Returns
    ///
    /// - `Result<ClientHintsEngine, ClientHintsError>` - Installed global engine or error.
    pub fn init(config: ClientHintsConfig) -> Result<ClientHintsEngine, ClientHintsError> {
        Self::init_in(&CLIENT_HINTS_ENGINE, config)
    }

    /// Returns a reference to the globally installed [`ClientHintsEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<&'static ClientHintsEngine>` - Reference to the global engine, or `None`.
    #[inline(always)]
    pub fn get() -> Option<&'static ClientHintsEngine> {
        CLIENT_HINTS_ENGINE.get()
    }

    /// Returns a cloned handle to the globally installed [`ClientHintsEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<ClientHintsEngine>` - Cloned engine handle, or `None`.
    #[inline(always)]
    pub fn engine() -> Option<ClientHintsEngine> {
        CLIENT_HINTS_ENGINE.get().cloned()
    }

    /// Extracts the parsed [`ClientHintsSnapshot`] stored on `ctx` by [`ClientHintsRequestHook`], if any.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<ClientHintsSnapshot>` - Parsed client hints snapshot, or `None`.
    #[inline(always)]
    pub fn snapshot(ctx: &Context) -> Option<ClientHintsSnapshot> {
        get_snapshot_attr(ctx)
    }

    /// Captures aggregated telemetry from the globally installed [`ClientHintsEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<ClientHintsMetricsSnapshot>` - Telemetry snapshot, or `None`.
    #[inline]
    pub fn metrics() -> Option<ClientHintsMetricsSnapshot> {
        CLIENT_HINTS_ENGINE.get().map(ClientHintsEngine::metrics)
    }
}

/// Implements [`ServerHook`] for [`ClientHintsRequestHook`] with a zero-future synchronous fast path.
impl ServerHook for ClientHintsRequestHook {
    /// Constructs a per-request [`ClientHintsRequestHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    #[inline(always)]
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Synchronously parses incoming client hints without constructing a future.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        if let Some(engine) = CLIENT_HINTS_ENGINE.get() {
            engine.apply_request(ctx);
        }
        Some(Status::Continue)
    }

    /// Asynchronous fallback delegating to [`ClientHintsEngine::apply_request`].
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always `Status::Continue`.
    async fn handle(self, _: &mut Stream, ctx: &mut Context) -> Status {
        if let Some(engine) = CLIENT_HINTS_ENGINE.get() {
            engine.apply_request(ctx);
        }
        Status::Continue
    }
}

/// Implements [`ServerHook`] for [`ClientHintsResponseHook`] with a zero-future synchronous fast path.
impl ServerHook for ClientHintsResponseHook {
    /// Constructs a per-response [`ClientHintsResponseHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    #[inline(always)]
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Synchronously injects precompiled `Accept-CH`, `Critical-CH`, `Accept-CH-Lifetime`, and deduplicated `Vary` headers without constructing a future.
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
        if let Some(engine) = CLIENT_HINTS_ENGINE.get() {
            engine.apply_response(ctx);
        }
        Some(Status::Continue)
    }

    /// Asynchronous fallback delegating to [`ClientHintsEngine::apply_response`].
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always `Status::Continue`.
    async fn handle(self, _: &mut Stream, ctx: &mut Context) -> Status {
        if let Some(engine) = CLIENT_HINTS_ENGINE.get() {
            engine.apply_response(ctx);
        }
        Status::Continue
    }
}
