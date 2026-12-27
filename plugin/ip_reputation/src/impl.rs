use super::*;

/// Formats human-readable error descriptions for [`IpReputationError`].
impl Display for IpReputationError {
    /// Writes a descriptive message for this validation or initialization error.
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
            Self::InvalidCidr(raw) => write!(f, "{ERR_INVALID_CIDR_PREFIX}{raw}"),
            Self::InvalidScore(score) => write!(f, "{ERR_INVALID_SCORE_PREFIX}{score}"),
            Self::InvalidThresholds => f.write_str(ERR_INVALID_THRESHOLDS),
            Self::InvalidPath(raw) => write!(f, "{ERR_INVALID_PATH_PREFIX}{raw}"),
            Self::InvalidHeaderValue(raw) => write!(f, "{ERR_INVALID_HEADER_PREFIX}{raw}"),
            Self::AlreadyInitialized => f.write_str(ERR_ALREADY_INITIALIZED),
        }
    }
}

/// Marks [`IpReputationError`] as a standard error type.
impl Error for IpReputationError {}

/// Inherent helpers on [`IpReputationAction`].
impl IpReputationAction {
    /// Returns the static ASCII diagnostic label emitted in `X-IP-Reputation-Action`.
    ///
    /// # Returns
    ///
    /// - `&'static str` - Action label (`"allow"`, `"tag"`, `"challenge"`, or `"block"`).
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    #[must_use]
    pub fn as_action_str(self) -> &'static str {
        match self {
            Self::Allow => ACTION_LABEL_ALLOW,
            Self::TagOnly => ACTION_LABEL_TAG,
            Self::Challenge => ACTION_LABEL_CHALLENGE,
            Self::Block => ACTION_LABEL_BLOCK,
        }
    }
}

/// Inherent helpers on [`IpReputationSummary`].
impl IpReputationSummary {
    /// Returns the static ASCII diagnostic label representing this summary for `X-IP-Reputation-Action`.
    ///
    /// # Returns
    ///
    /// - `&'static str` - Diagnostic action label (`"bypass"`, `"monitor"`, `"allow"`, `"tag"`, `"challenge"`, or `"block"`).
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    #[must_use]
    pub fn diagnostic_label(self) -> &'static str {
        if self.get_bypassed() {
            return ACTION_LABEL_BYPASS;
        }
        if self.get_monitored() {
            return ACTION_LABEL_MONITOR;
        }
        self.get_action().as_action_str()
    }
}

/// Inherent constructors on [`IpReputationEntry`].
impl IpReputationEntry {
    /// Creates a threat-intelligence CIDR entry with a threat score (`0..=100`) and category bitflags.
    ///
    /// # Arguments
    ///
    /// - `C` - IPv4 or IPv6 CIDR string or bare IP address.
    /// - `u8` - Threat score (`0..=100`).
    /// - `u8` - Bitwise OR of `CATEGORY_*` flags.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed [`IpReputationEntry`].
    #[must_use]
    pub fn new<C>(cidr: C, threat_score: u8, category_flags: u8) -> Self
    where
        C: Into<String>,
    {
        Self {
            cidr: cidr.into(),
            threat_score,
            category_flags,
        }
    }
}

/// Default enterprise IP reputation configuration (`StrictApiPerimeter`).
impl Default for IpReputationConfig {
    /// Constructs the default [`IpReputationConfig`].
    ///
    /// # Returns
    ///
    /// - `Self` - Balanced API perimeter configuration.
    fn default() -> Self {
        Self::strict_api_perimeter()
    }
}

/// Presets and fluent builder methods on [`IpReputationConfig`].
impl IpReputationConfig {
    /// Enterprise preset #1: blocks Tor/Botnet/Scanner/Abuse, challenges VPN/Proxy, tags Datacenter.
    ///
    /// # Returns
    ///
    /// - `Self` - Strict API perimeter configuration.
    #[must_use]
    pub fn strict_api_perimeter() -> Self {
        Self {
            enabled: true,
            threat_entries: Vec::new(),
            allowlist: Vec::new(),
            trusted_proxies: Vec::new(),
            max_trusted_hops: DEFAULT_MAX_TRUSTED_HOPS,
            trust_forwarded_header: true,
            trust_x_real_ip: true,
            tag_score_threshold: 20,
            challenge_score_threshold: 50,
            block_score_threshold: 75,
            tag_categories: CATEGORY_DATACENTER,
            challenge_categories: CATEGORY_PROXY | CATEGORY_VPN,
            block_categories: PRESET_STRICT_BLOCK_CATEGORIES,
            challenge_status: IpReputationChallengeStatus::TooManyRequests,
            challenge_retry_after_secs: DEFAULT_CHALLENGE_RETRY_AFTER_SECS,
            reject_content_type: DEFAULT_REJECT_CONTENT_TYPE.to_owned(),
            challenge_body: DEFAULT_CHALLENGE_BODY.to_owned(),
            block_body: DEFAULT_BLOCK_BODY.to_owned(),
            excluded_paths: Vec::new(),
            excluded_prefixes: Vec::new(),
            emit_action_header: false,
            monitor_only: false,
        }
    }

    /// Enterprise preset #2: blocks Tor and Botnet nodes while challenging scanners/abuse and tagging proxies/VPNs.
    ///
    /// # Returns
    ///
    /// - `Self` - Tor-and-botnet blocking configuration.
    #[must_use]
    pub fn block_tor_and_botnets() -> Self {
        Self {
            tag_score_threshold: 30,
            challenge_score_threshold: 65,
            block_score_threshold: DEFAULT_BLOCK_SCORE_THRESHOLD,
            tag_categories: PRESET_PROXY_VPN_DC_CATEGORIES,
            challenge_categories: CATEGORY_SCANNER | CATEGORY_ABUSE,
            block_categories: CATEGORY_TOR | CATEGORY_BOTNET,
            ..Self::strict_api_perimeter()
        }
    }

    /// Enterprise preset #3: tags anonymous proxies, Tor, VPNs, and datacenters without blocking traffic.
    ///
    /// # Returns
    ///
    /// - `Self` - Tag-only anonymous-proxy telemetry configuration.
    #[must_use]
    pub fn tag_anonymous_proxies() -> Self {
        Self {
            tag_score_threshold: 1,
            challenge_score_threshold: MAX_THREAT_SCORE,
            block_score_threshold: MAX_THREAT_SCORE,
            tag_categories: PRESET_ANON_TAG_CATEGORIES,
            challenge_categories: 0,
            block_categories: 0,
            ..Self::strict_api_perimeter()
        }
    }

    /// Enterprise preset #4: high-security checkout defense using `403` challenges and diagnostic headers.
    ///
    /// # Returns
    ///
    /// - `Self` - High-security checkout configuration.
    #[must_use]
    pub fn high_security_checkout() -> Self {
        Self {
            tag_score_threshold: 15,
            challenge_score_threshold: 40,
            block_score_threshold: 70,
            tag_categories: 0,
            challenge_categories: PRESET_CHECKOUT_CHALLENGE_CATEGORIES,
            block_categories: PRESET_CHECKOUT_BLOCK_CATEGORIES,
            challenge_status: IpReputationChallengeStatus::Forbidden,
            emit_action_header: true,
            ..Self::strict_api_perimeter()
        }
    }

    /// Enterprise preset #5: non-blocking dry-run shadow audit with diagnostic action headers enabled.
    ///
    /// # Returns
    ///
    /// - `Self` - Monitor-only audit configuration.
    #[must_use]
    pub fn monitor_audit() -> Self {
        Self {
            tag_score_threshold: DEFAULT_TAG_SCORE_THRESHOLD,
            challenge_score_threshold: DEFAULT_CHALLENGE_SCORE_THRESHOLD,
            block_score_threshold: DEFAULT_BLOCK_SCORE_THRESHOLD,
            emit_action_header: true,
            monitor_only: true,
            ..Self::strict_api_perimeter()
        }
    }

    /// Builds an [`IpReputationConfig`] from one of the five built-in [`IpReputationPreset`] profiles.
    ///
    /// # Arguments
    ///
    /// - `IpReputationPreset` - Preset variant.
    ///
    /// # Returns
    ///
    /// - `Self` - Configured preset instance.
    #[must_use]
    pub fn from_preset(preset: IpReputationPreset) -> Self {
        match preset {
            IpReputationPreset::StrictApiPerimeter => Self::strict_api_perimeter(),
            IpReputationPreset::BlockTorAndBotnets => Self::block_tor_and_botnets(),
            IpReputationPreset::TagAnonymousProxies => Self::tag_anonymous_proxies(),
            IpReputationPreset::HighSecurityCheckout => Self::high_security_checkout(),
            IpReputationPreset::MonitorAudit => Self::monitor_audit(),
        }
    }

    /// Enables or disables IP reputation evaluation.
    ///
    /// # Arguments
    ///
    /// - `bool` - Master enable switch.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_enabled(mut self, enabled: bool) -> Self {
        self.set_enabled(enabled);
        self
    }

    /// Appends a single [`IpReputationEntry`] threat-intelligence rule.
    ///
    /// # Arguments
    ///
    /// - `IpReputationEntry` - CIDR rule entry.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_threat_entry(mut self, entry: IpReputationEntry) -> Self {
        self.get_mut_threat_entries().push(entry);
        self
    }

    /// Appends multiple [`IpReputationEntry`] threat-intelligence rules.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator of [`IpReputationEntry`] values.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_threat_entries<I>(mut self, entries: I) -> Self
    where
        I: IntoIterator<Item = IpReputationEntry>,
    {
        self.get_mut_threat_entries().extend(entries);
        self
    }

    /// Appends allowlisted CIDR blocks or bare IP addresses that always bypass threat lists.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator of CIDR or IP strings.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_allowlist<I, S>(mut self, cidrs: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.get_mut_allowlist()
            .extend(cidrs.into_iter().map(Into::into));
        self
    }

    /// Appends trusted reverse-proxy CIDR blocks or bare IP addresses permitted to supply forwarding headers.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator of trusted proxy CIDR or IP strings.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_trusted_proxies<I, S>(mut self, cidrs: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.get_mut_trusted_proxies()
            .extend(cidrs.into_iter().map(Into::into));
        self
    }

    /// Sets the maximum number of trusted proxy hops peeled right-to-left.
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum trusted hops (`0` disables proxy header peeling).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_max_trusted_hops(mut self, hops: usize) -> Self {
        self.set_max_trusted_hops(hops);
        self
    }

    /// Controls whether RFC 7239 `Forwarded` headers are inspected for trusted proxies.
    ///
    /// # Arguments
    ///
    /// - `bool` - Enable flag.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_trust_forwarded_header(mut self, trust: bool) -> Self {
        self.set_trust_forwarded_header(trust);
        self
    }

    /// Controls whether `X-Real-IP` headers are inspected for trusted proxies.
    ///
    /// # Arguments
    ///
    /// - `bool` - Enable flag.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_trust_x_real_ip(mut self, trust: bool) -> Self {
        self.set_trust_x_real_ip(trust);
        self
    }

    /// Configures score thresholds (`tag <= challenge <= block <= 100`).
    ///
    /// # Arguments
    ///
    /// - `u8` - Minimum score for `TagOnly`.
    /// - `u8` - Minimum score for `Challenge`.
    /// - `u8` - Minimum score for `Block`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_score_thresholds(mut self, tag: u8, challenge: u8, block: u8) -> Self {
        self.set_tag_score_threshold(tag);
        self.set_challenge_score_threshold(challenge);
        self.set_block_score_threshold(block);
        self
    }

    /// Configures category bitmasks triggering `TagOnly`, `Challenge`, and `Block`.
    ///
    /// # Arguments
    ///
    /// - `u8` - Category mask for `TagOnly`.
    /// - `u8` - Category mask for `Challenge`.
    /// - `u8` - Category mask for `Block`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_category_actions(mut self, tag: u8, challenge: u8, block: u8) -> Self {
        self.set_tag_categories(tag);
        self.set_challenge_categories(challenge);
        self.set_block_categories(block);
        self
    }

    /// Sets the HTTP status code and `Retry-After` seconds for `Challenge` responses.
    ///
    /// # Arguments
    ///
    /// - `IpReputationChallengeStatus` - `429 Too Many Requests` or `403 Forbidden`.
    /// - `u64` - `Retry-After` delay in seconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_challenge_response(
        mut self,
        status: IpReputationChallengeStatus,
        retry_after_secs: u64,
    ) -> Self {
        self.set_challenge_status(status);
        self.set_challenge_retry_after_secs(retry_after_secs);
        self
    }

    /// Sets custom rejection `Content-Type`, `Challenge` body, and `Block` body.
    ///
    /// # Arguments
    ///
    /// - `C` - `Content-Type` header value.
    /// - `H` - `Challenge` response body.
    /// - `B` - `Block` response body.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_reject_payloads<C, H, B>(
        mut self,
        content_type: C,
        challenge_body: H,
        block_body: B,
    ) -> Self
    where
        C: Into<String>,
        H: Into<String>,
        B: Into<String>,
    {
        self.set_reject_content_type(content_type.into());
        self.set_challenge_body(challenge_body.into());
        self.set_block_body(block_body.into());
        self
    }

    /// Appends exact normalized request paths excluded from evaluation.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator of exact paths starting with `'/'`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_excluded_paths<I, S>(mut self, paths: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.get_mut_excluded_paths()
            .extend(paths.into_iter().map(Into::into));
        self
    }

    /// Appends segment-bounded normalized request path prefixes excluded from evaluation.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator of path prefixes starting with `'/'`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_excluded_prefixes<I, S>(mut self, prefixes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.get_mut_excluded_prefixes()
            .extend(prefixes.into_iter().map(Into::into));
        self
    }

    /// Controls whether `IpReputationResponseHook` emits `X-IP-Reputation-Action`.
    ///
    /// # Arguments
    ///
    /// - `bool` - Enable flag.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_emit_action_header(mut self, emit: bool) -> Self {
        self.set_emit_action_header(emit);
        self
    }

    /// Enables or disables non-blocking `monitor_only` dry-run audit mode.
    ///
    /// # Arguments
    ///
    /// - `bool` - Dry-run audit flag.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_monitor_only(mut self, monitor_only: bool) -> Self {
        self.set_monitor_only(monitor_only);
        self
    }
}

/// Inherent 32-stripe telemetry helpers for [`IpReputationStats`].
impl IpReputationStats {
    /// Creates a zero-initialized 32-stripe cache-line-aligned telemetry array.
    ///
    /// # Returns
    ///
    /// - `Self` - Fresh telemetry table.
    pub(crate) fn new() -> Self {
        Self {
            stripes: Box::new(from_fn(|_: usize| IpReputationStatsStripe::default())),
        }
    }

    /// Returns the calling thread's isolated telemetry stripe.
    ///
    /// # Returns
    ///
    /// - `&IpReputationStatsStripe` - Thread-local atomic stripe.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn stripe(&self) -> &IpReputationStatsStripe {
        let Self { stripes } = self;
        &stripes[current_stats_stripe()]
    }

    /// Aggregates all 32 atomic stripes into a point-in-time [`IpReputationStatsSnapshot`].
    ///
    /// # Returns
    ///
    /// - `IpReputationStatsSnapshot` - Summed telemetry counters.
    pub(crate) fn snapshot(&self) -> IpReputationStatsSnapshot {
        let Self { stripes } = self;
        let mut snap: IpReputationStatsSnapshot = IpReputationStatsSnapshot::default();
        for stripe in stripes.iter() {
            snap.total_requests += stripe.total_requests.load(Ordering::Relaxed);
            snap.allowed += stripe.allowed.load(Ordering::Relaxed);
            snap.tagged += stripe.tagged.load(Ordering::Relaxed);
            snap.challenged += stripe.challenged.load(Ordering::Relaxed);
            snap.blocked += stripe.blocked.load(Ordering::Relaxed);
            snap.allowlisted += stripe.allowlisted.load(Ordering::Relaxed);
            snap.bypassed += stripe.bypassed.load(Ordering::Relaxed);
            snap.monitored += stripe.monitored.load(Ordering::Relaxed);
            snap.proxy_resolved += stripe.proxy_resolved.load(Ordering::Relaxed);
        }
        snap
    }

    /// Resets all 32 atomic stripes back to zero.
    pub(crate) fn reset(&self) {
        let Self { stripes } = self;
        for stripe in stripes.iter() {
            stripe.total_requests.store(0, Ordering::Relaxed);
            stripe.allowed.store(0, Ordering::Relaxed);
            stripe.tagged.store(0, Ordering::Relaxed);
            stripe.challenged.store(0, Ordering::Relaxed);
            stripe.blocked.store(0, Ordering::Relaxed);
            stripe.allowlisted.store(0, Ordering::Relaxed);
            stripe.bypassed.store(0, Ordering::Relaxed);
            stripe.monitored.store(0, Ordering::Relaxed);
            stripe.proxy_resolved.store(0, Ordering::Relaxed);
        }
    }
}

/// Core compilation, lookup, evaluation, wire emission, and lifecycle API for [`IpReputationPlugin`].
impl IpReputationPlugin {
    /// Validates and compiles an [`IpReputationConfig`] into an immutable zero-allocation [`IpReputationPlugin`].
    ///
    /// # Arguments
    ///
    /// - `IpReputationConfig` - Declarative IP reputation configuration.
    ///
    /// # Returns
    ///
    /// - `IpReputationResult<Self>` - Compiled plugin handle or validation error.
    pub fn compile(config: IpReputationConfig) -> IpReputationResult<Self> {
        let tag_t: u8 = config.get_tag_score_threshold();
        let chal_t: u8 = config.get_challenge_score_threshold();
        let blk_t: u8 = config.get_block_score_threshold();
        if tag_t > chal_t || chal_t > blk_t {
            return Err(IpReputationError::InvalidThresholds);
        }
        if blk_t > MAX_THREAT_SCORE {
            return Err(IpReputationError::InvalidThresholds);
        }
        let raw_ct: &str = config.get_reject_content_type();
        let ct_trimmed: &str = raw_ct.trim_ascii();
        if ct_trimmed.is_empty() || has_ctl_bytes(raw_ct.as_bytes()) {
            return Err(IpReputationError::InvalidHeaderValue(raw_ct.to_owned()));
        }
        let mut v4_threats_raw: Vec<(u32, u32, u8, u8, u8)> = Vec::new();
        let mut v6_threats_raw: Vec<(u128, u128, u8, u8)> = Vec::new();
        let mut allowlist_cidrs: Vec<String> = config.get_allowlist().clone();
        for entry in config.get_threat_entries() {
            let score: u8 = entry.get_threat_score();
            if score > MAX_THREAT_SCORE {
                return Err(IpReputationError::InvalidScore(score));
            }
            let flags: u8 = entry.get_category_flags();
            if (flags & CATEGORY_TRUSTED_ALLOW) != 0 {
                allowlist_cidrs.push(entry.get_cidr().clone());
                continue;
            }
            match parse_cidr_range(entry.get_cidr())? {
                ParsedCidrRange::V4(s, e, p) => v4_threats_raw.push((s, e, p, score, flags)),
                ParsedCidrRange::V6(s, e) => v6_threats_raw.push((s, e, score, flags)),
            }
        }
        let v4_threats: V4Dir16ThreatTable = compile_v4_dir16_threats(&v4_threats_raw);
        let v6_threats: V6ThreatIndex = compile_v6_threat_index(&v6_threats_raw);
        let allowlist: CompiledCidrMembership = compile_cidr_membership(&allowlist_cidrs)?;
        let trusted_proxies: CompiledCidrMembership =
            compile_cidr_membership(config.get_trusted_proxies())?;
        let exclusions: CompiledPathExclusions =
            compile_path_exclusions(config.get_excluded_paths(), config.get_excluded_prefixes())?;
        let emit_action_header: bool = config.get_emit_action_header();
        let mut ra_buf: [MaybeUninit<u8>; U64_STACK_CAP] =
            [const { MaybeUninit::uninit() }; U64_STACK_CAP];
        let retry_after_str: Box<str> =
            format_u64_stack(config.get_challenge_retry_after_secs(), &mut ra_buf).into();
        let (challenge_status_line, challenge_status_code): (&str, usize) =
            match config.get_challenge_status() {
                IpReputationChallengeStatus::TooManyRequests => {
                    (WIRE_429_STATUS_LINE, HttpStatus::TooManyRequests.code())
                }
                IpReputationChallengeStatus::Forbidden => {
                    (WIRE_403_STATUS_LINE, HttpStatus::Forbidden.code())
                }
            };
        let reject_content_type: Box<str> = ct_trimmed.into();
        let challenge_body: Box<[u8]> = config.get_challenge_body().as_bytes().into();
        let block_body: Box<[u8]> = config.get_block_body().as_bytes().into();
        let challenge_action_opt: Option<&str> = if emit_action_header {
            Some(ACTION_LABEL_CHALLENGE)
        } else {
            None
        };
        let block_action_opt: Option<&str> = if emit_action_header {
            Some(ACTION_LABEL_BLOCK)
        } else {
            None
        };
        let (wire_challenge_full, wire_challenge_head): FrozenWirePair = build_frozen_wire_pair(
            challenge_status_line,
            reject_content_type.as_ref(),
            &challenge_body,
            Some(retry_after_str.as_ref()),
            challenge_action_opt,
        );
        let (wire_block_full, wire_block_head): FrozenWirePair = build_frozen_wire_pair(
            WIRE_403_STATUS_LINE,
            reject_content_type.as_ref(),
            &block_body,
            None,
            block_action_opt,
        );
        Ok(Self {
            inner: Arc::new(CompiledIpReputation {
                enabled: config.get_enabled(),
                v4_threats,
                v6_threats,
                allowlist,
                trusted_proxies,
                max_trusted_hops: config.get_max_trusted_hops(),
                trust_forwarded_header: config.get_trust_forwarded_header(),
                trust_x_real_ip: config.get_trust_x_real_ip(),
                tag_score_threshold: tag_t,
                challenge_score_threshold: chal_t,
                block_score_threshold: blk_t,
                tag_categories: config.get_tag_categories(),
                challenge_categories: config.get_challenge_categories(),
                block_categories: config.get_block_categories(),
                challenge_status_code,
                retry_after_str,
                reject_content_type,
                challenge_body,
                block_body,
                wire_challenge_full,
                wire_challenge_head,
                wire_block_full,
                wire_block_head,
                exclusions,
                emit_action_header,
                monitor_only: config.get_monitor_only(),
                stats: IpReputationStats::new(),
            }),
        })
    }

    /// Compiles and installs `config` into the process-wide global [`IpReputationPlugin`] slot.
    ///
    /// # Arguments
    ///
    /// - `IpReputationConfig` - Declarative configuration to install.
    ///
    /// # Returns
    ///
    /// - `IpReputationResult<Self>` - Cloned plugin handle or error.
    pub fn init(config: IpReputationConfig) -> IpReputationResult<Self> {
        let plugin: Self = Self::compile(config)?;
        GLOBAL_IP_REPUTATION
            .set(plugin.clone())
            .map_err(|_: Self| IpReputationError::AlreadyInitialized)?;
        Ok(plugin)
    }

    /// Compiles and installs a built-in [`IpReputationPreset`] into the global plugin slot.
    ///
    /// # Arguments
    ///
    /// - `IpReputationPreset` - Preset profile variant.
    ///
    /// # Returns
    ///
    /// - `IpReputationResult<Self>` - Cloned plugin handle or error.
    pub fn init_preset(preset: IpReputationPreset) -> IpReputationResult<Self> {
        Self::init(IpReputationConfig::from_preset(preset))
    }

    /// Returns a reference to the globally installed [`IpReputationPlugin`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<&'static Self>` - Installed global plugin handle, or `None`.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    #[must_use]
    pub fn get() -> Option<&'static Self> {
        GLOBAL_IP_REPUTATION.get()
    }

    /// Reports whether the global IP reputation plugin has been initialized.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` after [`Self::init`] succeeds.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    #[must_use]
    pub fn is_initialized() -> bool {
        GLOBAL_IP_REPUTATION.get().is_some()
    }

    /// Reads the per-request [`IpReputationSummary`] attached to `ctx`, if evaluated.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<IpReputationSummary>` - Stored summary snapshot, if present.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    #[must_use]
    pub fn summary(ctx: &Context) -> Option<IpReputationSummary> {
        get_summary_slot(ctx)
    }

    /// Looks up a single [`IpAddr`] in `O(1)` (IPv4 DIR-16) or radix/binary search (IPv6).
    ///
    /// Allowlist entries always override threat lists and return `(score: 0, flags: CATEGORY_TRUSTED_ALLOW, allowlisted: true)`.
    ///
    /// # Arguments
    ///
    /// - `IpAddr` - Candidate client IP address (IPv4-mapped IPv6 is canonicalized automatically).
    ///
    /// # Returns
    ///
    /// - `IpReputationLookup` - Effective score, category bitflags, match flag, and allowlist flag.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    #[must_use]
    pub fn lookup_ip(&self, ip: IpAddr) -> IpReputationLookup {
        let Self { inner } = self;
        let canonical: IpAddr = canonicalize_ip(ip);
        if cidr_membership_contains(&inner.allowlist, canonical) {
            return IpReputationLookup {
                threat_score: 0,
                category_flags: CATEGORY_TRUSTED_ALLOW,
                matched: true,
                allowlisted: true,
            };
        }
        let (threat_score, category_flags, matched): (u8, u8, bool) = match canonical {
            IpAddr::V4(v4) => lookup_v4_dir16_threat(&inner.v4_threats, u32::from(v4)),
            IpAddr::V6(v6) => lookup_v6_threat(&inner.v6_threats, u128::from(v6)),
        };
        IpReputationLookup {
            threat_score,
            category_flags,
            matched,
            allowlisted: false,
        }
    }

    /// Resolves the tiered [`IpReputationAction`] for a given `(threat_score, category_flags)` pair.
    ///
    /// # Arguments
    ///
    /// - `u8` - Threat score (`0..=100`).
    /// - `u8` - Category bitflags (`CATEGORY_*`).
    ///
    /// # Returns
    ///
    /// - `IpReputationAction` - Highest-severity matching action.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    #[must_use]
    pub fn decide_action(&self, threat_score: u8, category_flags: u8) -> IpReputationAction {
        let Self { inner } = self;
        if (category_flags & inner.block_categories) != 0
            || (threat_score > 0 && threat_score >= inner.block_score_threshold)
        {
            return IpReputationAction::Block;
        }
        if (category_flags & inner.challenge_categories) != 0
            || (threat_score > 0 && threat_score >= inner.challenge_score_threshold)
        {
            return IpReputationAction::Challenge;
        }
        if (category_flags & inner.tag_categories) != 0
            || (threat_score > 0 && threat_score >= inner.tag_score_threshold)
        {
            return IpReputationAction::TagOnly;
        }
        IpReputationAction::Allow
    }

    /// Evaluates an incoming request synchronously on the hot path with zero future allocation.
    ///
    /// Returns `Some(Status::Continue)` for allowed, tagged, allowlisted, bypassed, or `monitor_only`
    /// traffic, or `None` after staging a frozen `Challenge`/`Block` wire action for `handle`.
    ///
    /// # Arguments
    ///
    /// - `Option<IpAddr>` - Direct transport peer IP address.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` or `None` when short-circuiting asynchronously.
    #[inline]
    pub fn evaluate_request_sync(
        &self,
        peer_ip: Option<IpAddr>,
        ctx: &mut Context,
    ) -> Option<Status> {
        let Self { inner } = self;
        let stripe: &IpReputationStatsStripe = inner.stats.stripe();
        stripe.total_requests.fetch_add(1, Ordering::Relaxed);
        if !inner.enabled {
            stripe.bypassed.fetch_add(1, Ordering::Relaxed);
            put_summary_slot(
                ctx,
                IpReputationSummary {
                    client_ip: None,
                    threat_score: 0,
                    category_flags: 0,
                    action: IpReputationAction::Allow,
                    allowlisted: false,
                    bypassed: true,
                    monitored: false,
                    via_proxy: false,
                },
            );
            return Some(Status::Continue);
        }
        let lookup_path: &str = normalize_request_path(ctx.get_request().get_path().as_str());
        if is_path_excluded(&inner.exclusions, lookup_path) {
            stripe.bypassed.fetch_add(1, Ordering::Relaxed);
            put_summary_slot(
                ctx,
                IpReputationSummary {
                    client_ip: None,
                    threat_score: 0,
                    category_flags: 0,
                    action: IpReputationAction::Allow,
                    allowlisted: false,
                    bypassed: true,
                    monitored: false,
                    via_proxy: false,
                },
            );
            return Some(Status::Continue);
        }
        let (client_ip, via_proxy): ResolvedClientIp = resolve_client_ip(
            peer_ip,
            ctx.get_request().get_headers(),
            &inner.trusted_proxies,
            inner.max_trusted_hops,
            inner.trust_forwarded_header,
            inner.trust_x_real_ip,
        );
        if via_proxy {
            stripe.proxy_resolved.fetch_add(1, Ordering::Relaxed);
        }
        let Some(ip) = client_ip else {
            stripe.allowed.fetch_add(1, Ordering::Relaxed);
            put_summary_slot(
                ctx,
                IpReputationSummary {
                    client_ip: None,
                    threat_score: 0,
                    category_flags: 0,
                    action: IpReputationAction::Allow,
                    allowlisted: false,
                    bypassed: false,
                    monitored: false,
                    via_proxy,
                },
            );
            return Some(Status::Continue);
        };
        let rep: IpReputationLookup = self.lookup_ip(ip);
        if rep.get_allowlisted() {
            stripe.allowlisted.fetch_add(1, Ordering::Relaxed);
            stripe.allowed.fetch_add(1, Ordering::Relaxed);
            put_summary_slot(
                ctx,
                IpReputationSummary {
                    client_ip: Some(ip),
                    threat_score: 0,
                    category_flags: CATEGORY_TRUSTED_ALLOW,
                    action: IpReputationAction::Allow,
                    allowlisted: true,
                    bypassed: false,
                    monitored: false,
                    via_proxy,
                },
            );
            return Some(Status::Continue);
        }
        let score: u8 = rep.get_threat_score();
        let flags: u8 = rep.get_category_flags();
        let action: IpReputationAction = self.decide_action(score, flags);
        if action == IpReputationAction::Allow {
            stripe.allowed.fetch_add(1, Ordering::Relaxed);
            put_summary_slot(
                ctx,
                IpReputationSummary {
                    client_ip: Some(ip),
                    threat_score: score,
                    category_flags: flags,
                    action,
                    allowlisted: false,
                    bypassed: false,
                    monitored: false,
                    via_proxy,
                },
            );
            return Some(Status::Continue);
        }
        if action == IpReputationAction::TagOnly {
            let mut score_buf: [MaybeUninit<u8>; U64_STACK_CAP] =
                [const { MaybeUninit::uninit() }; U64_STACK_CAP];
            let score_str: &str = format_u64_stack(u64::from(score), &mut score_buf);
            let mut cat_buf: [MaybeUninit<u8>; CATEGORY_STACK_CAP] =
                [const { MaybeUninit::uninit() }; CATEGORY_STACK_CAP];
            let cat_str: &str = format_categories_stack(flags, &mut cat_buf);
            let req_headers: &mut RequestHeaders = ctx.get_mut_request().get_mut_headers();
            set_request_header_in_place(req_headers, HEADER_X_IP_REPUTATION_SCORE, score_str);
            set_request_header_in_place(req_headers, HEADER_X_IP_REPUTATION_CATEGORIES, cat_str);
            stripe.tagged.fetch_add(1, Ordering::Relaxed);
            put_summary_slot(
                ctx,
                IpReputationSummary {
                    client_ip: Some(ip),
                    threat_score: score,
                    category_flags: flags,
                    action,
                    allowlisted: false,
                    bypassed: false,
                    monitored: false,
                    via_proxy,
                },
            );
            return Some(Status::Continue);
        }
        if inner.monitor_only {
            stripe.monitored.fetch_add(1, Ordering::Relaxed);
            put_summary_slot(
                ctx,
                IpReputationSummary {
                    client_ip: Some(ip),
                    threat_score: score,
                    category_flags: flags,
                    action,
                    allowlisted: false,
                    bypassed: false,
                    monitored: true,
                    via_proxy,
                },
            );
            return Some(Status::Continue);
        }
        let pending: PendingWireAction = if action == IpReputationAction::Challenge {
            stripe.challenged.fetch_add(1, Ordering::Relaxed);
            PendingWireAction::Challenge
        } else {
            stripe.blocked.fetch_add(1, Ordering::Relaxed);
            PendingWireAction::Block
        };
        put_summary_slot(
            ctx,
            IpReputationSummary {
                client_ip: Some(ip),
                threat_score: score,
                category_flags: flags,
                action,
                allowlisted: false,
                bypassed: false,
                monitored: false,
                via_proxy,
            },
        );
        store_pending_wire(ctx, pending);
        None
    }

    /// Emits a staged `Challenge` (`429`/`403` + `Retry-After`) or `Block` (`403 Forbidden`) wire frame onto `stream`.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client transport stream.
    /// - `&mut Context` - Active Hyperlane request context.
    /// - `PendingWireAction` - Staged short-circuit action.
    ///
    /// # Returns
    ///
    /// - `Result<(), ResponseError>` - Transport write outcome.
    pub(crate) async fn emit_pending_wire(
        &self,
        stream: &mut Stream,
        ctx: &mut Context,
        action: PendingWireAction,
    ) -> Result<(), ResponseError> {
        let Self { inner } = self;
        let is_http1: bool = *ctx.get_request().get_version() == HttpVersion::Http1_1
            || *ctx.get_request().get_version() == HttpVersion::Http1_0;
        let is_head: bool = ctx.get_request().get_method().is_head();
        match action {
            PendingWireAction::Challenge => {
                if is_http1 {
                    let wire: &[u8] = if is_head {
                        &inner.wire_challenge_head
                    } else {
                        &inner.wire_challenge_full
                    };
                    stream.try_send(wire).await?;
                    return stream.try_flush().await;
                }
                let resp: &mut Response = ctx.get_mut_response();
                resp.set_status_code(inner.challenge_status_code)
                    .set_header(CONTENT_TYPE, inner.reject_content_type.as_ref())
                    .set_header(HEADER_RETRY_AFTER, inner.retry_after_str.as_ref());
                if inner.emit_action_header {
                    resp.set_header(HEADER_X_IP_REPUTATION_ACTION, ACTION_LABEL_CHALLENGE);
                }
                if !is_head {
                    resp.set_body(inner.challenge_body.as_ref());
                }
                ctx.try_send_response(stream).await
            }
            PendingWireAction::Block => {
                if is_http1 {
                    let wire: &[u8] = if is_head {
                        &inner.wire_block_head
                    } else {
                        &inner.wire_block_full
                    };
                    stream.try_send(wire).await?;
                    return stream.try_flush().await;
                }
                let resp: &mut Response = ctx.get_mut_response();
                resp.set_status_code(HttpStatus::Forbidden.code())
                    .set_header(CONTENT_TYPE, inner.reject_content_type.as_ref());
                if inner.emit_action_header {
                    resp.set_header(HEADER_X_IP_REPUTATION_ACTION, ACTION_LABEL_BLOCK);
                }
                if !is_head {
                    resp.set_body(inner.block_body.as_ref());
                }
                ctx.try_send_response(stream).await
            }
        }
    }

    /// Stamps the optional `X-IP-Reputation-Action` response debug echo header synchronously.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request/response context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always [`Status::Continue`].
    #[inline]
    pub fn apply_response_sync(&self, ctx: &mut Context) -> Status {
        let Self { inner } = self;
        if !inner.emit_action_header {
            return Status::Continue;
        }
        let label: &str = match get_summary_slot(ctx) {
            Some(summary) => summary.diagnostic_label(),
            None => ACTION_LABEL_ALLOW,
        };
        set_response_header_in_place(ctx.get_mut_response(), HEADER_X_IP_REPUTATION_ACTION, label);
        Status::Continue
    }

    /// Returns a point-in-time aggregated snapshot of all 32 atomic telemetry stripes.
    ///
    /// # Returns
    ///
    /// - `IpReputationStatsSnapshot` - Aggregated telemetry counters.
    #[must_use]
    pub fn stats(&self) -> IpReputationStatsSnapshot {
        let Self { inner } = self;
        inner.stats.snapshot()
    }

    /// Resets all 32 atomic telemetry stripes on this plugin instance to zero.
    pub fn reset_stats(&self) {
        let Self { inner } = self;
        inner.stats.reset();
    }

    /// Returns aggregated telemetry counters from the globally installed plugin, if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<IpReputationStatsSnapshot>` - Global telemetry snapshot, or `None`.
    #[must_use]
    pub fn global_stats() -> Option<IpReputationStatsSnapshot> {
        GLOBAL_IP_REPUTATION.get().map(Self::stats)
    }

    /// Resets telemetry counters on the globally installed plugin, if initialized.
    pub fn reset_global_stats() {
        if let Some(plugin) = GLOBAL_IP_REPUTATION.get() {
            plugin.reset_stats();
        }
    }
}

/// Implements [`ServerHook`] for [`IpReputationRequestHook`] (`#[request_middleware(-164)]`).
impl ServerHook for IpReputationRequestHook {
    /// Creates a new [`IpReputationRequestHook`] instance for Hyperlane hook dispatch.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client transport stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Ready hook instance.
    async fn new(_stream: &mut Stream, _ctx: &mut Context) -> Self {
        Self
    }

    /// Evaluates IP reputation synchronously without constructing an async future on pass-through paths.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client transport stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` synchronously, or `None` to flush a staged `Challenge`/`Block` wire frame.
    #[inline]
    fn try_handle_sync(stream: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(plugin) = GLOBAL_IP_REPUTATION.get() else {
            return Some(Status::Continue);
        };
        let peer_ip: Option<IpAddr> = stream
            .get_peer_addr()
            .ok()
            .map(|addr: SocketAddr| addr.ip());
        plugin.evaluate_request_sync(peer_ip, ctx)
    }

    /// Emits any staged frozen `Challenge`/`Block` wire frame and rejects further pipeline execution.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active client transport stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Reject` when short-circuited, or `Status::Continue`.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(plugin) = GLOBAL_IP_REPUTATION.get() else {
            return Status::Continue;
        };
        if let Some(pending) = take_pending_wire(ctx) {
            let _: Result<(), ResponseError> = plugin.emit_pending_wire(stream, ctx, pending).await;
            return Status::Reject;
        }
        let peer_ip: Option<IpAddr> = stream
            .get_peer_addr()
            .ok()
            .map(|addr: SocketAddr| addr.ip());
        let _: Option<Status> = plugin.evaluate_request_sync(peer_ip, ctx);
        if let Some(pending) = take_pending_wire(ctx) {
            let _: Result<(), ResponseError> = plugin.emit_pending_wire(stream, ctx, pending).await;
            return Status::Reject;
        }
        Status::Continue
    }
}

/// Implements [`ServerHook`] for [`IpReputationResponseHook`] (`#[response_middleware(-2)]`).
impl ServerHook for IpReputationResponseHook {
    /// Creates a new [`IpReputationResponseHook`] instance for Hyperlane hook dispatch.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client transport stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Ready hook instance.
    async fn new(_stream: &mut Stream, _ctx: &mut Context) -> Self {
        Self
    }

    /// Stamps the optional `X-IP-Reputation-Action` response debug echo header synchronously.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client transport stream.
    /// - `&mut Context` - Active Hyperlane request/response context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[inline]
    fn try_handle_sync(_stream: &mut Stream, ctx: &mut Context) -> Option<Status> {
        if let Some(plugin) = GLOBAL_IP_REPUTATION.get() {
            return Some(plugin.apply_response_sync(ctx));
        }
        Some(Status::Continue)
    }

    /// Async fallback delegating directly to [`IpReputationPlugin::apply_response_sync`].
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active client transport stream.
    /// - `&mut Context` - Active Hyperlane request/response context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always [`Status::Continue`].
    async fn handle(self, _stream: &mut Stream, ctx: &mut Context) -> Status {
        if let Some(plugin) = GLOBAL_IP_REPUTATION.get() {
            return plugin.apply_response_sync(ctx);
        }
        Status::Continue
    }
}
