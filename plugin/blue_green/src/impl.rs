use super::*;

/// Formatting implementation for [`BlueGreenError`].
impl Display for BlueGreenError {
    /// Formats a human-readable diagnostic message for this error variant.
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
            Self::AlreadyInitialized => {
                write!(f, "hyperlane-plugin-blue-green already initialized")
            }
            Self::InvalidHeaderName(name) => write!(f, "invalid HTTP header name: {name}"),
            Self::InvalidConfigValue(val) => write!(f, "invalid blue-green config value: {val}"),
            Self::InvalidRampBps(bps) => {
                write!(
                    f,
                    "invalid ramp weight {bps} bps (must be 0..={MAX_RAMP_BPS})"
                )
            }
            Self::InvalidAutoRollbackConfig(msg) => {
                write!(f, "invalid auto-rollback configuration: {msg}")
            }
            Self::InvalidCidr(cidr) => write!(f, "invalid trusted preview CIDR: {cidr}"),
            Self::InvalidRoutePath(path) => write!(f, "invalid route pin path: {path}"),
            Self::CooldownActive { remaining_ms } => {
                write!(
                    f,
                    "cutover/rollback cooldown active ({remaining_ms}ms remaining)"
                )
            }
        }
    }
}

/// Marks [`BlueGreenError`] as a standard Rust error.
impl Error for BlueGreenError {}

/// Inherent helpers for [`DeploymentSlot`].
impl DeploymentSlot {
    /// Returns the complementary deployment slot (`Blue <-> Green`).
    ///
    /// # Returns
    ///
    /// - `Self` - Opposite deployment slot.
    #[must_use]
    #[inline(always)]
    pub const fn opposite(self) -> Self {
        match self {
            Self::Blue => Self::Green,
            Self::Green => Self::Blue,
        }
    }

    /// Returns the canonical lowercase string label (`"blue"` or `"green"`).
    ///
    /// # Returns
    ///
    /// - `&'static str` - Lowercase slot label.
    #[must_use]
    #[inline(always)]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Blue => SLOT_LABEL_BLUE,
            Self::Green => SLOT_LABEL_GREEN,
        }
    }

    /// Encodes this slot into its compact atomic `u8` representation.
    ///
    /// # Returns
    ///
    /// - `u8` - `0` for Blue, `1` for Green.
    #[inline(always)]
    pub(crate) const fn to_u8(self) -> u8 {
        match self {
            Self::Blue => SLOT_U8_BLUE,
            Self::Green => SLOT_U8_GREEN,
        }
    }

    /// Decodes a compact atomic `u8` value into a [`DeploymentSlot`].
    ///
    /// # Arguments
    ///
    /// - `u8` - Atomic slot discriminant (`0` = Blue, non-zero = Green).
    ///
    /// # Returns
    ///
    /// - `Self` - Decoded deployment slot.
    #[inline(always)]
    pub(crate) const fn from_u8(raw: u8) -> Self {
        if raw == SLOT_U8_BLUE {
            Self::Blue
        } else {
            Self::Green
        }
    }

    /// Parses a case-insensitive slot name (`"blue"` or `"green"`).
    ///
    /// # Arguments
    ///
    /// - `&str` - Raw slot string.
    ///
    /// # Returns
    ///
    /// - `Option<Self>` - Parsed deployment slot, or `None`.
    #[must_use]
    #[inline]
    pub fn parse(raw: &str) -> Option<Self> {
        parse_slot_bytes(raw.as_bytes())
    }
}

/// Formatting implementation for [`DeploymentSlot`].
impl Display for DeploymentSlot {
    /// Formats this slot as `"blue"` or `"green"`.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting result.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Inherent helpers for [`BlueGreenDecision`].
impl BlueGreenDecision {
    /// Returns the compact lowercase diagnostic label for this routing decision.
    ///
    /// # Returns
    ///
    /// - `&'static str` - Decision label.
    #[must_use]
    #[inline(always)]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => DECISION_LABEL_ACTIVE,
            Self::GradualRamp => DECISION_LABEL_RAMP,
            Self::OverrideHeader => DECISION_LABEL_OVERRIDE_HEADER,
            Self::OverrideCookie => DECISION_LABEL_OVERRIDE_COOKIE,
            Self::RoutePin => DECISION_LABEL_ROUTE_PIN,
            Self::Bypassed => DECISION_LABEL_BYPASS,
            Self::Monitored => DECISION_LABEL_MONITOR,
        }
    }
}

/// Formatting implementation for [`BlueGreenDecision`].
impl Display for BlueGreenDecision {
    /// Formats this routing decision as its compact lowercase label.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting result.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Constructors for [`BlueGreenRouteRule`].
impl BlueGreenRouteRule {
    /// Creates an exact-path route pin rule.
    ///
    /// # Arguments
    ///
    /// - `P` - Exact path starting with `/` (e.g. `"/healthz"`).
    /// - `RouteSlotPin` - Pin or bypass policy.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed exact-path rule.
    pub fn exact<P>(path: P, pin: RouteSlotPin) -> Self
    where
        P: Into<String>,
    {
        Self {
            path: path.into(),
            is_prefix: false,
            pin,
        }
    }

    /// Creates a segment-bounded prefix route pin rule.
    ///
    /// # Arguments
    ///
    /// - `P` - Path prefix starting with `/` (e.g. `"/api/v2"`).
    /// - `RouteSlotPin` - Pin or bypass policy.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed prefix rule.
    pub fn prefix<P>(path: P, pin: RouteSlotPin) -> Self
    where
        P: Into<String>,
    {
        Self {
            path: path.into(),
            is_prefix: true,
            pin,
        }
    }
}

/// Default configuration for [`BlueGreenConfig`].
impl Default for BlueGreenConfig {
    /// Returns a production-safe default [`BlueGreenConfig`] with Blue active, 0 bps ramp,
    /// loopback-only preview overrides, downstream pool injection, and `X-Served-By-Slot` enabled.
    fn default() -> Self {
        Self {
            enabled: true,
            initial_active_slot: DeploymentSlot::Blue,
            initial_ramp_bps: 0,
            blue_pool: DEFAULT_BLUE_POOL.to_owned(),
            green_pool: DEFAULT_GREEN_POOL.to_owned(),
            override_header: DEFAULT_OVERRIDE_HEADER.to_owned(),
            preview_cookie: DEFAULT_PREVIEW_COOKIE.to_owned(),
            accept_override_header: true,
            accept_preview_cookie: true,
            allow_public_overrides: false,
            preview_token_header: DEFAULT_PREVIEW_TOKEN_HEADER.to_owned(),
            preview_token: None,
            trusted_preview_cidrs: Vec::new(),
            allow_loopback_overrides: true,
            cohort_header: DEFAULT_COHORT_HEADER.to_owned(),
            cohort_cookie: None,
            hash_seed: DEFAULT_HASH_SEED.to_owned(),
            fallback_cohort: DEFAULT_FALLBACK_COHORT.to_owned(),
            target_pool_header: DEFAULT_TARGET_POOL_HEADER.to_owned(),
            deployment_color_header: DEFAULT_DEPLOYMENT_COLOR_HEADER.to_owned(),
            served_by_header: DEFAULT_SERVED_BY_HEADER.to_owned(),
            inject_downstream_headers: true,
            emit_response_header: true,
            emit_sticky_cookie: false,
            sticky_cookie_secure: true,
            sticky_cookie_max_age_secs: DEFAULT_COOKIE_MAX_AGE_SECS,
            emit_vary_header: false,
            min_cooldown_ms: DEFAULT_MIN_COOLDOWN_MS,
            auto_rollback_enabled: false,
            error_window_ms: DEFAULT_ERROR_WINDOW_MS,
            auto_rollback_min_samples: DEFAULT_AUTO_ROLLBACK_MIN_SAMPLES,
            auto_rollback_error_bps: DEFAULT_AUTO_ROLLBACK_ERROR_BPS,
            route_rules: Vec::new(),
            monitor_only: false,
        }
    }
}

/// Presets and fluent builder methods for [`BlueGreenConfig`].
impl BlueGreenConfig {
    /// Constructs a [`BlueGreenConfig`] from one of the five curated enterprise presets.
    ///
    /// # Arguments
    ///
    /// - `BlueGreenPreset` - Preset profile to materialize.
    ///
    /// # Returns
    ///
    /// - `Self` - Preconfigured [`BlueGreenConfig`].
    #[must_use]
    pub fn from_preset(preset: BlueGreenPreset) -> Self {
        match preset {
            BlueGreenPreset::InstantCutover => Self::instant_cutover(),
            BlueGreenPreset::GradualRamp10Pct => Self::gradual_ramp_10pct(),
            BlueGreenPreset::StickyCookiePreview => Self::sticky_cookie_preview(),
            BlueGreenPreset::AutoRollbackStrict => Self::auto_rollback_strict(),
            BlueGreenPreset::MonitorAudit => Self::monitor_audit(),
        }
    }

    /// Preset 1: Instant atomic cutover with internal-only preview overrides and 30s cooldown.
    ///
    /// # Returns
    ///
    /// - `Self` - Instant-cutover configuration.
    #[must_use]
    pub fn instant_cutover() -> Self {
        Self::default()
    }

    /// Preset 2: 10% (`1_000` bps) deterministic `XxHash3_64` sticky cohort ramp to standby with `Vary` emission.
    ///
    /// # Returns
    ///
    /// - `Self` - Gradual 10% ramp configuration.
    #[must_use]
    pub fn gradual_ramp_10pct() -> Self {
        Self::default()
            .with_initial_ramp_bps(PRESET_GRADUAL_RAMP_10PCT_BPS)
            .with_emit_vary_header(true)
    }

    /// Preset 3: Sticky `Set-Cookie` emission with internal preview token and RFC 1918/loopback CIDR authorization.
    ///
    /// # Returns
    ///
    /// - `Self` - Sticky preview cookie configuration.
    #[must_use]
    pub fn sticky_cookie_preview() -> Self {
        Self::default()
            .with_emit_sticky_cookie(true)
            .with_preview_token(PRESET_PREVIEW_TOKEN)
            .with_trusted_preview_cidrs(vec![
                CIDR_LOOPBACK_V4.to_owned(),
                CIDR_RFC1918_10.to_owned(),
                CIDR_RFC1918_172.to_owned(),
                CIDR_RFC1918_192.to_owned(),
            ])
            .with_emit_vary_header(true)
    }

    /// Preset 4: Strict automatic rolling-window `5xx` rollback (`5%` threshold over `60s`, min `20` samples, `10s` cooldown).
    ///
    /// # Returns
    ///
    /// - `Self` - Auto-rollback configuration.
    #[must_use]
    pub fn auto_rollback_strict() -> Self {
        Self::default()
            .with_min_cooldown_ms(PRESET_STRICT_COOLDOWN_MS)
            .with_auto_rollback_enabled(true)
            .with_error_window_ms(DEFAULT_ERROR_WINDOW_MS)
            .with_auto_rollback_min_samples(DEFAULT_AUTO_ROLLBACK_MIN_SAMPLES)
            .with_auto_rollback_error_bps(DEFAULT_AUTO_ROLLBACK_ERROR_BPS)
    }

    /// Preset 5: Dry-run audit mode evaluating routing and telemetry without mutating headers or triggering auto-rollback.
    ///
    /// # Returns
    ///
    /// - `Self` - Monitor-only audit configuration.
    #[must_use]
    pub fn monitor_audit() -> Self {
        Self::default()
            .with_monitor_only(true)
            .with_initial_ramp_bps(PRESET_GRADUAL_RAMP_10PCT_BPS)
    }

    /// Enables or disables the plugin globally.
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

    /// Sets the initial active deployment slot.
    ///
    /// # Arguments
    ///
    /// - `DeploymentSlot` - Initial active slot (`Blue` or `Green`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_initial_active_slot(mut self, slot: DeploymentSlot) -> Self {
        self.set_initial_active_slot(slot);
        self
    }

    /// Sets the initial gradual ramp/drain weight in basis points (`0..=10_000`).
    ///
    /// # Arguments
    ///
    /// - `u16` - Basis points routed to the standby slot.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_initial_ramp_bps(mut self, bps: u16) -> Self {
        self.set_initial_ramp_bps(bps);
        self
    }

    /// Sets the Blue and Green upstream pool names injected into `X-Target-Pool`.
    ///
    /// # Arguments
    ///
    /// - `B` - Blue pool identifier.
    /// - `G` - Green pool identifier.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_pools<B, G>(mut self, blue_pool: B, green_pool: G) -> Self
    where
        B: Into<String>,
        G: Into<String>,
    {
        self.set_blue_pool(blue_pool.into());
        self.set_green_pool(green_pool.into());
        self
    }

    /// Sets the request override header name.
    ///
    /// # Arguments
    ///
    /// - `S` - Header name.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_override_header<S>(mut self, header: S) -> Self
    where
        S: Into<String>,
    {
        self.set_override_header(header.into());
        self
    }

    /// Sets the preview cookie name.
    ///
    /// # Arguments
    ///
    /// - `S` - Cookie name.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_preview_cookie<S>(mut self, cookie: S) -> Self
    where
        S: Into<String>,
    {
        self.set_preview_cookie(cookie.into());
        self
    }

    /// Enables or disables accepting `X-Deployment-Slot` request header overrides.
    ///
    /// # Arguments
    ///
    /// - `bool` - Enable flag.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_accept_override_header(mut self, accept: bool) -> Self {
        self.set_accept_override_header(accept);
        self
    }

    /// Enables or disables accepting preview cookie overrides.
    ///
    /// # Arguments
    ///
    /// - `bool` - Enable flag.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_accept_preview_cookie(mut self, accept: bool) -> Self {
        self.set_accept_preview_cookie(accept);
        self
    }

    /// Controls whether untrusted public callers may submit preview overrides without a token or trusted CIDR.
    ///
    /// # Arguments
    ///
    /// - `bool` - Public override toggle.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_allow_public_overrides(mut self, allow: bool) -> Self {
        self.set_allow_public_overrides(allow);
        self
    }

    /// Sets the preview authorization token header name.
    ///
    /// # Arguments
    ///
    /// - `S` - Header name.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_preview_token_header<S>(mut self, header: S) -> Self
    where
        S: Into<String>,
    {
        self.set_preview_token_header(header.into());
        self
    }

    /// Sets the shared secret authorizing preview overrides from outside trusted CIDRs.
    ///
    /// # Arguments
    ///
    /// - `S` - Secret preview token string.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_preview_token<S>(mut self, token: S) -> Self
    where
        S: Into<String>,
    {
        self.set_preview_token(Some(token.into()));
        self
    }

    /// Sets the list of trusted internal IPv4/IPv6 CIDR ranges permitted to submit preview overrides.
    ///
    /// # Arguments
    ///
    /// - `Vec<String>` - CIDR strings.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_trusted_preview_cidrs(mut self, cidrs: Vec<String>) -> Self {
        self.set_trusted_preview_cidrs(cidrs);
        self
    }

    /// Enables or disables automatic preview override trust for loopback peers (`127.0.0.0/8`, `::1`).
    ///
    /// # Arguments
    ///
    /// - `bool` - Loopback trust flag.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_allow_loopback_overrides(mut self, allow: bool) -> Self {
        self.set_allow_loopback_overrides(allow);
        self
    }

    /// Sets the request header carrying the sticky cohort key during gradual ramp/drain.
    ///
    /// # Arguments
    ///
    /// - `S` - Header name.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_cohort_header<S>(mut self, header: S) -> Self
    where
        S: Into<String>,
    {
        self.set_cohort_header(header.into());
        self
    }

    /// Sets the optional secondary cookie carrying the sticky cohort key.
    ///
    /// # Arguments
    ///
    /// - `S` - Cookie name.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_cohort_cookie<S>(mut self, cookie: S) -> Self
    where
        S: Into<String>,
    {
        self.set_cohort_cookie(Some(cookie.into()));
        self
    }

    /// Sets the deterministic `XxHash3_64` cohort hash seed.
    ///
    /// # Arguments
    ///
    /// - `S` - Non-empty seed token.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_hash_seed<S>(mut self, seed: S) -> Self
    where
        S: Into<String>,
    {
        self.set_hash_seed(seed.into());
        self
    }

    /// Enables or disables downstream `X-Target-Pool` and `X-Deployment-Color` injection.
    ///
    /// # Arguments
    ///
    /// - `bool` - Downstream injection toggle.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_inject_downstream_headers(mut self, inject: bool) -> Self {
        self.set_inject_downstream_headers(inject);
        self
    }

    /// Enables or disables stamping `X-Served-By-Slot` on outgoing responses.
    ///
    /// # Arguments
    ///
    /// - `bool` - Response header toggle.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_emit_response_header(mut self, emit: bool) -> Self {
        self.set_emit_response_header(emit);
        self
    }

    /// Enables or disables sticky `Set-Cookie` emission on outgoing responses.
    ///
    /// # Arguments
    ///
    /// - `bool` - Sticky cookie toggle.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_emit_sticky_cookie(mut self, emit: bool) -> Self {
        self.set_emit_sticky_cookie(emit);
        self
    }

    /// Configures `Secure` flag and `Max-Age` seconds on emitted sticky `Set-Cookie` headers.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether to include `; Secure`.
    /// - `u64` - `Max-Age` in seconds (`0` omits `Max-Age`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_sticky_cookie_options(mut self, secure: bool, max_age_secs: u64) -> Self {
        self.set_sticky_cookie_secure(secure);
        self.set_sticky_cookie_max_age_secs(max_age_secs);
        self
    }

    /// Enables or disables `Vary` header merging on outgoing responses.
    ///
    /// # Arguments
    ///
    /// - `bool` - `Vary` emission toggle.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_emit_vary_header(mut self, emit: bool) -> Self {
        self.set_emit_vary_header(emit);
        self
    }

    /// Sets the minimum cooldown in milliseconds between consecutive cutover or rollback operations.
    ///
    /// # Arguments
    ///
    /// - `u64` - Cooldown duration in milliseconds (`0` disables cooldown).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_min_cooldown_ms(mut self, cooldown_ms: u64) -> Self {
        self.set_min_cooldown_ms(cooldown_ms);
        self
    }

    /// Enables or disables automatic rolling-window `5xx` error-rate rollback.
    ///
    /// # Arguments
    ///
    /// - `bool` - Auto-rollback toggle.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_auto_rollback_enabled(mut self, enabled: bool) -> Self {
        self.set_auto_rollback_enabled(enabled);
        self
    }

    /// Sets the rolling `5xx` error window duration in milliseconds.
    ///
    /// # Arguments
    ///
    /// - `u64` - Window duration in milliseconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_error_window_ms(mut self, window_ms: u64) -> Self {
        self.set_error_window_ms(window_ms);
        self
    }

    /// Sets the minimum responses required inside a window before automatic rollback may trigger.
    ///
    /// # Arguments
    ///
    /// - `u64` - Minimum response sample count.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_auto_rollback_min_samples(mut self, min_samples: u64) -> Self {
        self.set_auto_rollback_min_samples(min_samples);
        self
    }

    /// Sets the `5xx` error-rate threshold in basis points (`1..=10_000`) triggering automatic rollback.
    ///
    /// # Arguments
    ///
    /// - `u16` - Error threshold in basis points.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_auto_rollback_error_bps(mut self, error_bps: u16) -> Self {
        self.set_auto_rollback_error_bps(error_bps);
        self
    }

    /// Appends a per-route slot pin or bypass rule.
    ///
    /// # Arguments
    ///
    /// - `BlueGreenRouteRule` - Route rule to append.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_route_rule(mut self, rule: BlueGreenRouteRule) -> Self {
        self.get_mut_route_rules().push(rule);
        self
    }

    /// Enables or disables `monitor_only` dry-run audit mode.
    ///
    /// # Arguments
    ///
    /// - `bool` - Dry-run toggle.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_monitor_only(mut self, monitor_only: bool) -> Self {
        self.set_monitor_only(monitor_only);
        self
    }
}

/// Compilation and O(1) lookup for [`V4Dir16Table`].
impl V4Dir16Table {
    /// Compiles merged IPv4 intervals into an O(1) DIR-16 root table with sorted `/17`–`/32` buckets.
    ///
    /// # Arguments
    ///
    /// - `Vec<V4Interval>` - Raw IPv4 intervals.
    ///
    /// # Returns
    ///
    /// - `Self` - Compiled DIR-16 lookup table.
    pub(crate) fn compile(mut ranges: Vec<V4Interval>) -> Self {
        merge_v4_intervals(&mut ranges);
        let mut tbl16: Box<[u32; DIR16_TABLE_LEN]> = Box::new([0u32; DIR16_TABLE_LEN]);
        if ranges.is_empty() {
            return Self {
                has_entries: false,
                tbl16,
                long_buckets: Box::new([]),
            };
        }
        let mut bucket_map: HashMap<u16, Vec<V4Interval>> = HashMap::new();
        for (start, end) in ranges {
            let hi_start: u32 = start >> 16;
            let hi_end: u32 = end >> 16;
            for hi in hi_start..=hi_end {
                let lo_bound: u32 = hi << 16;
                let hi_bound: u32 = lo_bound | 0xFFFF;
                let seg_s: u32 = start.max(lo_bound);
                let seg_e: u32 = end.min(hi_bound);
                if seg_s == lo_bound && seg_e == hi_bound {
                    tbl16[hi as usize] = DIR16_DIRECT_MATCH;
                } else {
                    bucket_map
                        .entry(hi as u16)
                        .or_default()
                        .push((seg_s, seg_e));
                }
            }
        }
        let mut sorted_buckets: Vec<(u16, Vec<V4Interval>)> = bucket_map.into_iter().collect();
        sorted_buckets.sort_unstable_by_key(|(hi, _): &(u16, Vec<V4Interval>)| *hi);
        let mut long_buckets: Vec<Box<[V4Interval]>> = Vec::with_capacity(sorted_buckets.len());
        for (hi, mut list) in sorted_buckets {
            merge_v4_intervals(&mut list);
            let idx: u32 = long_buckets.len() as u32;
            long_buckets.push(list.into_boxed_slice());
            tbl16[usize::from(hi)] = DIR16_INDIRECT_BIT | idx;
        }
        Self {
            has_entries: true,
            tbl16,
            long_buckets: long_buckets.into_boxed_slice(),
        }
    }

    /// Checks whether `addr` belongs to any compiled IPv4 CIDR in O(1) for `/0`–`/16` or O(log k) for `/17`–`/32`.
    ///
    /// # Arguments
    ///
    /// - `Ipv4Addr` - Candidate IPv4 address.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when matched.
    #[inline(always)]
    pub(crate) fn contains(&self, addr: Ipv4Addr) -> bool {
        let Self {
            has_entries,
            tbl16,
            long_buckets,
        } = self;
        if !*has_entries {
            return false;
        }
        let val: u32 = u32::from(addr);
        let entry: u32 = tbl16[(val >> 16) as usize];
        if entry == 0 {
            return false;
        }
        if entry == DIR16_DIRECT_MATCH {
            return true;
        }
        let bucket: &[V4Interval] = &long_buckets[(entry & !DIR16_INDIRECT_BIT) as usize];
        if bucket.len() <= LINEAR_INTERVAL_LIMIT {
            for &(s, e) in bucket.iter() {
                if val < s {
                    return false;
                }
                if val <= e {
                    return true;
                }
            }
            return false;
        }
        let idx: usize = bucket.partition_point(|&(s, _): &V4Interval| s <= val);
        idx > 0 && val <= bucket[idx - 1].1
    }
}

/// Compilation and binary-search lookup for [`V6CidrTable`].
impl V6CidrTable {
    /// Compiles raw IPv6 intervals into sorted disjoint intervals.
    ///
    /// # Arguments
    ///
    /// - `Vec<V6Interval>` - Raw IPv6 intervals.
    ///
    /// # Returns
    ///
    /// - `Self` - Compiled IPv6 lookup table.
    pub(crate) fn compile(mut ranges: Vec<V6Interval>) -> Self {
        merge_v6_intervals(&mut ranges);
        Self {
            intervals: ranges.into_boxed_slice(),
        }
    }

    /// Checks whether `addr` belongs to any compiled IPv6 CIDR.
    ///
    /// # Arguments
    ///
    /// - `Ipv6Addr` - Candidate IPv6 address.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when matched.
    #[inline(always)]
    pub(crate) fn contains(&self, addr: Ipv6Addr) -> bool {
        let Self { intervals } = self;
        if intervals.is_empty() {
            return false;
        }
        let val: u128 = u128::from(addr);
        if intervals.len() <= LINEAR_INTERVAL_LIMIT {
            for &(s, e) in intervals.iter() {
                if val < s {
                    return false;
                }
                if val <= e {
                    return true;
                }
            }
            return false;
        }
        let idx: usize = intervals.partition_point(|&(s, _): &V6Interval| s <= val);
        idx > 0 && val <= intervals[idx - 1].1
    }
}

/// Compilation and prefiltered matching for [`CompiledRouteTable`].
impl CompiledRouteTable {
    /// Compiles declarative per-route rules into prefiltered exact and longest-first prefix tables.
    ///
    /// # Arguments
    ///
    /// - `&[BlueGreenRouteRule]` - Declarative route rules.
    ///
    /// # Returns
    ///
    /// - `Result<Self, BlueGreenError>` - Compiled route table or path validation error.
    pub(crate) fn compile(rules: &[BlueGreenRouteRule]) -> Result<Self, BlueGreenError> {
        let mut exact: Vec<CompiledRouteRule> = Vec::new();
        let mut prefixes: Vec<CompiledRouteRule> = Vec::new();
        let mut exact_len_mask: u64 = 0;
        let mut exact_first_mask: ByteBitset256 = [0u64; 4];
        let mut exact_root_pin: Option<RouteSlotPin> = None;
        let mut prefix_first_mask: ByteBitset256 = [0u64; 4];
        let mut prefix_root_pin: Option<RouteSlotPin> = None;
        for rule in rules.iter() {
            let norm: Box<str> = normalize_config_path(rule.get_path().as_str())?;
            let pin: RouteSlotPin = rule.get_pin();
            if rule.get_is_prefix() {
                let bytes: &[u8] = norm.as_bytes();
                if bytes.len() == 1 {
                    if prefix_root_pin.is_none() {
                        prefix_root_pin = Some(pin);
                    }
                } else {
                    bitset256_set(&mut prefix_first_mask, bytes[1]);
                    prefixes.push(CompiledRouteRule { path: norm, pin });
                }
            } else {
                let bytes: &[u8] = norm.as_bytes();
                if bytes.len() == 1 {
                    if exact_root_pin.is_none() {
                        exact_root_pin = Some(pin);
                    }
                } else {
                    exact_len_mask |= len_mask_bit(bytes.len());
                    bitset256_set(&mut exact_first_mask, bytes[1]);
                    exact.push(CompiledRouteRule { path: norm, pin });
                }
            }
        }
        prefixes.sort_by(|a: &CompiledRouteRule, b: &CompiledRouteRule| {
            b.path.len().cmp(&a.path.len())
        });
        let has_rules: bool = exact_root_pin.is_some()
            || prefix_root_pin.is_some()
            || !exact.is_empty()
            || !prefixes.is_empty();
        Ok(Self {
            exact: exact.into_boxed_slice(),
            exact_len_mask,
            exact_first_mask,
            exact_root_pin,
            prefixes: prefixes.into_boxed_slice(),
            prefix_first_mask,
            prefix_root_pin,
            has_rules,
        })
    }

    /// Resolves the highest-precedence per-route pin for normalized `path` (exact first, then longest prefix).
    ///
    /// # Arguments
    ///
    /// - `&str` - Normalized incoming request path.
    ///
    /// # Returns
    ///
    /// - `Option<RouteSlotPin>` - Matched route pin policy, if any.
    #[inline]
    pub(crate) fn match_pin(&self, path: &str) -> Option<RouteSlotPin> {
        let Self {
            exact,
            exact_len_mask,
            exact_first_mask,
            exact_root_pin,
            prefixes,
            prefix_first_mask,
            prefix_root_pin,
            has_rules,
        } = self;
        if !*has_rules {
            return None;
        }
        let pb: &[u8] = path.as_bytes();
        let plen: usize = pb.len();
        if plen <= 1 {
            return exact_root_pin.or(*prefix_root_pin);
        }
        let b1: u8 = pb[1];
        if (*exact_len_mask & len_mask_bit(plen)) != 0 && bitset256_contains(exact_first_mask, b1) {
            for rule in exact.iter() {
                if rule.path.len() == plen && rule.path.as_bytes() == pb {
                    return Some(rule.pin);
                }
            }
        }
        if bitset256_contains(prefix_first_mask, b1) {
            for rule in prefixes.iter() {
                if matches_segment_prefix(path, rule.path.as_ref()) {
                    return Some(rule.pin);
                }
            }
        }
        *prefix_root_pin
    }
}

/// Core internal runtime helpers for [`BlueGreenEngineInner`].
impl BlueGreenEngineInner {
    /// Returns the calling thread's dedicated telemetry stripe.
    ///
    /// # Returns
    ///
    /// - `&BlueGreenTelemetryStripe` - Cache-line-isolated stripe.
    #[inline(always)]
    pub(crate) fn stripe(&self) -> &BlueGreenTelemetryStripe {
        let Self { telemetry, .. } = self;
        &telemetry[current_blue_green_stripe()]
    }

    /// Returns monotonic elapsed milliseconds since engine creation (`>= 1` once any transition runs).
    ///
    /// # Returns
    ///
    /// - `u64` - Monotonic elapsed milliseconds.
    #[inline(always)]
    pub(crate) fn elapsed_ms(&self) -> u64 {
        let Self { origin, .. } = self;
        origin.elapsed().as_millis().min(u128::from(u64::MAX)) as u64
    }

    /// Returns the upstream pool name mapped to `slot`.
    ///
    /// # Arguments
    ///
    /// - `DeploymentSlot` - Target deployment slot.
    ///
    /// # Returns
    ///
    /// - `&str` - Upstream pool identifier.
    #[inline(always)]
    pub(crate) fn pool_for_slot(&self, slot: DeploymentSlot) -> &str {
        let Self {
            blue_pool,
            green_pool,
            ..
        } = self;
        match slot {
            DeploymentSlot::Blue => blue_pool.as_ref(),
            DeploymentSlot::Green => green_pool.as_ref(),
        }
    }

    /// Returns the precompiled `Set-Cookie` header value mapped to `slot`.
    ///
    /// # Arguments
    ///
    /// - `DeploymentSlot` - Target deployment slot.
    ///
    /// # Returns
    ///
    /// - `&str` - Precompiled `Set-Cookie` value.
    #[inline(always)]
    pub(crate) fn set_cookie_for_slot(&self, slot: DeploymentSlot) -> &str {
        let Self {
            set_cookie_blue,
            set_cookie_green,
            ..
        } = self;
        match slot {
            DeploymentSlot::Blue => set_cookie_blue.as_ref(),
            DeploymentSlot::Green => set_cookie_green.as_ref(),
        }
    }

    /// Checks whether a caller with `peer_ip` and optional `token_hdr` is authorized to submit preview overrides.
    ///
    /// # Arguments
    ///
    /// - `Option<IpAddr>` - Canonicalized peer IP address.
    /// - `Option<&str>` - Value of `preview_token_header`, if sent.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when preview overrides are permitted for this request.
    #[inline]
    pub(crate) fn is_override_authorized(
        &self,
        peer_ip: Option<IpAddr>,
        token_hdr: Option<&str>,
    ) -> bool {
        let Self {
            allow_public_overrides,
            preview_token,
            v4_trusted,
            v6_trusted,
            allow_loopback_overrides,
            ..
        } = self;
        if *allow_public_overrides {
            return true;
        }
        if let Some(expected) = preview_token
            && let Some(presented) = token_hdr
            && constant_time_eq(trim_ows(presented.as_bytes()), expected.as_ref())
        {
            return true;
        }
        let Some(ip) = peer_ip else {
            return false;
        };
        if *allow_loopback_overrides && ip.is_loopback() {
            return true;
        }
        match ip {
            IpAddr::V4(v4) => v4_trusted.contains(v4),
            IpAddr::V6(v6) => v6_trusted.contains(v6),
        }
    }

    /// Attempts an atomic slot switch (`flip` or explicit target) honoring optional cooldown enforcement.
    ///
    /// # Arguments
    ///
    /// - `Option<DeploymentSlot>` - `Some(target)` for idempotent switch, or `None` to flip active slot.
    /// - `bool` - When `true`, bypasses `min_cooldown_ms`.
    /// - `bool` - When `true`, marks transition as rollback (vs cutover).
    /// - `bool` - When `true`, marks transition as automatic `5xx` rollback.
    ///
    /// # Returns
    ///
    /// - `Result<BlueGreenTransition, BlueGreenError>` - Transition outcome or [`BlueGreenError::CooldownActive`].
    pub(crate) fn perform_transition(
        &self,
        explicit_target: Option<DeploymentSlot>,
        force: bool,
        is_rollback: bool,
        automatic: bool,
    ) -> Result<BlueGreenTransition, BlueGreenError> {
        let Self {
            state,
            min_cooldown_ms,
            ..
        } = self;
        let current: DeploymentSlot =
            DeploymentSlot::from_u8(state.active_slot.load(Ordering::Acquire));
        let target: DeploymentSlot = match explicit_target {
            Some(t) if t == current => {
                return Ok(BlueGreenTransition {
                    previous_slot: current,
                    active_slot: current,
                    epoch: state.epoch.load(Ordering::Acquire),
                    changed: false,
                    automatic,
                });
            }
            Some(t) => t,
            None => current.opposite(),
        };
        let now_ms: u64 = self.elapsed_ms().max(1);
        if !force && *min_cooldown_ms > 0 {
            let last_ms: u64 = state.last_switch_ms.load(Ordering::Acquire);
            if last_ms != 0 {
                let elapsed: u64 = now_ms.saturating_sub(last_ms);
                if elapsed < *min_cooldown_ms {
                    return Err(BlueGreenError::CooldownActive {
                        remaining_ms: *min_cooldown_ms - elapsed,
                    });
                }
            }
        }
        let prev_raw: u8 = state.active_slot.swap(target.to_u8(), Ordering::AcqRel);
        state.ramp_bps.store(0, Ordering::Release);
        state.last_switch_ms.store(now_ms, Ordering::Release);
        let new_epoch: u64 = state.epoch.fetch_add(1, Ordering::AcqRel) + 1;
        if !automatic {
            if is_rollback {
                let _: u64 = state.manual_rollbacks.fetch_add(1, Ordering::Relaxed);
            } else {
                let _: u64 = state.manual_cutovers.fetch_add(1, Ordering::Relaxed);
            }
        }
        let prev_slot: DeploymentSlot = DeploymentSlot::from_u8(prev_raw);
        Ok(BlueGreenTransition {
            previous_slot: prev_slot,
            active_slot: target,
            epoch: new_epoch,
            changed: prev_slot != target,
            automatic,
        })
    }

    /// Updates the rolling `5xx` error window and triggers an atomic automatic rollback when thresholds are breached.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` when the response status is in `500..=599`.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when this response triggered an automatic rollback.
    #[cold]
    #[inline(never)]
    pub(crate) fn record_error_window_and_maybe_rollback(&self, is_5xx: bool) -> bool {
        let Self {
            error_window,
            error_window_ms,
            auto_rollback_min_samples,
            auto_rollback_error_bps,
            ..
        } = self;
        let current_window: u64 = self.elapsed_ms() / (*error_window_ms);
        let observed_window: u64 = error_window.window_id.load(Ordering::Acquire);
        if observed_window != current_window {
            error_window
                .window_id
                .store(current_window, Ordering::Release);
            error_window.total_responses.store(0, Ordering::Release);
            error_window.error_5xx_count.store(0, Ordering::Release);
        }
        let total: u64 = error_window.total_responses.fetch_add(1, Ordering::AcqRel) + 1;
        let errors: u64 = if is_5xx {
            error_window.error_5xx_count.fetch_add(1, Ordering::AcqRel) + 1
        } else {
            return false;
        };
        if total < *auto_rollback_min_samples {
            return false;
        }
        let rate_bps: u64 = errors.saturating_mul(u64::from(MAX_RAMP_BPS)) / total;
        if rate_bps < u64::from(*auto_rollback_error_bps) {
            return false;
        }
        if self.perform_transition(None, false, true, true).is_ok() {
            error_window.total_responses.store(0, Ordering::Release);
            error_window.error_5xx_count.store(0, Ordering::Release);
            let _: u64 = error_window.auto_rollbacks.fetch_add(1, Ordering::Relaxed);
            return true;
        }
        false
    }
}

/// Core compilation, atomic traffic governance, and synchronous hook evaluation for [`BlueGreenEngine`].
impl BlueGreenEngine {
    /// Validates and compiles `config` into a lock-free [`BlueGreenEngine`].
    ///
    /// # Arguments
    ///
    /// - `BlueGreenConfig` - Declarative Blue/Green configuration.
    ///
    /// # Returns
    ///
    /// - `Result<Self, BlueGreenError>` - Compiled engine handle or validation error.
    pub fn compile(config: BlueGreenConfig) -> Result<Self, BlueGreenError> {
        if config.get_initial_ramp_bps() > MAX_RAMP_BPS {
            return Err(BlueGreenError::InvalidRampBps(
                config.get_initial_ramp_bps(),
            ));
        }
        if config.get_auto_rollback_enabled() {
            if config.get_error_window_ms() == 0 {
                return Err(BlueGreenError::InvalidAutoRollbackConfig(
                    ERR_AUTO_ROLLBACK_WINDOW.to_owned(),
                ));
            }
            if config.get_auto_rollback_min_samples() == 0 {
                return Err(BlueGreenError::InvalidAutoRollbackConfig(
                    ERR_AUTO_ROLLBACK_MIN_SAMPLES.to_owned(),
                ));
            }
            if config.get_auto_rollback_error_bps() == 0
                || config.get_auto_rollback_error_bps() > MAX_RAMP_BPS
            {
                return Err(BlueGreenError::InvalidAutoRollbackConfig(
                    ERR_AUTO_ROLLBACK_ERROR_BPS.to_owned(),
                ));
            }
        }
        for hdr in [
            config.get_override_header().as_str(),
            config.get_preview_token_header().as_str(),
            config.get_cohort_header().as_str(),
            config.get_target_pool_header().as_str(),
            config.get_deployment_color_header().as_str(),
            config.get_served_by_header().as_str(),
        ] {
            if !is_valid_header_name(hdr) {
                return Err(BlueGreenError::InvalidHeaderName(hdr.to_owned()));
            }
        }
        for tok in [
            config.get_blue_pool().as_str(),
            config.get_green_pool().as_str(),
            config.get_preview_cookie().as_str(),
            config.get_hash_seed().as_str(),
            config.get_fallback_cohort().as_str(),
        ] {
            if !is_valid_config_token(tok) {
                return Err(BlueGreenError::InvalidConfigValue(tok.to_owned()));
            }
        }
        let cohort_cookie: Option<Box<str>> = match config.try_get_cohort_cookie() {
            Some(name) => {
                if !is_valid_config_token(name.as_str()) {
                    return Err(BlueGreenError::InvalidConfigValue(name.clone()));
                }
                Some(name.as_str().into())
            }
            None => None,
        };
        let preview_token: Option<Box<[u8]>> = match config.try_get_preview_token() {
            Some(tok) => {
                if !is_valid_config_token(tok.as_str()) {
                    return Err(BlueGreenError::InvalidConfigValue(tok.clone()));
                }
                Some(tok.as_bytes().into())
            }
            None => None,
        };
        let mut v4_ranges: Vec<V4Interval> = Vec::new();
        let mut v6_ranges: Vec<V6Interval> = Vec::new();
        for cidr in config.get_trusted_preview_cidrs().iter() {
            match parse_cidr_range(cidr.as_str())? {
                Ok(v4) => v4_ranges.push(v4),
                Err(v6) => v6_ranges.push(v6),
            }
        }
        let v4_trusted: V4Dir16Table = V4Dir16Table::compile(v4_ranges);
        let v6_trusted: V6CidrTable = V6CidrTable::compile(v6_ranges);
        let route_table: CompiledRouteTable =
            CompiledRouteTable::compile(config.get_route_rules().as_slice())?;
        let override_header: Box<str> = config.get_override_header().to_ascii_lowercase().into();
        let preview_token_header: Box<str> = config
            .get_preview_token_header()
            .to_ascii_lowercase()
            .into();
        let cohort_header: Box<str> = config.get_cohort_header().to_ascii_lowercase().into();
        let target_pool_header: Box<str> =
            config.get_target_pool_header().to_ascii_lowercase().into();
        let deployment_color_header: Box<str> = config
            .get_deployment_color_header()
            .to_ascii_lowercase()
            .into();
        let served_by_header: Box<str> = config.get_served_by_header().to_ascii_lowercase().into();
        let mut hash_seed_vec: Vec<u8> = Vec::with_capacity(config.get_hash_seed().len() + 1);
        hash_seed_vec.extend_from_slice(config.get_hash_seed().as_bytes());
        hash_seed_vec.push(BYTE_COLON);
        let set_cookie_blue: Box<str> = build_set_cookie_value(
            config.get_preview_cookie().as_str(),
            SLOT_LABEL_BLUE,
            config.get_sticky_cookie_secure(),
            config.get_sticky_cookie_max_age_secs(),
        );
        let set_cookie_green: Box<str> = build_set_cookie_value(
            config.get_preview_cookie().as_str(),
            SLOT_LABEL_GREEN,
            config.get_sticky_cookie_secure(),
            config.get_sticky_cookie_max_age_secs(),
        );
        let mut vary_vec: Vec<Box<str>> = Vec::with_capacity(3);
        if config.get_accept_override_header() {
            vary_vec.push(config.get_override_header().clone().into_boxed_str());
        }
        if config.get_accept_preview_cookie() || cohort_cookie.is_some() {
            vary_vec.push(Box::from(COOKIE));
        }
        if !vary_vec
            .iter()
            .map(Box::as_ref)
            .any(|v: &str| v.eq_ignore_ascii_case(config.get_cohort_header().as_str()))
        {
            vary_vec.push(config.get_cohort_header().clone().into_boxed_str());
        }
        let mut vary_joined_str: String = String::new();
        for (idx, tok) in vary_vec.iter().enumerate() {
            if idx > 0 {
                vary_joined_str.push_str(VARY_SEP);
            }
            vary_joined_str.push_str(tok.as_ref());
        }
        let mut watched_header_len_mask: u64 = len_mask_bit(cohort_header.len());
        if config.get_accept_override_header() {
            watched_header_len_mask |= len_mask_bit(override_header.len());
        }
        if preview_token.is_some() {
            watched_header_len_mask |= len_mask_bit(preview_token_header.len());
        }
        if config.get_accept_preview_cookie()
            || cohort_cookie.is_some()
            || config.get_emit_sticky_cookie()
        {
            watched_header_len_mask |= len_mask_bit(COOKIE.len());
        }
        let inner: BlueGreenEngineInner = BlueGreenEngineInner {
            origin: Instant::now(),
            state: BlueGreenAtomicState {
                active_slot: AtomicU8::new(config.get_initial_active_slot().to_u8()),
                epoch: AtomicU64::new(0),
                ramp_bps: AtomicU16::new(config.get_initial_ramp_bps()),
                last_switch_ms: AtomicU64::new(0),
                manual_cutovers: AtomicU64::new(0),
                manual_rollbacks: AtomicU64::new(0),
            },
            error_window: ErrorWindowState::default(),
            enabled: config.get_enabled(),
            blue_pool: config.get_blue_pool().clone().into_boxed_str(),
            green_pool: config.get_green_pool().clone().into_boxed_str(),
            override_header,
            preview_cookie: config.get_preview_cookie().clone().into_boxed_str(),
            accept_override_header: config.get_accept_override_header(),
            accept_preview_cookie: config.get_accept_preview_cookie(),
            allow_public_overrides: config.get_allow_public_overrides(),
            preview_token_header,
            preview_token,
            v4_trusted,
            v6_trusted,
            allow_loopback_overrides: config.get_allow_loopback_overrides(),
            cohort_header,
            cohort_cookie,
            hash_seed_prefix: hash_seed_vec.into_boxed_slice(),
            fallback_cohort: config.get_fallback_cohort().clone().into_boxed_str(),
            target_pool_header,
            deployment_color_header,
            served_by_header,
            inject_downstream_headers: config.get_inject_downstream_headers(),
            emit_response_header: config.get_emit_response_header(),
            emit_sticky_cookie: config.get_emit_sticky_cookie(),
            set_cookie_blue,
            set_cookie_green,
            emit_vary_header: config.get_emit_vary_header(),
            vary_tokens: vary_vec.into_boxed_slice(),
            vary_joined: vary_joined_str.into_boxed_str(),
            min_cooldown_ms: config.get_min_cooldown_ms(),
            auto_rollback_enabled: config.get_auto_rollback_enabled(),
            error_window_ms: config.get_error_window_ms().max(1),
            auto_rollback_min_samples: config.get_auto_rollback_min_samples(),
            auto_rollback_error_bps: config.get_auto_rollback_error_bps(),
            route_table,
            monitor_only: config.get_monitor_only(),
            watched_header_len_mask,
            telemetry: from_fn(|_: usize| BlueGreenTelemetryStripe::default()),
        };
        Ok(Self {
            inner: Arc::new(inner),
        })
    }

    /// Compiles one of the five enterprise presets directly into a [`BlueGreenEngine`].
    ///
    /// # Arguments
    ///
    /// - `BlueGreenPreset` - Preset profile.
    ///
    /// # Returns
    ///
    /// - `Result<Self, BlueGreenError>` - Compiled engine handle.
    pub fn from_preset(preset: BlueGreenPreset) -> Result<Self, BlueGreenError> {
        Self::compile(BlueGreenConfig::from_preset(preset))
    }

    /// Returns the currently active [`DeploymentSlot`].
    ///
    /// # Returns
    ///
    /// - `DeploymentSlot` - Active deployment slot (`Blue` or `Green`).
    #[must_use]
    #[inline(always)]
    pub fn active_slot(&self) -> DeploymentSlot {
        let Self { inner } = self;
        DeploymentSlot::from_u8(inner.state.active_slot.load(Ordering::Acquire))
    }

    /// Returns the currently standby (inactive) [`DeploymentSlot`].
    ///
    /// # Returns
    ///
    /// - `DeploymentSlot` - Standby deployment slot.
    #[must_use]
    #[inline(always)]
    pub fn standby_slot(&self) -> DeploymentSlot {
        self.active_slot().opposite()
    }

    /// Returns the monotonic cutover/ramp epoch counter.
    ///
    /// # Returns
    ///
    /// - `u64` - Current epoch.
    #[must_use]
    #[inline(always)]
    pub fn epoch(&self) -> u64 {
        let Self { inner } = self;
        inner.state.epoch.load(Ordering::Acquire)
    }

    /// Returns the current gradual ramp/drain weight in basis points (`0..=10_000`).
    ///
    /// # Returns
    ///
    /// - `u16` - Basis points directed to the standby slot.
    #[must_use]
    #[inline(always)]
    pub fn ramp_bps(&self) -> u16 {
        let Self { inner } = self;
        inner.state.ramp_bps.load(Ordering::Acquire)
    }

    /// Atomically updates the gradual ramp/drain weight (`0..=10_000` bps) and bumps epoch.
    ///
    /// # Arguments
    ///
    /// - `u16` - New basis-point ramp weight routed to the standby slot.
    ///
    /// # Returns
    ///
    /// - `Result<u64, BlueGreenError>` - New monotonic epoch or [`BlueGreenError::InvalidRampBps`].
    pub fn set_ramp_bps(&self, bps: u16) -> Result<u64, BlueGreenError> {
        if bps > MAX_RAMP_BPS {
            return Err(BlueGreenError::InvalidRampBps(bps));
        }
        let Self { inner } = self;
        inner.state.ramp_bps.store(bps, Ordering::Release);
        Ok(inner.state.epoch.fetch_add(1, Ordering::AcqRel) + 1)
    }

    /// Executes an atomic instant cutover flipping active and standby slots, honoring cooldown.
    ///
    /// # Returns
    ///
    /// - `Result<BlueGreenTransition, BlueGreenError>` - Transition record or cooldown error.
    pub fn cutover(&self) -> Result<BlueGreenTransition, BlueGreenError> {
        let Self { inner } = self;
        inner.perform_transition(None, false, false, false)
    }

    /// Executes an emergency atomic cutover bypassing the minimum cooldown guard.
    ///
    /// # Returns
    ///
    /// - `BlueGreenTransition` - Transition record.
    pub fn cutover_force(&self) -> BlueGreenTransition {
        let Self { inner } = self;
        inner
            .perform_transition(None, true, false, false)
            .unwrap_or_default()
    }

    /// Executes an atomic rollback flipping back to the complementary slot, honoring cooldown.
    ///
    /// # Returns
    ///
    /// - `Result<BlueGreenTransition, BlueGreenError>` - Transition record or cooldown error.
    pub fn rollback(&self) -> Result<BlueGreenTransition, BlueGreenError> {
        let Self { inner } = self;
        inner.perform_transition(None, false, true, false)
    }

    /// Executes an emergency atomic rollback bypassing the minimum cooldown guard.
    ///
    /// # Returns
    ///
    /// - `BlueGreenTransition` - Transition record.
    pub fn rollback_force(&self) -> BlueGreenTransition {
        let Self { inner } = self;
        inner
            .perform_transition(None, true, true, false)
            .unwrap_or_default()
    }

    /// Idempotently switches the active slot to `target`, honoring cooldown when changing slots.
    ///
    /// # Arguments
    ///
    /// - `DeploymentSlot` - Desired active deployment slot.
    ///
    /// # Returns
    ///
    /// - `Result<BlueGreenTransition, BlueGreenError>` - Transition record (`changed == false` when already active) or cooldown error.
    pub fn switch_to(&self, target: DeploymentSlot) -> Result<BlueGreenTransition, BlueGreenError> {
        let Self { inner } = self;
        inner.perform_transition(Some(target), false, false, false)
    }

    /// Computes the deterministic `XxHash3_64` sticky cohort bucket (`0..10_000`) for `cohort_key`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Sticky cohort key (e.g. tenant ID, session ID, or IP string).
    ///
    /// # Returns
    ///
    /// - `u16` - Deterministic bucket in `0..10_000`.
    #[must_use]
    #[inline]
    pub fn bucket_for_key(&self, cohort_key: &str) -> u16 {
        let Self { inner } = self;
        compute_cohort_bucket(inner.hash_seed_prefix.as_ref(), cohort_key.as_bytes())
    }

    /// Synchronously evaluates one incoming HTTP request, injecting downstream pool headers and stashing [`BlueGreenSummary`].
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane context.
    /// - `Option<IpAddr>` - Direct peer IP address for trusted preview CIDR verification and IP fallback bucketing.
    ///
    /// # Returns
    ///
    /// - `BlueGreenSummary` - Per-request routing decision summary.
    #[inline]
    pub fn evaluate_request(&self, ctx: &mut Context, peer_ip: Option<IpAddr>) -> BlueGreenSummary {
        let Self { inner } = self;
        let stripe: &BlueGreenTelemetryStripe = inner.stripe();
        stripe.total_requests.fetch_add(1, Ordering::Relaxed);
        let active_slot: DeploymentSlot =
            DeploymentSlot::from_u8(inner.state.active_slot.load(Ordering::Acquire));
        let epoch: u64 = inner.state.epoch.load(Ordering::Acquire);
        let ramp_bps: u16 = inner.state.ramp_bps.load(Ordering::Acquire);
        if !inner.enabled || is_request_bypassed(ctx) {
            stripe.bypassed.fetch_add(1, Ordering::Relaxed);
            let summary: BlueGreenSummary = BlueGreenSummary {
                selected_slot: active_slot,
                active_slot,
                decision: BlueGreenDecision::Bypassed,
                bucket: 0,
                ramp_bps,
                epoch,
                had_matching_cookie: false,
                override_denied: false,
                monitor_only: inner.monitor_only,
            };
            stash_summary_reusing_slot(ctx, summary);
            return summary;
        }
        let norm_path: &str = normalize_request_path(ctx.get_request().get_path().as_str());
        let route_pin: Option<RouteSlotPin> = inner.route_table.match_pin(norm_path);
        if route_pin == Some(RouteSlotPin::Bypass) {
            stripe.bypassed.fetch_add(1, Ordering::Relaxed);
            let summary: BlueGreenSummary = BlueGreenSummary {
                selected_slot: active_slot,
                active_slot,
                decision: BlueGreenDecision::Bypassed,
                bucket: 0,
                ramp_bps,
                epoch,
                had_matching_cookie: false,
                override_denied: false,
                monitor_only: inner.monitor_only,
            };
            stash_summary_reusing_slot(ctx, summary);
            return summary;
        }
        let canon_ip: Option<IpAddr> = peer_ip.map(canonicalize_ip);
        let (override_hdr, token_hdr, cookie_hdr, cohort_hdr): ScannedBlueGreenHeaders<'_> =
            scan_request_headers(ctx.get_request().get_headers(), inner);
        let cookie_slot: Option<DeploymentSlot> = cookie_hdr
            .and_then(|raw: &str| find_cookie_value_bytes(raw, inner.preview_cookie.as_ref()))
            .and_then(parse_slot_bytes);
        let header_slot: Option<DeploymentSlot> =
            override_hdr.and_then(|raw: &str| parse_slot_bytes(raw.as_bytes()));
        let mut override_denied: bool = false;
        let mut bucket: u16 = 0;
        let (selected_slot, mut decision): (DeploymentSlot, BlueGreenDecision) = match route_pin {
            Some(RouteSlotPin::Blue) => {
                stripe.route_pin_hits.fetch_add(1, Ordering::Relaxed);
                (DeploymentSlot::Blue, BlueGreenDecision::RoutePin)
            }
            Some(RouteSlotPin::Green) => {
                stripe.route_pin_hits.fetch_add(1, Ordering::Relaxed);
                (DeploymentSlot::Green, BlueGreenDecision::RoutePin)
            }
            Some(RouteSlotPin::ActiveOnly) => {
                stripe.route_pin_hits.fetch_add(1, Ordering::Relaxed);
                (active_slot, BlueGreenDecision::RoutePin)
            }
            _ => {
                let candidate_override: Option<(DeploymentSlot, BlueGreenDecision)> =
                    if let Some(slot) = header_slot {
                        Some((slot, BlueGreenDecision::OverrideHeader))
                    } else if inner.accept_preview_cookie
                        && let Some(slot) = cookie_slot
                    {
                        Some((slot, BlueGreenDecision::OverrideCookie))
                    } else {
                        None
                    };
                if let Some((ov_slot, ov_dec)) = candidate_override
                    && inner.is_override_authorized(canon_ip, token_hdr)
                {
                    if ov_dec == BlueGreenDecision::OverrideHeader {
                        stripe.override_header_hits.fetch_add(1, Ordering::Relaxed);
                    } else {
                        stripe.override_cookie_hits.fetch_add(1, Ordering::Relaxed);
                    }
                    (ov_slot, ov_dec)
                } else {
                    if candidate_override.is_some() {
                        override_denied = true;
                        stripe.override_denied.fetch_add(1, Ordering::Relaxed);
                    }
                    if ramp_bps == 0 {
                        (active_slot, BlueGreenDecision::Active)
                    } else if ramp_bps >= MAX_RAMP_BPS {
                        stripe.ramp_routed.fetch_add(1, Ordering::Relaxed);
                        (active_slot.opposite(), BlueGreenDecision::GradualRamp)
                    } else {
                        let mut ip_buf: IpStackBuf =
                            [const { MaybeUninit::uninit() }; IP_STACK_CAP];
                        let cohort_bytes: &[u8] = if let Some(h) = cohort_hdr {
                            let trimmed: &[u8] = trim_ows(h.as_bytes());
                            if !trimmed.is_empty() {
                                trimmed
                            } else if let Some(ip) = canon_ip {
                                format_ip_stack(ip, &mut ip_buf)
                            } else {
                                inner.fallback_cohort.as_bytes()
                            }
                        } else if let Some(ref c_name) = inner.cohort_cookie
                            && let Some(raw_c) = cookie_hdr
                            && let Some(c_val) = find_cookie_value_bytes(raw_c, c_name.as_ref())
                        {
                            c_val
                        } else if let Some(ip) = canon_ip {
                            format_ip_stack(ip, &mut ip_buf)
                        } else {
                            inner.fallback_cohort.as_bytes()
                        };
                        bucket =
                            compute_cohort_bucket(inner.hash_seed_prefix.as_ref(), cohort_bytes);
                        if bucket < ramp_bps {
                            stripe.ramp_routed.fetch_add(1, Ordering::Relaxed);
                            (active_slot.opposite(), BlueGreenDecision::GradualRamp)
                        } else {
                            (active_slot, BlueGreenDecision::Active)
                        }
                    }
                }
            }
        };
        let had_matching_cookie: bool = cookie_slot == Some(selected_slot);
        match selected_slot {
            DeploymentSlot::Blue => {
                stripe.routed_blue.fetch_add(1, Ordering::Relaxed);
            }
            DeploymentSlot::Green => {
                stripe.routed_green.fetch_add(1, Ordering::Relaxed);
            }
        }
        if inner.monitor_only {
            stripe.monitored.fetch_add(1, Ordering::Relaxed);
            decision = BlueGreenDecision::Monitored;
        } else if inner.inject_downstream_headers {
            let pool_name: &str = inner.pool_for_slot(selected_slot);
            let req_headers: &mut RequestHeaders = ctx.get_mut_request().get_mut_headers();
            inject_downstream_pool_headers(
                req_headers,
                inner.target_pool_header.as_ref(),
                pool_name,
                inner.deployment_color_header.as_ref(),
                selected_slot.as_str(),
            );
        }
        let summary: BlueGreenSummary = BlueGreenSummary {
            selected_slot,
            active_slot,
            decision,
            bucket,
            ramp_bps,
            epoch,
            had_matching_cookie,
            override_denied,
            monitor_only: inner.monitor_only,
        };
        stash_summary_reusing_slot(ctx, summary);
        summary
    }

    /// Synchronously observes response status (driving automatic `5xx` rollback) and stamps
    /// `X-Served-By-Slot`, sticky `Set-Cookie`, and `Vary` headers.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane context.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when response processing ran for a routed request.
    #[inline]
    pub fn apply_response(&self, ctx: &mut Context) -> bool {
        let Self { inner } = self;
        if !inner.enabled {
            return false;
        }
        let Some(summary) = read_summary_fast(ctx) else {
            return false;
        };
        if summary.get_decision() == BlueGreenDecision::Bypassed {
            return false;
        }
        let stripe: &BlueGreenTelemetryStripe = inner.stripe();
        stripe.total_responses.fetch_add(1, Ordering::Relaxed);
        let status_code: usize = ctx.get_response().get_status_code();
        let is_5xx: bool = (HTTP_5XX_MIN..=HTTP_5XX_MAX).contains(&status_code);
        if is_5xx {
            stripe.responses_5xx.fetch_add(1, Ordering::Relaxed);
        }
        if inner.auto_rollback_enabled && !inner.monitor_only {
            let _: bool = inner.record_error_window_and_maybe_rollback(is_5xx);
        }
        if inner.monitor_only {
            return true;
        }
        let slot: DeploymentSlot = summary.get_selected_slot();
        let resp_headers: &mut ResponseHeaders = ctx.get_mut_response().get_mut_headers();
        if inner.emit_response_header {
            upsert_response_header_in_place(
                resp_headers,
                inner.served_by_header.as_ref(),
                slot.as_str(),
            );
        }
        if inner.emit_sticky_cookie && !summary.get_had_matching_cookie() {
            append_set_cookie_header(resp_headers, inner.set_cookie_for_slot(slot));
            stripe
                .sticky_cookies_emitted
                .fetch_add(1, Ordering::Relaxed);
        }
        if inner.emit_vary_header {
            merge_vary_header(
                resp_headers,
                inner.vary_tokens.as_ref(),
                inner.vary_joined.as_ref(),
            );
        }
        true
    }

    /// Aggregates a point-in-time [`BlueGreenStats`] telemetry snapshot across all 32 stripes.
    ///
    /// # Returns
    ///
    /// - `BlueGreenStats` - Aggregated telemetry and live deployment state snapshot.
    #[must_use]
    pub fn stats(&self) -> BlueGreenStats {
        let Self { inner } = self;
        let mut total_requests: u64 = 0;
        let mut total_responses: u64 = 0;
        let mut routed_blue: u64 = 0;
        let mut routed_green: u64 = 0;
        let mut ramp_routed: u64 = 0;
        let mut override_header_hits: u64 = 0;
        let mut override_cookie_hits: u64 = 0;
        let mut override_denied: u64 = 0;
        let mut route_pin_hits: u64 = 0;
        let mut bypassed: u64 = 0;
        let mut monitored: u64 = 0;
        let mut sticky_cookies_emitted: u64 = 0;
        let mut responses_5xx: u64 = 0;
        for stripe in inner.telemetry.iter() {
            total_requests += stripe.total_requests.load(Ordering::Relaxed);
            total_responses += stripe.total_responses.load(Ordering::Relaxed);
            routed_blue += stripe.routed_blue.load(Ordering::Relaxed);
            routed_green += stripe.routed_green.load(Ordering::Relaxed);
            ramp_routed += stripe.ramp_routed.load(Ordering::Relaxed);
            override_header_hits += stripe.override_header_hits.load(Ordering::Relaxed);
            override_cookie_hits += stripe.override_cookie_hits.load(Ordering::Relaxed);
            override_denied += stripe.override_denied.load(Ordering::Relaxed);
            route_pin_hits += stripe.route_pin_hits.load(Ordering::Relaxed);
            bypassed += stripe.bypassed.load(Ordering::Relaxed);
            monitored += stripe.monitored.load(Ordering::Relaxed);
            sticky_cookies_emitted += stripe.sticky_cookies_emitted.load(Ordering::Relaxed);
            responses_5xx += stripe.responses_5xx.load(Ordering::Relaxed);
        }
        BlueGreenStats {
            total_requests,
            total_responses,
            routed_blue,
            routed_green,
            ramp_routed,
            override_header_hits,
            override_cookie_hits,
            override_denied,
            route_pin_hits,
            bypassed,
            monitored,
            sticky_cookies_emitted,
            responses_5xx,
            manual_cutovers: inner.state.manual_cutovers.load(Ordering::Relaxed),
            manual_rollbacks: inner.state.manual_rollbacks.load(Ordering::Relaxed),
            auto_rollbacks: inner.error_window.auto_rollbacks.load(Ordering::Relaxed),
            active_slot: self.active_slot(),
            ramp_bps: self.ramp_bps(),
            epoch: self.epoch(),
        }
    }
}

/// Process-wide lifecycle controller operating on the initialized global [`BlueGreenEngine`].
impl BlueGreenController {
    /// Returns the global active [`DeploymentSlot`], or `None` when uninitialized.
    ///
    /// # Returns
    ///
    /// - `Option<DeploymentSlot>` - Active slot or `None`.
    #[must_use]
    pub fn active_slot() -> Option<DeploymentSlot> {
        BlueGreenPlugin::get().map(BlueGreenEngine::active_slot)
    }

    /// Returns the global standby [`DeploymentSlot`], or `None` when uninitialized.
    ///
    /// # Returns
    ///
    /// - `Option<DeploymentSlot>` - Standby slot or `None`.
    #[must_use]
    pub fn standby_slot() -> Option<DeploymentSlot> {
        BlueGreenPlugin::get().map(BlueGreenEngine::standby_slot)
    }

    /// Returns the global monotonic cutover epoch, or `None` when uninitialized.
    ///
    /// # Returns
    ///
    /// - `Option<u64>` - Current epoch or `None`.
    #[must_use]
    pub fn epoch() -> Option<u64> {
        BlueGreenPlugin::get().map(BlueGreenEngine::epoch)
    }

    /// Returns the global gradual ramp weight (`0..=10_000` bps), or `None` when uninitialized.
    ///
    /// # Returns
    ///
    /// - `Option<u16>` - Current ramp weight or `None`.
    #[must_use]
    pub fn ramp_bps() -> Option<u16> {
        BlueGreenPlugin::get().map(BlueGreenEngine::ramp_bps)
    }

    /// Updates the global gradual ramp weight (`0..=10_000` bps).
    ///
    /// # Arguments
    ///
    /// - `u16` - New basis-point ramp weight.
    ///
    /// # Returns
    ///
    /// - `Option<Result<u64, BlueGreenError>>` - New epoch result, or `None` when uninitialized.
    pub fn set_ramp_bps(bps: u16) -> Option<Result<u64, BlueGreenError>> {
        BlueGreenPlugin::get().map(|engine: &BlueGreenEngine| engine.set_ramp_bps(bps))
    }

    /// Executes an atomic global cutover honoring cooldown.
    ///
    /// # Returns
    ///
    /// - `Option<Result<BlueGreenTransition, BlueGreenError>>` - Transition result, or `None` when uninitialized.
    pub fn cutover() -> Option<Result<BlueGreenTransition, BlueGreenError>> {
        BlueGreenPlugin::get().map(BlueGreenEngine::cutover)
    }

    /// Executes an emergency global cutover bypassing cooldown.
    ///
    /// # Returns
    ///
    /// - `Option<BlueGreenTransition>` - Transition record, or `None` when uninitialized.
    pub fn cutover_force() -> Option<BlueGreenTransition> {
        BlueGreenPlugin::get().map(BlueGreenEngine::cutover_force)
    }

    /// Executes an atomic global rollback honoring cooldown.
    ///
    /// # Returns
    ///
    /// - `Option<Result<BlueGreenTransition, BlueGreenError>>` - Transition result, or `None` when uninitialized.
    pub fn rollback() -> Option<Result<BlueGreenTransition, BlueGreenError>> {
        BlueGreenPlugin::get().map(BlueGreenEngine::rollback)
    }

    /// Executes an emergency global rollback bypassing cooldown.
    ///
    /// # Returns
    ///
    /// - `Option<BlueGreenTransition>` - Transition record, or `None` when uninitialized.
    pub fn rollback_force() -> Option<BlueGreenTransition> {
        BlueGreenPlugin::get().map(BlueGreenEngine::rollback_force)
    }

    /// Idempotently switches the global active slot to `target`.
    ///
    /// # Arguments
    ///
    /// - `DeploymentSlot` - Desired active slot.
    ///
    /// # Returns
    ///
    /// - `Option<Result<BlueGreenTransition, BlueGreenError>>` - Transition result, or `None` when uninitialized.
    pub fn switch_to(
        target: DeploymentSlot,
    ) -> Option<Result<BlueGreenTransition, BlueGreenError>> {
        BlueGreenPlugin::get().map(|engine: &BlueGreenEngine| engine.switch_to(target))
    }
}

/// Process-wide initialization and [`Context`] helper facade for [`BlueGreenPlugin`].
impl BlueGreenPlugin {
    /// Compiles `config` and installs the global [`BlueGreenEngine`] once inside `slot`.
    ///
    /// # Arguments
    ///
    /// - `&OnceLock<BlueGreenEngine>` - Target singleton slot.
    /// - `BlueGreenConfig` - Configuration to compile and install.
    ///
    /// # Returns
    ///
    /// - `Result<&BlueGreenEngine, BlueGreenError>` - Installed engine reference or error.
    pub(crate) fn init_in_slot(
        slot: &OnceLock<BlueGreenEngine>,
        config: BlueGreenConfig,
    ) -> Result<&BlueGreenEngine, BlueGreenError> {
        let engine: BlueGreenEngine = BlueGreenEngine::compile(config)?;
        if slot.get().is_some() {
            return Err(BlueGreenError::AlreadyInitialized);
        }
        Ok(slot.get_or_init(|| engine))
    }

    /// Compiles `config` and installs the process-wide [`BlueGreenEngine`] once.
    ///
    /// # Arguments
    ///
    /// - `BlueGreenConfig` - Declarative Blue/Green configuration.
    ///
    /// # Returns
    ///
    /// - `Result<&'static BlueGreenEngine, BlueGreenError>` - Installed engine reference or error.
    pub fn init(config: BlueGreenConfig) -> Result<&'static BlueGreenEngine, BlueGreenError> {
        Self::init_in_slot(&BLUE_GREEN_ENGINE, config)
    }

    /// Compiles a curated [`BlueGreenPreset`] and installs the process-wide [`BlueGreenEngine`] once.
    ///
    /// # Arguments
    ///
    /// - `BlueGreenPreset` - Enterprise preset profile.
    ///
    /// # Returns
    ///
    /// - `Result<&'static BlueGreenEngine, BlueGreenError>` - Installed engine reference or error.
    pub fn init_preset(
        preset: BlueGreenPreset,
    ) -> Result<&'static BlueGreenEngine, BlueGreenError> {
        Self::init(BlueGreenConfig::from_preset(preset))
    }

    /// Returns a reference to the globally initialized [`BlueGreenEngine`], if configured.
    ///
    /// # Returns
    ///
    /// - `Option<&'static BlueGreenEngine>` - Global engine reference, or `None`.
    #[must_use]
    #[inline(always)]
    pub fn get() -> Option<&'static BlueGreenEngine> {
        BLUE_GREEN_ENGINE.get()
    }

    /// Returns aggregated telemetry from the global [`BlueGreenEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<BlueGreenStats>` - Global telemetry snapshot, or `None`.
    #[must_use]
    pub fn stats() -> Option<BlueGreenStats> {
        Self::get().map(BlueGreenEngine::stats)
    }

    /// Reads the per-request [`BlueGreenSummary`] attached to `ctx`, if evaluated.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<BlueGreenSummary>` - Recorded summary, or `None`.
    #[must_use]
    #[inline]
    pub fn summary(ctx: &Context) -> Option<BlueGreenSummary> {
        read_summary_fast(ctx)
    }

    /// Opts the current request out of Blue/Green routing and header injection.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Mutable Hyperlane request context.
    pub fn bypass_request(ctx: &mut Context) {
        let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
        if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
            for (k, v) in attrs.iter_mut() {
                if k.as_str() == ATTR_BYPASS_MAP_KEY {
                    *v = Arc::new(true);
                    return;
                }
            }
        }
        let _: Option<ArcAnySendSync> =
            attrs.insert(ATTR_BYPASS_MAP_KEY.to_owned(), Arc::new(true));
    }
}

/// Implements [`ServerHook`] for [`BlueGreenRequestHook`] at reserved priority `-176`.
impl ServerHook for BlueGreenRequestHook {
    /// Constructs a stateless [`BlueGreenRequestHook`].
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

    /// Zero-future synchronous hot path performing Blue/Green slot resolution and downstream header injection.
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
    fn try_handle_sync(stream: &mut Stream, ctx: &mut Context) -> Option<Status> {
        if let Some(engine) = BLUE_GREEN_ENGINE.get() {
            let peer_ip: Option<IpAddr> = stream
                .get_peer_addr()
                .ok()
                .map(|addr: SocketAddr| addr.ip());
            let _: BlueGreenSummary = engine.evaluate_request(ctx, peer_ip);
        }
        Some(Status::Continue)
    }

    /// Async wrapper delegating directly to [`Self::try_handle_sync`].
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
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

/// Implements [`ServerHook`] for [`BlueGreenResponseHook`] at reserved priority `-84`.
impl ServerHook for BlueGreenResponseHook {
    /// Constructs a stateless [`BlueGreenResponseHook`].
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

    /// Zero-future synchronous hot path observing `5xx` error rates and stamping response headers and sticky cookies.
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
        if let Some(engine) = BLUE_GREEN_ENGINE.get() {
            let _: bool = engine.apply_response(ctx);
        }
        Some(Status::Continue)
    }

    /// Async wrapper delegating directly to [`Self::try_handle_sync`].
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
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
