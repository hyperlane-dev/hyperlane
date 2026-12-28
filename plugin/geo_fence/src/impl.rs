use super::*;

/// Formats [`GeoFenceError`] into a human-readable diagnostic string.
impl Display for GeoFenceError {
    /// Writes the English diagnostic message for `self` into `f`.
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
            Self::InvalidCountryCode(code) => write!(f, "{ERR_INVALID_COUNTRY}{code}"),
            Self::InvalidCidr(cidr) => write!(f, "{ERR_INVALID_CIDR}{cidr}"),
            Self::InvalidHeader(hdr) => write!(f, "{ERR_INVALID_HEADER}{hdr}"),
            Self::InvalidPath(path) => write!(f, "{ERR_INVALID_PATH}{path}"),
            Self::InvalidRedirect(msg) => write!(f, "{ERR_INVALID_REDIRECT}{msg}"),
            Self::InvalidStatusCode(code) => write!(f, "{ERR_INVALID_STATUS}{code}"),
            Self::InvalidPolicyName(name) => write!(f, "{ERR_INVALID_POLICY_NAME}{name}"),
            Self::AlreadyInitialized => f.write_str(ERR_ALREADY_INITIALIZED),
        }
    }
}

/// Implements [`Error`] for [`GeoFenceError`].
impl Error for GeoFenceError {}

/// Inherent helpers for [`GeoContinent`].
impl GeoContinent {
    /// Returns the canonical uppercase 2-letter continent code (`"AF"`..`"SA"`).
    ///
    /// # Returns
    ///
    /// - `&'static str` - Uppercase 2-letter continent code.
    #[inline(always)]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Af => CONT_CODE_AF,
            Self::An => CONT_CODE_AN,
            Self::As => CONT_CODE_AS,
            Self::Eu => CONT_CODE_EU,
            Self::Na => CONT_CODE_NA,
            Self::Oc => CONT_CODE_OC,
            Self::Sa => CONT_CODE_SA,
        }
    }

    /// Returns the single-bit mask corresponding to this continent (`CONTINENT_*`).
    ///
    /// # Returns
    ///
    /// - `u8` - 7-bit continent flag.
    #[inline(always)]
    pub const fn bit(self) -> u8 {
        match self {
            Self::Af => CONTINENT_AF,
            Self::An => CONTINENT_AN,
            Self::As => CONTINENT_AS,
            Self::Eu => CONTINENT_EU,
            Self::Na => CONTINENT_NA,
            Self::Oc => CONTINENT_OC,
            Self::Sa => CONTINENT_SA,
        }
    }

    /// Parses a 2-letter ASCII continent code (`AF`, `AN`, `AS`, `EU`, `NA`, `OC`, `SA`, case-insensitive).
    ///
    /// # Arguments
    ///
    /// - `&str` - Candidate continent code string.
    ///
    /// # Returns
    ///
    /// - `Option<Self>` - Matched [`GeoContinent`], or `None` when unrecognized.
    #[inline(always)]
    pub fn parse(raw: &str) -> Option<Self> {
        let bytes: &[u8] = trim_ows(raw.as_bytes());
        if bytes.len() != 2 {
            return None;
        }
        let code: [u8; 2] = [bytes[0] & !0x20, bytes[1] & !0x20];
        match &code {
            b"AF" => Some(Self::Af),
            b"AN" => Some(Self::An),
            b"AS" => Some(Self::As),
            b"EU" => Some(Self::Eu),
            b"NA" => Some(Self::Na),
            b"OC" => Some(Self::Oc),
            b"SA" => Some(Self::Sa),
            _ => None,
        }
    }
}

/// Formats [`GeoContinent`] as its canonical uppercase 2-letter code.
impl Display for GeoContinent {
    /// Writes the 2-letter continent code to `f`.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting status.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Inherent helpers for [`GeoFenceOutcome`].
impl GeoFenceOutcome {
    /// Returns the lowercase wire label emitted in `X-Geo-Fence-Status`.
    ///
    /// # Returns
    ///
    /// - `&'static str` - Canonical lowercase status label.
    #[inline(always)]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allowed => STATUS_LABEL_ALLOWED,
            Self::Tagged => STATUS_LABEL_TAGGED,
            Self::Redirected => STATUS_LABEL_REDIRECTED,
            Self::Challenged => STATUS_LABEL_CHALLENGED,
            Self::Blocked => STATUS_LABEL_BLOCKED,
            Self::Monitored => STATUS_LABEL_MONITORED,
            Self::Excluded => STATUS_LABEL_EXCLUDED,
        }
    }

    /// Reports whether this outcome terminated the request (`Redirected`, `Challenged`, or `Blocked`).
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the request was not passed to downstream handlers.
    #[inline(always)]
    pub const fn is_rejected(self) -> bool {
        match self {
            Self::Redirected => true,
            Self::Challenged => true,
            Self::Blocked => true,
            Self::Allowed => false,
            Self::Tagged => false,
            Self::Monitored => false,
            Self::Excluded => false,
        }
    }
}

/// O(1) bitset methods for [`GeoCountryBitmap`].
impl GeoCountryBitmap {
    /// Creates an empty [`GeoCountryBitmap`] with all 676 country bits cleared.
    ///
    /// # Returns
    ///
    /// - `Self` - Empty country bitmap.
    #[inline(always)]
    pub const fn empty() -> Self {
        Self {
            words: [0u64; COUNTRY_BITMAP_WORDS],
        }
    }

    /// Inserts an uppercase 2-byte ISO-3166-1 alpha-2 country code (`[b'U', b'S']`) in O(1).
    ///
    /// # Arguments
    ///
    /// - `[u8; 2]` - Uppercase ASCII alpha-2 country code.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when valid and inserted; `false` when bytes are outside `A..=Z`.
    #[inline(always)]
    pub fn insert_bytes(&mut self, code: [u8; 2]) -> bool {
        if !code[0].is_ascii_uppercase() || !code[1].is_ascii_uppercase() {
            return false;
        }
        let Self { words } = self;
        let idx: usize = usize::from(code[0] - b'A') * 26 + usize::from(code[1] - b'A');
        words[idx >> 6] |= 1u64 << (idx & 63);
        true
    }

    /// Tests whether an uppercase 2-byte ISO-3166-1 alpha-2 country code is present in O(1).
    ///
    /// # Arguments
    ///
    /// - `[u8; 2]` - Uppercase ASCII alpha-2 country code.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the country bit is set.
    #[inline(always)]
    pub fn contains_bytes(&self, code: [u8; 2]) -> bool {
        if !code[0].is_ascii_uppercase() || !code[1].is_ascii_uppercase() {
            return false;
        }
        let Self { words } = self;
        let idx: usize = usize::from(code[0] - b'A') * 26 + usize::from(code[1] - b'A');
        ((words[idx >> 6] >> (idx & 63)) & 1) != 0
    }

    /// Reports whether zero countries are set in this bitmap.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when all 11 words are zero.
    #[inline]
    pub fn is_empty(&self) -> bool {
        let Self { words } = self;
        let mut acc: u64 = 0;
        for &w in words.iter() {
            acc |= w;
        }
        acc == 0
    }

    /// Counts the number of country codes set in this bitmap.
    ///
    /// # Returns
    ///
    /// - `u32` - Total number of set bits.
    #[inline]
    pub fn count(&self) -> u32 {
        let Self { words } = self;
        let mut total: u32 = 0;
        for &w in words.iter() {
            total += w.count_ones();
        }
        total
    }
}

/// Convenience helpers for [`GeoFenceSummary`].
impl GeoFenceSummary {
    /// Returns the resolved uppercase 2-letter country code as `&str`, or `None` when unknown.
    ///
    /// # Returns
    ///
    /// - `Option<&str>` - Borrowed 2-letter ASCII country code slice.
    #[inline(always)]
    pub fn country_str(&self) -> Option<&str> {
        let Self { country, .. } = self;
        country.as_ref().map(|bytes: &[u8; 2]| {
            // SAFETY: Country bytes are strictly validated uppercase ASCII `A..=Z`.
            unsafe { from_utf8_unchecked(bytes) }
        })
    }
}

/// Default [`GeoFencePolicy`] (`DenyList`, `Block` with `451`, `UnknownCountryPolicy::Allow`).
impl Default for GeoFencePolicy {
    /// Builds a default empty deny-list blocking policy.
    ///
    /// # Returns
    ///
    /// - `Self` - Default [`GeoFencePolicy`].
    fn default() -> Self {
        Self {
            mode: GeoFenceMode::DenyList,
            countries: Vec::new(),
            continents: CONTINENT_NONE,
            asns: Vec::new(),
            challenge_countries: Vec::new(),
            challenge_asns: Vec::new(),
            action: GeoFenceAction::Block,
            unknown_country_policy: UnknownCountryPolicy::Allow,
            redirect_url: None,
            redirect_status: STATUS_FOUND,
            block_status: STATUS_UNAVAILABLE_FOR_LEGAL_REASONS,
            challenge_status: STATUS_FORBIDDEN,
            challenge_header_name: DEFAULT_CHALLENGE_HEADER_NAME.to_owned(),
            challenge_header_value: DEFAULT_CHALLENGE_HEADER_VALUE.to_owned(),
            policy_name: DEFAULT_POLICY_NAME.to_owned(),
        }
    }
}

/// Fluent builders for [`GeoFencePolicy`].
impl GeoFencePolicy {
    /// Creates an [`GeoFenceMode::AllowList`] policy permitting only `countries`.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterable of ISO-3166-1 alpha-2 country code strings.
    ///
    /// # Returns
    ///
    /// - `Self` - Configured allow-list policy.
    pub fn allow_countries<I, S>(countries: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut policy: Self = Self::default();
        policy.set_mode(GeoFenceMode::AllowList);
        policy.set_countries(countries.into_iter().map(Into::into).collect());
        policy
    }

    /// Creates a [`GeoFenceMode::DenyList`] policy blocking `countries`.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterable of ISO-3166-1 alpha-2 country code strings.
    ///
    /// # Returns
    ///
    /// - `Self` - Configured deny-list policy.
    pub fn deny_countries<I, S>(countries: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut policy: Self = Self::default();
        policy.set_mode(GeoFenceMode::DenyList);
        policy.set_countries(countries.into_iter().map(Into::into).collect());
        policy
    }

    /// Sets the perimeter evaluation mode (`AllowList` or `DenyList`).
    ///
    /// # Arguments
    ///
    /// - `GeoFenceMode` - Evaluation mode.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_mode(mut self, mode: GeoFenceMode) -> Self {
        self.set_mode(mode);
        self
    }

    /// Sets the governed ISO-3166-1 alpha-2 country codes.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterable of country code strings.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_countries<I, S>(mut self, countries: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.set_countries(countries.into_iter().map(Into::into).collect());
        self
    }

    /// Sets the 7-bit continent bitmask (`CONTINENT_AF`..`CONTINENT_SA`).
    ///
    /// # Arguments
    ///
    /// - `u8` - Continent bitmask.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_continents(mut self, continents: u8) -> Self {
        self.set_continents(continents);
        self
    }

    /// Sets the governed `u32` ASN list.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterable of `u32` ASNs.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_asns<I>(mut self, asns: I) -> Self
    where
        I: IntoIterator<Item = u32>,
    {
        self.set_asns(asns.into_iter().collect());
        self
    }

    /// Sets country codes that trigger [`GeoFenceAction::Challenge`].
    ///
    /// # Arguments
    ///
    /// - `I` - Iterable of ISO-3166-1 alpha-2 country code strings.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_challenge_countries<I, S>(mut self, countries: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.set_challenge_countries(countries.into_iter().map(Into::into).collect());
        self
    }

    /// Sets ASNs that trigger [`GeoFenceAction::Challenge`].
    ///
    /// # Arguments
    ///
    /// - `I` - Iterable of `u32` ASNs.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_challenge_asns<I>(mut self, asns: I) -> Self
    where
        I: IntoIterator<Item = u32>,
    {
        self.set_challenge_asns(asns.into_iter().collect());
        self
    }

    /// Sets the enforcement action taken on perimeter violation.
    ///
    /// # Arguments
    ///
    /// - `GeoFenceAction` - Enforcement action.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_action(mut self, action: GeoFenceAction) -> Self {
        self.set_action(action);
        self
    }

    /// Sets the policy applied when client geographic identity is unknown.
    ///
    /// # Arguments
    ///
    /// - `UnknownCountryPolicy` - Unknown-country handling policy.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_unknown_country_policy(mut self, policy: UnknownCountryPolicy) -> Self {
        self.set_unknown_country_policy(policy);
        self
    }

    /// Configures a regional redirect target URL and status code (`302` or `307`).
    ///
    /// # Arguments
    ///
    /// - `S` - Target redirect URL.
    /// - `u16` - HTTP redirect status (`302` or `307`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy with `action = GeoFenceAction::Redirect`.
    pub fn with_redirect<S>(mut self, url: S, status: u16) -> Self
    where
        S: Into<String>,
    {
        self.set_redirect_url(Some(url.into()));
        self.set_redirect_status(status);
        self.set_action(GeoFenceAction::Redirect);
        self
    }

    /// Sets the HTTP status code emitted on [`GeoFenceAction::Block`] (`451` or `403`).
    ///
    /// # Arguments
    ///
    /// - `u16` - Block HTTP status code.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_block_status(mut self, status: u16) -> Self {
        self.set_block_status(status);
        self
    }

    /// Configures the custom status code and header emitted on [`GeoFenceAction::Challenge`].
    ///
    /// # Arguments
    ///
    /// - `u16` - Challenge HTTP status code (`403` or `451`).
    /// - `N` - Challenge header name.
    /// - `V` - Challenge header value.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_challenge_header<N, V>(mut self, status: u16, name: N, value: V) -> Self
    where
        N: Into<String>,
        V: Into<String>,
    {
        self.set_challenge_status(status);
        self.set_challenge_header_name(name.into());
        self.set_challenge_header_value(value.into());
        self
    }

    /// Sets the human-readable policy identifier emitted via `X-Geo-Policy`.
    ///
    /// # Arguments
    ///
    /// - `S` - Policy name string.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_policy_name<S>(mut self, name: S) -> Self
    where
        S: Into<String>,
    {
        self.set_policy_name(name.into());
        self
    }
}

/// Constructors for [`GeoFenceRouteRule`].
impl GeoFenceRouteRule {
    /// Creates a segment-bounded path-prefix route override rule.
    ///
    /// # Arguments
    ///
    /// - `S` - Path prefix starting with `'/'` (for example `"/eu"` or `"/admin"`).
    /// - `GeoFencePolicy` - Policy applied to matching requests.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed route override rule.
    pub fn new<S>(path_prefix: S, policy: GeoFencePolicy) -> Self
    where
        S: Into<String>,
    {
        Self {
            path_prefix: path_prefix.into(),
            policy,
        }
    }
}

/// Default [`GeoFenceConfig`] with standard edge/CDN header chain.
impl Default for GeoFenceConfig {
    /// Builds a default configuration with standard Cloudflare/CloudFront/generic edge headers.
    ///
    /// # Returns
    ///
    /// - `Self` - Default [`GeoFenceConfig`].
    fn default() -> Self {
        Self {
            default_policy: GeoFencePolicy::default(),
            country_headers: vec![
                HEADER_CF_IPCOUNTRY.to_owned(),
                HEADER_CLOUDFRONT_COUNTRY.to_owned(),
                HEADER_X_COUNTRY_CODE.to_owned(),
            ],
            region_header: HEADER_X_GEO_REGION.to_owned(),
            continent_header: HEADER_X_GEO_CONTINENT.to_owned(),
            asn_header: HEADER_X_GEO_ASN.to_owned(),
            trusted_proxies: Vec::new(),
            route_rules: Vec::new(),
            excluded_paths: Vec::new(),
            excluded_prefixes: Vec::new(),
            monitor_only: false,
            emit_response_headers: false,
        }
    }
}

/// Enterprise presets and fluent builders for [`GeoFenceConfig`].
impl GeoFenceConfig {
    /// Preset 1: GDPR EU-27 data residency (`AllowList` of all 27 EU member states, `451` block on non-EU and unknown).
    ///
    /// # Returns
    ///
    /// - `Self` - GDPR EU data-residency configuration.
    pub fn gdpr_eu_residency() -> Self {
        let policy: GeoFencePolicy = GeoFencePolicy::allow_countries(EU27_COUNTRY_CODES)
            .with_action(GeoFenceAction::Block)
            .with_block_status(STATUS_UNAVAILABLE_FOR_LEGAL_REASONS)
            .with_unknown_country_policy(UnknownCountryPolicy::Block)
            .with_policy_name(PRESET_NAME_GDPR_EU);
        Self::default().with_default_policy(policy)
    }

    /// Preset 2: US OFAC sanctions/embargo compliance (`DenyList` of `CU`/`IR`/`KP`/`SY`, `451` block).
    ///
    /// # Returns
    ///
    /// - `Self` - Sanctions embargo configuration.
    pub fn us_sanctions_embargo() -> Self {
        let policy: GeoFencePolicy = GeoFencePolicy::deny_countries(EMBARGO_COUNTRY_CODES)
            .with_action(GeoFenceAction::Block)
            .with_block_status(STATUS_UNAVAILABLE_FOR_LEGAL_REASONS)
            .with_unknown_country_policy(UnknownCountryPolicy::Allow)
            .with_policy_name(PRESET_NAME_US_SANCTIONS);
        Self::default().with_default_policy(policy)
    }

    /// Preset 3: Strict single-country domestic API (`AllowList` of `country_code`, `403` block on foreign and unknown).
    ///
    /// # Arguments
    ///
    /// - `&str` - Permitted domestic ISO-3166-1 alpha-2 country code (for example `"US"` or `"GB"`).
    ///
    /// # Returns
    ///
    /// - `Self` - Domestic API configuration.
    pub fn strict_domestic_api(country_code: &str) -> Self {
        let policy: GeoFencePolicy = GeoFencePolicy::allow_countries([country_code])
            .with_action(GeoFenceAction::Block)
            .with_block_status(STATUS_FORBIDDEN)
            .with_unknown_country_policy(UnknownCountryPolicy::Block)
            .with_policy_name(PRESET_NAME_STRICT_DOMESTIC);
        Self::default().with_default_policy(policy)
    }

    /// Preset 4: Non-blocking CDN edge tagging (`TagOnly` + response header echo for all traffic).
    ///
    /// # Returns
    ///
    /// - `Self` - Edge tagging configuration.
    pub fn cdn_edge_tagging() -> Self {
        let policy: GeoFencePolicy = GeoFencePolicy::default()
            .with_action(GeoFenceAction::TagOnly)
            .with_unknown_country_policy(UnknownCountryPolicy::TagOnly)
            .with_policy_name(PRESET_NAME_CDN_TAGGING);
        Self::default()
            .with_default_policy(policy)
            .with_emit_response_headers(true)
    }

    /// Preset 5: Dry-run monitor audit mode evaluating embargo rules without blocking traffic.
    ///
    /// # Returns
    ///
    /// - `Self` - Dry-run monitor audit configuration.
    pub fn monitor_audit() -> Self {
        let policy: GeoFencePolicy = GeoFencePolicy::deny_countries(EMBARGO_COUNTRY_CODES)
            .with_action(GeoFenceAction::Block)
            .with_block_status(STATUS_UNAVAILABLE_FOR_LEGAL_REASONS)
            .with_unknown_country_policy(UnknownCountryPolicy::TagOnly)
            .with_policy_name(PRESET_NAME_MONITOR_AUDIT);
        Self::default()
            .with_default_policy(policy)
            .with_monitor_only(true)
            .with_emit_response_headers(true)
    }

    /// Replaces the default perimeter [`GeoFencePolicy`].
    ///
    /// # Arguments
    ///
    /// - `GeoFencePolicy` - Default perimeter policy.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_default_policy(mut self, policy: GeoFencePolicy) -> Self {
        self.set_default_policy(policy);
        self
    }

    /// Replaces the ordered edge/CDN country header priority chain.
    ///
    /// # Arguments
    ///
    /// - `I` - Ordered iterable of country header names.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_country_headers<I, S>(mut self, headers: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.set_country_headers(headers.into_iter().map(Into::into).collect());
        self
    }

    /// Sets the trusted-proxy CIDR list gating edge geographic header trust.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterable of IPv4 or IPv6 CIDR strings.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_trusted_proxies<I, S>(mut self, cidrs: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.set_trusted_proxies(cidrs.into_iter().map(Into::into).collect());
        self
    }

    /// Appends a segment-bounded [`GeoFenceRouteRule`] override.
    ///
    /// # Arguments
    ///
    /// - `GeoFenceRouteRule` - Route override rule.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_route_rule(mut self, rule: GeoFenceRouteRule) -> Self {
        self.get_mut_route_rules().push(rule);
        self
    }

    /// Appends an exact request path excluded from geo-fence evaluation.
    ///
    /// # Arguments
    ///
    /// - `S` - Exact path starting with `'/'`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_excluded_path<S>(mut self, path: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_excluded_paths().push(path.into());
        self
    }

    /// Appends a segment-bounded path prefix excluded from geo-fence evaluation.
    ///
    /// # Arguments
    ///
    /// - `S` - Path prefix starting with `'/'`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_excluded_prefix<S>(mut self, prefix: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_excluded_prefixes().push(prefix.into());
        self
    }

    /// Enables or disables dry-run `monitor_only` mode.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to record violations without rejecting traffic.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_monitor_only(mut self, enabled: bool) -> Self {
        self.set_monitor_only(enabled);
        self
    }

    /// Enables or disables echoing geographic status/identity headers onto HTTP responses.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to emit response headers in [`GeoFenceResponseHook`].
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_emit_response_headers(mut self, enabled: bool) -> Self {
        self.set_emit_response_headers(enabled);
        self
    }
}

/// Striped atomic telemetry implementation for [`GeoFenceStats`].
impl GeoFenceStats {
    /// Creates a zero-initialized 32-stripe [`GeoFenceStats`] container.
    ///
    /// # Returns
    ///
    /// - `Self` - Fresh telemetry container.
    pub(crate) fn new() -> Self {
        let stripes: Box<[GeoFenceStatsStripe; GEO_FENCE_STATS_STRIPES]> =
            Box::new(from_fn(|_: usize| GeoFenceStatsStripe::default()));
        Self { stripes }
    }

    /// Returns the calling thread's dedicated cache-line-isolated telemetry stripe.
    ///
    /// # Returns
    ///
    /// - `&GeoFenceStatsStripe` - Active telemetry stripe.
    #[inline(always)]
    pub(crate) fn stripe(&self) -> &GeoFenceStatsStripe {
        let Self { stripes } = self;
        &stripes[current_geo_fence_stripe()]
    }

    /// Aggregates all 32 cache-line-aligned stripes into a consistent [`GeoFenceStatsSnapshot`].
    ///
    /// # Returns
    ///
    /// - `GeoFenceStatsSnapshot` - Aggregated counter snapshot.
    pub fn snapshot(&self) -> GeoFenceStatsSnapshot {
        let Self { stripes } = self;
        let mut snap: GeoFenceStatsSnapshot = GeoFenceStatsSnapshot::default();
        for s in stripes.iter() {
            snap.requests_total += s.requests_total.load(Ordering::Relaxed);
            snap.allowed += s.allowed.load(Ordering::Relaxed);
            snap.tagged += s.tagged.load(Ordering::Relaxed);
            snap.redirected += s.redirected.load(Ordering::Relaxed);
            snap.challenged += s.challenged.load(Ordering::Relaxed);
            snap.blocked += s.blocked.load(Ordering::Relaxed);
            snap.monitored += s.monitored.load(Ordering::Relaxed);
            snap.excluded += s.excluded.load(Ordering::Relaxed);
            snap.unknown_country += s.unknown_country.load(Ordering::Relaxed);
            snap.untrusted_proxy += s.untrusted_proxy.load(Ordering::Relaxed);
            snap.route_rule_hits += s.route_rule_hits.load(Ordering::Relaxed);
            snap.response_headers_emitted += s.response_headers_emitted.load(Ordering::Relaxed);
        }
        snap
    }

    /// Resets all 32 atomic telemetry stripes back to zero.
    pub fn reset(&self) {
        let Self { stripes } = self;
        for s in stripes.iter() {
            s.requests_total.store(0, Ordering::Relaxed);
            s.allowed.store(0, Ordering::Relaxed);
            s.tagged.store(0, Ordering::Relaxed);
            s.redirected.store(0, Ordering::Relaxed);
            s.challenged.store(0, Ordering::Relaxed);
            s.blocked.store(0, Ordering::Relaxed);
            s.monitored.store(0, Ordering::Relaxed);
            s.excluded.store(0, Ordering::Relaxed);
            s.unknown_country.store(0, Ordering::Relaxed);
            s.untrusted_proxy.store(0, Ordering::Relaxed);
            s.route_rule_hits.store(0, Ordering::Relaxed);
            s.response_headers_emitted.store(0, Ordering::Relaxed);
        }
    }
}

/// Trusted-proxy DIR-16 IPv4 and IPv6 prefix table implementation.
impl CompiledTrustedProxies {
    /// Compiles a list of IPv4/IPv6 CIDR strings into a DIR-16 IPv4 table and sorted disjoint IPv6 intervals.
    ///
    /// # Arguments
    ///
    /// - `&[String]` - Configured trusted-proxy CIDR strings.
    ///
    /// # Returns
    ///
    /// - `Result<Self, GeoFenceError>` - Compiled proxy matcher or [`GeoFenceError::InvalidCidr`].
    pub(crate) fn compile(cidrs: &[String]) -> Result<Self, GeoFenceError> {
        if cidrs.is_empty() {
            return Ok(Self {
                enabled: false,
                v4_dir16: None,
                v4_sub: Box::new([]),
                v6_ranges: Box::new([]),
            });
        }
        let mut v4_raw: Vec<(u32, u32)> = Vec::new();
        let mut v6_raw: Vec<(u128, u128)> = Vec::new();
        for cidr in cidrs {
            match parse_cidr_range(cidr.as_str())? {
                Ok(v4) => v4_raw.push(v4),
                Err(v6) => v6_raw.push(v6),
            }
        }
        merge_u32_ranges(&mut v4_raw);
        merge_u128_ranges(&mut v6_raw);
        let mut v4_dir16: Option<Box<[u8]>> = None;
        let mut v4_sub: Vec<(u32, u32)> = Vec::new();
        if !v4_raw.is_empty() {
            let mut table: Box<[u8]> = vec![DIR16_MISS; DIR16_TABLE_LEN].into_boxed_slice();
            for &(start, end) in v4_raw.iter() {
                let b_start: usize = (start >> 16) as usize;
                let b_end: usize = (end >> 16) as usize;
                let mut bucket: usize = b_start;
                while bucket <= b_end {
                    let bucket_lo: u32 = (bucket as u32) << 16;
                    let bucket_hi: u32 = bucket_lo | 0xFFFF;
                    if start <= bucket_lo && end >= bucket_hi {
                        table[bucket] = DIR16_FULL_HIT;
                    } else {
                        if table[bucket] == DIR16_MISS {
                            table[bucket] = DIR16_SUB_CHECK;
                        }
                        let sub_s: u32 = start.max(bucket_lo);
                        let sub_e: u32 = end.min(bucket_hi);
                        v4_sub.push((sub_s, sub_e));
                    }
                    bucket += 1;
                }
            }
            merge_u32_ranges(&mut v4_sub);
            v4_dir16 = Some(table);
        }
        Ok(Self {
            enabled: true,
            v4_dir16,
            v4_sub: v4_sub.into_boxed_slice(),
            v6_ranges: v6_raw.into_boxed_slice(),
        })
    }

    /// Reports whether `peer_ip` matches the trusted-proxy CIDR table (or returns `true` when disabled).
    ///
    /// # Arguments
    ///
    /// - `Option<IpAddr>` - Peer IP address from the active stream.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when geo headers from this peer are trusted.
    #[inline]
    pub(crate) fn is_trusted(&self, peer_ip: Option<IpAddr>) -> bool {
        let Self {
            enabled,
            v4_dir16,
            v4_sub,
            v6_ranges,
        } = self;
        if !*enabled {
            return true;
        }
        let Some(raw_ip) = peer_ip else {
            return false;
        };
        match canonicalize_ip(raw_ip) {
            IpAddr::V4(v4) => {
                let Some(table) = v4_dir16.as_ref() else {
                    return false;
                };
                let addr: u32 = u32::from(v4);
                let marker: u8 = table[(addr >> 16) as usize];
                if marker == DIR16_MISS {
                    return false;
                }
                if marker == DIR16_FULL_HIT {
                    return true;
                }
                let idx: usize = v4_sub.partition_point(|&(s, _): &(u32, u32)| s <= addr);
                idx > 0 && addr <= v4_sub[idx - 1].1
            }
            IpAddr::V6(v6) => {
                if v6_ranges.is_empty() {
                    return false;
                }
                let addr: u128 = u128::from(v6);
                let idx: usize = v6_ranges.partition_point(|&(s, _): &(u128, u128)| s <= addr);
                idx > 0 && addr <= v6_ranges[idx - 1].1
            }
        }
    }
}

/// Compiled path exclusion matcher implementation.
impl CompiledPathExclusions {
    /// Compiles exact paths and segment-bounded prefixes into 256-bit prefiltered lookup tables.
    ///
    /// # Arguments
    ///
    /// - `&[String]` - Configured exact excluded paths.
    /// - `&[String]` - Configured segment-bounded excluded prefixes.
    ///
    /// # Returns
    ///
    /// - `Result<Self, GeoFenceError>` - Compiled exclusion table or [`GeoFenceError::InvalidPath`].
    pub(crate) fn compile(
        exact_paths: &[String],
        prefix_paths: &[String],
    ) -> Result<Self, GeoFenceError> {
        let mut root_exact: bool = false;
        let mut exact_mask: ByteBitset256 = [0u64; 4];
        let mut exact_len_mask: u64 = 0;
        let mut exact_has_long: bool = false;
        let mut exact_list: Vec<Box<str>> = Vec::with_capacity(exact_paths.len());
        for raw in exact_paths {
            let norm: Box<str> = normalize_config_path(raw.as_str())?;
            if &*norm == ROOT_PATH {
                root_exact = true;
            } else {
                let bytes: &[u8] = norm.as_bytes();
                bitset_set(&mut exact_mask, bytes[1]);
                if bytes.len() < 64 {
                    exact_len_mask |= 1u64 << bytes.len();
                } else {
                    exact_has_long = true;
                }
                exact_list.push(norm);
            }
        }
        let (exact_small, exact_set): ExactExclusionStorage =
            if exact_list.len() > EXACT_SMALL_LIMIT {
                let mut set: HashSetXxHash3_64<Box<str>> =
                    HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
                for item in exact_list {
                    let _: bool = set.insert(item);
                }
                (Box::new([]), Some(set))
            } else {
                (exact_list.into_boxed_slice(), None)
            };
        let mut root_prefix: bool = false;
        let mut prefix_mask: ByteBitset256 = [0u64; 4];
        let mut prefix_min_len: usize = usize::MAX;
        let mut prefixes_vec: Vec<String> = Vec::with_capacity(prefix_paths.len());
        for raw in prefix_paths {
            let norm: Box<str> = normalize_config_path(raw.as_str())?;
            if &*norm == ROOT_PATH {
                root_prefix = true;
            } else {
                let bytes: &[u8] = norm.as_bytes();
                bitset_set(&mut prefix_mask, bytes[1]);
                if bytes.len() < prefix_min_len {
                    prefix_min_len = bytes.len();
                }
                prefixes_vec.push(norm.into_string());
            }
        }
        prefixes_vec.sort_by_key(|p: &String| Reverse(p.len()));
        let prefixes_boxed: Box<[Box<str>]> = prefixes_vec
            .into_iter()
            .map(String::into_boxed_str)
            .collect::<Vec<Box<str>>>()
            .into_boxed_slice();
        let has_any: bool = root_exact
            || root_prefix
            || !exact_small.is_empty()
            || exact_set.is_some()
            || !prefixes_boxed.is_empty();
        Ok(Self {
            has_any,
            root_exact,
            root_prefix,
            exact_mask,
            exact_len_mask,
            exact_has_long,
            exact_small,
            exact_set,
            prefix_mask,
            prefix_min_len,
            prefixes: prefixes_boxed,
        })
    }

    /// Reports whether normalized `path` matches any exact or prefix exclusion in O(1) fast-reject.
    ///
    /// # Arguments
    ///
    /// - `&str` - Normalized incoming request path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when excluded.
    #[inline]
    pub(crate) fn is_excluded(&self, path: &str) -> bool {
        let Self {
            has_any,
            root_exact,
            root_prefix,
            exact_mask,
            exact_len_mask,
            exact_has_long,
            exact_small,
            exact_set,
            prefix_mask,
            prefix_min_len,
            prefixes,
        } = self;
        if !*has_any {
            return false;
        }
        if *root_prefix {
            return true;
        }
        if path == ROOT_PATH {
            return *root_exact;
        }
        let bytes: &[u8] = path.as_bytes();
        let b1: u8 = bytes[1];
        if bitset_contains(exact_mask, b1) {
            let len_ok: bool = if bytes.len() < 64 {
                ((*exact_len_mask >> bytes.len()) & 1) != 0
            } else {
                *exact_has_long
            };
            if len_ok {
                if let Some(set) = exact_set.as_ref() {
                    if set.contains(path) {
                        return true;
                    }
                } else {
                    for candidate in exact_small.iter() {
                        if candidate.as_ref() == path {
                            return true;
                        }
                    }
                }
            }
        }
        if bytes.len() >= *prefix_min_len && bitset_contains(prefix_mask, b1) {
            for pref in prefixes.iter() {
                if matches_segment_prefix(path, pref.as_ref()) {
                    return true;
                }
            }
        }
        false
    }
}

/// Compilation and evaluation methods for [`CompiledGeoFencePolicy`].
impl CompiledGeoFencePolicy {
    /// Validates and compiles a [`GeoFencePolicy`] into O(1) bitmaps and pre-frozen HTTP/1.1 wire frames.
    ///
    /// # Arguments
    ///
    /// - `&GeoFencePolicy` - Declarative policy configuration.
    ///
    /// # Returns
    ///
    /// - `Result<Self, GeoFenceError>` - Compiled policy or validation error.
    pub(crate) fn compile(policy: &GeoFencePolicy) -> Result<Self, GeoFenceError> {
        let policy_name_raw: &str = policy.get_policy_name().trim();
        if policy_name_raw.is_empty()
            || policy_name_raw.len() > MAX_CONFIG_STR_LEN
            || !is_printable_ascii_simd(policy_name_raw.as_bytes())
        {
            return Err(GeoFenceError::InvalidPolicyName(
                policy.get_policy_name().clone(),
            ));
        }
        let mut countries: GeoCountryBitmap = GeoCountryBitmap::empty();
        for raw_code in policy.get_countries() {
            let code: [u8; 2] = parse_country_code_config(raw_code.as_str())?;
            let _: bool = countries.insert_bytes(code);
        }
        let has_countries: bool = !countries.is_empty();
        let mut challenge_countries: GeoCountryBitmap = GeoCountryBitmap::empty();
        for raw_code in policy.get_challenge_countries() {
            let code: [u8; 2] = parse_country_code_config(raw_code.as_str())?;
            let _: bool = challenge_countries.insert_bytes(code);
        }
        let has_challenge_countries: bool = !challenge_countries.is_empty();
        let mut asns: Vec<u32> = policy.get_asns().clone();
        asns.sort_unstable();
        asns.dedup();
        let mut challenge_asns: Vec<u32> = policy.get_challenge_asns().clone();
        challenge_asns.sort_unstable();
        challenge_asns.dedup();
        let block_status: u16 = policy.get_block_status();
        if block_status != STATUS_UNAVAILABLE_FOR_LEGAL_REASONS && block_status != STATUS_FORBIDDEN
        {
            return Err(GeoFenceError::InvalidStatusCode(block_status));
        }
        let challenge_status: u16 = policy.get_challenge_status();
        if challenge_status != STATUS_FORBIDDEN
            && challenge_status != STATUS_UNAVAILABLE_FOR_LEGAL_REASONS
        {
            return Err(GeoFenceError::InvalidStatusCode(challenge_status));
        }
        let ch_name_raw: &str = policy.get_challenge_header_name().trim();
        let ch_val_raw: &str = policy.get_challenge_header_value().trim();
        if !is_valid_header_name(ch_name_raw)
            || ch_val_raw.is_empty()
            || ch_val_raw.len() > MAX_CONFIG_STR_LEN
            || !is_printable_ascii_simd(ch_val_raw.as_bytes())
        {
            return Err(GeoFenceError::InvalidHeader(ch_name_raw.to_owned()));
        }
        let challenge_header_name: Box<str> = ch_name_raw.to_ascii_lowercase().into_boxed_str();
        let challenge_header_value: Box<str> = Box::from(ch_val_raw);
        let redirect_status: u16 = policy.get_redirect_status();
        let action: GeoFenceAction = policy.get_action();
        let redirect_url: Option<Box<str>> = match policy.try_get_redirect_url() {
            Some(raw_url) => {
                let trimmed: &str = raw_url.trim();
                if trimmed.is_empty()
                    || trimmed.len() > MAX_CONFIG_STR_LEN
                    || !is_vchar_ascii_simd(trimmed.as_bytes())
                {
                    return Err(GeoFenceError::InvalidRedirect(raw_url.clone()));
                }
                Some(Box::from(trimmed))
            }
            None => None,
        };
        if action == GeoFenceAction::Redirect {
            if redirect_url.is_none() {
                return Err(GeoFenceError::InvalidRedirect(String::new()));
            }
            if redirect_status != STATUS_FOUND && redirect_status != STATUS_TEMPORARY_REDIRECT {
                return Err(GeoFenceError::InvalidRedirect(redirect_status.to_string()));
            }
        }
        let (block_status_line, block_body): (&str, &[u8]) =
            if block_status == STATUS_UNAVAILABLE_FOR_LEGAL_REASONS {
                (WIRE_STATUS_451, BODY_BLOCK_451)
            } else {
                (WIRE_STATUS_403, BODY_BLOCK_403)
            };
        let wire_block_full: Arc<[u8]> = build_frozen_h1_wire(
            block_status_line,
            STATUS_LABEL_BLOCKED,
            policy_name_raw,
            None,
            Some(block_body),
            true,
        );
        let wire_block_head: Arc<[u8]> = build_frozen_h1_wire(
            block_status_line,
            STATUS_LABEL_BLOCKED,
            policy_name_raw,
            None,
            Some(block_body),
            false,
        );
        let (ch_status_line, ch_body): (&str, &[u8]) = if challenge_status == STATUS_FORBIDDEN {
            (WIRE_STATUS_403, BODY_CHALLENGE_403)
        } else {
            (WIRE_STATUS_451, BODY_CHALLENGE_451)
        };
        let wire_challenge_full: Arc<[u8]> = build_frozen_h1_wire(
            ch_status_line,
            STATUS_LABEL_CHALLENGED,
            policy_name_raw,
            Some((
                challenge_header_name.as_ref(),
                challenge_header_value.as_ref(),
            )),
            Some(ch_body),
            true,
        );
        let wire_challenge_head: Arc<[u8]> = build_frozen_h1_wire(
            ch_status_line,
            STATUS_LABEL_CHALLENGED,
            policy_name_raw,
            Some((
                challenge_header_name.as_ref(),
                challenge_header_value.as_ref(),
            )),
            Some(ch_body),
            false,
        );
        let (wire_redirect_full, wire_redirect_head): (Arc<[u8]>, Arc<[u8]>) =
            if let Some(ref target) = redirect_url {
                let redir_line: &str = if redirect_status == STATUS_TEMPORARY_REDIRECT {
                    WIRE_STATUS_307
                } else {
                    WIRE_STATUS_302
                };
                let full: Arc<[u8]> = build_frozen_h1_wire(
                    redir_line,
                    STATUS_LABEL_REDIRECTED,
                    policy_name_raw,
                    Some((LOCATION, target.as_ref())),
                    None,
                    true,
                );
                let head: Arc<[u8]> = build_frozen_h1_wire(
                    redir_line,
                    STATUS_LABEL_REDIRECTED,
                    policy_name_raw,
                    Some((LOCATION, target.as_ref())),
                    None,
                    false,
                );
                (full, head)
            } else {
                (Arc::clone(&wire_block_full), Arc::clone(&wire_block_head))
            };
        Ok(Self {
            mode: policy.get_mode(),
            countries,
            has_countries,
            continents: policy.get_continents() & CONTINENT_ALL,
            asns: asns.into_boxed_slice(),
            challenge_countries,
            has_challenge_countries,
            challenge_asns: challenge_asns.into_boxed_slice(),
            action,
            unknown_country_policy: policy.get_unknown_country_policy(),
            redirect_url,
            redirect_status,
            block_status,
            challenge_status,
            challenge_header_name,
            challenge_header_value,
            policy_name: Box::from(policy_name_raw),
            wire_block_full,
            wire_block_head,
            wire_challenge_full,
            wire_challenge_head,
            wire_redirect_full,
            wire_redirect_head,
        })
    }

    /// Evaluates `(country, continent, asn)` against this compiled policy, returning the target [`GeoFenceAction`].
    ///
    /// # Arguments
    ///
    /// - `Option<[u8; 2]>` - Resolved ISO-3166-1 alpha-2 country code.
    /// - `Option<GeoContinent>` - Resolved continent.
    /// - `Option<u32>` - Resolved client ASN.
    ///
    /// # Returns
    ///
    /// - `GeoFenceAction` - Effective enforcement action before `monitor_only` override.
    #[inline]
    pub(crate) fn evaluate_action(
        &self,
        country: Option<[u8; 2]>,
        continent: Option<GeoContinent>,
        asn: Option<u32>,
    ) -> GeoFenceAction {
        let Self {
            mode,
            countries,
            has_countries,
            continents,
            asns,
            challenge_countries,
            has_challenge_countries,
            challenge_asns,
            action,
            unknown_country_policy,
            ..
        } = self;
        if let Some(code) = country
            && *has_challenge_countries
            && challenge_countries.contains_bytes(code)
        {
            return GeoFenceAction::Challenge;
        }
        if let Some(asn_val) = asn
            && asn_slice_contains(challenge_asns, asn_val)
        {
            return GeoFenceAction::Challenge;
        }
        let has_any_identity: bool = country.is_some() || continent.is_some() || asn.is_some();
        if !has_any_identity {
            return match *unknown_country_policy {
                UnknownCountryPolicy::Allow => GeoFenceAction::Allow,
                UnknownCountryPolicy::TagOnly => GeoFenceAction::TagOnly,
                UnknownCountryPolicy::Block => *action,
            };
        }
        let country_hit: bool =
            *has_countries && country.is_some_and(|c: [u8; 2]| countries.contains_bytes(c));
        let continent_hit: bool = *continents != 0
            && continent.is_some_and(|ct: GeoContinent| (*continents & ct.bit()) != 0);
        let asn_hit: bool = asn.is_some_and(|a: u32| asn_slice_contains(asns, a));
        let geo_hit: bool = country_hit || continent_hit;
        let matched: bool = geo_hit || asn_hit;
        let violated: bool = match *mode {
            GeoFenceMode::AllowList => !matched,
            GeoFenceMode::DenyList => matched,
        };
        if violated {
            return *action;
        }
        if *action == GeoFenceAction::TagOnly {
            return GeoFenceAction::TagOnly;
        }
        GeoFenceAction::Allow
    }
}

/// Formats [`GeoFencePlugin`] metadata for debugging.
impl Debug for GeoFencePlugin {
    /// Writes summary fields for [`GeoFencePlugin`] into `f`.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting status.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let Self { inner } = self;
        f.debug_struct(DEBUG_PLUGIN_NAME)
            .field(DEBUG_FIELD_MODE, &inner.default_policy.mode)
            .field(DEBUG_FIELD_ROUTE_RULES, &inner.route_rules.len())
            .field(DEBUG_FIELD_MONITOR_ONLY, &inner.monitor_only)
            .finish()
    }
}

/// Core compilation, evaluation, response tagging, and singleton lifecycle APIs for [`GeoFencePlugin`].
impl GeoFencePlugin {
    /// Validates and compiles `config` into a standalone immutable [`GeoFencePlugin`].
    ///
    /// # Arguments
    ///
    /// - `GeoFenceConfig` - Declarative geo-fence configuration.
    ///
    /// # Returns
    ///
    /// - `Result<Self, GeoFenceError>` - Compiled plugin handle or validation error.
    pub fn compile(config: GeoFenceConfig) -> Result<Self, GeoFenceError> {
        let default_policy: CompiledGeoFencePolicy =
            CompiledGeoFencePolicy::compile(config.get_default_policy())?;
        let raw_country_headers: &Vec<String> = config.get_country_headers();
        if raw_country_headers.is_empty() {
            return Err(GeoFenceError::InvalidHeader(String::new()));
        }
        let mut country_headers: Vec<Box<str>> = Vec::with_capacity(raw_country_headers.len());
        for hdr in raw_country_headers {
            let trimmed: &str = hdr.trim();
            if !is_valid_header_name(trimmed) {
                return Err(GeoFenceError::InvalidHeader(hdr.clone()));
            }
            country_headers.push(trimmed.to_ascii_lowercase().into_boxed_str());
        }
        let region_raw: &str = config.get_region_header().trim();
        let continent_raw: &str = config.get_continent_header().trim();
        let asn_raw: &str = config.get_asn_header().trim();
        if !is_valid_header_name(region_raw) {
            return Err(GeoFenceError::InvalidHeader(
                config.get_region_header().clone(),
            ));
        }
        if !is_valid_header_name(continent_raw) {
            return Err(GeoFenceError::InvalidHeader(
                config.get_continent_header().clone(),
            ));
        }
        if !is_valid_header_name(asn_raw) {
            return Err(GeoFenceError::InvalidHeader(
                config.get_asn_header().clone(),
            ));
        }
        let trusted_proxies: CompiledTrustedProxies =
            CompiledTrustedProxies::compile(config.get_trusted_proxies())?;
        let mut compiled_rules: Vec<CompiledRouteRule> =
            Vec::with_capacity(config.get_route_rules().len());
        for rule in config.get_route_rules() {
            let prefix: Box<str> = normalize_config_path(rule.get_path_prefix().as_str())?;
            let policy: CompiledGeoFencePolicy =
                CompiledGeoFencePolicy::compile(rule.get_policy())?;
            compiled_rules.push(CompiledRouteRule { prefix, policy });
        }
        compiled_rules.sort_by(|a: &CompiledRouteRule, b: &CompiledRouteRule| {
            b.prefix.len().cmp(&a.prefix.len())
        });
        let mut route_rule_mask: ByteBitset256 = [0u64; 4];
        let mut route_rule_min_len: usize = usize::MAX;
        let mut route_rule_has_root: bool = false;
        for rule in compiled_rules.iter() {
            let bytes: &[u8] = rule.prefix.as_bytes();
            if bytes.len() <= 1 {
                route_rule_has_root = true;
            } else {
                bitset_set(&mut route_rule_mask, bytes[1]);
                if bytes.len() < route_rule_min_len {
                    route_rule_min_len = bytes.len();
                }
            }
        }
        let exclusions: CompiledPathExclusions = CompiledPathExclusions::compile(
            config.get_excluded_paths(),
            config.get_excluded_prefixes(),
        )?;
        let region_header: Box<str> = region_raw.to_ascii_lowercase().into_boxed_str();
        let continent_header: Box<str> = continent_raw.to_ascii_lowercase().into_boxed_str();
        let asn_header: Box<str> = asn_raw.to_ascii_lowercase().into_boxed_str();
        let mut geo_header_len_mask: u64 = header_len_bit(region_header.len())
            | header_len_bit(continent_header.len())
            | header_len_bit(asn_header.len());
        for ch in country_headers.iter() {
            geo_header_len_mask |= header_len_bit(ch.len());
        }
        Ok(Self {
            inner: Arc::new(GeoFencePluginInner {
                default_policy,
                country_headers: country_headers.into_boxed_slice(),
                region_header,
                continent_header,
                asn_header,
                geo_header_len_mask,
                trusted_proxies,
                route_rules: compiled_rules.into_boxed_slice(),
                route_rule_mask,
                route_rule_min_len,
                route_rule_has_root,
                exclusions,
                monitor_only: config.get_monitor_only(),
                emit_response_headers: config.get_emit_response_headers(),
                stats: GeoFenceStats::new(),
            }),
        })
    }

    /// Compiles and installs the global [`GeoFencePlugin`] singleton once before server startup.
    ///
    /// # Arguments
    ///
    /// - `GeoFenceConfig` - Declarative geo-fence configuration.
    ///
    /// # Returns
    ///
    /// - `Result<Self, GeoFenceError>` - Cloned handle to the installed plugin, or error.
    pub fn init(config: GeoFenceConfig) -> Result<Self, GeoFenceError> {
        let plugin: Self = Self::compile(config)?;
        GEO_FENCE_PLUGIN
            .set(plugin.clone())
            .map_err(|_: Self| GeoFenceError::AlreadyInitialized)?;
        Ok(plugin)
    }

    /// Returns a reference to the globally installed [`GeoFencePlugin`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<&'static Self>` - Reference to the global plugin, or `None`.
    #[inline(always)]
    pub fn get() -> Option<&'static Self> {
        GEO_FENCE_PLUGIN.get()
    }

    /// Reads the per-request [`GeoFenceSummary`] stored on `ctx`, if evaluated.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<GeoFenceSummary>` - Cloned summary if present.
    #[inline]
    pub fn summary(ctx: &Context) -> Option<GeoFenceSummary> {
        find_summary_ref(ctx).cloned()
    }

    /// Returns a reference to this plugin's 32-stripe [`GeoFenceStats`] telemetry container.
    ///
    /// # Returns
    ///
    /// - `&GeoFenceStats` - Striped atomic telemetry handle.
    #[inline(always)]
    pub fn stats(&self) -> &GeoFenceStats {
        let Self { inner } = self;
        &inner.stats
    }

    /// Captures a point-in-time [`GeoFenceStatsSnapshot`] from this plugin instance.
    ///
    /// # Returns
    ///
    /// - `GeoFenceStatsSnapshot` - Aggregated telemetry counters.
    #[inline]
    pub fn metrics(&self) -> GeoFenceStatsSnapshot {
        self.stats().snapshot()
    }

    /// Resolves the active policy and route-override flag for normalized `path`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Normalized incoming request path.
    ///
    /// # Returns
    ///
    /// - `(&CompiledGeoFencePolicy, bool)` - Matched policy reference and whether a route rule matched.
    #[inline]
    pub(crate) fn resolve_policy(&self, path: &str) -> (&CompiledGeoFencePolicy, bool) {
        let Self { inner } = self;
        if inner.route_rules.is_empty() {
            return (&inner.default_policy, false);
        }
        let may_match: bool = if inner.route_rule_has_root {
            true
        } else {
            let bytes: &[u8] = path.as_bytes();
            bytes.len() >= inner.route_rule_min_len
                && bitset_contains(&inner.route_rule_mask, bytes[1])
        };
        if may_match {
            for rule in inner.route_rules.iter() {
                if matches_segment_prefix(path, rule.prefix.as_ref()) {
                    return (&rule.policy, true);
                }
            }
        }
        (&inner.default_policy, false)
    }

    /// Populates a structured HTTP/2 or HTTP/3 rejection/redirect response on `ctx` (cold path).
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane context.
    /// - `&CompiledGeoFencePolicy` - Active compiled policy.
    /// - `GeoFenceOutcome` - Rejection outcome (`Redirected`, `Challenged`, or `Blocked`).
    /// - `bool` - Whether the request method is `HEAD`.
    #[cold]
    #[inline(never)]
    pub(crate) fn populate_structured_rejection(
        &self,
        ctx: &mut Context,
        policy: &CompiledGeoFencePolicy,
        outcome: GeoFenceOutcome,
        is_head: bool,
    ) {
        let resp: &mut Response = ctx.get_mut_response();
        resp.set_header(HEADER_X_GEO_FENCE_STATUS, outcome.as_str());
        resp.set_header(HEADER_X_GEO_POLICY, policy.policy_name.as_ref());
        match outcome {
            GeoFenceOutcome::Redirected => {
                resp.set_status_code(usize::from(policy.redirect_status));
                resp.set_header(LOCATION, policy.redirect_url.as_deref().unwrap_or_default());
                resp.set_body(Vec::new());
            }
            GeoFenceOutcome::Challenged => {
                resp.set_status_code(usize::from(policy.challenge_status));
                resp.set_header(CONTENT_TYPE, JSON_CONTENT_TYPE);
                resp.set_header(
                    policy.challenge_header_name.as_ref(),
                    policy.challenge_header_value.as_ref(),
                );
                if is_head {
                    resp.set_body(Vec::new());
                } else {
                    let body: &[u8] = if policy.challenge_status == STATUS_FORBIDDEN {
                        BODY_CHALLENGE_403
                    } else {
                        BODY_CHALLENGE_451
                    };
                    resp.set_body(body);
                }
            }
            _ => {
                resp.set_status_code(usize::from(policy.block_status));
                resp.set_header(CONTENT_TYPE, JSON_CONTENT_TYPE);
                if is_head {
                    resp.set_body(Vec::new());
                } else {
                    let body: &[u8] = if policy.block_status == STATUS_UNAVAILABLE_FOR_LEGAL_REASONS
                    {
                        BODY_BLOCK_451
                    } else {
                        BODY_BLOCK_403
                    };
                    resp.set_body(body);
                }
            }
        }
    }

    /// Evaluates an incoming request synchronously, updating telemetry, tags, and keep-alive summary slot.
    ///
    /// Returns `Ok(Status::Continue)` when admitted, `Err((outcome, Some(wire)))` for HTTP/1.x frozen wire
    /// transmission, or `Err((outcome, None))` for HTTP/2 and HTTP/3 structured rejections.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane context.
    /// - `Option<IpAddr>` - Direct peer IP address for trusted-proxy CIDR verification.
    ///
    /// # Returns
    ///
    /// - `SharedEvalResult` - Continuation or rejection outcome and wire frame.
    pub(crate) fn evaluate_request_shared(
        &self,
        ctx: &mut Context,
        peer_ip: Option<IpAddr>,
    ) -> SharedEvalResult {
        let Self { inner } = self;
        let stripe: &GeoFenceStatsStripe = inner.stats.stripe();
        stripe.requests_total.fetch_add(1, Ordering::Relaxed);
        let norm_path: &str = normalize_request_path(ctx.get_request().get_path().as_str());
        if inner.exclusions.is_excluded(norm_path) {
            stripe.excluded.fetch_add(1, Ordering::Relaxed);
            stash_summary_fields_in_place(
                ctx,
                GeoSummaryDraft {
                    country: None,
                    continent: None,
                    asn: None,
                    region: None,
                    trusted_proxy: true,
                    outcome: GeoFenceOutcome::Excluded,
                    policy_name: inner.default_policy.policy_name.as_ref(),
                    matched_route_rule: false,
                },
            );
            return Ok(Status::Continue);
        }
        let (policy, matched_route_rule): (&CompiledGeoFencePolicy, bool) =
            self.resolve_policy(norm_path);
        if matched_route_rule {
            stripe.route_rule_hits.fetch_add(1, Ordering::Relaxed);
        }
        let trusted_proxy: bool = inner.trusted_proxies.is_trusted(peer_ip);
        let (country, continent, asn, region): ExtractedGeoIdentityRef<'_> = if trusted_proxy {
            extract_geo_identity_ref(
                ctx.get_request().get_headers(),
                &inner.country_headers,
                inner.region_header.as_ref(),
                inner.continent_header.as_ref(),
                inner.asn_header.as_ref(),
                inner.geo_header_len_mask,
            )
        } else {
            stripe.untrusted_proxy.fetch_add(1, Ordering::Relaxed);
            (None, None, None, None)
        };
        if country.is_none() {
            stripe.unknown_country.fetch_add(1, Ordering::Relaxed);
        }
        let raw_action: GeoFenceAction = policy.evaluate_action(country, continent, asn);
        let outcome: GeoFenceOutcome = match raw_action {
            GeoFenceAction::Allow => {
                stripe.allowed.fetch_add(1, Ordering::Relaxed);
                GeoFenceOutcome::Allowed
            }
            GeoFenceAction::TagOnly => {
                stripe.tagged.fetch_add(1, Ordering::Relaxed);
                GeoFenceOutcome::Tagged
            }
            GeoFenceAction::Redirect => {
                if inner.monitor_only {
                    stripe.monitored.fetch_add(1, Ordering::Relaxed);
                    GeoFenceOutcome::Monitored
                } else {
                    stripe.redirected.fetch_add(1, Ordering::Relaxed);
                    GeoFenceOutcome::Redirected
                }
            }
            GeoFenceAction::Challenge => {
                if inner.monitor_only {
                    stripe.monitored.fetch_add(1, Ordering::Relaxed);
                    GeoFenceOutcome::Monitored
                } else {
                    stripe.challenged.fetch_add(1, Ordering::Relaxed);
                    GeoFenceOutcome::Challenged
                }
            }
            GeoFenceAction::Block => {
                if inner.monitor_only {
                    stripe.monitored.fetch_add(1, Ordering::Relaxed);
                    GeoFenceOutcome::Monitored
                } else {
                    stripe.blocked.fetch_add(1, Ordering::Relaxed);
                    GeoFenceOutcome::Blocked
                }
            }
        };
        let mut region_stack: [MaybeUninit<u8>; MAX_REGION_LEN] =
            [const { MaybeUninit::uninit() }; MAX_REGION_LEN];
        let region_copy_len: usize = match region {
            Some(r) => {
                let rb: &[u8] = r.as_bytes();
                // SAFETY: `parse_region_ref` guarantees `rb.len() <= MAX_REGION_LEN`.
                unsafe {
                    copy_nonoverlapping(
                        rb.as_ptr(),
                        region_stack.as_mut_ptr().cast::<u8>(),
                        rb.len(),
                    );
                }
                rb.len()
            }
            None => 0,
        };
        let region_ref: Option<&str> = if region_copy_len > 0 {
            // SAFETY: `region_stack[..region_copy_len]` was copied from valid UTF-8 `r`.
            Some(unsafe {
                from_utf8_unchecked(from_raw_parts(
                    region_stack.as_ptr().cast::<u8>(),
                    region_copy_len,
                ))
            })
        } else {
            None
        };
        if outcome == GeoFenceOutcome::Tagged || outcome == GeoFenceOutcome::Monitored {
            let country_buf: [u8; 2] = country.unwrap_or(*b"XX");
            // SAFETY: `country_buf` is either validated uppercase ASCII `A..=Z` or `"XX"`.
            let country_str: &str = unsafe { from_utf8_unchecked(&country_buf) };
            let cont_str: &str = continent.map_or(CONTINENT_UNKNOWN_STR, GeoContinent::as_str);
            let req_headers: &mut RequestHeaders = ctx.get_mut_request().get_mut_headers();
            upsert_request_header(req_headers, HEADER_X_GEO_FENCE_STATUS, outcome.as_str());
            upsert_request_header(req_headers, HEADER_X_GEO_COUNTRY, country_str);
            upsert_request_header(req_headers, HEADER_X_GEO_CONTINENT, cont_str);
            upsert_request_header(
                req_headers,
                HEADER_X_GEO_POLICY,
                policy.policy_name.as_ref(),
            );
        }
        stash_summary_fields_in_place(
            ctx,
            GeoSummaryDraft {
                country,
                continent,
                asn,
                region: region_ref,
                trusted_proxy,
                outcome,
                policy_name: policy.policy_name.as_ref(),
                matched_route_rule,
            },
        );
        if !outcome.is_rejected() {
            return Ok(Status::Continue);
        }
        let is_head: bool = ctx.get_request().get_method().is_head();
        let version: &HttpVersion = ctx.get_request().get_version();
        let is_http1: bool = *version == HttpVersion::Http1_1 || *version == HttpVersion::Http1_0;
        if is_http1 {
            let wire: Arc<[u8]> = match outcome {
                GeoFenceOutcome::Redirected => {
                    if is_head {
                        Arc::clone(&policy.wire_redirect_head)
                    } else {
                        Arc::clone(&policy.wire_redirect_full)
                    }
                }
                GeoFenceOutcome::Challenged => {
                    if is_head {
                        Arc::clone(&policy.wire_challenge_head)
                    } else {
                        Arc::clone(&policy.wire_challenge_full)
                    }
                }
                _ => {
                    if is_head {
                        Arc::clone(&policy.wire_block_head)
                    } else {
                        Arc::clone(&policy.wire_block_full)
                    }
                }
            };
            return Err((outcome, Some(wire)));
        }
        self.populate_structured_rejection(ctx, policy, outcome, is_head);
        Err((outcome, None))
    }

    /// Evaluates an incoming request directly on `ctx` with an explicit peer IP (standalone API).
    ///
    /// Populates `ctx`'s structured response when rejected so callers can inspect status, headers, and body.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane context.
    /// - `Option<IpAddr>` - Peer IP address for trusted-proxy verification.
    ///
    /// # Returns
    ///
    /// - `Status` - [`Status::Continue`] when admitted, or [`Status::Reject`] when blocked/challenged/redirected.
    pub fn evaluate_request(&self, ctx: &mut Context, peer_ip: Option<IpAddr>) -> Status {
        match self.evaluate_request_shared(ctx, peer_ip) {
            Ok(status) => status,
            Err((_, None)) => Status::Reject,
            Err((outcome, Some(_))) => {
                let norm_path: &str = normalize_request_path(ctx.get_request().get_path().as_str());
                let (policy, _): (&CompiledGeoFencePolicy, bool) = self.resolve_policy(norm_path);
                let is_head: bool = ctx.get_request().get_method().is_head();
                self.populate_structured_rejection(ctx, policy, outcome, is_head);
                Status::Reject
            }
        }
    }

    /// Echoes `X-Geo-Fence-Status`, `X-Geo-Country`, `X-Geo-Continent`, and `X-Geo-Policy` onto the response
    /// when `emit_response_headers` is enabled.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request/response context.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when response headers were written.
    #[inline]
    pub fn apply_response(&self, ctx: &mut Context) -> bool {
        let Self { inner } = self;
        if !inner.emit_response_headers {
            return false;
        }
        let Some(summary) = find_summary_ref(ctx) else {
            return false;
        };
        let status_str: &str = summary.get_outcome().as_str();
        let country_buf: [u8; 2] = summary.get_country().unwrap_or(*b"XX");
        let cont_str: &str = summary
            .get_continent()
            .map_or(CONTINENT_UNKNOWN_STR, GeoContinent::as_str);
        let policy_bytes: &[u8] = summary.get_policy_name().as_bytes();
        let plen: usize = policy_bytes.len();
        let mut policy_stack: [MaybeUninit<u8>; POLICY_NAME_STACK_CAP] =
            [const { MaybeUninit::uninit() }; POLICY_NAME_STACK_CAP];
        // SAFETY: `GeoFencePolicy` validates `policy_name.len() <= MAX_CONFIG_STR_LEN == 128 == POLICY_NAME_STACK_CAP`.
        unsafe {
            copy_nonoverlapping(
                policy_bytes.as_ptr(),
                policy_stack.as_mut_ptr().cast::<u8>(),
                plen,
            );
        }
        // SAFETY: `policy_stack[..plen]` was copied from valid UTF-8 `policy_name`.
        let policy_str: &str = unsafe {
            from_utf8_unchecked(from_raw_parts(policy_stack.as_ptr().cast::<u8>(), plen))
        };
        // SAFETY: `country_buf` is validated uppercase ASCII `A..=Z` or `"XX"`.
        let country_str: &str = unsafe { from_utf8_unchecked(&country_buf) };
        let resp_headers: &mut ResponseHeaders = ctx.get_mut_response().get_mut_headers();
        write_geo_response_headers(resp_headers, status_str, country_str, cont_str, policy_str);
        inner
            .stats
            .stripe()
            .response_headers_emitted
            .fetch_add(1, Ordering::Relaxed);
        true
    }
}

/// Implements [`ServerHook`] for [`GeoFenceRequestHook`] (`#[request_middleware(-166)]`).
impl ServerHook for GeoFenceRequestHook {
    /// Synchronously enforces geographic perimeter policy with zero future overhead when allowed
    /// or handled via structured H2/H3 rejection; defers only HTTP/1.x frozen wire flushes.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Synchronous decision, or `None` to flush a frozen HTTP/1.x wire frame.
    #[inline]
    fn try_handle_sync(stream: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(plugin) = GEO_FENCE_PLUGIN.get() else {
            return Some(Status::Continue);
        };
        let peer_ip: Option<IpAddr> = stream
            .get_peer_addr()
            .ok()
            .map(|addr: SocketAddr| addr.ip());
        match plugin.evaluate_request_shared(ctx, peer_ip) {
            Ok(status) => Some(status),
            Err((_, None)) => Some(Status::Reject),
            Err((_, Some(wire))) => {
                stash_pending_wire(ctx, wire);
                None
            }
        }
    }

    /// Constructs [`GeoFenceRequestHook`], consuming any staged HTTP/1.1 wire frame from `try_handle_sync`.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane context.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed request hook.
    async fn new(stream: &mut Stream, ctx: &mut Context) -> Self {
        if let Some(wire) = take_pending_wire(ctx) {
            return Self {
                pending_wire: Some(wire),
            };
        }
        let Some(plugin) = GEO_FENCE_PLUGIN.get() else {
            return Self { pending_wire: None };
        };
        let peer_ip: Option<IpAddr> = stream
            .get_peer_addr()
            .ok()
            .map(|addr: SocketAddr| addr.ip());
        match plugin.evaluate_request_shared(ctx, peer_ip) {
            Err((_, Some(wire))) => Self {
                pending_wire: Some(wire),
            },
            _ => Self { pending_wire: None },
        }
    }

    /// Flushes a pre-frozen HTTP/1.1 rejection or redirect wire frame and rejects the pipeline when staged.
    ///
    /// # Arguments
    ///
    /// - `Self` - Request hook instance.
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane context.
    ///
    /// # Returns
    ///
    /// - `Status` - [`Status::Reject`] when a wire frame was flushed, otherwise [`Status::Continue`].
    async fn handle(self, stream: &mut Stream, _ctx: &mut Context) -> Status {
        let Self { pending_wire } = self;
        let Some(wire) = pending_wire else {
            return Status::Continue;
        };
        let _: Result<(), ResponseError> = stream.try_send(&*wire).await;
        let _: Result<(), ResponseError> = stream.try_flush().await;
        Status::Reject
    }
}

/// Implements [`ServerHook`] for [`GeoFenceResponseHook`] (`#[response_middleware(-71)]`).
impl ServerHook for GeoFenceResponseHook {
    /// Synchronously echoes geographic status/identity headers onto the response with zero future allocation.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[inline]
    fn try_handle_sync(_stream: &mut Stream, ctx: &mut Context) -> Option<Status> {
        if let Some(plugin) = GEO_FENCE_PLUGIN.get() {
            let _: bool = plugin.apply_response(ctx);
        }
        Some(Status::Continue)
    }

    /// Constructs [`GeoFenceResponseHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    async fn new(_stream: &mut Stream, _ctx: &mut Context) -> Self {
        Self
    }

    /// Fallback async response handler delegating directly to [`Self::try_handle_sync`].
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always [`Status::Continue`].
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let _: Option<Status> = Self::try_handle_sync(stream, ctx);
        Status::Continue
    }
}
