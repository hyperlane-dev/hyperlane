use super::*;

/// Inherent helpers for [`CanarySource`].
impl CanarySource {
    /// Returns the canonical lowercase label for this routing decision source.
    ///
    /// # Returns
    ///
    /// - `&'static str` - Canonical lowercase source label.
    #[inline(always)]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::OverrideHeader => SOURCE_LABEL_OVERRIDE,
            Self::Cookie => SOURCE_LABEL_COOKIE,
            Self::ConsistentHash => SOURCE_LABEL_HASH,
            Self::DefaultFallback => SOURCE_LABEL_FALLBACK,
            Self::MonitorOnly => SOURCE_LABEL_MONITOR,
            Self::Bypassed => SOURCE_LABEL_BYPASSED,
        }
    }
}

/// Implements [`Display`] for [`CanarySource`].
impl Display for CanarySource {
    /// Formats this routing decision source as its canonical lowercase label.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Destination formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting result.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Inherent helpers for [`CanaryCookieSameSite`].
impl CanaryCookieSameSite {
    /// Returns the RFC 6265 `SameSite` attribute value.
    ///
    /// # Returns
    ///
    /// - `&'static str` - Canonical `SameSite` label.
    #[inline(always)]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Lax => SAME_SITE_LAX,
            Self::Strict => SAME_SITE_STRICT,
            Self::None => SAME_SITE_NONE,
        }
    }
}

/// Implements [`Display`] for [`CanaryHeaderError`].
impl Display for CanaryHeaderError {
    /// Formats a human-readable diagnostic message describing the configuration error.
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
            Self::EmptyCohortName => f.write_str(ERR_EMPTY_COHORT),
            Self::InvalidCohortToken(tok) => write!(f, "{ERR_INVALID_COHORT}: {tok}"),
            Self::DuplicateCohort(name) => write!(f, "{ERR_DUPLICATE_COHORT}: {name}"),
            Self::NoCohortsConfigured => f.write_str(ERR_NO_COHORTS),
            Self::WeightSumOverflow(sum) => write!(f, "{ERR_WEIGHT_OVERFLOW} (got {sum})"),
            Self::InvalidHeaderName(name) => write!(f, "{ERR_INVALID_HEADER}: {name}"),
            Self::InvalidCookieName(name) => write!(f, "{ERR_INVALID_COOKIE_NAME}: {name}"),
            Self::InvalidCookiePath(path) => write!(f, "{ERR_INVALID_COOKIE_PATH}: {path}"),
            Self::EmptySalt => f.write_str(ERR_EMPTY_SALT),
        }
    }
}

/// Implements [`Error`] for [`CanaryHeaderError`].
impl Error for CanaryHeaderError {}

/// Inherent constructor for [`CanaryCohort`].
impl CanaryCohort {
    /// Creates a named canary cohort with a basis-point weight (`0..=10_000`).
    ///
    /// # Arguments
    ///
    /// - `N` - Safe ASCII cohort name (`[A-Za-z0-9._-]`).
    /// - `u16` - Traffic weight in basis points (`100` = `1.00%`).
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed cohort definition.
    pub fn new<N>(name: N, weight_bps: u16) -> Self
    where
        N: Into<String>,
    {
        Self {
            name: name.into(),
            weight_bps,
        }
    }
}

/// Default construction for [`CanaryStickyCookieConfig`].
impl Default for CanaryStickyCookieConfig {
    /// Constructs a secure default sticky cookie configuration (disabled by default).
    ///
    /// # Returns
    ///
    /// - `Self` - Default sticky cookie configuration.
    fn default() -> Self {
        Self {
            enabled: false,
            cookie_name: DEFAULT_COOKIE_NAME.to_owned(),
            max_age_secs: DEFAULT_STICKY_COOKIE_MAX_AGE_SECS,
            path: DEFAULT_STICKY_COOKIE_PATH.to_owned(),
            http_only: true,
            secure: true,
            same_site: CanaryCookieSameSite::Lax,
        }
    }
}

/// Fluent builder helpers for [`CanaryStickyCookieConfig`].
impl CanaryStickyCookieConfig {
    /// Enables or disables sticky `Set-Cookie` emission.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to emit sticky cookies on responses.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated sticky cookie configuration.
    pub fn with_enabled(mut self, enabled: bool) -> Self {
        self.set_enabled(enabled);
        self
    }

    /// Sets the cookie name written in `Set-Cookie`.
    ///
    /// # Arguments
    ///
    /// - `N` - RFC 6265 cookie name token.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated sticky cookie configuration.
    pub fn with_cookie_name<N>(mut self, name: N) -> Self
    where
        N: Into<String>,
    {
        self.set_cookie_name(name.into());
        self
    }

    /// Sets the sticky cookie `Max-Age` in seconds.
    ///
    /// # Arguments
    ///
    /// - `u64` - Cookie lifetime in seconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated sticky cookie configuration.
    pub fn with_max_age_secs(mut self, max_age_secs: u64) -> Self {
        self.set_max_age_secs(max_age_secs);
        self
    }

    /// Sets the sticky cookie `Path` attribute.
    ///
    /// # Arguments
    ///
    /// - `P` - Cookie path starting with `'/'`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated sticky cookie configuration.
    pub fn with_path<P>(mut self, path: P) -> Self
    where
        P: Into<String>,
    {
        self.set_path(path.into());
        self
    }

    /// Sets the `HttpOnly` attribute flag.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to include `HttpOnly`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated sticky cookie configuration.
    pub fn with_http_only(mut self, http_only: bool) -> Self {
        self.set_http_only(http_only);
        self
    }

    /// Sets the `Secure` attribute flag.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to include `Secure`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated sticky cookie configuration.
    pub fn with_secure(mut self, secure: bool) -> Self {
        self.set_secure(secure);
        self
    }

    /// Sets the `SameSite` cookie attribute.
    ///
    /// # Arguments
    ///
    /// - `CanaryCookieSameSite` - Desired `SameSite` policy.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated sticky cookie configuration.
    pub fn with_same_site(mut self, same_site: CanaryCookieSameSite) -> Self {
        self.set_same_site(same_site);
        self
    }
}

/// Default construction for [`CanaryHeaderConfig`].
impl Default for CanaryHeaderConfig {
    /// Constructs a production-safe default 10% canary rollout configuration (`90%` stable / `10%` canary).
    ///
    /// # Returns
    ///
    /// - `Self` - Default canary routing configuration.
    fn default() -> Self {
        Self::progressive_rollout(1_000)
    }
}

/// Enterprise presets and fluent configuration builders for [`CanaryHeaderConfig`].
impl CanaryHeaderConfig {
    /// Preset 1: Progressive percentage canary rollout splitting `canary_bps` (`0..=10_000`) via consistent hash.
    ///
    /// # Arguments
    ///
    /// - `u16` - Canary traffic share in basis points (`100` = `1.00%`, clamped to `10_000`).
    ///
    /// # Returns
    ///
    /// - `Self` - Progressive rollout configuration.
    pub fn progressive_rollout(canary_bps: u16) -> Self {
        let clamped_canary: u16 = canary_bps.min(CANARY_BASIS_POINTS_MAX);
        let stable_bps: u16 = CANARY_BASIS_POINTS_MAX - clamped_canary;
        Self {
            cohorts: vec![
                CanaryCohort::new(DEFAULT_CANARY_COHORT, clamped_canary),
                CanaryCohort::new(DEFAULT_STABLE_COHORT, stable_bps),
            ],
            fallback_cohort: DEFAULT_STABLE_COHORT.to_owned(),
            hash_salt: DEFAULT_HASH_SALT.to_owned(),
            hash_key_source: CanaryHashKeySource::HeaderOrIp,
            key_header: DEFAULT_KEY_HEADER.to_owned(),
            key_cookie: DEFAULT_COOKIE_NAME.to_owned(),
            cohort_header: DEFAULT_COHORT_HEADER.to_owned(),
            bucket_header: DEFAULT_BUCKET_HEADER.to_owned(),
            emit_bucket_header: false,
            override_header: DEFAULT_OVERRIDE_HEADER.to_owned(),
            allow_override_header: true,
            cohort_cookie_name: DEFAULT_COOKIE_NAME.to_owned(),
            honor_cohort_cookie: false,
            sticky_cookie: CanaryStickyCookieConfig::default(),
            emit_trace_header: false,
            trace_header: DEFAULT_TRACE_HEADER.to_owned(),
            merge_vary_headers: true,
            include_paths: Vec::new(),
            exclude_paths: Vec::new(),
            monitor_only: false,
        }
    }

    /// Preset 2: Header-override-only mode keeping `100%` baseline traffic on `stable` unless `X-Canary-Force` is sent.
    ///
    /// # Returns
    ///
    /// - `Self` - Header-override-only canary configuration.
    pub fn header_override_only() -> Self {
        Self::progressive_rollout(0)
            .with_allow_override_header(true)
            .with_honor_cohort_cookie(false)
    }

    /// Preset 3: Sticky cookie canary rollout assigning cohorts by consistent hash and pinning clients via `Set-Cookie`.
    ///
    /// # Arguments
    ///
    /// - `u16` - Canary traffic share in basis points (`0..=10_000`).
    ///
    /// # Returns
    ///
    /// - `Self` - Sticky-cookie canary configuration.
    pub fn sticky_cookie_canary(canary_bps: u16) -> Self {
        Self::progressive_rollout(canary_bps)
            .with_honor_cohort_cookie(true)
            .with_sticky_cookie(CanaryStickyCookieConfig::default().with_enabled(true))
    }

    /// Preset 4: Internal dogfooding mode honoring override headers and cookies while emitting bucket and trace diagnostics.
    ///
    /// # Returns
    ///
    /// - `Self` - Internal dogfooding configuration.
    pub fn internal_dogfood() -> Self {
        Self::progressive_rollout(2_500)
            .with_allow_override_header(true)
            .with_honor_cohort_cookie(true)
            .with_emit_bucket_header(true)
            .with_emit_trace_header(true)
    }

    /// Preset 5: Dry-run monitor audit mode computing buckets and emitting `X-Canary-Trace` without mutating upstream headers.
    ///
    /// # Arguments
    ///
    /// - `u16` - Simulated canary traffic share in basis points (`0..=10_000`).
    ///
    /// # Returns
    ///
    /// - `Self` - Monitor-only audit configuration.
    pub fn monitor_audit(canary_bps: u16) -> Self {
        Self::progressive_rollout(canary_bps)
            .with_monitor_only(true)
            .with_emit_trace_header(true)
            .with_merge_vary_headers(false)
    }

    /// Replaces the configured weighted cohort list.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator of [`CanaryCohort`] definitions.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_cohorts<I>(mut self, cohorts: I) -> Self
    where
        I: IntoIterator<Item = CanaryCohort>,
    {
        self.set_cohorts(cohorts.into_iter().collect());
        self
    }

    /// Appends one weighted [`CanaryCohort`] to the cohort list.
    ///
    /// # Arguments
    ///
    /// - `CanaryCohort` - Weighted cohort entry.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_cohort(mut self, cohort: CanaryCohort) -> Self {
        self.get_mut_cohorts().push(cohort);
        self
    }

    /// Sets the fallback cohort name used when no weighted cohort matches.
    ///
    /// # Arguments
    ///
    /// - `N` - Safe ASCII fallback cohort name.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_fallback_cohort<N>(mut self, fallback: N) -> Self
    where
        N: Into<String>,
    {
        self.set_fallback_cohort(fallback.into());
        self
    }

    /// Sets the consistent-hash domain separation salt.
    ///
    /// # Arguments
    ///
    /// - `S` - Non-empty salt string.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_hash_salt<S>(mut self, salt: S) -> Self
    where
        S: Into<String>,
    {
        self.set_hash_salt(salt.into());
        self
    }

    /// Selects the request input source hashed for consistent cohort bucketing.
    ///
    /// # Arguments
    ///
    /// - `CanaryHashKeySource` - Hash key source.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_hash_key_source(mut self, source: CanaryHashKeySource) -> Self {
        self.set_hash_key_source(source);
        self
    }

    /// Sets the request header carrying the user/tenant identity key.
    ///
    /// # Arguments
    ///
    /// - `H` - HTTP header name.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_key_header<H>(mut self, header: H) -> Self
    where
        H: Into<String>,
    {
        self.set_key_header(header.into());
        self
    }

    /// Sets the request cookie carrying the consistent-hash bucketing key.
    ///
    /// # Arguments
    ///
    /// - `C` - Cookie name token.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_key_cookie<C>(mut self, cookie: C) -> Self
    where
        C: Into<String>,
    {
        self.set_key_cookie(cookie.into());
        self
    }

    /// Sets the upstream request header name injected with the selected cohort.
    ///
    /// # Arguments
    ///
    /// - `H` - HTTP header name.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_cohort_header<H>(mut self, header: H) -> Self
    where
        H: Into<String>,
    {
        self.set_cohort_header(header.into());
        self
    }

    /// Sets the optional upstream request header name carrying the numeric bucket (`0..9999`).
    ///
    /// # Arguments
    ///
    /// - `H` - HTTP header name.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_bucket_header<H>(mut self, header: H) -> Self
    where
        H: Into<String>,
    {
        self.set_bucket_header(header.into());
        self
    }

    /// Enables or disables injecting the numeric bucket header onto requests.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to inject `bucket_header`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_emit_bucket_header(mut self, emit: bool) -> Self {
        self.set_emit_bucket_header(emit);
        self
    }

    /// Sets the incoming request header name checked for explicit cohort overrides.
    ///
    /// # Arguments
    ///
    /// - `H` - HTTP header name.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_override_header<H>(mut self, header: H) -> Self
    where
        H: Into<String>,
    {
        self.set_override_header(header.into());
        self
    }

    /// Enables or disables honoring explicit cohort override headers.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to honor `override_header`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_allow_override_header(mut self, allow: bool) -> Self {
        self.set_allow_override_header(allow);
        self
    }

    /// Sets the cookie name read for sticky cohort routing.
    ///
    /// # Arguments
    ///
    /// - `C` - Cookie name token.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_cohort_cookie_name<C>(mut self, name: C) -> Self
    where
        C: Into<String>,
    {
        self.set_cohort_cookie_name(name.into());
        self
    }

    /// Enables or disables honoring incoming sticky canary cookies.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to honor `cohort_cookie_name`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_honor_cohort_cookie(mut self, honor: bool) -> Self {
        self.set_honor_cohort_cookie(honor);
        self
    }

    /// Sets the sticky response `Set-Cookie` configuration.
    ///
    /// # Arguments
    ///
    /// - `CanaryStickyCookieConfig` - Sticky cookie settings.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_sticky_cookie(mut self, sticky: CanaryStickyCookieConfig) -> Self {
        self.set_sticky_cookie(sticky);
        self
    }

    /// Enables or disables emitting the diagnostic trace header on responses.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to emit `trace_header`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_emit_trace_header(mut self, emit: bool) -> Self {
        self.set_emit_trace_header(emit);
        self
    }

    /// Sets the diagnostic response trace header name.
    ///
    /// # Arguments
    ///
    /// - `H` - HTTP header name.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_trace_header<H>(mut self, header: H) -> Self
    where
        H: Into<String>,
    {
        self.set_trace_header(header.into());
        self
    }

    /// Enables or disables merging decision inputs into the response `Vary` header.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to merge `Vary`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_merge_vary_headers(mut self, merge: bool) -> Self {
        self.set_merge_vary_headers(merge);
        self
    }

    /// Configures path allowlist rules (trailing `'*'` denotes segment-bounded prefix match).
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator of exact or prefix (`"/api/*"`) path rules.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_include_paths<I, S>(mut self, paths: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.set_include_paths(paths.into_iter().map(Into::into).collect());
        self
    }

    /// Configures path blocklist rules (trailing `'*'` denotes segment-bounded prefix match).
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator of exact or prefix (`"/healthz"`, `"/static/*"`) path rules.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_exclude_paths<I, S>(mut self, paths: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.set_exclude_paths(paths.into_iter().map(Into::into).collect());
        self
    }

    /// Enables or disables dry-run `monitor_only` evaluation mode.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to evaluate without mutating upstream routing headers or sticky cookies.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_monitor_only(mut self, monitor_only: bool) -> Self {
        self.set_monitor_only(monitor_only);
        self
    }
}

/// Inherent 32-stripe telemetry helpers for [`CanaryHeaderStats`].
impl CanaryHeaderStats {
    /// Creates a zero-initialized 32-stripe cache-line-aligned telemetry table.
    ///
    /// # Returns
    ///
    /// - `Self` - Initialized telemetry table.
    pub(crate) fn new() -> Self {
        Self {
            stripes: Box::new(from_fn(|_: usize| CanaryStatsStripe::default())),
        }
    }

    /// Borrows this thread's cache-line-isolated telemetry stripe.
    ///
    /// # Returns
    ///
    /// - `&CanaryStatsStripe` - Thread-local atomic counter stripe.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn stripe(&self) -> &CanaryStatsStripe {
        let Self { stripes } = self;
        &stripes[current_canary_stripe()]
    }

    /// Aggregates all 32 cache-line-aligned stripes into a [`CanaryHeaderStatsSnapshot`].
    ///
    /// # Returns
    ///
    /// - `CanaryHeaderStatsSnapshot` - Cumulative snapshot across all threads.
    pub(crate) fn snapshot(&self) -> CanaryHeaderStatsSnapshot {
        let Self { stripes } = self;
        let mut snap: CanaryHeaderStatsSnapshot = CanaryHeaderStatsSnapshot::default();
        for s in stripes.iter() {
            snap.total_requests += s.total_requests.load(Ordering::Relaxed);
            snap.bypassed += s.bypassed.load(Ordering::Relaxed);
            snap.override_hits += s.override_hits.load(Ordering::Relaxed);
            snap.cookie_hits += s.cookie_hits.load(Ordering::Relaxed);
            snap.hash_assigned += s.hash_assigned.load(Ordering::Relaxed);
            snap.fallback_assigned += s.fallback_assigned.load(Ordering::Relaxed);
            snap.monitor_only_hits += s.monitor_only_hits.load(Ordering::Relaxed);
            snap.invalid_overrides += s.invalid_overrides.load(Ordering::Relaxed);
            snap.sticky_cookies_set += s.sticky_cookies_set.load(Ordering::Relaxed);
            snap.vary_headers_merged += s.vary_headers_merged.load(Ordering::Relaxed);
        }
        snap
    }
}

/// Inherent compilation and 256-bit prefiltered matching for [`CompiledPathScope`].
impl CompiledPathScope {
    /// Compiles raw exact and trailing-`*` prefix path rules into 256-bit prefiltered lookup tables.
    ///
    /// # Arguments
    ///
    /// - `&[String]` - Configured raw path rules.
    ///
    /// # Returns
    ///
    /// - `Self` - Compiled path matcher.
    pub(crate) fn compile(rules: &[String]) -> Self {
        let mut exact_list: Vec<String> = Vec::new();
        let mut prefix_list: Vec<String> = Vec::new();
        for raw in rules {
            if let Some((norm, is_prefix)) = parse_path_rule(raw) {
                if is_prefix {
                    prefix_list.push(norm);
                } else {
                    exact_list.push(norm);
                }
            }
        }
        exact_list.sort_unstable();
        exact_list.dedup();
        prefix_list.sort_unstable();
        prefix_list.dedup();
        prefix_list.sort_by_key(|a: &String| Reverse(a.len()));
        let (exact_mask, exact_min_len, exact_max_len, has_root_exact): CompiledPathMask =
            build_path_mix_mask(&exact_list);
        let (prefix_mask, prefix_min_len, _, has_root_prefix): CompiledPathMask =
            build_path_mix_mask(&prefix_list);
        let non_root_prefixes: Box<[Box<str>]> = prefix_list
            .into_iter()
            .filter(|p: &String| p.len() > 1)
            .map(String::into_boxed_str)
            .collect::<Vec<Box<str>>>()
            .into_boxed_slice();
        let has_rules: bool =
            !exact_list.is_empty() || !non_root_prefixes.is_empty() || has_root_prefix;
        let (exact_small, exact_set): (Box<[Box<str>]>, Option<HashSetXxHash3_64<String>>) =
            if exact_list.len() > EXACT_PATH_LINEAR_LIMIT {
                let mut set: HashSetXxHash3_64<String> =
                    HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
                for item in exact_list {
                    let _: bool = set.insert(item);
                }
                (Box::new([]), Some(set))
            } else {
                let boxed: Box<[Box<str>]> = exact_list
                    .into_iter()
                    .map(String::into_boxed_str)
                    .collect::<Vec<Box<str>>>()
                    .into_boxed_slice();
                (boxed, None)
            };
        Self {
            has_rules,
            exact_small,
            exact_set,
            exact_mask,
            exact_min_len,
            exact_max_len,
            has_root_exact,
            prefixes: non_root_prefixes,
            prefix_mask,
            prefix_min_len,
            has_root_prefix,
        }
    }

    /// Reports whether `path` matches any compiled exact or segment-bounded prefix rule.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when matched.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn matches(&self, path: &str) -> bool {
        let Self {
            has_rules,
            exact_small,
            exact_set,
            exact_mask,
            exact_min_len,
            exact_max_len,
            has_root_exact,
            prefixes,
            prefix_mask,
            prefix_min_len,
            has_root_prefix,
        } = self;
        if !*has_rules {
            return false;
        }
        if *has_root_prefix {
            return true;
        }
        let pb: &[u8] = path.as_bytes();
        let plen: usize = pb.len();
        if *has_root_exact && plen == 1 && pb[0] == BYTE_SLASH {
            return true;
        }
        if plen >= *exact_min_len
            && plen <= *exact_max_len
            && path_mix_may_match(pb, exact_mask, *exact_min_len)
        {
            if let Some(set) = exact_set {
                if set.contains(path) {
                    return true;
                }
            } else {
                for exact in exact_small.iter() {
                    if exact.len() == plen && exact.as_bytes() == pb {
                        return true;
                    }
                }
            }
        }
        if !prefixes.is_empty() && path_mix_may_match(pb, prefix_mask, *prefix_min_len) {
            for pfx in prefixes.iter() {
                if path_matches_non_root_prefix(pb, pfx.as_bytes()) {
                    return true;
                }
            }
        }
        false
    }
}

/// Inherent compilation and request/response execution engine for [`CompiledCanaryHeader`].
impl CompiledCanaryHeader {
    /// Validates and compiles a [`CanaryHeaderConfig`] into a zero-allocation runtime engine.
    ///
    /// # Arguments
    ///
    /// - `CanaryHeaderConfig` - Source canary configuration.
    ///
    /// # Returns
    ///
    /// - `Result<Self, CanaryHeaderError>` - Compiled engine or validation error.
    pub(crate) fn compile(config: CanaryHeaderConfig) -> Result<Self, CanaryHeaderError> {
        if config.get_cohorts().is_empty() {
            return Err(CanaryHeaderError::NoCohortsConfigured);
        }
        let salt_trimmed: &str = config.get_hash_salt().trim();
        if salt_trimmed.is_empty() {
            return Err(CanaryHeaderError::EmptySalt);
        }
        let key_header_lower: String = config.get_key_header().trim().to_ascii_lowercase();
        let cohort_header_lower: String = config.get_cohort_header().trim().to_ascii_lowercase();
        let bucket_header_lower: String = config.get_bucket_header().trim().to_ascii_lowercase();
        let override_header_lower: String =
            config.get_override_header().trim().to_ascii_lowercase();
        let trace_header_lower: String = config.get_trace_header().trim().to_ascii_lowercase();
        let headers_to_check: [&str; 5] = [
            key_header_lower.as_str(),
            cohort_header_lower.as_str(),
            bucket_header_lower.as_str(),
            override_header_lower.as_str(),
            trace_header_lower.as_str(),
        ];
        for h in headers_to_check {
            if !is_valid_http_token(h) {
                return Err(CanaryHeaderError::InvalidHeaderName(h.to_owned()));
            }
        }
        let key_cookie_name: &str = config.get_key_cookie().trim();
        let cohort_cookie_name: &str = config.get_cohort_cookie_name().trim();
        let sticky: &CanaryStickyCookieConfig = config.get_sticky_cookie();
        let sticky_cookie_name: &str = sticky.get_cookie_name().trim();
        let cookies_to_check: [&str; 3] = [key_cookie_name, cohort_cookie_name, sticky_cookie_name];
        for c in cookies_to_check {
            if !is_valid_http_token(c) {
                return Err(CanaryHeaderError::InvalidCookieName(c.to_owned()));
            }
        }
        if sticky.get_enabled() && !is_valid_cookie_path(sticky.get_path().as_str()) {
            return Err(CanaryHeaderError::InvalidCookiePath(
                sticky.get_path().clone(),
            ));
        }
        let fallback_trimmed: &str = config.get_fallback_cohort().trim();
        if fallback_trimmed.is_empty() {
            return Err(CanaryHeaderError::EmptyCohortName);
        }
        if !is_valid_cohort_token_bytes(fallback_trimmed.as_bytes()) {
            return Err(CanaryHeaderError::InvalidCohortToken(
                fallback_trimmed.to_owned(),
            ));
        }
        let mut cumulative_bps: u32 = 0;
        let mut weighted_vec: Vec<CompiledCohort> = Vec::with_capacity(config.get_cohorts().len());
        let mut all_vec: Vec<CompiledCohort> = Vec::with_capacity(config.get_cohorts().len() + 1);
        let mut fallback_idx_opt: Option<usize> = None;
        for cohort in config.get_cohorts() {
            let name: &str = cohort.get_name().trim();
            if name.is_empty() {
                return Err(CanaryHeaderError::EmptyCohortName);
            }
            if !is_valid_cohort_token_bytes(name.as_bytes()) {
                return Err(CanaryHeaderError::InvalidCohortToken(name.to_owned()));
            }
            if all_vec
                .iter()
                .any(|existing: &CompiledCohort| existing.name.as_ref() == name)
            {
                return Err(CanaryHeaderError::DuplicateCohort(name.to_owned()));
            }
            cumulative_bps += u32::from(cohort.get_weight_bps());
            if cumulative_bps > u32::from(CANARY_BASIS_POINTS_MAX) {
                return Err(CanaryHeaderError::WeightSumOverflow(cumulative_bps));
            }
            let compiled: CompiledCohort = CompiledCohort {
                name: Box::from(name),
                upper_bps: cumulative_bps as u16,
                all_idx: all_vec.len(),
                sticky_cookie_header: build_sticky_cookie_header(sticky, name),
            };
            if name == fallback_trimmed {
                fallback_idx_opt = Some(all_vec.len());
            }
            if cohort.get_weight_bps() > 0 {
                weighted_vec.push(compiled.clone());
            }
            all_vec.push(compiled);
        }
        let fallback_idx: usize = match fallback_idx_opt {
            Some(idx) => idx,
            None => {
                let idx: usize = all_vec.len();
                all_vec.push(CompiledCohort {
                    name: Box::from(fallback_trimmed),
                    upper_bps: CANARY_BASIS_POINTS_MAX,
                    all_idx: idx,
                    sticky_cookie_header: build_sticky_cookie_header(sticky, fallback_trimmed),
                });
                idx
            }
        };
        let mut vary_list: Vec<String> = Vec::new();
        if config.get_allow_override_header() {
            vary_list.push(override_header_lower.clone());
        }
        let uses_cookie_input: bool = config.get_honor_cohort_cookie()
            || config.get_hash_key_source() == CanaryHashKeySource::Cookie;
        if uses_cookie_input {
            vary_list.push(COOKIE.to_owned());
        }
        let uses_key_header: bool = config.get_hash_key_source() == CanaryHashKeySource::Header
            || config.get_hash_key_source() == CanaryHashKeySource::HeaderOrIp;
        if uses_key_header
            && !vary_list
                .iter()
                .any(|v: &String| v.as_str() == key_header_lower.as_str())
        {
            vary_list.push(key_header_lower.clone());
        }
        let vary_joined: Box<str> = vary_list.join(", ").into_boxed_str();
        let vary_tokens: Box<[Box<str>]> = vary_list
            .into_iter()
            .map(String::into_boxed_str)
            .collect::<Vec<Box<str>>>()
            .into_boxed_slice();
        let include_scope: CompiledPathScope =
            CompiledPathScope::compile(config.get_include_paths());
        let exclude_scope: CompiledPathScope =
            CompiledPathScope::compile(config.get_exclude_paths());
        let salt_bytes: &[u8] = salt_trimmed.as_bytes();
        let mut hash_prefix_vec: Vec<u8> = Vec::with_capacity(salt_bytes.len() + 1);
        hash_prefix_vec.extend_from_slice(salt_bytes);
        hash_prefix_vec.push(HASH_DOMAIN_SEP);
        Ok(Self {
            weighted_cohorts: weighted_vec.into_boxed_slice(),
            all_cohorts: all_vec.into_boxed_slice(),
            fallback_idx,
            hash_prefix: hash_prefix_vec.into_boxed_slice(),
            hash_key_source: config.get_hash_key_source(),
            key_header_lower: key_header_lower.into_boxed_str(),
            key_cookie_name: Box::from(key_cookie_name),
            cohort_header_lower: cohort_header_lower.into_boxed_str(),
            bucket_header_lower: bucket_header_lower.into_boxed_str(),
            emit_bucket_header: config.get_emit_bucket_header(),
            override_header_lower: override_header_lower.into_boxed_str(),
            allow_override_header: config.get_allow_override_header(),
            cohort_cookie_name: Box::from(cohort_cookie_name),
            honor_cohort_cookie: config.get_honor_cohort_cookie(),
            emit_sticky_cookie: sticky.get_enabled(),
            emit_trace_header: config.get_emit_trace_header(),
            trace_header_lower: trace_header_lower.into_boxed_str(),
            merge_vary_headers: config.get_merge_vary_headers(),
            vary_tokens,
            vary_joined,
            include_scope,
            exclude_scope,
            monitor_only: config.get_monitor_only(),
            stats: CanaryHeaderStats::new(),
        })
    }

    /// Resolves a candidate cohort name against `all_cohorts` returning its dense index.
    ///
    /// # Arguments
    ///
    /// - `&str` - Candidate cohort token.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Dense index in `all_cohorts` when valid and recognized.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    fn lookup_cohort_idx(&self, raw: &str) -> Option<usize> {
        let Self { all_cohorts, .. } = self;
        let trimmed: &[u8] = trim_ows(raw.as_bytes());
        if !is_valid_cohort_token_bytes(trimmed) {
            return None;
        }
        let mut idx: usize = 0;
        while idx < all_cohorts.len() {
            if all_cohorts[idx].name.as_bytes() == trimmed {
                return Some(idx);
            }
            idx += 1;
        }
        None
    }

    /// Maps a basis-point `bucket_bps` onto a weighted cohort index inside `all_cohorts`.
    ///
    /// # Arguments
    ///
    /// - `u16` - Deterministic bucket in `0..10_000`.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Matched cohort index in `all_cohorts`, or `None` when falling through to fallback.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    fn cohort_for_bucket(&self, bucket_bps: u16) -> Option<usize> {
        let Self {
            weighted_cohorts, ..
        } = self;
        let mut i: usize = 0;
        while i < weighted_cohorts.len() {
            if bucket_bps < weighted_cohorts[i].upper_bps {
                return Some(weighted_cohorts[i].all_idx);
            }
            i += 1;
        }
        None
    }

    /// Evaluates path scoping, override headers, sticky cookies, and consistent-hash bucketing on `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    /// - `Option<IpAddr>` - Optional direct peer IP address from the transport stream.
    #[inline]
    pub(crate) fn evaluate_request(&self, ctx: &mut Context, peer_ip: Option<IpAddr>) {
        let Self {
            all_cohorts,
            fallback_idx,
            hash_prefix,
            hash_key_source,
            key_header_lower,
            key_cookie_name,
            cohort_header_lower,
            bucket_header_lower,
            emit_bucket_header,
            override_header_lower,
            allow_override_header,
            cohort_cookie_name,
            honor_cohort_cookie,
            emit_sticky_cookie,
            include_scope,
            exclude_scope,
            monitor_only,
            stats,
            ..
        } = self;
        let stripe: &CanaryStatsStripe = stats.stripe();
        stripe.total_requests.fetch_add(1, Ordering::Relaxed);
        let path: &str = ctx.get_request().get_path().as_str();
        let excluded: bool = (include_scope.has_rules && !include_scope.matches(path))
            || exclude_scope.matches(path);
        if excluded {
            stripe.bypassed.fetch_add(1, Ordering::Relaxed);
            store_context_canary_slots(
                ctx,
                "",
                0,
                CanarySource::Bypassed,
                false,
                false,
                CanaryResponseState::default(),
            );
            return;
        }
        let mut chosen_idx: usize = *fallback_idx;
        let mut bucket_bps: u16 = 0;
        let mut source: CanarySource = CanarySource::DefaultFallback;
        let mut overridden: bool = false;
        let mut from_cookie: bool = false;
        {
            let req: &Request = ctx.get_request();
            let headers: &RequestHeaders = req.get_headers();
            let need_cookie: bool =
                *honor_cohort_cookie || *hash_key_source == CanaryHashKeySource::Cookie;
            let key_hdr_opt: Option<&str> = match *hash_key_source {
                CanaryHashKeySource::Header | CanaryHashKeySource::HeaderOrIp => {
                    Some(key_header_lower.as_ref())
                }
                _ => None,
            };
            let ov_hdr_opt: Option<&str> = if *allow_override_header {
                Some(override_header_lower.as_ref())
            } else {
                None
            };
            let (raw_override_opt, cookie_vals_opt, raw_key_opt): (
                Option<&str>,
                Option<&VecDeque<String>>,
                Option<&str>,
            ) = scan_canary_request_headers(headers, ov_hdr_opt, need_cookie, key_hdr_opt);
            if let Some(raw_override) = raw_override_opt {
                if let Some(idx) = self.lookup_cohort_idx(raw_override) {
                    chosen_idx = idx;
                    source = CanarySource::OverrideHeader;
                    overridden = true;
                } else {
                    stripe.invalid_overrides.fetch_add(1, Ordering::Relaxed);
                }
            }
            if !overridden
                && *honor_cohort_cookie
                && let Some(cookie_vals) = cookie_vals_opt
                && let Some(raw_cookie) = extract_cookie_from_vals(cookie_vals, cohort_cookie_name)
                && let Some(idx) = self.lookup_cohort_idx(raw_cookie)
            {
                chosen_idx = idx;
                source = CanarySource::Cookie;
                from_cookie = true;
            }
            if !overridden && !from_cookie {
                let mut ip_buf: IpStackBuf = [MaybeUninit::uninit(); IP_STACK_BUF_LEN];
                let key_bytes_opt: Option<&[u8]> = match *hash_key_source {
                    CanaryHashKeySource::Header => raw_key_opt
                        .map(|v: &str| trim_ows(v.as_bytes()))
                        .filter(|b: &&[u8]| !b.is_empty()),
                    CanaryHashKeySource::Cookie => cookie_vals_opt
                        .and_then(|vals: &VecDeque<String>| {
                            extract_cookie_from_vals(vals, key_cookie_name)
                        })
                        .map(|v: &str| trim_ows(v.as_bytes()))
                        .filter(|b: &&[u8]| !b.is_empty()),
                    CanaryHashKeySource::RemoteIp => {
                        peer_ip.map(|ip: IpAddr| format_ip_stack(ip, &mut ip_buf))
                    }
                    CanaryHashKeySource::Path => {
                        let pb: &[u8] = req.get_path().as_bytes();
                        if pb.is_empty() { None } else { Some(pb) }
                    }
                    CanaryHashKeySource::HeaderOrIp => {
                        if let Some(val) = raw_key_opt
                            .map(|v: &str| trim_ows(v.as_bytes()))
                            .filter(|b: &&[u8]| !b.is_empty())
                        {
                            Some(val)
                        } else {
                            peer_ip.map(|ip: IpAddr| format_ip_stack(ip, &mut ip_buf))
                        }
                    }
                };
                if let Some(key_bytes) = key_bytes_opt {
                    bucket_bps = compute_bucket_bps_prefixed(hash_prefix, key_bytes);
                    if let Some(idx) = self.cohort_for_bucket(bucket_bps) {
                        chosen_idx = idx;
                        source = CanarySource::ConsistentHash;
                    }
                }
            }
        }
        let final_source: CanarySource = if *monitor_only {
            stripe.monitor_only_hits.fetch_add(1, Ordering::Relaxed);
            CanarySource::MonitorOnly
        } else {
            match source {
                CanarySource::OverrideHeader => {
                    stripe.override_hits.fetch_add(1, Ordering::Relaxed);
                }
                CanarySource::Cookie => {
                    stripe.cookie_hits.fetch_add(1, Ordering::Relaxed);
                }
                CanarySource::ConsistentHash => {
                    stripe.hash_assigned.fetch_add(1, Ordering::Relaxed);
                }
                _ => {
                    stripe.fallback_assigned.fetch_add(1, Ordering::Relaxed);
                }
            }
            source
        };
        let cohort_name: &str = all_cohorts[chosen_idx].name.as_ref();
        let applied: bool = !*monitor_only;
        if applied {
            let req_mut: &mut Request = ctx.get_mut_request();
            if *emit_bucket_header {
                let mut bbuf: BucketStackBuf = [MaybeUninit::uninit(); BUCKET_STACK_BUF_LEN];
                let bstr: &str = format_bucket_bps_stack(bucket_bps, &mut bbuf);
                upsert_two_request_headers_fast(
                    req_mut,
                    cohort_header_lower,
                    cohort_name,
                    bucket_header_lower,
                    bstr,
                );
            } else {
                upsert_request_header_fast(req_mut, cohort_header_lower, cohort_name);
            }
        }
        let resp_state: CanaryResponseState = CanaryResponseState {
            active: true,
            cohort_idx: chosen_idx,
            bucket_bps,
            source: final_source,
            emit_sticky_cookie: applied && *emit_sticky_cookie && !from_cookie,
        };
        store_context_canary_slots(
            ctx,
            cohort_name,
            bucket_bps,
            final_source,
            overridden,
            applied,
            resp_state,
        );
    }

    /// Applies response-side `Vary` merging, sticky `Set-Cookie`, and optional `X-Canary-Trace` header on `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request/response context.
    #[inline]
    pub(crate) fn apply_response(&self, ctx: &mut Context) {
        let Some(state) = take_response_state_in_place(ctx) else {
            return;
        };
        let Self {
            all_cohorts,
            emit_trace_header,
            trace_header_lower,
            merge_vary_headers,
            vary_tokens,
            vary_joined,
            stats,
            ..
        } = self;
        let stripe: &CanaryStatsStripe = stats.stripe();
        let resp: &mut Response = ctx.get_mut_response();
        if resp.get_headers().is_empty() {
            let mut tbuf: TraceStackBuf = [MaybeUninit::uninit(); TRACE_STACK_BUF_LEN];
            let mut batch: [(&str, &str); 3] = [("", ""); 3];
            let mut batch_len: usize = 0;
            if *merge_vary_headers && !vary_tokens.is_empty() {
                batch[batch_len] = (VARY, vary_joined.as_ref());
                batch_len += 1;
                stripe.vary_headers_merged.fetch_add(1, Ordering::Relaxed);
            }
            if state.emit_sticky_cookie {
                let cookie_val: &str = all_cohorts[state.cohort_idx].sticky_cookie_header.as_ref();
                batch[batch_len] = (SET_COOKIE, cookie_val);
                batch_len += 1;
                stripe.sticky_cookies_set.fetch_add(1, Ordering::Relaxed);
            }
            if *emit_trace_header {
                let cohort_name: &str = all_cohorts[state.cohort_idx].name.as_ref();
                let trace_val: &str = format_trace_header_stack(
                    cohort_name,
                    state.bucket_bps,
                    state.source,
                    &mut tbuf,
                );
                batch[batch_len] = (trace_header_lower.as_ref(), trace_val);
                batch_len += 1;
            }
            if batch_len > 0 {
                resp.set_headers_batch(&batch[..batch_len]);
            }
            return;
        }
        if resp.get_headers().capacity() <= SMALL_MAP_CAP_LIMIT {
            let cookie_opt: Option<&str> = if state.emit_sticky_cookie {
                Some(all_cohorts[state.cohort_idx].sticky_cookie_header.as_ref())
            } else {
                None
            };
            let mut tbuf: TraceStackBuf = [MaybeUninit::uninit(); TRACE_STACK_BUF_LEN];
            let trace_opt: Option<(&str, &str)> = if *emit_trace_header {
                let cohort_name: &str = all_cohorts[state.cohort_idx].name.as_ref();
                let trace_val: &str = format_trace_header_stack(
                    cohort_name,
                    state.bucket_bps,
                    state.source,
                    &mut tbuf,
                );
                Some((trace_header_lower.as_ref(), trace_val))
            } else {
                None
            };
            if apply_response_headers_small(
                resp,
                *merge_vary_headers,
                vary_tokens,
                vary_joined,
                cookie_opt,
                trace_opt,
            ) {
                stripe.vary_headers_merged.fetch_add(1, Ordering::Relaxed);
            }
            if state.emit_sticky_cookie {
                stripe.sticky_cookies_set.fetch_add(1, Ordering::Relaxed);
            }
            return;
        }
        if *merge_vary_headers && merge_vary_header_fast(resp, vary_tokens, vary_joined) {
            stripe.vary_headers_merged.fetch_add(1, Ordering::Relaxed);
        }
        if state.emit_sticky_cookie {
            let cookie_val: &str = all_cohorts[state.cohort_idx].sticky_cookie_header.as_ref();
            append_set_cookie_fast(resp, cookie_val);
            stripe.sticky_cookies_set.fetch_add(1, Ordering::Relaxed);
        }
        if *emit_trace_header {
            let cohort_name: &str = all_cohorts[state.cohort_idx].name.as_ref();
            let mut tbuf: TraceStackBuf = [MaybeUninit::uninit(); TRACE_STACK_BUF_LEN];
            let trace_val: &str =
                format_trace_header_stack(cohort_name, state.bucket_bps, state.source, &mut tbuf);
            upsert_response_header_fast(resp, trace_header_lower, trace_val);
        }
    }
}

/// Inherent public API of [`CanaryHeaderPlugin`].
impl CanaryHeaderPlugin {
    /// Compiles a [`CanaryHeaderConfig`] into a standalone zero-allocation [`CanaryHeaderPlugin`].
    ///
    /// # Arguments
    ///
    /// - `CanaryHeaderConfig` - Source canary configuration.
    ///
    /// # Returns
    ///
    /// - `Result<Self, CanaryHeaderError>` - Compiled plugin or validation error.
    pub fn compile(config: CanaryHeaderConfig) -> Result<Self, CanaryHeaderError> {
        let compiled: CompiledCanaryHeader = CompiledCanaryHeader::compile(config)?;
        Ok(Self {
            inner: Arc::new(compiled),
        })
    }

    /// Compiles `config` and initializes the process-wide [`CanaryHeaderPlugin`] singleton once.
    ///
    /// # Arguments
    ///
    /// - `CanaryHeaderConfig` - Source canary configuration.
    ///
    /// # Returns
    ///
    /// - `Result<&'static Self, CanaryHeaderError>` - Global plugin reference or validation error.
    pub fn init(config: CanaryHeaderConfig) -> Result<&'static Self, CanaryHeaderError> {
        let compiled: Self = Self::compile(config)?;
        Ok(CANARY_HEADER_PLUGIN.get_or_init(|| compiled))
    }

    /// Returns the initialized process-wide [`CanaryHeaderPlugin`], if configured.
    ///
    /// # Returns
    ///
    /// - `Option<&'static Self>` - Global plugin reference, or `None`.
    #[inline(always)]
    pub fn get() -> Option<&'static Self> {
        CANARY_HEADER_PLUGIN.get()
    }

    /// Evaluates canary cohort selection and upstream header injection against `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    /// - `Option<IpAddr>` - Optional direct peer IP address from the transport stream.
    #[inline]
    pub fn evaluate_request(&self, ctx: &mut Context, peer_ip: Option<IpAddr>) {
        let Self { inner } = self;
        inner.evaluate_request(ctx, peer_ip);
    }

    /// Applies response-side `Vary` merging, sticky `Set-Cookie` emission, and `X-Canary-Trace` on `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request/response context.
    #[inline]
    pub fn apply_response(&self, ctx: &mut Context) {
        let Self { inner } = self;
        inner.apply_response(ctx);
    }

    /// Reads the [`CanaryHeaderSummary`] recorded on `ctx`, if evaluated.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<CanaryHeaderSummary>` - Recorded routing summary, or `None`.
    #[inline]
    pub fn summary(ctx: &Context) -> Option<CanaryHeaderSummary> {
        find_attr_ref(ctx.get_attributes(), ATTR_CANARY_SUMMARY_MAP_KEY)
            .and_then(|slot: &ArcAnySendSync| slot.downcast_ref::<CanaryHeaderSummary>().cloned())
    }

    /// Captures a point-in-time snapshot of all 32 lock-free telemetry stripes.
    ///
    /// # Returns
    ///
    /// - `CanaryHeaderStatsSnapshot` - Cumulative routing statistics.
    #[inline]
    pub fn stats(&self) -> CanaryHeaderStatsSnapshot {
        let Self { inner } = self;
        inner.stats.snapshot()
    }
}

/// Implements [`ServerHook`] for [`CanaryHeaderRequestHook`] (`#[request_middleware(-159)]`).
impl ServerHook for CanaryHeaderRequestHook {
    /// Constructs a per-request [`CanaryHeaderRequestHook`].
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

    /// Synchronously evaluates canary cohort routing and injects upstream headers with zero future allocation.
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
        if let Some(plugin) = CanaryHeaderPlugin::get() {
            let peer_ip: Option<IpAddr> = stream
                .get_peer_addr()
                .ok()
                .map(|addr: SocketAddr| addr.ip());
            plugin.evaluate_request(ctx, peer_ip);
        }
        Some(Status::Continue)
    }

    /// Async fallback delegating to [`Self::try_handle_sync`].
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
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        Self::try_handle_sync(stream, ctx).unwrap_or(Status::Continue)
    }
}

/// Implements [`ServerHook`] for [`CanaryHeaderResponseHook`] (`#[response_middleware(-7)]`).
impl ServerHook for CanaryHeaderResponseHook {
    /// Constructs a per-response [`CanaryHeaderResponseHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request/response context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    #[inline(always)]
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Synchronously merges `Vary`, emits sticky `Set-Cookie`, and stamps optional `X-Canary-Trace` with zero future allocation.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request/response context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        if let Some(plugin) = CanaryHeaderPlugin::get() {
            plugin.apply_response(ctx);
        }
        Some(Status::Continue)
    }

    /// Async fallback delegating to [`Self::try_handle_sync`].
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request/response context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always `Status::Continue`.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        Self::try_handle_sync(stream, ctx).unwrap_or(Status::Continue)
    }
}
