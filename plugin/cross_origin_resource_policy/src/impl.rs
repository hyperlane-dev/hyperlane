use super::*;

/// Inherent wire formatting helpers for [`CorpDirective`].
impl CorpDirective {
    /// Returns the canonical lowercase HTTP header directive token.
    ///
    /// # Returns
    ///
    /// - `&'static str` - `"same-origin"`, `"same-site"`, or `"cross-origin"`.
    #[inline(always)]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SameOrigin => CORP_SAME_ORIGIN,
            Self::SameSite => CORP_SAME_SITE,
            Self::CrossOrigin => CORP_CROSS_ORIGIN,
        }
    }

    /// Maps this directive to its dense frozen-wire array index (`0..3`).
    ///
    /// # Returns
    ///
    /// - `usize` - `0` for `SameOrigin`, `1` for `SameSite`, `2` for `CrossOrigin`.
    #[inline(always)]
    pub(crate) const fn wire_index(self) -> usize {
        match self {
            Self::SameOrigin => 0,
            Self::SameSite => 1,
            Self::CrossOrigin => 2,
        }
    }
}

/// Implements [`Display`] for [`CorpDirective`].
impl Display for CorpDirective {
    /// Formats this [`CorpDirective`] as its canonical HTTP header token.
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

/// Implements [`Display`] for [`CorpError`].
impl Display for CorpError {
    /// Formats a human-readable description of this configuration or initialization error.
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
            Self::InvalidPath(p) => write!(f, "{ERR_INVALID_PATH_PREFIX}{p}"),
            Self::InvalidOrigin(o) => write!(f, "{ERR_INVALID_ORIGIN_PREFIX}{o}"),
            Self::InvalidSite(s) => write!(f, "{ERR_INVALID_SITE_PREFIX}{s}"),
            Self::InvalidToken(t) => write!(f, "{ERR_INVALID_TOKEN_PREFIX}{t}"),
            Self::InvalidRejectConfig => f.write_str(ERR_INVALID_REJECT_CONFIG),
            Self::AlreadyInitialized => f.write_str(ERR_ALREADY_INITIALIZED),
        }
    }
}

/// Implements [`Error`] for [`CorpError`].
impl Error for CorpError {}

/// Constructors for [`CorpPathRule`].
impl CorpPathRule {
    /// Creates an exact normalized path override rule.
    ///
    /// # Arguments
    ///
    /// - `S` - Exact path starting with `'/'`.
    /// - `CorpDirective` - Override directive for matching requests.
    ///
    /// # Returns
    ///
    /// - `Self` - Exact path rule.
    #[must_use]
    pub fn exact<S>(path: S, directive: CorpDirective) -> Self
    where
        S: Into<String>,
    {
        Self {
            match_kind: CorpPathMatchKind::Exact,
            path: path.into(),
            directive,
        }
    }

    /// Creates a segment-bounded prefix path override rule.
    ///
    /// # Arguments
    ///
    /// - `S` - Segment-bounded prefix starting with `'/'`.
    /// - `CorpDirective` - Override directive for matching requests.
    ///
    /// # Returns
    ///
    /// - `Self` - Prefix path rule.
    #[must_use]
    pub fn prefix<S>(prefix: S, directive: CorpDirective) -> Self
    where
        S: Into<String>,
    {
        Self {
            match_kind: CorpPathMatchKind::Prefix,
            path: prefix.into(),
            directive,
        }
    }
}

/// Implements [`Default`] for [`CorpConfig`] matching [`CorpPreset::StrictSameOrigin`].
impl Default for CorpConfig {
    /// Constructs a strict `same-origin` CORP configuration with `Vary: Origin, Sec-Fetch-Site`.
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration instance.
    fn default() -> Self {
        Self::strict_same_origin()
    }
}

/// Enterprise presets and fluent builders for [`CorpConfig`].
impl CorpConfig {
    /// Constructs a [`CorpConfig`] from one of the 5 built-in [`CorpPreset`] profiles.
    ///
    /// # Arguments
    ///
    /// - `CorpPreset` - Target enterprise preset.
    ///
    /// # Returns
    ///
    /// - `Self` - Preset-configured [`CorpConfig`].
    #[must_use]
    pub fn from_preset(preset: CorpPreset) -> Self {
        match preset {
            CorpPreset::StrictSameOrigin => Self::strict_same_origin(),
            CorpPreset::SameSiteAssets => Self::same_site_assets(),
            CorpPreset::PublicCdnCrossOrigin => Self::public_cdn_cross_origin(),
            CorpPreset::ApiIsolated => Self::api_isolated(),
            CorpPreset::MonitorAudit => Self::monitor_audit(),
        }
    }

    /// Preset 1: Strict `same-origin` enforcement across all routes with `Vary` management and malformed-header rejection.
    ///
    /// # Returns
    ///
    /// - `Self` - Strict same-origin configuration.
    #[must_use]
    pub fn strict_same_origin() -> Self {
        Self {
            enabled: true,
            default_policy: CorpDirective::SameOrigin,
            monitor_only: false,
            reject_malformed_headers: true,
            enforce_no_cors_only: false,
            manage_vary: true,
            skip_if_present: true,
            blocked_fetch_modes: Vec::new(),
            blocked_fetch_dests: Vec::new(),
            path_rules: Vec::new(),
            excluded_paths: Vec::new(),
            excluded_prefixes: Vec::new(),
            trusted_origins: Vec::new(),
            trusted_sites: Vec::new(),
            forbidden_body: DEFAULT_FORBIDDEN_BODY.to_owned(),
            malformed_body: DEFAULT_MALFORMED_BODY.to_owned(),
            reject_content_type: DEFAULT_REJECT_CONTENT_TYPE.to_owned(),
        }
    }

    /// Preset 2: `same-site` default policy with `/assets` scoped to `same-site` and `/public` open as `cross-origin`.
    ///
    /// # Returns
    ///
    /// - `Self` - Same-site asset sharing configuration.
    #[must_use]
    pub fn same_site_assets() -> Self {
        Self::strict_same_origin()
            .with_default_policy(CorpDirective::SameSite)
            .with_path_rule(CorpPathRule::prefix(
                PRESET_PREFIX_ASSETS,
                CorpDirective::SameSite,
            ))
            .with_path_rule(CorpPathRule::prefix(
                PRESET_PREFIX_PUBLIC,
                CorpDirective::CrossOrigin,
            ))
    }

    /// Preset 3: Public CDN `cross-origin` default with `/api` protected under strict `same-origin`.
    ///
    /// # Returns
    ///
    /// - `Self` - Public CDN configuration with isolated API prefix.
    #[must_use]
    pub fn public_cdn_cross_origin() -> Self {
        Self::strict_same_origin()
            .with_default_policy(CorpDirective::CrossOrigin)
            .with_path_rule(CorpPathRule::prefix(
                PRESET_PREFIX_API,
                CorpDirective::SameOrigin,
            ))
    }

    /// Preset 4: API-isolated `same-origin` policy explicitly blocking cross-origin `script`/`image`/`iframe`/`object`/`embed` destinations.
    ///
    /// # Returns
    ///
    /// - `Self` - API-isolated CORP configuration.
    #[must_use]
    pub fn api_isolated() -> Self {
        Self::strict_same_origin()
            .with_blocked_fetch_mode(MODE_NO_CORS)
            .with_blocked_fetch_dest(DEST_SCRIPT)
            .with_blocked_fetch_dest(DEST_IMAGE)
            .with_blocked_fetch_dest(DEST_IFRAME)
            .with_blocked_fetch_dest(DEST_OBJECT)
            .with_blocked_fetch_dest(DEST_EMBED)
    }

    /// Preset 5: Non-blocking `monitor_only` audit configuration logging `same-origin` violations without rejecting traffic.
    ///
    /// # Returns
    ///
    /// - `Self` - Report-only audit configuration.
    #[must_use]
    pub fn monitor_audit() -> Self {
        Self::strict_same_origin().with_monitor_only(true)
    }

    /// Enables or disables CORP enforcement and header emission.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to enable; `false` for transparent bypass.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_enabled(mut self, enabled: bool) -> Self {
        self.set_enabled(enabled);
        self
    }

    /// Sets the default [`CorpDirective`] applied when no path rule matches.
    ///
    /// # Arguments
    ///
    /// - `CorpDirective` - Default policy directive.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_default_policy(mut self, directive: CorpDirective) -> Self {
        self.set_default_policy(directive);
        self
    }

    /// Enables or disables non-blocking `monitor_only` audit mode.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to observe violations without blocking requests.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_monitor_only(mut self, monitor_only: bool) -> Self {
        self.set_monitor_only(monitor_only);
        self
    }

    /// Configures whether malformed `Sec-Fetch-Site`, `Origin`, or `Host` headers return `400 Bad Request`.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to reject malformed fetch headers with `400`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_reject_malformed_headers(mut self, reject: bool) -> Self {
        self.set_reject_malformed_headers(reject);
        self
    }

    /// Restricts request blocking strictly to `Sec-Fetch-Mode: no-cors` requests while still emitting CORP response headers.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to enforce request blocking only for `no-cors` mode.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_enforce_no_cors_only(mut self, no_cors_only: bool) -> Self {
        self.set_enforce_no_cors_only(no_cors_only);
        self
    }

    /// Enables or disables automatic `Vary: Origin, Sec-Fetch-Site` merging on responses.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to merge `Origin` and `Sec-Fetch-Site` into `Vary`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_manage_vary(mut self, manage_vary: bool) -> Self {
        self.set_manage_vary(manage_vary);
        self
    }

    /// Controls whether an existing `Cross-Origin-Resource-Policy` response header is preserved.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to preserve pre-existing CORP headers.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_skip_if_present(mut self, skip: bool) -> Self {
        self.set_skip_if_present(skip);
        self
    }

    /// Adds a `Sec-Fetch-Mode` token blocked on cross-origin requests.
    ///
    /// # Arguments
    ///
    /// - `S` - Fetch mode token (for example `"no-cors"`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_blocked_fetch_mode<S>(mut self, mode: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_blocked_fetch_modes().push(mode.into());
        self
    }

    /// Adds a `Sec-Fetch-Dest` token blocked on cross-origin requests.
    ///
    /// # Arguments
    ///
    /// - `S` - Fetch destination token (for example `"script"`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_blocked_fetch_dest<S>(mut self, dest: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_blocked_fetch_dests().push(dest.into());
        self
    }

    /// Appends an exact or segment-bounded prefix [`CorpPathRule`] override.
    ///
    /// # Arguments
    ///
    /// - `CorpPathRule` - Path override rule.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_path_rule(mut self, rule: CorpPathRule) -> Self {
        self.get_mut_path_rules().push(rule);
        self
    }

    /// Adds an exact normalized path excluded from CORP enforcement and header emission.
    ///
    /// # Arguments
    ///
    /// - `S` - Exact path starting with `'/'`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_excluded_path<S>(mut self, path: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_excluded_paths().push(path.into());
        self
    }

    /// Adds a segment-bounded path prefix excluded from CORP enforcement and header emission.
    ///
    /// # Arguments
    ///
    /// - `S` - Prefix path starting with `'/'`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_excluded_prefix<S>(mut self, prefix: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_excluded_prefixes().push(prefix.into());
        self
    }

    /// Adds a trusted exact origin (for example `"https://partner.example.com"`) exempted from cross-origin blocking.
    ///
    /// # Arguments
    ///
    /// - `S` - Trusted origin string.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_trusted_origin<S>(mut self, origin: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_trusted_origins().push(origin.into());
        self
    }

    /// Adds a trusted registrable site/hostname suffix (for example `"partner.example.com"`) exempted from cross-origin blocking.
    ///
    /// # Arguments
    ///
    /// - `S` - Trusted hostname suffix.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_trusted_site<S>(mut self, site: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_trusted_sites().push(site.into());
        self
    }

    /// Sets custom plain-text bodies and `Content-Type` emitted on `403` and `400` rejections.
    ///
    /// # Arguments
    ///
    /// - `S1` - `403 Forbidden` response body.
    /// - `S2` - `400 Bad Request` response body.
    /// - `S3` - `Content-Type` header value.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_rejection_bodies<S1, S2, S3>(
        mut self,
        forbidden_body: S1,
        malformed_body: S2,
        content_type: S3,
    ) -> Self
    where
        S1: Into<String>,
        S2: Into<String>,
        S3: Into<String>,
    {
        self.set_forbidden_body(forbidden_body.into());
        self.set_malformed_body(malformed_body.into());
        self.set_reject_content_type(content_type.into());
        self
    }
}

/// Internal hot-path evaluation helpers for [`CorpEngineInner`].
impl CorpEngineInner {
    /// Returns the calling thread's telemetry stripe.
    ///
    /// # Returns
    ///
    /// - `&CorpTelemetryStripe` - Thread-local atomic counter stripe.
    #[inline(always)]
    pub(crate) fn stripe(&self) -> &CorpTelemetryStripe {
        let Self { telemetry, .. } = self;
        &telemetry[current_telemetry_stripe()]
    }

    /// Reports whether `path` is excluded via exact path or segment-bounded prefix exclusions.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `path` should bypass CORP middleware.
    #[inline]
    pub(crate) fn is_excluded(&self, path: &str) -> bool {
        let Self {
            has_exclusions,
            excluded_small,
            excluded_set,
            excluded_len_mask,
            excluded_prefixes,
            excluded_first_mask,
            excluded_has_root,
            ..
        } = self;
        if !*has_exclusions {
            return false;
        }
        let norm: &str = trim_trailing_slash(path);
        let nb: &[u8] = norm.as_bytes();
        let may_match: bool =
            *excluded_has_root || (nb.len() > 1 && mask256_contains(excluded_first_mask, nb[1]));
        if !may_match {
            return false;
        }
        let len_ok: bool = nb.len() >= 64 || ((excluded_len_mask >> nb.len()) & 1) != 0;
        if len_ok {
            if let Some(set) = excluded_set {
                if set.contains(norm) {
                    return true;
                }
            } else {
                for item in excluded_small.iter() {
                    if item.as_ref() == norm {
                        return true;
                    }
                }
            }
        }
        for prefix in excluded_prefixes.iter() {
            if path_matches_prefix(path, prefix.as_ref()) {
                return true;
            }
        }
        false
    }

    /// Resolves the active [`CorpDirective`] for `path` and whether a path override matched.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `(CorpDirective, bool)` - `(effective_directive, matched_override)`.
    #[inline]
    pub(crate) fn resolve_directive(&self, path: &str) -> (CorpDirective, bool) {
        let Self {
            default_policy,
            exact_rules_small,
            exact_rules_map,
            exact_rule_len_mask,
            exact_rule_first_mask,
            exact_rule_has_root,
            prefix_rules,
            prefix_rule_first_mask,
            prefix_rule_has_root,
            ..
        } = self;
        let norm: &str = trim_trailing_slash(path);
        let nb: &[u8] = norm.as_bytes();
        let exact_may: bool = (*exact_rule_has_root && nb.len() == 1)
            || (nb.len() > 1 && mask256_contains(exact_rule_first_mask, nb[1]));
        if exact_may && (nb.len() >= 64 || ((exact_rule_len_mask >> nb.len()) & 1) != 0) {
            if let Some(map) = exact_rules_map {
                if let Some(&dir) = map.get(norm) {
                    return (dir, true);
                }
            } else {
                for (rule_path, dir) in exact_rules_small.iter() {
                    if rule_path.as_ref() == norm {
                        return (*dir, true);
                    }
                }
            }
        }
        let prefix_may: bool = !prefix_rules.is_empty()
            && (*prefix_rule_has_root
                || (nb.len() > 1 && mask256_contains(prefix_rule_first_mask, nb[1])));
        if prefix_may {
            for rule in prefix_rules.iter() {
                if path_matches_prefix(path, rule.prefix.as_ref()) {
                    return (rule.directive, true);
                }
            }
        }
        (*default_policy, false)
    }

    /// Reports whether an incoming origin (`is_https`, `authority`) matches the trusted origin or trusted site allowlist.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` for HTTPS origin/referer, `false` for HTTP.
    /// - `&str` - Validated authority slice (`host` or `host:port`).
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when explicitly trusted by exact origin or site suffix.
    #[inline]
    pub(crate) fn is_trusted_origin_or_site(&self, is_https: bool, authority: &str) -> bool {
        let Self {
            trusted_origins_small,
            trusted_origins_set,
            trusted_origin_len_mask,
            trusted_sites,
            trusted_site_last_mask,
            ..
        } = self;
        if !trusted_origins_small.is_empty() || trusted_origins_set.is_some() {
            let scheme: &str = if is_https { SCHEME_HTTPS } else { SCHEME_HTTP };
            let stripped: &str = strip_default_port(authority, is_https);
            let total_len: usize = scheme.len() + stripped.len();
            if total_len <= STACK_LOWER_CAP
                && (total_len >= 64 || ((trusted_origin_len_mask >> total_len) & 1) != 0)
            {
                let mut buf: [MaybeUninit<u8>; STACK_LOWER_CAP] =
                    [const { MaybeUninit::uninit() }; STACK_LOWER_CAP];
                let dst: *mut u8 = buf.as_mut_ptr().cast::<u8>();
                let lower_origin: &str = unsafe {
                    for (i, &b) in scheme.as_bytes().iter().enumerate() {
                        dst.add(i).write(b);
                    }
                    for (i, &b) in stripped.as_bytes().iter().enumerate() {
                        dst.add(scheme.len() + i).write(b.to_ascii_lowercase());
                    }
                    from_utf8_unchecked(from_raw_parts(dst.cast_const(), total_len))
                };
                if let Some(set) = trusted_origins_set {
                    if set.contains(lower_origin) {
                        return true;
                    }
                } else if trusted_origins_small
                    .iter()
                    .map(Box::as_ref)
                    .any(|item: &str| item == lower_origin)
                {
                    return true;
                }
            }
        }
        if !trusted_sites.is_empty() {
            let host_only: &str = authority_host_only(authority).trim_end_matches('.');
            let hb: &[u8] = host_only.as_bytes();
            if let Some(&last_byte) = hb.last()
                && mask256_contains(trusted_site_last_mask, last_byte.to_ascii_lowercase())
            {
                for site in trusted_sites.iter() {
                    let sb: &[u8] = site.as_bytes();
                    if hb.len() == sb.len() && eq_ascii_icase_lower_simd(hb, sb) {
                        return true;
                    }
                    if hb.len() > sb.len()
                        && hb[hb.len() - sb.len() - 1] == BYTE_DOT
                        && eq_ascii_icase_lower_simd(&hb[hb.len() - sb.len()..], sb)
                    {
                        return true;
                    }
                }
            }
        }
        false
    }

    /// Evaluates whether an incoming request violates the selected `directive`, returning `Ok(trusted)` or `Err(reason)`.
    ///
    /// # Arguments
    ///
    /// - `CorpDirective` - Active directive for this request path.
    /// - `&ScannedCorpHeaders<'_>` - Single-pass borrowed request headers.
    ///
    /// # Returns
    ///
    /// - `Result<bool, CorpViolationReason>` - `Ok(true)` if allowed via trusted allowlist, `Ok(false)` if normally allowed, or `Err(reason)`.
    #[inline]
    pub(crate) fn evaluate_policy(
        &self,
        directive: CorpDirective,
        hdrs: &ScannedCorpHeaders<'_>,
    ) -> Result<bool, CorpViolationReason> {
        let Self {
            reject_malformed_headers,
            enforce_no_cors_only,
            blocked_modes,
            blocked_dests,
            ..
        } = self;
        let parsed_site: Option<SecFetchSite> = hdrs.sec_fetch_site.map(parse_sec_fetch_site);
        if parsed_site == Some(SecFetchSite::Invalid) && *reject_malformed_headers {
            return Err(CorpViolationReason::MalformedHeader);
        }
        if let Some(host_raw) = hdrs.host {
            let trimmed: &str = host_raw.trim_ascii();
            if *reject_malformed_headers && !is_valid_host_or_origin_bytes_simd(trimmed.as_bytes())
            {
                return Err(CorpViolationReason::MalformedHeader);
            }
        }
        if directive == CorpDirective::CrossOrigin {
            return Ok(false);
        }
        if *enforce_no_cors_only {
            let is_no_cors: bool = hdrs.sec_fetch_mode.is_some_and(|m: &str| {
                eq_ascii_icase_lower_simd(m.trim_ascii().as_bytes(), MODE_NO_CORS.as_bytes())
            });
            if !is_no_cors {
                return Ok(false);
            }
        }
        let mut parsed_origin: Option<(bool, &str)> = None;
        let mut is_null_origin: bool = false;
        if let Some(raw_origin) = hdrs.origin {
            let trimmed: &str = raw_origin.trim_ascii();
            if eq_ascii_icase_lower_simd(trimmed.as_bytes(), ORIGIN_NULL.as_bytes()) {
                is_null_origin = true;
            } else if let Some(parsed) = parse_origin_or_referer_authority(trimmed, false) {
                parsed_origin = Some(parsed);
            } else if *reject_malformed_headers {
                return Err(CorpViolationReason::MalformedHeader);
            }
        } else if let Some(raw_referer) = hdrs.referer {
            if let Some(parsed) = parse_origin_or_referer_authority(raw_referer, true) {
                parsed_origin = Some(parsed);
            } else if *reject_malformed_headers {
                return Err(CorpViolationReason::MalformedHeader);
            }
        }
        let site_rel: Option<SecFetchSite> = match parsed_site {
            Some(SecFetchSite::SameOrigin) => Some(SecFetchSite::SameOrigin),
            Some(SecFetchSite::SameSite) => Some(SecFetchSite::SameSite),
            Some(SecFetchSite::CrossSite) => Some(SecFetchSite::CrossSite),
            Some(SecFetchSite::None) => Some(SecFetchSite::None),
            Some(SecFetchSite::Invalid) => Some(SecFetchSite::CrossSite),
            None => {
                if is_null_origin {
                    Some(SecFetchSite::CrossSite)
                } else if let (Some((is_https, orig_auth)), Some(host_raw)) =
                    (parsed_origin, hdrs.host)
                {
                    let req_auth: &str = strip_default_port(host_raw.trim_ascii(), is_https);
                    let src_auth: &str = strip_default_port(orig_auth, is_https);
                    if req_auth.eq_ignore_ascii_case(src_auth) {
                        Some(SecFetchSite::SameOrigin)
                    } else {
                        let req_site: &str = registrable_site(authority_host_only(req_auth));
                        let src_site: &str = registrable_site(authority_host_only(src_auth));
                        if req_site.eq_ignore_ascii_case(src_site) {
                            Some(SecFetchSite::SameSite)
                        } else {
                            Some(SecFetchSite::CrossSite)
                        }
                    }
                } else {
                    None
                }
            }
        };
        let is_same_origin: bool = matches!(
            site_rel,
            None | Some(SecFetchSite::SameOrigin | SecFetchSite::None)
        );
        if is_same_origin {
            return Ok(false);
        }
        if let Some((is_https, orig_auth)) = parsed_origin
            && self.is_trusted_origin_or_site(is_https, orig_auth)
        {
            return Ok(true);
        }
        if !blocked_modes.is_empty()
            && let Some(mode_raw) = hdrs.sec_fetch_mode
        {
            let mb: &[u8] = mode_raw.trim_ascii().as_bytes();
            if blocked_modes
                .iter()
                .map(Box::as_ref)
                .any(|m: &str| eq_ascii_icase_lower_simd(mb, m.as_bytes()))
            {
                return Err(CorpViolationReason::FetchConstraintBlocked);
            }
        }
        if !blocked_dests.is_empty()
            && let Some(dest_raw) = hdrs.sec_fetch_dest
        {
            let db: &[u8] = dest_raw.trim_ascii().as_bytes();
            if blocked_dests
                .iter()
                .map(Box::as_ref)
                .any(|d: &str| eq_ascii_icase_lower_simd(db, d.as_bytes()))
            {
                return Err(CorpViolationReason::FetchConstraintBlocked);
            }
        }
        if is_null_origin {
            return Err(CorpViolationReason::NullOriginBlocked);
        }
        match (directive, site_rel) {
            (CorpDirective::SameOrigin, Some(SecFetchSite::SameSite)) => {
                Err(CorpViolationReason::SameSiteBlocked)
            }
            (CorpDirective::SameSite, Some(SecFetchSite::SameSite)) => Ok(false),
            _ => Err(CorpViolationReason::CrossSiteBlocked),
        }
    }

    /// Populates a structured non-HTTP/1.1 rejection response directly on `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    /// - `CorpDirective` - Active directive for response header stamping.
    /// - `bool` - `true` for `400 Bad Request`, `false` for `403 Forbidden`.
    /// - `bool` - `true` when request method is `HEAD`.
    pub(crate) fn write_structured_rejection(
        &self,
        ctx: &mut Context,
        directive: CorpDirective,
        is_malformed: bool,
        is_head: bool,
    ) {
        let Self {
            manage_vary,
            forbidden_body,
            malformed_body,
            reject_content_type,
            ..
        } = self;
        let status_code: usize = if is_malformed {
            HttpStatus::BadRequest.code()
        } else {
            HttpStatus::Forbidden.code()
        };
        let body: Vec<u8> = if is_head {
            Vec::new()
        } else if is_malformed {
            malformed_body.to_vec()
        } else {
            forbidden_body.to_vec()
        };
        let resp: &mut Response = ctx.get_mut_response();
        resp.set_status_code(status_code)
            .set_header(CONTENT_TYPE, reject_content_type.as_ref())
            .set_body(body);
        let _: (bool, bool) = stamp_corp_and_vary_headers(resp, directive, false, *manage_vary);
    }

    /// Resolves a frozen HTTP/1.1 wire buffer slice for `kind`, if applicable.
    ///
    /// # Arguments
    ///
    /// - `PendingWireKind` - Staged pending wire variant.
    ///
    /// # Returns
    ///
    /// - `Option<&[u8]>` - Frozen HTTP/1.1 response wire bytes or `None` for structured fallback.
    #[inline(always)]
    pub(crate) fn frozen_wire_bytes(&self, kind: PendingWireKind) -> Option<&[u8]> {
        let Self { wires, .. } = self;
        match kind {
            PendingWireKind::Forbidden403(d) => Some(wires.wire_403_full[d.wire_index()].as_ref()),
            PendingWireKind::Forbidden403Head(d) => {
                Some(wires.wire_403_head[d.wire_index()].as_ref())
            }
            PendingWireKind::Malformed400(d) => Some(wires.wire_400_full[d.wire_index()].as_ref()),
            PendingWireKind::Malformed400Head(d) => {
                Some(wires.wire_400_head[d.wire_index()].as_ref())
            }
            PendingWireKind::None | PendingWireKind::Structured => None,
        }
    }
}

/// Compilation, request/response evaluation, and telemetry APIs for [`CorpEngine`].
impl CorpEngine {
    /// Validates and compiles `config` into an immutable zero-allocation [`CorpEngine`].
    ///
    /// # Arguments
    ///
    /// - `CorpConfig` - Declarative CORP middleware configuration.
    ///
    /// # Returns
    ///
    /// - `Result<Self, CorpError>` - Compiled engine or validation error.
    pub fn compile(config: CorpConfig) -> Result<Self, CorpError> {
        let forbidden_raw: &str = config.get_forbidden_body();
        let malformed_raw: &str = config.get_malformed_body();
        let reject_ct_src: &str = config.get_reject_content_type();
        let reject_ct_raw: &str = reject_ct_src.trim();
        if forbidden_raw.len() > MAX_BODY_LEN
            || malformed_raw.len() > MAX_BODY_LEN
            || reject_ct_raw.is_empty()
            || has_invalid_header_bytes_simd(reject_ct_src.as_bytes())
        {
            return Err(CorpError::InvalidRejectConfig);
        }
        let mut blocked_modes: Vec<Box<str>> =
            Vec::with_capacity(config.get_blocked_fetch_modes().len());
        for raw in config.get_blocked_fetch_modes() {
            blocked_modes.push(normalize_fetch_token(raw)?);
        }
        let mut blocked_dests: Vec<Box<str>> =
            Vec::with_capacity(config.get_blocked_fetch_dests().len());
        for raw in config.get_blocked_fetch_dests() {
            blocked_dests.push(normalize_fetch_token(raw)?);
        }
        let mut exact_rules: Vec<(Box<str>, CorpDirective)> = Vec::new();
        let mut prefix_rules: Vec<CompiledPrefixRule> = Vec::new();
        let mut exact_rule_len_mask: u64 = 0;
        let mut exact_rule_first_mask: [u64; 4] = [0u64; 4];
        let mut exact_rule_has_root: bool = false;
        let mut prefix_rule_first_mask: [u64; 4] = [0u64; 4];
        let mut prefix_rule_has_root: bool = false;
        for rule in config.get_path_rules() {
            let norm: Box<str> = normalize_path(rule.get_path())?;
            let nb: &[u8] = norm.as_bytes();
            match rule.get_match_kind() {
                CorpPathMatchKind::Exact => {
                    exact_rule_len_mask |= len_bit(nb.len());
                    if nb.len() == 1 {
                        exact_rule_has_root = true;
                    } else {
                        mask256_set(&mut exact_rule_first_mask, nb[1]);
                    }
                    exact_rules.push((norm, rule.get_directive()));
                }
                CorpPathMatchKind::Prefix => {
                    if nb.len() == 1 {
                        prefix_rule_has_root = true;
                    } else {
                        mask256_set(&mut prefix_rule_first_mask, nb[1]);
                    }
                    prefix_rules.push(CompiledPrefixRule {
                        prefix: norm,
                        directive: rule.get_directive(),
                    });
                }
            }
        }
        prefix_rules.sort_by(|a: &CompiledPrefixRule, b: &CompiledPrefixRule| {
            b.prefix.len().cmp(&a.prefix.len())
        });
        let mut exact_rules_small: Box<[(Box<str>, CorpDirective)]> = Box::new([]);
        let mut exact_rules_map: Option<HashMapXxHash3_64<String, CorpDirective>> = None;
        if exact_rules.len() > HASH_PROMOTION_THRESHOLD {
            let mut map: HashMapXxHash3_64<String, CorpDirective> =
                HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
            for (k, v) in exact_rules {
                let _: Option<CorpDirective> = map.insert(k.into_string(), v);
            }
            exact_rules_map = Some(map);
        } else {
            exact_rules_small = exact_rules.into_boxed_slice();
        }
        let mut excluded_exact: Vec<Box<str>> =
            Vec::with_capacity(config.get_excluded_paths().len());
        let mut excluded_len_mask: u64 = 0;
        let mut excluded_first_mask: [u64; 4] = [0u64; 4];
        let mut excluded_has_root: bool = false;
        for raw in config.get_excluded_paths() {
            let norm: Box<str> = normalize_path(raw)?;
            let nb: &[u8] = norm.as_bytes();
            excluded_len_mask |= len_bit(nb.len());
            if nb.len() == 1 {
                excluded_has_root = true;
            } else {
                mask256_set(&mut excluded_first_mask, nb[1]);
            }
            excluded_exact.push(norm);
        }
        let mut excluded_prefixes: Vec<Box<str>> =
            Vec::with_capacity(config.get_excluded_prefixes().len());
        for raw in config.get_excluded_prefixes() {
            let norm: Box<str> = normalize_path(raw)?;
            let nb: &[u8] = norm.as_bytes();
            if nb.len() == 1 {
                excluded_has_root = true;
            } else {
                mask256_set(&mut excluded_first_mask, nb[1]);
            }
            excluded_prefixes.push(norm);
        }
        let (excluded_small, excluded_set): (Box<[Box<str>]>, Option<HashSetXxHash3_64<String>>) =
            if excluded_exact.len() > HASH_PROMOTION_THRESHOLD {
                let mut set: HashSetXxHash3_64<String> =
                    HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
                for p in excluded_exact {
                    let _: bool = set.insert(p.into_string());
                }
                (Box::new([]), Some(set))
            } else {
                (excluded_exact.into_boxed_slice(), None)
            };
        let has_exclusions: bool =
            !excluded_small.is_empty() || excluded_set.is_some() || !excluded_prefixes.is_empty();
        let mut trusted_origins: Vec<Box<str>> =
            Vec::with_capacity(config.get_trusted_origins().len());
        let mut trusted_origin_len_mask: u64 = 0;
        for raw in config.get_trusted_origins() {
            let norm: Box<str> = normalize_trusted_origin(raw)?;
            trusted_origin_len_mask |= len_bit(norm.len());
            trusted_origins.push(norm);
        }
        let (trusted_origins_small, trusted_origins_set): (
            Box<[Box<str>]>,
            Option<HashSetXxHash3_64<String>>,
        ) = if trusted_origins.len() > HASH_PROMOTION_THRESHOLD {
            let mut set: HashSetXxHash3_64<String> =
                HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
            for o in trusted_origins {
                let _: bool = set.insert(o.into_string());
            }
            (Box::new([]), Some(set))
        } else {
            (trusted_origins.into_boxed_slice(), None)
        };
        let mut trusted_sites: Vec<Box<str>> = Vec::with_capacity(config.get_trusted_sites().len());
        let mut trusted_site_last_mask: [u64; 4] = [0u64; 4];
        for raw in config.get_trusted_sites() {
            let norm: Box<str> = normalize_trusted_site(raw)?;
            let last_b: u8 = norm.as_bytes()[norm.len() - 1];
            mask256_set(&mut trusted_site_last_mask, last_b);
            trusted_sites.push(norm);
        }
        let manage_vary: bool = config.get_manage_vary();
        let forbidden_bytes: &[u8] = forbidden_raw.as_bytes();
        let malformed_bytes: &[u8] = malformed_raw.as_bytes();
        let all_dirs: [CorpDirective; 3] = [
            CorpDirective::SameOrigin,
            CorpDirective::SameSite,
            CorpDirective::CrossOrigin,
        ];
        let wires: FrozenWireSet = FrozenWireSet {
            wire_403_full: from_fn(|i: usize| {
                build_frozen_corp_wire(
                    WIRE_STATUS_403,
                    all_dirs[i],
                    manage_vary,
                    reject_ct_raw,
                    forbidden_bytes,
                    false,
                )
            }),
            wire_403_head: from_fn(|i: usize| {
                build_frozen_corp_wire(
                    WIRE_STATUS_403,
                    all_dirs[i],
                    manage_vary,
                    reject_ct_raw,
                    forbidden_bytes,
                    true,
                )
            }),
            wire_400_full: from_fn(|i: usize| {
                build_frozen_corp_wire(
                    WIRE_STATUS_400,
                    all_dirs[i],
                    manage_vary,
                    reject_ct_raw,
                    malformed_bytes,
                    false,
                )
            }),
            wire_400_head: from_fn(|i: usize| {
                build_frozen_corp_wire(
                    WIRE_STATUS_400,
                    all_dirs[i],
                    manage_vary,
                    reject_ct_raw,
                    malformed_bytes,
                    true,
                )
            }),
        };
        let telemetry: Box<[CorpTelemetryStripe; TELEMETRY_STRIPE_COUNT]> =
            Box::new(from_fn(|_: usize| CorpTelemetryStripe::default()));
        Ok(Self {
            inner: Arc::new(CorpEngineInner {
                enabled: config.get_enabled(),
                default_policy: config.get_default_policy(),
                monitor_only: config.get_monitor_only(),
                reject_malformed_headers: config.get_reject_malformed_headers(),
                enforce_no_cors_only: config.get_enforce_no_cors_only(),
                manage_vary,
                skip_if_present: config.get_skip_if_present(),
                blocked_modes: blocked_modes.into_boxed_slice(),
                blocked_dests: blocked_dests.into_boxed_slice(),
                exact_rules_small,
                exact_rules_map,
                exact_rule_len_mask,
                exact_rule_first_mask,
                exact_rule_has_root,
                prefix_rules: prefix_rules.into_boxed_slice(),
                prefix_rule_first_mask,
                prefix_rule_has_root,
                excluded_small,
                excluded_set,
                excluded_len_mask,
                excluded_prefixes: excluded_prefixes.into_boxed_slice(),
                excluded_first_mask,
                excluded_has_root,
                has_exclusions,
                trusted_origins_small,
                trusted_origins_set,
                trusted_origin_len_mask,
                trusted_sites: trusted_sites.into_boxed_slice(),
                trusted_site_last_mask,
                forbidden_body: forbidden_bytes.to_vec().into_boxed_slice(),
                malformed_body: malformed_bytes.to_vec().into_boxed_slice(),
                reject_content_type: reject_ct_raw.into(),
                wires,
                telemetry,
            }),
        })
    }

    /// Compiles a built-in [`CorpPreset`] directly into a ready [`CorpEngine`].
    ///
    /// # Arguments
    ///
    /// - `CorpPreset` - Target enterprise preset.
    ///
    /// # Returns
    ///
    /// - `Result<Self, CorpError>` - Compiled CORP engine.
    pub fn from_preset(preset: CorpPreset) -> Result<Self, CorpError> {
        Self::compile(CorpConfig::from_preset(preset))
    }

    /// Evaluates incoming request `ctx` synchronously, recording [`CorpSummary`] and staging any rejection wire frame.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when admitted/monitored/bypassed, or `None` when a rejection was staged.
    #[inline]
    pub fn evaluate_request_sync(&self, ctx: &mut Context) -> Option<Status> {
        let Self { inner } = self;
        let stripe: &CorpTelemetryStripe = inner.stripe();
        let _: u64 = stripe.total_requests.fetch_add(1, Ordering::Relaxed);
        if !inner.enabled {
            let _: u64 = stripe.bypassed_requests.fetch_add(1, Ordering::Relaxed);
            upsert_corp_summary(
                ctx,
                CorpSummary {
                    directive: inner.default_policy,
                    decision: CorpDecision::Bypassed,
                    reason: CorpViolationReason::None,
                    monitor_only: inner.monitor_only,
                    matched_override: false,
                },
            );
            return Some(Status::Continue);
        }
        let req: &Request = ctx.get_request();
        let path: &str = req.get_path().as_str();
        if inner.is_excluded(path) {
            let _: u64 = stripe.bypassed_requests.fetch_add(1, Ordering::Relaxed);
            upsert_corp_summary(
                ctx,
                CorpSummary {
                    directive: inner.default_policy,
                    decision: CorpDecision::Bypassed,
                    reason: CorpViolationReason::None,
                    monitor_only: inner.monitor_only,
                    matched_override: false,
                },
            );
            return Some(Status::Continue);
        }
        let (directive, matched_override): (CorpDirective, bool) = inner.resolve_directive(path);
        let hdrs: ScannedCorpHeaders<'_> = scan_corp_headers(req.get_headers());
        let eval_res: Result<bool, CorpViolationReason> = inner.evaluate_policy(directive, &hdrs);
        let is_http11: bool = req.get_version().is_http1_1();
        let is_head: bool = *req.get_method() == Method::Head;
        match eval_res {
            Ok(trusted) => {
                let decision: CorpDecision = if trusted {
                    let _: u64 = stripe.trusted_allowed.fetch_add(1, Ordering::Relaxed);
                    CorpDecision::AllowedTrusted
                } else {
                    let _: u64 = stripe.allowed_requests.fetch_add(1, Ordering::Relaxed);
                    CorpDecision::Allowed
                };
                upsert_corp_summary(
                    ctx,
                    CorpSummary {
                        directive,
                        decision,
                        reason: CorpViolationReason::None,
                        monitor_only: inner.monitor_only,
                        matched_override,
                    },
                );
                Some(Status::Continue)
            }
            Err(reason) => {
                if inner.monitor_only {
                    let _: u64 = stripe.monitor_violations.fetch_add(1, Ordering::Relaxed);
                    upsert_corp_summary(
                        ctx,
                        CorpSummary {
                            directive,
                            decision: CorpDecision::MonitorBlocked,
                            reason,
                            monitor_only: true,
                            matched_override,
                        },
                    );
                    return Some(Status::Continue);
                }
                let is_malformed: bool = reason == CorpViolationReason::MalformedHeader;
                if is_malformed {
                    let _: u64 = stripe.blocked_malformed.fetch_add(1, Ordering::Relaxed);
                } else {
                    let _: u64 = stripe.blocked_forbidden.fetch_add(1, Ordering::Relaxed);
                }
                upsert_corp_summary(
                    ctx,
                    CorpSummary {
                        directive,
                        decision: CorpDecision::Blocked,
                        reason,
                        monitor_only: false,
                        matched_override,
                    },
                );
                let pending: PendingWireKind =
                    if is_http11 && ctx.get_response().get_headers().is_empty() {
                        match (is_malformed, is_head) {
                            (true, true) => PendingWireKind::Malformed400Head(directive),
                            (true, false) => PendingWireKind::Malformed400(directive),
                            (false, true) => PendingWireKind::Forbidden403Head(directive),
                            (false, false) => PendingWireKind::Forbidden403(directive),
                        }
                    } else {
                        inner.write_structured_rejection(ctx, directive, is_malformed, is_head);
                        PendingWireKind::Structured
                    };
                stash_pending_wire(ctx, pending);
                None
            }
        }
    }

    /// Completes asynchronous request handling by flushing any staged `403`/`400` rejection frame onto `stream`.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Continue` when permitted, or `Status::Reject` after flushing the rejection frame.
    pub async fn handle_request_async(&self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Self { inner } = self;
        let staged: PendingWireKind = take_pending_wire(ctx);
        let pending: PendingWireKind = if staged != PendingWireKind::None {
            staged
        } else if self.evaluate_request_sync(ctx).is_some() {
            return Status::Continue;
        } else {
            take_pending_wire(ctx)
        };
        if let Some(wire) = inner.frozen_wire_bytes(pending) {
            let _: Result<(), ResponseError> = stream.try_send(wire).await;
            return Status::Reject;
        }
        let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
        Status::Reject
    }

    /// Stamps `Cross-Origin-Resource-Policy` and optional `Vary: Origin, Sec-Fetch-Site` headers onto `ctx.response`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request/response context.
    #[inline]
    pub fn apply_response(&self, ctx: &mut Context) {
        let Self { inner } = self;
        if !inner.enabled {
            return;
        }
        let directive: CorpDirective = if let Some(summary) = find_corp_summary_ref(ctx) {
            if summary.decision == CorpDecision::Bypassed {
                return;
            }
            summary.directive
        } else {
            let path: &str = ctx.get_request().get_path().as_str();
            if inner.is_excluded(path) {
                return;
            }
            inner.resolve_directive(path).0
        };
        let (corp_emitted, vary_updated): (bool, bool) = stamp_corp_and_vary_headers(
            ctx.get_mut_response(),
            directive,
            inner.skip_if_present,
            inner.manage_vary,
        );
        let stripe: &CorpTelemetryStripe = inner.stripe();
        if corp_emitted {
            let _: u64 = stripe.headers_emitted.fetch_add(1, Ordering::Relaxed);
        }
        if vary_updated {
            let _: u64 = stripe.vary_headers_updated.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Aggregates a point-in-time telemetry snapshot across all 32 cache-line-aligned atomic stripes.
    ///
    /// # Returns
    ///
    /// - `CorpMetricsSnapshot` - Aggregated telemetry counters.
    pub fn metrics(&self) -> CorpMetricsSnapshot {
        let Self { inner } = self;
        let mut snap: CorpMetricsSnapshot = CorpMetricsSnapshot::default();
        for stripe in inner.telemetry.iter() {
            snap.total_requests += stripe.total_requests.load(Ordering::Relaxed);
            snap.allowed_requests += stripe.allowed_requests.load(Ordering::Relaxed);
            snap.trusted_allowed += stripe.trusted_allowed.load(Ordering::Relaxed);
            snap.bypassed_requests += stripe.bypassed_requests.load(Ordering::Relaxed);
            snap.blocked_forbidden += stripe.blocked_forbidden.load(Ordering::Relaxed);
            snap.blocked_malformed += stripe.blocked_malformed.load(Ordering::Relaxed);
            snap.monitor_violations += stripe.monitor_violations.load(Ordering::Relaxed);
            snap.headers_emitted += stripe.headers_emitted.load(Ordering::Relaxed);
            snap.vary_headers_updated += stripe.vary_headers_updated.load(Ordering::Relaxed);
        }
        snap
    }

    /// Resets all 32 cache-line-aligned atomic telemetry stripes back to zero.
    pub fn reset_metrics(&self) {
        let Self { inner } = self;
        for stripe in inner.telemetry.iter() {
            stripe.total_requests.store(0, Ordering::Relaxed);
            stripe.allowed_requests.store(0, Ordering::Relaxed);
            stripe.trusted_allowed.store(0, Ordering::Relaxed);
            stripe.bypassed_requests.store(0, Ordering::Relaxed);
            stripe.blocked_forbidden.store(0, Ordering::Relaxed);
            stripe.blocked_malformed.store(0, Ordering::Relaxed);
            stripe.monitor_violations.store(0, Ordering::Relaxed);
            stripe.headers_emitted.store(0, Ordering::Relaxed);
            stripe.vary_headers_updated.store(0, Ordering::Relaxed);
        }
    }
}

/// Process-wide lifecycle controller and [`Context`] inspection facade for [`CorpPlugin`].
impl CorpPlugin {
    /// Validates `config`, compiles a [`CorpEngine`], and installs it as the global singleton once.
    ///
    /// # Arguments
    ///
    /// - `CorpConfig` - Declarative CORP middleware configuration.
    ///
    /// # Returns
    ///
    /// - `Result<&'static CorpEngine, CorpError>` - Installed engine reference or error.
    pub fn init(config: CorpConfig) -> Result<&'static CorpEngine, CorpError> {
        let engine: CorpEngine = CorpEngine::compile(config)?;
        let mut installed_here: bool = false;
        let engine_ref: &'static CorpEngine = GLOBAL_CORP_ENGINE.get_or_init(|| {
            installed_here = true;
            engine
        });
        if !installed_here {
            return Err(CorpError::AlreadyInitialized);
        }
        Ok(engine_ref)
    }

    /// Returns the installed global [`CorpEngine`], if [`CorpPlugin::init`] succeeded.
    ///
    /// # Returns
    ///
    /// - `Option<&'static CorpEngine>` - Active global engine reference, or `None`.
    #[inline(always)]
    pub fn get() -> Option<&'static CorpEngine> {
        GLOBAL_CORP_ENGINE.get()
    }

    /// Returns a point-in-time telemetry snapshot from the global engine, or `None` when uninitialized.
    ///
    /// # Returns
    ///
    /// - `Option<CorpMetricsSnapshot>` - Aggregated telemetry counters, if initialized.
    #[inline]
    pub fn metrics() -> Option<CorpMetricsSnapshot> {
        Self::get().map(CorpEngine::metrics)
    }

    /// Borrows the per-request [`CorpSummary`] recorded on `ctx`, if present.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<&CorpSummary>` - Borrowed summary reference, if evaluated.
    #[inline(always)]
    pub fn summary(ctx: &Context) -> Option<&CorpSummary> {
        find_corp_summary_ref(ctx)
    }
}

/// Implements [`ServerHook`] for [`CrossOriginResourcePolicyRequestHook`] (`#[request_middleware(-181)]`).
impl ServerHook for CrossOriginResourcePolicyRequestHook {
    /// Constructs a per-request [`CrossOriginResourcePolicyRequestHook`].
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

    /// Zero-future synchronous request fast path enforcing CORP rules and staging any HTTP/1.1 wire rejection.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when uninitialized/admitted/monitored, or `None` on rejection.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = CorpPlugin::get() else {
            return Some(Status::Continue);
        };
        engine.evaluate_request_sync(ctx)
    }

    /// Async fallback flushing staged frozen HTTP/1.1 `403`/`400` or structured non-HTTP/1.1 rejection responses.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Continue` when uninitialized/permitted, or `Status::Reject` after sending rejection.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(engine) = CorpPlugin::get() else {
            return Status::Continue;
        };
        engine.handle_request_async(stream, ctx).await
    }
}

/// Implements [`ServerHook`] for [`CrossOriginResourcePolicyResponseHook`] (`#[response_middleware(-89)]`).
impl ServerHook for CrossOriginResourcePolicyResponseHook {
    /// Constructs a per-response [`CrossOriginResourcePolicyResponseHook`].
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

    /// Zero-future synchronous response fast path emitting `Cross-Origin-Resource-Policy` and `Vary` headers.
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
        if let Some(engine) = CorpPlugin::get() {
            engine.apply_response(ctx);
        }
        Some(Status::Continue)
    }

    /// Async fallback delegating directly to [`Self::try_handle_sync`].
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
    #[inline(always)]
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        Self::try_handle_sync(stream, ctx).unwrap_or(Status::Continue)
    }
}
