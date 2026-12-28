use super::*;

/// Formats human-readable error descriptions for [`HstsConfigError`].
impl Display for HstsConfigError {
    /// Writes a descriptive message for this configuration error.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let msg: &str = match self {
            Self::InvalidHost => ERR_INVALID_HOST,
            Self::InvalidPath => ERR_INVALID_PATH,
            Self::InvalidPort => ERR_INVALID_PORT,
            Self::InvalidAltSvc => ERR_INVALID_ALT_SVC,
            Self::PreloadRequirementsNotMet => ERR_PRELOAD_REQUIREMENTS,
            Self::AlreadyInitialized => ERR_ALREADY_INITIALIZED,
        };
        f.write_str(msg)
    }
}

/// Marks [`HstsConfigError`] as a standard error type.
impl Error for HstsConfigError {}

/// Inherent implementation of [`HstsRedirectStatus`].
impl HstsRedirectStatus {
    /// Returns the numeric HTTP status code (`301` or `308`).
    ///
    /// # Returns
    ///
    /// - `usize` - HTTP status code.
    #[inline(always)]
    pub fn status_code(self) -> usize {
        match self {
            Self::MovedPermanently => HttpStatus::MovedPermanently.code(),
            Self::PermanentRedirect => HttpStatus::PermanentRedirect.code(),
        }
    }
}

/// Inherent implementation of [`HostMatcher`].
impl HostMatcher {
    /// Checks whether `host_no_port` matches any configured entry (ASCII case-insensitive).
    ///
    /// # Arguments
    ///
    /// - `&str` - Sanitized hostname without `:port`.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when matched.
    #[inline(always)]
    pub(crate) fn matches(&self, host_no_port: &str) -> bool {
        let Self {
            small,
            set,
            first_byte_mask,
            len_mask,
            min_len,
            max_len,
        } = self;
        let bytes: &[u8] = host_no_port.as_bytes();
        let len: usize = bytes.len();
        if len < *min_len || len > *max_len {
            return false;
        }
        if (*len_mask & len_bit(len)) == 0 {
            return false;
        }
        if !mask256_contains(first_byte_mask, bytes[0].to_ascii_lowercase()) {
            return false;
        }
        if let Some(hash_set) = set {
            if !bytes.iter().any(|b: &u8| b.is_ascii_uppercase()) {
                return hash_set.contains(host_no_port);
            }
            let mut stack_buf: [MaybeUninit<u8>; STACK_LOWER_HOST_CAP] =
                [const { MaybeUninit::uninit() }; STACK_LOWER_HOST_CAP];
            for (dst, &src) in stack_buf.iter_mut().zip(bytes.iter()) {
                dst.write(src.to_ascii_lowercase());
            }
            let lowered: &str = unsafe {
                from_utf8_unchecked(from_raw_parts(stack_buf.as_ptr().cast::<u8>(), len))
            };
            return hash_set.contains(lowered);
        }
        small
            .iter()
            .any(|entry: &String| entry.len() == len && entry.eq_ignore_ascii_case(host_no_port))
    }
}

/// Default RFC 6797 standard HSTS configuration (1-year `max-age`, HTTPS-only header emission).
impl Default for HstsConfig {
    /// Creates a standard 1-year `Strict-Transport-Security` configuration (`only_on_https = true`).
    ///
    /// # Returns
    ///
    /// - `Self` - Default HSTS configuration.
    fn default() -> Self {
        Self {
            mode: HstsMode::Enforce,
            max_age_secs: DEFAULT_HSTS_MAX_AGE_SECS,
            include_sub_domains: false,
            preload: false,
            only_on_https: true,
            skip_if_present: false,
            redirect_http_to_https: false,
            redirect_status: HstsRedirectStatus::MovedPermanently,
            https_port: DEFAULT_HTTPS_PORT,
            trust_proxy_headers: false,
            alt_svc: None,
            allowed_hosts: Vec::new(),
            excluded_hosts: Vec::new(),
            excluded_paths: Vec::new(),
            excluded_prefixes: Vec::new(),
        }
    }
}

/// Inherent builder implementation of [`HstsConfig`].
impl HstsConfig {
    /// Creates an [`HstsConfig`] initialized from a predefined [`HstsPreset`].
    ///
    /// # Arguments
    ///
    /// - `HstsPreset` - Predefined policy preset (`Standard`, `PreloadReady`, or `Disable`).
    ///
    /// # Returns
    ///
    /// - `Self` - Preset HSTS configuration.
    pub fn from_preset(preset: HstsPreset) -> Self {
        let mut config: Self = Self::default();
        match preset {
            HstsPreset::Standard => {}
            HstsPreset::PreloadReady => {
                config
                    .set_max_age_secs(PRELOAD_HSTS_MAX_AGE_SECS)
                    .set_include_sub_domains(true)
                    .set_preload(true);
            }
            HstsPreset::Disable => {
                config
                    .set_max_age_secs(0)
                    .set_include_sub_domains(false)
                    .set_preload(false);
            }
        }
        config
    }

    /// Sets the operating mode (`Enforce` or `Monitor`).
    ///
    /// # Arguments
    ///
    /// - `HstsMode` - Target operating mode.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_mode(mut self, mode: HstsMode) -> Self {
        self.set_mode(mode);
        self
    }

    /// Sets the RFC 6797 `max-age` directive in seconds.
    ///
    /// # Arguments
    ///
    /// - `u64` - Maximum HSTS cache duration in seconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_age(mut self, max_age_secs: u64) -> Self {
        self.set_max_age_secs(max_age_secs);
        self
    }

    /// Enables or disables `; includeSubDomains`.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether to include subdomains.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_include_sub_domains(mut self, include_sub_domains: bool) -> Self {
        self.set_include_sub_domains(include_sub_domains);
        self
    }

    /// Enables or disables `; preload`.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether to include the preload directive.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_preload(mut self, preload: bool) -> Self {
        self.set_preload(preload);
        self
    }

    /// Controls whether `Strict-Transport-Security` and `Alt-Svc` are emitted only on HTTPS requests.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` for strict RFC 6797 §7.2 compliance.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_only_on_https(mut self, only_on_https: bool) -> Self {
        self.set_only_on_https(only_on_https);
        self
    }

    /// Controls whether an existing `Strict-Transport-Security` header is preserved untouched.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to skip overwriting an already-present HSTS header.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_skip_if_present(mut self, skip_if_present: bool) -> Self {
        self.set_skip_if_present(skip_if_present);
        self
    }

    /// Enables or disables automatic HTTP-to-HTTPS upgrade redirection in [`HstsRequestHook`].
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether plaintext HTTP requests should be redirected to HTTPS.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_redirect_http_to_https(mut self, redirect: bool) -> Self {
        self.set_redirect_http_to_https(redirect);
        self
    }

    /// Sets the HTTP status emitted on HTTP-to-HTTPS redirects (`301` or `308`).
    ///
    /// # Arguments
    ///
    /// - `HstsRedirectStatus` - Redirect status code variant.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_redirect_status(mut self, status: HstsRedirectStatus) -> Self {
        self.set_redirect_status(status);
        self
    }

    /// Sets the target HTTPS port for generated redirect `Location` URLs (`443` is omitted).
    ///
    /// # Arguments
    ///
    /// - `u16` - Target HTTPS port (`1..=65535`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_https_port(mut self, port: u16) -> Self {
        self.set_https_port(port);
        self
    }

    /// Controls whether `X-Forwarded-Proto` and RFC 7239 `Forwarded` headers are trusted.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` behind a trusted TLS-terminating reverse proxy.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_trust_proxy_headers(mut self, trust: bool) -> Self {
        self.set_trust_proxy_headers(trust);
        self
    }

    /// Enables RFC 7838 HTTP/3 `Alt-Svc` advertisement (`h3=":<port>"; ma=<max_age_secs>`).
    ///
    /// # Arguments
    ///
    /// - `u16` - Advertised HTTP/3 UDP port (typically `443`).
    /// - `u64` - `ma` lifetime in seconds (e.g. [`DEFAULT_ALT_SVC_MAX_AGE_SECS`]).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_alt_svc_h3(mut self, port: u16, max_age_secs: u64) -> Self {
        let mut value: String = String::with_capacity(32);
        value.push_str(ALT_SVC_H3_PREFIX);
        value.push_str(&port.to_string());
        value.push_str(ALT_SVC_H3_MID);
        value.push_str(&max_age_secs.to_string());
        self.set_alt_svc(Some(value));
        self
    }

    /// Configures a custom RFC 7838 `Alt-Svc` response header value.
    ///
    /// # Arguments
    ///
    /// - `String` - Raw `Alt-Svc` header value validated at compile time.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_alt_svc(mut self, value: String) -> Self {
        self.set_alt_svc(Some(value));
        self
    }

    /// Appends a hostname to the allowlist permitted for HSTS emission and HTTPS redirects.
    ///
    /// # Arguments
    ///
    /// - `String` - Permitted hostname (e.g. `"example.com"`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_allowed_host(mut self, host: String) -> Self {
        self.get_mut_allowed_hosts().push(host);
        self
    }

    /// Appends a hostname to the denylist excluded from HSTS emission and HTTPS redirects.
    ///
    /// # Arguments
    ///
    /// - `String` - Excluded hostname (e.g. `"localhost"`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_excluded_host(mut self, host: String) -> Self {
        self.get_mut_excluded_hosts().push(host);
        self
    }

    /// Excludes standard local development hosts (`localhost`, `127.0.0.1`, `[::1]`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_default_dev_exclusions(mut self) -> Self {
        for host in DEFAULT_DEV_EXCLUDED_HOSTS {
            self.get_mut_excluded_hosts().push(host.to_owned());
        }
        self
    }

    /// Appends an exact request path excluded from HSTS emission and HTTPS redirects.
    ///
    /// # Arguments
    ///
    /// - `String` - Exact path starting with `/` (e.g. `"/healthz"`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_excluded_path(mut self, path: String) -> Self {
        self.get_mut_excluded_paths().push(path);
        self
    }

    /// Appends a segment-bounded path prefix excluded from HSTS emission and HTTPS redirects.
    ///
    /// # Arguments
    ///
    /// - `String` - Path prefix starting with `/` (e.g. `"/.well-known/acme-challenge"`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_excluded_prefix(mut self, prefix: String) -> Self {
        self.get_mut_excluded_prefixes().push(prefix);
        self
    }

    /// Excludes `/.well-known/acme-challenge` so ACME HTTP-01 certificate validation works over plaintext HTTP.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_acme_challenge_exclusion(mut self) -> Self {
        self.get_mut_excluded_prefixes()
            .push(ACME_CHALLENGE_PREFIX.to_owned());
        self
    }
}

/// Inherent implementation of [`HstsEngineInner`].
impl HstsEngineInner {
    /// Checks whether `path` is excluded by exact path or segment-bounded prefix rules.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when excluded.
    #[inline(always)]
    pub(crate) fn is_path_excluded(&self, path: &str) -> bool {
        let Self {
            has_path_exclusions,
            excluded_paths_small,
            excluded_paths_set,
            excluded_path_first_mask,
            excluded_path_len_mask,
            min_excluded_path_len,
            max_excluded_path_len,
            excluded_prefixes,
            excluded_prefix_first_mask,
            min_excluded_prefix_len,
            has_root_excluded_prefix,
            ..
        } = self;
        if !*has_path_exclusions {
            return false;
        }
        let pb: &[u8] = path.as_bytes();
        let plen: usize = pb.len();
        if plen >= *min_excluded_path_len
            && plen <= *max_excluded_path_len
            && (*excluded_path_len_mask & len_bit(plen)) != 0
            && (plen == 1 || mask256_contains(excluded_path_first_mask, pb[1]))
        {
            if let Some(set) = excluded_paths_set {
                if set.contains(path) {
                    return true;
                }
            } else if excluded_paths_small
                .iter()
                .any(|p: &String| p.len() == plen && p.as_str() == path)
            {
                return true;
            }
        }
        if !excluded_prefixes.is_empty() {
            if *has_root_excluded_prefix {
                return true;
            }
            if plen >= *min_excluded_prefix_len
                && mask256_contains(excluded_prefix_first_mask, pb[1])
            {
                return excluded_prefixes
                    .iter()
                    .any(|prefix: &String| path_matches_prefix(path, prefix.as_str()));
            }
        }
        false
    }

    /// Checks whether `host_no_port` is excluded by `excluded_hosts` or rejected by `allowed_hosts`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Sanitized hostname without `:port`.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the host is excluded.
    #[inline(always)]
    pub(crate) fn is_host_excluded(&self, host_no_port: &str) -> bool {
        let Self {
            allowed_hosts,
            excluded_hosts,
            ..
        } = self;
        if let Some(denylist) = excluded_hosts
            && denylist.matches(host_no_port)
        {
            return true;
        }
        if let Some(allowlist) = allowed_hosts
            && !allowlist.matches(host_no_port)
        {
            return true;
        }
        false
    }

    /// Returns a reference to the calling thread's padded telemetry stripe.
    ///
    /// # Returns
    ///
    /// - `&HstsTelemetryStripe` - Active worker thread telemetry stripe.
    #[inline(always)]
    pub(crate) fn stripe(&self) -> &HstsTelemetryStripe {
        let Self { telemetry, .. } = self;
        &telemetry[current_telemetry_stripe()]
    }
}

/// Formats a concise debug summary of [`HstsEngine`].
impl Debug for HstsEngine {
    /// Formats key compiled fields of [`HstsEngine`].
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct(DEBUG_HSTS_ENGINE)
            .field(DEBUG_FIELD_MODE, &self.inner.mode)
            .field(DEBUG_FIELD_HSTS_HEADER, &self.inner.hsts_header)
            .field(DEBUG_FIELD_REDIRECT, &self.inner.redirect_http_to_https)
            .finish()
    }
}

/// Inherent implementation of [`HstsEngine`].
impl HstsEngine {
    /// Validates `config` and compiles an immutable zero-allocation [`HstsEngine`].
    ///
    /// # Arguments
    ///
    /// - `HstsConfig` - Declarative HSTS configuration.
    ///
    /// # Returns
    ///
    /// - `Result<Self, HstsConfigError>` - Compiled engine, or validation error.
    pub fn compile(config: HstsConfig) -> Result<Self, HstsConfigError> {
        let https_port: u16 = config.get_https_port();
        if https_port == 0 {
            return Err(HstsConfigError::InvalidPort);
        }
        let max_age_secs: u64 = config.get_max_age_secs();
        let include_sub_domains: bool = config.get_include_sub_domains();
        let preload: bool = config.get_preload();
        if preload && (!include_sub_domains || max_age_secs < DEFAULT_HSTS_MAX_AGE_SECS) {
            return Err(HstsConfigError::PreloadRequirementsNotMet);
        }
        let alt_svc_header: Option<String> = match config.try_get_alt_svc() {
            Some(raw) => {
                if !is_valid_alt_svc(raw) {
                    return Err(HstsConfigError::InvalidAltSvc);
                }
                Some(raw.clone())
            }
            None => None,
        };
        let allowed_hosts: Option<HostMatcher> = compile_host_matcher(config.get_allowed_hosts())?;
        let excluded_hosts: Option<HostMatcher> =
            compile_host_matcher(config.get_excluded_hosts())?;
        let mut norm_paths: Vec<String> = Vec::with_capacity(config.get_excluded_paths().len());
        let mut excluded_path_first_mask: [u64; 4] = [0u64; 4];
        let mut excluded_path_len_mask: u64 = 0;
        let mut min_excluded_path_len: usize = usize::MAX;
        let mut max_excluded_path_len: usize = 0;
        for raw_path in config.get_excluded_paths() {
            let norm: String =
                normalize_config_path(raw_path).ok_or(HstsConfigError::InvalidPath)?;
            if !norm_paths.contains(&norm) {
                let pb: &[u8] = norm.as_bytes();
                excluded_path_len_mask |= len_bit(pb.len());
                if pb.len() < min_excluded_path_len {
                    min_excluded_path_len = pb.len();
                }
                if pb.len() > max_excluded_path_len {
                    max_excluded_path_len = pb.len();
                }
                if pb.len() >= 2 {
                    mask256_set(&mut excluded_path_first_mask, pb[1]);
                }
                norm_paths.push(norm);
            }
        }
        let (excluded_paths_small, excluded_paths_set): (
            Box<[String]>,
            Option<HashSetXxHash3_64<String>>,
        ) = if norm_paths.len() <= EXACT_SET_THRESHOLD {
            (norm_paths.into_boxed_slice(), None)
        } else {
            let mut set: HashSetXxHash3_64<String> =
                HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
            for p in norm_paths {
                set.insert(p);
            }
            (Box::new([]), Some(set))
        };
        let mut norm_prefixes: Vec<String> =
            Vec::with_capacity(config.get_excluded_prefixes().len());
        let mut excluded_prefix_first_mask: [u64; 4] = [0u64; 4];
        let mut min_excluded_prefix_len: usize = usize::MAX;
        let mut has_root_excluded_prefix: bool = false;
        for raw_prefix in config.get_excluded_prefixes() {
            let norm: String =
                normalize_config_path(raw_prefix).ok_or(HstsConfigError::InvalidPath)?;
            if !norm_prefixes.contains(&norm) {
                let pb: &[u8] = norm.as_bytes();
                if pb.len() == 1 {
                    has_root_excluded_prefix = true;
                } else {
                    mask256_set(&mut excluded_prefix_first_mask, pb[1]);
                    if pb.len() < min_excluded_prefix_len {
                        min_excluded_prefix_len = pb.len();
                    }
                }
                norm_prefixes.push(norm);
            }
        }
        let has_host_filters: bool = allowed_hosts.is_some() || excluded_hosts.is_some();
        let has_path_exclusions: bool = !excluded_paths_small.is_empty()
            || excluded_paths_set.is_some()
            || !norm_prefixes.is_empty();
        let hsts_header: String = compile_hsts_header(max_age_secs, include_sub_domains, preload);
        let telemetry: Box<[HstsTelemetryStripe; TELEMETRY_STRIPE_COUNT]> =
            Box::new(from_fn(|_: usize| HstsTelemetryStripe::default()));
        Ok(Self {
            inner: Arc::new(HstsEngineInner {
                mode: config.get_mode(),
                hsts_header,
                alt_svc_header,
                only_on_https: config.get_only_on_https(),
                skip_if_present: config.get_skip_if_present(),
                redirect_http_to_https: config.get_redirect_http_to_https(),
                redirect_status: config.get_redirect_status(),
                https_port,
                trust_proxy_headers: config.get_trust_proxy_headers(),
                allowed_hosts,
                excluded_hosts,
                has_host_filters,
                has_path_exclusions,
                excluded_paths_small,
                excluded_paths_set,
                excluded_path_first_mask,
                excluded_path_len_mask,
                min_excluded_path_len,
                max_excluded_path_len,
                excluded_prefixes: norm_prefixes.into_boxed_slice(),
                excluded_prefix_first_mask,
                min_excluded_prefix_len,
                has_root_excluded_prefix,
                telemetry,
            }),
        })
    }

    /// Returns the precompiled frozen `Strict-Transport-Security` header value.
    ///
    /// # Returns
    ///
    /// - `&str` - Precompiled header value.
    #[inline(always)]
    pub fn hsts_header_value(&self) -> &str {
        let Self { inner } = self;
        inner.hsts_header.as_str()
    }

    /// Returns the optional precompiled frozen `Alt-Svc` header value.
    ///
    /// # Returns
    ///
    /// - `Option<&str>` - Precompiled `Alt-Svc` value, if configured.
    #[inline(always)]
    pub fn alt_svc_header_value(&self) -> Option<&str> {
        let Self { inner } = self;
        inner.alt_svc_header.as_deref()
    }

    /// Returns the configured [`HstsMode`].
    ///
    /// # Returns
    ///
    /// - `HstsMode` - Active operating mode.
    #[inline(always)]
    pub fn mode(&self) -> HstsMode {
        let Self { inner } = self;
        inner.mode
    }

    /// Returns the configured [`HstsRedirectStatus`].
    ///
    /// # Returns
    ///
    /// - `HstsRedirectStatus` - Configured redirect status (`301` or `308`).
    #[inline(always)]
    pub fn redirect_status(&self) -> HstsRedirectStatus {
        let Self { inner } = self;
        inner.redirect_status
    }

    /// Evaluates an incoming request for HTTP-to-HTTPS upgrade redirection and updates telemetry.
    ///
    /// When redirecting in [`HstsMode::Enforce`], stages the sanitized HTTPS `Location` URL inside `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `HstsDecision` - Evaluation outcome.
    #[inline(always)]
    pub fn evaluate_request(&self, ctx: &mut Context) -> HstsDecision {
        let Self { inner } = self;
        if !inner.redirect_http_to_https {
            return HstsDecision::Continue;
        }
        if is_request_https(ctx, inner.trust_proxy_headers) {
            return HstsDecision::Continue;
        }
        let path: &str = ctx.get_request().get_path().as_str();
        if inner.is_path_excluded(path) {
            inner.stripe().excluded_path.fetch_add(1, Ordering::Relaxed);
            return HstsDecision::ExcludedPath;
        }
        let owned_target: Option<String> = resolve_owned_request_target(ctx);
        let (host_buf, host_len, target_len_valid): (
            [MaybeUninit<u8>; STACK_LOWER_HOST_CAP],
            usize,
            bool,
        ) = {
            let raw_host: &str = ctx.get_request().get_host().as_str();
            let Some(host_no_port) = extract_safe_host(raw_host) else {
                inner.stripe().skipped.fetch_add(1, Ordering::Relaxed);
                return HstsDecision::Skipped;
            };
            if inner.has_host_filters && inner.is_host_excluded(host_no_port) {
                inner.stripe().excluded_host.fetch_add(1, Ordering::Relaxed);
                return HstsDecision::ExcludedHost;
            }
            let target_ref: &str = match owned_target.as_deref() {
                Some(owned) => owned,
                None => ctx.get_request().get_path().as_str(),
            };
            if !is_safe_redirect_target(target_ref) {
                inner.stripe().skipped.fetch_add(1, Ordering::Relaxed);
                return HstsDecision::Skipped;
            }
            let mut hbuf: [MaybeUninit<u8>; STACK_LOWER_HOST_CAP] =
                [const { MaybeUninit::uninit() }; STACK_LOWER_HOST_CAP];
            let hb: &[u8] = host_no_port.as_bytes();
            unsafe {
                copy_nonoverlapping(hb.as_ptr(), hbuf.as_mut_ptr().cast::<u8>(), hb.len());
            }
            let tlen_ok: bool = redirect_location_len(host_no_port, inner.https_port, target_ref)
                <= MAX_REDIRECT_LOCATION_LEN;
            (hbuf, hb.len(), tlen_ok)
        };
        if !target_len_valid {
            inner.stripe().skipped.fetch_add(1, Ordering::Relaxed);
            return HstsDecision::Skipped;
        }
        if inner.mode == HstsMode::Monitor {
            inner
                .stripe()
                .monitored_plaintext
                .fetch_add(1, Ordering::Relaxed);
            return HstsDecision::MonitoredPlaintext;
        }
        let host_slice: &str = unsafe {
            from_utf8_unchecked(from_raw_parts(host_buf.as_ptr().cast::<u8>(), host_len))
        };
        match owned_target.as_deref() {
            Some(owned) => stage_redirect_location_reuse(
                ctx,
                HSTS_REDIRECT_TARGET_MAP_KEY,
                host_slice,
                inner.https_port,
                owned,
            ),
            None => {
                let mut tbuf: [MaybeUninit<u8>; STACK_WIRE_CAP] =
                    [const { MaybeUninit::uninit() }; STACK_WIRE_CAP];
                let pb: &[u8] = ctx.get_request().get_path().as_bytes();
                if pb.len() <= STACK_WIRE_CAP {
                    unsafe {
                        copy_nonoverlapping(pb.as_ptr(), tbuf.as_mut_ptr().cast::<u8>(), pb.len());
                    }
                    let path_copy: &str = unsafe {
                        from_utf8_unchecked(from_raw_parts(tbuf.as_ptr().cast::<u8>(), pb.len()))
                    };
                    stage_redirect_location_reuse(
                        ctx,
                        HSTS_REDIRECT_TARGET_MAP_KEY,
                        host_slice,
                        inner.https_port,
                        path_copy,
                    );
                } else {
                    let path_owned: String = ctx.get_request().get_path().clone();
                    stage_redirect_location_reuse(
                        ctx,
                        HSTS_REDIRECT_TARGET_MAP_KEY,
                        host_slice,
                        inner.https_port,
                        &path_owned,
                    );
                }
            }
        }
        inner.stripe().redirected.fetch_add(1, Ordering::Relaxed);
        HstsDecision::Redirected
    }

    /// Applies frozen `Strict-Transport-Security` and optional `Alt-Svc` headers to the response.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `Strict-Transport-Security` was emitted.
    #[inline(always)]
    pub fn apply_response(&self, ctx: &mut Context) -> bool {
        let Self { inner } = self;
        if inner.only_on_https && !is_request_https(ctx, inner.trust_proxy_headers) {
            inner.stripe().skipped.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let path: &str = ctx.get_request().get_path().as_str();
        if inner.is_path_excluded(path) {
            inner.stripe().excluded_path.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        if inner.has_host_filters {
            let raw_host: &str = ctx.get_request().get_host().as_str();
            let Some(host_no_port) = extract_safe_host(raw_host) else {
                inner.stripe().skipped.fetch_add(1, Ordering::Relaxed);
                return false;
            };
            if inner.is_host_excluded(host_no_port) {
                inner.stripe().excluded_host.fetch_add(1, Ordering::Relaxed);
                return false;
            }
        }
        if inner.mode == HstsMode::Monitor {
            inner.stripe().skipped.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        if ctx.get_response().get_headers().is_empty() {
            let response: &mut Response = ctx.get_mut_response();
            let stripe: &HstsTelemetryStripe = inner.stripe();
            if let Some(alt_svc) = inner.alt_svc_header.as_deref() {
                response.set_headers_batch(&[
                    (HSTS_HEADER, inner.hsts_header.as_str()),
                    (ALT_SVC_HEADER, alt_svc),
                ]);
                stripe.hsts_applied.fetch_add(1, Ordering::Relaxed);
                stripe.alt_svc_applied.fetch_add(1, Ordering::Relaxed);
            } else {
                response.set_header(HSTS_HEADER, inner.hsts_header.as_str());
                stripe.hsts_applied.fetch_add(1, Ordering::Relaxed);
            }
            return true;
        }
        let (hsts_emitted, alt_svc_emitted): (bool, bool) = upsert_hsts_response_headers(
            ctx.get_mut_response(),
            inner.hsts_header.as_str(),
            inner.alt_svc_header.as_deref(),
            inner.skip_if_present,
        );
        let stripe: &HstsTelemetryStripe = inner.stripe();
        if !hsts_emitted {
            stripe.skipped.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        stripe.hsts_applied.fetch_add(1, Ordering::Relaxed);
        if alt_svc_emitted {
            stripe.alt_svc_applied.fetch_add(1, Ordering::Relaxed);
        }
        true
    }

    /// Aggregates a point-in-time telemetry snapshot across all 32 atomic stripes.
    ///
    /// # Returns
    ///
    /// - `HstsMetricsSnapshot` - Aggregated counter snapshot.
    pub fn metrics(&self) -> HstsMetricsSnapshot {
        let Self { inner } = self;
        let mut snap: HstsMetricsSnapshot = HstsMetricsSnapshot::default();
        for stripe in inner.telemetry.iter() {
            snap.hsts_applied += stripe.hsts_applied.load(Ordering::Relaxed);
            snap.alt_svc_applied += stripe.alt_svc_applied.load(Ordering::Relaxed);
            snap.redirected += stripe.redirected.load(Ordering::Relaxed);
            snap.monitored_plaintext += stripe.monitored_plaintext.load(Ordering::Relaxed);
            snap.excluded_host += stripe.excluded_host.load(Ordering::Relaxed);
            snap.excluded_path += stripe.excluded_path.load(Ordering::Relaxed);
            snap.skipped += stripe.skipped.load(Ordering::Relaxed);
        }
        snap
    }
}

/// Process-wide lifecycle controller for [`HstsPlugin`].
impl HstsPlugin {
    /// Compiles `config` and installs the global [`HstsEngine`] used by [`HstsRequestHook`] and [`HstsResponseHook`].
    ///
    /// # Arguments
    ///
    /// - `HstsConfig` - Declarative HSTS configuration.
    ///
    /// # Returns
    ///
    /// - `Result<(), HstsConfigError>` - `Ok(())` on first installation, or `AlreadyInitialized` / validation error.
    pub fn init(config: HstsConfig) -> Result<(), HstsConfigError> {
        let engine: HstsEngine = HstsEngine::compile(config)?;
        GLOBAL_HSTS_ENGINE
            .set(engine)
            .map_err(|_: HstsEngine| HstsConfigError::AlreadyInitialized)
    }

    /// Returns a reference to the installed global [`HstsEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<&'static HstsEngine>` - Installed engine reference, or `None`.
    #[inline(always)]
    pub fn engine() -> Option<&'static HstsEngine> {
        GLOBAL_HSTS_ENGINE.get()
    }

    /// Reports whether [`HstsPlugin::init`] has installed a global engine.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when initialized.
    #[inline(always)]
    pub fn is_initialized() -> bool {
        GLOBAL_HSTS_ENGINE.get().is_some()
    }

    /// Returns a point-in-time telemetry snapshot from the global [`HstsEngine`], or zeros if uninitialized.
    ///
    /// # Returns
    ///
    /// - `HstsMetricsSnapshot` - Aggregated counters.
    pub fn metrics() -> HstsMetricsSnapshot {
        GLOBAL_HSTS_ENGINE
            .get()
            .map_or_else(HstsMetricsSnapshot::default, HstsEngine::metrics)
    }
}

/// Implements [`ServerHook`] for [`HstsRequestHook`].
impl ServerHook for HstsRequestHook {
    /// Constructs the request hook instance.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active stream.
    /// - `&mut Context` - Active context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Zero-future synchronous fast path passing HTTPS, excluded, and monitored requests without
    /// async state machines; only defers to [`Self::handle`] when emitting a plaintext HTTP redirect.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active stream.
    /// - `&mut Context` - Active context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` synchronously, or `None` to transmit the redirect response.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = GLOBAL_HSTS_ENGINE.get() else {
            return Some(Status::Continue);
        };
        match engine.evaluate_request(ctx) {
            HstsDecision::Redirected => None,
            HstsDecision::Continue
            | HstsDecision::MonitoredPlaintext
            | HstsDecision::ExcludedHost
            | HstsDecision::ExcludedPath
            | HstsDecision::Skipped => Some(Status::Continue),
        }
    }

    /// Transmits the staged HTTP-to-HTTPS redirect response (`301` or `308`) onto `stream`.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active stream.
    /// - `&mut Context` - Active context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Reject` after sending the redirect, or `Status::Continue` when transparent.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(engine) = GLOBAL_HSTS_ENGINE.get() else {
            return Status::Continue;
        };
        let mut loc_buf: [MaybeUninit<u8>; STACK_WIRE_CAP] =
            [const { MaybeUninit::uninit() }; STACK_WIRE_CAP];
        let loc_copy: Option<Result<usize, String>> =
            find_attr_ref(ctx.get_attributes(), HSTS_REDIRECT_TARGET_MAP_KEY)
                .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<String>())
                .map(|s: &String| {
                    let bytes: &[u8] = s.as_bytes();
                    if bytes.len() <= STACK_WIRE_CAP {
                        // SAFETY: `bytes.len() <= STACK_WIRE_CAP` and `s` is valid UTF-8.
                        unsafe {
                            copy_nonoverlapping(
                                bytes.as_ptr(),
                                loc_buf.as_mut_ptr().cast::<u8>(),
                                bytes.len(),
                            );
                        }
                        Ok(bytes.len())
                    } else {
                        Err(s.clone())
                    }
                });
        let Some(staged) = loc_copy else {
            return Status::Continue;
        };
        match staged {
            Ok(len) => {
                // SAFETY: First `len` bytes of `loc_buf` were copied from a valid UTF-8 `String`.
                let location: &str = unsafe {
                    from_utf8_unchecked(from_raw_parts(loc_buf.as_ptr().cast::<u8>(), len))
                };
                send_redirect_response(engine.redirect_status(), location, stream, ctx).await;
            }
            Err(owned) => {
                send_redirect_response(engine.redirect_status(), &owned, stream, ctx).await;
            }
        }
        Status::Reject
    }
}

/// Implements [`ServerHook`] for [`HstsResponseHook`].
impl ServerHook for HstsResponseHook {
    /// Constructs the response hook instance.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active stream.
    /// - `&mut Context` - Active context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Zero-future synchronous fast path emitting frozen `Strict-Transport-Security` and `Alt-Svc` headers.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active stream.
    /// - `&mut Context` - Active context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        if let Some(engine) = GLOBAL_HSTS_ENGINE.get() {
            let _: bool = engine.apply_response(ctx);
        }
        Some(Status::Continue)
    }

    /// Fallback async entry point delegating to [`HstsEngine::apply_response`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active stream.
    /// - `&mut Context` - Active context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always `Status::Continue`.
    async fn handle(self, _: &mut Stream, ctx: &mut Context) -> Status {
        if let Some(engine) = GLOBAL_HSTS_ENGINE.get() {
            let _: bool = engine.apply_response(ctx);
        }
        Status::Continue
    }
}
