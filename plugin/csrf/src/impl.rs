use super::*;

/// Inherent implementation of [`CsrfSameSite`].
impl CsrfSameSite {
    /// Returns the RFC 6265 `SameSite` attribute value token.
    ///
    /// # Returns
    ///
    /// - `&'static str` - `"Strict"`, `"Lax"`, or `"None"`.
    #[inline(always)]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Strict => COOKIE_SAME_SITE_STRICT,
            Self::Lax => COOKIE_SAME_SITE_LAX,
            Self::None => COOKIE_SAME_SITE_NONE,
        }
    }
}

/// Inherent implementation of [`CsrfOutcome`].
impl CsrfOutcome {
    /// Returns `true` when this outcome represents an allowed request.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` for `AllowSafe`, `AllowExempt`, or `AllowToken`.
    #[inline(always)]
    pub fn is_allowed(&self) -> bool {
        matches!(self, Self::AllowSafe | Self::AllowExempt | Self::AllowToken)
    }

    /// Returns a stable snake-case string identifier for logging and metrics labels.
    ///
    /// # Returns
    ///
    /// - `&'static str` - Canonical outcome label.
    #[inline(always)]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::AllowSafe => OUTCOME_ALLOW_SAFE,
            Self::AllowExempt => OUTCOME_ALLOW_EXEMPT,
            Self::AllowToken => OUTCOME_ALLOW_TOKEN,
            Self::BlockedMissing => OUTCOME_BLOCKED_MISSING,
            Self::BlockedMismatch => OUTCOME_BLOCKED_MISMATCH,
            Self::BlockedOrigin => OUTCOME_BLOCKED_ORIGIN,
        }
    }
}

/// Formatting for [`CsrfOutcome`].
impl Display for CsrfOutcome {
    /// Writes the canonical snake-case outcome label.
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

/// Default construction for [`CsrfMetrics`].
impl Default for CsrfMetrics {
    /// Allocates 32 zeroed cache-line-aligned telemetry stripes.
    ///
    /// # Returns
    ///
    /// - `Self` - Initialized sharded telemetry container.
    fn default() -> Self {
        Self {
            stripes: Box::new(from_fn(|_: usize| CsrfMetricStripe::default())),
        }
    }
}

/// Inherent lock-free telemetry helpers for [`CsrfMetrics`].
impl CsrfMetrics {
    /// Records one [`CsrfOutcome`] using relaxed atomic increment on the thread's stripe.
    ///
    /// # Arguments
    ///
    /// - `CsrfOutcome` - Outcome to record.
    #[inline(always)]
    pub(crate) fn record(&self, outcome: CsrfOutcome) {
        let Self { stripes } = self;
        let stripe: &CsrfMetricStripe = &stripes[current_csrf_stripe()];
        let counter: &AtomicU64 = match outcome {
            CsrfOutcome::AllowSafe => &stripe.allowed_safe,
            CsrfOutcome::AllowToken => &stripe.allowed_token,
            CsrfOutcome::AllowExempt => &stripe.allowed_exempt,
            CsrfOutcome::BlockedMissing => &stripe.blocked_missing,
            CsrfOutcome::BlockedMismatch => &stripe.blocked_mismatch,
            CsrfOutcome::BlockedOrigin => &stripe.blocked_origin,
        };
        let _: u64 = counter.fetch_add(1, Ordering::Relaxed);
    }

    /// Captures a point-in-time [`CsrfMetricsSnapshot`].
    ///
    /// # Returns
    ///
    /// - `CsrfMetricsSnapshot` - Snapshot of all six telemetry counters.
    #[inline]
    pub(crate) fn snapshot(&self) -> CsrfMetricsSnapshot {
        let Self { stripes } = self;
        let mut allowed_safe: u64 = 0;
        let mut allowed_token: u64 = 0;
        let mut allowed_exempt: u64 = 0;
        let mut blocked_missing: u64 = 0;
        let mut blocked_mismatch: u64 = 0;
        let mut blocked_origin: u64 = 0;
        for stripe in stripes.iter() {
            allowed_safe += stripe.allowed_safe.load(Ordering::Relaxed);
            allowed_token += stripe.allowed_token.load(Ordering::Relaxed);
            allowed_exempt += stripe.allowed_exempt.load(Ordering::Relaxed);
            blocked_missing += stripe.blocked_missing.load(Ordering::Relaxed);
            blocked_mismatch += stripe.blocked_mismatch.load(Ordering::Relaxed);
            blocked_origin += stripe.blocked_origin.load(Ordering::Relaxed);
        }
        CsrfMetricsSnapshot {
            allowed_safe,
            allowed_token,
            allowed_exempt,
            blocked_missing,
            blocked_mismatch,
            blocked_origin,
        }
    }
}

/// Default construction for [`CsrfConfig`].
impl Default for CsrfConfig {
    /// Builds a strict default [`CsrfConfig`] with Fetch Metadata, Origin checks, and double-submit cookies enabled.
    fn default() -> Self {
        Self {
            secret: Vec::new(),
            mode: CsrfMode::Block,
            safe_methods: vec![Method::Get, Method::Head, Method::Options, Method::Trace],
            trusted_origins: Vec::new(),
            exempt_prefixes: Vec::new(),
            cookie_name: DEFAULT_CSRF_COOKIE_NAME.to_owned(),
            header_name: DEFAULT_CSRF_HEADER_NAME.to_owned(),
            form_field_name: DEFAULT_CSRF_FORM_FIELD_NAME.to_owned(),
            check_fetch_metadata: true,
            allow_same_site: false,
            check_origin: true,
            check_form_body: true,
            auto_issue_cookie: true,
            cookie_secure: true,
            cookie_http_only: false,
            cookie_same_site: CsrfSameSite::Lax,
            cookie_path: DEFAULT_CSRF_COOKIE_PATH.to_owned(),
            cookie_domain: None,
            cookie_max_age_secs: None,
            reject_status: DEFAULT_CSRF_REJECT_STATUS,
            reject_content_type: DEFAULT_CSRF_REJECT_CONTENT_TYPE.to_owned(),
            reject_body: DEFAULT_CSRF_REJECT_BODY.to_vec(),
        }
    }
}

/// Fluent builder methods for [`CsrfConfig`].
impl CsrfConfig {
    /// Constructs a [`CsrfConfig`] initialized with `secret` for HKDF-HMAC-SHA256 signing.
    ///
    /// # Arguments
    ///
    /// - `S` - Master secret bytes convertible into `Vec<u8>`.
    ///
    /// # Returns
    ///
    /// - `Self` - Configured [`CsrfConfig`] ready for customization or plugin initialization.
    pub fn new<S>(secret: S) -> Self
    where
        S: Into<Vec<u8>>,
    {
        Self {
            secret: secret.into(),
            ..Self::default()
        }
    }

    /// Sets the enforcement mode (`Block` or `Monitor`).
    ///
    /// # Arguments
    ///
    /// - `CsrfMode` - Enforcement mode.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_mode(mut self, mode: CsrfMode) -> Self {
        self.set_mode(mode);
        self
    }

    /// Replaces the list of safe HTTP methods exempted from CSRF verification.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator yielding safe [`Method`] values.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_safe_methods<I>(mut self, methods: I) -> Self
    where
        I: IntoIterator<Item = Method>,
    {
        self.set_safe_methods(methods.into_iter().collect());
        self
    }

    /// Sets the explicitly trusted browser origins (`O(1)` lookup).
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator yielding trusted origin strings (for example `"https://app.example.com"`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_trusted_origins<I, S>(mut self, origins: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.set_trusted_origins(origins.into_iter().map(Into::into).collect());
        self
    }

    /// Sets segment-bounded path prefixes exempted from CSRF verification.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator yielding path prefixes (for example `"/webhooks"`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_exempt_prefixes<I, S>(mut self, prefixes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.set_exempt_prefixes(prefixes.into_iter().map(Into::into).collect());
        self
    }

    /// Sets the CSRF cookie name.
    ///
    /// # Arguments
    ///
    /// - `S` - Cookie name string.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_cookie_name<S>(mut self, name: S) -> Self
    where
        S: Into<String>,
    {
        self.set_cookie_name(name.into());
        self
    }

    /// Sets the HTTP request header name carrying the submitted CSRF token.
    ///
    /// # Arguments
    ///
    /// - `S` - Header name string.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_header_name<S>(mut self, name: S) -> Self
    where
        S: Into<String>,
    {
        self.set_header_name(name.into());
        self
    }

    /// Sets the URL-encoded form body field name carrying the fallback CSRF token.
    ///
    /// # Arguments
    ///
    /// - `S` - Form field name string.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_form_field_name<S>(mut self, name: S) -> Self
    where
        S: Into<String>,
    {
        self.set_form_field_name(name.into());
        self
    }

    /// Enables or disables Fetch Metadata (`Sec-Fetch-Site`) verification.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to enforce `Sec-Fetch-Site`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_check_fetch_metadata(mut self, enabled: bool) -> Self {
        self.set_check_fetch_metadata(enabled);
        self
    }

    /// Allows or rejects `Sec-Fetch-Site: same-site` requests when Fetch Metadata is enabled.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to permit `same-site` requests.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_allow_same_site(mut self, allow: bool) -> Self {
        self.set_allow_same_site(allow);
        self
    }

    /// Enables or disables `Origin` / `Referer` verification.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to enforce `Origin` and `Referer` checks.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_check_origin(mut self, enabled: bool) -> Self {
        self.set_check_origin(enabled);
        self
    }

    /// Enables or disables URL-encoded form body fallback token extraction.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to check `application/x-www-form-urlencoded` bodies when the header is absent.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_check_form_body(mut self, enabled: bool) -> Self {
        self.set_check_form_body(enabled);
        self
    }

    /// Enables or disables automatic `Set-Cookie` issuance in [`CsrfResponseHook`].
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to automatically issue a signed CSRF cookie on responses.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_auto_issue_cookie(mut self, enabled: bool) -> Self {
        self.set_auto_issue_cookie(enabled);
        self
    }

    /// Configures `Secure`, `HttpOnly`, `SameSite`, and `Path` attributes on auto-issued cookies.
    ///
    /// # Arguments
    ///
    /// - `bool` - Emit `Secure`.
    /// - `bool` - Emit `HttpOnly`.
    /// - `CsrfSameSite` - `SameSite` policy.
    /// - `S` - Cookie `Path` value.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_cookie_attributes<S>(
        mut self,
        secure: bool,
        http_only: bool,
        same_site: CsrfSameSite,
        path: S,
    ) -> Self
    where
        S: Into<String>,
    {
        self.set_cookie_secure(secure);
        self.set_cookie_http_only(http_only);
        self.set_cookie_same_site(same_site);
        self.set_cookie_path(path.into());
        self
    }

    /// Sets an optional `Domain` attribute on auto-issued CSRF cookies.
    ///
    /// # Arguments
    ///
    /// - `Option<String>` - Optional cookie domain.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_cookie_domain(mut self, domain: Option<String>) -> Self {
        self.set_cookie_domain(domain);
        self
    }

    /// Sets an optional `Max-Age` attribute (in seconds) on auto-issued CSRF cookies.
    ///
    /// # Arguments
    ///
    /// - `Option<u64>` - Optional `Max-Age` in seconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_cookie_max_age_secs(mut self, max_age_secs: Option<u64>) -> Self {
        self.set_cookie_max_age_secs(max_age_secs);
        self
    }

    /// Configures the HTTP status code, `Content-Type`, and body emitted on rejected requests.
    ///
    /// # Arguments
    ///
    /// - `usize` - Rejection HTTP status code.
    /// - `C` - Rejection `Content-Type` header value.
    /// - `B` - Rejection response body bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_reject_response<C, B>(mut self, status: usize, content_type: C, body: B) -> Self
    where
        C: Into<String>,
        B: Into<Vec<u8>>,
    {
        self.set_reject_status(status);
        self.set_reject_content_type(content_type.into());
        self.set_reject_body(body.into());
        self
    }
}

/// Core cryptography, token masking, evaluation, and singleton APIs for [`CsrfPlugin`].
impl CsrfPlugin {
    /// Initializes the process-wide [`CsrfPlugin`] singleton once.
    ///
    /// # Arguments
    ///
    /// - `CsrfConfig` - CSRF protection configuration.
    ///
    /// # Returns
    ///
    /// - `&'static Self` - Reference to the initialized singleton.
    pub fn init(config: CsrfConfig) -> &'static Self {
        CSRF_PLUGIN.get_or_init(|| Self::new(config))
    }

    /// Returns the active process-wide [`CsrfPlugin`] singleton if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<&'static Self>` - Active plugin instance, or `None` when unconfigured.
    #[inline(always)]
    pub fn get() -> Option<&'static Self> {
        CSRF_PLUGIN.get()
    }

    /// Compiles a standalone [`CsrfPlugin`] instance from `config` with precomputed HKDF-HMAC-SHA256 midstates.
    ///
    /// # Arguments
    ///
    /// - `CsrfConfig` - CSRF protection configuration.
    ///
    /// # Returns
    ///
    /// - `Self` - Compiled zero-allocation CSRF engine.
    pub fn new(config: CsrfConfig) -> Self {
        let derived_key: [u8; 32] =
            Self::hkdf_sha256(CSRF_HKDF_SALT, config.get_secret(), CSRF_HKDF_INFO);
        let signing_key: HmacSha256Key = precompute_hmac_sha256_key(&derived_key);
        let mut safe_methods_mask: u16 = 0;
        for method in config.get_safe_methods() {
            safe_methods_mask |= method_bit(method);
        }
        let mut trusted_origins_set: HashSetXxHash3_64<String> =
            HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
        for origin in config.get_trusted_origins() {
            let trimmed: &str = origin.trim();
            if !trimmed.is_empty() {
                let _: bool = trusted_origins_set.insert(trimmed.to_ascii_lowercase());
            }
        }
        let mut trusted_origins_len_mask: u64 = 0;
        let trusted_origins_small: Option<Arc<[String]>> = if !trusted_origins_set.is_empty()
            && trusted_origins_set.len() <= TRUSTED_ORIGIN_SMALL_LIMIT
        {
            let items: Vec<String> = trusted_origins_set.iter().cloned().collect();
            for item in &items {
                trusted_origins_len_mask |= 1u64 << item.len().min(63);
            }
            Some(Arc::from(items))
        } else {
            None
        };
        let mut exempt_prefixes: Vec<String> = config
            .get_exempt_prefixes()
            .iter()
            .map(|p: &String| p.trim().to_owned())
            .filter(|p: &String| !p.is_empty())
            .collect();
        exempt_prefixes.sort();
        exempt_prefixes.dedup();
        let (exempt_first_mask, has_root_exempt): ([u64; 4], bool) =
            build_exempt_mask(&exempt_prefixes);
        let header_lower: String = config.get_header_name().trim().to_ascii_lowercase();
        let cookie_name_valid: bool = is_valid_cookie_name(config.get_cookie_name());
        let mut set_cookie_suffix: String = String::new();
        let cookie_path: &str = config.get_cookie_path();
        if !cookie_path.is_empty() && is_valid_header_value(cookie_path) {
            set_cookie_suffix.push_str(COOKIE_ATTR_SEP);
            set_cookie_suffix.push_str(COOKIE_PATH);
            set_cookie_suffix.push(COOKIE_KV_DELIMITER);
            set_cookie_suffix.push_str(cookie_path);
        }
        if let Some(domain) = config.get_cookie_domain()
            && !domain.is_empty()
            && is_valid_header_value(&domain)
        {
            set_cookie_suffix.push_str(COOKIE_ATTR_SEP);
            set_cookie_suffix.push_str(COOKIE_DOMAIN);
            set_cookie_suffix.push(COOKIE_KV_DELIMITER);
            set_cookie_suffix.push_str(&domain);
        }
        if let Some(max_age) = config.get_cookie_max_age_secs() {
            set_cookie_suffix.push_str(COOKIE_ATTR_SEP);
            set_cookie_suffix.push_str(COOKIE_MAX_AGE);
            set_cookie_suffix.push(COOKIE_KV_DELIMITER);
            set_cookie_suffix.push_str(&max_age.to_string());
        }
        if config.get_cookie_secure() {
            set_cookie_suffix.push_str(COOKIE_ATTR_SEP);
            set_cookie_suffix.push_str(COOKIE_SECURE);
        }
        if config.get_cookie_http_only() {
            set_cookie_suffix.push_str(COOKIE_ATTR_SEP);
            set_cookie_suffix.push_str(COOKIE_HTTP_ONLY);
        }
        set_cookie_suffix.push_str(COOKIE_ATTR_SEP);
        set_cookie_suffix.push_str(COOKIE_SAME_SITE);
        set_cookie_suffix.push(COOKIE_KV_DELIMITER);
        set_cookie_suffix.push_str(config.get_cookie_same_site().as_str());
        let prebuilt_reject_wire: Arc<[u8]> = build_prebuilt_reject_wire(
            config.get_reject_status(),
            config.get_reject_content_type(),
            config.get_reject_body(),
        );
        Self {
            safe_methods_mask,
            cookie_name_valid,
            has_root_exempt,
            trusted_origins_len_mask,
            exempt_first_mask,
            signing_key,
            trusted_origins_small,
            trusted_origins_set,
            exempt_prefixes: Arc::from(exempt_prefixes),
            header_lower,
            set_cookie_suffix,
            prebuilt_reject_wire,
            metrics: Arc::new(CsrfMetrics::default()),
            config,
        }
    }

    /// Returns a reference to the underlying [`CsrfConfig`].
    ///
    /// # Returns
    ///
    /// - `&CsrfConfig` - Active configuration.
    #[inline(always)]
    pub fn get_config(&self) -> &CsrfConfig {
        let Self { config, .. } = self;
        config
    }

    /// Computes a pure-Rust FIPS 180-4 SHA-256 digest (SIMD-accelerated on ARMv8 `sha2`).
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Input message bytes.
    ///
    /// # Returns
    ///
    /// - `[u8; 32]` - 256-bit SHA-256 digest.
    #[inline]
    pub fn sha256(data: &[u8]) -> [u8; 32] {
        sha256_finalize_from_state(SHA256_INIT, data, 0)
    }

    /// Computes a pure-Rust RFC 4231 HMAC-SHA256 authentication tag.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Secret key bytes.
    /// - `&[u8]` - Message bytes.
    ///
    /// # Returns
    ///
    /// - `[u8; 32]` - 256-bit HMAC-SHA256 tag.
    #[inline]
    pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
        let pre: HmacSha256Key = precompute_hmac_sha256_key(key);
        hmac_sha256_with_key(&pre, data)
    }

    /// Derives a 32-byte key using RFC 5869 HKDF-SHA256 (Extract + 1-block Expand).
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Optional salt bytes (empty uses 32 zero bytes per RFC 5869 §2.2).
    /// - `&[u8]` - Input keying material (`IKM`).
    /// - `&[u8]` - Context and application-specific `info` bytes.
    ///
    /// # Returns
    ///
    /// - `[u8; 32]` - 32-byte derived output keying material (`OKM`).
    pub fn hkdf_sha256(salt: &[u8], ikm: &[u8], info: &[u8]) -> [u8; 32] {
        let prk: [u8; 32] = if salt.is_empty() {
            let zero_salt: [u8; 32] = [0u8; 32];
            Self::hmac_sha256(&zero_salt, ikm)
        } else {
            Self::hmac_sha256(salt, ikm)
        };
        let mut expand_input: Vec<u8> = Vec::with_capacity(info.len() + 1);
        expand_input.extend_from_slice(info);
        expand_input.push(1u8);
        Self::hmac_sha256(&prk, &expand_input)
    }

    /// Compares two byte slices in constant time using 16-byte NEON/SSE2 SIMD XOR accumulation.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Left byte slice.
    /// - `&[u8]` - Right byte slice.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when both slices have identical length and contents.
    #[inline]
    pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
        let len: usize = a.len();
        if len != b.len() {
            return false;
        }
        let mut idx: usize = 0;
        let mut diff: u8 = 0;
        #[cfg(target_arch = "aarch64")]
        unsafe {
            let ap: *const u8 = a.as_ptr();
            let bp: *const u8 = b.as_ptr();
            let mut acc: uint8x16_t = vdupq_n_u8(0);
            while idx + 16 <= len {
                let va: uint8x16_t = vld1q_u8(ap.add(idx));
                let vb: uint8x16_t = vld1q_u8(bp.add(idx));
                acc = vorrq_u8(acc, veorq_u8(va, vb));
                idx += 16;
            }
            diff |= vmaxvq_u8(acc);
        }
        #[cfg(target_arch = "x86_64")]
        unsafe {
            let ap: *const u8 = a.as_ptr();
            let bp: *const u8 = b.as_ptr();
            let mut acc: __m128i = _mm_setzero_si128();
            while idx + 16 <= len {
                let va: __m128i = _mm_loadu_si128(ap.add(idx).cast::<__m128i>());
                let vb: __m128i = _mm_loadu_si128(bp.add(idx).cast::<__m128i>());
                acc = _mm_or_si128(acc, _mm_xor_si128(va, vb));
                idx += 16;
            }
            if _mm_movemask_epi8(_mm_cmpeq_epi8(acc, _mm_setzero_si128())) != 0xFFFF {
                diff |= 1;
            }
        }
        while idx < len {
            diff |= a[idx] ^ b[idx];
            idx += 1;
        }
        diff == 0
    }

    /// Issues a canonical HKDF-HMAC-SHA256 signed CSRF token (`"<nonce>.<64-hex-mac>"`) for `nonce`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Caller-supplied nonce string.
    ///
    /// # Returns
    ///
    /// - `String` - Signed canonical CSRF token.
    pub fn issue_token(&self, nonce: &str) -> String {
        let Self { signing_key, .. } = self;
        let mac: [u8; 32] = hmac_sha256_with_key(signing_key, nonce.as_bytes());
        let hex: [u8; 64] = encode_hex_32_stack(&mac);
        let nlen: usize = nonce.len();
        let total: usize = nlen + 1 + UNMASKED_MAC_HEX_LEN;
        let mut out: Vec<u8> = Vec::with_capacity(total);
        // SAFETY: `nonce` is valid UTF-8 and `hex` contains only ASCII hex digits.
        unsafe {
            let dst: *mut u8 = out.as_mut_ptr();
            copy_nonoverlapping(nonce.as_ptr(), dst, nlen);
            dst.add(nlen).write(BYTE_DOT);
            copy_nonoverlapping(hex.as_ptr(), dst.add(nlen + 1), UNMASKED_MAC_HEX_LEN);
            out.set_len(total);
            String::from_utf8_unchecked(out)
        }
    }

    /// Generates a fresh unique nonce and issues a canonical signed CSRF token.
    ///
    /// # Returns
    ///
    /// - `String` - Freshly generated signed CSRF token.
    pub fn issue_random_token(&self) -> String {
        let Self { signing_key, .. } = self;
        let nonce: String = generate_nonce_hex(signing_key);
        self.issue_token(&nonce)
    }

    /// Applies a 32-byte BREACH XOR mask to a canonical signed CSRF token (`"<nonce>.<64-hex-mask><64-hex-xored>"`).
    ///
    /// # Arguments
    ///
    /// - `&str` - Canonical unmasked token (`"<nonce>.<64-hex-mac>"`).
    /// - `&[u8; 32]` - 32-byte per-response random XOR mask.
    ///
    /// # Returns
    ///
    /// - `Option<String>` - Masked token string, or `None` if `token` is malformed.
    pub fn mask_token(token: &str, mask: &[u8; 32]) -> Option<String> {
        let (nonce, mac): (&str, [u8; 32]) = parse_and_unmask_token(token)?;
        let mut xored: [u8; 32] = [0u8; 32];
        for i in 0..32usize {
            xored[i] = mac[i] ^ mask[i];
        }
        let mask_hex: [u8; 64] = encode_hex_32_stack(mask);
        let xored_hex: [u8; 64] = encode_hex_32_stack(&xored);
        let mut out: String = String::with_capacity(nonce.len() + 1 + MASKED_MAC_HEX_LEN);
        out.push_str(nonce);
        out.push(BYTE_DOT as char);
        // SAFETY: `encode_hex_32_stack` emits only ASCII hex digits `0-9a-f`.
        out.push_str(unsafe { from_utf8_unchecked(&mask_hex) });
        // SAFETY: `encode_hex_32_stack` emits only ASCII hex digits `0-9a-f`.
        out.push_str(unsafe { from_utf8_unchecked(&xored_hex) });
        Some(out)
    }

    /// Unmasks a BREACH-masked (or already canonical) CSRF token back to `"<nonce>.<64-hex-mac>"`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Masked or canonical CSRF token.
    ///
    /// # Returns
    ///
    /// - `Option<String>` - Canonical unmasked token, or `None` if malformed.
    pub fn unmask_token(token: &str) -> Option<String> {
        let (nonce, mac): (&str, [u8; 32]) = parse_and_unmask_token(token)?;
        let mac_hex: [u8; 64] = encode_hex_32_stack(&mac);
        let mut out: String = String::with_capacity(nonce.len() + 1 + UNMASKED_MAC_HEX_LEN);
        out.push_str(nonce);
        out.push(BYTE_DOT as char);
        // SAFETY: `encode_hex_32_stack` emits only ASCII hex digits `0-9a-f`.
        out.push_str(unsafe { from_utf8_unchecked(&mac_hex) });
        Some(out)
    }

    /// Directly issues a BREACH-masked signed CSRF token for `nonce` and `mask`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Caller-supplied nonce string.
    /// - `&[u8; 32]` - 32-byte per-response XOR mask.
    ///
    /// # Returns
    ///
    /// - `String` - Masked signed CSRF token.
    pub fn issue_masked_token(&self, nonce: &str, mask: &[u8; 32]) -> String {
        let Self { signing_key, .. } = self;
        let mac: [u8; 32] = hmac_sha256_with_key(signing_key, nonce.as_bytes());
        let xored: [u8; 32] = xor_32(&mac, mask);
        let mask_hex: [u8; 64] = encode_hex_32_stack(mask);
        let xored_hex: [u8; 64] = encode_hex_32_stack(&xored);
        let mut out: String = String::with_capacity(nonce.len() + 1 + MASKED_MAC_HEX_LEN);
        out.push_str(nonce);
        out.push(BYTE_DOT as char);
        // SAFETY: `encode_hex_32_stack` emits only ASCII hex digits `0-9a-f`.
        out.push_str(unsafe { from_utf8_unchecked(&mask_hex) });
        // SAFETY: `encode_hex_32_stack` emits only ASCII hex digits `0-9a-f`.
        out.push_str(unsafe { from_utf8_unchecked(&xored_hex) });
        out
    }

    /// Verifies an unmasked or BREACH-masked CSRF token against this plugin's HKDF signing key in constant time without heap allocation.
    ///
    /// # Arguments
    ///
    /// - `&str` - Candidate unmasked or masked CSRF token.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the token signature is valid.
    #[inline]
    pub fn verify_token(&self, token: &str) -> bool {
        let Self { signing_key, .. } = self;
        let Some((nonce, mac)) = parse_and_unmask_token(token) else {
            return false;
        };
        let expected: [u8; 32] = hmac_sha256_with_key(signing_key, nonce.as_bytes());
        constant_time_eq_32(&mac, &expected)
    }

    /// Verifies that a double-submit cookie token and submitted header/form token are both validly signed and represent the same underlying `(nonce, mac)` in constant time.
    ///
    /// # Arguments
    ///
    /// - `&str` - Token extracted from the CSRF cookie.
    /// - `&str` - Token extracted from the request header or form body (canonical or BREACH-masked).
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when both tokens verify and match in constant time.
    #[inline]
    pub fn tokens_match(&self, cookie_token: &str, submitted_token: &str) -> bool {
        let Self { signing_key, .. } = self;
        let Some((cookie_nonce, cookie_mac)) = parse_and_unmask_token(cookie_token) else {
            return false;
        };
        let Some((submitted_nonce, submitted_mac)) =
            parse_and_unmask_token_unchecked_nonce(submitted_token)
        else {
            return false;
        };
        if !Self::constant_time_eq(cookie_nonce.as_bytes(), submitted_nonce.as_bytes()) {
            return false;
        }
        if !constant_time_eq_32(&cookie_mac, &submitted_mac) {
            return false;
        }
        let expected: [u8; 32] = hmac_sha256_with_key(signing_key, cookie_nonce.as_bytes());
        constant_time_eq_32(&cookie_mac, &expected)
    }

    /// Formats a `Set-Cookie` header value carrying `token` with all configured cookie attributes.
    ///
    /// # Arguments
    ///
    /// - `&str` - Signed CSRF token value.
    ///
    /// # Returns
    ///
    /// - `String` - Formatted `Set-Cookie` header value.
    pub fn build_set_cookie_header(&self, token: &str) -> String {
        let Self {
            config,
            set_cookie_suffix,
            ..
        } = self;
        let cookie_name: &str = config.get_cookie_name();
        let mut out: String =
            String::with_capacity(cookie_name.len() + 1 + token.len() + set_cookie_suffix.len());
        out.push_str(cookie_name);
        out.push(COOKIE_KV_DELIMITER);
        out.push_str(token);
        out.push_str(set_cookie_suffix);
        out
    }

    /// Returns a point-in-time snapshot of all lock-free CSRF telemetry counters.
    ///
    /// # Returns
    ///
    /// - `CsrfMetricsSnapshot` - Current counter values.
    #[inline]
    pub fn metrics_snapshot(&self) -> CsrfMetricsSnapshot {
        let Self { metrics, .. } = self;
        metrics.snapshot()
    }

    /// Stores `outcome` in `ctx` attributes under [`ATTR_CSRF_OUTCOME`].
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    /// - `CsrfOutcome` - Outcome to attach.
    #[inline]
    pub fn put_outcome(ctx: &mut Context, outcome: CsrfOutcome) {
        let table: &[ArcAnySendSync; 6] = CSRF_OUTCOME_ATTRS.get_or_init(|| {
            [
                Arc::new(CsrfOutcome::AllowSafe),
                Arc::new(CsrfOutcome::AllowExempt),
                Arc::new(CsrfOutcome::AllowToken),
                Arc::new(CsrfOutcome::BlockedOrigin),
                Arc::new(CsrfOutcome::BlockedMissing),
                Arc::new(CsrfOutcome::BlockedMismatch),
            ]
        });
        let idx: usize = match outcome {
            CsrfOutcome::AllowSafe => 0,
            CsrfOutcome::AllowExempt => 1,
            CsrfOutcome::AllowToken => 2,
            CsrfOutcome::BlockedOrigin => 3,
            CsrfOutcome::BlockedMissing => 4,
            CsrfOutcome::BlockedMismatch => 5,
        };
        let value_ref: &ArcAnySendSync = &table[idx];
        if let Some(slot) = find_attr_mut(ctx.get_mut_attributes(), ATTR_CSRF_OUTCOME) {
            if !Arc::ptr_eq(slot, value_ref) {
                *slot = Arc::clone(value_ref);
            }
            return;
        }
        let _: Option<ArcAnySendSync> = ctx
            .get_mut_attributes()
            .insert(ATTR_CSRF_OUTCOME.to_owned(), Arc::clone(value_ref));
    }

    /// Reads the recorded [`CsrfOutcome`] from `ctx` attributes, if present.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<CsrfOutcome>` - Recorded evaluation outcome, if any.
    #[inline]
    pub fn get_outcome(ctx: &Context) -> Option<CsrfOutcome> {
        find_attr_ref(ctx.get_attributes(), ATTR_CSRF_OUTCOME)
            .and_then(|raw: &ArcAnySendSync| raw.downcast_ref::<CsrfOutcome>().copied())
    }

    /// Checks whether `origin` is trusted using the small flat slice when available or the hash set otherwise.
    ///
    /// # Arguments
    ///
    /// - `&str` - Trimmed candidate origin string.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `origin` matches a configured trusted origin.
    #[inline(always)]
    fn matches_trusted_origin(&self, origin: &str) -> bool {
        let Self {
            trusted_origins_small,
            trusted_origins_len_mask,
            trusted_origins_set,
            ..
        } = self;
        if let Some(small) = trusted_origins_small {
            let olen: usize = origin.len();
            if (*trusted_origins_len_mask & (1u64 << olen.min(63))) == 0 {
                return false;
            }
            for item in small.iter() {
                if item.len() == olen && item.eq_ignore_ascii_case(origin) {
                    return true;
                }
            }
            return false;
        }
        is_trusted_origin(trusted_origins_set, origin)
    }

    /// Evaluates Fetch Metadata (`Sec-Fetch-Site`) and `Origin`/`Referer` headers in `O(1)` from pre-scanned headers.
    ///
    /// # Arguments
    ///
    /// - `&CsrfRequestHeaders<'_>` - Single-pass extracted request headers.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when origin checks pass; `false` when the request must be blocked with `BlockedOrigin`.
    fn verify_origin_and_fetch_metadata(&self, headers: &CsrfRequestHeaders<'_>) -> bool {
        let Self {
            config,
            trusted_origins_set,
            ..
        } = self;
        let origin_header: Option<&str> = headers.origin;
        if config.get_check_fetch_metadata()
            && let Some(site) = headers.sec_fetch_site
        {
            let site_trimmed: &str = site.trim();
            match site_trimmed.len() {
                11 if site_trimmed.eq_ignore_ascii_case(FETCH_SITE_SAME_ORIGIN) => {}
                4 if site_trimmed.eq_ignore_ascii_case(FETCH_SITE_NONE) => {}
                9 if site_trimmed.eq_ignore_ascii_case(FETCH_SITE_SAME_SITE) => {
                    if !config.get_allow_same_site()
                        && !origin_header.is_some_and(|o: &str| self.matches_trusted_origin(o))
                    {
                        return false;
                    }
                }
                10 if site_trimmed.eq_ignore_ascii_case(FETCH_SITE_CROSS_SITE) => {
                    if !origin_header.is_some_and(|o: &str| self.matches_trusted_origin(o)) {
                        return false;
                    }
                }
                _ => return false,
            }
        }
        if config.get_check_origin() {
            let candidate_origin: Option<&str> = match origin_header {
                Some(origin) => Some(origin),
                None => headers.referer.and_then(extract_origin_from_referer),
            };
            if let Some(origin) = candidate_origin {
                if origin.eq_ignore_ascii_case(NULL_ORIGIN) {
                    return false;
                }
                if !trusted_origins_set.is_empty() {
                    if !self.matches_trusted_origin(origin) {
                        return false;
                    }
                } else {
                    let host_ok: bool = headers
                        .host
                        .is_some_and(|host: &str| origin_matches_host(origin, host));
                    if !host_ok {
                        return false;
                    }
                }
            }
        }
        true
    }

    /// Checks whether the incoming request already carries a validly signed CSRF cookie.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the request cookie parses and verifies.
    #[inline]
    pub(crate) fn request_has_valid_cookie(&self, request: &Request) -> bool {
        let Self {
            config,
            cookie_name_valid,
            ..
        } = self;
        get_request_header_back_ref(request, COOKIE)
            .and_then(|raw: &str| {
                find_cookie_value(raw, config.get_cookie_name(), *cookie_name_valid)
            })
            .is_some_and(|token: &str| self.verify_token(token))
    }

    /// Evaluates a request against all configured CSRF layers and updates lock-free telemetry.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    ///
    /// # Returns
    ///
    /// - `CsrfOutcome` - Detailed evaluation outcome.
    pub fn evaluate(&self, request: &Request) -> CsrfOutcome {
        let Self { metrics, .. } = self;
        let outcome: CsrfOutcome = self.evaluate_inner(request);
        metrics.record(outcome);
        outcome
    }

    /// Inner zero-allocation evaluation pipeline invoked by [`Self::evaluate`].
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    ///
    /// # Returns
    ///
    /// - `CsrfOutcome` - Unrecorded evaluation outcome.
    fn evaluate_inner(&self, request: &Request) -> CsrfOutcome {
        let Self {
            config,
            safe_methods_mask,
            exempt_prefixes,
            exempt_first_mask,
            has_root_exempt,
            header_lower,
            cookie_name_valid,
            ..
        } = self;
        if (*safe_methods_mask & method_bit(request.get_method())) != 0 {
            return CsrfOutcome::AllowSafe;
        }
        if !exempt_prefixes.is_empty()
            && exempt_mask_may_match(request.get_path(), exempt_first_mask, *has_root_exempt)
            && is_path_exempt(request.get_path(), exempt_prefixes)
        {
            return CsrfOutcome::AllowExempt;
        }
        let headers: CsrfRequestHeaders<'_> = extract_csrf_request_headers(request, header_lower);
        if !self.verify_origin_and_fetch_metadata(&headers) {
            return CsrfOutcome::BlockedOrigin;
        }
        let Some(raw_cookie) = headers.cookie else {
            return CsrfOutcome::BlockedMissing;
        };
        let Some(cookie_token) =
            find_cookie_value(raw_cookie, config.get_cookie_name(), *cookie_name_valid)
        else {
            return CsrfOutcome::BlockedMissing;
        };
        let submitted_token: Option<&str> = headers
            .token_header
            .map(str::trim)
            .filter(|v: &&str| !v.is_empty())
            .or_else(|| {
                if !config.get_check_form_body() {
                    return None;
                }
                let ct: &str = headers.content_type?;
                if !is_form_urlencoded_content_type(ct) {
                    return None;
                }
                extract_form_csrf_token(request.get_body(), config.get_form_field_name())
            });
        let Some(submitted) = submitted_token else {
            return CsrfOutcome::BlockedMissing;
        };
        if self.tokens_match(cookie_token, submitted) {
            CsrfOutcome::AllowToken
        } else {
            CsrfOutcome::BlockedMismatch
        }
    }

    /// Sends the configured rejection response using prebuilt HTTP/1.1 wire bytes or H2/H3/HEAD-safe framing.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    pub(crate) async fn send_reject(&self, stream: &mut Stream, ctx: &mut Context) {
        let Self {
            config,
            prebuilt_reject_wire,
            ..
        } = self;
        if ctx.get_request().get_version().is_http1_1() && !ctx.get_request().get_method().is_head()
        {
            let _: Result<(), ResponseError> = stream.try_send(prebuilt_reject_wire).await;
            return;
        }
        ctx.get_mut_response()
            .set_status_code(config.get_reject_status())
            .set_header(CONTENT_TYPE, config.get_reject_content_type())
            .set_body(config.get_reject_body().clone());
        let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
    }

    /// Issues a signed CSRF `Set-Cookie` header onto the response when auto-issuance is enabled and no valid cookie was present.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    pub(crate) fn maybe_issue_cookie(&self, ctx: &mut Context) {
        let Self {
            config,
            cookie_name_valid,
            ..
        } = self;
        if !config.get_auto_issue_cookie() || !*cookie_name_valid {
            return;
        }
        if has_csrf_cookie_valid(ctx) || self.request_has_valid_cookie(ctx.get_request()) {
            return;
        }
        let token: String = self.issue_random_token();
        let header_val: String = self.build_set_cookie_header(&token);
        let _: &mut _ = ctx.get_mut_response().add_header(SET_COOKIE, header_val);
    }

    /// Evaluates a request synchronously for hook dispatch, staging a rejection marker only in `Block` mode.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when allowed or monitored; `None` when blocked.
    #[inline(always)]
    pub(crate) fn handle_request_sync(&self, ctx: &mut Context) -> Option<Status> {
        let Self { config, .. } = self;
        let outcome: CsrfOutcome = self.evaluate(ctx.get_request());
        Self::put_outcome(ctx, outcome);
        if outcome == CsrfOutcome::AllowToken {
            mark_csrf_cookie_valid(ctx);
            return Some(Status::Continue);
        }
        if outcome.is_allowed() || config.get_mode() == CsrfMode::Monitor {
            return Some(Status::Continue);
        }
        store_csrf_reject_pending(ctx);
        None
    }

    /// Completes asynchronous hook dispatch, flushing a staged rejection or evaluating directly.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Reject` when blocked; `Status::Continue` otherwise.
    pub(crate) async fn handle_request_async(
        &self,
        stream: &mut Stream,
        ctx: &mut Context,
    ) -> Status {
        let Self { config, .. } = self;
        if take_csrf_reject_pending(ctx) {
            self.send_reject(stream, ctx).await;
            return Status::Reject;
        }
        let outcome: CsrfOutcome = self.evaluate(ctx.get_request());
        Self::put_outcome(ctx, outcome);
        if outcome == CsrfOutcome::AllowToken {
            mark_csrf_cookie_valid(ctx);
            return Status::Continue;
        }
        if outcome.is_allowed() || config.get_mode() == CsrfMode::Monitor {
            return Status::Continue;
        }
        self.send_reject(stream, ctx).await;
        Status::Reject
    }
}

/// Implements [`ServerHook`] for [`CsrfRequestHook`].
impl ServerHook for CsrfRequestHook {
    /// Constructs a per-request [`CsrfRequestHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Synchronously evaluates requests on the hot path without allocating an async future unless rejection wire I/O is required.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when allowed/monitored/unconfigured; `None` when blocked.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(plugin) = CsrfPlugin::get() else {
            return Some(Status::Continue);
        };
        plugin.handle_request_sync(ctx)
    }

    /// Flushes a staged rejection response or evaluates direct hook invocations.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Reject` after sending the rejection response; `Status::Continue` otherwise.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(plugin) = CsrfPlugin::get() else {
            return Status::Continue;
        };
        plugin.handle_request_async(stream, ctx).await
    }
}

/// Implements [`ServerHook`] for [`CsrfResponseHook`].
impl ServerHook for CsrfResponseHook {
    /// Constructs a per-response [`CsrfResponseHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Synchronously issues a signed CSRF `Set-Cookie` header when configured and absent.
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
        if let Some(plugin) = CsrfPlugin::get() {
            plugin.maybe_issue_cookie(ctx);
        }
        Some(Status::Continue)
    }

    /// Issues a signed CSRF `Set-Cookie` header when invoked via the async hook path.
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
        if let Some(plugin) = CsrfPlugin::get() {
            plugin.maybe_issue_cookie(ctx);
        }
        Status::Continue
    }
}
