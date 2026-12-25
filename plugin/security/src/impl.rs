use super::*;

/// Inherent implementation of [`SecurityViolation`].
impl SecurityViolation {
    /// Maps this violation to its canonical HTTP status code.
    ///
    /// # Returns
    ///
    /// - `usize` - HTTP status code (`400`, `403`, `413`, `414`, or custom).
    pub fn status_code(&self) -> usize {
        match self {
            Self::BodyTooLarge => HttpStatus::PayloadTooLarge.code(),
            Self::UriTooLong => HttpStatus::URITooLong.code(),
            Self::InvalidHost | Self::PathTraversal => HttpStatus::BadRequest.code(),
            Self::CsrfInvalid => HttpStatus::Forbidden.code(),
            Self::Custom { status_code, .. } => *status_code,
        }
    }
}

/// Formatting for [`SecurityViolation`].
impl Display for SecurityViolation {
    /// Formats a human-readable description of the [`SecurityViolation`].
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
            Self::BodyTooLarge => f.write_str(MSG_BODY_TOO_LARGE),
            Self::UriTooLong => f.write_str(MSG_URI_TOO_LONG),
            Self::InvalidHost => f.write_str(MSG_INVALID_HOST),
            Self::PathTraversal => f.write_str(MSG_PATH_TRAVERSAL),
            Self::CsrfInvalid => f.write_str(MSG_CSRF_INVALID),
            Self::Custom { message, .. } => f.write_str(message),
        }
    }
}

/// Implements [`Error`] for [`SecurityViolation`].
impl Error for SecurityViolation {}

/// Default construction for [`SecurityHeadersConfig`].
impl Default for SecurityHeadersConfig {
    /// Constructs baseline modern HTTP security headers suitable for most services.
    fn default() -> Self {
        Self {
            hsts: Some(DEFAULT_HSTS_VALUE.to_owned()),
            content_security_policy: None,
            x_frame_options: Some(DEFAULT_X_FRAME_OPTIONS.to_owned()),
            x_content_type_options: Some(DEFAULT_X_CONTENT_TYPE_OPTIONS.to_owned()),
            referrer_policy: Some(DEFAULT_REFERRER_POLICY.to_owned()),
            permissions_policy: Some(DEFAULT_PERMISSIONS_POLICY.to_owned()),
            coop: Some(DEFAULT_COOP_VALUE.to_owned()),
            coep: None,
            corp: Some(DEFAULT_CORP_VALUE.to_owned()),
            remove_powered_by: true,
        }
    }
}

/// Inherent presets for [`SecurityHeadersConfig`].
impl SecurityHeadersConfig {
    /// Builds a strict browser-hardened header preset including strict CSP and COEP.
    ///
    /// # Returns
    ///
    /// - `Self` - Strict security headers configuration.
    pub fn strict() -> Self {
        Self {
            hsts: Some(DEFAULT_HSTS_VALUE.to_owned()),
            content_security_policy: Some(DEFAULT_CSP_STRICT.to_owned()),
            x_frame_options: Some(DEFAULT_X_FRAME_OPTIONS.to_owned()),
            x_content_type_options: Some(DEFAULT_X_CONTENT_TYPE_OPTIONS.to_owned()),
            referrer_policy: Some(DEFAULT_REFERRER_POLICY.to_owned()),
            permissions_policy: Some(DEFAULT_PERMISSIONS_POLICY.to_owned()),
            coop: Some(DEFAULT_COOP_VALUE.to_owned()),
            coep: Some(DEFAULT_COEP_VALUE.to_owned()),
            corp: Some(DEFAULT_CORP_VALUE.to_owned()),
            remove_powered_by: true,
        }
    }

    /// Prebuilds a flat validated `(header_name, value)` vector for zero-overhead hot-path injection.
    ///
    /// # Returns
    ///
    /// - `Vec<(&'static str, String)>` - Compiled validated static header pairs.
    pub(crate) fn compile(&self) -> Vec<(&'static str, String)> {
        let mut out: Vec<(&'static str, String)> = Vec::with_capacity(9);
        if let Some(val) = self.get_hsts()
            && is_valid_header_value(&val)
        {
            out.push((STRICT_TRANSPORT_SECURITY, val));
        }
        if let Some(val) = self.get_content_security_policy()
            && is_valid_header_value(&val)
        {
            out.push((CONTENT_SECURITY_POLICY, val));
        }
        if let Some(val) = self.get_x_frame_options()
            && is_valid_header_value(&val)
        {
            out.push((X_FRAME_OPTIONS, val));
        }
        if let Some(val) = self.get_x_content_type_options()
            && is_valid_header_value(&val)
        {
            out.push((X_CONTENT_TYPE_OPTIONS, val));
        }
        if let Some(val) = self.get_referrer_policy()
            && is_valid_header_value(&val)
        {
            out.push((REFERRER_POLICY, val));
        }
        if let Some(val) = self.get_permissions_policy()
            && is_valid_header_value(&val)
        {
            out.push((PERMISSIONS_POLICY, val));
        }
        if let Some(val) = self.get_coop()
            && is_valid_header_value(&val)
        {
            out.push((CROSS_ORIGIN_OPENER_POLICY, val));
        }
        if let Some(val) = self.get_coep()
            && is_valid_header_value(&val)
        {
            out.push((CROSS_ORIGIN_EMBEDDER_POLICY, val));
        }
        if let Some(val) = self.get_corp()
            && is_valid_header_value(&val)
        {
            out.push((CROSS_ORIGIN_RESOURCE_POLICY, val));
        }
        out
    }
}

/// Default construction for [`CsrfConfig`].
impl Default for CsrfConfig {
    /// Constructs a disabled [`CsrfConfig`] with standard cookie and header names.
    fn default() -> Self {
        Self {
            enabled: false,
            secret: Vec::new(),
            cookie_name: DEFAULT_CSRF_COOKIE_NAME.to_owned(),
            header_name: DEFAULT_CSRF_HEADER_NAME.to_owned(),
            exempt_paths: Vec::new(),
        }
    }
}

/// Inherent constructors for [`CsrfConfig`].
impl CsrfConfig {
    /// Builds an enabled [`CsrfConfig`] using `secret` for stateless HMAC-SHA256 signing.
    ///
    /// # Arguments
    ///
    /// - `S` - Secret key bytes convertible into `Vec<u8>`.
    ///
    /// # Returns
    ///
    /// - `Self` - Enabled CSRF configuration.
    pub fn enabled<S>(secret: S) -> Self
    where
        S: Into<Vec<u8>>,
    {
        Self {
            enabled: true,
            secret: secret.into(),
            cookie_name: DEFAULT_CSRF_COOKIE_NAME.to_owned(),
            header_name: DEFAULT_CSRF_HEADER_NAME.to_owned(),
            exempt_paths: Vec::new(),
        }
    }
}

/// Default construction for [`RequestGuardConfig`].
impl Default for RequestGuardConfig {
    /// Constructs a [`RequestGuardConfig`] blocking path traversal and oversized URIs.
    fn default() -> Self {
        Self {
            max_body_bytes: DEFAULT_SECURITY_MAX_BODY_BYTES,
            max_uri_bytes: DEFAULT_MAX_URI_BYTES,
            allowed_hosts: Vec::new(),
            block_path_traversal: true,
        }
    }
}

/// Inherent presets and builders for [`SecurityConfig`].
impl SecurityConfig {
    /// Builds a strict browser-hardened [`SecurityConfig`] preset.
    ///
    /// # Returns
    ///
    /// - `Self` - Strict security configuration.
    pub fn strict() -> Self {
        Self {
            headers: SecurityHeadersConfig::strict(),
            csrf: CsrfConfig::default(),
            guard: RequestGuardConfig::default(),
        }
    }

    /// Sets the [`SecurityHeadersConfig`].
    ///
    /// # Arguments
    ///
    /// - `SecurityHeadersConfig` - Header settings.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_headers(mut self, headers: SecurityHeadersConfig) -> Self {
        self.set_headers(headers);
        self
    }

    /// Sets the [`CsrfConfig`].
    ///
    /// # Arguments
    ///
    /// - `CsrfConfig` - CSRF protection settings.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_csrf(mut self, csrf: CsrfConfig) -> Self {
        self.set_csrf(csrf);
        self
    }

    /// Sets the [`RequestGuardConfig`].
    ///
    /// # Arguments
    ///
    /// - `RequestGuardConfig` - Request guard settings.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_guard(mut self, guard: RequestGuardConfig) -> Self {
        self.set_guard(guard);
        self
    }
}

/// Inherent implementation of [`SecurityPlugin`].
impl SecurityPlugin {
    /// Computes the FIPS 180-4 SHA-256 digest of `data`.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Input byte slice.
    ///
    /// # Returns
    ///
    /// - `[u8; 32]` - 256-bit SHA-256 digest.
    #[inline]
    pub fn sha256(data: &[u8]) -> [u8; 32] {
        sha256_finalize_from_state(SHA256_INIT, data, 0)
    }

    /// Computes the RFC 4231 HMAC-SHA256 authentication code of `data` under `key`.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Secret HMAC key bytes.
    /// - `&[u8]` - Message payload bytes.
    ///
    /// # Returns
    ///
    /// - `[u8; 32]` - 256-bit HMAC-SHA256 tag.
    #[inline]
    pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
        let pre: HmacSha256Key = precompute_hmac_sha256_key(key);
        hmac_sha256_with_key(&pre, data)
    }

    /// Compares two byte slices in constant time with respect to their contents using 8-byte word XORs.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - First byte slice.
    /// - `&[u8]` - Second byte slice.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` iff both slices have identical length and contents.
    #[inline]
    pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
        if a.len() != b.len() {
            return false;
        }
        let (a_chunks, a_rem): (&[[u8; 8]], &[u8]) = a.as_chunks::<8>();
        let (b_chunks, b_rem): (&[[u8; 8]], &[u8]) = b.as_chunks::<8>();
        let mut diff64: u64 = 0;
        for i in 0..a_chunks.len() {
            diff64 |= u64::from_ne_bytes(a_chunks[i]) ^ u64::from_ne_bytes(b_chunks[i]);
        }
        let mut diff8: u8 = 0;
        for i in 0..a_rem.len() {
            diff8 |= a_rem[i] ^ b_rem[i];
        }
        diff64 == 0 && diff8 == 0
    }

    /// Issues a stateless HMAC-SHA256 signed CSRF token `"<nonce>.<hex_mac>"`.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Server-side CSRF HMAC secret.
    /// - `&str` - Caller-supplied unique nonce (must not contain `'.'`).
    ///
    /// # Returns
    ///
    /// - `String` - Signed CSRF token suitable for double-submit cookie and header transport.
    pub fn issue_csrf_token(secret: &[u8], nonce: &str) -> String {
        let mac: [u8; 32] = Self::hmac_sha256(secret, nonce.as_bytes());
        let sig_bytes: [u8; 64] = encode_hex_32_stack(&mac);
        let mut out: String = String::with_capacity(nonce.len() + 1 + sig_bytes.len());
        out.push_str(nonce);
        out.push('.');
        out.push_str(from_utf8(&sig_bytes).unwrap_or_default());
        out
    }

    /// Verifies a stateless HMAC-SHA256 signed CSRF token in constant time.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Server-side CSRF HMAC secret.
    /// - `&str` - Candidate CSRF token (`"<nonce>.<hex_mac>"`).
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the token signature is valid under `secret`.
    #[inline]
    pub fn verify_csrf_token(secret: &[u8], token: &str) -> bool {
        let Some((nonce, provided_sig)) = token.split_once('.') else {
            return false;
        };
        if nonce.is_empty() || provided_sig.len() != 64 {
            return false;
        }
        let expected_mac: [u8; 32] = Self::hmac_sha256(secret, nonce.as_bytes());
        let expected_sig: [u8; 64] = encode_hex_32_stack(&expected_mac);
        Self::constant_time_eq(provided_sig.as_bytes(), &expected_sig)
    }

    /// Detects raw or percent-encoded path traversal (`..`, `%2e%2e`), backslashes, or NUL bytes via 8-byte SWAR scanning.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming URL path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when a suspicious path-traversal sequence is present.
    #[inline]
    pub fn has_path_traversal(path: &str) -> bool {
        let bytes: &[u8] = path.as_bytes();
        let len: usize = bytes.len();
        let (chunks, rem): (&[[u8; 8]], &[u8]) = bytes.as_chunks::<8>();
        let mut start: usize = chunks.len() * 8;
        for (ci, chunk) in chunks.iter().enumerate() {
            let w: u64 = u64::from_ne_bytes(*chunk);
            let d: u64 = w ^ SWAR_DOT_MASK;
            let p: u64 = w ^ SWAR_PCT_MASK;
            let b: u64 = w ^ SWAR_BSLASH_MASK;
            let hit: u64 = ((w.wrapping_sub(SWAR_LO_ONES) & !w)
                | (d.wrapping_sub(SWAR_LO_ONES) & !d)
                | (p.wrapping_sub(SWAR_LO_ONES) & !p)
                | (b.wrapping_sub(SWAR_LO_ONES) & !b))
                & SWAR_HI_BITS;
            if hit != 0 {
                start = ci * 8;
                break;
            }
        }
        if start == chunks.len() * 8 {
            let mut has_interesting: bool = false;
            for &b in rem {
                if b == 0 || b == BYTE_BACKSLASH {
                    return true;
                }
                if b == BYTE_DOT || b == BYTE_PERCENT {
                    has_interesting = true;
                }
            }
            if !has_interesting {
                return false;
            }
        }
        let mut i: usize = start;
        while i < len {
            let b: u8 = bytes[i];
            if b == BYTE_BACKSLASH || b == 0 {
                return true;
            }
            if b == BYTE_DOT {
                if (i + 1 < len && bytes[i + 1] == BYTE_DOT) || is_encoded_dot_at(bytes, i + 1) {
                    return true;
                }
            } else if b == BYTE_PERCENT
                && i + 2 < len
                && (is_encoded_traversal_tail(bytes, i + 1)
                    || (bytes[i + 1] == BYTE_TWO
                        && bytes[i + 2] == BYTE_FIVE
                        && i + 4 < len
                        && is_encoded_traversal_tail(bytes, i + 3)))
            {
                return true;
            }
            i += 1;
        }
        false
    }

    /// Compiles a standalone [`SecurityPlugin`] instance (useful for direct invocation or testing).
    ///
    /// # Arguments
    ///
    /// - `SecurityConfig` - Security headers, CSRF, and guard settings.
    /// - `Vec<Arc<dyn SecurityRule>>` - Additional custom security inspection rules.
    ///
    /// # Returns
    ///
    /// - `Self` - Compiled security engine.
    pub fn new(config: SecurityConfig, rules: Vec<Arc<dyn SecurityRule>>) -> Self {
        let compiled_headers: Vec<(&'static str, String)> = config.get_headers().compile();
        let remove_powered_by: bool = config.get_headers().get_remove_powered_by();
        let csrf_hmac_key: Option<HmacSha256Key> = if config.get_csrf().get_enabled() {
            Some(precompute_hmac_sha256_key(config.get_csrf().get_secret()))
        } else {
            None
        };
        let csrf_header_lower: String = config.get_csrf().get_header_name().to_ascii_lowercase();
        let csrf_cookie_name_valid: bool =
            is_valid_cookie_name(config.get_csrf().get_cookie_name());
        let allowed_hosts_set: Option<HashSetXxHash3_64<String>> =
            if config.get_guard().get_allowed_hosts().len() > HASH_LOOKUP_THRESHOLD {
                let mut set: HashSetXxHash3_64<String> =
                    HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
                for host in config.get_guard().get_allowed_hosts() {
                    set.insert(host.to_ascii_lowercase());
                }
                Some(set)
            } else {
                None
            };
        let csrf_exempt_set: Option<HashSetXxHash3_64<String>> =
            if config.get_csrf().get_exempt_paths().len() > HASH_LOOKUP_THRESHOLD {
                let mut set: HashSetXxHash3_64<String> =
                    HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
                for exempt in config.get_csrf().get_exempt_paths() {
                    set.insert(exempt.clone());
                }
                Some(set)
            } else {
                None
            };
        Self {
            config,
            compiled_headers: Arc::from(compiled_headers),
            rules: Arc::from(rules),
            csrf_hmac_key,
            csrf_header_lower,
            csrf_cookie_name_valid,
            remove_powered_by,
            allowed_hosts_set,
            csrf_exempt_set,
        }
    }

    /// Initializes the global [`SecurityPlugin`] once with `config`.
    ///
    /// # Arguments
    ///
    /// - `SecurityConfig` - Security hardening configuration.
    ///
    /// # Returns
    ///
    /// - `&'static Self` - Reference to the initialized global plugin.
    pub fn init(config: SecurityConfig) -> &'static Self {
        Self::init_with_rules(config, Vec::new())
    }

    /// Initializes the global [`SecurityPlugin`] once with `config` and custom [`SecurityRule`] hooks.
    ///
    /// # Arguments
    ///
    /// - `SecurityConfig` - Security hardening configuration.
    /// - `Vec<Arc<dyn SecurityRule>>` - Custom request security rules.
    ///
    /// # Returns
    ///
    /// - `&'static Self` - Reference to the initialized global plugin.
    pub fn init_with_rules(
        config: SecurityConfig,
        rules: Vec<Arc<dyn SecurityRule>>,
    ) -> &'static Self {
        SECURITY_PLUGIN.get_or_init(|| Self::new(config, rules))
    }

    /// Returns the initialized global [`SecurityPlugin`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<&'static Self>` - Reference to the global plugin, or `None`.
    pub fn get() -> Option<&'static Self> {
        SECURITY_PLUGIN.get()
    }

    /// Returns the active [`SecurityConfig`].
    ///
    /// # Returns
    ///
    /// - `&SecurityConfig` - Active configuration.
    pub fn get_config(&self) -> &SecurityConfig {
        let Self { config, .. } = self;
        config
    }

    /// Evaluates request guards, double-submit HMAC CSRF protection, and custom rules on `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Incoming request context.
    ///
    /// # Returns
    ///
    /// - `Result<(), SecurityViolation>` - `Ok(())` when all checks pass.
    pub fn inspect_request(&self, ctx: &Context) -> Result<(), SecurityViolation> {
        let Self {
            config,
            rules,
            csrf_hmac_key,
            csrf_header_lower,
            csrf_cookie_name_valid,
            allowed_hosts_set,
            csrf_exempt_set,
            ..
        } = self;
        let guard: &RequestGuardConfig = config.get_guard();
        let request: &Request = ctx.get_request();
        let path: &str = request.get_path();
        if guard.get_max_uri_bytes() > 0 && path.len() > guard.get_max_uri_bytes() {
            return Err(SecurityViolation::UriTooLong);
        }
        if guard.get_max_body_bytes() > 0 && request.get_body().len() > guard.get_max_body_bytes() {
            return Err(SecurityViolation::BodyTooLarge);
        }
        if guard.get_block_path_traversal() && SecurityPlugin::has_path_traversal(path) {
            return Err(SecurityViolation::PathTraversal);
        }
        if !guard.get_allowed_hosts().is_empty() {
            let host_ok: bool =
                get_request_header_back_ref(request, HOST).is_some_and(|incoming: &str| {
                    let trimmed: &str = incoming.trim();
                    if let Some(host_set) = allowed_hosts_set {
                        let bytes: &[u8] = trimmed.as_bytes();
                        if !bytes.iter().any(u8::is_ascii_uppercase) {
                            return host_set.contains(trimmed);
                        }
                        if bytes.len() <= STACK_HOST_LOWER_LEN {
                            let mut lower: [u8; STACK_HOST_LOWER_LEN] = [0u8; STACK_HOST_LOWER_LEN];
                            for (idx, &b) in bytes.iter().enumerate() {
                                lower[idx] = b.to_ascii_lowercase();
                            }
                            // SAFETY: `trimmed` is valid UTF-8 and `to_ascii_lowercase` preserves UTF-8 validity.
                            let lower_str: &str =
                                unsafe { from_utf8_unchecked(&lower[..bytes.len()]) };
                            return host_set.contains(lower_str);
                        }
                        return host_set.contains(&trimmed.to_ascii_lowercase());
                    }
                    guard
                        .get_allowed_hosts()
                        .iter()
                        .any(|allowed: &String| allowed.eq_ignore_ascii_case(trimmed))
                });
            if !host_ok {
                return Err(SecurityViolation::InvalidHost);
            }
        }
        let csrf: &CsrfConfig = config.get_csrf();
        let is_csrf_exempt: bool = match csrf_exempt_set {
            Some(set) => set.contains(path),
            None => csrf
                .get_exempt_paths()
                .iter()
                .any(|exempt: &String| exempt == path),
        };
        if let Some(pre) = csrf_hmac_key
            && !is_csrf_safe_method(request.get_method())
            && !is_csrf_exempt
        {
            let Some(header_token) = get_request_header_back_ref(request, csrf_header_lower) else {
                return Err(SecurityViolation::CsrfInvalid);
            };
            let Some(raw_cookie) = get_request_header_back_ref(request, COOKIE) else {
                return Err(SecurityViolation::CsrfInvalid);
            };
            let Some(cookie_token) =
                find_cookie_value(raw_cookie, csrf.get_cookie_name(), *csrf_cookie_name_valid)
            else {
                return Err(SecurityViolation::CsrfInvalid);
            };
            if !SecurityPlugin::constant_time_eq(header_token.as_bytes(), cookie_token.as_bytes()) {
                return Err(SecurityViolation::CsrfInvalid);
            }
            if !verify_csrf_token_with_key(pre, header_token) {
                return Err(SecurityViolation::CsrfInvalid);
            }
        }
        for rule in rules.iter() {
            rule.inspect(ctx)?;
        }
        Ok(())
    }

    /// Applies prebuilt validated security headers onto `response` and optionally strips `X-Powered-By`.
    ///
    /// # Arguments
    ///
    /// - `&mut Response` - Outgoing HTTP response.
    #[inline]
    pub fn apply_headers(&self, response: &mut Response) {
        let Self {
            compiled_headers,
            remove_powered_by,
            ..
        } = self;
        let headers_slice: &[(&'static str, String)] = compiled_headers.as_ref();
        if response.get_headers().is_empty() {
            response.set_headers_batch(headers_slice);
            return;
        }
        let mut missing: [(&str, &str); 9] = [("", ""); 9];
        let mut missing_len: usize = 0;
        for (name, value) in headers_slice {
            if !response.get_headers().contains_key(*name) {
                missing[missing_len] = (*name, value.as_str());
                missing_len += 1;
            }
        }
        if missing_len > 0 {
            response.set_headers_batch(&missing[..missing_len]);
        }
        if *remove_powered_by {
            let _: Option<VecDeque<String>> = response.get_mut_headers().remove(X_POWERED_BY);
        }
    }

    /// Ensures security headers are present on `response` in O(1) when already seeded by [`SecurityRequestHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Response` - Outgoing HTTP response.
    #[inline]
    pub(crate) fn ensure_response_headers(&self, response: &mut Response) {
        let Self {
            compiled_headers,
            remove_powered_by,
            ..
        } = self;
        let headers_slice: &[(&'static str, String)] = compiled_headers.as_ref();
        let resp_headers: &ResponseHeaders = response.get_headers();
        if headers_slice.is_empty() {
            if *remove_powered_by && !resp_headers.is_empty() {
                let _: Option<VecDeque<String>> = response.get_mut_headers().remove(X_POWERED_BY);
            }
            return;
        }
        if resp_headers.is_empty() {
            response.set_headers_batch(headers_slice);
            return;
        }
        let first_name: &str = headers_slice[0].0;
        let last_name: &str = headers_slice[headers_slice.len() - 1].0;
        if resp_headers.len() >= headers_slice.len()
            && resp_headers.contains_key(first_name)
            && (headers_slice.len() == 1 || resp_headers.contains_key(last_name))
        {
            if *remove_powered_by && resp_headers.len() > headers_slice.len() {
                let _: Option<VecDeque<String>> = response.get_mut_headers().remove(X_POWERED_BY);
            }
            return;
        }
        self.apply_headers(response);
    }
}

/// Implements [`ServerHook`] for [`SecurityRequestHook`].
impl ServerHook for SecurityRequestHook {
    /// Constructs a per-request [`SecurityRequestHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Synchronously enforces request security guards and seeds response headers when admitted.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when unconfigured or permitted, or `None` on violation.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(plugin) = SecurityPlugin::get() else {
            return Some(Status::Continue);
        };
        if let Err(violation) = plugin.inspect_request(ctx) {
            let response: &mut Response = ctx.get_mut_response();
            plugin.apply_headers(response);
            response
                .set_status_code(violation.status_code())
                .set_body(Vec::new());
            store_security_reject_pending(ctx);
            return None;
        }
        plugin.apply_headers(ctx.get_mut_response());
        Some(Status::Continue)
    }

    /// Enforces request security guards, CSRF validation, and custom rules, and seeds response security headers.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Continue` when permitted; `Status::Reject` after sending an error response on violation.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(plugin) = SecurityPlugin::get() else {
            return Status::Continue;
        };
        if take_security_reject_pending(ctx) {
            let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
            return Status::Reject;
        }
        plugin.apply_headers(ctx.get_mut_response());
        if let Err(violation) = plugin.inspect_request(ctx) {
            ctx.get_mut_response()
                .set_status_code(violation.status_code())
                .set_body(Vec::new());
            let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
            return Status::Reject;
        }
        Status::Continue
    }
}

/// Implements [`ServerHook`] for [`SecurityResponseHook`].
impl ServerHook for SecurityResponseHook {
    /// Constructs a per-response [`SecurityResponseHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Synchronously ensures configured security headers remain present and removes `X-Powered-By`.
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
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(plugin) = SecurityPlugin::get() else {
            return Some(Status::Continue);
        };
        plugin.ensure_response_headers(ctx.get_mut_response());
        Some(Status::Continue)
    }

    /// Ensures configured security headers remain present and removes `X-Powered-By`.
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
