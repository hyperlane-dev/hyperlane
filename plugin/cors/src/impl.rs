use super::*;

/// Debug formatting for [`AllowOrigin`].
impl Debug for AllowOrigin {
    /// Formats the [`AllowOrigin`] policy without requiring `Debug` on closures.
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
            Self::Any => f.write_str(DEBUG_ALLOW_ORIGIN_ANY),
            Self::Exact(set) => f.debug_tuple(DEBUG_ALLOW_ORIGIN_EXACT).field(set).finish(),
            Self::Suffix(list) => f
                .debug_tuple(DEBUG_ALLOW_ORIGIN_SUFFIX)
                .field(list)
                .finish(),
            Self::Custom(_) => f.write_str(DEBUG_ALLOW_ORIGIN_CUSTOM),
        }
    }
}

/// Inherent helpers for [`AllowOrigin`].
impl AllowOrigin {
    /// Constructs an `O(1)` exact-origin allowlist (stored lowercased for case-insensitive matching).
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator of allowed origin strings (for example `"https://app.example.com"`).
    ///
    /// # Returns
    ///
    /// - `Self` - Exact-match allowlist policy.
    pub fn exact<I, S>(origins: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut set: HashSetXxHash3_64<String> = HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
        for origin in origins {
            let normalized: String = origin.as_ref().trim().to_ascii_lowercase();
            if !normalized.is_empty() {
                set.insert(normalized);
            }
        }
        Self::Exact(set)
    }

    /// Constructs a host suffix matcher (for example `[".example.com"]`).
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator of allowed domain suffixes.
    ///
    /// # Returns
    ///
    /// - `Self` - Suffix-match policy.
    pub fn suffix<I, S>(suffixes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let list: Vec<String> = suffixes
            .into_iter()
            .map(|item: S| item.as_ref().trim().to_ascii_lowercase())
            .filter(|item: &String| !item.is_empty())
            .collect();
        Self::Suffix(list)
    }

    /// Constructs a custom predicate-based origin matcher.
    ///
    /// # Arguments
    ///
    /// - `F` - Thread-safe predicate receiving the raw `Origin` header value.
    ///
    /// # Returns
    ///
    /// - `Self` - Predicate policy.
    pub fn custom<F>(predicate: F) -> Self
    where
        F: Fn(&str) -> bool + Send + Sync + 'static,
    {
        Self::Custom(Arc::new(predicate))
    }

    /// Reports whether `origin` is permitted by this policy.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming `Origin` header value.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `origin` is allowed.
    #[inline]
    pub fn is_allowed(&self, origin: &str) -> bool {
        let trimmed: &str = origin.trim_ascii();
        if trimmed.is_empty() {
            return false;
        }
        match self {
            Self::Any => true,
            Self::Exact(set) => {
                if set.contains(trimmed) {
                    return true;
                }
                let bytes: &[u8] = trimmed.as_bytes();
                if !has_ascii_uppercase_simd(bytes) {
                    return false;
                }
                if bytes.len() <= ORIGIN_LOWER_STACK_CAP {
                    let mut stack: [MaybeUninit<u8>; ORIGIN_LOWER_STACK_CAP] =
                        [MaybeUninit::uninit(); ORIGIN_LOWER_STACK_CAP];
                    let dst: *mut u8 = stack.as_mut_ptr().cast::<u8>();
                    let lower: &str = unsafe {
                        lowercase_ascii_into_ptr(bytes, dst);
                        from_utf8_unchecked(from_raw_parts(dst, bytes.len()))
                    };
                    return set.contains(lower);
                }
                set.contains(&trimmed.to_ascii_lowercase())
            }
            Self::Suffix(suffixes) => {
                let host: &str = extract_origin_host(trimmed);
                if host.is_empty() {
                    return false;
                }
                suffixes.iter().any(|suffix: &String| {
                    if let Some(bare) = suffix.strip_prefix('.') {
                        host.eq_ignore_ascii_case(bare)
                            || ends_with_ignore_ascii_case(host, suffix.as_str())
                    } else {
                        host.eq_ignore_ascii_case(suffix.as_str())
                    }
                })
            }
            Self::Custom(matcher) => matcher(trimmed),
        }
    }
}

/// Default construction for [`CorsConfig`].
impl Default for CorsConfig {
    /// Constructs a conservative default [`CorsConfig`] allowing any origin without credentials.
    fn default() -> Self {
        Self {
            allow_origin: AllowOrigin::Any,
            allow_methods: DEFAULT_ALLOWED_METHODS
                .iter()
                .map(|method: &&str| (*method).to_owned())
                .collect(),
            allow_headers: DEFAULT_ALLOWED_HEADERS
                .iter()
                .map(|header: &&str| (*header).to_owned())
                .collect(),
            expose_headers: Vec::new(),
            allow_credentials: false,
            max_age_secs: Some(DEFAULT_CORS_MAX_AGE_SECS),
            allow_private_network: false,
        }
    }
}

/// Inherent builders and presets for [`CorsConfig`].
impl CorsConfig {
    /// Builds a permissive development policy allowing any origin, method, and header.
    ///
    /// # Returns
    ///
    /// - `Self` - Permissive CORS configuration.
    pub fn permissive() -> Self {
        Self {
            allow_origin: AllowOrigin::Any,
            allow_methods: DEFAULT_ALLOWED_METHODS
                .iter()
                .map(|method: &&str| (*method).to_owned())
                .collect(),
            allow_headers: vec![CORS_WILDCARD.to_owned()],
            expose_headers: Vec::new(),
            allow_credentials: false,
            max_age_secs: Some(DEFAULT_CORS_MAX_AGE_SECS),
            allow_private_network: false,
        }
    }

    /// Builds a strict allowlist policy accepting only the specified origins.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator of exact origin strings.
    ///
    /// # Returns
    ///
    /// - `Self` - Strict CORS configuration.
    pub fn strict<I, S>(origins: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        Self::default().with_allow_origin(AllowOrigin::exact(origins))
    }

    /// Sets the [`AllowOrigin`] policy.
    ///
    /// # Arguments
    ///
    /// - `AllowOrigin` - Desired origin matching policy.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_allow_origin(mut self, allow_origin: AllowOrigin) -> Self {
        self.set_allow_origin(allow_origin);
        self
    }

    /// Sets the allowed HTTP methods for preflight responses.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator of HTTP method names.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_allow_methods<I, S>(mut self, methods: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.set_allow_methods(methods.into_iter().map(Into::into).collect());
        self
    }

    /// Sets the allowed request headers for preflight responses.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator of header names.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_allow_headers<I, S>(mut self, headers: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.set_allow_headers(headers.into_iter().map(Into::into).collect());
        self
    }

    /// Sets the response headers exposed to cross-origin clients.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator of exposed header names.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_expose_headers<I, S>(mut self, headers: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.set_expose_headers(headers.into_iter().map(Into::into).collect());
        self
    }

    /// Enables or disables `Access-Control-Allow-Credentials: true`.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether credentials may be sent cross-origin.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_allow_credentials(mut self, allow_credentials: bool) -> Self {
        self.set_allow_credentials(allow_credentials);
        self
    }

    /// Configures the `Access-Control-Max-Age` cache duration in seconds.
    ///
    /// # Arguments
    ///
    /// - `Option<u64>` - Optional cache lifetime in seconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_age_secs(mut self, max_age_secs: Option<u64>) -> Self {
        self.set_max_age_secs(max_age_secs);
        self
    }

    /// Enables or disables `Access-Control-Allow-Private-Network: true` responses.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether private-network preflight requests are approved.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_allow_private_network(mut self, allow_private_network: bool) -> Self {
        self.set_allow_private_network(allow_private_network);
        self
    }
}

/// Inherent implementation of [`CompiledCors`].
impl CompiledCors {
    /// Precompiles a [`CorsConfig`] into zero-allocation header values.
    ///
    /// # Arguments
    ///
    /// - `CorsConfig` - Source CORS configuration.
    ///
    /// # Returns
    ///
    /// - `Self` - Precompiled policy ready for hot-path request evaluation.
    pub fn compile(config: CorsConfig) -> Self {
        let mut exact_len_mask: u64 = 0;
        let mut exact_last_mask: [u64; 4] = [0u64; 4];
        let mut exact_validated: bool = false;
        let exact_small: Option<Box<[String]>> = match config.get_allow_origin() {
            AllowOrigin::Exact(set) if set.len() <= CORS_SMALL_EXACT_LIMIT => {
                let items: Vec<String> = set.iter().cloned().collect();
                exact_validated = true;
                for item in &items {
                    exact_len_mask |= 1u64 << item.len().min(63);
                    let last_b: u8 = item.as_bytes()[item.len() - 1];
                    let lo: u8 = last_b.to_ascii_lowercase();
                    exact_last_mask[(lo >> 6) as usize] |= 1u64 << (lo & 63);
                    if !is_valid_cors_header_value(item) {
                        exact_validated = false;
                    }
                }
                Some(items.into_boxed_slice())
            }
            _ => None,
        };
        let is_any_wildcard: bool = matches!(config.get_allow_origin(), AllowOrigin::Any)
            && !config.get_allow_credentials();
        let raw_methods: String = config.get_allow_methods().join(COMMA_SPACE);
        let methods_header: String = if is_valid_cors_header_value(&raw_methods) {
            raw_methods
        } else {
            String::new()
        };
        let mirror_headers: bool = should_mirror_request_headers(config.get_allow_headers());
        let headers_header: Option<String> = if mirror_headers {
            None
        } else {
            let joined: String = config.get_allow_headers().join(COMMA_SPACE);
            if is_valid_cors_header_value(&joined) {
                Some(joined)
            } else {
                None
            }
        };
        let expose_header: Option<String> = if config.get_expose_headers().is_empty() {
            None
        } else {
            let joined: String = config.get_expose_headers().join(COMMA_SPACE);
            if is_valid_cors_header_value(&joined) {
                Some(joined)
            } else {
                None
            }
        };
        let max_age_header: Option<String> = config
            .try_get_max_age_secs()
            .map(|secs: u64| secs.to_string());
        let vary_origin: bool = !is_any_wildcard;
        let mut preflight_lines: Vec<u8> = Vec::with_capacity(256);
        if config.get_allow_credentials() {
            preflight_lines.extend_from_slice(ACCESS_CONTROL_ALLOW_CREDENTIALS.as_bytes());
            preflight_lines.extend_from_slice(PREFLIGHT_WIRE_COLON_SPACE);
            preflight_lines.extend_from_slice(HEADER_VALUE_TRUE.as_bytes());
            preflight_lines.extend_from_slice(PREFLIGHT_WIRE_CRLF);
        }
        if !methods_header.is_empty() {
            preflight_lines.extend_from_slice(ACCESS_CONTROL_ALLOW_METHODS.as_bytes());
            preflight_lines.extend_from_slice(PREFLIGHT_WIRE_COLON_SPACE);
            preflight_lines.extend_from_slice(methods_header.as_bytes());
            preflight_lines.extend_from_slice(PREFLIGHT_WIRE_CRLF);
        }
        if let Some(ref fixed_headers) = headers_header {
            preflight_lines.extend_from_slice(ACCESS_CONTROL_ALLOW_HEADERS.as_bytes());
            preflight_lines.extend_from_slice(PREFLIGHT_WIRE_COLON_SPACE);
            preflight_lines.extend_from_slice(fixed_headers.as_bytes());
            preflight_lines.extend_from_slice(PREFLIGHT_WIRE_CRLF);
        }
        if let Some(ref max_age) = max_age_header {
            preflight_lines.extend_from_slice(ACCESS_CONTROL_MAX_AGE.as_bytes());
            preflight_lines.extend_from_slice(PREFLIGHT_WIRE_COLON_SPACE);
            preflight_lines.extend_from_slice(max_age.as_bytes());
            preflight_lines.extend_from_slice(PREFLIGHT_WIRE_CRLF);
        }
        preflight_lines.extend_from_slice(VARY.as_bytes());
        preflight_lines.extend_from_slice(PREFLIGHT_WIRE_COLON_SPACE);
        let preflight_vary: &str = if vary_origin {
            VARY_PREFLIGHT_WITH_ORIGIN
        } else {
            VARY_PREFLIGHT_WITHOUT_ORIGIN
        };
        preflight_lines.extend_from_slice(preflight_vary.as_bytes());
        preflight_lines.extend_from_slice(PREFLIGHT_WIRE_CRLF);
        let allow_credentials: bool = config.get_allow_credentials();
        let allow_private_network: bool = config.get_allow_private_network();
        let preflight_static_lines: Box<[u8]> = preflight_lines.into_boxed_slice();
        let frozen_wildcard_preflight: Option<Box<[u8]>> =
            if is_any_wildcard && !mirror_headers && !allow_private_network {
                let mut wire: Vec<u8> = Vec::with_capacity(
                    PREFLIGHT_WIRE_STATUS_ORIGIN.len()
                        + CORS_WILDCARD.len()
                        + PREFLIGHT_WIRE_CRLF.len()
                        + preflight_static_lines.len()
                        + PREFLIGHT_WIRE_CRLF.len(),
                );
                wire.extend_from_slice(PREFLIGHT_WIRE_STATUS_ORIGIN);
                wire.extend_from_slice(CORS_WILDCARD.as_bytes());
                wire.extend_from_slice(PREFLIGHT_WIRE_CRLF);
                wire.extend_from_slice(&preflight_static_lines);
                wire.extend_from_slice(PREFLIGHT_WIRE_CRLF);
                Some(wire.into_boxed_slice())
            } else {
                None
            };
        Self {
            is_any_wildcard,
            allow_credentials,
            allow_private_network,
            mirror_headers,
            vary_origin,
            exact_validated,
            exact_len_mask,
            exact_last_mask,
            exact_small,
            expose_header,
            methods_header,
            headers_header,
            max_age_header,
            preflight_static_lines,
            frozen_wildcard_preflight,
            config,
        }
    }

    /// Returns the source [`CorsConfig`].
    ///
    /// # Returns
    ///
    /// - `&CorsConfig` - Active CORS configuration.
    #[inline(always)]
    pub fn get_config(&self) -> &CorsConfig {
        &self.config
    }

    /// Resolves the `Access-Control-Allow-Origin` header value for an incoming `Origin`.
    ///
    /// Never returns `"*"` when `allow_credentials` is `true`, satisfying the Fetch specification.
    ///
    /// # Arguments
    ///
    /// - `&'a str` - Incoming `Origin` header value.
    ///
    /// # Returns
    ///
    /// - `Option<&'a str>` - Header value to emit, or `None` when the origin is rejected.
    #[inline(always)]
    pub fn resolve_origin<'a>(&self, origin: &'a str) -> Option<&'a str> {
        let Self {
            config,
            exact_small,
            exact_len_mask,
            exact_last_mask,
            is_any_wildcard,
            ..
        } = self;
        let trimmed: &'a str = origin.trim_ascii();
        if trimmed.is_empty() {
            return None;
        }
        if *is_any_wildcard {
            return Some(CORS_WILDCARD);
        }
        if let Some(small) = exact_small {
            let t_bytes: &[u8] = trimmed.as_bytes();
            let t_len: usize = t_bytes.len();
            let last_lo: u8 = t_bytes[t_len - 1].to_ascii_lowercase();
            if (*exact_len_mask & (1u64 << t_len.min(63))) == 0
                || (exact_last_mask[(last_lo >> 6) as usize] & (1u64 << (last_lo & 63))) == 0
            {
                return None;
            }
            for allowed in small.iter() {
                let ab: &[u8] = allowed.as_bytes();
                if ab.len() == t_len
                    && ab[t_len - 1].to_ascii_lowercase() == last_lo
                    && ab.eq_ignore_ascii_case(t_bytes)
                {
                    return Some(trimmed);
                }
            }
            return None;
        }
        if !config.get_allow_origin().is_allowed(trimmed) {
            return None;
        }
        Some(trimmed)
    }

    /// Applies non-preflight CORS response headers without preflight branching or unused stack buffers.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Incoming request and outgoing response context.
    #[inline(always)]
    pub(crate) fn apply_non_preflight(&self, ctx: &mut Context) {
        let Self {
            is_any_wildcard,
            allow_credentials,
            expose_header,
            exact_small,
            exact_len_mask,
            exact_last_mask,
            exact_validated,
            ..
        } = self;
        let Some(origin) = request_header_back(ctx.get_request(), ORIGIN) else {
            return;
        };
        if *is_any_wildcard {
            let origin_bytes: &[u8] = origin.as_bytes();
            if origin_bytes.is_empty()
                || (origin_bytes[0] <= b' ' && origin.trim_ascii().is_empty())
            {
                return;
            }
            let response: &mut Response = ctx.get_mut_response();
            if let Some(expose) = expose_header {
                if response.get_headers().is_empty() {
                    response.set_headers_batch(&[
                        (ACCESS_CONTROL_ALLOW_ORIGIN, CORS_WILDCARD),
                        (ACCESS_CONTROL_EXPOSE_HEADERS, expose.as_str()),
                    ]);
                } else {
                    upsert_response_header_fast(
                        response,
                        ACCESS_CONTROL_ALLOW_ORIGIN,
                        CORS_WILDCARD,
                    );
                    upsert_response_header_fast(
                        response,
                        ACCESS_CONTROL_EXPOSE_HEADERS,
                        expose.as_str(),
                    );
                }
            } else {
                upsert_response_header_fast(response, ACCESS_CONTROL_ALLOW_ORIGIN, CORS_WILDCARD);
            }
            return;
        }
        let mut origin_stack: [MaybeUninit<u8>; ORIGIN_LOWER_STACK_CAP] =
            [MaybeUninit::uninit(); ORIGIN_LOWER_STACK_CAP];
        let mut origin_stack_len: usize = 0;
        let mut origin_heap: Option<String> = None;
        let mut borrowed_exact: Option<&str> = None;
        let mut skip_ctl_check: bool = false;
        if let Some(small) = exact_small {
            let trimmed: &str = origin.trim_ascii();
            let t_bytes: &[u8] = trimmed.as_bytes();
            let t_len: usize = t_bytes.len();
            if t_len == 0 || (*exact_len_mask & (1u64 << t_len.min(63))) == 0 {
                return;
            }
            let last_lo: u8 = t_bytes[t_len - 1].to_ascii_lowercase();
            if (exact_last_mask[(last_lo >> 6) as usize] & (1u64 << (last_lo & 63))) == 0 {
                return;
            }
            let mut found: bool = false;
            for allowed in small.iter() {
                let ab: &[u8] = allowed.as_bytes();
                if ab.len() == t_len && ab[t_len - 1].to_ascii_lowercase() == last_lo {
                    if ab == t_bytes {
                        borrowed_exact = Some(allowed.as_str());
                        skip_ctl_check = *exact_validated;
                        found = true;
                        break;
                    }
                    if ab.eq_ignore_ascii_case(t_bytes) {
                        if t_len <= ORIGIN_LOWER_STACK_CAP {
                            unsafe {
                                copy_nonoverlapping(
                                    t_bytes.as_ptr(),
                                    origin_stack.as_mut_ptr().cast::<u8>(),
                                    t_len,
                                );
                            }
                            origin_stack_len = t_len;
                        } else {
                            origin_heap = Some(trimmed.to_owned());
                        }
                        skip_ctl_check = *exact_validated;
                        found = true;
                        break;
                    }
                }
            }
            if !found {
                return;
            }
        } else {
            let Some(allow_origin_val) = self.resolve_origin(origin) else {
                return;
            };
            let raw_bytes: &[u8] = allow_origin_val.as_bytes();
            if raw_bytes.len() <= ORIGIN_LOWER_STACK_CAP {
                unsafe {
                    copy_nonoverlapping(
                        raw_bytes.as_ptr(),
                        origin_stack.as_mut_ptr().cast::<u8>(),
                        raw_bytes.len(),
                    );
                }
                origin_stack_len = raw_bytes.len();
            } else {
                origin_heap = Some(allow_origin_val.to_owned());
            }
        }
        let allow_origin_str: &str = if let Some(exact) = borrowed_exact {
            exact
        } else if let Some(ref owned) = origin_heap {
            owned.as_str()
        } else {
            unsafe {
                from_utf8_unchecked(from_raw_parts(
                    origin_stack.as_ptr().cast::<u8>(),
                    origin_stack_len,
                ))
            }
        };
        let response: &mut Response = ctx.get_mut_response();
        if response.get_headers().is_empty() {
            let mut batch: [(&str, &str); 4] = [("", ""); 4];
            let mut batch_len: usize = 0;
            if skip_ctl_check || is_valid_cors_header_value(allow_origin_str) {
                batch[batch_len] = (ACCESS_CONTROL_ALLOW_ORIGIN, allow_origin_str);
                batch_len += 1;
            }
            if *allow_credentials {
                batch[batch_len] = (ACCESS_CONTROL_ALLOW_CREDENTIALS, HEADER_VALUE_TRUE);
                batch_len += 1;
            }
            batch[batch_len] = (VARY, VARY_ORIGIN);
            batch_len += 1;
            if let Some(expose) = expose_header {
                batch[batch_len] = (ACCESS_CONTROL_EXPOSE_HEADERS, expose.as_str());
                batch_len += 1;
            }
            response.set_headers_batch(&batch[..batch_len]);
            return;
        }
        upsert_response_header_fast(response, ACCESS_CONTROL_ALLOW_ORIGIN, allow_origin_str);
        if *allow_credentials {
            upsert_response_header_fast(
                response,
                ACCESS_CONTROL_ALLOW_CREDENTIALS,
                HEADER_VALUE_TRUE,
            );
        }
        merge_vary_header(response, VARY_ORIGIN);
        if let Some(expose) = expose_header {
            upsert_response_header_fast(response, ACCESS_CONTROL_EXPOSE_HEADERS, expose.as_str());
        }
    }

    /// Applies CORS headers to `ctx`, returning `true` when `ctx` was answered as a preflight request.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Incoming request and outgoing response context.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when a preflight `OPTIONS` response was populated and ready to send.
    pub fn apply_request(&self, ctx: &mut Context) -> bool {
        let Self {
            allow_credentials,
            allow_private_network,
            methods_header,
            mirror_headers,
            headers_header,
            max_age_header,
            vary_origin,
            ..
        } = self;
        let req: &Request = ctx.get_request();
        let headers: &RequestHeaders = req.get_headers();
        if !req.get_method().is_options() || headers.is_empty() {
            self.apply_non_preflight(ctx);
            return false;
        }
        let mut has_acrm: bool = false;
        let mut origin_opt: Option<&str> = None;
        let mut acrh_opt: Option<&str> = None;
        let mut acrp_opt: Option<&str> = None;
        if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
            for (key, values) in headers {
                match key.len() {
                    6 if key.as_str() == ORIGIN => {
                        origin_opt = values.back().map(String::as_str);
                    }
                    29 if key.as_str() == ACCESS_CONTROL_REQUEST_METHOD => {
                        has_acrm = true;
                    }
                    30 if *mirror_headers && key.as_str() == ACCESS_CONTROL_REQUEST_HEADERS => {
                        acrh_opt = values.back().map(String::as_str);
                    }
                    38 if *allow_private_network
                        && key.as_str() == ACCESS_CONTROL_REQUEST_PRIVATE_NETWORK =>
                    {
                        acrp_opt = values.back().map(String::as_str);
                    }
                    _ => {}
                }
            }
        } else {
            has_acrm = headers.contains_key(ACCESS_CONTROL_REQUEST_METHOD);
            if has_acrm {
                origin_opt = headers
                    .get(ORIGIN)
                    .and_then(|values: &VecDeque<String>| values.back())
                    .map(String::as_str);
                if *mirror_headers {
                    acrh_opt = headers
                        .get(ACCESS_CONTROL_REQUEST_HEADERS)
                        .and_then(|values: &VecDeque<String>| values.back())
                        .map(String::as_str);
                }
                if *allow_private_network {
                    acrp_opt = headers
                        .get(ACCESS_CONTROL_REQUEST_PRIVATE_NETWORK)
                        .and_then(|values: &VecDeque<String>| values.back())
                        .map(String::as_str);
                }
            }
        }
        if !has_acrm {
            self.apply_non_preflight(ctx);
            return false;
        }
        let Some(origin) = origin_opt else {
            return false;
        };
        let Some(allow_origin_val) = self.resolve_origin(origin) else {
            return false;
        };
        let is_wildcard: bool = allow_origin_val == CORS_WILDCARD;
        let mut origin_stack: [MaybeUninit<u8>; ORIGIN_LOWER_STACK_CAP] =
            [MaybeUninit::uninit(); ORIGIN_LOWER_STACK_CAP];
        let mut origin_stack_len: usize = 0;
        let mut origin_heap: Option<String> = None;
        if !is_wildcard {
            let raw_bytes: &[u8] = allow_origin_val.as_bytes();
            if raw_bytes.len() <= ORIGIN_LOWER_STACK_CAP {
                unsafe {
                    copy_nonoverlapping(
                        raw_bytes.as_ptr(),
                        origin_stack.as_mut_ptr().cast::<u8>(),
                        raw_bytes.len(),
                    );
                }
                origin_stack_len = raw_bytes.len();
            } else {
                origin_heap = Some(allow_origin_val.to_owned());
            }
        }
        let mut req_headers_stack: [MaybeUninit<u8>; MIRROR_HEADERS_STACK_CAP] =
            [MaybeUninit::uninit(); MIRROR_HEADERS_STACK_CAP];
        let mut req_headers_stack_len: usize = 0;
        let mut req_headers_heap: Option<String> = None;
        let has_req_headers: bool = if let Some(acrh) = acrh_opt {
            let acrh_bytes: &[u8] = acrh.as_bytes();
            if acrh_bytes.len() <= MIRROR_HEADERS_STACK_CAP {
                unsafe {
                    copy_nonoverlapping(
                        acrh_bytes.as_ptr(),
                        req_headers_stack.as_mut_ptr().cast::<u8>(),
                        acrh_bytes.len(),
                    );
                }
                req_headers_stack_len = acrh_bytes.len();
            } else {
                req_headers_heap = Some(acrh.to_owned());
            }
            true
        } else {
            false
        };
        let wants_private_net: bool = acrp_opt
            .is_some_and(|val: &str| val.trim_ascii().eq_ignore_ascii_case(HEADER_VALUE_TRUE));
        let allow_origin_str: &str = if is_wildcard {
            CORS_WILDCARD
        } else if let Some(ref owned) = origin_heap {
            owned.as_str()
        } else {
            unsafe {
                from_utf8_unchecked(from_raw_parts(
                    origin_stack.as_ptr().cast::<u8>(),
                    origin_stack_len,
                ))
            }
        };
        let req_headers_str: Option<&str> = if !has_req_headers {
            None
        } else if let Some(ref owned) = req_headers_heap {
            Some(owned.as_str())
        } else {
            Some(unsafe {
                from_utf8_unchecked(from_raw_parts(
                    req_headers_stack.as_ptr().cast::<u8>(),
                    req_headers_stack_len,
                ))
            })
        };
        let response: &mut Response = ctx.get_mut_response();
        if response.get_headers().is_empty() {
            let mut batch: [(&str, &str); 7] = [("", ""); 7];
            let mut batch_len: usize = 0;
            if is_wildcard || is_valid_cors_header_value(allow_origin_str) {
                batch[batch_len] = (ACCESS_CONTROL_ALLOW_ORIGIN, allow_origin_str);
                batch_len += 1;
            }
            if *allow_credentials {
                batch[batch_len] = (ACCESS_CONTROL_ALLOW_CREDENTIALS, HEADER_VALUE_TRUE);
                batch_len += 1;
            }
            if !methods_header.is_empty() {
                batch[batch_len] = (ACCESS_CONTROL_ALLOW_METHODS, methods_header.as_str());
                batch_len += 1;
            }
            if let Some(fixed_headers) = headers_header {
                batch[batch_len] = (ACCESS_CONTROL_ALLOW_HEADERS, fixed_headers.as_str());
                batch_len += 1;
            } else if let Some(requested) = req_headers_str
                && is_valid_cors_header_value(requested)
            {
                batch[batch_len] = (ACCESS_CONTROL_ALLOW_HEADERS, requested);
                batch_len += 1;
            }
            if let Some(max_age) = max_age_header {
                batch[batch_len] = (ACCESS_CONTROL_MAX_AGE, max_age.as_str());
                batch_len += 1;
            }
            if wants_private_net {
                batch[batch_len] = (ACCESS_CONTROL_ALLOW_PRIVATE_NETWORK, HEADER_VALUE_TRUE);
                batch_len += 1;
            }
            let preflight_vary: &str = if *vary_origin {
                VARY_PREFLIGHT_WITH_ORIGIN
            } else {
                VARY_PREFLIGHT_WITHOUT_ORIGIN
            };
            batch[batch_len] = (VARY, preflight_vary);
            batch_len += 1;
            response.set_headers_batch(&batch[..batch_len]);
            response
                .set_status_code(HttpStatus::NoContent.code())
                .set_body(&[] as &[u8]);
            return true;
        }
        response.set_header(ACCESS_CONTROL_ALLOW_ORIGIN, allow_origin_str);
        if *allow_credentials {
            response.set_header(ACCESS_CONTROL_ALLOW_CREDENTIALS, HEADER_VALUE_TRUE);
        }
        if !methods_header.is_empty() {
            response.set_header(ACCESS_CONTROL_ALLOW_METHODS, methods_header);
        }
        if let Some(fixed_headers) = headers_header {
            response.set_header(ACCESS_CONTROL_ALLOW_HEADERS, fixed_headers);
        } else if let Some(requested) = req_headers_str {
            response.set_header(ACCESS_CONTROL_ALLOW_HEADERS, requested);
        }
        if let Some(max_age) = max_age_header {
            response.set_header(ACCESS_CONTROL_MAX_AGE, max_age);
        }
        if wants_private_net {
            response.set_header(ACCESS_CONTROL_ALLOW_PRIVATE_NETWORK, HEADER_VALUE_TRUE);
        }
        if !response.has_header(VARY) {
            let preflight_vary: &str = if *vary_origin {
                VARY_PREFLIGHT_WITH_ORIGIN
            } else {
                VARY_PREFLIGHT_WITHOUT_ORIGIN
            };
            response.set_header(VARY, preflight_vary);
        } else {
            if *vary_origin {
                merge_vary_header(response, VARY_ORIGIN);
            }
            merge_vary_header(response, VARY_PREFLIGHT_METHOD);
            merge_vary_header(response, VARY_PREFLIGHT_HEADERS);
        }
        response
            .set_status_code(HttpStatus::NoContent.code())
            .set_body(&[] as &[u8]);
        true
    }

    /// Re-applies CORS headers on the response path if a route cleared response headers.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request/response context.
    #[inline(always)]
    pub fn ensure_response_headers(&self, ctx: &mut Context) {
        let headers: &ResponseHeaders = ctx.get_response().get_headers();
        if !headers.is_empty() {
            if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
                for key in headers.keys() {
                    if key.as_str() == ACCESS_CONTROL_ALLOW_ORIGIN {
                        return;
                    }
                }
            } else if headers.contains_key(ACCESS_CONTROL_ALLOW_ORIGIN) {
                return;
            }
        }
        self.apply_non_preflight(ctx);
    }

    /// Attempts to write a zero-allocation HTTP/1.1 `204 No Content` preflight wire response directly into `stream`.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&Context` - Incoming request context.
    ///
    /// # Returns
    ///
    /// - `Option<bool>` - `Some(true)` if preflight was sent, `Some(false)` if not applicable to fast wire path, `None` if no preflight.
    pub(crate) async fn try_send_fast_preflight(
        &self,
        stream: &mut Stream,
        ctx: &Context,
    ) -> Option<bool> {
        let Self {
            allow_private_network,
            mirror_headers,
            preflight_static_lines,
            frozen_wildcard_preflight,
            ..
        } = self;
        let req: &Request = ctx.get_request();
        let headers: &RequestHeaders = req.get_headers();
        if !req.get_method().is_options()
            || !req.get_version().is_http1_1()
            || !ctx.get_response().get_headers().is_empty()
            || headers.is_empty()
        {
            return None;
        }
        let mut has_acrm: bool = false;
        let mut origin_opt: Option<&str> = None;
        let mut acrh_opt: Option<&str> = None;
        let mut acrp_opt: Option<&str> = None;
        if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
            for (key, values) in headers {
                match key.len() {
                    6 if key.as_str() == ORIGIN => {
                        origin_opt = values.back().map(String::as_str);
                    }
                    29 if key.as_str() == ACCESS_CONTROL_REQUEST_METHOD => {
                        has_acrm = true;
                    }
                    30 if *mirror_headers && key.as_str() == ACCESS_CONTROL_REQUEST_HEADERS => {
                        acrh_opt = values.back().map(String::as_str);
                    }
                    38 if *allow_private_network
                        && key.as_str() == ACCESS_CONTROL_REQUEST_PRIVATE_NETWORK =>
                    {
                        acrp_opt = values.back().map(String::as_str);
                    }
                    _ => {}
                }
            }
        } else {
            has_acrm = headers.contains_key(ACCESS_CONTROL_REQUEST_METHOD);
            if has_acrm {
                origin_opt = headers
                    .get(ORIGIN)
                    .and_then(|values: &VecDeque<String>| values.back())
                    .map(String::as_str);
                if *mirror_headers {
                    acrh_opt = headers
                        .get(ACCESS_CONTROL_REQUEST_HEADERS)
                        .and_then(|values: &VecDeque<String>| values.back())
                        .map(String::as_str);
                }
                if *allow_private_network {
                    acrp_opt = headers
                        .get(ACCESS_CONTROL_REQUEST_PRIVATE_NETWORK)
                        .and_then(|values: &VecDeque<String>| values.back())
                        .map(String::as_str);
                }
            }
        }
        if !has_acrm {
            return None;
        }
        let origin: &str = origin_opt?;
        if let Some(frozen) = frozen_wildcard_preflight {
            let trimmed: &str = origin.trim_ascii();
            if trimmed.is_empty() {
                return None;
            }
            let _: Result<(), ResponseError> = stream.try_send(frozen.as_ref()).await;
            return Some(true);
        }
        let allow_origin_val: &str = self.resolve_origin(origin)?;
        if allow_origin_val != CORS_WILDCARD && !is_valid_cors_header_value(allow_origin_val) {
            return Some(false);
        }
        let mirrored_headers: Option<&str> =
            acrh_opt.filter(|v: &&str| is_valid_cors_header_value(v));
        let wants_private_net: bool = acrp_opt
            .is_some_and(|val: &str| val.trim_ascii().eq_ignore_ascii_case(HEADER_VALUE_TRUE));
        let mut total_len: usize = PREFLIGHT_WIRE_STATUS_ORIGIN.len()
            + allow_origin_val.len()
            + PREFLIGHT_WIRE_CRLF.len()
            + preflight_static_lines.len()
            + PREFLIGHT_WIRE_CRLF.len();
        if let Some(mh) = mirrored_headers {
            total_len += PREFLIGHT_WIRE_ALLOW_HEADERS.len() + mh.len() + PREFLIGHT_WIRE_CRLF.len();
        }
        if wants_private_net {
            total_len += PREFLIGHT_WIRE_PRIVATE_NET.len();
        }
        if total_len <= PREFLIGHT_WIRE_STACK_CAP {
            let mut stack: [MaybeUninit<u8>; PREFLIGHT_WIRE_STACK_CAP] =
                [MaybeUninit::uninit(); PREFLIGHT_WIRE_STACK_CAP];
            let base: *mut u8 = stack.as_mut_ptr().cast::<u8>();
            let mut pos: usize = 0;
            let wire: &[u8] = unsafe {
                copy_nonoverlapping(
                    PREFLIGHT_WIRE_STATUS_ORIGIN.as_ptr(),
                    base.add(pos),
                    PREFLIGHT_WIRE_STATUS_ORIGIN.len(),
                );
                pos += PREFLIGHT_WIRE_STATUS_ORIGIN.len();
                let orig_b: &[u8] = allow_origin_val.as_bytes();
                copy_nonoverlapping(orig_b.as_ptr(), base.add(pos), orig_b.len());
                pos += orig_b.len();
                copy_nonoverlapping(
                    PREFLIGHT_WIRE_CRLF.as_ptr(),
                    base.add(pos),
                    PREFLIGHT_WIRE_CRLF.len(),
                );
                pos += PREFLIGHT_WIRE_CRLF.len();
                copy_nonoverlapping(
                    preflight_static_lines.as_ptr(),
                    base.add(pos),
                    preflight_static_lines.len(),
                );
                pos += preflight_static_lines.len();
                if let Some(mh) = mirrored_headers {
                    copy_nonoverlapping(
                        PREFLIGHT_WIRE_ALLOW_HEADERS.as_ptr(),
                        base.add(pos),
                        PREFLIGHT_WIRE_ALLOW_HEADERS.len(),
                    );
                    pos += PREFLIGHT_WIRE_ALLOW_HEADERS.len();
                    let mh_b: &[u8] = mh.as_bytes();
                    copy_nonoverlapping(mh_b.as_ptr(), base.add(pos), mh_b.len());
                    pos += mh_b.len();
                    copy_nonoverlapping(
                        PREFLIGHT_WIRE_CRLF.as_ptr(),
                        base.add(pos),
                        PREFLIGHT_WIRE_CRLF.len(),
                    );
                    pos += PREFLIGHT_WIRE_CRLF.len();
                }
                if wants_private_net {
                    copy_nonoverlapping(
                        PREFLIGHT_WIRE_PRIVATE_NET.as_ptr(),
                        base.add(pos),
                        PREFLIGHT_WIRE_PRIVATE_NET.len(),
                    );
                    pos += PREFLIGHT_WIRE_PRIVATE_NET.len();
                }
                copy_nonoverlapping(
                    PREFLIGHT_WIRE_CRLF.as_ptr(),
                    base.add(pos),
                    PREFLIGHT_WIRE_CRLF.len(),
                );
                pos += PREFLIGHT_WIRE_CRLF.len();
                from_raw_parts(base, pos)
            };
            let _: Result<(), ResponseError> = stream.try_send(wire).await;
            return Some(true);
        }
        let mut wire: Vec<u8> = Vec::with_capacity(total_len);
        wire.extend_from_slice(PREFLIGHT_WIRE_STATUS_ORIGIN);
        wire.extend_from_slice(allow_origin_val.as_bytes());
        wire.extend_from_slice(PREFLIGHT_WIRE_CRLF);
        wire.extend_from_slice(preflight_static_lines);
        if let Some(mh) = mirrored_headers {
            wire.extend_from_slice(PREFLIGHT_WIRE_ALLOW_HEADERS);
            wire.extend_from_slice(mh.as_bytes());
            wire.extend_from_slice(PREFLIGHT_WIRE_CRLF);
        }
        if wants_private_net {
            wire.extend_from_slice(PREFLIGHT_WIRE_PRIVATE_NET);
        }
        wire.extend_from_slice(PREFLIGHT_WIRE_CRLF);
        let _: Result<(), ResponseError> = stream.try_send(&wire).await;
        Some(true)
    }
}

/// Inherent implementation of [`CorsPlugin`].
impl CorsPlugin {
    /// Initializes the global [`CorsPlugin`] once with `config`.
    ///
    /// # Arguments
    ///
    /// - `CorsConfig` - CORS policy configuration.
    ///
    /// # Returns
    ///
    /// - `&'static Self` - Reference to the initialized global plugin.
    pub fn init(config: CorsConfig) -> &'static Self {
        CORS_PLUGIN.get_or_init(|| Self {
            compiled: CompiledCors::compile(config),
        })
    }

    /// Returns the initialized global [`CorsPlugin`], if [`CorsPlugin::init`] was called.
    ///
    /// # Returns
    ///
    /// - `Option<&'static Self>` - Global plugin reference, or `None`.
    #[inline(always)]
    pub fn get() -> Option<&'static Self> {
        CORS_PLUGIN.get()
    }

    /// Returns the precompiled [`CompiledCors`] engine.
    ///
    /// # Returns
    ///
    /// - `&CompiledCors` - Precompiled CORS policy.
    #[inline(always)]
    pub fn get_compiled(&self) -> &CompiledCors {
        &self.compiled
    }
}

/// Implements [`ServerHook`] for [`CorsRequestHook`].
impl ServerHook for CorsRequestHook {
    /// Constructs a per-request [`CorsRequestHook`].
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

    /// Applies CORS headers and short-circuits preflight `OPTIONS` requests with `204 No Content`.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Reject` after sending a preflight response; `Status::Continue` otherwise.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(plugin) = CorsPlugin::get() else {
            return Status::Continue;
        };
        let compiled: &CompiledCors = plugin.get_compiled();
        if ctx.get_request().get_method().is_options()
            && compiled.try_send_fast_preflight(stream, ctx).await == Some(true)
        {
            return Status::Reject;
        }
        if compiled.apply_request(ctx) {
            let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
            return Status::Reject;
        }
        Status::Continue
    }

    /// Synchronous fast path for unconfigured, standard, and non-preflight `OPTIONS` CORS requests.
    ///
    /// Only falls back to [`CorsRequestHook::handle`] when an `OPTIONS` request carries both an
    /// `Access-Control-Request-Method` header and an allowed `Origin` requiring an async `204` send.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` for non-preflight/disallowed requests, or `None` for allowed preflight.
    #[inline(always)]
    fn try_handle_sync(_stream: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(plugin) = CorsPlugin::get() else {
            return Some(Status::Continue);
        };
        let compiled: &CompiledCors = plugin.get_compiled();
        let req: &Request = ctx.get_request();
        if req.get_method().is_options() {
            let headers: &RequestHeaders = req.get_headers();
            if !headers.is_empty() {
                let (has_acrm, origin_opt): (bool, Option<&str>) =
                    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
                        let mut acrm: bool = false;
                        let mut orig: Option<&str> = None;
                        for (k, vals) in headers {
                            match k.len() {
                                6 if k.as_str() == ORIGIN => {
                                    orig = vals.back().map(String::as_str);
                                }
                                29 if k.as_str() == ACCESS_CONTROL_REQUEST_METHOD => {
                                    acrm = true;
                                }
                                _ => {}
                            }
                        }
                        (acrm, orig)
                    } else {
                        let acrm: bool = headers.contains_key(ACCESS_CONTROL_REQUEST_METHOD);
                        let orig: Option<&str> = if acrm {
                            headers
                                .get(ORIGIN)
                                .and_then(|vals: &VecDeque<String>| vals.back())
                                .map(String::as_str)
                        } else {
                            None
                        };
                        (acrm, orig)
                    };
                if has_acrm
                    && let Some(origin) = origin_opt
                    && compiled.resolve_origin(origin).is_some()
                {
                    return None;
                }
            }
            compiled.apply_non_preflight(ctx);
            return Some(Status::Continue);
        }
        compiled.apply_non_preflight(ctx);
        Some(Status::Continue)
    }
}

/// Implements [`ServerHook`] for [`CorsResponseHook`].
impl ServerHook for CorsResponseHook {
    /// Constructs a per-response [`CorsResponseHook`].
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

    /// Ensures CORS headers remain present on the response before transmission.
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
    async fn handle(self, _: &mut Stream, ctx: &mut Context) -> Status {
        let Some(plugin) = CorsPlugin::get() else {
            return Status::Continue;
        };
        plugin.get_compiled().ensure_response_headers(ctx);
        Status::Continue
    }

    /// Ensures CORS response headers synchronously without constructing a future.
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
    fn try_handle_sync(_stream: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(plugin) = CorsPlugin::get() else {
            return Some(Status::Continue);
        };
        plugin.get_compiled().ensure_response_headers(ctx);
        Some(Status::Continue)
    }
}
