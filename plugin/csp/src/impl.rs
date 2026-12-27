use super::*;

/// Formats [`CspConfigError`] as a human-readable English error message.
impl Display for CspConfigError {
    /// Writes the configuration error description into `formatter`.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting result.
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        let msg: &str = match self {
            Self::EmptyPolicy => ERR_EMPTY_POLICY,
            Self::InvalidDirective => ERR_INVALID_DIRECTIVE,
            Self::InvalidEndpoint => ERR_INVALID_ENDPOINT,
            Self::InvalidPath => ERR_INVALID_PATH,
            Self::InvalidReportLimit => ERR_INVALID_REPORT_LIMIT,
            Self::TooManyRules => ERR_TOO_MANY_RULES,
            Self::AlreadyInitialized => ERR_ALREADY_INITIALIZED,
        };
        formatter.write_str(msg)
    }
}

/// Implements [`Error`] for [`CspConfigError`].
impl Error for CspConfigError {}

/// Inherent implementation of [`ChaCha20Rng`].
impl ChaCha20Rng {
    /// Produces 16 cryptographic random bytes from the buffered ChaCha20 keystream block,
    /// refilling on block exhaustion and automatically rekeying on 32-bit counter wrap.
    ///
    /// # Returns
    ///
    /// - `[u8; NONCE_RAW_BYTES]` - 128 bits of random keystream output.
    #[inline(always)]
    pub(crate) fn next_16_bytes(&mut self) -> [u8; NONCE_RAW_BYTES] {
        let Self {
            key,
            nonce,
            counter,
            buffer,
            offset,
        } = self;
        if *offset >= CHACHA_BLOCK_BYTES {
            *buffer = chacha20_block(key, *counter, nonce);
            *offset = 0;
            *counter = counter.wrapping_add(1);
            if *counter == 0 {
                let rekey: [u8; CHACHA_BLOCK_BYTES] = chacha20_block(key, 0, nonce);
                let mut i: usize = 0;
                while i < 8 {
                    let b: usize = i * 4;
                    key[i] =
                        u32::from_le_bytes([rekey[b], rekey[b + 1], rekey[b + 2], rekey[b + 3]]);
                    i += 1;
                }
                nonce[0] = nonce[0].wrapping_add(1);
                *counter = 1;
            }
        }
        let start: usize = *offset;
        *offset = start + NONCE_RAW_BYTES;
        let mut out: MaybeUninit<[u8; NONCE_RAW_BYTES]> = MaybeUninit::uninit();
        // SAFETY: `start + NONCE_RAW_BYTES <= CHACHA_BLOCK_BYTES`.
        unsafe {
            copy_nonoverlapping(
                buffer.as_ptr().add(start),
                out.as_mut_ptr().cast::<u8>(),
                NONCE_RAW_BYTES,
            );
            out.assume_init()
        }
    }
}

/// Inherent implementation of [`CspNonce`].
impl CspNonce {
    /// Generates a fresh 128-bit cryptographic CSP nonce encoded as 24 Base64URL ASCII bytes on the stack.
    ///
    /// # Returns
    ///
    /// - `Self` - Newly generated zero-allocation [`CspNonce`].
    #[inline(always)]
    pub fn generate() -> Self {
        let raw: [u8; NONCE_RAW_BYTES] = next_nonce_bytes();
        Self {
            bytes: encode_base64url_16(&raw),
        }
    }

    /// Constructs a [`CspNonce`] directly from 16 raw bytes using RFC 4648 §5 Base64URL encoding.
    ///
    /// # Arguments
    ///
    /// - `[u8; NONCE_RAW_BYTES]` - 16 raw bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - Encoded 24-byte Base64URL [`CspNonce`].
    #[inline(always)]
    pub fn from_raw_bytes(raw: [u8; NONCE_RAW_BYTES]) -> Self {
        Self {
            bytes: encode_base64url_16(&raw),
        }
    }

    /// Returns the 24-character Base64URL nonce string slice (zero heap allocations).
    ///
    /// # Returns
    ///
    /// - `&str` - Valid ASCII Base64URL nonce value suitable for HTML `nonce="..."` attributes.
    #[inline(always)]
    pub fn as_str(&self) -> &str {
        let Self { bytes } = self;
        // SAFETY: `encode_base64url_16` writes exclusively ASCII Base64URL and `=` padding bytes.
        unsafe { from_utf8_unchecked(bytes) }
    }
}

/// Implements [`AsRef<str>`] for [`CspNonce`].
impl AsRef<str> for CspNonce {
    /// Returns the 24-character Base64URL nonce string slice.
    ///
    /// # Returns
    ///
    /// - `&str` - ASCII Base64URL nonce string.
    #[inline(always)]
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

/// Implements [`Display`] for [`CspNonce`].
impl Display for CspNonce {
    /// Formats the 24-character Base64URL nonce directly into `formatter`.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting result.
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Constructs a hardened CSP Level 3 default [`CspPolicy`] (`default-src 'self'`,
/// `frame-ancestors 'none'`, `base-uri 'self'`, `form-action 'self'`, `upgrade-insecure-requests`).
impl Default for CspPolicy {
    /// Creates a hardened baseline CSP Level 3 policy.
    ///
    /// # Returns
    ///
    /// - `Self` - Default hardened policy.
    fn default() -> Self {
        Self {
            default_src: Some(SRC_SELF.to_owned()),
            script_src: None,
            style_src: None,
            img_src: None,
            connect_src: None,
            font_src: None,
            frame_ancestors: Some(SRC_NONE.to_owned()),
            base_uri: Some(SRC_SELF.to_owned()),
            form_action: Some(SRC_SELF.to_owned()),
            upgrade_insecure_requests: true,
            strict_dynamic: false,
            nonce_in_script_src: false,
            nonce_in_style_src: false,
            report_to: None,
            report_uri: None,
            extra_directives: Vec::new(),
        }
    }
}

/// Inherent builder helpers for [`CspPolicy`].
impl CspPolicy {
    /// Creates an empty [`CspPolicy`] with no directives set for explicit custom composition.
    ///
    /// # Returns
    ///
    /// - `Self` - Empty policy builder.
    pub fn empty() -> Self {
        Self {
            default_src: None,
            script_src: None,
            style_src: None,
            img_src: None,
            connect_src: None,
            font_src: None,
            frame_ancestors: None,
            base_uri: None,
            form_action: None,
            upgrade_insecure_requests: false,
            strict_dynamic: false,
            nonce_in_script_src: false,
            nonce_in_style_src: false,
            report_to: None,
            report_uri: None,
            extra_directives: Vec::new(),
        }
    }

    /// Creates a strict API CSP policy (`default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'`).
    ///
    /// # Returns
    ///
    /// - `Self` - Strict lock-down API policy.
    pub fn strict_api() -> Self {
        Self {
            default_src: Some(SRC_NONE.to_owned()),
            script_src: None,
            style_src: None,
            img_src: None,
            connect_src: None,
            font_src: None,
            frame_ancestors: Some(SRC_NONE.to_owned()),
            base_uri: Some(SRC_NONE.to_owned()),
            form_action: Some(SRC_NONE.to_owned()),
            upgrade_insecure_requests: false,
            strict_dynamic: false,
            nonce_in_script_src: false,
            nonce_in_style_src: false,
            report_to: None,
            report_uri: None,
            extra_directives: Vec::new(),
        }
    }

    /// Creates a modern strict-dynamic nonce CSP Level 3 policy for HTML applications.
    ///
    /// # Returns
    ///
    /// - `Self` - Policy with per-request `script-src` + `style-src` nonces and `'strict-dynamic'`.
    pub fn strict_dynamic_nonce() -> Self {
        Self {
            default_src: Some(SRC_NONE.to_owned()),
            script_src: Some(SRC_SELF.to_owned()),
            style_src: Some(SRC_SELF.to_owned()),
            img_src: Some(SRC_SELF.to_owned()),
            connect_src: Some(SRC_SELF.to_owned()),
            font_src: Some(SRC_SELF.to_owned()),
            frame_ancestors: Some(SRC_NONE.to_owned()),
            base_uri: Some(SRC_NONE.to_owned()),
            form_action: Some(SRC_SELF.to_owned()),
            upgrade_insecure_requests: true,
            strict_dynamic: true,
            nonce_in_script_src: true,
            nonce_in_style_src: true,
            report_to: None,
            report_uri: None,
            extra_directives: Vec::new(),
        }
    }

    /// Sets the `default-src` directive value.
    ///
    /// # Arguments
    ///
    /// - `S` - Source expression list.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_default_src<S>(mut self, value: S) -> Self
    where
        S: Into<String>,
    {
        self.set_default_src(Some(value.into()));
        self
    }

    /// Sets the `script-src` directive value.
    ///
    /// # Arguments
    ///
    /// - `S` - Source expression list.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_script_src<S>(mut self, value: S) -> Self
    where
        S: Into<String>,
    {
        self.set_script_src(Some(value.into()));
        self
    }

    /// Sets the `style-src` directive value.
    ///
    /// # Arguments
    ///
    /// - `S` - Source expression list.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_style_src<S>(mut self, value: S) -> Self
    where
        S: Into<String>,
    {
        self.set_style_src(Some(value.into()));
        self
    }

    /// Sets the `img-src` directive value.
    ///
    /// # Arguments
    ///
    /// - `S` - Source expression list.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_img_src<S>(mut self, value: S) -> Self
    where
        S: Into<String>,
    {
        self.set_img_src(Some(value.into()));
        self
    }

    /// Sets the `connect-src` directive value.
    ///
    /// # Arguments
    ///
    /// - `S` - Source expression list.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_connect_src<S>(mut self, value: S) -> Self
    where
        S: Into<String>,
    {
        self.set_connect_src(Some(value.into()));
        self
    }

    /// Sets the `font-src` directive value.
    ///
    /// # Arguments
    ///
    /// - `S` - Source expression list.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_font_src<S>(mut self, value: S) -> Self
    where
        S: Into<String>,
    {
        self.set_font_src(Some(value.into()));
        self
    }

    /// Sets the `frame-ancestors` directive value.
    ///
    /// # Arguments
    ///
    /// - `S` - Ancestor source expression list.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_frame_ancestors<S>(mut self, value: S) -> Self
    where
        S: Into<String>,
    {
        self.set_frame_ancestors(Some(value.into()));
        self
    }

    /// Sets the `base-uri` directive value.
    ///
    /// # Arguments
    ///
    /// - `S` - Base URI source expression list.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_base_uri<S>(mut self, value: S) -> Self
    where
        S: Into<String>,
    {
        self.set_base_uri(Some(value.into()));
        self
    }

    /// Sets the `form-action` directive value.
    ///
    /// # Arguments
    ///
    /// - `S` - Form action source expression list.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_form_action<S>(mut self, value: S) -> Self
    where
        S: Into<String>,
    {
        self.set_form_action(Some(value.into()));
        self
    }

    /// Toggles the `upgrade-insecure-requests` directive.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether to emit `upgrade-insecure-requests`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_upgrade_insecure_requests(mut self, enabled: bool) -> Self {
        self.set_upgrade_insecure_requests(enabled);
        self
    }

    /// Toggles `'strict-dynamic'` inside `script-src`.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether to include `'strict-dynamic'`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_strict_dynamic(mut self, enabled: bool) -> Self {
        self.set_strict_dynamic(enabled);
        self
    }

    /// Toggles per-request nonce splicing in `script-src`.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether to splice `'nonce-<value>'` into `script-src`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_script_nonce(mut self, enabled: bool) -> Self {
        self.set_nonce_in_script_src(enabled);
        self
    }

    /// Toggles per-request nonce splicing in `style-src`.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether to splice `'nonce-<value>'` into `style-src`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_style_nonce(mut self, enabled: bool) -> Self {
        self.set_nonce_in_style_src(enabled);
        self
    }

    /// Sets the `report-to` endpoint group token.
    ///
    /// # Arguments
    ///
    /// - `S` - Endpoint group token matching a `Reporting-Endpoints` member.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_report_to<S>(mut self, group: S) -> Self
    where
        S: Into<String>,
    {
        self.set_report_to(Some(group.into()));
        self
    }

    /// Sets the legacy `report-uri` endpoint URL.
    ///
    /// # Arguments
    ///
    /// - `S` - Legacy violation report URI.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_report_uri<S>(mut self, uri: S) -> Self
    where
        S: Into<String>,
    {
        self.set_report_uri(Some(uri.into()));
        self
    }

    /// Appends a custom CSP directive (`name` and optional `value`, empty value emits valueless directive).
    ///
    /// # Arguments
    ///
    /// - `N` - Directive token name (e.g., `"object-src"`, `"sandbox"`).
    /// - `V` - Directive value string (empty for valueless directives).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_extra_directive<N, V>(mut self, name: N, value: V) -> Self
    where
        N: Into<String>,
        V: Into<String>,
    {
        self.get_mut_extra_directives()
            .push((name.into(), value.into()));
        self
    }
}

/// Inherent constructors for [`CspReportingEndpoint`].
impl CspReportingEndpoint {
    /// Creates one `Reporting-Endpoints` member (`group="url"`).
    ///
    /// # Arguments
    ///
    /// - `G` - Endpoint group name token.
    /// - `U` - Target reporting collector URL.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed endpoint definition.
    pub fn new<G, U>(group: G, url: U) -> Self
    where
        G: Into<String>,
        U: Into<String>,
    {
        Self {
            group: group.into(),
            url: url.into(),
        }
    }
}

/// Inherent constructors and builders for [`CspRouteRule`].
impl CspRouteRule {
    /// Creates a route override rule scoped to segment-bounded `path_prefix`.
    ///
    /// # Arguments
    ///
    /// - `P` - Path prefix starting with `/` (e.g., `"/api"`, `"/admin"`).
    ///
    /// # Returns
    ///
    /// - `Self` - Route rule builder.
    pub fn new<P>(path_prefix: P) -> Self
    where
        P: Into<String>,
    {
        Self {
            path_prefix: path_prefix.into(),
            policy: None,
            mode: None,
            content_type_filter: None,
            skip: false,
        }
    }

    /// Creates a route rule that completely skips CSP processing for `path_prefix`.
    ///
    /// # Arguments
    ///
    /// - `P` - Path prefix starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Skip route rule.
    pub fn skip_prefix<P>(path_prefix: P) -> Self
    where
        P: Into<String>,
    {
        Self {
            path_prefix: path_prefix.into(),
            policy: None,
            mode: None,
            content_type_filter: None,
            skip: true,
        }
    }

    /// Overrides the CSP policy for paths matching this rule.
    ///
    /// # Arguments
    ///
    /// - `CspPolicy` - Scoped policy template.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated route rule.
    pub fn with_policy(mut self, policy: CspPolicy) -> Self {
        self.set_policy(Some(policy));
        self
    }

    /// Overrides the CSP enforcement mode for paths matching this rule.
    ///
    /// # Arguments
    ///
    /// - `CspMode` - Scoped mode (`Enforce`, `ReportOnly`, or `Monitor`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated route rule.
    pub fn with_mode(mut self, mode: CspMode) -> Self {
        self.set_mode(Some(mode));
        self
    }

    /// Overrides the `Content-Type` response filter for paths matching this rule.
    ///
    /// # Arguments
    ///
    /// - `CspContentTypeFilter` - Scoped filter.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated route rule.
    pub fn with_content_type_filter(mut self, filter: CspContentTypeFilter) -> Self {
        self.set_content_type_filter(Some(filter));
        self
    }
}

/// Constructs a production-ready default [`CspConfig`].
impl Default for CspConfig {
    /// Creates a default configuration enforcing [`CspPolicy::default`] on all responses,
    /// preserving any already-set CSP headers, with a `16 KiB` violation report limit.
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self {
            mode: CspMode::Enforce,
            policy: CspPolicy::default(),
            report_only_policy: None,
            content_type_filter: CspContentTypeFilter::All,
            skip_if_present: true,
            reporting_endpoints: Vec::new(),
            violation_report_path: None,
            max_report_bytes: DEFAULT_MAX_REPORT_BYTES,
            route_rules: Vec::new(),
            exempt_paths: Vec::new(),
            exempt_prefixes: Vec::new(),
        }
    }
}

/// Inherent builder helpers for [`CspConfig`].
impl CspConfig {
    /// Sets the enforcement mode (`Enforce`, `ReportOnly`, or `Monitor`).
    ///
    /// # Arguments
    ///
    /// - `CspMode` - Operating mode.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_mode(mut self, mode: CspMode) -> Self {
        self.set_mode(mode);
        self
    }

    /// Sets the primary [`CspPolicy`].
    ///
    /// # Arguments
    ///
    /// - `CspPolicy` - Primary CSP policy.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_policy(mut self, policy: CspPolicy) -> Self {
        self.set_policy(policy);
        self
    }

    /// Configures an optional secondary `Content-Security-Policy-Report-Only` policy emitted in `Enforce` mode.
    ///
    /// # Arguments
    ///
    /// - `CspPolicy` - Secondary report-only policy.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_report_only_policy(mut self, policy: CspPolicy) -> Self {
        self.set_report_only_policy(Some(policy));
        self
    }

    /// Sets the response `Content-Type` filter.
    ///
    /// # Arguments
    ///
    /// - `CspContentTypeFilter` - Response filter (`All`, `HtmlOnly`, or `DocumentsAndScripts`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_content_type_filter(mut self, filter: CspContentTypeFilter) -> Self {
        self.set_content_type_filter(filter);
        self
    }

    /// Configures whether existing CSP headers on responses are skipped rather than overwritten.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to skip if already set, `false` to overwrite.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_skip_if_present(mut self, skip_if_present: bool) -> Self {
        self.set_skip_if_present(skip_if_present);
        self
    }

    /// Adds a `Reporting-Endpoints` header member (`group="url"`).
    ///
    /// # Arguments
    ///
    /// - `CspReportingEndpoint` - Reporting endpoint definition.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_reporting_endpoint(mut self, endpoint: CspReportingEndpoint) -> Self {
        self.get_mut_reporting_endpoints().push(endpoint);
        self
    }

    /// Activates the built-in lightweight `POST` CSP violation report receiver at `path`.
    ///
    /// # Arguments
    ///
    /// - `P` - Endpoint path starting with `/` (e.g., `"/csp-report"`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_violation_report_path<P>(mut self, path: P) -> Self
    where
        P: Into<String>,
    {
        self.set_violation_report_path(Some(path.into()));
        self
    }

    /// Sets the maximum body byte size accepted by the built-in violation report collector.
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum accepted payload size in bytes (`1..=1048576`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_report_bytes(mut self, max_bytes: usize) -> Self {
        self.set_max_report_bytes(max_bytes);
        self
    }

    /// Appends a segment-bounded path-prefix override [`CspRouteRule`].
    ///
    /// # Arguments
    ///
    /// - `CspRouteRule` - Scoped route rule.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_route_rule(mut self, rule: CspRouteRule) -> Self {
        self.get_mut_route_rules().push(rule);
        self
    }

    /// Adds an exact request path exempted from CSP middleware processing.
    ///
    /// # Arguments
    ///
    /// - `P` - Exact request path starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_exempt_path<P>(mut self, path: P) -> Self
    where
        P: Into<String>,
    {
        self.get_mut_exempt_paths().push(path.into());
        self
    }

    /// Adds a segment-bounded request path prefix exempted from CSP middleware processing.
    ///
    /// # Arguments
    ///
    /// - `P` - Path prefix starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_exempt_prefix<P>(mut self, prefix: P) -> Self
    where
        P: Into<String>,
    {
        self.get_mut_exempt_prefixes().push(prefix.into());
        self
    }
}

/// Implements [`Debug`] for [`CspEngine`].
impl Debug for CspEngine {
    /// Formats summary metadata for [`CspEngine`].
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting result.
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        let Self { inner } = self;
        formatter
            .debug_struct(DEBUG_CSP_ENGINE)
            .field(DEBUG_FIELD_MODE, &inner.mode)
            .field(DEBUG_FIELD_REQUIRES_NONCE, &inner.policy.requires_nonce)
            .field(DEBUG_FIELD_ROUTE_RULES, &inner.route_rules.len())
            .finish()
    }
}

/// Internal helpers for [`CspEngineInner`].
impl CspEngineInner {
    /// Returns the calling thread's cache-line-aligned telemetry stripe.
    ///
    /// # Returns
    ///
    /// - `&CspTelemetryStripe` - Active atomic telemetry stripe.
    #[inline(always)]
    fn stripe(&self) -> &CspTelemetryStripe {
        let Self { telemetry, .. } = self;
        &telemetry[current_telemetry_stripe()]
    }

    /// Checks whether `path` is exempted via exact-path or segment-bounded prefix lists.
    ///
    /// # Arguments
    ///
    /// - `&str` - Request path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when exempted.
    #[inline(always)]
    fn is_exempt(&self, path: &str) -> bool {
        let Self {
            has_exemptions,
            exempt_root_exact,
            exempt_exact_mask,
            exempt_exact_len_mask,
            exempt_exact_has_long,
            exempt_small,
            exempt_set,
            exempt_root_prefix,
            exempt_prefix_mask,
            exempt_prefix_min_len,
            exempt_prefixes,
            ..
        } = self;
        if !*has_exemptions {
            return false;
        }
        if *exempt_root_prefix {
            return true;
        }
        let bytes: &[u8] = path.as_bytes();
        if bytes.len() <= 1 {
            return *exempt_root_exact;
        }
        let b1: u8 = bytes[1];
        if bitset256_contains(exempt_exact_mask, b1) {
            let len_ok: bool = if bytes.len() < 64 {
                ((*exempt_exact_len_mask >> bytes.len()) & 1) != 0
            } else {
                *exempt_exact_has_long
            };
            if len_ok {
                if let Some(set) = exempt_set {
                    if set.contains(path) {
                        return true;
                    }
                } else if exempt_small
                    .iter()
                    .any(|candidate: &String| candidate.as_str() == path)
                {
                    return true;
                }
            }
        }
        if bytes.len() >= *exempt_prefix_min_len && bitset256_contains(exempt_prefix_mask, b1) {
            return exempt_prefixes
                .iter()
                .any(|prefix: &String| matches_segment_prefix(path, prefix));
        }
        false
    }

    /// Resolves the most specific (longest-prefix) [`CompiledRouteOverride`] matching `path`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Request path.
    ///
    /// # Returns
    ///
    /// - `Option<&CompiledRouteOverride>` - Matching route override, if any.
    #[inline(always)]
    fn match_route_rule(&self, path: &str) -> Option<&CompiledRouteOverride> {
        let Self {
            route_rules,
            route_rule_mask,
            route_rule_min_len,
            route_rule_has_root,
            ..
        } = self;
        if route_rules.is_empty() {
            return None;
        }
        let may_match: bool = if *route_rule_has_root {
            true
        } else {
            let bytes: &[u8] = path.as_bytes();
            bytes.len() >= *route_rule_min_len && bitset256_contains(route_rule_mask, bytes[1])
        };
        if !may_match {
            return None;
        }
        route_rules
            .iter()
            .find(|rule: &&CompiledRouteOverride| matches_segment_prefix(path, &rule.path_prefix))
    }
}

/// Inherent implementation of [`CspEngine`].
impl CspEngine {
    /// Validates and compiles `config` into an immutable [`CspEngine`] with no violation callback.
    ///
    /// # Arguments
    ///
    /// - `CspConfig` - Declarative CSP configuration.
    ///
    /// # Returns
    ///
    /// - `Result<Self, CspConfigError>` - Compiled engine or validation error.
    pub fn compile(config: CspConfig) -> Result<Self, CspConfigError> {
        Self::compile_internal(config, None)
    }

    /// Validates and compiles `config` into an immutable [`CspEngine`] with a pluggable violation callback.
    ///
    /// # Arguments
    ///
    /// - `CspConfig` - Declarative CSP configuration.
    /// - `F` - Thread-safe callback invoked for each normalized [`CspViolationReport`].
    ///
    /// # Returns
    ///
    /// - `Result<Self, CspConfigError>` - Compiled engine or validation error.
    pub fn compile_with_handler<F>(config: CspConfig, handler: F) -> Result<Self, CspConfigError>
    where
        F: Fn(&CspViolationReport) + Send + Sync + 'static,
    {
        Self::compile_internal(config, Some(Arc::new(handler)))
    }

    /// Shared internal compiler validating policies, endpoints, paths, and route override rules.
    ///
    /// # Arguments
    ///
    /// - `CspConfig` - Declarative CSP configuration.
    /// - `Option<ViolationHandler>` - Optional pluggable violation report callback.
    ///
    /// # Returns
    ///
    /// - `Result<Self, CspConfigError>` - Compiled engine or validation error.
    fn compile_internal(
        config: CspConfig,
        on_violation: Option<ViolationHandler>,
    ) -> Result<Self, CspConfigError> {
        let max_report_bytes: usize = config.get_max_report_bytes();
        if max_report_bytes == 0 || max_report_bytes > MAX_REPORT_BYTES_LIMIT {
            return Err(CspConfigError::InvalidReportLimit);
        }
        if config.get_route_rules().len() > MAX_ROUTE_RULES {
            return Err(CspConfigError::TooManyRules);
        }
        let policy: CompiledCspPolicy = compile_csp_policy(config.get_policy())?;
        let report_only_policy: Option<CompiledCspPolicy> =
            match config.try_get_report_only_policy() {
                Some(ro_policy) => Some(compile_csp_policy(ro_policy)?),
                None => None,
            };
        let reporting_endpoints_header: Option<String> =
            if config.get_reporting_endpoints().is_empty() {
                None
            } else {
                let mut formatted: String = String::with_capacity(128);
                for (idx, ep) in config.get_reporting_endpoints().iter().enumerate() {
                    let group: &str = ep.get_group().as_str();
                    let url: &str = ep.get_url().as_str();
                    if !is_valid_http_token(group, MAX_ENDPOINT_LEN) || !is_valid_endpoint_url(url)
                    {
                        return Err(CspConfigError::InvalidEndpoint);
                    }
                    if idx > 0 {
                        formatted.push_str(ENDPOINT_SEPARATOR);
                    }
                    formatted.push_str(group);
                    formatted.push_str("=\"");
                    formatted.push_str(url.trim());
                    formatted.push('"');
                }
                Some(formatted)
            };
        let violation_report_path: Option<String> = match config.try_get_violation_report_path() {
            Some(raw_path) => Some(normalize_path(raw_path)?),
            None => None,
        };
        let mut compiled_rules: Vec<CompiledRouteOverride> =
            Vec::with_capacity(config.get_route_rules().len());
        for rule in config.get_route_rules() {
            let prefix: String = normalize_path(rule.get_path_prefix())?;
            let compiled_policy: Option<CompiledCspPolicy> = match rule.try_get_policy() {
                Some(p) => Some(compile_csp_policy(p)?),
                None => None,
            };
            compiled_rules.push(CompiledRouteOverride {
                path_prefix: prefix,
                policy: compiled_policy,
                mode: rule.try_get_mode(),
                content_type_filter: rule.try_get_content_type_filter(),
                skip: rule.get_skip(),
            });
        }
        compiled_rules.sort_by(|a: &CompiledRouteOverride, b: &CompiledRouteOverride| {
            b.path_prefix.len().cmp(&a.path_prefix.len())
        });
        let mut route_rule_mask: [u64; 4] = [0u64; 4];
        let mut route_rule_min_len: usize = usize::MAX;
        let mut route_rule_has_root: bool = false;
        for rule in &compiled_rules {
            let rb: &[u8] = rule.path_prefix.as_bytes();
            if rb.len() <= 1 {
                route_rule_has_root = true;
            } else {
                bitset256_set(&mut route_rule_mask, rb[1]);
                if rb.len() < route_rule_min_len {
                    route_rule_min_len = rb.len();
                }
            }
        }
        let mut exempt_root_exact: bool = false;
        let mut exempt_exact_mask: [u64; 4] = [0u64; 4];
        let mut exempt_exact_len_mask: u64 = 0;
        let mut exempt_exact_has_long: bool = false;
        let mut norm_exempt_paths: Vec<String> =
            Vec::with_capacity(config.get_exempt_paths().len());
        for raw_path in config.get_exempt_paths() {
            let norm: String = normalize_path(raw_path)?;
            let nb: &[u8] = norm.as_bytes();
            if nb.len() <= 1 {
                exempt_root_exact = true;
            } else {
                bitset256_set(&mut exempt_exact_mask, nb[1]);
                if nb.len() < 64 {
                    exempt_exact_len_mask |= 1u64 << nb.len();
                } else {
                    exempt_exact_has_long = true;
                }
                norm_exempt_paths.push(norm);
            }
        }
        let (exempt_small, exempt_set): (Box<[String]>, Option<HashSetXxHash3_64<String>>) =
            if norm_exempt_paths.len() > EXACT_SET_THRESHOLD {
                let mut set: HashSetXxHash3_64<String> =
                    HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
                for path in norm_exempt_paths {
                    set.insert(path);
                }
                (Box::new([]), Some(set))
            } else {
                (norm_exempt_paths.into_boxed_slice(), None)
            };
        let mut exempt_root_prefix: bool = false;
        let mut exempt_prefix_mask: [u64; 4] = [0u64; 4];
        let mut exempt_prefix_min_len: usize = usize::MAX;
        let mut norm_exempt_prefixes: Vec<String> =
            Vec::with_capacity(config.get_exempt_prefixes().len());
        for raw_prefix in config.get_exempt_prefixes() {
            let norm: String = normalize_path(raw_prefix)?;
            let pb: &[u8] = norm.as_bytes();
            if pb.len() <= 1 {
                exempt_root_prefix = true;
            } else {
                bitset256_set(&mut exempt_prefix_mask, pb[1]);
                if pb.len() < exempt_prefix_min_len {
                    exempt_prefix_min_len = pb.len();
                }
                norm_exempt_prefixes.push(norm);
            }
        }
        let has_exemptions: bool = exempt_root_exact
            || exempt_root_prefix
            || !exempt_small.is_empty()
            || exempt_set.is_some()
            || !norm_exempt_prefixes.is_empty();
        let telemetry: Box<[CspTelemetryStripe; TELEMETRY_STRIPE_COUNT]> =
            Box::new(from_fn(|_: usize| -> CspTelemetryStripe {
                CspTelemetryStripe::default()
            }));
        Ok(Self {
            inner: Arc::new(CspEngineInner {
                mode: config.get_mode(),
                policy,
                report_only_policy,
                content_type_filter: config.get_content_type_filter(),
                skip_if_present: config.get_skip_if_present(),
                reporting_endpoints_header,
                violation_report_path,
                max_report_bytes,
                on_violation,
                route_rules: compiled_rules.into_boxed_slice(),
                route_rule_mask,
                route_rule_min_len,
                route_rule_has_root,
                exempt_root_exact,
                exempt_exact_mask,
                exempt_exact_len_mask,
                exempt_exact_has_long,
                exempt_small,
                exempt_set,
                exempt_root_prefix,
                exempt_prefix_mask,
                exempt_prefix_min_len,
                exempt_prefixes: norm_exempt_prefixes.into_boxed_slice(),
                has_exemptions,
                telemetry,
            }),
        })
    }

    /// Evaluates an incoming request synchronously: handles built-in violation report submissions
    /// or generates and stores a 128-bit cryptographic nonce in `Context` when required by the active policy.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `CspDecision` - Synchronous request evaluation outcome.
    #[inline(always)]
    pub fn evaluate_request(&self, ctx: &mut Context) -> CspDecision {
        let Self { inner } = self;
        let path: &str = ctx.get_request().get_path().as_str();
        if let Some(report_path) = inner.violation_report_path.as_deref()
            && path == report_path
            && *ctx.get_request().get_method() == Method::Post
        {
            let status: CspViolationStatus = self.ingest_violation_request(ctx);
            return CspDecision::ViolationHandled(status);
        }
        if inner.is_exempt(path) {
            return CspDecision::Skipped;
        }
        let matched_rule: Option<&CompiledRouteOverride> = inner.match_route_rule(path);
        if let Some(rule) = matched_rule
            && rule.skip
        {
            return CspDecision::Skipped;
        }
        let effective_policy: &CompiledCspPolicy = matched_rule
            .and_then(|rule: &CompiledRouteOverride| rule.policy.as_ref())
            .unwrap_or(&inner.policy);
        let ro_needs_nonce: bool = inner
            .report_only_policy
            .as_ref()
            .is_some_and(|ro: &CompiledCspPolicy| ro.requires_nonce);
        if effective_policy.requires_nonce || ro_needs_nonce {
            let nonce: CspNonce = CspNonce::generate();
            stash_nonce_in_place(ctx, nonce);
            inner
                .stripe()
                .nonces_generated
                .fetch_add(1, Ordering::Relaxed);
            return CspDecision::NonceGenerated(nonce);
        }
        CspDecision::Continue
    }

    /// Validates, parses, counts, and dispatches a `POST` CSP violation report submission.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active request context carrying the violation payload.
    ///
    /// # Returns
    ///
    /// - `CspViolationStatus` - Collector status (`Accepted`, `BadRequest`, `PayloadTooLarge`, or `UnsupportedMediaType`).
    #[cold]
    #[inline(never)]
    fn ingest_violation_request(&self, ctx: &Context) -> CspViolationStatus {
        let Self { inner } = self;
        let body: &[u8] = ctx.get_request().get_body().as_slice();
        if body.len() > inner.max_report_bytes {
            return CspViolationStatus::PayloadTooLarge;
        }
        let raw_ct: Option<&str> =
            request_header_back(ctx.get_request().get_headers(), CONTENT_TYPE);
        if !is_accepted_report_content_type(raw_ct) {
            return CspViolationStatus::UnsupportedMediaType;
        }
        let Some(reports) = parse_csp_violation_reports(body) else {
            return CspViolationStatus::BadRequest;
        };
        let count: u64 = reports.len() as u64;
        inner
            .stripe()
            .violations_received
            .fetch_add(count, Ordering::Relaxed);
        if let Some(handler) = inner.on_violation.as_ref() {
            for report in &reports {
                handler(report);
            }
        }
        CspViolationStatus::Accepted
    }

    /// Applies precompiled CSP headers (splicing any per-request nonce in one pass) and optional
    /// `Reporting-Endpoints` onto the outgoing response in `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when at least one CSP header was emitted on the response.
    #[inline(always)]
    pub fn apply_response(&self, ctx: &mut Context) -> bool {
        let Self { inner } = self;
        let path: &str = ctx.get_request().get_path().as_str();
        let stripe: &CspTelemetryStripe = inner.stripe();
        if inner.is_exempt(path) {
            stripe.skipped.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let matched_rule: Option<&CompiledRouteOverride> = inner.match_route_rule(path);
        if let Some(rule) = matched_rule {
            stripe.overridden.fetch_add(1, Ordering::Relaxed);
            if rule.skip {
                stripe.skipped.fetch_add(1, Ordering::Relaxed);
                return false;
            }
        }
        let effective_mode: CspMode = matched_rule
            .and_then(|rule: &CompiledRouteOverride| rule.mode)
            .unwrap_or(inner.mode);
        if effective_mode == CspMode::Monitor {
            stripe.skipped.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let effective_filter: CspContentTypeFilter = matched_rule
            .and_then(|rule: &CompiledRouteOverride| rule.content_type_filter)
            .unwrap_or(inner.content_type_filter);
        let effective_policy: &CompiledCspPolicy = matched_rule
            .and_then(|rule: &CompiledRouteOverride| rule.policy.as_ref())
            .unwrap_or(&inner.policy);
        let ro_needs_nonce: bool = inner
            .report_only_policy
            .as_ref()
            .is_some_and(|ro: &CompiledCspPolicy| ro.requires_nonce);
        if inner.report_only_policy.is_none()
            && inner.reporting_endpoints_header.is_none()
            && ctx.get_response().get_headers().capacity() <= SMALL_MAP_CAP_LIMIT
        {
            let nonce: Option<CspNonce> = if effective_policy.requires_nonce {
                find_attr_ref(ctx.get_attributes(), CSP_NONCE_ATTR_MAP_KEY)
                    .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<CspNonce>())
                    .copied()
            } else {
                None
            };
            let headers: &mut ResponseHeaders = ctx.get_mut_response().get_mut_headers();
            let need_ct: bool = effective_filter != CspContentTypeFilter::All;
            let mut ct_ok: bool = !need_ct;
            let mut csp_slot: Option<&mut VecDeque<String>> = None;
            let mut csp_ci_found: bool = false;
            if effective_mode == CspMode::Enforce {
                for (name, values) in headers.iter_mut() {
                    let nlen: usize = name.len();
                    if need_ct
                        && nlen == CONTENT_TYPE.len()
                        && name.eq_ignore_ascii_case(CONTENT_TYPE)
                    {
                        ct_ok = values.front().is_some_and(|v: &String| {
                            matches_content_type_str(v.as_str(), effective_filter)
                        });
                    } else if nlen == CSP_HEADER.len() {
                        if name.as_str() == CSP_HEADER {
                            csp_slot = Some(values);
                        } else if inner.skip_if_present && name.eq_ignore_ascii_case(CSP_HEADER) {
                            csp_ci_found = true;
                        }
                    }
                }
                if !ct_ok || (inner.skip_if_present && (csp_slot.is_some() || csp_ci_found)) {
                    stripe.skipped.fetch_add(1, Ordering::Relaxed);
                    return false;
                }
                if let Some(vals) = csp_slot {
                    write_compiled_policy_into_deque(vals, effective_policy, nonce);
                } else {
                    let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
                    dq.push_back(build_compiled_policy_string(effective_policy, nonce));
                    let _: Option<VecDeque<String>> = headers.insert(CSP_HEADER.to_owned(), dq);
                }
                stripe.applied.fetch_add(1, Ordering::Relaxed);
                return true;
            }
            for (name, values) in headers.iter_mut() {
                let nlen: usize = name.len();
                if need_ct && nlen == CONTENT_TYPE.len() && name.eq_ignore_ascii_case(CONTENT_TYPE)
                {
                    ct_ok = values.front().is_some_and(|v: &String| {
                        matches_content_type_str(v.as_str(), effective_filter)
                    });
                } else if nlen == CSP_REPORT_ONLY_HEADER.len() {
                    if name.as_str() == CSP_REPORT_ONLY_HEADER {
                        csp_slot = Some(values);
                    } else if inner.skip_if_present
                        && name.eq_ignore_ascii_case(CSP_REPORT_ONLY_HEADER)
                    {
                        csp_ci_found = true;
                    }
                }
            }
            if !ct_ok || (inner.skip_if_present && (csp_slot.is_some() || csp_ci_found)) {
                stripe.skipped.fetch_add(1, Ordering::Relaxed);
                return false;
            }
            if let Some(vals) = csp_slot {
                write_compiled_policy_into_deque(vals, effective_policy, nonce);
            } else {
                let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
                dq.push_back(build_compiled_policy_string(effective_policy, nonce));
                let _: Option<VecDeque<String>> =
                    headers.insert(CSP_REPORT_ONLY_HEADER.to_owned(), dq);
            }
            stripe.report_only_applied.fetch_add(1, Ordering::Relaxed);
            return true;
        }
        if !matches_content_type(ctx.get_response().get_headers(), effective_filter) {
            stripe.skipped.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let nonce: Option<CspNonce> = if effective_policy.requires_nonce || ro_needs_nonce {
            find_attr_ref(ctx.get_attributes(), CSP_NONCE_ATTR_MAP_KEY)
                .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<CspNonce>())
                .copied()
        } else {
            None
        };
        let mut emitted: bool = false;
        if effective_mode == CspMode::Enforce {
            let already_set: bool = inner.skip_if_present
                && find_header_ignore_ascii_case(ctx.get_response().get_headers(), CSP_HEADER)
                    .is_some();
            if already_set {
                stripe.skipped.fetch_add(1, Ordering::Relaxed);
            } else {
                set_compiled_policy_header(
                    ctx.get_mut_response(),
                    CSP_HEADER,
                    effective_policy,
                    nonce,
                );
                stripe.applied.fetch_add(1, Ordering::Relaxed);
                emitted = true;
            }
            if let Some(ro_policy) = inner.report_only_policy.as_ref() {
                let ro_already_set: bool = inner.skip_if_present
                    && find_header_ignore_ascii_case(
                        ctx.get_response().get_headers(),
                        CSP_REPORT_ONLY_HEADER,
                    )
                    .is_some();
                if !ro_already_set {
                    set_compiled_policy_header(
                        ctx.get_mut_response(),
                        CSP_REPORT_ONLY_HEADER,
                        ro_policy,
                        nonce,
                    );
                    stripe.report_only_applied.fetch_add(1, Ordering::Relaxed);
                    emitted = true;
                }
            }
        } else {
            let already_set: bool = inner.skip_if_present
                && find_header_ignore_ascii_case(
                    ctx.get_response().get_headers(),
                    CSP_REPORT_ONLY_HEADER,
                )
                .is_some();
            if already_set {
                stripe.skipped.fetch_add(1, Ordering::Relaxed);
            } else {
                set_compiled_policy_header(
                    ctx.get_mut_response(),
                    CSP_REPORT_ONLY_HEADER,
                    effective_policy,
                    nonce,
                );
                stripe.report_only_applied.fetch_add(1, Ordering::Relaxed);
                emitted = true;
            }
        }
        if emitted
            && let Some(endpoints_val) = inner.reporting_endpoints_header.as_ref()
            && find_header_ignore_ascii_case(
                ctx.get_response().get_headers(),
                REPORTING_ENDPOINTS_HEADER,
            )
            .is_none()
        {
            ctx.get_mut_response()
                .set_header(REPORTING_ENDPOINTS_HEADER, endpoints_val);
        }
        emitted
    }

    /// Aggregates all 32 cache-line-aligned atomic telemetry stripes into a point-in-time snapshot.
    ///
    /// # Returns
    ///
    /// - `CspMetricsSnapshot` - Aggregated counters across all worker threads.
    pub fn metrics(&self) -> CspMetricsSnapshot {
        let Self { inner } = self;
        let mut snap: CspMetricsSnapshot = CspMetricsSnapshot::default();
        for stripe in inner.telemetry.iter() {
            snap.applied += stripe.applied.load(Ordering::Relaxed);
            snap.report_only_applied += stripe.report_only_applied.load(Ordering::Relaxed);
            snap.nonces_generated += stripe.nonces_generated.load(Ordering::Relaxed);
            snap.violations_received += stripe.violations_received.load(Ordering::Relaxed);
            snap.skipped += stripe.skipped.load(Ordering::Relaxed);
            snap.overridden += stripe.overridden.load(Ordering::Relaxed);
        }
        snap
    }
}

/// Process-wide lifecycle controller for [`CspPlugin`].
impl CspPlugin {
    /// Compiles `config` and installs the global [`CspEngine`] used by [`CspRequestHook`] and [`CspResponseHook`].
    ///
    /// # Arguments
    ///
    /// - `CspConfig` - Declarative CSP configuration.
    ///
    /// # Returns
    ///
    /// - `Result<(), CspConfigError>` - `Ok(())` on first installation, or `AlreadyInitialized` / validation error.
    pub fn init(config: CspConfig) -> Result<(), CspConfigError> {
        let engine: CspEngine = CspEngine::compile(config)?;
        GLOBAL_CSP_ENGINE
            .set(engine)
            .map_err(|_: CspEngine| CspConfigError::AlreadyInitialized)
    }

    /// Compiles `config` with a pluggable violation callback and installs the global [`CspEngine`].
    ///
    /// # Arguments
    ///
    /// - `CspConfig` - Declarative CSP configuration.
    /// - `F` - Thread-safe violation callback.
    ///
    /// # Returns
    ///
    /// - `Result<(), CspConfigError>` - `Ok(())` on first installation, or error.
    pub fn init_with_handler<F>(config: CspConfig, handler: F) -> Result<(), CspConfigError>
    where
        F: Fn(&CspViolationReport) + Send + Sync + 'static,
    {
        let engine: CspEngine = CspEngine::compile_with_handler(config, handler)?;
        GLOBAL_CSP_ENGINE
            .set(engine)
            .map_err(|_: CspEngine| CspConfigError::AlreadyInitialized)
    }

    /// Returns a reference to the installed global [`CspEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<&'static CspEngine>` - Installed engine reference, or `None`.
    #[inline(always)]
    pub fn engine() -> Option<&'static CspEngine> {
        GLOBAL_CSP_ENGINE.get()
    }

    /// Reports whether [`CspPlugin::init`] has installed a global engine.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when initialized.
    #[inline(always)]
    pub fn is_initialized() -> bool {
        GLOBAL_CSP_ENGINE.get().is_some()
    }

    /// Retrieves the per-request [`CspNonce`] stored in `ctx` by [`CspRequestHook`].
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<CspNonce>` - Stack-allocated 24-byte Base64URL nonce, if generated for this request.
    #[inline(always)]
    pub fn nonce(ctx: &Context) -> Option<CspNonce> {
        find_attr_ref(ctx.get_attributes(), CSP_NONCE_ATTR_MAP_KEY)
            .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<CspNonce>())
            .copied()
    }

    /// Returns a point-in-time telemetry snapshot from the global [`CspEngine`], or zeros if uninitialized.
    ///
    /// # Returns
    ///
    /// - `CspMetricsSnapshot` - Aggregated counters.
    pub fn metrics() -> CspMetricsSnapshot {
        GLOBAL_CSP_ENGINE
            .get()
            .map_or_else(CspMetricsSnapshot::default, CspEngine::metrics)
    }
}

/// Implements [`ServerHook`] for [`CspRequestHook`].
impl ServerHook for CspRequestHook {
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

    /// Zero-future synchronous fast path generating per-request 128-bit cryptographic nonces without
    /// async state machines; only defers to [`Self::handle`] when replying to a `POST` violation report.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active stream.
    /// - `&mut Context` - Active context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` synchronously, or `None` to transmit the violation response.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = GLOBAL_CSP_ENGINE.get() else {
            return Some(Status::Continue);
        };
        match engine.evaluate_request(ctx) {
            CspDecision::Skipped | CspDecision::Continue | CspDecision::NonceGenerated(_) => {
                Some(Status::Continue)
            }
            CspDecision::ViolationHandled(status) => {
                set_attr_reuse(ctx, CSP_VIOLATION_STATUS_MAP_KEY, Arc::new(status));
                None
            }
        }
    }

    /// Sends the deferred violation collector response (`204`/`400`/`413`/`415`) onto `stream`.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active stream.
    /// - `&mut Context` - Active context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Reject` after answering a violation report, or `Status::Continue` when transparent.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(status) = find_attr_ref(ctx.get_attributes(), CSP_VIOLATION_STATUS_MAP_KEY)
            .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<CspViolationStatus>())
            .copied()
        else {
            return Status::Continue;
        };
        send_violation_response(status, stream, ctx).await;
        Status::Reject
    }
}

/// Implements [`ServerHook`] for [`CspResponseHook`].
impl ServerHook for CspResponseHook {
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

    /// Zero-future synchronous fast path emitting precompiled CSP and `Reporting-Endpoints` headers.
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
        if let Some(engine) = GLOBAL_CSP_ENGINE.get() {
            let _: bool = engine.apply_response(ctx);
        }
        Some(Status::Continue)
    }

    /// Fallback async entry point delegating to [`CspEngine::apply_response`].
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
        if let Some(engine) = GLOBAL_CSP_ENGINE.get() {
            let _: bool = engine.apply_response(ctx);
        }
        Status::Continue
    }
}
