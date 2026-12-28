use super::*;

/// Formats [`ContentSecurityNonceError`] into human-readable diagnostics.
impl Display for ContentSecurityNonceError {
    /// Writes a descriptive validation or initialization error message to `formatter`.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting status.
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPlaceholder => write!(formatter, "{ERR_INVALID_PLACEHOLDER}"),
            Self::InvalidDirectiveValue(val) => {
                write!(formatter, "{ERR_INVALID_DIRECTIVE_VALUE}{val}")
            }
            Self::InvalidReportEndpoint(val) => {
                write!(formatter, "{ERR_INVALID_REPORT_ENDPOINT}{val}")
            }
            Self::InvalidPathRule(val) => write!(formatter, "{ERR_INVALID_PATH_RULE}{val}"),
            Self::InvalidHeaderName(val) => write!(formatter, "{ERR_INVALID_HEADER_NAME}{val}"),
            Self::InvalidMaxBodyBytes => write!(formatter, "{ERR_INVALID_MAX_BODY_BYTES}"),
            Self::AlreadyInitialized => write!(formatter, "{ERR_ALREADY_INITIALIZED}"),
        }
    }
}

/// Marks [`ContentSecurityNonceError`] as a standard error type.
impl Error for ContentSecurityNonceError {}

/// Byte-length helpers for [`NonceSize`].
impl NonceSize {
    /// Returns the raw cryptographic byte count for this entropy tier (`16`, `24`, or `32`).
    ///
    /// # Returns
    ///
    /// - `usize` - Raw random byte length.
    #[inline(always)]
    #[must_use]
    pub fn raw_len(self) -> usize {
        match self {
            Self::Bits128 => NONCE_RAW_LEN_128,
            Self::Bits192 => NONCE_RAW_LEN_192,
            Self::Bits256 => NONCE_RAW_LEN_256,
        }
    }

    /// Returns the RFC 4648 Base64URL encoded byte length (`24`, `32`, or `44`).
    ///
    /// # Returns
    ///
    /// - `usize` - Encoded Base64URL byte length.
    #[inline(always)]
    #[must_use]
    pub fn encoded_len(self) -> usize {
        match self {
            Self::Bits128 => NONCE_B64_LEN_128,
            Self::Bits192 => NONCE_B64_LEN_192,
            Self::Bits256 => NONCE_B64_LEN_256,
        }
    }
}

/// Diagnostic header label mapping for [`ContentSecurityNonceAction`].
impl ContentSecurityNonceAction {
    /// Returns the canonical lowercase ASCII header label for this action.
    ///
    /// # Returns
    ///
    /// - `&'static str` - Diagnostic header value.
    #[inline(always)]
    #[must_use]
    pub fn as_label(self) -> &'static str {
        match self {
            Self::Enforced => ACTION_LABEL_ENFORCED,
            Self::ReportOnly => ACTION_LABEL_REPORT_ONLY,
            Self::Monitored => ACTION_LABEL_MONITORED,
            Self::Skipped => ACTION_LABEL_SKIPPED,
            Self::BypassedSizeCap => ACTION_LABEL_BYPASSED_SIZE_CAP,
        }
    }
}

/// Stack-allocated Base64URL accessors for [`ContentSecurityNonce`].
impl ContentSecurityNonce {
    /// Borrows the encoded Base64URL nonce bytes (`24`, `32`, or `44` ASCII bytes).
    ///
    /// # Returns
    ///
    /// - `&[u8]` - Encoded Base64URL bytes.
    #[inline(always)]
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        let Self { bytes, len } = self;
        &bytes[..usize::from(*len)]
    }

    /// Borrows the encoded Base64URL nonce as an ASCII UTF-8 string slice.
    ///
    /// # Returns
    ///
    /// - `&str` - Encoded Base64URL nonce string.
    #[inline(always)]
    #[must_use]
    pub fn as_str(&self) -> &str {
        unsafe { from_utf8_unchecked(self.as_bytes()) }
    }

    /// Returns the encoded Base64URL byte length (`24`, `32`, or `44`).
    ///
    /// # Returns
    ///
    /// - `usize` - Encoded byte length.
    #[inline(always)]
    #[must_use]
    pub fn len(&self) -> usize {
        let Self { len, .. } = self;
        usize::from(*len)
    }

    /// Reports whether this nonce has zero length.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when empty.
    #[inline(always)]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns the [`NonceSize`] corresponding to this nonce's encoded length.
    ///
    /// # Returns
    ///
    /// - `NonceSize` - Entropy size variant.
    #[inline(always)]
    #[must_use]
    pub fn size(&self) -> NonceSize {
        match self.len() {
            NONCE_B64_LEN_192 => NonceSize::Bits192,
            NONCE_B64_LEN_256 => NonceSize::Bits256,
            _ => NonceSize::Bits128,
        }
    }
}

/// Formats [`ContentSecurityNonce`] directly as its Base64URL string representation.
impl Display for ContentSecurityNonce {
    /// Writes the encoded Base64URL nonce string to `formatter`.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting status.
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Constructors and fluent builders for [`NoncePathRule`].
impl NoncePathRule {
    /// Creates a new [`NoncePathRule`] targeting segment-bounded `path_prefix`.
    ///
    /// # Arguments
    ///
    /// - `S` - Path prefix convertible into `String`.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed path rule with no overrides yet.
    #[must_use]
    pub fn new<S>(path_prefix: S) -> Self
    where
        S: Into<String>,
    {
        Self {
            path_prefix: path_prefix.into(),
            mode: None,
            rewrite_html: None,
            inject_script_tags: None,
            inject_style_tags: None,
            skip: false,
        }
    }

    /// Creates a [`NoncePathRule`] that completely skips CSP nonce processing for `path_prefix`.
    ///
    /// # Arguments
    ///
    /// - `S` - Path prefix convertible into `String`.
    ///
    /// # Returns
    ///
    /// - `Self` - Skip path rule.
    #[must_use]
    pub fn skip_prefix<S>(path_prefix: S) -> Self
    where
        S: Into<String>,
    {
        Self {
            path_prefix: path_prefix.into(),
            mode: None,
            rewrite_html: None,
            inject_script_tags: None,
            inject_style_tags: None,
            skip: true,
        }
    }

    /// Overrides the enforcement mode for requests matching this rule.
    ///
    /// # Arguments
    ///
    /// - `NoncePolicyMode` - Mode override.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    #[must_use]
    pub fn with_mode(mut self, mode: NoncePolicyMode) -> Self {
        let _: &mut Self = self.set_mode(Some(mode));
        self
    }

    /// Overrides HTML placeholder rewriting for requests matching this rule.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether placeholder replacement runs on matching responses.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    #[must_use]
    pub fn with_rewrite_html(mut self, rewrite: bool) -> Self {
        let _: &mut Self = self.set_rewrite_html(Some(rewrite));
        self
    }

    /// Overrides `<script>` and `<style>` tag auto-nonce stamping for requests matching this rule.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether `<script>` tags are stamped automatically.
    /// - `bool` - Whether `<style>` tags are stamped automatically.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    #[must_use]
    pub fn with_tag_injection(mut self, script: bool, style: bool) -> Self {
        let _: &mut Self = self
            .set_inject_script_tags(Some(script))
            .set_inject_style_tags(Some(style));
        self
    }
}

/// Default strict-dynamic SPA configuration for [`ContentSecurityNonceConfig`].
impl Default for ContentSecurityNonceConfig {
    /// Returns the default strict-dynamic CSP nonce configuration (`Enforce`, 128-bit nonces, `'strict-dynamic'`).
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self {
            enabled: true,
            mode: NoncePolicyMode::Enforce,
            nonce_size: NonceSize::Bits128,
            strict_dynamic: true,
            nonce_in_script_src: true,
            nonce_in_style_src: true,
            default_src: Some(DEFAULT_SRC_SELF.to_owned()),
            script_src_extra: None,
            style_src_extra: None,
            base_uri: Some(DEFAULT_SRC_SELF.to_owned()),
            object_src: Some(DIRECTIVE_NONE.to_owned()),
            frame_ancestors: Some(DIRECTIVE_NONE.to_owned()),
            img_src: Some(DEFAULT_IMG_SRC.to_owned()),
            font_src: None,
            connect_src: None,
            upgrade_insecure_requests: false,
            extra_directives: Vec::new(),
            report_to_group: None,
            report_to_url: None,
            report_uri: None,
            rewrite_html_placeholders: true,
            html_placeholder: DEFAULT_NONCE_PLACEHOLDER.to_owned(),
            inject_script_tags: false,
            inject_style_tags: false,
            html_only_header: true,
            skip_if_present: false,
            max_html_body_bytes: DEFAULT_MAX_HTML_BODY_BYTES,
            emit_diagnostic_header: false,
            diagnostic_header: DEFAULT_NONCE_DIAGNOSTIC_HEADER.to_owned(),
            path_rules: Vec::new(),
            excluded_paths: Vec::new(),
            excluded_prefixes: Vec::new(),
        }
    }
}

/// Five enterprise presets and fluent builders for [`ContentSecurityNonceConfig`].
impl ContentSecurityNonceConfig {
    /// Builds a [`ContentSecurityNonceConfig`] from one of the five enterprise presets.
    ///
    /// # Arguments
    ///
    /// - `ContentSecurityNoncePreset` - Enterprise preset identifier.
    ///
    /// # Returns
    ///
    /// - `Self` - Preset-configured [`ContentSecurityNonceConfig`].
    #[must_use]
    pub fn from_preset(preset: ContentSecurityNoncePreset) -> Self {
        match preset {
            ContentSecurityNoncePreset::StrictDynamicSpa => Self::strict_dynamic_spa(),
            ContentSecurityNoncePreset::SsrHtmlRewrite => Self::ssr_html_rewrite(),
            ContentSecurityNoncePreset::ReportOnlyRollout => Self::report_only_rollout(),
            ContentSecurityNoncePreset::ApiHeaderOnly => Self::api_header_only(),
            ContentSecurityNoncePreset::MonitorAudit => Self::monitor_audit(),
        }
    }

    /// Enterprise preset #1: strict `'nonce-...' 'strict-dynamic'` SPA policy with 128-bit nonces and placeholder rewrite.
    ///
    /// # Returns
    ///
    /// - `Self` - Strict dynamic SPA configuration.
    #[must_use]
    pub fn strict_dynamic_spa() -> Self {
        let mut config: Self = Self::default();
        let _: &mut Self = config.set_upgrade_insecure_requests(true);
        config
    }

    /// Enterprise preset #2: SSR HTML auto-nonce stamper (`<script>`, `<style>`, and `{{CSP_NONCE}}`) with 192-bit nonces.
    ///
    /// # Returns
    ///
    /// - `Self` - SSR HTML rewrite configuration.
    #[must_use]
    pub fn ssr_html_rewrite() -> Self {
        let mut config: Self = Self::default();
        let _: &mut Self = config
            .set_nonce_size(NonceSize::Bits192)
            .set_rewrite_html_placeholders(true)
            .set_inject_script_tags(true)
            .set_inject_style_tags(true)
            .set_upgrade_insecure_requests(true);
        config
    }

    /// Enterprise preset #3: non-breaking `ReportOnly` rollout with `Reporting-Endpoints` and `report-to`.
    ///
    /// # Returns
    ///
    /// - `Self` - Report-only rollout configuration.
    #[must_use]
    pub fn report_only_rollout() -> Self {
        let mut config: Self = Self::default();
        let _: &mut Self = config
            .set_mode(NoncePolicyMode::ReportOnly)
            .set_report_to_group(Some(PRESET_REPORT_GROUP.to_owned()))
            .set_report_to_url(Some(PRESET_REPORT_URL.to_owned()))
            .set_emit_diagnostic_header(true);
        config
    }

    /// Enterprise preset #4: zero-body-scan API header-only CSP emitting `default-src 'none'` on all responses.
    ///
    /// # Returns
    ///
    /// - `Self` - API header-only configuration.
    #[must_use]
    pub fn api_header_only() -> Self {
        let mut config: Self = Self::default();
        let _: &mut Self = config
            .set_default_src(Some(DIRECTIVE_NONE.to_owned()))
            .set_img_src(None)
            .set_nonce_in_style_src(false)
            .set_rewrite_html_placeholders(false)
            .set_inject_script_tags(false)
            .set_inject_style_tags(false)
            .set_html_only_header(false);
        config
    }

    /// Enterprise preset #5: non-blocking `MonitorOnly` telemetry audit preset emitting diagnostic headers only.
    ///
    /// # Returns
    ///
    /// - `Self` - Monitor audit configuration.
    #[must_use]
    pub fn monitor_audit() -> Self {
        let mut config: Self = Self::default();
        let _: &mut Self = config
            .set_mode(NoncePolicyMode::MonitorOnly)
            .set_emit_diagnostic_header(true);
        config
    }

    /// Appends a segment-bounded [`NoncePathRule`] override.
    ///
    /// # Arguments
    ///
    /// - `NoncePathRule` - Route override rule.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn add_path_rule(mut self, rule: NoncePathRule) -> Self {
        self.get_mut_path_rules().push(rule);
        self
    }

    /// Appends an exact excluded path.
    ///
    /// # Arguments
    ///
    /// - `S` - Exact path starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn add_excluded_path<S>(mut self, path: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_excluded_paths().push(path.into());
        self
    }

    /// Appends a segment-bounded excluded path prefix.
    ///
    /// # Arguments
    ///
    /// - `S` - Prefix path starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn add_excluded_prefix<S>(mut self, prefix: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_excluded_prefixes().push(prefix.into());
        self
    }

    /// Appends a custom CSP directive `(name, value)` pair.
    ///
    /// # Arguments
    ///
    /// - `K` - Directive token name (for example `"worker-src"`).
    /// - `V` - Directive source list value.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn add_extra_directive<K, V>(mut self, name: K, value: V) -> Self
    where
        K: Into<String>,
        V: Into<String>,
    {
        self.get_mut_extra_directives()
            .push((name.into(), value.into()));
        self
    }
}

/// Thread-local ChaCha20 CSPRNG refill and automatic counter-wrap rekeying.
impl ChaChaNonceRng {
    /// Refills the 64-byte keystream buffer, rekeying automatically when the 32-bit counter wraps.
    #[inline]
    pub(crate) fn refill(&mut self) {
        let Self {
            key,
            nonce,
            counter,
            buffer,
            offset,
        } = self;
        *buffer = chacha20_block(key, *counter, nonce);
        *offset = 0;
        let (next_ctr, wrapped): (u32, bool) = counter.overflowing_add(1);
        if wrapped {
            let rekey_block: [u8; CHACHA_BLOCK_BYTES] = chacha20_block(key, 0, nonce);
            let mut idx: usize = 0;
            while idx < 8 {
                let b: usize = idx * 4;
                key[idx] = u32::from_le_bytes([
                    rekey_block[b],
                    rekey_block[b + 1],
                    rekey_block[b + 2],
                    rekey_block[b + 3],
                ]);
                idx += 1;
            }
            let mut nidx: usize = 0;
            while nidx < 3 {
                let b: usize = 32 + nidx * 4;
                nonce[nidx] = u32::from_le_bytes([
                    rekey_block[b],
                    rekey_block[b + 1],
                    rekey_block[b + 2],
                    rekey_block[b + 3],
                ]);
                nidx += 1;
            }
            *counter = 1;
        } else {
            *counter = next_ctr;
        }
    }

    /// Fills `dst` (`<= 32` bytes) from the buffered ChaCha20 keystream.
    ///
    /// # Arguments
    ///
    /// - `&mut [u8]` - Destination raw entropy slice.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn fill_bytes(&mut self, dst: &mut [u8]) {
        let need: usize = dst.len();
        let avail: usize = {
            let Self { offset, .. } = self;
            CHACHA_BLOCK_BYTES - *offset
        };
        if avail < need {
            self.refill();
        }
        let Self { buffer, offset, .. } = self;
        dst.copy_from_slice(&buffer[*offset..*offset + need]);
        *offset += need;
    }
}

/// Internal path-exclusion and route-rule matching helpers for [`ContentSecurityNonceEngineInner`].
impl ContentSecurityNonceEngineInner {
    /// Checks whether `path` is excluded by any exact excluded path or segment-bounded prefix.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when excluded.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn is_path_excluded(&self, path: &str) -> bool {
        let Self {
            has_exclusions,
            excluded_small,
            excluded_set,
            excluded_exact_mask,
            excluded_exact_len_mask,
            excluded_exact_min_len,
            excluded_exact_max_len,
            excluded_exact_has_root,
            excluded_prefixes,
            excluded_prefix_mask,
            excluded_prefix_min_len,
            excluded_prefix_has_root,
            ..
        } = self;
        if !*has_exclusions {
            return false;
        }
        if *excluded_prefix_has_root {
            return true;
        }
        let pb: &[u8] = path.as_bytes();
        let plen: usize = pb.len();
        if (*excluded_exact_has_root && plen == 1 && pb[0] == BYTE_SLASH)
            || (plen >= *excluded_exact_min_len
                && plen <= *excluded_exact_max_len
                && (*excluded_exact_len_mask & len_bit(plen)) != 0
                && mask256_has(
                    excluded_exact_mask,
                    path_mix_byte(pb, *excluded_exact_min_len),
                ))
        {
            if let Some(set) = excluded_set {
                if set.contains(path) {
                    return true;
                }
            } else {
                for item in excluded_small.iter() {
                    if item.len() == plen && item.as_bytes() == pb {
                        return true;
                    }
                }
            }
        }
        if !excluded_prefixes.is_empty()
            && plen >= *excluded_prefix_min_len
            && mask256_has(
                excluded_prefix_mask,
                path_mix_byte(pb, *excluded_prefix_min_len),
            )
        {
            for pref in excluded_prefixes.iter() {
                if matches_segment_prefix(pb, pref.as_bytes()) {
                    return true;
                }
            }
        }
        false
    }

    /// Resolves effective route overrides for `path` using the 256-bit mixed prefilter mask.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `ResolvedRoutePolicy` - `(mode, rewrite_placeholders, inject_script, inject_style, skip)`.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn resolve_route_policy(&self, path: &str) -> ResolvedRoutePolicy {
        let Self {
            mode,
            rewrite_html_placeholders,
            inject_script_tags,
            inject_style_tags,
            path_rules,
            rule_mask,
            rule_min_len,
            rule_has_root,
            ..
        } = self;
        let base: ResolvedRoutePolicy = (
            *mode,
            *rewrite_html_placeholders,
            *inject_script_tags,
            *inject_style_tags,
            false,
        );
        if path_rules.is_empty() {
            return base;
        }
        let pb: &[u8] = path.as_bytes();
        let may_match: bool = *rule_has_root
            || (pb.len() >= *rule_min_len
                && mask256_has(rule_mask, path_mix_byte(pb, *rule_min_len)));
        if !may_match {
            return base;
        }
        for rule in path_rules.iter() {
            if matches_segment_prefix(pb, rule.prefix.as_bytes()) {
                return (
                    rule.mode.unwrap_or(*mode),
                    rule.rewrite_html.unwrap_or(*rewrite_html_placeholders),
                    rule.inject_script_tags.unwrap_or(*inject_script_tags),
                    rule.inject_style_tags.unwrap_or(*inject_style_tags),
                    rule.skip,
                );
            }
        }
        base
    }
}

/// Formats [`ContentSecurityNonceEngine`] concisely for debug logging.
impl Debug for ContentSecurityNonceEngine {
    /// Writes summary engine state to `formatter`.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting status.
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        let Self { inner } = self;
        formatter
            .debug_struct("ContentSecurityNonceEngine")
            .field("enabled", &inner.enabled)
            .field("mode", &inner.mode)
            .field("nonce_size", &inner.nonce_size)
            .finish()
    }
}

/// Core compilation, nonce generation, response stamping, and telemetry APIs for [`ContentSecurityNonceEngine`].
impl ContentSecurityNonceEngine {
    /// Validates and compiles `config` into an immutable zero-overhead [`ContentSecurityNonceEngine`].
    ///
    /// # Arguments
    ///
    /// - `ContentSecurityNonceConfig` - Declarative configuration.
    ///
    /// # Returns
    ///
    /// - `Result<Self, ContentSecurityNonceError>` - Compiled engine or validation error.
    pub fn compile(config: ContentSecurityNonceConfig) -> Result<Self, ContentSecurityNonceError> {
        let placeholder: &str = config.get_html_placeholder();
        if !is_valid_placeholder(placeholder) {
            return Err(ContentSecurityNonceError::InvalidPlaceholder);
        }
        let global_tags: bool = config.get_inject_script_tags() || config.get_inject_style_tags();
        let global_rewrite: bool = config.get_rewrite_html_placeholders() || global_tags;
        let rules_rewrite: bool = config.get_path_rules().iter().any(|r: &NoncePathRule| {
            let script_or_style: bool = r.get_inject_script_tags().unwrap_or(false)
                || r.get_inject_style_tags().unwrap_or(false);
            r.get_rewrite_html().unwrap_or(false) || script_or_style
        });
        let any_rewrite_enabled: bool = global_rewrite || rules_rewrite;
        if any_rewrite_enabled && config.get_max_html_body_bytes() == 0 {
            return Err(ContentSecurityNonceError::InvalidMaxBodyBytes);
        }
        let diag_raw: &str = config.get_diagnostic_header().trim();
        if !is_valid_http_token(diag_raw, MAX_TOKEN_LEN) {
            return Err(ContentSecurityNonceError::InvalidHeaderName(
                config.get_diagnostic_header().clone(),
            ));
        }
        let (template, reporting_endpoints_header): (CompiledCspTemplate, Option<Box<str>>) =
            compile_csp_template(&config)?;
        let mut compiled_rules: Vec<CompiledPathRule> =
            Vec::with_capacity(config.get_path_rules().len());
        for rule in config.get_path_rules() {
            let norm: String = normalize_route_path(rule.get_path_prefix())?;
            compiled_rules.push(CompiledPathRule {
                prefix: norm.into_boxed_str(),
                mode: rule.get_mode(),
                rewrite_html: rule.get_rewrite_html(),
                inject_script_tags: rule.get_inject_script_tags(),
                inject_style_tags: rule.get_inject_style_tags(),
                skip: rule.get_skip(),
            });
        }
        compiled_rules.sort_by_key(|r: &CompiledPathRule| Reverse(r.prefix.len()));
        let rule_refs: Vec<&str> = compiled_rules
            .iter()
            .map(|r: &CompiledPathRule| r.prefix.as_ref())
            .collect();
        let (rule_mask, rule_min_len, rule_has_root): ([u64; 4], usize, bool) =
            build_path_filter_meta(&rule_refs);
        let mut norm_exact: Vec<String> = Vec::with_capacity(config.get_excluded_paths().len());
        for raw in config.get_excluded_paths() {
            norm_exact.push(normalize_route_path(raw)?);
        }
        let mut excluded_exact_len_mask: u64 = 0;
        let mut excluded_exact_max_len: usize = 0;
        for path in &norm_exact {
            let plen: usize = path.len();
            excluded_exact_len_mask |= len_bit(plen);
            if plen > excluded_exact_max_len {
                excluded_exact_max_len = plen;
            }
        }
        let exact_refs: Vec<&str> = norm_exact.iter().map(String::as_str).collect();
        let (excluded_exact_mask, excluded_exact_min_len, excluded_exact_has_root): (
            [u64; 4],
            usize,
            bool,
        ) = build_path_filter_meta(&exact_refs);
        let (excluded_small, excluded_set): CompiledExcludedPaths =
            compile_excluded_paths(norm_exact);
        let mut norm_prefixes: Vec<String> =
            Vec::with_capacity(config.get_excluded_prefixes().len());
        for raw in config.get_excluded_prefixes() {
            norm_prefixes.push(normalize_route_path(raw)?);
        }
        norm_prefixes.sort_by_key(|s: &String| Reverse(s.len()));
        norm_prefixes.dedup();
        let prefix_refs: Vec<&str> = norm_prefixes.iter().map(String::as_str).collect();
        let (excluded_prefix_mask, excluded_prefix_min_len, excluded_prefix_has_root): (
            [u64; 4],
            usize,
            bool,
        ) = build_path_filter_meta(&prefix_refs);
        let excluded_prefixes: Box<[Box<str>]> = norm_prefixes
            .into_iter()
            .map(String::into_boxed_str)
            .collect::<Vec<Box<str>>>()
            .into_boxed_slice();
        let has_exclusions: bool =
            !excluded_small.is_empty() || excluded_set.is_some() || !excluded_prefixes.is_empty();
        let telemetry: Box<[NonceTelemetryStripe; TELEMETRY_STRIPES]> =
            Box::new(from_fn(|_: usize| NonceTelemetryStripe::default()));
        Ok(Self {
            inner: Arc::new(ContentSecurityNonceEngineInner {
                enabled: config.get_enabled(),
                mode: config.get_mode(),
                nonce_size: config.get_nonce_size(),
                template,
                reporting_endpoints_header,
                rewrite_html_placeholders: config.get_rewrite_html_placeholders(),
                html_placeholder: placeholder.as_bytes().to_vec().into_boxed_slice(),
                inject_script_tags: config.get_inject_script_tags(),
                inject_style_tags: config.get_inject_style_tags(),
                html_only_header: config.get_html_only_header(),
                skip_if_present: config.get_skip_if_present(),
                max_html_body_bytes: config.get_max_html_body_bytes(),
                emit_diagnostic_header: config.get_emit_diagnostic_header(),
                diagnostic_header: diag_raw.to_ascii_lowercase().into_boxed_str(),
                path_rules: compiled_rules.into_boxed_slice(),
                rule_mask,
                rule_min_len,
                rule_has_root,
                has_exclusions,
                excluded_small,
                excluded_set,
                excluded_exact_mask,
                excluded_exact_len_mask,
                excluded_exact_min_len,
                excluded_exact_max_len,
                excluded_exact_has_root,
                excluded_prefixes,
                excluded_prefix_mask,
                excluded_prefix_min_len,
                excluded_prefix_has_root,
                telemetry,
            }),
        })
    }

    /// Generates a standalone cryptographic [`ContentSecurityNonce`] matching this engine's configured entropy size.
    ///
    /// # Returns
    ///
    /// - `ContentSecurityNonce` - Freshly generated stack-allocated nonce.
    #[inline(always)]
    #[must_use]
    pub fn next_nonce(&self) -> ContentSecurityNonce {
        let Self { inner } = self;
        generate_nonce(inner.nonce_size)
    }

    /// Renders this engine's compiled CSP header string for an explicit `nonce`.
    ///
    /// # Arguments
    ///
    /// - `&ContentSecurityNonce` - Per-request nonce to splice into directive templates.
    ///
    /// # Returns
    ///
    /// - `String` - Complete formatted CSP header value.
    #[inline]
    #[must_use]
    pub fn format_policy_header(&self, nonce: &ContentSecurityNonce) -> String {
        let Self { inner } = self;
        let mut stack_buf: [MaybeUninit<u8>; CSP_HEADER_STACK_CAP] =
            [const { MaybeUninit::uninit() }; CSP_HEADER_STACK_CAP];
        match render_csp_header_stack(&inner.template, nonce.as_bytes(), &mut stack_buf) {
            Some(rendered) => rendered.to_owned(),
            None => render_csp_header_heap(&inner.template, nonce.as_bytes()),
        }
    }

    /// Executes the request phase: checks exclusions/path rules, generates a cryptographic nonce, and stores it in `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<ContentSecurityNonce>` - Generated nonce when active, or `None` when disabled/excluded/skipped.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub fn process_request(&self, ctx: &mut Context) -> Option<ContentSecurityNonce> {
        let Self { inner } = self;
        let stripe: &NonceTelemetryStripe = &inner.telemetry[current_telemetry_stripe()];
        stripe.total_requests.fetch_add(1, Ordering::Relaxed);
        if !inner.enabled {
            stripe.skipped.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let path: &str = ctx.get_request().get_path().as_str();
        if inner.is_path_excluded(path) {
            stripe.skipped.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let (_, _, _, _, skip): ResolvedRoutePolicy = inner.resolve_route_policy(path);
        if skip {
            stripe.skipped.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let nonce: ContentSecurityNonce = generate_nonce(inner.nonce_size);
        stripe.nonces_generated.fetch_add(1, Ordering::Relaxed);
        store_nonce_reusing_slot(ctx, nonce);
        Some(nonce)
    }

    /// Executes the response phase: stamps CSP headers, performs streaming HTML nonce rewriting, and updates telemetry.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request/response context.
    ///
    /// # Returns
    ///
    /// - `ContentSecurityNonceSummary` - Recorded evaluation summary (also stashed in `ctx`).
    pub fn process_response(&self, ctx: &mut Context) -> ContentSecurityNonceSummary {
        let Self { inner } = self;
        let stripe: &NonceTelemetryStripe = &inner.telemetry[current_telemetry_stripe()];
        if !inner.enabled {
            let summary: ContentSecurityNonceSummary = ContentSecurityNonceSummary::default();
            store_summary_reusing_slot(ctx, summary);
            return summary;
        }
        let path_excluded_or_skipped: Option<ResolvedRoutePolicy> = {
            let path: &str = ctx.get_request().get_path().as_str();
            if inner.is_path_excluded(path) {
                None
            } else {
                let resolved: ResolvedRoutePolicy = inner.resolve_route_policy(path);
                if resolved.4 { None } else { Some(resolved) }
            }
        };
        let Some((eff_mode, eff_placeholder, eff_script, eff_style, _)) = path_excluded_or_skipped
        else {
            let summary: ContentSecurityNonceSummary = ContentSecurityNonceSummary::default();
            store_summary_reusing_slot(ctx, summary);
            return summary;
        };
        let nonce: ContentSecurityNonce = match ContentSecurityNoncePlugin::get_nonce(ctx) {
            Some(existing) => existing,
            None => {
                let fresh: ContentSecurityNonce = generate_nonce(inner.nonce_size);
                stripe.nonces_generated.fetch_add(1, Ordering::Relaxed);
                store_nonce_reusing_slot(ctx, fresh);
                fresh
            }
        };
        let nonce_len: u8 = nonce.len() as u8;
        if eff_mode == NoncePolicyMode::MonitorOnly {
            stripe.monitored.fetch_add(1, Ordering::Relaxed);
            let summary: ContentSecurityNonceSummary = ContentSecurityNonceSummary {
                action: ContentSecurityNonceAction::Monitored,
                nonce_len,
                header_applied: false,
                html_rewritten: false,
                placeholders_replaced: 0,
                tags_stamped: 0,
            };
            if inner.emit_diagnostic_header {
                upsert_response_header_fast(
                    ctx.get_mut_response(),
                    inner.diagnostic_header.as_ref(),
                    summary.get_action().as_label(),
                );
            }
            store_summary_reusing_slot(ctx, summary);
            return summary;
        }
        let is_html: bool = find_response_header_ci(ctx.get_response().get_headers(), CONTENT_TYPE)
            .is_some_and(is_html_content_type);
        if inner.html_only_header && !is_html {
            stripe.skipped.fetch_add(1, Ordering::Relaxed);
            let summary: ContentSecurityNonceSummary = ContentSecurityNonceSummary {
                action: ContentSecurityNonceAction::Skipped,
                nonce_len,
                header_applied: false,
                html_rewritten: false,
                placeholders_replaced: 0,
                tags_stamped: 0,
            };
            if inner.emit_diagnostic_header {
                upsert_response_header_fast(
                    ctx.get_mut_response(),
                    inner.diagnostic_header.as_ref(),
                    summary.get_action().as_label(),
                );
            }
            store_summary_reusing_slot(ctx, summary);
            return summary;
        }
        let header_name: &str = if eff_mode == NoncePolicyMode::ReportOnly {
            HEADER_CONTENT_SECURITY_POLICY_REPORT_ONLY
        } else {
            HEADER_CONTENT_SECURITY_POLICY
        };
        let already_present: bool = inner.skip_if_present
            && find_response_header_ci(ctx.get_response().get_headers(), header_name).is_some();
        let mut header_applied: bool = false;
        if !already_present {
            let mut stack_buf: [MaybeUninit<u8>; CSP_HEADER_STACK_CAP] =
                [const { MaybeUninit::uninit() }; CSP_HEADER_STACK_CAP];
            match render_csp_header_stack(&inner.template, nonce.as_bytes(), &mut stack_buf) {
                Some(rendered) => {
                    upsert_response_header_fast(ctx.get_mut_response(), header_name, rendered);
                }
                None => {
                    let rendered: String =
                        render_csp_header_heap(&inner.template, nonce.as_bytes());
                    upsert_response_header_fast(
                        ctx.get_mut_response(),
                        header_name,
                        rendered.as_str(),
                    );
                }
            }
            if let Some(ref endpoints) = inner.reporting_endpoints_header {
                upsert_response_header_fast(
                    ctx.get_mut_response(),
                    HEADER_REPORTING_ENDPOINTS,
                    endpoints.as_ref(),
                );
            }
            header_applied = true;
            if eff_mode == NoncePolicyMode::Enforce {
                stripe.headers_applied.fetch_add(1, Ordering::Relaxed);
            } else {
                stripe.report_only_applied.fetch_add(1, Ordering::Relaxed);
            }
        }
        let mut html_rewritten: bool = false;
        let mut placeholders_replaced: u32 = 0;
        let mut tags_stamped: u32 = 0;
        let mut bypassed_size_cap: bool = false;
        let wants_tag_inject: bool = eff_script || eff_style;
        let wants_rewrite: bool = eff_placeholder || wants_tag_inject;
        if is_html && wants_rewrite {
            let is_encoded: bool =
                find_response_header_ci(ctx.get_response().get_headers(), CONTENT_ENCODING)
                    .is_some();
            let body_len: usize = ctx.get_response().get_body().len();
            if !is_encoded && body_len > 0 {
                if body_len > inner.max_html_body_bytes {
                    bypassed_size_cap = true;
                    stripe.bypassed_size_cap.fetch_add(1, Ordering::Relaxed);
                } else if let Some((new_body, p_count, t_count)) = rewrite_html_body(
                    ctx.get_response().get_body(),
                    nonce.as_bytes(),
                    eff_placeholder,
                    inner.html_placeholder.as_ref(),
                    eff_script,
                    eff_style,
                ) {
                    let new_len: usize = new_body.len();
                    let resp: &mut Response = ctx.get_mut_response();
                    resp.set_body(new_body);
                    let mut cl_buf: [MaybeUninit<u8>; 20] = [const { MaybeUninit::uninit() }; 20];
                    let cl_str: &str = format_usize_stack(new_len, &mut cl_buf);
                    update_content_length_if_present(resp, cl_str);
                    html_rewritten = true;
                    placeholders_replaced = p_count;
                    tags_stamped = t_count;
                    stripe.html_bodies_rewritten.fetch_add(1, Ordering::Relaxed);
                    if p_count > 0 {
                        stripe
                            .placeholders_replaced
                            .fetch_add(u64::from(p_count), Ordering::Relaxed);
                    }
                    if t_count > 0 {
                        stripe
                            .tags_stamped
                            .fetch_add(u64::from(t_count), Ordering::Relaxed);
                    }
                }
            }
        }
        let action: ContentSecurityNonceAction = if bypassed_size_cap {
            ContentSecurityNonceAction::BypassedSizeCap
        } else if !header_applied {
            stripe.skipped.fetch_add(1, Ordering::Relaxed);
            ContentSecurityNonceAction::Skipped
        } else if eff_mode == NoncePolicyMode::Enforce {
            ContentSecurityNonceAction::Enforced
        } else {
            ContentSecurityNonceAction::ReportOnly
        };
        let summary: ContentSecurityNonceSummary = ContentSecurityNonceSummary {
            action,
            nonce_len,
            header_applied,
            html_rewritten,
            placeholders_replaced,
            tags_stamped,
        };
        if inner.emit_diagnostic_header {
            upsert_response_header_fast(
                ctx.get_mut_response(),
                inner.diagnostic_header.as_ref(),
                action.as_label(),
            );
        }
        store_summary_reusing_slot(ctx, summary);
        summary
    }

    /// Aggregates a point-in-time telemetry snapshot across all 32 cache-line-aligned atomic stripes.
    ///
    /// # Returns
    ///
    /// - `ContentSecurityNonceMetricsSnapshot` - Aggregated telemetry counts.
    #[must_use]
    pub fn metrics(&self) -> ContentSecurityNonceMetricsSnapshot {
        let Self { inner } = self;
        let mut snap: ContentSecurityNonceMetricsSnapshot =
            ContentSecurityNonceMetricsSnapshot::default();
        for stripe in inner.telemetry.iter() {
            snap.total_requests += stripe.total_requests.load(Ordering::Relaxed);
            snap.nonces_generated += stripe.nonces_generated.load(Ordering::Relaxed);
            snap.headers_applied += stripe.headers_applied.load(Ordering::Relaxed);
            snap.report_only_applied += stripe.report_only_applied.load(Ordering::Relaxed);
            snap.html_bodies_rewritten += stripe.html_bodies_rewritten.load(Ordering::Relaxed);
            snap.placeholders_replaced += stripe.placeholders_replaced.load(Ordering::Relaxed);
            snap.tags_stamped += stripe.tags_stamped.load(Ordering::Relaxed);
            snap.skipped += stripe.skipped.load(Ordering::Relaxed);
            snap.bypassed_size_cap += stripe.bypassed_size_cap.load(Ordering::Relaxed);
            snap.monitored += stripe.monitored.load(Ordering::Relaxed);
        }
        snap
    }

    /// Resets all 32 atomic telemetry stripes to zero.
    pub fn reset_metrics(&self) {
        let Self { inner } = self;
        for stripe in inner.telemetry.iter() {
            stripe.total_requests.store(0, Ordering::Relaxed);
            stripe.nonces_generated.store(0, Ordering::Relaxed);
            stripe.headers_applied.store(0, Ordering::Relaxed);
            stripe.report_only_applied.store(0, Ordering::Relaxed);
            stripe.html_bodies_rewritten.store(0, Ordering::Relaxed);
            stripe.placeholders_replaced.store(0, Ordering::Relaxed);
            stripe.tags_stamped.store(0, Ordering::Relaxed);
            stripe.skipped.store(0, Ordering::Relaxed);
            stripe.bypassed_size_cap.store(0, Ordering::Relaxed);
            stripe.monitored.store(0, Ordering::Relaxed);
        }
    }
}

/// Process-wide lifecycle, context lookup, and telemetry namespace for [`ContentSecurityNoncePlugin`].
impl ContentSecurityNoncePlugin {
    /// Compiles `config` and installs the global [`ContentSecurityNonceEngine`] once before server startup.
    ///
    /// # Arguments
    ///
    /// - `ContentSecurityNonceConfig` - Declarative configuration.
    ///
    /// # Returns
    ///
    /// - `Result<ContentSecurityNonceEngine, ContentSecurityNonceError>` - Installed engine handle or error.
    pub fn init(
        config: ContentSecurityNonceConfig,
    ) -> Result<ContentSecurityNonceEngine, ContentSecurityNonceError> {
        let engine: ContentSecurityNonceEngine = ContentSecurityNonceEngine::compile(config)?;
        GLOBAL_CSP_NONCE_ENGINE
            .set(engine.clone())
            .map_err(|_| ContentSecurityNonceError::AlreadyInitialized)?;
        Ok(engine)
    }

    /// Reports whether the process-wide [`ContentSecurityNonceEngine`] has been initialized.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` after [`ContentSecurityNoncePlugin::init`] succeeds.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    #[must_use]
    pub fn is_initialized() -> bool {
        GLOBAL_CSP_NONCE_ENGINE.get().is_some()
    }

    /// Returns a cloned handle to the globally installed [`ContentSecurityNonceEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<ContentSecurityNonceEngine>` - Global engine handle, or `None`.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    #[must_use]
    pub fn engine() -> Option<ContentSecurityNonceEngine> {
        GLOBAL_CSP_NONCE_ENGINE.get().cloned()
    }

    /// Reads the per-request [`ContentSecurityNonce`] stashed in `ctx` under [`CONTENT_SECURITY_NONCE_ATTR`].
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<ContentSecurityNonce>` - Stashed nonce, or `None`.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    #[must_use]
    pub fn get_nonce(ctx: &Context) -> Option<ContentSecurityNonce> {
        find_attr_ref(ctx.get_attributes(), ATTR_MAP_KEY_NONCE)
            .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<ContentSecurityNonce>())
            .copied()
    }

    /// Reads the [`ContentSecurityNonceSummary`] stashed in `ctx` under [`CONTENT_SECURITY_NONCE_SUMMARY_ATTR`].
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<ContentSecurityNonceSummary>` - Recorded summary, or `None`.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    #[must_use]
    pub fn get_summary(ctx: &Context) -> Option<ContentSecurityNonceSummary> {
        find_attr_ref(ctx.get_attributes(), ATTR_MAP_KEY_SUMMARY)
            .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<ContentSecurityNonceSummary>())
            .copied()
    }

    /// Returns the aggregated telemetry snapshot of the globally installed engine, if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<ContentSecurityNonceMetricsSnapshot>` - Global telemetry snapshot, or `None`.
    #[must_use]
    pub fn metrics() -> Option<ContentSecurityNonceMetricsSnapshot> {
        GLOBAL_CSP_NONCE_ENGINE
            .get()
            .map(ContentSecurityNonceEngine::metrics)
    }

    /// Resets telemetry counters on the globally installed engine, if initialized.
    pub fn reset_metrics() {
        if let Some(engine) = GLOBAL_CSP_NONCE_ENGINE.get() {
            engine.reset_metrics();
        }
    }
}

/// Implements [`ServerHook`] for [`ContentSecurityNonceRequestHook`] with a zero-future synchronous fast path.
impl ServerHook for ContentSecurityNonceRequestHook {
    /// Generates and attaches a per-request cryptographic CSP nonce synchronously without allocating a future.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane connection stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        if let Some(engine) = GLOBAL_CSP_NONCE_ENGINE.get() {
            let _: Option<ContentSecurityNonce> = engine.process_request(ctx);
        }
        Some(Status::Continue)
    }

    /// Constructs [`ContentSecurityNonceRequestHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane connection stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Generates and attaches a per-request cryptographic CSP nonce in the async fallback path.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active Hyperlane connection stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always `Status::Continue`.
    async fn handle(self, _: &mut Stream, ctx: &mut Context) -> Status {
        if let Some(engine) = GLOBAL_CSP_NONCE_ENGINE.get() {
            let _: Option<ContentSecurityNonce> = engine.process_request(ctx);
        }
        Status::Continue
    }
}

/// Implements [`ServerHook`] for [`ContentSecurityNonceResponseHook`] with a zero-future synchronous fast path.
impl ServerHook for ContentSecurityNonceResponseHook {
    /// Stamps CSP headers and rewrites HTML response bodies synchronously without allocating a future.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane connection stream.
    /// - `&mut Context` - Active Hyperlane request/response context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        if let Some(engine) = GLOBAL_CSP_NONCE_ENGINE.get() {
            let _: ContentSecurityNonceSummary = engine.process_response(ctx);
        }
        Some(Status::Continue)
    }

    /// Constructs [`ContentSecurityNonceResponseHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane connection stream.
    /// - `&mut Context` - Active Hyperlane request/response context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Stamps CSP headers and rewrites HTML response bodies in the async fallback path.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active Hyperlane connection stream.
    /// - `&mut Context` - Active Hyperlane request/response context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always `Status::Continue`.
    async fn handle(self, _: &mut Stream, ctx: &mut Context) -> Status {
        if let Some(engine) = GLOBAL_CSP_NONCE_ENGINE.get() {
            let _: ContentSecurityNonceSummary = engine.process_response(ctx);
        }
        Status::Continue
    }
}
