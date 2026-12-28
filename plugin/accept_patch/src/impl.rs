use super::*;

/// Formatting / debug-printing for [`AcceptPatchError`].
impl Display for AcceptPatchError {
    /// Formats an [`AcceptPatchError`] into a human-readable diagnostic message.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Destination formatting buffer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPath(p) => write!(f, "{ERR_INVALID_PATH_PREFIX}{p}"),
            Self::InvalidMediaType(m) => write!(f, "{ERR_INVALID_MEDIA_TYPE_PREFIX}{m}"),
            Self::InvalidMethodName(m) => write!(f, "{ERR_INVALID_METHOD_PREFIX}{m}"),
            Self::InvalidHeaderValue(h) => write!(f, "{ERR_INVALID_HEADER_PREFIX}{h}"),
            Self::EmptyPatchMediaTypes => f.write_str(ERR_EMPTY_PATCH_TYPES),
            Self::DuplicateRule(p) => write!(f, "{ERR_DUPLICATE_RULE_PREFIX}{p}"),
            Self::AlreadyInitialized => f.write_str(ERR_ALREADY_INITIALIZED),
        }
    }
}

/// Implements [`Error`] for [`AcceptPatchError`].
impl Error for AcceptPatchError {}

/// Inherent implementation of [`AcceptPatchOutcome`].
impl AcceptPatchOutcome {
    /// Returns the diagnostic `X-Accept-Patch-Action` token corresponding to this outcome.
    ///
    /// # Returns
    ///
    /// - `&'static str` - Lowercase ASCII action token.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    #[must_use]
    pub fn as_action_str(self) -> &'static str {
        match self {
            Self::Allowed => ACTION_ALLOW,
            Self::OptionsHandled => ACTION_OPTIONS,
            Self::Monitored => ACTION_MONITOR,
            Self::Rejected415 => ACTION_REJECT_415,
            Self::Bypassed => ACTION_BYPASS,
        }
    }
}

/// Inherent implementation of [`AcceptPatchPathRule`].
impl AcceptPatchPathRule {
    /// Creates an exact-path [`AcceptPatchPathRule`] with explicit allowed `PATCH` media types.
    ///
    /// # Arguments
    ///
    /// - `P` - Exact path starting with `'/'`.
    /// - `I` - Allowed `PATCH` media types for matching requests.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed exact-path rule.
    #[must_use]
    pub fn exact<P, I, S>(pattern: P, patch_media_types: I) -> Self
    where
        P: Into<String>,
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            pattern: pattern.into(),
            match_kind: AcceptPatchPathMatch::Exact,
            patch_media_types: patch_media_types.into_iter().map(Into::into).collect(),
            post_media_types: Vec::new(),
            allow_methods: Vec::new(),
            enforce_patch: None,
            enforce_post: None,
            handle_options: None,
            monitor_only: None,
            bypass: false,
        }
    }

    /// Creates a segment-bounded prefix [`AcceptPatchPathRule`] with explicit allowed `PATCH` media types.
    ///
    /// # Arguments
    ///
    /// - `P` - Segment-bounded prefix starting with `'/'`.
    /// - `I` - Allowed `PATCH` media types for matching requests.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed prefix rule.
    #[must_use]
    pub fn prefix<P, I, S>(pattern: P, patch_media_types: I) -> Self
    where
        P: Into<String>,
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            pattern: pattern.into(),
            match_kind: AcceptPatchPathMatch::Prefix,
            patch_media_types: patch_media_types.into_iter().map(Into::into).collect(),
            post_media_types: Vec::new(),
            allow_methods: Vec::new(),
            enforce_patch: None,
            enforce_post: None,
            handle_options: None,
            monitor_only: None,
            bypass: false,
        }
    }

    /// Creates a segment-bounded prefix [`AcceptPatchPathRule`] that bypasses enforcement and header advertisement.
    ///
    /// # Arguments
    ///
    /// - `P` - Segment-bounded prefix starting with `'/'`.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed bypass rule.
    #[must_use]
    pub fn bypass_prefix<P>(pattern: P) -> Self
    where
        P: Into<String>,
    {
        Self {
            pattern: pattern.into(),
            match_kind: AcceptPatchPathMatch::Prefix,
            patch_media_types: Vec::new(),
            post_media_types: Vec::new(),
            allow_methods: Vec::new(),
            enforce_patch: None,
            enforce_post: None,
            handle_options: None,
            monitor_only: None,
            bypass: true,
        }
    }

    /// Sets allowed `POST` media types (`Accept-Post`) for this path rule.
    ///
    /// # Arguments
    ///
    /// - `I` - Allowed `POST` media types.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated rule.
    #[must_use]
    pub fn with_post_media_types<I, S>(mut self, post_media_types: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.set_post_media_types(post_media_types.into_iter().map(Into::into).collect());
        self
    }

    /// Sets `Allow` HTTP method tokens for this path rule.
    ///
    /// # Arguments
    ///
    /// - `I` - Allowed HTTP method names.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated rule.
    #[must_use]
    pub fn with_allow_methods<I, S>(mut self, allow_methods: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.set_allow_methods(allow_methods.into_iter().map(Into::into).collect());
        self
    }

    /// Sets a per-path `enforce_patch` override.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether inbound `PATCH` enforcement is active on this path.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated rule.
    #[must_use]
    pub fn with_enforce_patch(mut self, enabled: bool) -> Self {
        self.set_enforce_patch(Some(enabled));
        self
    }

    /// Sets a per-path `enforce_post` override.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether inbound `POST` enforcement is active on this path.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated rule.
    #[must_use]
    pub fn with_enforce_post(mut self, enabled: bool) -> Self {
        self.set_enforce_post(Some(enabled));
        self
    }

    /// Sets a per-path `handle_options` override.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether `OPTIONS` requests are short-circuited with `204 No Content`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated rule.
    #[must_use]
    pub fn with_handle_options(mut self, enabled: bool) -> Self {
        self.set_handle_options(Some(enabled));
        self
    }

    /// Sets a per-path `monitor_only` audit override.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether mismatches are audited without rejecting `415`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated rule.
    #[must_use]
    pub fn with_monitor_only(mut self, enabled: bool) -> Self {
        self.set_monitor_only(Some(enabled));
        self
    }
}

/// Default construction for [`AcceptPatchConfig`].
impl Default for AcceptPatchConfig {
    /// Returns the default RFC 7396 JSON Merge Patch configuration.
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration matching [`AcceptPatchPreset::JsonMergePatch`].
    fn default() -> Self {
        Self::from_preset(AcceptPatchPreset::JsonMergePatch)
    }
}

/// Inherent implementation of [`AcceptPatchConfig`].
impl AcceptPatchConfig {
    /// Constructs a declarative [`AcceptPatchConfig`] from a built-in [`AcceptPatchPreset`].
    ///
    /// # Arguments
    ///
    /// - `AcceptPatchPreset` - Deployment preset variant.
    ///
    /// # Returns
    ///
    /// - `Self` - Populated configuration ready for customization or compilation.
    #[must_use]
    pub fn from_preset(preset: AcceptPatchPreset) -> Self {
        let mut cfg: Self = Self {
            enabled: true,
            patch_media_types: vec![MIME_MERGE_PATCH_JSON.to_owned()],
            post_media_types: Vec::new(),
            allow_methods: Vec::new(),
            enforce_patch: true,
            enforce_post: false,
            require_content_type: true,
            handle_options: false,
            advertise_mode: AcceptPatchAdvertiseMode::SuccessAndMethodErrors,
            overwrite_existing: false,
            monitor_only: false,
            emit_diagnostic_header: false,
            reject_content_type: DEFAULT_REJECT_CONTENT_TYPE.to_owned(),
            reject_body: DEFAULT_REJECT_BODY.to_owned(),
            excluded_paths: Vec::new(),
            excluded_prefixes: Vec::new(),
            path_rules: Vec::new(),
        };
        match preset {
            AcceptPatchPreset::JsonMergePatch => {}
            AcceptPatchPreset::JsonPatchRfc6902 => {
                cfg.set_patch_media_types(vec![MIME_JSON_PATCH_JSON.to_owned()]);
            }
            AcceptPatchPreset::DualJsonPatch => {
                cfg.set_patch_media_types(vec![
                    MIME_MERGE_PATCH_JSON.to_owned(),
                    MIME_JSON_PATCH_JSON.to_owned(),
                ]);
            }
            AcceptPatchPreset::AuditOnly => {
                cfg.set_patch_media_types(vec![
                    MIME_MERGE_PATCH_JSON.to_owned(),
                    MIME_JSON_PATCH_JSON.to_owned(),
                ]);
                cfg.set_monitor_only(true);
                cfg.set_emit_diagnostic_header(true);
            }
            AcceptPatchPreset::Disabled => {
                cfg.set_enabled(false);
                cfg.set_enforce_patch(false);
            }
        }
        cfg
    }

    /// Replaces the global allowed `PATCH` media types.
    ///
    /// # Arguments
    ///
    /// - `I` - Allowed `PATCH` media types.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_patch_media_types<I, S>(mut self, types: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.set_patch_media_types(types.into_iter().map(Into::into).collect());
        self
    }

    /// Replaces the global allowed `POST` media types (`Accept-Post`).
    ///
    /// # Arguments
    ///
    /// - `I` - Allowed `POST` media types.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_post_media_types<I, S>(mut self, types: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.set_post_media_types(types.into_iter().map(Into::into).collect());
        self
    }

    /// Replaces the global `Allow` HTTP method tokens.
    ///
    /// # Arguments
    ///
    /// - `I` - Allowed HTTP method names.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_allow_methods<I, S>(mut self, methods: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.set_allow_methods(methods.into_iter().map(Into::into).collect());
        self
    }

    /// Enables or disables inbound `PATCH` media-type enforcement.
    ///
    /// # Arguments
    ///
    /// - `bool` - Enforcement toggle.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_enforce_patch(mut self, enabled: bool) -> Self {
        self.set_enforce_patch(enabled);
        self
    }

    /// Enables or disables inbound `POST` media-type enforcement.
    ///
    /// # Arguments
    ///
    /// - `bool` - Enforcement toggle.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_enforce_post(mut self, enabled: bool) -> Self {
        self.set_enforce_post(enabled);
        self
    }

    /// Controls whether missing `Content-Type` on enforced requests triggers `415`.
    ///
    /// # Arguments
    ///
    /// - `bool` - Require-content-type toggle.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_require_content_type(mut self, required: bool) -> Self {
        self.set_require_content_type(required);
        self
    }

    /// Controls whether inbound `OPTIONS` requests are short-circuited with frozen `204 No Content`.
    ///
    /// # Arguments
    ///
    /// - `bool` - Automatic `OPTIONS` handling toggle.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_handle_options(mut self, enabled: bool) -> Self {
        self.set_handle_options(enabled);
        self
    }

    /// Sets the response-phase capability advertisement mode.
    ///
    /// # Arguments
    ///
    /// - `AcceptPatchAdvertiseMode` - Advertisement mode.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_advertise_mode(mut self, mode: AcceptPatchAdvertiseMode) -> Self {
        self.set_advertise_mode(mode);
        self
    }

    /// Controls whether response stamping overwrites existing `Accept-Patch` / `Accept-Post` / `Allow` headers.
    ///
    /// # Arguments
    ///
    /// - `bool` - Overwrite toggle.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_overwrite_existing(mut self, overwrite: bool) -> Self {
        self.set_overwrite_existing(overwrite);
        self
    }

    /// Enables or disables non-blocking `monitor_only` audit mode.
    ///
    /// # Arguments
    ///
    /// - `bool` - Audit-only toggle.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_monitor_only(mut self, monitor: bool) -> Self {
        self.set_monitor_only(monitor);
        self
    }

    /// Enables or disables `X-Accept-Patch-Action` diagnostic response headers.
    ///
    /// # Arguments
    ///
    /// - `bool` - Diagnostic header toggle.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_emit_diagnostic_header(mut self, emit: bool) -> Self {
        self.set_emit_diagnostic_header(emit);
        self
    }

    /// Sets a custom `Content-Type` header for `415 Unsupported Media Type` responses.
    ///
    /// # Arguments
    ///
    /// - `S` - Valid HTTP header value.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_reject_content_type<S>(mut self, content_type: S) -> Self
    where
        S: Into<String>,
    {
        self.set_reject_content_type(content_type.into());
        self
    }

    /// Sets a custom response body for `415 Unsupported Media Type` responses.
    ///
    /// # Arguments
    ///
    /// - `S` - Rejection response body text.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_reject_body<S>(mut self, body: S) -> Self
    where
        S: Into<String>,
    {
        self.set_reject_body(body.into());
        self
    }

    /// Adds an exact path excluded from enforcement and advertisement.
    ///
    /// # Arguments
    ///
    /// - `S` - Path starting with `'/'`.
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

    /// Adds a segment-bounded path prefix excluded from enforcement and advertisement.
    ///
    /// # Arguments
    ///
    /// - `S` - Prefix starting with `'/'`.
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

    /// Appends a per-path [`AcceptPatchPathRule`] override.
    ///
    /// # Arguments
    ///
    /// - `AcceptPatchPathRule` - Path rule override.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_path_rule(mut self, rule: AcceptPatchPathRule) -> Self {
        self.get_mut_path_rules().push(rule);
        self
    }
}

/// Inherent implementation of [`CompiledAcceptPatchPolicy`].
impl CompiledAcceptPatchPolicy {
    /// Compiles a global or per-path policy bundle into frozen headers and prebuilt HTTP/1.1 wire frames.
    ///
    /// # Arguments
    ///
    /// - `&AcceptPatchConfig` - Top-level configuration providing global defaults.
    /// - `Option<&AcceptPatchPathRule>` - Optional per-path override rule.
    /// - `&str` - Frozen rejection `Content-Type` header value.
    /// - `&[u8]` - Frozen rejection response body bytes.
    ///
    /// # Returns
    ///
    /// - `AcceptPatchResult<Self>` - Compiled policy bundle or validation error.
    fn compile(
        config: &AcceptPatchConfig,
        rule_opt: Option<&AcceptPatchPathRule>,
        reject_content_type: &str,
        reject_body: &[u8],
    ) -> AcceptPatchResult<Self> {
        let bypass: bool = rule_opt.is_some_and(AcceptPatchPathRule::get_bypass);
        if bypass {
            return Ok(Self {
                bypass: true,
                patch_types: Box::from([]),
                patch_len_mask: 0,
                post_types: Box::from([]),
                post_len_mask: 0,
                accept_patch_header: None,
                accept_post_header: None,
                allow_header: None,
                enforce_patch: false,
                enforce_post: false,
                handle_options: false,
                monitor_only: false,
                wire_415_full: Arc::from([]),
                wire_415_head: Arc::from([]),
                wire_204_options: Arc::from([]),
            });
        }
        let raw_patch: &[String] = match rule_opt {
            Some(rule) if !rule.get_patch_media_types().is_empty() => rule.get_patch_media_types(),
            _ => config.get_patch_media_types(),
        };
        let raw_post: &[String] = match rule_opt {
            Some(rule) if !rule.get_post_media_types().is_empty() => rule.get_post_media_types(),
            _ => config.get_post_media_types(),
        };
        let raw_allow: &[String] = match rule_opt {
            Some(rule) if !rule.get_allow_methods().is_empty() => rule.get_allow_methods(),
            _ => config.get_allow_methods(),
        };
        let enforce_patch: bool = rule_opt
            .and_then(AcceptPatchPathRule::get_enforce_patch)
            .unwrap_or(config.get_enforce_patch());
        let enforce_post: bool = rule_opt
            .and_then(AcceptPatchPathRule::get_enforce_post)
            .unwrap_or(config.get_enforce_post());
        let handle_options: bool = rule_opt
            .and_then(AcceptPatchPathRule::get_handle_options)
            .unwrap_or(config.get_handle_options());
        let monitor_only: bool = rule_opt
            .and_then(AcceptPatchPathRule::get_monitor_only)
            .unwrap_or(config.get_monitor_only());
        let (patch_types, accept_patch_header): CompiledMediaTypes =
            compile_media_type_list(raw_patch)?;
        let (post_types, accept_post_header): CompiledMediaTypes =
            compile_media_type_list(raw_post)?;
        let allow_header: Option<Box<str>> = compile_allow_header(raw_allow)?;
        if config.get_enabled() && enforce_patch && patch_types.is_empty() {
            return Err(AcceptPatchError::EmptyPatchMediaTypes);
        }
        let (wire_415_full, wire_415_head, wire_204_options): CompiledWireFrames =
            build_policy_wire_frames(
                reject_content_type,
                reject_body,
                accept_patch_header.as_deref(),
                accept_post_header.as_deref(),
                allow_header.as_deref(),
                config.get_emit_diagnostic_header(),
            );
        let patch_len_mask: u64 = build_media_type_len_mask(&patch_types);
        let post_len_mask: u64 = build_media_type_len_mask(&post_types);
        let effective_enforce_post: bool = enforce_post && !post_types.is_empty();
        Ok(Self {
            bypass: false,
            patch_types,
            patch_len_mask,
            post_types,
            post_len_mask,
            accept_patch_header,
            accept_post_header,
            allow_header,
            enforce_patch,
            enforce_post: effective_enforce_post,
            handle_options,
            monitor_only,
            wire_415_full,
            wire_415_head,
            wire_204_options,
        })
    }
}

/// Inherent implementation of [`AcceptPatchEngine`].
impl AcceptPatchEngine {
    /// Validates and compiles an [`AcceptPatchConfig`] into an immutable lock-free [`AcceptPatchEngine`].
    ///
    /// # Arguments
    ///
    /// - `AcceptPatchConfig` - Declarative configuration.
    ///
    /// # Returns
    ///
    /// - `AcceptPatchResult<Self>` - Compiled engine or configuration validation error.
    pub fn compile(config: AcceptPatchConfig) -> AcceptPatchResult<Self> {
        let raw_reject_ct: &str = config.get_reject_content_type();
        let reject_ct_trimmed: &str = raw_reject_ct.trim_ascii();
        if reject_ct_trimmed.is_empty() || has_ctl_bytes(raw_reject_ct.as_bytes()) {
            return Err(AcceptPatchError::InvalidHeaderValue(
                config.get_reject_content_type().clone(),
            ));
        }
        let reject_content_type: Box<str> = reject_ct_trimmed.into();
        let reject_body: Box<[u8]> = config.get_reject_body().as_bytes().into();
        let enabled: bool = config.get_enabled();
        let emit_diagnostic_header: bool = config.get_emit_diagnostic_header();
        let default_policy: CompiledAcceptPatchPolicy =
            CompiledAcceptPatchPolicy::compile(&config, None, &reject_content_type, &reject_body)?;
        let mut policies: Vec<CompiledAcceptPatchPolicy> =
            Vec::with_capacity(config.get_path_rules().len() + 1);
        policies.push(default_policy);
        let mut exact_staging: HashMapXxHash3_64<Box<str>, usize> =
            HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
        let mut prefix_rules: Vec<CompiledPrefixRule> = Vec::new();
        for rule in config.get_path_rules() {
            let norm: Box<str> = normalize_path_pattern(rule.get_pattern())?;
            let compiled: CompiledAcceptPatchPolicy = CompiledAcceptPatchPolicy::compile(
                &config,
                Some(rule),
                &reject_content_type,
                &reject_body,
            )?;
            let policy_idx: usize = policies.len();
            match rule.get_match_kind() {
                AcceptPatchPathMatch::Exact => {
                    if exact_staging.contains_key(norm.as_ref()) {
                        return Err(AcceptPatchError::DuplicateRule(norm.into_string()));
                    }
                    let _: Option<usize> = exact_staging.insert(norm, policy_idx);
                }
                AcceptPatchPathMatch::Prefix => {
                    if prefix_rules
                        .iter()
                        .any(|r: &CompiledPrefixRule| r.prefix == norm)
                    {
                        return Err(AcceptPatchError::DuplicateRule(norm.into_string()));
                    }
                    prefix_rules.push(CompiledPrefixRule {
                        prefix: norm,
                        policy_idx,
                    });
                }
            }
            policies.push(compiled);
        }
        prefix_rules.sort_by(|a: &CompiledPrefixRule, b: &CompiledPrefixRule| {
            b.prefix
                .len()
                .cmp(&a.prefix.len())
                .then_with(|| a.prefix.cmp(&b.prefix))
        });
        let (exact_rule_mask, exact_rule_min_len, exact_rule_max_len, exact_rule_has_root): ExactFilterMeta =
            build_exact_filter(exact_staging.keys().map(Box::as_ref));
        let (exact_small, exact_map): ExactPolicyPartition =
            if exact_staging.len() <= EXACT_LINEAR_THRESHOLD {
                (
                    exact_staging
                        .into_iter()
                        .collect::<Vec<(Box<str>, usize)>>()
                        .into_boxed_slice(),
                    HashMapXxHash3_64Factory::hash_map_xx_hash3_64(),
                )
            } else {
                (Box::from([]), exact_staging)
            };
        let (prefix_rule_mask, prefix_rule_min_len, prefix_rule_has_root): PrefixFilterMeta =
            build_prefix_filter(
                prefix_rules
                    .iter()
                    .map(|r: &CompiledPrefixRule| r.prefix.as_ref()),
            );
        let mut excluded_paths: Vec<Box<str>> =
            Vec::with_capacity(config.get_excluded_paths().len());
        for raw in config.get_excluded_paths() {
            excluded_paths.push(normalize_path_pattern(raw)?);
        }
        let (
            exclude_exact_mask,
            exclude_exact_min_len,
            exclude_exact_max_len,
            exclude_exact_has_root,
        ): ExactFilterMeta = build_exact_filter(excluded_paths.iter().map(Box::as_ref));
        let mut excluded_prefixes: Vec<Box<str>> =
            Vec::with_capacity(config.get_excluded_prefixes().len());
        for raw in config.get_excluded_prefixes() {
            excluded_prefixes.push(normalize_path_pattern(raw)?);
        }
        let (exclude_prefix_mask, exclude_prefix_min_len, exclude_prefix_has_root): PrefixFilterMeta =
            build_prefix_filter(excluded_prefixes.iter().map(Box::as_ref));
        let has_exclusions: bool = !excluded_paths.is_empty() || !excluded_prefixes.is_empty();
        let telemetry: Box<[AcceptPatchTelemetryStripe; TELEMETRY_STRIPES]> =
            Box::new(from_fn(|_: usize| AcceptPatchTelemetryStripe::default()));
        Ok(Self {
            inner: Arc::new(AcceptPatchEngineInner {
                enabled,
                policies: policies.into_boxed_slice(),
                exact_small,
                exact_map,
                exact_rule_mask,
                exact_rule_min_len,
                exact_rule_max_len,
                exact_rule_has_root,
                prefix_rules: prefix_rules.into_boxed_slice(),
                prefix_rule_mask,
                prefix_rule_min_len,
                prefix_rule_has_root,
                require_content_type: config.get_require_content_type(),
                advertise_mode: config.get_advertise_mode(),
                overwrite_existing: config.get_overwrite_existing(),
                emit_diagnostic_header,
                reject_content_type,
                reject_body,
                excluded_paths: excluded_paths.into_boxed_slice(),
                exclude_exact_mask,
                exclude_exact_min_len,
                exclude_exact_max_len,
                exclude_exact_has_root,
                excluded_prefixes: excluded_prefixes.into_boxed_slice(),
                exclude_prefix_mask,
                exclude_prefix_min_len,
                exclude_prefix_has_root,
                has_exclusions,
                telemetry,
            }),
        })
    }

    /// Compiles an [`AcceptPatchEngine`] directly from a built-in [`AcceptPatchPreset`].
    ///
    /// # Arguments
    ///
    /// - `AcceptPatchPreset` - Preset variant.
    ///
    /// # Returns
    ///
    /// - `AcceptPatchResult<Self>` - Compiled engine.
    pub fn from_preset(preset: AcceptPatchPreset) -> AcceptPatchResult<Self> {
        Self::compile(AcceptPatchConfig::from_preset(preset))
    }

    /// Returns the calling thread's telemetry stripe.
    ///
    /// # Returns
    ///
    /// - `&AcceptPatchTelemetryStripe` - Cache-line-isolated atomic stripe.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    fn stripe(&self) -> &AcceptPatchTelemetryStripe {
        let Self { inner } = self;
        &inner.telemetry[current_telemetry_stripe()]
    }

    /// Checks whether a normalized `lookup` path is bypassed by exact or prefix exclusions.
    ///
    /// # Arguments
    ///
    /// - `&str` - Normalized request path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when excluded.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    fn is_excluded_normalized(&self, lookup: &str) -> bool {
        let Self { inner } = self;
        if !inner.has_exclusions {
            return false;
        }
        if !inner.excluded_paths.is_empty()
            && matches_exact_filter(
                &inner.exclude_exact_mask,
                inner.exclude_exact_min_len,
                inner.exclude_exact_max_len,
                inner.exclude_exact_has_root,
                lookup,
            )
        {
            for exact in inner.excluded_paths.iter() {
                if exact.as_ref() == lookup {
                    return true;
                }
            }
        }
        if !inner.excluded_prefixes.is_empty()
            && matches_prefix_filter(
                &inner.exclude_prefix_mask,
                inner.exclude_prefix_min_len,
                inner.exclude_prefix_has_root,
                lookup,
            )
        {
            for prefix in inner.excluded_prefixes.iter() {
                if matches_segment_prefix(lookup, prefix.as_ref()) {
                    return true;
                }
            }
        }
        false
    }

    /// Resolves the active policy index for a normalized `lookup` path (exact -> longest prefix -> global default `0`).
    ///
    /// # Arguments
    ///
    /// - `&str` - Normalized request path.
    ///
    /// # Returns
    ///
    /// - `PolicyLookupResult` - `(policy_idx, matched_override)`.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    fn resolve_policy_normalized(&self, lookup: &str) -> PolicyLookupResult {
        let Self { inner } = self;
        if (!inner.exact_small.is_empty() || !inner.exact_map.is_empty())
            && matches_exact_filter(
                &inner.exact_rule_mask,
                inner.exact_rule_min_len,
                inner.exact_rule_max_len,
                inner.exact_rule_has_root,
                lookup,
            )
        {
            if !inner.exact_small.is_empty() {
                for (pattern, idx) in inner.exact_small.iter() {
                    if pattern.as_ref() == lookup {
                        return (*idx, true);
                    }
                }
            } else if let Some(&idx) = inner.exact_map.get(lookup) {
                return (idx, true);
            }
        }
        if !inner.prefix_rules.is_empty()
            && matches_prefix_filter(
                &inner.prefix_rule_mask,
                inner.prefix_rule_min_len,
                inner.prefix_rule_has_root,
                lookup,
            )
        {
            for rule in inner.prefix_rules.iter() {
                if matches_segment_prefix(lookup, rule.prefix.as_ref()) {
                    return (rule.policy_idx, true);
                }
            }
        }
        (0, false)
    }

    /// Returns the pre-frozen `Accept-Patch` header value for `path`, if active and non-bypassed.
    ///
    /// # Arguments
    ///
    /// - `&str` - Request path.
    ///
    /// # Returns
    ///
    /// - `Option<&str>` - Pre-frozen `Accept-Patch` header string.
    #[must_use]
    pub fn accept_patch_header(&self, path: &str) -> Option<&str> {
        let Self { inner } = self;
        if !inner.enabled {
            return None;
        }
        let lookup: &str = normalize_request_path(path);
        if self.is_excluded_normalized(lookup) {
            return None;
        }
        let (policy_idx, _): PolicyLookupResult = self.resolve_policy_normalized(lookup);
        let policy: &CompiledAcceptPatchPolicy = &inner.policies[policy_idx];
        if policy.bypass {
            return None;
        }
        policy.accept_patch_header.as_deref()
    }

    /// Returns the pre-frozen `Accept-Post` header value for `path`, if configured and non-bypassed.
    ///
    /// # Arguments
    ///
    /// - `&str` - Request path.
    ///
    /// # Returns
    ///
    /// - `Option<&str>` - Pre-frozen `Accept-Post` header string.
    #[must_use]
    pub fn accept_post_header(&self, path: &str) -> Option<&str> {
        let Self { inner } = self;
        if !inner.enabled {
            return None;
        }
        let lookup: &str = normalize_request_path(path);
        if self.is_excluded_normalized(lookup) {
            return None;
        }
        let (policy_idx, _): PolicyLookupResult = self.resolve_policy_normalized(lookup);
        let policy: &CompiledAcceptPatchPolicy = &inner.policies[policy_idx];
        if policy.bypass {
            return None;
        }
        policy.accept_post_header.as_deref()
    }

    /// Returns the pre-frozen `Allow` header value for `path`, if configured and non-bypassed.
    ///
    /// # Arguments
    ///
    /// - `&str` - Request path.
    ///
    /// # Returns
    ///
    /// - `Option<&str>` - Pre-frozen `Allow` header string.
    #[must_use]
    pub fn allow_header(&self, path: &str) -> Option<&str> {
        let Self { inner } = self;
        if !inner.enabled {
            return None;
        }
        let lookup: &str = normalize_request_path(path);
        if self.is_excluded_normalized(lookup) {
            return None;
        }
        let (policy_idx, _): PolicyLookupResult = self.resolve_policy_normalized(lookup);
        let policy: &CompiledAcceptPatchPolicy = &inner.policies[policy_idx];
        if policy.bypass {
            return None;
        }
        policy.allow_header.as_deref()
    }

    /// Standalone check reporting whether `content_type` is permitted for `(path, method)` under this engine.
    ///
    /// # Arguments
    ///
    /// - `&str` - Request path.
    /// - `&Method` - HTTP request method (`Method::Patch`, `Method::Post`, etc.).
    /// - `Option<&str>` - Optional inbound `Content-Type` header value.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the request would be allowed under enforcement rules.
    #[must_use]
    pub fn is_media_type_allowed(
        &self,
        path: &str,
        method: &Method,
        content_type: Option<&str>,
    ) -> bool {
        let Self { inner } = self;
        if !inner.enabled {
            return true;
        }
        let lookup: &str = normalize_request_path(path);
        if self.is_excluded_normalized(lookup) {
            return true;
        }
        let (policy_idx, _): PolicyLookupResult = self.resolve_policy_normalized(lookup);
        let policy: &CompiledAcceptPatchPolicy = &inner.policies[policy_idx];
        if policy.bypass {
            return true;
        }
        let (allowed_list, len_mask): (&[Box<str>], u64) =
            if method.is_patch() && policy.enforce_patch {
                (&policy.patch_types, policy.patch_len_mask)
            } else if method.is_post() && policy.enforce_post {
                (&policy.post_types, policy.post_len_mask)
            } else {
                return true;
            };
        match content_type {
            Some(ct) => content_type_matches_allowed_masked(ct, allowed_list, len_mask),
            None => !inner.require_content_type,
        }
    }

    /// Evaluates an incoming request synchronously on the hot path.
    ///
    /// Returns `Some(Status::Continue)` when request handling proceeds without async wire emission,
    /// or `None` after staging a frozen `415 Unsupported Media Type` or `204 OPTIONS` wire response.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` on pass-through/allowed/monitored traffic, or `None` when short-circuiting asynchronously.
    #[inline]
    pub fn evaluate_request_sync(&self, ctx: &mut Context) -> Option<Status> {
        let Self { inner } = self;
        let stripe: &AcceptPatchTelemetryStripe = self.stripe();
        stripe.total_requests.fetch_add(1, Ordering::Relaxed);
        if !inner.enabled {
            stripe.bypassed.fetch_add(1, Ordering::Relaxed);
            put_summary_slot(
                ctx,
                AcceptPatchSummary {
                    outcome: AcceptPatchOutcome::Bypassed,
                    matched_override: false,
                    method_enforced: false,
                    media_type_valid: true,
                    advertised_accept_patch: false,
                },
            );
            return Some(Status::Continue);
        }
        let lookup: &str = normalize_request_path(ctx.get_request().get_path().as_str());
        if self.is_excluded_normalized(lookup) {
            stripe.bypassed.fetch_add(1, Ordering::Relaxed);
            put_summary_slot(
                ctx,
                AcceptPatchSummary {
                    outcome: AcceptPatchOutcome::Bypassed,
                    matched_override: false,
                    method_enforced: false,
                    media_type_valid: true,
                    advertised_accept_patch: false,
                },
            );
            return Some(Status::Continue);
        }
        let (policy_idx, matched_override): PolicyLookupResult =
            self.resolve_policy_normalized(lookup);
        let policy: &CompiledAcceptPatchPolicy = &inner.policies[policy_idx];
        if policy.bypass {
            stripe.bypassed.fetch_add(1, Ordering::Relaxed);
            put_summary_slot(
                ctx,
                AcceptPatchSummary {
                    outcome: AcceptPatchOutcome::Bypassed,
                    matched_override,
                    method_enforced: false,
                    media_type_valid: true,
                    advertised_accept_patch: false,
                },
            );
            return Some(Status::Continue);
        }
        let method: &Method = ctx.get_request().get_method();
        if method.is_options() && policy.handle_options {
            stripe.options_handled.fetch_add(1, Ordering::Relaxed);
            put_summary_slot(
                ctx,
                AcceptPatchSummary {
                    outcome: AcceptPatchOutcome::OptionsHandled,
                    matched_override,
                    method_enforced: false,
                    media_type_valid: true,
                    advertised_accept_patch: policy.accept_patch_header.is_some(),
                },
            );
            store_pending_wire(ctx, PendingWireKind::Options204(policy_idx));
            return None;
        }
        let is_patch: bool = method.is_patch() && policy.enforce_patch;
        let is_post: bool = !is_patch && method.is_post() && policy.enforce_post;
        if !is_patch && !is_post {
            put_summary_slot(
                ctx,
                AcceptPatchSummary {
                    outcome: AcceptPatchOutcome::Allowed,
                    matched_override,
                    method_enforced: false,
                    media_type_valid: true,
                    advertised_accept_patch: false,
                },
            );
            return Some(Status::Continue);
        }
        let (allowed_list, len_mask): (&[Box<str>], u64) = if is_patch {
            (&policy.patch_types, policy.patch_len_mask)
        } else {
            (&policy.post_types, policy.post_len_mask)
        };
        let ct_opt: Option<&str> = find_request_content_type(ctx.get_request().get_headers());
        let valid: bool = match ct_opt {
            Some(ct) => content_type_matches_allowed_masked(ct, allowed_list, len_mask),
            None => !inner.require_content_type,
        };
        if valid {
            if is_patch {
                stripe.patch_allowed.fetch_add(1, Ordering::Relaxed);
            } else {
                stripe.post_allowed.fetch_add(1, Ordering::Relaxed);
            }
            put_summary_slot(
                ctx,
                AcceptPatchSummary {
                    outcome: AcceptPatchOutcome::Allowed,
                    matched_override,
                    method_enforced: true,
                    media_type_valid: true,
                    advertised_accept_patch: false,
                },
            );
            return Some(Status::Continue);
        }
        if policy.monitor_only {
            stripe.monitored.fetch_add(1, Ordering::Relaxed);
            put_summary_slot(
                ctx,
                AcceptPatchSummary {
                    outcome: AcceptPatchOutcome::Monitored,
                    matched_override,
                    method_enforced: true,
                    media_type_valid: false,
                    advertised_accept_patch: false,
                },
            );
            return Some(Status::Continue);
        }
        stripe.rejected_415.fetch_add(1, Ordering::Relaxed);
        put_summary_slot(
            ctx,
            AcceptPatchSummary {
                outcome: AcceptPatchOutcome::Rejected415,
                matched_override,
                method_enforced: true,
                media_type_valid: false,
                advertised_accept_patch: policy.accept_patch_header.is_some(),
            },
        );
        store_pending_wire(ctx, PendingWireKind::Reject415(policy_idx));
        None
    }

    /// Emits a staged `415 Unsupported Media Type` or `204 No Content` `OPTIONS` wire frame onto `stream`.
    ///
    /// Uses pre-frozen HTTP/1.1 wire bytes on HTTP/1.x and structured responses on HTTP/2 and HTTP/3.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client transport stream.
    /// - `&mut Context` - Active Hyperlane request context.
    /// - `PendingWireKind` - Staged short-circuit response kind.
    ///
    /// # Returns
    ///
    /// - `Result<(), ResponseError>` - Transport write outcome.
    pub(crate) async fn emit_pending_wire(
        &self,
        stream: &mut Stream,
        ctx: &mut Context,
        kind: PendingWireKind,
    ) -> Result<(), ResponseError> {
        let Self { inner } = self;
        let is_http1: bool = *ctx.get_request().get_version() == HttpVersion::Http1_1
            || *ctx.get_request().get_version() == HttpVersion::Http1_0;
        let is_head: bool = ctx.get_request().get_method().is_head();
        match kind {
            PendingWireKind::Reject415(policy_idx) => {
                let policy: &CompiledAcceptPatchPolicy = &inner.policies[policy_idx];
                if is_http1 {
                    let wire: &[u8] = if is_head {
                        &policy.wire_415_head
                    } else {
                        &policy.wire_415_full
                    };
                    stream.try_send(wire).await?;
                    return stream.try_flush().await;
                }
                let resp: &mut Response = ctx.get_mut_response();
                resp.set_status_code(HttpStatus::UnsupportedMediaType.code())
                    .set_header(CONTENT_TYPE, inner.reject_content_type.as_ref());
                if let Some(ap) = policy.accept_patch_header.as_deref() {
                    resp.set_header(HEADER_ACCEPT_PATCH, ap);
                }
                if let Some(apost) = policy.accept_post_header.as_deref() {
                    resp.set_header(HEADER_ACCEPT_POST, apost);
                }
                if let Some(al) = policy.allow_header.as_deref() {
                    resp.set_header(HEADER_ALLOW, al);
                }
                if inner.emit_diagnostic_header {
                    resp.set_header(HEADER_X_ACCEPT_PATCH_ACTION, ACTION_REJECT_415);
                }
                if !is_head {
                    resp.set_body(inner.reject_body.as_ref());
                }
                ctx.try_send_response(stream).await
            }
            PendingWireKind::Options204(policy_idx) => {
                let policy: &CompiledAcceptPatchPolicy = &inner.policies[policy_idx];
                if is_http1 {
                    stream.try_send(&policy.wire_204_options).await?;
                    return stream.try_flush().await;
                }
                let resp: &mut Response = ctx.get_mut_response();
                resp.set_status_code(HttpStatus::NoContent.code())
                    .set_body(Vec::new());
                if let Some(al) = policy.allow_header.as_deref() {
                    resp.set_header(HEADER_ALLOW, al);
                }
                if let Some(ap) = policy.accept_patch_header.as_deref() {
                    resp.set_header(HEADER_ACCEPT_PATCH, ap);
                }
                if let Some(apost) = policy.accept_post_header.as_deref() {
                    resp.set_header(HEADER_ACCEPT_POST, apost);
                }
                if inner.emit_diagnostic_header {
                    resp.set_header(HEADER_X_ACCEPT_PATCH_ACTION, ACTION_OPTIONS);
                }
                ctx.try_send_response(stream).await
            }
        }
    }

    /// Stamps pre-frozen `Accept-Patch`, `Accept-Post`, `Allow`, and optional `X-Accept-Patch-Action` headers onto `ctx.response` synchronously.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request/response context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always [`Status::Continue`].
    #[inline]
    pub fn apply_response_sync(&self, ctx: &mut Context) -> Status {
        let Self { inner } = self;
        if !inner.enabled {
            if inner.emit_diagnostic_header {
                let _: bool = stamp_response_header_in_place(
                    ctx.get_mut_response(),
                    HEADER_X_ACCEPT_PATCH_ACTION,
                    ACTION_BYPASS,
                    true,
                );
            }
            return Status::Continue;
        }
        let existing_summary: Option<AcceptPatchSummary> = get_summary_slot(ctx);
        let (policy_idx, matched_override, outcome_known): (usize, bool, AcceptPatchOutcome) =
            if let Some(summary) = existing_summary {
                if summary.get_outcome() == AcceptPatchOutcome::Bypassed {
                    if inner.emit_diagnostic_header {
                        let _: bool = stamp_response_header_in_place(
                            ctx.get_mut_response(),
                            HEADER_X_ACCEPT_PATCH_ACTION,
                            ACTION_BYPASS,
                            true,
                        );
                    }
                    return Status::Continue;
                }
                if !summary.get_matched_override() {
                    (0, false, summary.get_outcome())
                } else {
                    let lookup: &str =
                        normalize_request_path(ctx.get_request().get_path().as_str());
                    let (idx, ov): PolicyLookupResult = self.resolve_policy_normalized(lookup);
                    (idx, ov, summary.get_outcome())
                }
            } else {
                let lookup: &str = normalize_request_path(ctx.get_request().get_path().as_str());
                if self.is_excluded_normalized(lookup) {
                    if inner.emit_diagnostic_header {
                        let _: bool = stamp_response_header_in_place(
                            ctx.get_mut_response(),
                            HEADER_X_ACCEPT_PATCH_ACTION,
                            ACTION_BYPASS,
                            true,
                        );
                    }
                    return Status::Continue;
                }
                let (idx, ov): PolicyLookupResult = self.resolve_policy_normalized(lookup);
                (idx, ov, AcceptPatchOutcome::Allowed)
            };
        let policy: &CompiledAcceptPatchPolicy = &inner.policies[policy_idx];
        if policy.bypass {
            if inner.emit_diagnostic_header {
                let _: bool = stamp_response_header_in_place(
                    ctx.get_mut_response(),
                    HEADER_X_ACCEPT_PATCH_ACTION,
                    ACTION_BYPASS,
                    true,
                );
            }
            return Status::Continue;
        }
        let is_options: bool = ctx.get_request().get_method().is_options();
        let status_code: usize = ctx.get_response().get_status_code();
        let should_advertise: bool = match inner.advertise_mode {
            AcceptPatchAdvertiseMode::OptionsOnly => is_options,
            AcceptPatchAdvertiseMode::SuccessAndMethodErrors => {
                is_options
                    || (STATUS_SUCCESS_MIN..=STATUS_SUCCESS_MAX).contains(&status_code)
                    || status_code == STATUS_METHOD_NOT_ALLOWED
                    || status_code == STATUS_UNSUPPORTED_MEDIA_TYPE
            }
            AcceptPatchAdvertiseMode::Always => true,
        };
        let headers_empty: bool = ctx.get_response().get_headers().is_empty();
        if headers_empty {
            let advertised_patch: bool = should_advertise && policy.accept_patch_header.is_some();
            if advertised_patch {
                let _: AcceptPatchOutcome =
                    update_summary_for_response(ctx, true, matched_override);
            }
            let headers: &mut ResponseHeaders = ctx.get_mut_response().get_mut_headers();
            headers.reserve(4);
            let mut advertised_any: bool = false;
            if should_advertise {
                if let Some(ap) = policy.accept_patch_header.as_deref() {
                    let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
                    deque.push_back(ap.to_owned());
                    let _: Option<VecDeque<String>> =
                        headers.insert(HEADER_ACCEPT_PATCH.to_owned(), deque);
                    advertised_any = true;
                }
                if let Some(apost) = policy.accept_post_header.as_deref() {
                    let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
                    deque.push_back(apost.to_owned());
                    let _: Option<VecDeque<String>> =
                        headers.insert(HEADER_ACCEPT_POST.to_owned(), deque);
                    advertised_any = true;
                }
                if let Some(al) = policy.allow_header.as_deref() {
                    let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
                    deque.push_back(al.to_owned());
                    let _: Option<VecDeque<String>> =
                        headers.insert(HEADER_ALLOW.to_owned(), deque);
                    advertised_any = true;
                }
            }
            if inner.emit_diagnostic_header {
                let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
                deque.push_back(outcome_known.as_action_str().to_owned());
                let _: Option<VecDeque<String>> =
                    headers.insert(HEADER_X_ACCEPT_PATCH_ACTION.to_owned(), deque);
            }
            if advertised_any {
                self.stripe()
                    .headers_advertised
                    .fetch_add(1, Ordering::Relaxed);
            }
            return Status::Continue;
        }
        let overwrite: bool = inner.overwrite_existing;
        let ap_opt: Option<&str> = if should_advertise {
            policy.accept_patch_header.as_deref()
        } else {
            None
        };
        let apost_opt: Option<&str> = if should_advertise {
            policy.accept_post_header.as_deref()
        } else {
            None
        };
        let allow_opt: Option<&str> = if should_advertise {
            policy.allow_header.as_deref()
        } else {
            None
        };
        let diag_opt: Option<&str> = if inner.emit_diagnostic_header {
            Some(outcome_known.as_action_str())
        } else {
            None
        };
        let (advertised_any, advertised_patch): (bool, bool) = stamp_capability_headers_single_pass(
            ctx.get_mut_response(),
            ap_opt,
            apost_opt,
            allow_opt,
            diag_opt,
            overwrite,
        );
        if advertised_any {
            self.stripe()
                .headers_advertised
                .fetch_add(1, Ordering::Relaxed);
        }
        if advertised_patch {
            let _: AcceptPatchOutcome = update_summary_for_response(ctx, true, matched_override);
        }
        Status::Continue
    }

    /// Aggregates a point-in-time telemetry snapshot across all 32 cache-line-aligned atomic stripes.
    ///
    /// # Returns
    ///
    /// - `AcceptPatchMetricsSnapshot` - Summed telemetry counters.
    #[must_use]
    pub fn metrics(&self) -> AcceptPatchMetricsSnapshot {
        let Self { inner } = self;
        let mut snap: AcceptPatchMetricsSnapshot = AcceptPatchMetricsSnapshot::default();
        for stripe in inner.telemetry.iter() {
            snap.total_requests += stripe.total_requests.load(Ordering::Relaxed);
            snap.patch_allowed += stripe.patch_allowed.load(Ordering::Relaxed);
            snap.post_allowed += stripe.post_allowed.load(Ordering::Relaxed);
            snap.rejected_415 += stripe.rejected_415.load(Ordering::Relaxed);
            snap.monitored += stripe.monitored.load(Ordering::Relaxed);
            snap.options_handled += stripe.options_handled.load(Ordering::Relaxed);
            snap.headers_advertised += stripe.headers_advertised.load(Ordering::Relaxed);
            snap.bypassed += stripe.bypassed.load(Ordering::Relaxed);
        }
        snap
    }

    /// Resets all 32 cache-line-aligned atomic telemetry stripes back to zero.
    pub fn reset_metrics(&self) {
        let Self { inner } = self;
        for stripe in inner.telemetry.iter() {
            stripe.total_requests.store(0, Ordering::Relaxed);
            stripe.patch_allowed.store(0, Ordering::Relaxed);
            stripe.post_allowed.store(0, Ordering::Relaxed);
            stripe.rejected_415.store(0, Ordering::Relaxed);
            stripe.monitored.store(0, Ordering::Relaxed);
            stripe.options_handled.store(0, Ordering::Relaxed);
            stripe.headers_advertised.store(0, Ordering::Relaxed);
            stripe.bypassed.store(0, Ordering::Relaxed);
        }
    }
}

/// Inherent implementation of [`AcceptPatchPlugin`].
impl AcceptPatchPlugin {
    /// Installs a compiled [`AcceptPatchEngine`] into the process-wide plugin slot.
    ///
    /// # Arguments
    ///
    /// - `AcceptPatchConfig` - Declarative configuration to compile and install.
    ///
    /// # Returns
    ///
    /// - `AcceptPatchResult<AcceptPatchEngine>` - Cloned engine handle, or an error.
    pub fn init(config: AcceptPatchConfig) -> AcceptPatchResult<AcceptPatchEngine> {
        let engine: AcceptPatchEngine = AcceptPatchEngine::compile(config)?;
        GLOBAL_ACCEPT_PATCH_ENGINE
            .set(engine.clone())
            .map_err(|_: AcceptPatchEngine| AcceptPatchError::AlreadyInitialized)?;
        Ok(engine)
    }

    /// Compiles and installs a built-in [`AcceptPatchPreset`] into the process-wide plugin slot.
    ///
    /// # Arguments
    ///
    /// - `AcceptPatchPreset` - Preset variant.
    ///
    /// # Returns
    ///
    /// - `AcceptPatchResult<AcceptPatchEngine>` - Cloned engine handle, or an error.
    pub fn init_preset(preset: AcceptPatchPreset) -> AcceptPatchResult<AcceptPatchEngine> {
        Self::init(AcceptPatchConfig::from_preset(preset))
    }

    /// Returns a reference to the globally installed [`AcceptPatchEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<&'static AcceptPatchEngine>` - Installed engine handle, or `None`.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    #[must_use]
    pub fn get() -> Option<&'static AcceptPatchEngine> {
        GLOBAL_ACCEPT_PATCH_ENGINE.get()
    }

    /// Reports whether the global `Accept-Patch` plugin has been initialized.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when [`AcceptPatchPlugin::init`] has succeeded.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    #[must_use]
    pub fn is_initialized() -> bool {
        GLOBAL_ACCEPT_PATCH_ENGINE.get().is_some()
    }

    /// Reads the per-request [`AcceptPatchSummary`] stored in `ctx`, if evaluated.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<AcceptPatchSummary>` - Stored summary snapshot, if present.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    #[must_use]
    pub fn summary(ctx: &Context) -> Option<AcceptPatchSummary> {
        get_summary_slot(ctx)
    }

    /// Returns an aggregated telemetry snapshot from the globally installed engine, if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<AcceptPatchMetricsSnapshot>` - Telemetry snapshot, or `None` when uninitialized.
    #[must_use]
    pub fn metrics() -> Option<AcceptPatchMetricsSnapshot> {
        GLOBAL_ACCEPT_PATCH_ENGINE
            .get()
            .map(AcceptPatchEngine::metrics)
    }

    /// Resets telemetry counters on the globally installed engine, if initialized.
    pub fn reset_metrics() {
        if let Some(engine) = GLOBAL_ACCEPT_PATCH_ENGINE.get() {
            engine.reset_metrics();
        }
    }
}

/// Implements [`ServerHook`] for [`AcceptPatchRequestHook`].
impl ServerHook for AcceptPatchRequestHook {
    /// Creates a new [`AcceptPatchRequestHook`] instance for Hyperlane hook dispatch.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client transport stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Ready hook instance.
    async fn new(_stream: &mut Stream, _ctx: &mut Context) -> Self {
        Self
    }

    /// Evaluates inbound `PATCH`/`POST` media types and optional `OPTIONS` discovery without allocating a future on pass-through paths.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client transport stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when request continues synchronously, or `None` to emit a frozen `415`/`204` response in `handle`.
    #[inline]
    fn try_handle_sync(_stream: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = GLOBAL_ACCEPT_PATCH_ENGINE.get() else {
            return Some(Status::Continue);
        };
        engine.evaluate_request_sync(ctx)
    }

    /// Emits any staged frozen `415 Unsupported Media Type` or `204 No Content` `OPTIONS` response and rejects further pipeline execution.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client transport stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Reject` when short-circuited, or `Status::Continue`.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(engine) = GLOBAL_ACCEPT_PATCH_ENGINE.get() else {
            return Status::Continue;
        };
        if let Some(pending) = take_pending_wire(ctx) {
            let _: Result<(), ResponseError> = engine.emit_pending_wire(stream, ctx, pending).await;
            return Status::Reject;
        }
        let _: Option<Status> = engine.evaluate_request_sync(ctx);
        if let Some(pending) = take_pending_wire(ctx) {
            let _: Result<(), ResponseError> = engine.emit_pending_wire(stream, ctx, pending).await;
            return Status::Reject;
        }
        Status::Continue
    }
}

/// Implements [`ServerHook`] for [`AcceptPatchResponseHook`].
impl ServerHook for AcceptPatchResponseHook {
    /// Creates a new [`AcceptPatchResponseHook`] instance for Hyperlane hook dispatch.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client transport stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Ready hook instance.
    async fn new(_stream: &mut Stream, _ctx: &mut Context) -> Self {
        Self
    }

    /// Stamps pre-frozen `Accept-Patch`, `Accept-Post`, `Allow`, and optional diagnostic headers in zero-future sync mode.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client transport stream.
    /// - `&mut Context` - Active Hyperlane request/response context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[inline]
    fn try_handle_sync(_stream: &mut Stream, ctx: &mut Context) -> Option<Status> {
        if let Some(engine) = GLOBAL_ACCEPT_PATCH_ENGINE.get() {
            return Some(engine.apply_response_sync(ctx));
        }
        Some(Status::Continue)
    }

    /// Async fallback delegating directly to [`AcceptPatchEngine::apply_response_sync`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client transport stream.
    /// - `&mut Context` - Active Hyperlane request/response context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always [`Status::Continue`].
    async fn handle(self, _stream: &mut Stream, ctx: &mut Context) -> Status {
        if let Some(engine) = GLOBAL_ACCEPT_PATCH_ENGINE.get() {
            return engine.apply_response_sync(ctx);
        }
        Status::Continue
    }
}
