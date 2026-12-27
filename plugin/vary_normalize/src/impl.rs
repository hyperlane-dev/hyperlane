use super::*;

/// Formats [`VaryNormalizeError`] into human-readable diagnostics.
impl Display for VaryNormalizeError {
    /// Writes a descriptive error message.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Destination formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting result.
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPathRule(rule) => write!(formatter, "{ERR_INVALID_PATH_RULE}{rule}"),
            Self::InvalidHeaderName(name) => write!(formatter, "{ERR_INVALID_HEADER_NAME}{name}"),
            Self::InvalidLanguageTag(tag) => write!(formatter, "{ERR_INVALID_LANGUAGE}{tag}"),
            Self::InvalidEncodingPriority(enc) => write!(formatter, "{ERR_INVALID_ENCODING}{enc}"),
            Self::AlreadyInitialized => formatter.write_str(ERR_ALREADY_INITIALIZED),
        }
    }
}

/// Implements [`Error`] for [`VaryNormalizeError`].
impl Error for VaryNormalizeError {}

/// Inherent helpers for [`DeviceClass`].
impl DeviceClass {
    /// Returns the canonical lowercase string token for this device class.
    ///
    /// # Returns
    ///
    /// - `&'static str` - One of `"bot"`, `"mobile"`, `"tablet"`, or `"desktop"`.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Bot => DEVICE_CLASS_BOT,
            Self::Mobile => DEVICE_CLASS_MOBILE,
            Self::Tablet => DEVICE_CLASS_TABLET,
            Self::Desktop => DEVICE_CLASS_DESKTOP,
        }
    }
}

/// Inherent helpers for [`VaryEmittedValue`].
impl VaryEmittedValue {
    /// Borrows the underlying normalized header value slice.
    ///
    /// # Returns
    ///
    /// - `&str` - Borrowed header value.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn as_str(&self) -> &str {
        match self {
            Self::Static(s) => s,
            Self::Owned(s) => s.as_str(),
        }
    }
}

/// Inherent constructors for [`VaryNormalizePathRule`].
impl VaryNormalizePathRule {
    /// Creates an exact-path normalization override rule.
    ///
    /// # Arguments
    ///
    /// - `P` - Normalized request path starting with `/`.
    /// - `VaryNormalizePathAction` - Normalization action for exact matches.
    ///
    /// # Returns
    ///
    /// - `Self` - Configured exact path rule.
    #[must_use]
    pub fn exact<P>(pattern: P, action: VaryNormalizePathAction) -> Self
    where
        P: Into<String>,
    {
        Self {
            pattern: pattern.into(),
            match_kind: VaryNormalizePathMatch::Exact,
            action,
        }
    }

    /// Creates a segment-bounded prefix normalization override rule.
    ///
    /// # Arguments
    ///
    /// - `P` - Normalized path prefix starting with `/`.
    /// - `VaryNormalizePathAction` - Normalization action for matching prefix paths.
    ///
    /// # Returns
    ///
    /// - `Self` - Configured prefix path rule.
    #[must_use]
    pub fn prefix<P>(pattern: P, action: VaryNormalizePathAction) -> Self
    where
        P: Into<String>,
    {
        Self {
            pattern: pattern.into(),
            match_kind: VaryNormalizePathMatch::Prefix,
            action,
        }
    }
}

/// Provides the default [`VaryNormalizePreset::CdnOptimal`] configuration for [`VaryNormalizeConfig`].
impl Default for VaryNormalizeConfig {
    /// Builds [`VaryNormalizePreset::CdnOptimal`].
    ///
    /// # Returns
    ///
    /// - `Self` - Balanced CDN cache-key normalization configuration.
    fn default() -> Self {
        Self::from_preset(VaryNormalizePreset::CdnOptimal)
    }
}

/// Inherent builders and presets for [`VaryNormalizeConfig`].
impl VaryNormalizeConfig {
    /// Constructs a configuration from one of the curated [`VaryNormalizePreset`] profiles.
    ///
    /// # Arguments
    ///
    /// - `VaryNormalizePreset` - Preset profile to apply.
    ///
    /// # Returns
    ///
    /// - `Self` - Configured [`VaryNormalizeConfig`].
    #[must_use]
    pub fn from_preset(preset: VaryNormalizePreset) -> Self {
        let default_enc: Vec<String> = vec![
            ENCODING_BR.to_owned(),
            ENCODING_ZSTD.to_owned(),
            ENCODING_GZIP.to_owned(),
            ENCODING_DEFLATE.to_owned(),
        ];
        match preset {
            VaryNormalizePreset::CdnOptimal => Self {
                accept_encoding_mode: AcceptEncodingMode::CanonicalList,
                encoding_priority: default_enc,
                accept_language_mode: AcceptLanguageMode::PrimaryTag,
                allowed_languages: Vec::new(),
                fallback_language: None,
                save_data_mode: SaveDataMode::NormalizeOrStrip,
                device_class_enabled: true,
                device_class_header: Some(DEFAULT_DEVICE_CLASS_HEADER.to_owned()),
                normalize_response_vary: true,
                vary_case_style: VaryCaseStyle::CanonicalTitle,
                strip_vary_tokens: vec![
                    TOKEN_USER_AGENT.to_owned(),
                    TOKEN_COOKIE.to_owned(),
                    TOKEN_AUTHORIZATION.to_owned(),
                ],
                append_vary_tokens: vec![TOKEN_ACCEPT_ENCODING.to_owned()],
                path_rules: Vec::new(),
            },
            VaryNormalizePreset::EncodingOnly => Self {
                accept_encoding_mode: AcceptEncodingMode::BestSingle,
                encoding_priority: default_enc,
                accept_language_mode: AcceptLanguageMode::Disabled,
                allowed_languages: Vec::new(),
                fallback_language: None,
                save_data_mode: SaveDataMode::Disabled,
                device_class_enabled: false,
                device_class_header: None,
                normalize_response_vary: true,
                vary_case_style: VaryCaseStyle::CanonicalTitle,
                strip_vary_tokens: Vec::new(),
                append_vary_tokens: vec![TOKEN_ACCEPT_ENCODING.to_owned()],
                path_rules: Vec::new(),
            },
            VaryNormalizePreset::StrictCacheKey => Self {
                accept_encoding_mode: AcceptEncodingMode::BestSingle,
                encoding_priority: default_enc,
                accept_language_mode: AcceptLanguageMode::PrimaryTag,
                allowed_languages: Vec::new(),
                fallback_language: None,
                save_data_mode: SaveDataMode::NormalizeOrStrip,
                device_class_enabled: true,
                device_class_header: Some(DEFAULT_DEVICE_CLASS_HEADER.to_owned()),
                normalize_response_vary: true,
                vary_case_style: VaryCaseStyle::Lowercase,
                strip_vary_tokens: vec![
                    TOKEN_USER_AGENT.to_owned(),
                    TOKEN_COOKIE.to_owned(),
                    TOKEN_AUTHORIZATION.to_owned(),
                    TOKEN_ACCEPT.to_owned(),
                    TOKEN_REFERER.to_owned(),
                ],
                append_vary_tokens: vec![TOKEN_ACCEPT_ENCODING.to_owned()],
                path_rules: Vec::new(),
            },
            VaryNormalizePreset::Disabled => Self {
                accept_encoding_mode: AcceptEncodingMode::Disabled,
                encoding_priority: default_enc,
                accept_language_mode: AcceptLanguageMode::Disabled,
                allowed_languages: Vec::new(),
                fallback_language: None,
                save_data_mode: SaveDataMode::Disabled,
                device_class_enabled: false,
                device_class_header: None,
                normalize_response_vary: false,
                vary_case_style: VaryCaseStyle::CanonicalTitle,
                strip_vary_tokens: Vec::new(),
                append_vary_tokens: Vec::new(),
                path_rules: Vec::new(),
            },
        }
    }

    /// Appends a segment-bounded path override rule.
    ///
    /// # Arguments
    ///
    /// - `VaryNormalizePathRule` - Path rule to append.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - Mutable builder reference.
    pub fn add_path_rule(&mut self, rule: VaryNormalizePathRule) -> &mut Self {
        self.get_mut_path_rules().push(rule);
        self
    }

    /// Appends a high-cardinality header token to strip from outbound `Vary` headers.
    ///
    /// # Arguments
    ///
    /// - `T` - HTTP header token name (e.g. `"Cookie"`).
    ///
    /// # Returns
    ///
    /// - `&mut Self` - Mutable builder reference.
    pub fn add_strip_vary_token<T>(&mut self, token: T) -> &mut Self
    where
        T: Into<String>,
    {
        self.get_mut_strip_vary_tokens().push(token.into());
        self
    }

    /// Appends a required canonical header token to ensure in outbound `Vary` headers.
    ///
    /// # Arguments
    ///
    /// - `T` - HTTP header token name (e.g. `"Accept-Language"`).
    ///
    /// # Returns
    ///
    /// - `&mut Self` - Mutable builder reference.
    pub fn add_append_vary_token<T>(&mut self, token: T) -> &mut Self
    where
        T: Into<String>,
    {
        self.get_mut_append_vary_tokens().push(token.into());
        self
    }

    /// Appends an allowed BCP 47 language tag for [`AcceptLanguageMode::Allowlist`].
    ///
    /// # Arguments
    ///
    /// - `L` - Language tag (e.g. `"en"`, `"zh-hans"`, `"ja"`).
    ///
    /// # Returns
    ///
    /// - `&mut Self` - Mutable builder reference.
    pub fn add_allowed_language<L>(&mut self, tag: L) -> &mut Self
    where
        L: Into<String>,
    {
        self.get_mut_allowed_languages().push(tag.into());
        self
    }
}

/// Formats [`VaryNormalizeEngine`] safely without exposing raw telemetry internals.
impl Debug for VaryNormalizeEngine {
    /// Writes a compact diagnostic summary of the compiled engine.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Destination formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting result.
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        let Self { inner } = self;
        let path_rule_count: usize = inner.exact_path_rules.len() + inner.prefix_path_rules.len();
        formatter
            .debug_struct(DEBUG_ENGINE_NAME)
            .field(DEBUG_FIELD_ENCODING, &inner.accept_encoding_mode)
            .field(DEBUG_FIELD_LANGUAGE, &inner.accept_language_mode)
            .field(DEBUG_FIELD_VARY, &inner.normalize_response_vary)
            .field(DEBUG_FIELD_PATH_RULES, &path_rule_count)
            .finish()
    }
}

/// Inherent compilation, request/response normalization, and telemetry APIs for [`VaryNormalizeEngine`].
impl VaryNormalizeEngine {
    /// Validates and compiles a [`VaryNormalizeConfig`] into an immutable zero-allocation engine.
    ///
    /// # Arguments
    ///
    /// - `VaryNormalizeConfig` - Declarative plugin configuration.
    ///
    /// # Returns
    ///
    /// - `Result<Self, VaryNormalizeError>` - Compiled engine or validation error.
    pub fn compile(config: VaryNormalizeConfig) -> Result<Self, VaryNormalizeError> {
        let (
            encoding_order,
            encoding_order_len,
            encoding_supported_mask,
            encoding_is_default_order,
        ): CompiledEncodingOrder = compile_encoding_priority(config.get_encoding_priority())?;
        let mut allowed_languages_vec: Vec<Box<str>> = Vec::new();
        for raw_lang in config.get_allowed_languages() {
            let norm: Box<str> = normalize_language_tag(raw_lang)?;
            if !allowed_languages_vec.contains(&norm) {
                allowed_languages_vec.push(norm);
            }
        }
        let fallback_language: Option<Box<str>> = match config.try_get_fallback_language() {
            Some(raw) => Some(normalize_language_tag(raw)?),
            None => None,
        };
        let device_class_header: Option<Box<str>> = match config.try_get_device_class_header() {
            Some(raw) => Some(normalize_header_token(raw)?),
            None => None,
        };
        let mut strip_vary_tokens: HashSet<Box<str>> = HashSet::new();
        for raw_tok in config.get_strip_vary_tokens() {
            let norm: Box<str> = normalize_header_token(raw_tok)?;
            let _: bool = strip_vary_tokens.insert(norm);
        }
        let mut append_vec: Vec<Box<str>> = Vec::new();
        for raw_tok in config.get_append_vary_tokens() {
            let norm: Box<str> = normalize_header_token(raw_tok)?;
            if !strip_vary_tokens.contains(&norm) && !append_vec.contains(&norm) {
                append_vec.push(norm);
            }
        }
        append_vec.sort_unstable();
        let mut exact_path_rules: HashMap<Box<str>, VaryNormalizePathAction> = HashMap::new();
        let mut prefix_map: HashMap<Box<str>, VaryNormalizePathAction> = HashMap::new();
        for rule in config.get_path_rules() {
            let norm: Box<str> = normalize_path_pattern(rule.get_pattern())?;
            let action: VaryNormalizePathAction = rule.get_action();
            match rule.get_match_kind() {
                VaryNormalizePathMatch::Exact => {
                    let _: Option<VaryNormalizePathAction> = exact_path_rules.insert(norm, action);
                }
                VaryNormalizePathMatch::Prefix => {
                    let _: Option<VaryNormalizePathAction> = prefix_map.insert(norm, action);
                }
            }
        }
        let mut prefix_vec: Vec<CompiledVaryPrefixRule> =
            prefix_map
                .into_iter()
                .map(|(prefix, action): (Box<str>, VaryNormalizePathAction)| {
                    CompiledVaryPrefixRule { prefix, action }
                })
                .collect();
        prefix_vec.sort_by(|a: &CompiledVaryPrefixRule, b: &CompiledVaryPrefixRule| {
            b.prefix
                .len()
                .cmp(&a.prefix.len())
                .then_with(|| a.prefix.cmp(&b.prefix))
        });
        let has_path_rules: bool = !exact_path_rules.is_empty() || !prefix_vec.is_empty();
        let mut exact_path_mask: [u64; 4] = [0u64; 4];
        let mut exact_path_has_root: bool = false;
        let mut exact_path_min_len: usize = usize::MAX;
        let mut exact_path_max_len: usize = 0;
        for key in exact_path_rules.keys() {
            let kb: &[u8] = key.as_bytes();
            if kb.len() == 1 {
                exact_path_has_root = true;
            } else {
                if kb.len() < exact_path_min_len {
                    exact_path_min_len = kb.len();
                }
                if kb.len() > exact_path_max_len {
                    exact_path_max_len = kb.len();
                }
                let b: u8 = kb[1];
                exact_path_mask[(b >> 6) as usize] |= 1u64 << (b & 63);
            }
        }
        let mut prefix_path_mask: [u64; 4] = [0u64; 4];
        let mut prefix_path_has_root: bool = false;
        let mut prefix_path_min_len: usize = usize::MAX;
        for rule in &prefix_vec {
            let pb: &[u8] = rule.prefix.as_bytes();
            if pb.len() == 1 {
                prefix_path_has_root = true;
            } else {
                if pb.len() < prefix_path_min_len {
                    prefix_path_min_len = pb.len();
                }
                let b: u8 = pb[1];
                prefix_path_mask[(b >> 6) as usize] |= 1u64 << (b & 63);
            }
        }
        let accept_encoding_mode: AcceptEncodingMode = config.get_accept_encoding_mode();
        let accept_language_mode: AcceptLanguageMode = config.get_accept_language_mode();
        let save_data_mode: SaveDataMode = config.get_save_data_mode();
        let device_class_enabled: bool = config.get_device_class_enabled();
        let any_request_work: bool = accept_encoding_mode != AcceptEncodingMode::Disabled
            || accept_language_mode != AcceptLanguageMode::Disabled
            || save_data_mode != SaveDataMode::Disabled
            || device_class_enabled;
        let telemetry: Box<[VaryNormalizeTelemetryStripe; TELEMETRY_STRIPES]> =
            Box::new(from_fn(|_: usize| VaryNormalizeTelemetryStripe::default()));
        Ok(Self {
            inner: Arc::new(VaryNormalizeEngineInner {
                accept_encoding_mode,
                encoding_order,
                encoding_order_len,
                encoding_supported_mask,
                encoding_is_default_order,
                accept_language_mode,
                allowed_languages: allowed_languages_vec.into_boxed_slice(),
                fallback_language,
                save_data_mode,
                device_class_enabled,
                device_class_header,
                any_request_work,
                normalize_response_vary: config.get_normalize_response_vary(),
                vary_case_style: config.get_vary_case_style(),
                strip_vary_tokens,
                append_vary_tokens: append_vec.into_boxed_slice(),
                exact_path_rules,
                exact_path_mask,
                exact_path_has_root,
                exact_path_min_len,
                exact_path_max_len,
                prefix_path_rules: prefix_vec.into_boxed_slice(),
                prefix_path_mask,
                prefix_path_has_root,
                prefix_path_min_len,
                has_path_rules,
                telemetry,
            }),
        })
    }

    /// Resolves the effective [`VaryNormalizePathAction`] for `path`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `VaryNormalizePathAction` - Resolved path action (`Normalize` by default).
    #[must_use]
    #[inline]
    pub fn resolve_action_for_path(&self, path: &str) -> VaryNormalizePathAction {
        let Self { inner } = self;
        if inner.has_path_rules {
            let trimmed: &str = path.trim_end_matches('/');
            let normalized: &str = if trimmed.is_empty() {
                ROOT_PATH
            } else {
                trimmed
            };
            let nb: &[u8] = normalized.as_bytes();
            let nlen: usize = nb.len();
            if !inner.exact_path_rules.is_empty()
                && ((nlen == 1 && inner.exact_path_has_root)
                    || (nlen >= inner.exact_path_min_len
                        && nlen <= inner.exact_path_max_len
                        && (inner.exact_path_mask[(nb[1] >> 6) as usize] & (1u64 << (nb[1] & 63)))
                            != 0))
                && let Some(&action) = inner.exact_path_rules.get(normalized)
            {
                return action;
            }
            if !inner.prefix_path_rules.is_empty()
                && (inner.prefix_path_has_root
                    || (nlen >= inner.prefix_path_min_len
                        && (inner.prefix_path_mask[(nb[1] >> 6) as usize]
                            & (1u64 << (nb[1] & 63)))
                            != 0))
            {
                for rule in inner.prefix_path_rules.iter() {
                    if matches_segment_prefix(normalized, &rule.prefix) {
                        return rule.action;
                    }
                }
            }
        }
        VaryNormalizePathAction::Normalize
    }

    /// Aggregates a point-in-time telemetry snapshot across all 32 cache-line-aligned stripes.
    ///
    /// # Returns
    ///
    /// - `VaryNormalizeMetricsSnapshot` - Aggregated counters.
    #[must_use]
    pub fn metrics(&self) -> VaryNormalizeMetricsSnapshot {
        let Self { inner } = self;
        let mut snap: VaryNormalizeMetricsSnapshot = VaryNormalizeMetricsSnapshot::default();
        for stripe in inner.telemetry.iter() {
            snap.total_requests += stripe.total_requests.load(Ordering::Relaxed);
            snap.requests_bypassed += stripe.requests_bypassed.load(Ordering::Relaxed);
            snap.encoding_normalized += stripe.encoding_normalized.load(Ordering::Relaxed);
            snap.language_normalized += stripe.language_normalized.load(Ordering::Relaxed);
            snap.save_data_normalized += stripe.save_data_normalized.load(Ordering::Relaxed);
            snap.save_data_stripped += stripe.save_data_stripped.load(Ordering::Relaxed);
            snap.device_bot += stripe.device_bot.load(Ordering::Relaxed);
            snap.device_mobile += stripe.device_mobile.load(Ordering::Relaxed);
            snap.device_tablet += stripe.device_tablet.load(Ordering::Relaxed);
            snap.device_desktop += stripe.device_desktop.load(Ordering::Relaxed);
            snap.vary_normalized += stripe.vary_normalized.load(Ordering::Relaxed);
            snap.vary_wildcard_collapsed += stripe.vary_wildcard_collapsed.load(Ordering::Relaxed);
            snap.vary_tokens_stripped += stripe.vary_tokens_stripped.load(Ordering::Relaxed);
            snap.vary_tokens_appended += stripe.vary_tokens_appended.load(Ordering::Relaxed);
            snap.vary_removed_empty += stripe.vary_removed_empty.load(Ordering::Relaxed);
            snap.vary_static_fast_hits += stripe.vary_static_fast_hits.load(Ordering::Relaxed);
            snap.responses_bypassed += stripe.responses_bypassed.load(Ordering::Relaxed);
        }
        snap
    }

    /// Normalizes inbound cache-key request headers (`Accept-Encoding`, `Accept-Language`,
    /// `Save-Data`, and optional `User-Agent` device-class bucketing) in place on `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when inbound normalization ran, `false` when bypassed or disabled.
    pub fn normalize_request(&self, ctx: &mut Context) -> bool {
        let Self { inner } = self;
        let stripe: &VaryNormalizeTelemetryStripe = &inner.telemetry[current_stripe_index()];
        stripe.total_requests.fetch_add(1, Ordering::Relaxed);
        if !inner.any_request_work {
            stripe.requests_bypassed.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let path: &str = ctx.get_request().get_path().as_str();
        let action: VaryNormalizePathAction = self.resolve_action_for_path(path);
        if action == VaryNormalizePathAction::Bypass
            || action == VaryNormalizePathAction::ResponseOnly
        {
            stripe.requests_bypassed.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let mut normalized_encoding: Option<VaryEmittedValue> = None;
        let mut normalized_language: Option<String> = None;
        let mut save_data_on: bool = false;
        let mut device_class: Option<DeviceClass> = None;
        if inner.accept_encoding_mode != AcceptEncodingMode::Disabled {
            let ae_norm: Option<VaryEmittedValue> =
                find_request_header_ref(ctx.get_request().get_headers(), ACCEPT_ENCODING_HEADER)
                    .and_then(|vals: &VecDeque<String>| {
                        if vals.len() == 1 {
                            Some(normalize_accept_encoding_value(inner, vals[0].as_str()))
                        } else if vals.is_empty() {
                            None
                        } else {
                            let mut joined: String = String::new();
                            for (idx, val) in vals.iter().enumerate() {
                                if idx > 0 {
                                    joined.push_str(TOKEN_SEP);
                                }
                                joined.push_str(val.as_str());
                            }
                            Some(normalize_accept_encoding_value(inner, joined.as_str()))
                        }
                    });
            if let Some(norm) = ae_norm {
                set_request_header_in_place(
                    ctx.get_mut_request().get_mut_headers(),
                    ACCEPT_ENCODING_HEADER,
                    norm.as_str(),
                );
                normalized_encoding = Some(norm);
                stripe.encoding_normalized.fetch_add(1, Ordering::Relaxed);
            }
        }
        if inner.accept_language_mode != AcceptLanguageMode::Disabled {
            let al_eval: Option<Option<String>> =
                find_request_header_ref(ctx.get_request().get_headers(), ACCEPT_LANGUAGE_HEADER)
                    .and_then(|vals: &VecDeque<String>| vals.front())
                    .map(|raw: &String| normalize_accept_language_value(inner, raw.as_str()));
            if let Some(norm_opt) = al_eval {
                match norm_opt {
                    Some(norm_lang) => {
                        set_request_header_in_place(
                            ctx.get_mut_request().get_mut_headers(),
                            ACCEPT_LANGUAGE_HEADER,
                            norm_lang.as_str(),
                        );
                        normalized_language = Some(norm_lang);
                        stripe.language_normalized.fetch_add(1, Ordering::Relaxed);
                    }
                    None => {
                        let _: Option<VecDeque<String>> = ctx
                            .get_mut_request()
                            .get_mut_headers()
                            .remove(ACCEPT_LANGUAGE_HEADER);
                        stripe.language_normalized.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }
        if inner.save_data_mode != SaveDataMode::Disabled {
            let sd_decision: Option<bool> =
                find_request_header_ref(ctx.get_request().get_headers(), SAVE_DATA_HEADER)
                    .and_then(|vals: &VecDeque<String>| vals.front())
                    .map(|raw: &String| {
                        inner.save_data_mode == SaveDataMode::NormalizeOrStrip
                            && raw.trim().eq_ignore_ascii_case(SAVE_DATA_ON)
                    });
            if let Some(keep_on) = sd_decision {
                if keep_on {
                    set_request_header_in_place(
                        ctx.get_mut_request().get_mut_headers(),
                        SAVE_DATA_HEADER,
                        SAVE_DATA_ON,
                    );
                    save_data_on = true;
                    stripe.save_data_normalized.fetch_add(1, Ordering::Relaxed);
                } else {
                    let _: Option<VecDeque<String>> = ctx
                        .get_mut_request()
                        .get_mut_headers()
                        .remove(SAVE_DATA_HEADER);
                    stripe.save_data_stripped.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        if inner.device_class_enabled {
            let class: DeviceClass =
                find_request_header_ref(ctx.get_request().get_headers(), USER_AGENT_HEADER)
                    .and_then(|vals: &VecDeque<String>| vals.front())
                    .map_or(DeviceClass::Desktop, |ua: &String| {
                        classify_user_agent(ua.as_str())
                    });
            match class {
                DeviceClass::Bot => {
                    stripe.device_bot.fetch_add(1, Ordering::Relaxed);
                }
                DeviceClass::Mobile => {
                    stripe.device_mobile.fetch_add(1, Ordering::Relaxed);
                }
                DeviceClass::Tablet => {
                    stripe.device_tablet.fetch_add(1, Ordering::Relaxed);
                }
                DeviceClass::Desktop => {
                    stripe.device_desktop.fetch_add(1, Ordering::Relaxed);
                }
            }
            if let Some(header_name) = inner.device_class_header.as_deref() {
                set_request_header_in_place(
                    ctx.get_mut_request().get_mut_headers(),
                    header_name,
                    class.as_str(),
                );
            }
            device_class = Some(class);
        }
        if device_class.is_some()
            || normalized_encoding.is_some()
            || normalized_language.is_some()
            || save_data_on
        {
            update_vary_context_in_place(
                ctx,
                device_class,
                normalized_encoding.as_ref().map(VaryEmittedValue::as_str),
                normalized_language.as_deref(),
                save_data_on,
            );
        }
        true
    }

    /// Normalizes outbound `Vary` headers on `ctx` (dedup, case-normalize, sort, wildcard dominance,
    /// strip high-cardinality tokens, and append required tokens).
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when outbound `Vary` normalization ran, `false` when bypassed or suppressed.
    pub fn normalize_response(&self, ctx: &mut Context) -> bool {
        let Self { inner } = self;
        let stripe: &VaryNormalizeTelemetryStripe = &inner.telemetry[current_stripe_index()];
        if !inner.normalize_response_vary {
            stripe.responses_bypassed.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let path: &str = ctx.get_request().get_path().as_str();
        let action: VaryNormalizePathAction = self.resolve_action_for_path(path);
        if action == VaryNormalizePathAction::Bypass
            || action == VaryNormalizePathAction::RequestOnly
        {
            stripe.responses_bypassed.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let state_ref: Option<&VaryNormalizeContext> =
            find_attr_ref(ctx.get_attributes(), VARY_NORMALIZE_ATTR_MAP_KEY)
                .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<VaryNormalizeContext>());
        if state_ref.is_some_and(VaryNormalizeContext::get_suppress_response) {
            stripe.responses_bypassed.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let extras: &[String] = state_ref.map_or(&[], |state: &VaryNormalizeContext| {
            state.get_extra_vary_tokens().as_slice()
        });
        let (emitted, wildcard_collapsed, stripped, appended, static_fast): VaryNormalizeOutcome =
            normalize_response_vary_headers(inner, ctx.get_response().get_headers(), extras);
        if stripped > 0 {
            stripe
                .vary_tokens_stripped
                .fetch_add(stripped, Ordering::Relaxed);
        }
        if appended > 0 {
            stripe
                .vary_tokens_appended
                .fetch_add(appended, Ordering::Relaxed);
        }
        if wildcard_collapsed {
            stripe
                .vary_wildcard_collapsed
                .fetch_add(1, Ordering::Relaxed);
        }
        if static_fast {
            stripe.vary_static_fast_hits.fetch_add(1, Ordering::Relaxed);
        }
        match emitted {
            Some(value) => {
                replace_response_vary(ctx.get_mut_response(), Some(value.as_str()));
                stripe.vary_normalized.fetch_add(1, Ordering::Relaxed);
            }
            None => {
                replace_response_vary(ctx.get_mut_response(), None);
                stripe.vary_removed_empty.fetch_add(1, Ordering::Relaxed);
            }
        }
        true
    }
}

/// Inherent lifecycle and per-request [`Context`] helpers for [`VaryNormalizePlugin`].
impl VaryNormalizePlugin {
    /// Compiles `config` and installs the global [`VaryNormalizeEngine`] once per process.
    ///
    /// # Arguments
    ///
    /// - `VaryNormalizeConfig` - Declarative plugin configuration.
    ///
    /// # Returns
    ///
    /// - `Result<VaryNormalizeEngine, VaryNormalizeError>` - Installed engine handle or error.
    pub fn init(config: VaryNormalizeConfig) -> Result<VaryNormalizeEngine, VaryNormalizeError> {
        let engine: VaryNormalizeEngine = VaryNormalizeEngine::compile(config)?;
        Self::init_with_engine(engine.clone())?;
        Ok(engine)
    }

    /// Installs an already-compiled [`VaryNormalizeEngine`] as the process-wide engine.
    ///
    /// # Arguments
    ///
    /// - `VaryNormalizeEngine` - Compiled engine instance.
    ///
    /// # Returns
    ///
    /// - `Result<(), VaryNormalizeError>` - `Ok(())` on first install, or [`VaryNormalizeError::AlreadyInitialized`].
    pub fn init_with_engine(engine: VaryNormalizeEngine) -> Result<(), VaryNormalizeError> {
        GLOBAL_ENGINE
            .set(engine)
            .map_err(|_: VaryNormalizeEngine| VaryNormalizeError::AlreadyInitialized)
    }

    /// Returns a cloned handle to the globally installed engine, if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<VaryNormalizeEngine>` - Global engine handle or `None`.
    #[must_use]
    pub fn engine() -> Option<VaryNormalizeEngine> {
        GLOBAL_ENGINE.get().cloned()
    }

    /// Reports whether the global engine has been initialized.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` after [`Self::init`] or [`Self::init_with_engine`] succeeds.
    #[must_use]
    pub fn is_initialized() -> bool {
        GLOBAL_ENGINE.get().is_some()
    }

    /// Returns aggregated telemetry metrics from the globally installed engine, if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<VaryNormalizeMetricsSnapshot>` - Telemetry snapshot or `None`.
    #[must_use]
    pub fn metrics() -> Option<VaryNormalizeMetricsSnapshot> {
        GLOBAL_ENGINE.get().map(VaryNormalizeEngine::metrics)
    }

    /// Suppresses outbound `Vary` normalization for the current request.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    pub fn suppress_response(ctx: &mut Context) {
        let mut state: VaryNormalizeContext = ctx
            .try_get_attribute::<VaryNormalizeContext, _>(VARY_NORMALIZE_ATTR)
            .unwrap_or_default();
        state.set_suppress_response(true);
        ctx.set_attribute(VARY_NORMALIZE_ATTR, state);
    }

    /// Requests an additional canonical `Vary` token for the current response.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    /// - `&str` - HTTP header token name (or `"*"`).
    ///
    /// # Returns
    ///
    /// - `Result<(), VaryNormalizeError>` - `Ok(())` on valid token, or [`VaryNormalizeError::InvalidHeaderName`].
    pub fn add_response_vary_token(
        ctx: &mut Context,
        token: &str,
    ) -> Result<(), VaryNormalizeError> {
        let trimmed: &str = token.trim();
        let normalized: String = if trimmed == VARY_WILDCARD {
            VARY_WILDCARD.to_owned()
        } else {
            normalize_header_token(trimmed)?.into_string()
        };
        let mut state: VaryNormalizeContext = ctx
            .try_get_attribute::<VaryNormalizeContext, _>(VARY_NORMALIZE_ATTR)
            .unwrap_or_default();
        if !state.get_extra_vary_tokens().contains(&normalized) {
            state.get_mut_extra_vary_tokens().push(normalized);
        }
        ctx.set_attribute(VARY_NORMALIZE_ATTR, state);
        Ok(())
    }

    /// Returns the bucketed [`DeviceClass`] computed for `ctx`, if enabled.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<DeviceClass>` - Classified device bucket, if evaluated.
    #[must_use]
    pub fn get_device_class(ctx: &Context) -> Option<DeviceClass> {
        ctx.try_get_attribute_ref::<VaryNormalizeContext, _>(VARY_NORMALIZE_ATTR)
            .and_then(VaryNormalizeContext::try_get_device_class)
    }

    /// Returns the canonical normalized `Accept-Encoding` string recorded for `ctx`, if any.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<String>` - Normalized `Accept-Encoding` value.
    #[must_use]
    pub fn get_normalized_encoding(ctx: &Context) -> Option<String> {
        ctx.try_get_attribute_ref::<VaryNormalizeContext, _>(VARY_NORMALIZE_ATTR)
            .and_then(|state: &VaryNormalizeContext| state.try_get_normalized_encoding().clone())
    }

    /// Returns the canonical normalized `Accept-Language` string recorded for `ctx`, if any.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<String>` - Normalized `Accept-Language` value.
    #[must_use]
    pub fn get_normalized_language(ctx: &Context) -> Option<String> {
        ctx.try_get_attribute_ref::<VaryNormalizeContext, _>(VARY_NORMALIZE_ATTR)
            .and_then(|state: &VaryNormalizeContext| state.try_get_normalized_language().clone())
    }

    /// Reports whether inbound `Save-Data` normalized to `"on"` for `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `Save-Data: on` was observed.
    #[must_use]
    pub fn is_save_data_on(ctx: &Context) -> bool {
        ctx.try_get_attribute_ref::<VaryNormalizeContext, _>(VARY_NORMALIZE_ATTR)
            .is_some_and(VaryNormalizeContext::get_save_data_on)
    }
}

/// Implements [`ServerHook`] for [`VaryNormalizeRequestHook`] (`#[request_middleware(-139)]`).
impl ServerHook for VaryNormalizeRequestHook {
    /// Constructs the zero-sized request middleware hook.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Zero-future synchronous fast path normalizing inbound cache-key headers in place.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        if let Some(engine) = GLOBAL_ENGINE.get() {
            let _: bool = engine.normalize_request(ctx);
        }
        Some(Status::Continue)
    }

    /// Fallback async path delegating to [`VaryNormalizeEngine::normalize_request`].
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always `Status::Continue`.
    async fn handle(self, _: &mut Stream, ctx: &mut Context) -> Status {
        if let Some(engine) = GLOBAL_ENGINE.get() {
            let _: bool = engine.normalize_request(ctx);
        }
        Status::Continue
    }
}

/// Implements [`ServerHook`] for [`VaryNormalizeResponseHook`] (`#[response_middleware(-27)]`).
impl ServerHook for VaryNormalizeResponseHook {
    /// Constructs the zero-sized response middleware hook.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Zero-future synchronous fast path normalizing outbound `Vary` headers in place.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        if let Some(engine) = GLOBAL_ENGINE.get() {
            let _: bool = engine.normalize_response(ctx);
        }
        Some(Status::Continue)
    }

    /// Fallback async path delegating to [`VaryNormalizeEngine::normalize_response`].
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always `Status::Continue`.
    async fn handle(self, _: &mut Stream, ctx: &mut Context) -> Status {
        if let Some(engine) = GLOBAL_ENGINE.get() {
            let _: bool = engine.normalize_response(ctx);
        }
        Status::Continue
    }
}
