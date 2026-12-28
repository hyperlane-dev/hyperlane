use super::*;

/// Implements [`Display`] for [`NegotiationDimension`].
impl Display for NegotiationDimension {
    /// Formats the negotiation dimension name.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Destination formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting result.
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        let label: &str = match self {
            Self::MediaType => DIM_LABEL_MEDIA_TYPE,
            Self::Language => DIM_LABEL_LANGUAGE,
            Self::Encoding => DIM_LABEL_ENCODING,
            Self::Charset => DIM_LABEL_CHARSET,
        };
        formatter.write_str(label)
    }
}

/// Implements [`Display`] for [`NegotiationError`].
impl Display for NegotiationError {
    /// Formats the configuration or initialization error message.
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
            Self::EmptyProfile => formatter.write_str(ERR_EMPTY_PROFILE),
            Self::InvalidPath(path) => write!(formatter, "{ERR_INVALID_PATH_PREFIX}{path}"),
            Self::DuplicatePath(path) => write!(formatter, "{ERR_DUPLICATE_PATH_PREFIX}{path}"),
            Self::InvalidOffer { dimension, value } => {
                write!(formatter, "{ERR_INVALID_OFFER_PREFIX}{dimension}: {value}")
            }
            Self::TooManyOffers(count) => write!(formatter, "{ERR_TOO_MANY_OFFERS_PREFIX}{count}"),
            Self::AlreadyInitialized => formatter.write_str(ERR_ALREADY_INITIALIZED),
        }
    }
}

/// Implements [`Error`] for [`NegotiationError`].
impl Error for NegotiationError {}

/// Implements [`Default`] for [`NegotiationProfile`].
impl Default for NegotiationProfile {
    /// Constructs an empty negotiation profile targeting `/` with all HTTP methods allowed.
    ///
    /// # Returns
    ///
    /// - `Self` - Default negotiation profile.
    fn default() -> Self {
        Self {
            path: ROOT_PATH.to_owned(),
            media_types: Vec::new(),
            languages: Vec::new(),
            encodings: Vec::new(),
            charsets: Vec::new(),
            allowed_methods: METHOD_MASK_ALL,
            inject_vary: true,
            set_content_type: false,
            set_content_language: false,
        }
    }
}

/// Inherent builder implementation of [`NegotiationProfile`].
impl NegotiationProfile {
    /// Creates a new negotiation profile scoped to `path`.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Exact or prefix route path starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Profile ready for offer registration.
    pub fn for_path(path: impl Into<String>) -> Self {
        let mut profile: Self = Self::default();
        profile.set_path(path.into());
        profile
    }

    /// Configures server-ordered offered media types for `Accept` negotiation.
    ///
    /// # Arguments
    ///
    /// - `I` - Ordered sequence of media type strings (for example `["application/json", "text/html"]`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated profile.
    pub fn with_media_types<I, S>(mut self, offers: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.set_media_types(offers.into_iter().map(Into::into).collect());
        self
    }

    /// Configures server-ordered offered BCP-47 languages for `Accept-Language` negotiation.
    ///
    /// # Arguments
    ///
    /// - `I` - Ordered sequence of BCP-47 language tags.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated profile.
    pub fn with_languages<I, S>(mut self, offers: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.set_languages(offers.into_iter().map(Into::into).collect());
        self
    }

    /// Configures server-ordered offered content codings for `Accept-Encoding` negotiation.
    ///
    /// # Arguments
    ///
    /// - `I` - Ordered sequence of content coding tokens.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated profile.
    pub fn with_encodings<I, S>(mut self, offers: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.set_encodings(offers.into_iter().map(Into::into).collect());
        self
    }

    /// Configures server-ordered offered character sets for `Accept-Charset` negotiation.
    ///
    /// # Arguments
    ///
    /// - `I` - Ordered sequence of charset tokens.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated profile.
    pub fn with_charsets<I, S>(mut self, offers: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.set_charsets(offers.into_iter().map(Into::into).collect());
        self
    }

    /// Restricts this profile to HTTP methods matching `mask` (`METHOD_BIT_*`).
    ///
    /// # Arguments
    ///
    /// - `u16` - Allowed HTTP method bitmask.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated profile.
    pub fn with_allowed_methods(mut self, mask: u16) -> Self {
        self.set_allowed_methods(mask);
        self
    }

    /// Controls whether [`ContentNegotiationResponseHook`] injects merged `Vary` headers.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether to inject `Vary`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated profile.
    pub fn with_inject_vary(mut self, enabled: bool) -> Self {
        self.set_inject_vary(enabled);
        self
    }

    /// Controls whether [`ContentNegotiationResponseHook`] populates `Content-Type` if unset.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether to set `Content-Type`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated profile.
    pub fn with_set_content_type(mut self, enabled: bool) -> Self {
        self.set_set_content_type(enabled);
        self
    }

    /// Controls whether [`ContentNegotiationResponseHook`] populates `Content-Language` if unset.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether to set `Content-Language`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated profile.
    pub fn with_set_content_language(mut self, enabled: bool) -> Self {
        self.set_set_content_language(enabled);
        self
    }
}

/// Implements [`Default`] for [`ContentNegotiationConfig`].
impl Default for ContentNegotiationConfig {
    /// Builds a default `Enforce`-mode configuration with RFC 9457 `406` body and bounded parser limits.
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self {
            mode: NegotiationMode::Enforce,
            exact_profiles: Vec::new(),
            prefix_profiles: Vec::new(),
            default_profile: None,
            max_header_tokens: DEFAULT_MAX_HEADER_TOKENS,
            max_header_bytes: DEFAULT_MAX_HEADER_BYTES,
            reject_body: DEFAULT_REJECT_BODY.to_owned(),
            reject_content_type: DEFAULT_REJECT_CONTENT_TYPE.to_owned(),
        }
    }
}

/// Inherent builder implementation of [`ContentNegotiationConfig`].
impl ContentNegotiationConfig {
    /// Sets the negotiation operating mode.
    ///
    /// # Arguments
    ///
    /// - `NegotiationMode` - Desired operating mode.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_mode(mut self, mode: NegotiationMode) -> Self {
        self.set_mode(mode);
        self
    }

    /// Appends an exact-path [`NegotiationProfile`].
    ///
    /// # Arguments
    ///
    /// - `NegotiationProfile` - Exact route profile.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_exact_profile(mut self, profile: NegotiationProfile) -> Self {
        self.get_mut_exact_profiles().push(profile);
        self
    }

    /// Appends a segment-bounded prefix [`NegotiationProfile`].
    ///
    /// # Arguments
    ///
    /// - `NegotiationProfile` - Prefix route profile.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_prefix_profile(mut self, profile: NegotiationProfile) -> Self {
        self.get_mut_prefix_profiles().push(profile);
        self
    }

    /// Sets the fallback [`NegotiationProfile`] applied when no exact or prefix profile matches.
    ///
    /// # Arguments
    ///
    /// - `NegotiationProfile` - Default profile.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_default_profile(mut self, profile: NegotiationProfile) -> Self {
        self.set_default_profile(Some(profile));
        self
    }

    /// Sets the maximum number of comma-separated tokens parsed per negotiation header.
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum token count (`>= 1`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_header_tokens(mut self, max_tokens: usize) -> Self {
        self.set_max_header_tokens(max_tokens.max(1));
        self
    }

    /// Sets the maximum header byte length accepted per negotiation header.
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum byte length (`>= 1`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_header_bytes(mut self, max_bytes: usize) -> Self {
        self.set_max_header_bytes(max_bytes.max(1));
        self
    }

    /// Sets custom `406 Not Acceptable` response content type and body.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Response `Content-Type` header value.
    /// - `impl Into<String>` - Response body text.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_reject_response(
        mut self,
        content_type: impl Into<String>,
        body: impl Into<String>,
    ) -> Self {
        self.set_reject_content_type(content_type.into());
        self.set_reject_body(body.into());
        self
    }
}

/// Inherent implementation of [`CompiledProfile`].
impl CompiledProfile {
    /// Validates and compiles a [`NegotiationProfile`] into pre-parsed offers and frozen `406` wire bytes.
    ///
    /// # Arguments
    ///
    /// - `&NegotiationProfile` - Raw user profile.
    /// - `&str` - `Content-Type` for prebuilt `406` responses.
    /// - `&[u8]` - Body bytes for prebuilt `406` responses.
    ///
    /// # Returns
    ///
    /// - `Result<Self, NegotiationError>` - Compiled immutable profile or validation error.
    pub(crate) fn compile(
        profile: &NegotiationProfile,
        reject_content_type: &str,
        reject_body: &[u8],
    ) -> Result<Self, NegotiationError> {
        let media_src: &Vec<String> = profile.get_media_types();
        let lang_src: &Vec<String> = profile.get_languages();
        let enc_src: &Vec<String> = profile.get_encodings();
        let cs_src: &Vec<String> = profile.get_charsets();
        if media_src.is_empty() && lang_src.is_empty() && enc_src.is_empty() && cs_src.is_empty() {
            return Err(NegotiationError::EmptyProfile);
        }
        for count in [media_src.len(), lang_src.len(), enc_src.len(), cs_src.len()] {
            if count > MAX_OFFERS_PER_DIMENSION {
                return Err(NegotiationError::TooManyOffers(count));
            }
        }
        let mut media_types: Vec<CompiledMediaOffer> = Vec::with_capacity(media_src.len());
        for offer in media_src {
            media_types.push(compile_media_offer(offer)?);
        }
        let mut languages: Vec<CompiledTokenOffer> = Vec::with_capacity(lang_src.len());
        for offer in lang_src {
            languages.push(compile_token_offer(NegotiationDimension::Language, offer)?);
        }
        let mut encodings: Vec<CompiledTokenOffer> = Vec::with_capacity(enc_src.len());
        for offer in enc_src {
            encodings.push(compile_token_offer(NegotiationDimension::Encoding, offer)?);
        }
        let mut charsets: Vec<CompiledTokenOffer> = Vec::with_capacity(cs_src.len());
        for offer in cs_src {
            charsets.push(compile_token_offer(NegotiationDimension::Charset, offer)?);
        }
        let mut vary_mask: u8 = 0;
        if !media_types.is_empty() {
            vary_mask |= VARY_BIT_ACCEPT;
        }
        if !languages.is_empty() {
            vary_mask |= VARY_BIT_ACCEPT_LANGUAGE;
        }
        if !encodings.is_empty() {
            vary_mask |= VARY_BIT_ACCEPT_ENCODING;
        }
        if !charsets.is_empty() {
            vary_mask |= VARY_BIT_ACCEPT_CHARSET;
        }
        let vary_header: Option<String> = if profile.get_inject_vary() {
            Some(format_vary_mask(vary_mask))
        } else {
            None
        };
        let (wire_406_full, wire_406_head): (Vec<u8>, Vec<u8>) =
            build_406_wire(reject_content_type, vary_header.as_deref(), reject_body);
        let default_matched_arc: ArcAnySendSync = Arc::new(NegotiationResult {
            media_type: media_types
                .first()
                .map(|m: &CompiledMediaOffer| m.canonical.clone()),
            media_quality: if media_types.is_empty() {
                0
            } else {
                MAX_QUALITY_VALUE
            },
            language: languages
                .first()
                .map(|l: &CompiledTokenOffer| l.canonical.clone()),
            language_quality: if languages.is_empty() {
                0
            } else {
                MAX_QUALITY_VALUE
            },
            encoding: encodings
                .first()
                .map(|e: &CompiledTokenOffer| e.canonical.clone()),
            encoding_quality: if encodings.is_empty() {
                0
            } else {
                MAX_QUALITY_VALUE
            },
            charset: charsets
                .first()
                .map(|c: &CompiledTokenOffer| c.canonical.clone()),
            charset_quality: if charsets.is_empty() {
                0
            } else {
                MAX_QUALITY_VALUE
            },
            vary_mask,
            used_fallback: false,
            vary_header: vary_header.clone(),
            set_content_type: profile.get_set_content_type(),
            set_content_language: profile.get_set_content_language(),
        });
        let active_dims: usize = usize::from(!media_types.is_empty())
            + usize::from(!languages.is_empty())
            + usize::from(!encodings.is_empty())
            + usize::from(!charsets.is_empty());
        let single_dim_arcs: Option<Box<[ArcAnySendSync]>> = if active_dims == 1 {
            let mut arcs: Vec<ArcAnySendSync> = Vec::new();
            if !media_types.is_empty() {
                arcs.reserve(media_types.len());
                for m in &media_types {
                    arcs.push(Arc::new(NegotiationResult {
                        media_type: Some(m.canonical.clone()),
                        media_quality: MAX_QUALITY_VALUE,
                        language: None,
                        language_quality: 0,
                        encoding: None,
                        encoding_quality: 0,
                        charset: None,
                        charset_quality: 0,
                        vary_mask,
                        used_fallback: false,
                        vary_header: vary_header.clone(),
                        set_content_type: profile.get_set_content_type(),
                        set_content_language: profile.get_set_content_language(),
                    }));
                }
            } else if !languages.is_empty() {
                arcs.reserve(languages.len());
                for l in &languages {
                    arcs.push(Arc::new(NegotiationResult {
                        media_type: None,
                        media_quality: 0,
                        language: Some(l.canonical.clone()),
                        language_quality: MAX_QUALITY_VALUE,
                        encoding: None,
                        encoding_quality: 0,
                        charset: None,
                        charset_quality: 0,
                        vary_mask,
                        used_fallback: false,
                        vary_header: vary_header.clone(),
                        set_content_type: profile.get_set_content_type(),
                        set_content_language: profile.get_set_content_language(),
                    }));
                }
            } else if !encodings.is_empty() {
                arcs.reserve(encodings.len());
                for e in &encodings {
                    arcs.push(Arc::new(NegotiationResult {
                        media_type: None,
                        media_quality: 0,
                        language: None,
                        language_quality: 0,
                        encoding: Some(e.canonical.clone()),
                        encoding_quality: MAX_QUALITY_VALUE,
                        charset: None,
                        charset_quality: 0,
                        vary_mask,
                        used_fallback: false,
                        vary_header: vary_header.clone(),
                        set_content_type: profile.get_set_content_type(),
                        set_content_language: profile.get_set_content_language(),
                    }));
                }
            } else {
                arcs.reserve(charsets.len());
                for c in &charsets {
                    arcs.push(Arc::new(NegotiationResult {
                        media_type: None,
                        media_quality: 0,
                        language: None,
                        language_quality: 0,
                        encoding: None,
                        encoding_quality: 0,
                        charset: Some(c.canonical.clone()),
                        charset_quality: MAX_QUALITY_VALUE,
                        vary_mask,
                        used_fallback: false,
                        vary_header: vary_header.clone(),
                        set_content_type: profile.get_set_content_type(),
                        set_content_language: profile.get_set_content_language(),
                    }));
                }
            }
            Some(arcs.into_boxed_slice())
        } else {
            None
        };
        let dual_media_enc_arcs: Option<Box<[ArcAnySendSync]>> = if active_dims == 2
            && !media_types.is_empty()
            && !encodings.is_empty()
            && media_types.len().saturating_mul(encodings.len()) <= DUAL_CACHE_MAX_ENTRIES
        {
            let mut arcs: Vec<ArcAnySendSync> =
                Vec::with_capacity(media_types.len() * encodings.len());
            for m in &media_types {
                for e in &encodings {
                    arcs.push(Arc::new(NegotiationResult {
                        media_type: Some(m.canonical.clone()),
                        media_quality: MAX_QUALITY_VALUE,
                        language: None,
                        language_quality: 0,
                        encoding: Some(e.canonical.clone()),
                        encoding_quality: MAX_QUALITY_VALUE,
                        charset: None,
                        charset_quality: 0,
                        vary_mask,
                        used_fallback: false,
                        vary_header: vary_header.clone(),
                        set_content_type: profile.get_set_content_type(),
                        set_content_language: profile.get_set_content_language(),
                    }));
                }
            }
            Some(arcs.into_boxed_slice())
        } else {
            None
        };
        let identity_offer_idx: Option<usize> = encodings
            .iter()
            .position(|o: &CompiledTokenOffer| o.lower == ENCODING_IDENTITY);
        Ok(Self {
            media_types,
            languages,
            encodings,
            identity_offer_idx,
            charsets,
            allowed_methods: profile.get_allowed_methods(),
            vary_mask,
            vary_header,
            set_content_type: profile.get_set_content_type(),
            set_content_language: profile.get_set_content_language(),
            wire_406_full: Arc::from(wire_406_full),
            wire_406_head: Arc::from(wire_406_head),
            default_matched_arc,
            single_dim_arcs,
            dual_media_enc_arcs,
        })
    }
}

/// Inherent implementation of [`ContentNegotiationEngine`].
impl ContentNegotiationEngine {
    /// Compiles and validates a [`ContentNegotiationConfig`] into an immutable runtime engine.
    ///
    /// # Arguments
    ///
    /// - `ContentNegotiationConfig` - User negotiation configuration.
    ///
    /// # Returns
    ///
    /// - `Result<Self, NegotiationError>` - Compiled engine or configuration error.
    pub fn compile(config: ContentNegotiationConfig) -> Result<Self, NegotiationError> {
        let mut profiles: Vec<CompiledProfile> = Vec::new();
        let mut exact_map: HashMapXxHash3_64<String, usize> =
            HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
        let mut prefix_nodes: Vec<PrefixTrieNode> = vec![PrefixTrieNode::default()];
        let mut seen_prefixes: HashMapXxHash3_64<String, ()> =
            HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
        let reject_ct: String = config.get_reject_content_type().clone();
        let reject_body: Vec<u8> = config.get_reject_body().as_bytes().to_vec();
        for profile in config.get_exact_profiles() {
            let norm: String = normalize_route_path(profile.get_path())?;
            if exact_map.contains_key(&norm) {
                return Err(NegotiationError::DuplicatePath(norm));
            }
            let compiled: CompiledProfile =
                CompiledProfile::compile(profile, &reject_ct, &reject_body)?;
            let idx: usize = profiles.len();
            profiles.push(compiled);
            exact_map.insert(norm, idx);
        }
        let mut has_prefixes: bool = false;
        for profile in config.get_prefix_profiles() {
            let norm: String = normalize_route_path(profile.get_path())?;
            if seen_prefixes.insert(norm.clone(), ()).is_some() {
                return Err(NegotiationError::DuplicatePath(norm));
            }
            let compiled: CompiledProfile =
                CompiledProfile::compile(profile, &reject_ct, &reject_body)?;
            let idx: usize = profiles.len();
            profiles.push(compiled);
            insert_prefix_trie(&mut prefix_nodes, &norm, idx);
            has_prefixes = true;
        }
        let default_profile_idx: Option<usize> = match config.try_get_default_profile() {
            Some(profile) => {
                let compiled: CompiledProfile =
                    CompiledProfile::compile(profile, &reject_ct, &reject_body)?;
                let idx: usize = profiles.len();
                profiles.push(compiled);
                Some(idx)
            }
            None => None,
        };
        let mut exact_first_mask: [u64; 4] = [0u64; 4];
        let mut min_exact_len: usize = usize::MAX;
        let mut max_exact_len: usize = 0;
        let has_exact: bool = !exact_map.is_empty();
        for norm in exact_map.keys() {
            let nb: &[u8] = norm.as_bytes();
            min_exact_len = min_exact_len.min(nb.len());
            max_exact_len = max_exact_len.max(nb.len());
            if nb.len() >= 2 {
                mask256_set(&mut exact_first_mask, nb[1]);
            }
        }
        let exact_small: Box<[(Box<str>, usize)]> = if exact_map.len() <= EXACT_SMALL_MAX {
            let mut entries: Vec<(Box<str>, usize)> = exact_map
                .iter()
                .map(|(k, &v): (&String, &usize)| (Box::from(k.as_str()), v))
                .collect();
            exact_map.clear();
            entries.sort_unstable_by(|a: &(Box<str>, usize), b: &(Box<str>, usize)| a.0.cmp(&b.0));
            entries.into_boxed_slice()
        } else {
            Box::new([])
        };
        let telemetry: Box<[NegotiationTelemetryStripe; TELEMETRY_STRIPE_COUNT]> =
            Box::new(from_fn(|_: usize| NegotiationTelemetryStripe::default()));
        Ok(Self {
            inner: Arc::new(ContentNegotiationEngineInner {
                mode: config.get_mode(),
                profiles,
                has_exact,
                exact_first_mask,
                min_exact_len,
                max_exact_len,
                exact_small,
                exact_map,
                prefix_nodes,
                has_prefixes,
                default_profile_idx,
                max_header_tokens: config.get_max_header_tokens().max(1),
                max_header_bytes: config.get_max_header_bytes().max(1),
                reject_body,
                reject_content_type: reject_ct,
                telemetry,
            }),
        })
    }

    /// Resolves the matching [`CompiledProfile`] index for `path` (exact > longest prefix > default).
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Matched profile index, if any.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    fn resolve_profile_idx(&self, path: &str) -> Option<usize> {
        let Self { inner } = self;
        let normalized: &str = if path.len() > 1 {
            path.trim_end_matches('/')
        } else {
            path
        };
        if inner.has_exact {
            let nb: &[u8] = normalized.as_bytes();
            let nlen: usize = nb.len();
            if nlen >= inner.min_exact_len
                && nlen <= inner.max_exact_len
                && (nlen < 2 || mask256_has(&inner.exact_first_mask, nb[1]))
            {
                if !inner.exact_small.is_empty() {
                    for (k, idx) in inner.exact_small.iter() {
                        let kb: &[u8] = k.as_bytes();
                        if kb.len() == nlen && kb == nb {
                            return Some(*idx);
                        }
                    }
                } else if let Some(&idx) = inner.exact_map.get(normalized) {
                    return Some(idx);
                }
            }
        }
        if inner.has_prefixes
            && let Some(idx) = lookup_prefix_trie(&inner.prefix_nodes, normalized)
        {
            return Some(idx);
        }
        inner.default_profile_idx
    }

    /// Evaluates proactive content negotiation for `ctx`, returning frozen `Arc<[u8]>` wire bytes on `406`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `Result<Status, Option<Arc<[u8]>>>` - Pipeline continuation or frozen `406` rejection payload.
    pub(crate) fn evaluate_context_shared(
        &self,
        ctx: &mut Context,
    ) -> Result<Status, Option<Arc<[u8]>>> {
        let Self { inner } = self;
        let stripe: &NegotiationTelemetryStripe = &inner.telemetry[current_stripe_idx()];
        stripe.requests_total.fetch_add(1, Ordering::Relaxed);
        let request: &Request = ctx.get_request();
        let Some(profile_idx) = self.resolve_profile_idx(request.get_path()) else {
            stripe.bypassed_total.fetch_add(1, Ordering::Relaxed);
            return Ok(Status::Continue);
        };
        let profile: &CompiledProfile = &inner.profiles[profile_idx];
        let method_bit: u16 = method_to_bit(request.get_method());
        if (profile.allowed_methods & method_bit) == 0 {
            stripe.bypassed_total.fetch_add(1, Ordering::Relaxed);
            return Ok(Status::Continue);
        }
        let scanned: ScannedNegHeaders<'_> = scan_neg_headers(request, profile.vary_mask);
        let mut media_match: Option<(usize, u16)> = None;
        let mut lang_match: Option<(usize, u16)> = None;
        let mut enc_match: Option<(usize, u16)> = None;
        let mut cs_match: Option<(usize, u16)> = None;
        let mut any_invalid: bool = false;
        let mut any_failed: bool = false;
        let mut all_default_top: bool = true;
        if !profile.media_types.is_empty() {
            match negotiate_media(
                scanned.accept,
                &profile.media_types,
                inner.max_header_tokens,
                inner.max_header_bytes,
            ) {
                Ok(Some((idx, q))) => {
                    media_match = Some((idx, q));
                    all_default_top &= idx == 0 && q == MAX_QUALITY_VALUE;
                }
                Ok(None) => {
                    any_failed = true;
                }
                Err(()) => {
                    any_invalid = true;
                    any_failed = true;
                }
            }
        }
        if !profile.languages.is_empty() {
            match negotiate_language(
                scanned.accept_language,
                &profile.languages,
                inner.max_header_tokens,
                inner.max_header_bytes,
            ) {
                Ok(Some((idx, q))) => {
                    lang_match = Some((idx, q));
                    all_default_top &= idx == 0 && q == MAX_QUALITY_VALUE;
                }
                Ok(None) => {
                    any_failed = true;
                }
                Err(()) => {
                    any_invalid = true;
                    any_failed = true;
                }
            }
        }
        if !profile.encodings.is_empty() {
            match negotiate_token_with_identity(
                scanned.accept_encoding,
                &profile.encodings,
                inner.max_header_tokens,
                inner.max_header_bytes,
                true,
                profile.identity_offer_idx,
            ) {
                Ok(Some((idx, q))) => {
                    enc_match = Some((idx, q));
                    all_default_top &= idx == 0 && q == MAX_QUALITY_VALUE;
                }
                Ok(None) => {
                    any_failed = true;
                }
                Err(()) => {
                    any_invalid = true;
                    any_failed = true;
                }
            }
        }
        if !profile.charsets.is_empty() {
            match negotiate_token_with_identity(
                scanned.accept_charset,
                &profile.charsets,
                inner.max_header_tokens,
                inner.max_header_bytes,
                false,
                None,
            ) {
                Ok(Some((idx, q))) => {
                    cs_match = Some((idx, q));
                    all_default_top &= idx == 0 && q == MAX_QUALITY_VALUE;
                }
                Ok(None) => {
                    any_failed = true;
                }
                Err(()) => {
                    any_invalid = true;
                    any_failed = true;
                }
            }
        }
        if any_invalid {
            stripe.invalid_header_total.fetch_add(1, Ordering::Relaxed);
        }
        if !any_failed {
            stripe.matched_total.fetch_add(1, Ordering::Relaxed);
            if all_default_top {
                set_attr_reusing_slot_ref(
                    ctx,
                    NEGOTIATION_ATTR_MAP_KEY,
                    &profile.default_matched_arc,
                );
                return Ok(Status::Continue);
            }
            if let Some(arcs) = profile.single_dim_arcs.as_deref() {
                let single_hit: Option<usize> = media_match
                    .or(lang_match)
                    .or(enc_match)
                    .or(cs_match)
                    .filter(|(_, q): &(usize, u16)| *q == MAX_QUALITY_VALUE)
                    .map(|(idx, _): (usize, u16)| idx);
                if let Some(idx) = single_hit {
                    set_attr_reusing_slot_ref(ctx, NEGOTIATION_ATTR_MAP_KEY, &arcs[idx]);
                    return Ok(Status::Continue);
                }
            }
            if let Some(arcs) = profile.dual_media_enc_arcs.as_deref()
                && let (Some((m_idx, MAX_QUALITY_VALUE)), Some((e_idx, MAX_QUALITY_VALUE))) =
                    (media_match, enc_match)
            {
                let slot_idx: usize = m_idx * profile.encodings.len() + e_idx;
                set_attr_reusing_slot_ref(ctx, NEGOTIATION_ATTR_MAP_KEY, &arcs[slot_idx]);
                return Ok(Status::Continue);
            }
            let draft: NegotiationDraft<'_> = NegotiationDraft {
                media_type: media_match
                    .map(|(idx, _): (usize, u16)| profile.media_types[idx].canonical.as_str()),
                media_quality: media_match.map_or(0, |(_, q): (usize, u16)| q),
                language: lang_match
                    .map(|(idx, _): (usize, u16)| profile.languages[idx].canonical.as_str()),
                language_quality: lang_match.map_or(0, |(_, q): (usize, u16)| q),
                encoding: enc_match
                    .map(|(idx, _): (usize, u16)| profile.encodings[idx].canonical.as_str()),
                encoding_quality: enc_match.map_or(0, |(_, q): (usize, u16)| q),
                charset: cs_match
                    .map(|(idx, _): (usize, u16)| profile.charsets[idx].canonical.as_str()),
                charset_quality: cs_match.map_or(0, |(_, q): (usize, u16)| q),
                used_fallback: false,
            };
            store_negotiation_result_reusing_slot(ctx, &draft, profile);
            return Ok(Status::Continue);
        }
        match inner.mode {
            NegotiationMode::FallbackDefault => {
                let result: NegotiationResult = NegotiationResult {
                    media_type: if profile.media_types.is_empty() {
                        None
                    } else {
                        Some(
                            profile.media_types[media_match.map_or(0, |(i, _): (usize, u16)| i)]
                                .canonical
                                .clone(),
                        )
                    },
                    media_quality: if profile.media_types.is_empty() {
                        0
                    } else {
                        media_match.map_or(MAX_QUALITY_VALUE, |(_, q): (usize, u16)| q)
                    },
                    language: if profile.languages.is_empty() {
                        None
                    } else {
                        Some(
                            profile.languages[lang_match.map_or(0, |(i, _): (usize, u16)| i)]
                                .canonical
                                .clone(),
                        )
                    },
                    language_quality: if profile.languages.is_empty() {
                        0
                    } else {
                        lang_match.map_or(MAX_QUALITY_VALUE, |(_, q): (usize, u16)| q)
                    },
                    encoding: if profile.encodings.is_empty() {
                        None
                    } else {
                        Some(
                            profile.encodings[enc_match.map_or(0, |(i, _): (usize, u16)| i)]
                                .canonical
                                .clone(),
                        )
                    },
                    encoding_quality: if profile.encodings.is_empty() {
                        0
                    } else {
                        enc_match.map_or(MAX_QUALITY_VALUE, |(_, q): (usize, u16)| q)
                    },
                    charset: if profile.charsets.is_empty() {
                        None
                    } else {
                        Some(
                            profile.charsets[cs_match.map_or(0, |(i, _): (usize, u16)| i)]
                                .canonical
                                .clone(),
                        )
                    },
                    charset_quality: if profile.charsets.is_empty() {
                        0
                    } else {
                        cs_match.map_or(MAX_QUALITY_VALUE, |(_, q): (usize, u16)| q)
                    },
                    vary_mask: profile.vary_mask,
                    used_fallback: true,
                    vary_header: profile.vary_header.clone(),
                    set_content_type: profile.set_content_type,
                    set_content_language: profile.set_content_language,
                };
                stripe.fallback_total.fetch_add(1, Ordering::Relaxed);
                set_attr_reusing_slot(ctx, NEGOTIATION_ATTR_MAP_KEY, Arc::new(result));
                Ok(Status::Continue)
            }
            NegotiationMode::Monitor => {
                let result: NegotiationResult = NegotiationResult {
                    media_type: media_match
                        .map(|(idx, _): (usize, u16)| profile.media_types[idx].canonical.clone()),
                    media_quality: media_match.map_or(0, |(_, q): (usize, u16)| q),
                    language: lang_match
                        .map(|(idx, _): (usize, u16)| profile.languages[idx].canonical.clone()),
                    language_quality: lang_match.map_or(0, |(_, q): (usize, u16)| q),
                    encoding: enc_match
                        .map(|(idx, _): (usize, u16)| profile.encodings[idx].canonical.clone()),
                    encoding_quality: enc_match.map_or(0, |(_, q): (usize, u16)| q),
                    charset: cs_match
                        .map(|(idx, _): (usize, u16)| profile.charsets[idx].canonical.clone()),
                    charset_quality: cs_match.map_or(0, |(_, q): (usize, u16)| q),
                    vary_mask: profile.vary_mask,
                    used_fallback: false,
                    vary_header: profile.vary_header.clone(),
                    set_content_type: profile.set_content_type,
                    set_content_language: profile.set_content_language,
                };
                stripe.rejected_406_total.fetch_add(1, Ordering::Relaxed);
                set_attr_reusing_slot(ctx, NEGOTIATION_ATTR_MAP_KEY, Arc::new(result));
                Ok(Status::Continue)
            }
            NegotiationMode::Enforce => {
                stripe.rejected_406_total.fetch_add(1, Ordering::Relaxed);
                let is_head: bool = request.get_method().is_head();
                let is_http1: bool = matches!(
                    request.get_version(),
                    HttpVersion::Http1_1 | HttpVersion::Http1_0
                );
                if is_http1 {
                    let wire: Arc<[u8]> = if is_head {
                        Arc::clone(&profile.wire_406_head)
                    } else {
                        Arc::clone(&profile.wire_406_full)
                    };
                    return Err(Some(wire));
                }
                let response: &mut Response = ctx.get_mut_response();
                response.set_status_code(HttpStatus::NotAcceptable.code());
                response.set_header(CONTENT_TYPE, inner.reject_content_type.clone());
                if let Some(vary_val) = profile.vary_header.as_deref() {
                    merge_response_vary(response, profile.vary_mask, vary_val);
                }
                if !is_head {
                    response.set_body(inner.reject_body.clone());
                }
                Err(None)
            }
        }
    }

    /// Evaluates proactive content negotiation for `ctx`, storing [`NegotiationResult`] on match.
    ///
    /// Returns `Ok(Status::Continue)` when allowed or `Err(Option<Vec<u8>>)` on `406 Not Acceptable`,
    /// carrying frozen HTTP/1.1 wire bytes when the connection speaks HTTP/1.x or `None` when
    /// the structured `Response` was populated for HTTP/2 or HTTP/3.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `Result<Status, Option<Vec<u8>>>` - Pipeline continuation or `406` rejection payload.
    pub fn evaluate_context(&self, ctx: &mut Context) -> Result<Status, Option<Vec<u8>>> {
        self.evaluate_context_shared(ctx)
            .map_err(|opt: Option<Arc<[u8]>>| opt.map(|w: Arc<[u8]>| w.to_vec()))
    }

    /// Merges negotiated `Vary` and optional representation headers onto the outgoing [`Response`].
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request/response context.
    pub fn apply_response_headers(&self, ctx: &mut Context) {
        let mut stack_buf: [MaybeUninit<u8>; 256] = [const { MaybeUninit::uninit() }; 256];
        let mut stack_len: usize = 0;
        let mut vary_span: Option<(usize, usize)> = None;
        let mut media_span: Option<(usize, usize)> = None;
        let mut lang_span: Option<(usize, usize)> = None;
        let vary_mask: u8;
        let mut fallback_vals: Option<(Option<String>, Option<String>, Option<String>)> = None;
        {
            let Some(attr_ref) = find_attr_ref(ctx.get_attributes(), NEGOTIATION_ATTR_MAP_KEY)
            else {
                return;
            };
            let Some(result) = attr_ref.downcast_ref::<NegotiationResult>() else {
                return;
            };
            vary_mask = result.get_vary_mask();
            let v_opt: Option<&str> = result.vary_header.as_deref();
            let m_opt: Option<&str> = if result.set_content_type {
                result.media_type.as_deref()
            } else {
                None
            };
            let l_opt: Option<&str> = if result.set_content_language {
                result.language.as_deref()
            } else {
                None
            };
            let total_needed: usize =
                v_opt.map_or(0, str::len) + m_opt.map_or(0, str::len) + l_opt.map_or(0, str::len);
            if total_needed <= 256 {
                let dst: *mut u8 = stack_buf.as_mut_ptr().cast::<u8>();
                if let Some(v) = v_opt {
                    let vb: &[u8] = v.as_bytes();
                    // SAFETY: `total_needed <= 256`, non-overlapping valid UTF-8.
                    unsafe {
                        copy_nonoverlapping(vb.as_ptr(), dst.add(stack_len), vb.len());
                    }
                    vary_span = Some((stack_len, vb.len()));
                    stack_len += vb.len();
                }
                if let Some(m) = m_opt {
                    let mb: &[u8] = m.as_bytes();
                    // SAFETY: `total_needed <= 256`, non-overlapping valid UTF-8.
                    unsafe {
                        copy_nonoverlapping(mb.as_ptr(), dst.add(stack_len), mb.len());
                    }
                    media_span = Some((stack_len, mb.len()));
                    stack_len += mb.len();
                }
                if let Some(l) = l_opt {
                    let lb: &[u8] = l.as_bytes();
                    // SAFETY: `total_needed <= 256`, non-overlapping valid UTF-8.
                    unsafe {
                        copy_nonoverlapping(lb.as_ptr(), dst.add(stack_len), lb.len());
                    }
                    lang_span = Some((stack_len, lb.len()));
                    stack_len += lb.len();
                }
            } else {
                fallback_vals = Some((
                    v_opt.map(str::to_owned),
                    m_opt.map(str::to_owned),
                    l_opt.map(str::to_owned),
                ));
            }
        }
        // SAFETY: `0..stack_len` contains exclusively valid UTF-8 slices copied above.
        let arena: &[u8] = unsafe { from_raw_parts(stack_buf.as_ptr().cast::<u8>(), stack_len) };
        let (vary_opt, media_opt, lang_opt): (Option<&str>, Option<&str>, Option<&str>) =
            if let Some((ref v, ref m, ref l)) = fallback_vals {
                (v.as_deref(), m.as_deref(), l.as_deref())
            } else {
                let vary_s: Option<&str> = vary_span.map(|(s, l): (usize, usize)| {
                    // SAFETY: Every span was copied from a valid `&str`.
                    unsafe { from_utf8_unchecked(&arena[s..s + l]) }
                });
                let media_s: Option<&str> = media_span.map(|(s, l): (usize, usize)| {
                    // SAFETY: Every span was copied from a valid `&str`.
                    unsafe { from_utf8_unchecked(&arena[s..s + l]) }
                });
                let lang_s: Option<&str> = lang_span.map(|(s, l): (usize, usize)| {
                    // SAFETY: Every span was copied from a valid `&str`.
                    unsafe { from_utf8_unchecked(&arena[s..s + l]) }
                });
                (vary_s, media_s, lang_s)
            };
        let Self { inner } = self;
        let response: &mut Response = ctx.get_mut_response();
        if response.get_headers().is_empty() {
            let mut batch: [(&str, &str); 3] = [("", ""); 3];
            let mut batch_len: usize = 0;
            if let Some(vary_val) = vary_opt {
                batch[batch_len] = (VARY, vary_val);
                batch_len += 1;
            }
            if let Some(media) = media_opt {
                batch[batch_len] = (CONTENT_TYPE, media);
                batch_len += 1;
            }
            if let Some(lang) = lang_opt {
                batch[batch_len] = (CONTENT_LANGUAGE, lang);
                batch_len += 1;
            }
            if batch_len > 0 {
                let headers: &mut ResponseHeaders = response.get_mut_headers();
                headers.reserve(batch_len);
                for &(name, val) in &batch[..batch_len] {
                    let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
                    dq.push_back(val.to_owned());
                    let _: Option<VecDeque<String>> = headers.insert(name.to_owned(), dq);
                }
                let stripe: &NegotiationTelemetryStripe = &inner.telemetry[current_stripe_idx()];
                stripe.vary_injected_total.fetch_add(1, Ordering::Relaxed);
            }
            return;
        }
        let headers: &mut ResponseHeaders = response.get_mut_headers();
        if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
            let mut found_mask: u8 = 0;
            let mut modified: bool = false;
            for (k, vals) in headers.iter_mut() {
                let klen: usize = k.len();
                let ks: &str = k.as_str();
                if klen == 4 && ks == VARY {
                    found_mask |= 1;
                    if let Some(vary_val) = vary_opt {
                        merge_vary_deque_in_place(vals, vary_mask, vary_val);
                        modified = true;
                    }
                } else if klen == 12 && ks == CONTENT_TYPE {
                    found_mask |= 2;
                } else if klen == 16 && ks == CONTENT_LANGUAGE {
                    found_mask |= 4;
                }
            }
            let mut missing: [(&str, &str); 3] = [("", ""); 3];
            let mut missing_len: usize = 0;
            if (found_mask & 1) == 0
                && let Some(vary_val) = vary_opt
            {
                missing[missing_len] = (VARY, vary_val);
                missing_len += 1;
            }
            if (found_mask & 2) == 0
                && let Some(media) = media_opt
            {
                missing[missing_len] = (CONTENT_TYPE, media);
                missing_len += 1;
            }
            if (found_mask & 4) == 0
                && let Some(lang) = lang_opt
            {
                missing[missing_len] = (CONTENT_LANGUAGE, lang);
                missing_len += 1;
            }
            if missing_len > 0 {
                headers.reserve(missing_len);
                for &(name, val) in &missing[..missing_len] {
                    let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
                    dq.push_back(val.to_owned());
                    let _: Option<VecDeque<String>> = headers.insert(name.to_owned(), dq);
                }
                modified = true;
            }
            if modified {
                let stripe: &NegotiationTelemetryStripe = &inner.telemetry[current_stripe_idx()];
                stripe.vary_injected_total.fetch_add(1, Ordering::Relaxed);
            }
            return;
        }
        let mut modified: bool = false;
        if let Some(vary_val) = vary_opt {
            merge_response_vary(response, vary_mask, vary_val);
            modified = true;
        }
        if let Some(media) = media_opt
            && response.get_headers().get(CONTENT_TYPE).is_none()
        {
            response.set_header(CONTENT_TYPE, media);
            modified = true;
        }
        if let Some(lang) = lang_opt
            && response.get_headers().get(CONTENT_LANGUAGE).is_none()
        {
            response.set_header(CONTENT_LANGUAGE, lang);
            modified = true;
        }
        if modified {
            let stripe: &NegotiationTelemetryStripe = &inner.telemetry[current_stripe_idx()];
            stripe.vary_injected_total.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Aggregates all 32 atomic telemetry stripes into a [`ContentNegotiationMetricsSnapshot`].
    ///
    /// # Returns
    ///
    /// - `ContentNegotiationMetricsSnapshot` - Aggregated telemetry counts.
    pub fn metrics(&self) -> ContentNegotiationMetricsSnapshot {
        let Self { inner } = self;
        let mut snap: ContentNegotiationMetricsSnapshot =
            ContentNegotiationMetricsSnapshot::default();
        for stripe in inner.telemetry.iter() {
            snap.requests_total += stripe.requests_total.load(Ordering::Relaxed);
            snap.matched_total += stripe.matched_total.load(Ordering::Relaxed);
            snap.fallback_total += stripe.fallback_total.load(Ordering::Relaxed);
            snap.rejected_406_total += stripe.rejected_406_total.load(Ordering::Relaxed);
            snap.bypassed_total += stripe.bypassed_total.load(Ordering::Relaxed);
            snap.invalid_header_total += stripe.invalid_header_total.load(Ordering::Relaxed);
            snap.vary_injected_total += stripe.vary_injected_total.load(Ordering::Relaxed);
        }
        snap
    }

    /// Resets every atomic telemetry stripe to zero.
    pub fn reset_metrics(&self) {
        let Self { inner } = self;
        for stripe in inner.telemetry.iter() {
            stripe.requests_total.store(0, Ordering::Relaxed);
            stripe.matched_total.store(0, Ordering::Relaxed);
            stripe.fallback_total.store(0, Ordering::Relaxed);
            stripe.rejected_406_total.store(0, Ordering::Relaxed);
            stripe.bypassed_total.store(0, Ordering::Relaxed);
            stripe.invalid_header_total.store(0, Ordering::Relaxed);
            stripe.vary_injected_total.store(0, Ordering::Relaxed);
        }
    }
}

/// Inherent implementation of [`ContentNegotiationPlugin`].
impl ContentNegotiationPlugin {
    /// Compiles and installs the global [`ContentNegotiationEngine`] once before server startup.
    ///
    /// # Arguments
    ///
    /// - `ContentNegotiationConfig` - Negotiation configuration to compile and install.
    ///
    /// # Returns
    ///
    /// - `Result<(), NegotiationError>` - `Ok(())` on first valid install, or an error.
    pub fn init(config: ContentNegotiationConfig) -> Result<(), NegotiationError> {
        let engine: ContentNegotiationEngine = ContentNegotiationEngine::compile(config)?;
        CONTENT_NEGOTIATION_ENGINE
            .set(engine)
            .map_err(|_: ContentNegotiationEngine| NegotiationError::AlreadyInitialized)
    }

    /// Reports whether the global content negotiation engine has been initialized.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` after a successful [`Self::init`] call.
    pub fn is_initialized() -> bool {
        CONTENT_NEGOTIATION_ENGINE.get().is_some()
    }

    /// Returns a cloned handle to the global [`ContentNegotiationEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<ContentNegotiationEngine>` - Installed engine handle, or `None`.
    pub fn engine() -> Option<ContentNegotiationEngine> {
        CONTENT_NEGOTIATION_ENGINE.get().cloned()
    }

    /// Reads the negotiated [`NegotiationResult`] attached to `ctx` by the request middleware.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active request context inside a downstream handler.
    ///
    /// # Returns
    ///
    /// - `Option<NegotiationResult>` - Negotiated representation metadata, if present.
    pub fn get_result(ctx: &Context) -> Option<NegotiationResult> {
        find_attr_ref(ctx.get_attributes(), NEGOTIATION_ATTR_MAP_KEY)
            .and_then(|a: &ArcAnySendSync| a.downcast_ref::<NegotiationResult>())
            .cloned()
    }

    /// Returns aggregated global telemetry, or zeroed defaults when uninitialized.
    ///
    /// # Returns
    ///
    /// - `ContentNegotiationMetricsSnapshot` - Aggregated global metrics.
    pub fn metrics() -> ContentNegotiationMetricsSnapshot {
        CONTENT_NEGOTIATION_ENGINE.get().map_or_else(
            ContentNegotiationMetricsSnapshot::default,
            ContentNegotiationEngine::metrics,
        )
    }

    /// Resets global telemetry counters when initialized.
    pub fn reset_metrics() {
        if let Some(engine) = CONTENT_NEGOTIATION_ENGINE.get() {
            engine.reset_metrics();
        }
    }
}

/// Implements [`ServerHook`] for [`ContentNegotiationRequestHook`].
impl ServerHook for ContentNegotiationRequestHook {
    /// Evaluates content negotiation synchronously when no async HTTP/1.x `406` wire write is needed.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Synchronous continuation/rejection, or `None` to flush HTTP/1.x `406` asynchronously.
    fn try_handle_sync(_stream: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = CONTENT_NEGOTIATION_ENGINE.get() else {
            return Some(Status::Continue);
        };
        match engine.evaluate_context_shared(ctx) {
            Ok(status) => Some(status),
            Err(None) => Some(Status::Reject),
            Err(Some(wire)) => {
                set_attr_reusing_slot(ctx, PENDING_406_ATTR_MAP_KEY, Arc::new(wire));
                None
            }
        }
    }

    /// Constructs the request hook, consuming any pending HTTP/1.x `406` wire bytes staged by `try_handle_sync`.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed request hook.
    async fn new(_stream: &mut Stream, ctx: &mut Context) -> Self {
        if let Some(wire) = ctx
            .get_mut_attributes()
            .remove(PENDING_406_ATTR_MAP_KEY)
            .and_then(|any: ArcAnySendSync| any.downcast_ref::<Arc<[u8]>>().cloned())
        {
            return Self {
                reject_wire: Some(wire),
            };
        }
        let Some(engine) = CONTENT_NEGOTIATION_ENGINE.get() else {
            return Self { reject_wire: None };
        };
        match engine.evaluate_context_shared(ctx) {
            Err(Some(wire)) => Self {
                reject_wire: Some(wire),
            },
            _ => Self { reject_wire: None },
        }
    }

    /// Writes a prebuilt HTTP/1.x `406 Not Acceptable` response and rejects the pipeline when needed.
    ///
    /// # Arguments
    ///
    /// - `Self` - Constructed request hook.
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Reject` when `406` was emitted, otherwise `Status::Continue`.
    async fn handle(self, stream: &mut Stream, _ctx: &mut Context) -> Status {
        let Self { reject_wire } = self;
        let Some(wire) = reject_wire else {
            return Status::Continue;
        };
        let _: Result<(), ResponseError> = stream.try_send(&*wire).await;
        let _: Result<(), ResponseError> = stream.try_flush().await;
        Status::Reject
    }
}

/// Implements [`ServerHook`] for [`ContentNegotiationResponseHook`].
impl ServerHook for ContentNegotiationResponseHook {
    /// Merges negotiated `Vary` and optional representation headers synchronously with zero future overhead.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    fn try_handle_sync(_stream: &mut Stream, ctx: &mut Context) -> Option<Status> {
        if let Some(engine) = CONTENT_NEGOTIATION_ENGINE.get() {
            engine.apply_response_headers(ctx);
        }
        Some(Status::Continue)
    }

    /// Constructs the response hook.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed response hook.
    async fn new(_stream: &mut Stream, _ctx: &mut Context) -> Self {
        Self
    }

    /// Applies negotiated response headers on the async fallback path.
    ///
    /// # Arguments
    ///
    /// - `Self` - Constructed response hook.
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always `Status::Continue`.
    async fn handle(self, _stream: &mut Stream, ctx: &mut Context) -> Status {
        if let Some(engine) = CONTENT_NEGOTIATION_ENGINE.get() {
            engine.apply_response_headers(ctx);
        }
        Status::Continue
    }
}
