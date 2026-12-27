use super::*;

/// Implements [`Display`] for [`EarlyHintsError`].
impl Display for EarlyHintsError {
    /// Formats a human-readable description of the Early Hints error.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Destination formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting result.
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        let message: &str = match self {
            Self::InvalidPath => ERR_INVALID_PATH,
            Self::EmptyLinks => ERR_EMPTY_LINKS,
            Self::TooManyLinks => ERR_TOO_MANY_LINKS,
            Self::InvalidUri => ERR_INVALID_URI,
            Self::InvalidParameter => ERR_INVALID_PARAM,
            Self::DuplicateRoute => ERR_DUPLICATE_ROUTE,
            Self::ZeroMaxLinks => ERR_ZERO_MAX_LINKS,
            Self::AlreadyInitialized => ERR_ALREADY_INITIALIZED,
        };
        formatter.write_str(message)
    }
}

/// Implements [`Error`] for [`EarlyHintsError`].
impl Error for EarlyHintsError {}

/// Inherent implementation of [`EarlyHintsRel`].
impl EarlyHintsRel {
    /// Returns the RFC 8288 relation token string for this variant.
    ///
    /// # Returns
    ///
    /// - `&'static str` - Canonical lowercase relation token.
    #[inline(always)]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Preload => REL_PRELOAD,
            Self::Preconnect => REL_PRECONNECT,
            Self::ModulePreload => REL_MODULEPRELOAD,
            Self::DnsPrefetch => REL_DNS_PREFETCH,
        }
    }
}

/// Inherent implementation of [`EarlyHintsAs`].
impl EarlyHintsAs {
    /// Returns the RFC 8288 `as=` fetch destination token for this variant.
    ///
    /// # Returns
    ///
    /// - `&'static str` - Canonical lowercase destination token.
    #[inline(always)]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Style => AS_STYLE,
            Self::Script => AS_SCRIPT,
            Self::Font => AS_FONT,
            Self::Image => AS_IMAGE,
            Self::Fetch => AS_FETCH,
            Self::Document => AS_DOCUMENT,
            Self::Audio => AS_AUDIO,
            Self::Video => AS_VIDEO,
            Self::Track => AS_TRACK,
            Self::Worker => AS_WORKER,
        }
    }
}

/// Inherent implementation of [`EarlyHintsCrossOrigin`].
impl EarlyHintsCrossOrigin {
    /// Returns the serialized RFC 8288 `crossorigin` attribute fragment.
    ///
    /// # Returns
    ///
    /// - `&'static str` - Serialized `; crossorigin...` fragment.
    #[inline(always)]
    pub const fn as_attr(self) -> &'static str {
        match self {
            Self::Anonymous => ATTR_CROSSORIGIN_ANONYMOUS,
            Self::UseCredentials => ATTR_CROSSORIGIN_CREDENTIALS,
        }
    }
}

/// Inherent implementation of [`EarlyHintsFetchPriority`].
impl EarlyHintsFetchPriority {
    /// Returns the serialized RFC 8288 `fetchpriority` attribute fragment.
    ///
    /// # Returns
    ///
    /// - `&'static str` - Serialized `; fetchpriority=...` fragment.
    #[inline(always)]
    pub const fn as_attr(self) -> &'static str {
        match self {
            Self::High => ATTR_PRIORITY_HIGH,
            Self::Low => ATTR_PRIORITY_LOW,
            Self::Auto => ATTR_PRIORITY_AUTO,
        }
    }
}

/// Inherent builder implementation of [`EarlyHintLink`].
impl EarlyHintLink {
    /// Creates a new `rel=preload` link hint with a required fetch destination.
    ///
    /// # Arguments
    ///
    /// - `U` - Target URI string.
    /// - `EarlyHintsAs` - Fetch destination (`as=...`).
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed preload link hint.
    #[inline]
    pub fn preload<U>(uri: U, as_type: EarlyHintsAs) -> Self
    where
        U: Into<String>,
    {
        Self {
            uri: uri.into(),
            rel: EarlyHintsRel::Preload,
            as_type: Some(as_type),
            crossorigin: None,
            fetchpriority: None,
            nopush: false,
            media_type: None,
            imagesrcset: None,
            imagesizes: None,
        }
    }

    /// Creates a new `rel=preconnect` link hint for an upstream origin.
    ///
    /// # Arguments
    ///
    /// - `U` - Origin URI string.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed preconnect link hint.
    #[inline]
    pub fn preconnect<U>(uri: U) -> Self
    where
        U: Into<String>,
    {
        Self {
            uri: uri.into(),
            rel: EarlyHintsRel::Preconnect,
            as_type: None,
            crossorigin: None,
            fetchpriority: None,
            nopush: false,
            media_type: None,
            imagesrcset: None,
            imagesizes: None,
        }
    }

    /// Creates a new `rel=modulepreload` link hint for an ES module graph.
    ///
    /// # Arguments
    ///
    /// - `U` - Module script URI string.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed modulepreload link hint.
    #[inline]
    pub fn modulepreload<U>(uri: U) -> Self
    where
        U: Into<String>,
    {
        Self {
            uri: uri.into(),
            rel: EarlyHintsRel::ModulePreload,
            as_type: None,
            crossorigin: None,
            fetchpriority: None,
            nopush: false,
            media_type: None,
            imagesrcset: None,
            imagesizes: None,
        }
    }

    /// Creates a new `rel=dns-prefetch` link hint for an external origin.
    ///
    /// # Arguments
    ///
    /// - `U` - Origin URI string.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed dns-prefetch link hint.
    #[inline]
    pub fn dns_prefetch<U>(uri: U) -> Self
    where
        U: Into<String>,
    {
        Self {
            uri: uri.into(),
            rel: EarlyHintsRel::DnsPrefetch,
            as_type: None,
            crossorigin: None,
            fetchpriority: None,
            nopush: false,
            media_type: None,
            imagesrcset: None,
            imagesizes: None,
        }
    }

    /// Sets the `crossorigin` mode on this link hint.
    ///
    /// # Arguments
    ///
    /// - `EarlyHintsCrossOrigin` - CORS credentials mode.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated link hint.
    #[inline]
    pub fn with_crossorigin(mut self, crossorigin: EarlyHintsCrossOrigin) -> Self {
        self.set_crossorigin(Some(crossorigin));
        self
    }

    /// Sets the `fetchpriority` attribute on this link hint.
    ///
    /// # Arguments
    ///
    /// - `EarlyHintsFetchPriority` - Fetch priority level.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated link hint.
    #[inline]
    pub fn with_fetchpriority(mut self, priority: EarlyHintsFetchPriority) -> Self {
        self.set_fetchpriority(Some(priority));
        self
    }

    /// Enables or disables the `nopush` directive on this link hint.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether to append `; nopush`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated link hint.
    #[inline]
    pub fn with_nopush(mut self, nopush: bool) -> Self {
        self.set_nopush(nopush);
        self
    }

    /// Sets the MIME `type="..."` parameter on this link hint.
    ///
    /// # Arguments
    ///
    /// - `M` - MIME media type string (for example `"font/woff2"`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated link hint.
    #[inline]
    pub fn with_media_type<M>(mut self, media_type: M) -> Self
    where
        M: Into<String>,
    {
        self.set_media_type(Some(media_type.into()));
        self
    }

    /// Sets the responsive `imagesrcset="..."` parameter on this link hint.
    ///
    /// # Arguments
    ///
    /// - `S` - Responsive image candidate list.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated link hint.
    #[inline]
    pub fn with_imagesrcset<S>(mut self, srcset: S) -> Self
    where
        S: Into<String>,
    {
        self.set_imagesrcset(Some(srcset.into()));
        self
    }

    /// Sets the responsive `imagesizes="..."` parameter on this link hint.
    ///
    /// # Arguments
    ///
    /// - `S` - Responsive image sizes descriptor.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated link hint.
    #[inline]
    pub fn with_imagesizes<S>(mut self, sizes: S) -> Self
    where
        S: Into<String>,
    {
        self.set_imagesizes(Some(sizes.into()));
        self
    }
}

/// Inherent builder implementation of [`EarlyHintsRule`].
impl EarlyHintsRule {
    /// Creates an empty hint rule bound to `path`.
    ///
    /// # Arguments
    ///
    /// - `P` - Route path or segment-bounded prefix starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed rule ready for [`Self::with_link`].
    #[inline]
    pub fn for_path<P>(path: P) -> Self
    where
        P: Into<String>,
    {
        Self {
            path: path.into(),
            links: Vec::new(),
        }
    }

    /// Appends one [`EarlyHintLink`] to this route rule.
    ///
    /// # Arguments
    ///
    /// - `EarlyHintLink` - Structured link hint to emit when this rule matches.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated rule.
    #[inline]
    pub fn with_link(mut self, link: EarlyHintLink) -> Self {
        self.get_mut_links().push(link);
        self
    }
}

/// Default configuration for [`EarlyHintsConfig`].
impl Default for EarlyHintsConfig {
    /// Builds the default Early Hints configuration (`Enabled`, HTML-accepting `GET`/`HEAD` documents, skipping XHR and bots).
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self {
            mode: EarlyHintsMode::Enabled,
            exact_rules: Vec::new(),
            prefix_rules: Vec::new(),
            allow_head: true,
            require_html_accept: true,
            allow_wildcard_accept: false,
            require_document_dest: true,
            skip_xhr: true,
            skip_bots: true,
            custom_bot_tokens: Vec::new(),
            inject_response_link: false,
            max_links_per_rule: DEFAULT_MAX_LINKS_PER_RULE,
        }
    }
}

/// Inherent builder implementation of [`EarlyHintsConfig`].
impl EarlyHintsConfig {
    /// Sets the operating mode (`Enabled` or `Monitor`).
    ///
    /// # Arguments
    ///
    /// - `EarlyHintsMode` - Desired operating mode.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[inline]
    pub fn with_mode(mut self, mode: EarlyHintsMode) -> Self {
        self.set_mode(mode);
        self
    }

    /// Registers an exact-match route hint rule.
    ///
    /// # Arguments
    ///
    /// - `EarlyHintsRule` - Exact route rule.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[inline]
    pub fn with_exact_rule(mut self, rule: EarlyHintsRule) -> Self {
        self.get_mut_exact_rules().push(rule);
        self
    }

    /// Registers a segment-bounded prefix route hint rule.
    ///
    /// # Arguments
    ///
    /// - `EarlyHintsRule` - Prefix route rule.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[inline]
    pub fn with_prefix_rule(mut self, rule: EarlyHintsRule) -> Self {
        self.get_mut_prefix_rules().push(rule);
        self
    }

    /// Configures whether `HEAD` requests are eligible for Early Hints.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether `HEAD` is permitted alongside `GET`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[inline]
    pub fn with_allow_head(mut self, allow: bool) -> Self {
        self.set_allow_head(allow);
        self
    }

    /// Configures whether `Accept` must advertise `text/html`.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether HTML `Accept` gating is enabled.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[inline]
    pub fn with_require_html_accept(mut self, require: bool) -> Self {
        self.set_require_html_accept(require);
        self
    }

    /// Configures whether `*/*` satisfies `require_html_accept`.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether wildcard `Accept: */*` is accepted.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[inline]
    pub fn with_allow_wildcard_accept(mut self, allow: bool) -> Self {
        self.set_allow_wildcard_accept(allow);
        self
    }

    /// Configures whether non-`document` `Sec-Fetch-Dest` requests are skipped.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether `Sec-Fetch-Dest` gating is enabled.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[inline]
    pub fn with_require_document_dest(mut self, require: bool) -> Self {
        self.set_require_document_dest(require);
        self
    }

    /// Configures whether `X-Requested-With: XMLHttpRequest` requests are skipped.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether XHR skipping is enabled.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[inline]
    pub fn with_skip_xhr(mut self, skip: bool) -> Self {
        self.set_skip_xhr(skip);
        self
    }

    /// Configures whether automated bot User-Agents are skipped.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether bot filtering is enabled.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[inline]
    pub fn with_skip_bots(mut self, skip: bool) -> Self {
        self.set_skip_bots(skip);
        self
    }

    /// Appends a custom bot User-Agent substring token (replaces built-in tokens when non-empty).
    ///
    /// # Arguments
    ///
    /// - `T` - Bot token substring (lowercased at compile time).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[inline]
    pub fn with_bot_token<T>(mut self, token: T) -> Self
    where
        T: Into<String>,
    {
        self.get_mut_custom_bot_tokens().push(token.into());
        self
    }

    /// Configures whether matched `Link` headers are also injected onto final `2xx` responses.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether response `Link` header injection is enabled.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[inline]
    pub fn with_inject_response_link(mut self, inject: bool) -> Self {
        self.set_inject_response_link(inject);
        self
    }

    /// Sets the maximum number of links allowed per rule.
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum links per rule (`>= 1`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[inline]
    pub fn with_max_links_per_rule(mut self, max_links: usize) -> Self {
        self.set_max_links_per_rule(max_links);
        self
    }
}

/// Inherent implementation of [`EarlyHintsEngine`].
impl EarlyHintsEngine {
    /// Compiles and validates an [`EarlyHintsConfig`] into an immutable zero-allocation engine.
    ///
    /// # Arguments
    ///
    /// - `EarlyHintsConfig` - Policy and route hint configuration.
    ///
    /// # Returns
    ///
    /// - `Result<Self, EarlyHintsError>` - Compiled engine or validation error.
    pub fn compile(config: EarlyHintsConfig) -> Result<Self, EarlyHintsError> {
        let max_links: usize = config.get_max_links_per_rule();
        if max_links == 0 {
            return Err(EarlyHintsError::ZeroMaxLinks);
        }
        let total_rules: usize = config.get_exact_rules().len() + config.get_prefix_rules().len();
        let mut rules: Vec<CompiledHintRule> = Vec::with_capacity(total_rules);
        let mut exact_map: HashMapXxHash3_64<String, usize> =
            HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
        exact_map.reserve(config.get_exact_rules().len());
        let mut exact_len_mask: u64 = 0;
        let mut exact_first_mask: [u64; 4] = [0u64; 4];
        let mut exact_root_rule: Option<usize> = None;
        for rule in config.get_exact_rules() {
            let norm_path: String = normalize_route_path(rule.get_path())?;
            if norm_path.as_str() == ROOT_PATH {
                if exact_root_rule.is_some() {
                    return Err(EarlyHintsError::DuplicateRoute);
                }
                let rule_idx: usize = rules.len();
                let compiled: CompiledHintRule = compile_hint_rule(rule, max_links, rule_idx)?;
                rules.push(compiled);
                exact_root_rule = Some(rule_idx);
                continue;
            }
            if exact_map.contains_key(&norm_path) {
                return Err(EarlyHintsError::DuplicateRoute);
            }
            let rule_idx: usize = rules.len();
            let compiled: CompiledHintRule = compile_hint_rule(rule, max_links, rule_idx)?;
            rules.push(compiled);
            let nbytes: &[u8] = norm_path.as_bytes();
            exact_len_mask |= 1u64 << nbytes.len().min(63);
            let b1: u8 = nbytes[1];
            exact_first_mask[(b1 >> 6) as usize] |= 1u64 << (b1 & 63);
            exact_map.insert(norm_path, rule_idx);
        }
        let exact_small: Box<[(Box<str>, usize)]> = if exact_map.len() <= EXACT_LINEAR_THRESHOLD {
            let small: Box<[(Box<str>, usize)]> = exact_map
                .drain()
                .map(|(path, idx): (String, usize)| (path.into_boxed_str(), idx))
                .collect::<Vec<(Box<str>, usize)>>()
                .into_boxed_slice();
            small
        } else {
            Box::new([])
        };
        let mut prefix_nodes: Vec<PrefixTrieNode> = vec![PrefixTrieNode::default()];
        let has_prefixes: bool = !config.get_prefix_rules().is_empty();
        let mut prefix_root_first_mask: [u64; 4] = [0u64; 4];
        for rule in config.get_prefix_rules() {
            let norm_path: String = normalize_route_path(rule.get_path())?;
            let rule_idx: usize = rules.len();
            let compiled: CompiledHintRule = compile_hint_rule(rule, max_links, rule_idx)?;
            insert_prefix_trie(&mut prefix_nodes, &norm_path, rule_idx)?;
            let nbytes: &[u8] = norm_path.as_bytes();
            if nbytes.len() > 1 {
                let b1: u8 = nbytes[1];
                prefix_root_first_mask[(b1 >> 6) as usize] |= 1u64 << (b1 & 63);
            }
            rules.push(compiled);
        }
        let bot_tokens: Vec<String> = if config.get_custom_bot_tokens().is_empty() {
            DEFAULT_BOT_TOKENS
                .iter()
                .map(|token: &&str| (*token).to_owned())
                .collect()
        } else {
            config
                .get_custom_bot_tokens()
                .iter()
                .map(|token: &String| token.to_ascii_lowercase())
                .collect()
        };
        #[cfg(target_arch = "aarch64")]
        let bot_teddy: Option<BotTeddyFilter> = compile_bot_teddy(&bot_tokens);
        let telemetry: Box<[EarlyHintsTelemetryStripe; TELEMETRY_STRIPE_COUNT]> =
            Box::new(from_fn(|_: usize| EarlyHintsTelemetryStripe::default()));
        Ok(Self {
            inner: Arc::new(EarlyHintsEngineInner {
                mode: config.get_mode(),
                rules,
                exact_small,
                exact_map,
                exact_len_mask,
                exact_first_mask,
                exact_root_rule,
                prefix_nodes,
                prefix_root_first_mask,
                has_prefixes,
                allow_head: config.get_allow_head(),
                require_html_accept: config.get_require_html_accept(),
                allow_wildcard_accept: config.get_allow_wildcard_accept(),
                require_document_dest: config.get_require_document_dest(),
                skip_xhr: config.get_skip_xhr(),
                skip_bots: config.get_skip_bots(),
                bot_tokens,
                #[cfg(target_arch = "aarch64")]
                bot_teddy,
                inject_response_link: config.get_inject_response_link(),
                telemetry,
            }),
        })
    }

    /// Resolves a request path against exact routes first, then the segment-bounded prefix trie.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Matched compiled rule index, if any.
    #[inline]
    pub(crate) fn match_route(&self, path: &str) -> Option<usize> {
        let Self { inner } = self;
        let bytes: &[u8] = path.as_bytes();
        let normalized: &str = if bytes.len() > 1 && bytes[bytes.len() - 1] == BYTE_SLASH {
            let trimmed: &str = path.trim_end_matches('/');
            if trimmed.is_empty() {
                ROOT_PATH
            } else {
                trimmed
            }
        } else {
            path
        };
        let nbytes: &[u8] = normalized.as_bytes();
        let nlen: usize = nbytes.len();
        if nlen == 1 && nbytes[0] == BYTE_SLASH {
            if let Some(root_idx) = inner.exact_root_rule {
                return Some(root_idx);
            }
        } else if nlen >= 2
            && (inner.exact_len_mask & (1u64 << nlen.min(63))) != 0
            && (inner.exact_first_mask[(nbytes[1] >> 6) as usize] & (1u64 << (nbytes[1] & 63))) != 0
        {
            if !inner.exact_small.is_empty() {
                for (pat, idx) in inner.exact_small.iter() {
                    if pat.as_ref() == normalized {
                        return Some(*idx);
                    }
                }
            } else if let Some(&idx) = inner.exact_map.get(normalized) {
                return Some(idx);
            }
        }
        if inner.has_prefixes {
            if inner.prefix_nodes[0].rule_idx.is_none()
                && (nlen < 2
                    || (inner.prefix_root_first_mask[(nbytes[1] >> 6) as usize]
                        & (1u64 << (nbytes[1] & 63)))
                        == 0)
            {
                return None;
            }
            return match_prefix_trie(&inner.prefix_nodes, normalized);
        }
        None
    }

    /// Returns the pre-serialized frozen HTTP/1.1 `103 Early Hints` wire bytes for a matched path.
    ///
    /// # Arguments
    ///
    /// - `&str` - Request path to match.
    ///
    /// # Returns
    ///
    /// - `Option<&[u8]>` - Frozen `103 Early Hints` wire payload if matched.
    #[inline]
    pub fn wire_103_for_path(&self, path: &str) -> Option<&[u8]> {
        let Self { inner } = self;
        let idx: usize = self.match_route(path)?;
        Some(&inner.rules[idx].wire_103)
    }

    /// Returns the pre-serialized RFC 8288 `Link` header values for a matched path.
    ///
    /// # Arguments
    ///
    /// - `&str` - Request path to match.
    ///
    /// # Returns
    ///
    /// - `Option<&[String]>` - Prebuilt `Link` header values if matched.
    #[inline]
    pub fn link_headers_for_path(&self, path: &str) -> Option<&[String]> {
        let Self { inner } = self;
        let idx: usize = self.match_route(path)?;
        Some(inner.rules[idx].link_headers.as_slice())
    }

    /// Evaluates whether a request is eligible for Early Hints and returns `(EarlyHintsOutcome, Option<usize>)`.
    ///
    /// Updates telemetry stripes and duplicate-suppression context attributes synchronously without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `(EarlyHintsOutcome, Option<usize>)` - Outcome and matched compiled rule index when emitted.
    #[inline]
    pub(crate) fn evaluate_and_record(
        &self,
        ctx: &mut Context,
    ) -> (EarlyHintsOutcome, Option<usize>) {
        let Self { inner } = self;
        let stripe: &EarlyHintsTelemetryStripe = &inner.telemetry[select_telemetry_stripe()];
        let request: &Request = ctx.get_request();
        let method: &Method = request.get_method();
        let method_ok: bool = method.is_get() || (inner.allow_head && method.is_head());
        if !method_ok {
            stripe.skipped_method.fetch_add(1, Ordering::Relaxed);
            return (EarlyHintsOutcome::SkippedMethod, None);
        }
        let path: &str = request.get_path().as_str();
        let Some(rule_idx) = self.match_route(path) else {
            stripe.skipped_route.fetch_add(1, Ordering::Relaxed);
            return (EarlyHintsOutcome::SkippedRoute, None);
        };
        if request.get_version().is_http1_0() {
            stripe.skipped_filter.fetch_add(1, Ordering::Relaxed);
            return (EarlyHintsOutcome::SkippedFilter, None);
        }
        let gating: GatingHeaders<'_> = if inner.require_html_accept
            || inner.require_document_dest
            || inner.skip_xhr
            || inner.skip_bots
        {
            extract_gating_headers(request.get_headers())
        } else {
            GatingHeaders {
                accept: None,
                dest: None,
                xhr: None,
                ua: None,
            }
        };
        if inner.require_html_accept
            && !accepts_html_values(gating.accept, inner.allow_wildcard_accept)
        {
            stripe.skipped_filter.fetch_add(1, Ordering::Relaxed);
            return (EarlyHintsOutcome::SkippedFilter, None);
        }
        if inner.require_document_dest && !is_document_fetch_dest_values(gating.dest) {
            stripe.skipped_filter.fetch_add(1, Ordering::Relaxed);
            return (EarlyHintsOutcome::SkippedFilter, None);
        }
        if inner.skip_xhr && is_xhr_values(gating.xhr) {
            stripe.skipped_filter.fetch_add(1, Ordering::Relaxed);
            return (EarlyHintsOutcome::SkippedFilter, None);
        }
        #[cfg(target_arch = "aarch64")]
        let is_bot: bool = inner.skip_bots
            && is_bot_user_agent_values(gating.ua, &inner.bot_tokens, inner.bot_teddy.as_ref());
        #[cfg(not(target_arch = "aarch64"))]
        let is_bot: bool =
            inner.skip_bots && is_bot_user_agent_values(gating.ua, &inner.bot_tokens);
        if is_bot {
            stripe.skipped_filter.fetch_add(1, Ordering::Relaxed);
            return (EarlyHintsOutcome::SkippedFilter, None);
        }
        let rule: &CompiledHintRule = &inner.rules[rule_idx];
        let existing_mask: u64 = find_attr_ref(ctx, ATTR_MAP_KEY_EMITTED)
            .and_then(|any: &ArcAnySendSync| any.downcast_ref::<u64>())
            .copied()
            .unwrap_or(0);
        if (existing_mask & rule.rule_bit) != 0 {
            stripe.skipped_filter.fetch_add(1, Ordering::Relaxed);
            return (EarlyHintsOutcome::SkippedFilter, None);
        }
        let next_mask_arc: ArcAnySendSync = if existing_mask == 0 {
            Arc::clone(&rule.emitted_bit_arc)
        } else {
            Arc::new(existing_mask | rule.rule_bit)
        };
        set_attr_reusing_slot(ctx, ATTR_MAP_KEY_EMITTED, next_mask_arc);
        if inner.inject_response_link && inner.mode == EarlyHintsMode::Enabled {
            set_attr_reusing_slot(
                ctx,
                ATTR_MAP_KEY_MATCHED,
                Arc::clone(&rule.matched_rule_arc),
            );
        }
        stripe.emitted.fetch_add(1, Ordering::Relaxed);
        stripe
            .links_total
            .fetch_add(rule.link_count, Ordering::Relaxed);
        (EarlyHintsOutcome::Emitted, Some(rule_idx))
    }

    /// Evaluates a request context without performing network I/O and returns its [`EarlyHintsOutcome`].
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `EarlyHintsOutcome` - Resulting evaluation outcome.
    #[inline]
    pub fn evaluate(&self, ctx: &mut Context) -> EarlyHintsOutcome {
        self.evaluate_and_record(ctx).0
    }

    /// Returns whether this engine requires an asynchronous HTTP/1.1 `103` wire send for `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when enabled and serving an HTTP/1.1 request.
    #[inline(always)]
    pub(crate) fn needs_async_wire_send(&self, ctx: &Context) -> bool {
        let Self { inner } = self;
        inner.mode == EarlyHintsMode::Enabled
            && matches!(ctx.get_request().get_version(), HttpVersion::Http1_1)
    }

    /// Evaluates a request and emits frozen HTTP/1.1 `103 Early Hints` bytes onto `stream` when enabled.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client transport stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `EarlyHintsOutcome` - Evaluation and emission outcome.
    pub async fn handle_request(
        &self,
        stream: &mut Stream,
        ctx: &mut Context,
    ) -> EarlyHintsOutcome {
        let (outcome, matched): (EarlyHintsOutcome, Option<usize>) = self.evaluate_and_record(ctx);
        let Self { inner } = self;
        if let Some(rule_idx) = matched
            && self.needs_async_wire_send(ctx)
        {
            let wire: &[u8] = &inner.rules[rule_idx].wire_103;
            let _: Result<(), ResponseError> = stream.try_send(wire).await;
            let _: Result<(), ResponseError> = stream.try_flush().await;
        }
        outcome
    }

    /// Injects pre-formatted `Link` headers onto a final `2xx` response when `inject_response_link` is enabled.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `Link` headers were appended to the response.
    #[inline]
    pub fn handle_response(&self, ctx: &mut Context) -> bool {
        let Self { inner } = self;
        if !inner.inject_response_link || inner.mode != EarlyHintsMode::Enabled {
            return false;
        }
        let status: usize = ctx.get_response().get_status_code();
        if !(200..300).contains(&status) {
            return false;
        }
        let Some(&rule_idx) = find_attr_ref(ctx, ATTR_MAP_KEY_MATCHED)
            .and_then(|any: &ArcAnySendSync| any.downcast_ref::<usize>())
        else {
            return false;
        };
        let links: &[String] = inner.rules[rule_idx].link_headers.as_slice();
        append_response_links_batch(ctx.get_mut_response().get_mut_headers(), links);
        let stripe: &EarlyHintsTelemetryStripe = &inner.telemetry[select_telemetry_stripe()];
        stripe
            .response_links_injected
            .fetch_add(1, Ordering::Relaxed);
        true
    }

    /// Aggregates a consistent point-in-time snapshot across all 32 cache-line-aligned telemetry stripes.
    ///
    /// # Returns
    ///
    /// - `EarlyHintsMetricsSnapshot` - Aggregated counter snapshot.
    pub fn metrics(&self) -> EarlyHintsMetricsSnapshot {
        let Self { inner } = self;
        let mut emitted: u64 = 0;
        let mut skipped_method: u64 = 0;
        let mut skipped_route: u64 = 0;
        let mut skipped_filter: u64 = 0;
        let mut links_total: u64 = 0;
        let mut response_links_injected: u64 = 0;
        for stripe in inner.telemetry.iter() {
            emitted += stripe.emitted.load(Ordering::Relaxed);
            skipped_method += stripe.skipped_method.load(Ordering::Relaxed);
            skipped_route += stripe.skipped_route.load(Ordering::Relaxed);
            skipped_filter += stripe.skipped_filter.load(Ordering::Relaxed);
            links_total += stripe.links_total.load(Ordering::Relaxed);
            response_links_injected += stripe.response_links_injected.load(Ordering::Relaxed);
        }
        EarlyHintsMetricsSnapshot {
            emitted,
            skipped_method,
            skipped_route,
            skipped_filter,
            links_total,
            response_links_injected,
        }
    }
}

/// Inherent implementation of [`EarlyHintsPlugin`].
impl EarlyHintsPlugin {
    /// Compiles an [`EarlyHintsConfig`] into a standalone [`EarlyHintsEngine`].
    ///
    /// # Arguments
    ///
    /// - `EarlyHintsConfig` - Early Hints configuration to validate and compile.
    ///
    /// # Returns
    ///
    /// - `Result<EarlyHintsEngine, EarlyHintsError>` - Compiled engine or validation error.
    #[inline]
    pub fn compile(config: EarlyHintsConfig) -> Result<EarlyHintsEngine, EarlyHintsError> {
        EarlyHintsEngine::compile(config)
    }

    /// Compiles and installs the process-wide [`EarlyHintsEngine`] consulted by automatic hooks.
    ///
    /// # Arguments
    ///
    /// - `EarlyHintsConfig` - Early Hints configuration to install globally.
    ///
    /// # Returns
    ///
    /// - `Result<EarlyHintsEngine, EarlyHintsError>` - Installed engine, or validation / double-init error.
    pub fn init(config: EarlyHintsConfig) -> Result<EarlyHintsEngine, EarlyHintsError> {
        let engine: EarlyHintsEngine = EarlyHintsEngine::compile(config)?;
        GLOBAL_EARLY_HINTS
            .set(engine.clone())
            .map_err(|_: EarlyHintsEngine| EarlyHintsError::AlreadyInitialized)?;
        Ok(engine)
    }

    /// Returns a cloned handle to the globally initialized [`EarlyHintsEngine`], if installed.
    ///
    /// # Returns
    ///
    /// - `Option<EarlyHintsEngine>` - Installed global engine, or `None`.
    #[inline]
    pub fn engine() -> Option<EarlyHintsEngine> {
        GLOBAL_EARLY_HINTS.get().cloned()
    }

    /// Returns aggregated telemetry metrics for the globally initialized engine, or zeroes if uninitialized.
    ///
    /// # Returns
    ///
    /// - `EarlyHintsMetricsSnapshot` - Current global telemetry snapshot.
    #[inline]
    pub fn metrics() -> EarlyHintsMetricsSnapshot {
        GLOBAL_EARLY_HINTS
            .get()
            .map(EarlyHintsEngine::metrics)
            .unwrap_or_default()
    }
}

/// Implements [`ServerHook`] for [`EarlyHintsRequestHook`] with a zero-future synchronous fast path.
impl ServerHook for EarlyHintsRequestHook {
    /// Synchronously evaluates Early Hints rules and bypasses async future allocation whenever no wire `103` send is required.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client transport stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when handled synchronously, or `None` to emit HTTP/1.1 `103` wire bytes asynchronously.
    #[inline]
    fn try_handle_sync(_stream: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = GLOBAL_EARLY_HINTS.get() else {
            return Some(Status::Continue);
        };
        let (_, matched): (EarlyHintsOutcome, Option<usize>) = engine.evaluate_and_record(ctx);
        if let Some(rule_idx) = matched
            && engine.needs_async_wire_send(ctx)
        {
            stash_pending_wire_rule(ctx, rule_idx);
            return None;
        }
        Some(Status::Continue)
    }

    /// Constructs [`EarlyHintsRequestHook`].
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

    /// Emits frozen HTTP/1.1 `103 Early Hints` wire bytes onto `stream` before downstream handlers run.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active client transport stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always [`Status::Continue`] so normal request handling proceeds.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        if let Some(engine) = GLOBAL_EARLY_HINTS.get() {
            if let Some(rule_idx) = take_pending_wire_rule(ctx) {
                let EarlyHintsEngine { inner } = engine;
                let wire: &[u8] = &inner.rules[rule_idx].wire_103;
                let _: Result<(), ResponseError> = stream.try_send(wire).await;
                let _: Result<(), ResponseError> = stream.try_flush().await;
            } else {
                let _: EarlyHintsOutcome = engine.handle_request(stream, ctx).await;
            }
        }
        Status::Continue
    }
}

/// Implements [`ServerHook`] for [`EarlyHintsResponseHook`] with a 100% zero-future synchronous fast path.
impl ServerHook for EarlyHintsResponseHook {
    /// Injects pre-formatted `Link` headers onto matched `2xx` responses synchronously without creating a future.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client transport stream.
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[inline]
    fn try_handle_sync(_stream: &mut Stream, ctx: &mut Context) -> Option<Status> {
        if let Some(engine) = GLOBAL_EARLY_HINTS.get() {
            let _: bool = engine.handle_response(ctx);
        }
        Some(Status::Continue)
    }

    /// Constructs [`EarlyHintsResponseHook`].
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

    /// Fallback async handler delegating to [`EarlyHintsEngine::handle_response`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active stream.
    /// - `&mut Context` - Active context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always [`Status::Continue`].
    async fn handle(self, _: &mut Stream, ctx: &mut Context) -> Status {
        if let Some(engine) = GLOBAL_EARLY_HINTS.get() {
            let _: bool = engine.handle_response(ctx);
        }
        Status::Continue
    }
}
