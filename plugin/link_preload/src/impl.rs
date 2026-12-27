use super::*;

/// Implements [`Display`] for [`LinkPreloadError`].
impl Display for LinkPreloadError {
    /// Formats a human-readable validation or lifecycle error message.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting status.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUri(uri) => write!(f, "{ERR_INVALID_URI}{uri}"),
            Self::InvalidRelation(rel) => write!(f, "{ERR_INVALID_REL}{rel}"),
            Self::InvalidParameter(param) => write!(f, "{ERR_INVALID_PARAM}{param}"),
            Self::InvalidPathRule(rule) => write!(f, "{ERR_INVALID_PATH_RULE}{rule}"),
            Self::InvalidMaxLinks(val) => write!(f, "{ERR_INVALID_MAX_LINKS}{val}"),
            Self::AlreadyInitialized => f.write_str(ERR_ALREADY_INIT),
        }
    }
}

/// Implements [`Error`] for [`LinkPreloadError`].
impl Error for LinkPreloadError {}

/// Inherent implementation of [`LinkRelation`].
impl LinkRelation {
    /// Returns the canonical RFC 8288 relation token string.
    ///
    /// # Returns
    ///
    /// - `&str` - Relation token string slice.
    #[inline(always)]
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Preload => REL_PRELOAD,
            Self::Preconnect => REL_PRECONNECT,
            Self::DnsPrefetch => REL_DNS_PREFETCH,
            Self::ModulePreload => REL_MODULE_PRELOAD,
            Self::Prefetch => REL_PREFETCH,
            Self::Canonical => REL_CANONICAL,
            Self::Alternate => REL_ALTERNATE,
            Self::First => REL_FIRST,
            Self::Prev => REL_PREV,
            Self::Next => REL_NEXT,
            Self::Last => REL_LAST,
            Self::Custom(custom) => custom.as_ref(),
        }
    }
}

/// Inherent implementation of [`LinkAs`].
impl LinkAs {
    /// Returns the Fetch specification `as` destination token string.
    ///
    /// # Returns
    ///
    /// - `&'static str` - Fetch destination token.
    #[inline(always)]
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Script => AS_SCRIPT,
            Self::Style => AS_STYLE,
            Self::Font => AS_FONT,
            Self::Image => AS_IMAGE,
            Self::Fetch => AS_FETCH,
            Self::Document => AS_DOCUMENT,
            Self::Worker => AS_WORKER,
            Self::Audio => AS_AUDIO,
            Self::Video => AS_VIDEO,
            Self::Track => AS_TRACK,
        }
    }
}

/// Inherent implementation of [`CrossOriginPolicy`].
impl CrossOriginPolicy {
    /// Returns the CORS mode token string.
    ///
    /// # Returns
    ///
    /// - `&'static str` - `"anonymous"` or `"use-credentials"`.
    #[inline(always)]
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Anonymous => CROSSORIGIN_ANONYMOUS,
            Self::UseCredentials => CROSSORIGIN_USE_CREDENTIALS,
        }
    }
}

/// Inherent implementation of [`FetchPriority`].
impl FetchPriority {
    /// Returns the Priority Hints `fetchpriority` token string.
    ///
    /// # Returns
    ///
    /// - `&'static str` - `"high"`, `"low"`, or `"auto"`.
    #[inline(always)]
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::High => FETCH_PRIORITY_HIGH,
            Self::Low => FETCH_PRIORITY_LOW,
            Self::Auto => FETCH_PRIORITY_AUTO,
        }
    }
}

/// Inherent implementation of [`LinkEntry`].
impl LinkEntry {
    /// Creates a new RFC 8288 link entry with the given target URI and relation.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Target URI reference.
    /// - `LinkRelation` - RFC 8288 relation type.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed link entry.
    #[must_use]
    pub fn new(uri: impl Into<String>, rel: LinkRelation) -> Self {
        Self {
            uri: uri.into(),
            rel,
            as_type: None,
            crossorigin: None,
            fetchpriority: None,
            media_type: None,
            media: None,
            hreflang: None,
            integrity: None,
            nopush: false,
        }
    }

    /// Creates a `rel=preload` entry with an explicit Fetch `as` destination.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Target asset URI.
    /// - `LinkAs` - Fetch `as` destination type.
    ///
    /// # Returns
    ///
    /// - `Self` - Preload link entry.
    #[must_use]
    pub fn preload(uri: impl Into<String>, as_type: LinkAs) -> Self {
        Self::new(uri, LinkRelation::Preload).with_as(as_type)
    }

    /// Creates a `rel=preconnect` origin warm-up entry.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Origin URI (e.g. `"https://cdn.example.com"`).
    ///
    /// # Returns
    ///
    /// - `Self` - Preconnect link entry.
    #[must_use]
    pub fn preconnect(uri: impl Into<String>) -> Self {
        Self::new(uri, LinkRelation::Preconnect)
    }

    /// Creates a `rel=dns-prefetch` entry.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Origin URI.
    ///
    /// # Returns
    ///
    /// - `Self` - DNS prefetch link entry.
    #[must_use]
    pub fn dns_prefetch(uri: impl Into<String>) -> Self {
        Self::new(uri, LinkRelation::DnsPrefetch)
    }

    /// Creates a `rel=modulepreload` ES module hint entry.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Module script URI.
    ///
    /// # Returns
    ///
    /// - `Self` - Module preload link entry.
    #[must_use]
    pub fn module_preload(uri: impl Into<String>) -> Self {
        Self::new(uri, LinkRelation::ModulePreload)
    }

    /// Creates a `rel=canonical` link entry.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Canonical document URL.
    ///
    /// # Returns
    ///
    /// - `Self` - Canonical link entry.
    #[must_use]
    pub fn canonical(uri: impl Into<String>) -> Self {
        Self::new(uri, LinkRelation::Canonical)
    }

    /// Sets the Fetch `as` destination attribute.
    ///
    /// # Arguments
    ///
    /// - `LinkAs` - Fetch destination type.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated link entry.
    #[must_use]
    pub fn with_as(mut self, as_type: LinkAs) -> Self {
        self.set_as_type(Some(as_type));
        self
    }

    /// Sets the CORS `crossorigin` policy.
    ///
    /// # Arguments
    ///
    /// - `CrossOriginPolicy` - CORS credentials policy.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated link entry.
    #[must_use]
    pub fn with_crossorigin(mut self, policy: CrossOriginPolicy) -> Self {
        self.set_crossorigin(Some(policy));
        self
    }

    /// Sets the `fetchpriority` scheduling hint.
    ///
    /// # Arguments
    ///
    /// - `FetchPriority` - Priority hint (`High`, `Low`, or `Auto`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated link entry.
    #[must_use]
    pub fn with_fetch_priority(mut self, priority: FetchPriority) -> Self {
        self.set_fetchpriority(Some(priority));
        self
    }

    /// Sets the MIME `type="..."` parameter.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - MIME type string (e.g. `"font/woff2"`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated link entry.
    #[must_use]
    pub fn with_media_type(mut self, media_type: impl Into<String>) -> Self {
        self.set_media_type(Some(media_type.into()));
        self
    }

    /// Sets the CSS `media="..."` media query parameter.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - CSS media query string.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated link entry.
    #[must_use]
    pub fn with_media(mut self, media: impl Into<String>) -> Self {
        self.set_media(Some(media.into()));
        self
    }

    /// Sets the BCP 47 `hreflang=...` language tag parameter.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - BCP 47 language tag (e.g. `"en-US"`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated link entry.
    #[must_use]
    pub fn with_hreflang(mut self, hreflang: impl Into<String>) -> Self {
        self.set_hreflang(Some(hreflang.into()));
        self
    }

    /// Sets the Subresource Integrity `integrity="..."` parameter.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - SRI hash string (e.g. `"sha384-..."`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated link entry.
    #[must_use]
    pub fn with_integrity(mut self, integrity: impl Into<String>) -> Self {
        self.set_integrity(Some(integrity.into()));
        self
    }

    /// Sets whether `; nopush` is emitted.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to append `; nopush`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated link entry.
    #[must_use]
    pub fn with_nopush(mut self, nopush: bool) -> Self {
        self.set_nopush(nopush);
        self
    }

    /// Validates all fields using SIMD sanitization and serializes this entry as an RFC 8288 `Link` header fragment.
    ///
    /// # Returns
    ///
    /// - `Result<String, LinkPreloadError>` - Validated RFC 8288 fragment or validation error.
    pub fn format_rfc8288(&self) -> Result<String, LinkPreloadError> {
        let uri: &str = self.get_uri().as_str();
        validate_link_uri(uri)?;
        let rel_str: &str = self.get_rel().as_str();
        let rel_needs_quotes: bool = match self.get_rel() {
            LinkRelation::Custom(_) => validate_link_relation(rel_str)?,
            _ => false,
        };
        if let Some(mt) = self.try_get_media_type() {
            validate_quoted_param(mt)?;
        }
        if let Some(media) = self.try_get_media() {
            validate_quoted_param(media)?;
        }
        if let Some(lang) = self.try_get_hreflang() {
            validate_hreflang(lang)?;
        }
        if let Some(sri) = self.try_get_integrity() {
            validate_quoted_param(sri)?;
        }
        let mut out: String = String::with_capacity(uri.len() + rel_str.len() + 32);
        out.push(BYTE_LT as char);
        out.push_str(uri);
        out.push(BYTE_GT as char);
        if rel_needs_quotes {
            out.push_str(PARAM_REL_QUOTED_PREFIX);
            out.push_str(rel_str);
            out.push(BYTE_QUOTE as char);
        } else {
            out.push_str(PARAM_REL_PREFIX);
            out.push_str(rel_str);
        }
        if let Some(as_type) = self.try_get_as_type() {
            out.push_str(PARAM_AS_PREFIX);
            out.push_str(as_type.as_str());
        }
        if let Some(cors) = self.try_get_crossorigin() {
            match cors {
                CrossOriginPolicy::Anonymous => out.push_str(PARAM_CROSSORIGIN_ANON),
                CrossOriginPolicy::UseCredentials => out.push_str(PARAM_CROSSORIGIN_CREDS),
            }
        }
        if let Some(prio) = self.try_get_fetchpriority() {
            out.push_str(PARAM_FETCHPRIORITY_PREFIX);
            out.push_str(prio.as_str());
        }
        if let Some(mt) = self.try_get_media_type() {
            out.push_str(PARAM_TYPE_PREFIX);
            out.push_str(mt);
            out.push(BYTE_QUOTE as char);
        }
        if let Some(media) = self.try_get_media() {
            out.push_str(PARAM_MEDIA_PREFIX);
            out.push_str(media);
            out.push(BYTE_QUOTE as char);
        }
        if let Some(lang) = self.try_get_hreflang() {
            out.push_str(PARAM_HREFLANG_PREFIX);
            out.push_str(lang);
        }
        if let Some(sri) = self.try_get_integrity() {
            out.push_str(PARAM_INTEGRITY_PREFIX);
            out.push_str(sri);
            out.push(BYTE_QUOTE as char);
        }
        if self.get_nopush() {
            out.push_str(PARAM_NOPUSH);
        }
        Ok(out)
    }
}

/// Inherent implementation of [`LinkPathRule`].
impl LinkPathRule {
    /// Creates an exact-path override rule.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Exact request path (must begin with `/`).
    /// - `Vec<LinkEntry>` - Link entries attached for this exact path.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed exact-match path rule.
    #[must_use]
    pub fn exact(pattern: impl Into<String>, links: Vec<LinkEntry>) -> Self {
        Self {
            pattern: pattern.into(),
            match_kind: LinkPathMatch::Exact,
            links,
            only_on_html: None,
            replace_global: false,
        }
    }

    /// Creates a segment-bounded prefix override rule.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Path prefix (must begin with `/`).
    /// - `Vec<LinkEntry>` - Link entries attached for paths matching this prefix.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed prefix-match path rule.
    #[must_use]
    pub fn prefix(pattern: impl Into<String>, links: Vec<LinkEntry>) -> Self {
        Self {
            pattern: pattern.into(),
            match_kind: LinkPathMatch::Prefix,
            links,
            only_on_html: None,
            replace_global: false,
        }
    }

    /// Overrides the global `only_on_html` guard for requests matching this rule.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to require HTML content type, `false` to emit on any content type.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    #[must_use]
    pub fn with_only_on_html(mut self, only_on_html: bool) -> Self {
        self.set_only_on_html(Some(only_on_html));
        self
    }

    /// Controls whether this rule replaces `global_links` instead of appending to them.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to replace global links on matching paths.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    #[must_use]
    pub fn with_replace_global(mut self, replace_global: bool) -> Self {
        self.set_replace_global(replace_global);
        self
    }
}

/// Implements [`Default`] for [`LinkPreloadConfig`].
impl Default for LinkPreloadConfig {
    /// Returns a production-safe default configuration (`only_on_success = true`, `only_on_html = true`, `append_to_existing = true`, `max_links_per_response = 16`).
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self {
            global_links: Vec::new(),
            path_rules: Vec::new(),
            only_on_success: true,
            only_on_html: true,
            append_to_existing: true,
            skip_if_present: false,
            parse_incoming_links: true,
            max_links_per_response: DEFAULT_MAX_LINKS_PER_RESPONSE,
            exclude_paths: Vec::new(),
            exclude_prefixes: Vec::new(),
        }
    }
}

/// Inherent implementation of [`LinkPreloadConfig`].
impl LinkPreloadConfig {
    /// Appends a global link entry applied across non-excluded paths.
    ///
    /// # Arguments
    ///
    /// - `LinkEntry` - Global RFC 8288 link entry.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_global_link(mut self, link: LinkEntry) -> Self {
        self.get_mut_global_links().push(link);
        self
    }

    /// Appends a path-specific override rule.
    ///
    /// # Arguments
    ///
    /// - `LinkPathRule` - Exact or prefix override rule.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_path_rule(mut self, rule: LinkPathRule) -> Self {
        self.get_mut_path_rules().push(rule);
        self
    }

    /// Sets whether links are only emitted on `2xx` responses.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to restrict to `200..=299`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_only_on_success(mut self, enabled: bool) -> Self {
        self.set_only_on_success(enabled);
        self
    }

    /// Sets whether static links are restricted to HTML/XHTML responses by default.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to restrict static links to HTML responses.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_only_on_html(mut self, enabled: bool) -> Self {
        self.set_only_on_html(enabled);
        self
    }

    /// Sets whether new links merge cleanly with an existing `Link` response header.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to merge without duplicates, `false` to replace.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_append_to_existing(mut self, enabled: bool) -> Self {
        self.set_append_to_existing(enabled);
        self
    }

    /// Sets whether emission is skipped if the response already carries a `Link` header.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to skip when a `Link` header already exists.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_skip_if_present(mut self, enabled: bool) -> Self {
        self.set_skip_if_present(enabled);
        self
    }

    /// Sets whether incoming request `Link` headers are parsed into [`ATTR_INCOMING_LINKS`].
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to enable incoming `Link` header parsing.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_parse_incoming_links(mut self, enabled: bool) -> Self {
        self.set_parse_incoming_links(enabled);
        self
    }

    /// Sets the maximum number of link entries emitted in any single response.
    ///
    /// # Arguments
    ///
    /// - `usize` - Positive upper bound (`>= 1`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_max_links_per_response(mut self, max_links: usize) -> Self {
        self.set_max_links_per_response(max_links);
        self
    }

    /// Adds an exact path excluded from link preload processing.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Exact path starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_exclude_path(mut self, path: impl Into<String>) -> Self {
        self.get_mut_exclude_paths().push(path.into());
        self
    }

    /// Adds a segment-bounded path prefix excluded from link preload processing.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Prefix starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_exclude_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.get_mut_exclude_prefixes().push(prefix.into());
        self
    }
}

/// Inherent implementation of [`CompiledLinkSet`].
impl CompiledLinkSet {
    /// Compiles pre-formatted deduplicated link strings into a frozen `Link` header payload capped by `max_links`.
    ///
    /// # Arguments
    ///
    /// - `&[Arc<str>]` - Ordered candidate link fragments.
    /// - `usize` - Maximum number of fragments retained.
    /// - `bool` - Effective `only_on_html` guard for this compiled set.
    ///
    /// # Returns
    ///
    /// - `Option<Self>` - Compiled link set, or `None` when empty.
    fn from_fragments(
        fragments: &[Arc<str>],
        max_links: usize,
        only_on_html: bool,
    ) -> Option<Self> {
        let mut deduped: Vec<Arc<str>> = Vec::with_capacity(fragments.len().min(max_links));
        for frag in fragments {
            if deduped.len() >= max_links {
                break;
            }
            if !deduped
                .iter()
                .any(|existing: &Arc<str>| existing.as_ref() == frag.as_ref())
            {
                deduped.push(Arc::clone(frag));
            }
        }
        if deduped.is_empty() {
            return None;
        }
        let mut total_len: usize = 0;
        for (idx, frag) in deduped.iter().enumerate() {
            if idx > 0 {
                total_len += LINK_SEPARATOR.len();
            }
            total_len += frag.len();
        }
        let mut joined: String = String::with_capacity(total_len);
        for (idx, frag) in deduped.iter().enumerate() {
            if idx > 0 {
                joined.push_str(LINK_SEPARATOR);
            }
            joined.push_str(frag.as_ref());
        }
        Some(Self {
            frozen_header: Arc::from(joined),
            entries: deduped.into_boxed_slice(),
            only_on_html,
        })
    }
}

/// Inherent implementation of [`LinkPreloadEngine`].
impl LinkPreloadEngine {
    /// Compiles and validates a [`LinkPreloadConfig`] into an immutable lock-free engine.
    ///
    /// # Arguments
    ///
    /// - `LinkPreloadConfig` - Declarative configuration.
    ///
    /// # Returns
    ///
    /// - `Result<Self, LinkPreloadError>` - Compiled engine, or a configuration error.
    pub fn compile(config: LinkPreloadConfig) -> Result<Self, LinkPreloadError> {
        let max_links: usize = config.get_max_links_per_response();
        if max_links == 0 {
            return Err(LinkPreloadError::InvalidMaxLinks(max_links));
        }
        let mut global_frags: Vec<Arc<str>> = Vec::with_capacity(config.get_global_links().len());
        for entry in config.get_global_links() {
            let formatted: String = entry.format_rfc8288()?;
            global_frags.push(Arc::from(formatted));
        }
        let only_on_html_default: bool = config.get_only_on_html();
        let global_set: Option<CompiledLinkSet> =
            CompiledLinkSet::from_fragments(&global_frags, max_links, only_on_html_default);
        let mut exact_rules: HashMap<Box<str>, CompiledLinkSet> = HashMap::new();
        let mut prefix_rules: Vec<CompiledPrefixRule> = Vec::new();
        for rule in config.get_path_rules() {
            let normalized: Box<str> = normalize_path_pattern(rule.get_pattern())?;
            let mut combined: Vec<Arc<str>> = Vec::new();
            if !rule.get_replace_global() {
                combined.extend(global_frags.iter().cloned());
            }
            for entry in rule.get_links() {
                let formatted: String = entry.format_rfc8288()?;
                combined.push(Arc::from(formatted));
            }
            let effective_html: bool = rule.try_get_only_on_html().unwrap_or(only_on_html_default);
            if let Some(compiled_set) =
                CompiledLinkSet::from_fragments(&combined, max_links, effective_html)
            {
                match rule.get_match_kind() {
                    LinkPathMatch::Exact => {
                        let _: Option<CompiledLinkSet> =
                            exact_rules.insert(normalized, compiled_set);
                    }
                    LinkPathMatch::Prefix => {
                        prefix_rules.push(CompiledPrefixRule {
                            prefix: normalized,
                            link_set: compiled_set,
                        });
                    }
                }
            }
        }
        prefix_rules.sort_by(|a: &CompiledPrefixRule, b: &CompiledPrefixRule| {
            b.prefix.len().cmp(&a.prefix.len())
        });
        let mut exclude_paths: Vec<Box<str>> = Vec::with_capacity(config.get_exclude_paths().len());
        for path in config.get_exclude_paths() {
            exclude_paths.push(normalize_path_pattern(path)?);
        }
        let mut exclude_prefixes: Vec<Box<str>> =
            Vec::with_capacity(config.get_exclude_prefixes().len());
        for prefix in config.get_exclude_prefixes() {
            exclude_prefixes.push(normalize_path_pattern(prefix)?);
        }
        let (prefix_rule_mask, prefix_rule_min_len, prefix_rule_has_root): SecondBytePrefixFilter =
            build_second_byte_prefix_filter(
                prefix_rules
                    .iter()
                    .map(|rule: &CompiledPrefixRule| rule.prefix.as_ref()),
            );
        let (exclude_prefix_mask, exclude_prefix_min_len, exclude_prefix_has_root): SecondBytePrefixFilter =
            build_second_byte_prefix_filter(exclude_prefixes.iter().map(Box::as_ref));
        let has_exclusions: bool = !exclude_paths.is_empty() || !exclude_prefixes.is_empty();
        let (exact_small, exact_rules): ExactLinkPartition =
            if exact_rules.len() <= EXACT_LINEAR_THRESHOLD {
                (
                    exact_rules
                        .into_iter()
                        .collect::<Vec<_>>()
                        .into_boxed_slice(),
                    HashMap::new(),
                )
            } else {
                (Box::new([]), exact_rules)
            };
        let telemetry: Box<[LinkPreloadTelemetryStripe; TELEMETRY_STRIPES]> =
            Box::new(from_fn(|_: usize| LinkPreloadTelemetryStripe::default()));
        Ok(Self {
            inner: Arc::new(LinkPreloadEngineInner {
                global_set,
                exact_small,
                exact_rules,
                prefix_rules: prefix_rules.into_boxed_slice(),
                prefix_rule_mask,
                prefix_rule_min_len,
                prefix_rule_has_root,
                only_on_success: config.get_only_on_success(),
                append_to_existing: config.get_append_to_existing(),
                skip_if_present: config.get_skip_if_present(),
                parse_incoming_links: config.get_parse_incoming_links(),
                max_links_per_response: max_links,
                exclude_paths: exclude_paths.into_boxed_slice(),
                exclude_prefixes: exclude_prefixes.into_boxed_slice(),
                exclude_prefix_mask,
                exclude_prefix_min_len,
                exclude_prefix_has_root,
                has_exclusions,
                telemetry,
            }),
        })
    }

    /// Returns the telemetry stripe assigned to the current thread.
    ///
    /// # Returns
    ///
    /// - `&LinkPreloadTelemetryStripe` - Cache-line-isolated atomic stripe.
    #[inline(always)]
    fn stripe(&self) -> &LinkPreloadTelemetryStripe {
        let Self { inner } = self;
        &inner.telemetry[current_telemetry_stripe_index()]
    }

    /// Normalizes a request path into a borrowed lookup key without allocating.
    ///
    /// # Arguments
    ///
    /// - `&'a str` - Raw request path.
    ///
    /// # Returns
    ///
    /// - `&'a str` - Normalized path without trailing slashes (preserving `"/"`).
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    fn normalize_lookup<'a>(path: &'a str) -> &'a str {
        let normalized: &'a str = path.trim_end_matches(BYTE_SLASH as char);
        if normalized.is_empty() {
            &path[..1.min(path.len())]
        } else {
            normalized
        }
    }

    /// Checks whether a pre-normalized `lookup` path is excluded by exact or prefix exclusion rules.
    ///
    /// # Arguments
    ///
    /// - `&str` - Normalized request path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when processing should be bypassed.
    #[inline(always)]
    fn is_excluded_normalized(&self, lookup: &str) -> bool {
        let Self { inner } = self;
        if !inner.has_exclusions {
            return false;
        }
        for p in inner.exclude_paths.iter() {
            if p.as_ref() == lookup {
                return true;
            }
        }
        if !inner.exclude_prefixes.is_empty()
            && matches_second_byte_prefix_filter(
                &inner.exclude_prefix_mask,
                inner.exclude_prefix_min_len,
                inner.exclude_prefix_has_root,
                lookup,
            )
        {
            for prefix in inner.exclude_prefixes.iter() {
                if matches_segment_prefix(lookup, prefix.as_ref()) {
                    return true;
                }
            }
        }
        false
    }

    /// Resolves the precompiled [`CompiledLinkSet`] for a pre-normalized `lookup` path (exact -> longest prefix -> global).
    ///
    /// # Arguments
    ///
    /// - `&str` - Normalized request path.
    ///
    /// # Returns
    ///
    /// - `Option<&CompiledLinkSet>` - Matched link set, if any.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    fn resolve_static_links_normalized(&self, lookup: &str) -> Option<&CompiledLinkSet> {
        let Self { inner } = self;
        if !inner.exact_small.is_empty() {
            for (pattern, set) in inner.exact_small.iter() {
                if pattern.as_ref() == lookup {
                    return Some(set);
                }
            }
        } else if !inner.exact_rules.is_empty()
            && let Some(exact) = inner.exact_rules.get(lookup)
        {
            return Some(exact);
        }
        if !inner.prefix_rules.is_empty()
            && matches_second_byte_prefix_filter(
                &inner.prefix_rule_mask,
                inner.prefix_rule_min_len,
                inner.prefix_rule_has_root,
                lookup,
            )
        {
            for rule in inner.prefix_rules.iter() {
                if matches_segment_prefix(lookup, rule.prefix.as_ref()) {
                    return Some(&rule.link_set);
                }
            }
        }
        inner.global_set.as_ref()
    }

    /// Executes the zero-future request phase: parses optional incoming `Link` headers into [`Context`].
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always [`Status::Continue`].
    #[inline]
    pub fn process_request_sync(&self, ctx: &mut Context) -> Status {
        let Self { inner } = self;
        let stripe: &LinkPreloadTelemetryStripe = self.stripe();
        stripe.total_requests.fetch_add(1, Ordering::Relaxed);
        if !inner.parse_incoming_links {
            return Status::Continue;
        }
        let lookup: &str = Self::normalize_lookup(ctx.get_request().get_path().as_str());
        if self.is_excluded_normalized(lookup) {
            return Status::Continue;
        }
        let Some(raw_header) =
            find_request_header_front(ctx.get_request().get_headers(), HEADER_LINK_LOWER)
        else {
            return Status::Continue;
        };
        let (parsed, rejected): (Vec<ParsedIncomingLink>, u64) =
            parse_incoming_link_header(raw_header);
        if rejected > 0 {
            stripe
                .sanitized_rejected
                .fetch_add(rejected, Ordering::Relaxed);
        }
        if !parsed.is_empty() {
            put_incoming_links_slot(ctx, parsed);
        }
        Status::Continue
    }

    /// Executes the zero-future response phase: emits precompiled static and dynamic RFC 8288 `Link` headers.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request/response context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always [`Status::Continue`].
    #[inline]
    pub fn process_response_sync(&self, ctx: &mut Context) -> Status {
        let Self { inner } = self;
        let stripe: &LinkPreloadTelemetryStripe = self.stripe();
        let lookup: &str = Self::normalize_lookup(ctx.get_request().get_path().as_str());
        if self.is_excluded_normalized(lookup) {
            return Status::Continue;
        }
        if inner.only_on_success {
            let status_code: usize = ctx.get_response().get_status_code();
            if !(STATUS_SUCCESS_MIN..=STATUS_SUCCESS_MAX).contains(&status_code) {
                stripe.skipped_status.fetch_add(1, Ordering::Relaxed);
                return Status::Continue;
            }
        }
        let resp_headers: &ResponseHeaders = ctx.get_response().get_headers();
        let (existing_link_ref, ct_ref): ResponseLinkCtPair<'_> =
            inspect_response_link_and_ct(resp_headers);
        if inner.skip_if_present && existing_link_ref.is_some() {
            return Status::Continue;
        }
        let dynamic_links_ref: Option<&Vec<String>> =
            find_attr_ref(ctx.get_attributes(), ATTR_DYNAMIC_LINKS_MAP_KEY)
                .and_then(|slot: &ArcAnySendSync| slot.downcast_ref::<Vec<String>>())
                .filter(|v: &&Vec<String>| !v.is_empty());
        let static_set: Option<&CompiledLinkSet> = self.resolve_static_links_normalized(lookup);
        let static_allowed: Option<&CompiledLinkSet> = match static_set {
            Some(set) => {
                if set.only_on_html {
                    if ct_ref.is_some_and(is_html_content_type) {
                        Some(set)
                    } else {
                        stripe.skipped_content_type.fetch_add(1, Ordering::Relaxed);
                        None
                    }
                } else {
                    Some(set)
                }
            }
            None => None,
        };
        if static_allowed.is_none() && dynamic_links_ref.is_none() {
            return Status::Continue;
        }
        let has_existing_merge: bool = inner.append_to_existing && existing_link_ref.is_some();
        if let Some(set) = static_allowed
            && !has_existing_merge
            && dynamic_links_ref.is_none()
        {
            set_link_header_in_place(ctx.get_mut_response(), set.frozen_header.as_ref());
            stripe.responses_enriched.fetch_add(1, Ordering::Relaxed);
            stripe
                .static_links_emitted
                .fetch_add(set.entries.len() as u64, Ordering::Relaxed);
            return Status::Continue;
        }
        if let Some(set) = static_allowed
            && has_existing_merge
            && dynamic_links_ref.is_none()
            && existing_link_ref == Some(set.frozen_header.as_ref())
        {
            return Status::Continue;
        }
        let existing_owned: Option<String> = if has_existing_merge {
            existing_link_ref.map(str::to_owned)
        } else {
            None
        };
        let dynamic_links: Vec<String> = dynamic_links_ref.cloned().unwrap_or_default();
        let max_links: usize = inner.max_links_per_response;
        let existing_str: &str = existing_owned.as_deref().unwrap_or_default();
        let existing_parts: Vec<&str> = if has_existing_merge {
            split_link_header_entries(existing_str)
        } else {
            Vec::new()
        };
        let mut merged: Vec<&str> = Vec::with_capacity(max_links);
        for item in &existing_parts {
            if merged.len() >= max_links {
                break;
            }
            if !merged.contains(item) {
                merged.push(*item);
            }
        }
        let mut added_static: u64 = 0;
        if let Some(set) = static_allowed {
            for item in set.entries.iter() {
                if merged.len() >= max_links {
                    break;
                }
                let s: &str = item.as_ref();
                if !merged.contains(&s) {
                    merged.push(s);
                    added_static += 1;
                }
            }
        }
        let mut added_dynamic: u64 = 0;
        for item in &dynamic_links {
            if merged.len() >= max_links {
                break;
            }
            let s: &str = item.as_str();
            if !merged.contains(&s) {
                merged.push(s);
                added_dynamic += 1;
            }
        }
        if added_static == 0 && added_dynamic == 0 {
            return Status::Continue;
        }
        join_links_with_stack_buf(&merged, |header_val: &str| {
            set_link_header_in_place(ctx.get_mut_response(), header_val);
        });
        stripe.responses_enriched.fetch_add(1, Ordering::Relaxed);
        if added_static > 0 {
            stripe
                .static_links_emitted
                .fetch_add(added_static, Ordering::Relaxed);
        }
        if added_dynamic > 0 {
            stripe
                .dynamic_links_emitted
                .fetch_add(added_dynamic, Ordering::Relaxed);
        }
        if has_existing_merge {
            stripe.merged_existing.fetch_add(1, Ordering::Relaxed);
        }
        Status::Continue
    }

    /// Aggregates a point-in-time telemetry snapshot across all 32 atomic stripes.
    ///
    /// # Returns
    ///
    /// - `LinkPreloadMetricsSnapshot` - Summed telemetry counters.
    #[must_use]
    pub fn metrics_snapshot(&self) -> LinkPreloadMetricsSnapshot {
        let Self { inner } = self;
        let mut snap: LinkPreloadMetricsSnapshot = LinkPreloadMetricsSnapshot::default();
        for stripe in inner.telemetry.iter() {
            snap.total_requests += stripe.total_requests.load(Ordering::Relaxed);
            snap.responses_enriched += stripe.responses_enriched.load(Ordering::Relaxed);
            snap.static_links_emitted += stripe.static_links_emitted.load(Ordering::Relaxed);
            snap.dynamic_links_emitted += stripe.dynamic_links_emitted.load(Ordering::Relaxed);
            snap.skipped_status += stripe.skipped_status.load(Ordering::Relaxed);
            snap.skipped_content_type += stripe.skipped_content_type.load(Ordering::Relaxed);
            snap.sanitized_rejected += stripe.sanitized_rejected.load(Ordering::Relaxed);
            snap.merged_existing += stripe.merged_existing.load(Ordering::Relaxed);
        }
        snap
    }
}

/// Inherent implementation of [`LinkPreloadPlugin`].
impl LinkPreloadPlugin {
    /// Compiles and installs the global [`LinkPreloadEngine`] once per process.
    ///
    /// # Arguments
    ///
    /// - `LinkPreloadConfig` - Declarative plugin configuration.
    ///
    /// # Returns
    ///
    /// - `Result<LinkPreloadEngine, LinkPreloadError>` - Handle to the active engine, or an error.
    pub fn init(config: LinkPreloadConfig) -> Result<LinkPreloadEngine, LinkPreloadError> {
        let engine: LinkPreloadEngine = LinkPreloadEngine::compile(config)?;
        GLOBAL_LINK_PRELOAD_ENGINE
            .set(engine.clone())
            .map_err(|_| LinkPreloadError::AlreadyInitialized)?;
        Ok(engine)
    }

    /// Returns a reference to the globally installed engine, if [`LinkPreloadPlugin::init`] was called.
    ///
    /// # Returns
    ///
    /// - `Option<&'static LinkPreloadEngine>` - Global engine reference, or `None`.
    #[inline(always)]
    #[must_use]
    pub fn engine() -> Option<&'static LinkPreloadEngine> {
        GLOBAL_LINK_PRELOAD_ENGINE.get()
    }

    /// Returns aggregated telemetry from the global engine, or zeros when uninitialized.
    ///
    /// # Returns
    ///
    /// - `LinkPreloadMetricsSnapshot` - Telemetry counter snapshot.
    #[must_use]
    pub fn metrics_snapshot() -> LinkPreloadMetricsSnapshot {
        match Self::engine() {
            Some(engine) => engine.metrics_snapshot(),
            None => LinkPreloadMetricsSnapshot::default(),
        }
    }

    /// Validates, formats, and appends one dynamic RFC 8288 link to the current request [`Context`].
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    /// - `LinkEntry` - Link entry to attach to the response.
    ///
    /// # Returns
    ///
    /// - `Result<bool, LinkPreloadError>` - `Ok(true)` if newly added, `Ok(false)` if already queued, or a sanitization error.
    pub fn add_link(ctx: &mut Context, entry: LinkEntry) -> Result<bool, LinkPreloadError> {
        let formatted: String = match entry.format_rfc8288() {
            Ok(s) => s,
            Err(err) => {
                if let Some(engine) = Self::engine() {
                    engine
                        .stripe()
                        .sanitized_rejected
                        .fetch_add(1, Ordering::Relaxed);
                }
                return Err(err);
            }
        };
        let mut queued: Vec<String> = ctx
            .try_get_attribute(ATTR_DYNAMIC_LINKS)
            .unwrap_or_default();
        if queued
            .iter()
            .any(|existing: &String| existing == &formatted)
        {
            return Ok(false);
        }
        queued.push(formatted);
        let _: &mut Context = ctx.set_attribute(ATTR_DYNAMIC_LINKS, queued);
        Ok(true)
    }

    /// Attaches standard RFC 8288 pagination links (`first`, `prev`, `next`, `last`) to the current [`Context`].
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    /// - `Option<&str>` - Optional `rel=first` page URI.
    /// - `Option<&str>` - Optional `rel=prev` page URI.
    /// - `Option<&str>` - Optional `rel=next` page URI.
    /// - `Option<&str>` - Optional `rel=last` page URI.
    ///
    /// # Returns
    ///
    /// - `Result<usize, LinkPreloadError>` - Number of pagination links queued, or a validation error.
    pub fn set_pagination_links(
        ctx: &mut Context,
        first: Option<&str>,
        prev: Option<&str>,
        next: Option<&str>,
        last: Option<&str>,
    ) -> Result<usize, LinkPreloadError> {
        let pairs: [(Option<&str>, LinkRelation); 4] = [
            (first, LinkRelation::First),
            (prev, LinkRelation::Prev),
            (next, LinkRelation::Next),
            (last, LinkRelation::Last),
        ];
        let mut added: usize = 0;
        for (uri_opt, rel) in pairs {
            if let Some(uri) = uri_opt
                && Self::add_link(ctx, LinkEntry::new(uri, rel))?
            {
                added += 1;
            }
        }
        Ok(added)
    }

    /// Reads parsed incoming RFC 8288 `Link` entries stored by [`LinkPreloadRequestHook`].
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<Vec<ParsedIncomingLink>>` - Parsed incoming links, if present.
    #[must_use]
    pub fn incoming_links(ctx: &Context) -> Option<Vec<ParsedIncomingLink>> {
        ctx.try_get_attribute(ATTR_INCOMING_LINKS)
    }
}

/// Implements [`ServerHook`] for [`LinkPreloadRequestHook`] (`#[request_middleware(-66)]`).
impl ServerHook for LinkPreloadRequestHook {
    /// Executes the zero-future synchronous request fast path when initialized.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane connection stream.
    /// - `&mut Context` - Active Hyperlane context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        match GLOBAL_LINK_PRELOAD_ENGINE.get() {
            Some(engine) => Some(engine.process_request_sync(ctx)),
            None => Some(Status::Continue),
        }
    }

    /// Constructs a stateless request hook instance.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane connection stream.
    /// - `&mut Context` - Active Hyperlane context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    #[inline(always)]
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Asynchronous fallback delegating to [`Self::try_handle_sync`].
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active Hyperlane connection stream.
    /// - `&mut Context` - Active Hyperlane context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always [`Status::Continue`].
    #[inline(always)]
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let _: Option<Status> = Self::try_handle_sync(stream, ctx);
        Status::Continue
    }
}

/// Implements [`ServerHook`] for [`LinkPreloadResponseHook`] (`#[response_middleware(-44)]`).
impl ServerHook for LinkPreloadResponseHook {
    /// Executes the zero-future synchronous response fast path when initialized.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane connection stream.
    /// - `&mut Context` - Active Hyperlane context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        match GLOBAL_LINK_PRELOAD_ENGINE.get() {
            Some(engine) => Some(engine.process_response_sync(ctx)),
            None => Some(Status::Continue),
        }
    }

    /// Constructs a stateless response hook instance.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane connection stream.
    /// - `&mut Context` - Active Hyperlane context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    #[inline(always)]
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Asynchronous fallback delegating to [`Self::try_handle_sync`].
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active Hyperlane connection stream.
    /// - `&mut Context` - Active Hyperlane context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always [`Status::Continue`].
    #[inline(always)]
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let _: Option<Status> = Self::try_handle_sync(stream, ctx);
        Status::Continue
    }
}
