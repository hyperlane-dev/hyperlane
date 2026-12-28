use super::*;

/// Formats [`I18nError`] into a human-readable diagnostic string.
impl Display for I18nError {
    /// Writes the diagnostic error message into `formatter`.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Destination formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptySupportedLocales => formatter.write_str(ERR_EMPTY_SUPPORTED_LOCALES),
            Self::InvalidLocaleTag(tag) => {
                write!(formatter, "{ERR_INVALID_LOCALE_TAG_PREFIX}{tag}")
            }
            Self::DefaultLocaleNotSupported(tag) => {
                write!(formatter, "{ERR_DEFAULT_NOT_SUPPORTED_PREFIX}{tag}")
            }
            Self::InvalidHeaderName(name) => {
                write!(formatter, "{ERR_INVALID_HEADER_NAME_PREFIX}{name}")
            }
            Self::InvalidParamName(name) => {
                write!(formatter, "{ERR_INVALID_PARAM_NAME_PREFIX}{name}")
            }
            Self::InvalidPath(path) => write!(formatter, "{ERR_INVALID_PATH_PREFIX}{path}"),
            Self::DuplicateSource(src) => {
                write!(formatter, "{ERR_DUPLICATE_SOURCE_PREFIX}{}", src.as_label())
            }
            Self::EmptySourceOrder => formatter.write_str(ERR_EMPTY_SOURCE_ORDER),
            Self::InvalidMaxHeaderBytes => formatter.write_str(ERR_INVALID_MAX_HEADER_BYTES),
            Self::InvalidMaxHeaderTokens => formatter.write_str(ERR_INVALID_MAX_HEADER_TOKENS),
            Self::AlreadyInitialized => formatter.write_str(ERR_ALREADY_INITIALIZED),
        }
    }
}

/// Marks [`I18nError`] as a standard error type.
impl Error for I18nError {}

/// Inherent helpers for [`LocaleSource`].
impl LocaleSource {
    /// Returns the canonical lowercase label for this locale source.
    ///
    /// # Returns
    ///
    /// - `&'static str` - Static ASCII label (`query`, `cookie`, `header`, `accept-language`, or `default`).
    #[inline(always)]
    pub const fn as_label(self) -> &'static str {
        match self {
            Self::Query => LABEL_SOURCE_QUERY,
            Self::Cookie => LABEL_SOURCE_COOKIE,
            Self::Header => LABEL_SOURCE_HEADER,
            Self::AcceptLanguage => LABEL_SOURCE_ACCEPT_LANGUAGE,
            Self::Default => LABEL_SOURCE_DEFAULT,
        }
    }
}

/// Inherent helpers for [`LocaleDirection`].
impl LocaleDirection {
    /// Returns the canonical lowercase HTML `dir` attribute label (`ltr` or `rtl`).
    ///
    /// # Returns
    ///
    /// - `&'static str` - `"ltr"` or `"rtl"`.
    #[inline(always)]
    pub const fn as_label(self) -> &'static str {
        match self {
            Self::Ltr => LABEL_DIRECTION_LTR,
            Self::Rtl => LABEL_DIRECTION_RTL,
        }
    }
}

/// Inherent helpers for [`LocaleMatchKind`].
impl LocaleMatchKind {
    /// Returns the canonical lowercase label for this match specificity tier.
    ///
    /// # Returns
    ///
    /// - `&'static str` - Static ASCII label (`exact`, `language-script`, `language-region`, `base-language`, or `fallback`).
    #[inline(always)]
    pub const fn as_label(self) -> &'static str {
        match self {
            Self::Exact => LABEL_MATCH_EXACT,
            Self::LanguageScript => LABEL_MATCH_LANGUAGE_SCRIPT,
            Self::LanguageRegion => LABEL_MATCH_LANGUAGE_REGION,
            Self::BaseLanguage => LABEL_MATCH_BASE_LANGUAGE,
            Self::Fallback => LABEL_MATCH_FALLBACK,
        }
    }

    /// Returns the numeric specificity rank used to break quality ties during `Accept-Language` selection.
    ///
    /// # Returns
    ///
    /// - `u8` - Higher rank indicates a more specific BCP-47 match.
    #[inline(always)]
    pub(crate) const fn rank(self) -> u8 {
        match self {
            Self::Exact => RANK_EXACT,
            Self::LanguageScript => RANK_LANGUAGE_SCRIPT,
            Self::LanguageRegion => RANK_LANGUAGE_REGION,
            Self::BaseLanguage => RANK_BASE_LANGUAGE,
            Self::Fallback => RANK_FALLBACK,
        }
    }
}

/// Default enterprise-safe configuration for [`I18nConfig`].
impl Default for I18nConfig {
    /// Constructs a default [`I18nConfig`] supporting `en`, resolving `Query -> Cookie -> Header -> AcceptLanguage -> Default`.
    ///
    /// # Returns
    ///
    /// - `Self` - Default i18n configuration.
    fn default() -> Self {
        Self {
            mode: I18nMode::Enforce,
            supported_locales: vec![DEFAULT_LOCALE.to_owned()],
            default_locale: DEFAULT_LOCALE.to_owned(),
            source_order: vec![
                LocaleSource::Query,
                LocaleSource::Cookie,
                LocaleSource::Header,
                LocaleSource::AcceptLanguage,
            ],
            query_param: DEFAULT_QUERY_PARAM.to_owned(),
            cookie_name: DEFAULT_COOKIE_NAME.to_owned(),
            custom_header: DEFAULT_CUSTOM_HEADER.to_owned(),
            propagate_request_headers: true,
            request_locale_header: DEFAULT_REQUEST_LOCALE_HEADER.to_owned(),
            request_direction_header: DEFAULT_REQUEST_DIRECTION_HEADER.to_owned(),
            set_content_language: true,
            inject_vary: true,
            max_header_bytes: DEFAULT_MAX_HEADER_BYTES,
            max_header_tokens: DEFAULT_MAX_HEADER_TOKENS,
            excluded_paths: Vec::new(),
            excluded_prefixes: Vec::new(),
            excluded_methods: Vec::new(),
        }
    }
}

/// Fluent builder helpers for [`I18nConfig`].
impl I18nConfig {
    /// Sets the operating mode (`Enforce` or `Monitor`).
    ///
    /// # Arguments
    ///
    /// - `I18nMode` - Desired operating mode.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_mode(mut self, mode: I18nMode) -> Self {
        self.set_mode(mode);
        self
    }

    /// Replaces the ordered list of supported BCP-47 locale tags.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator yielding BCP-47 locale tag strings.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_supported_locales<I, S>(mut self, locales: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let list: Vec<String> = locales.into_iter().map(Into::into).collect();
        self.set_supported_locales(list);
        self
    }

    /// Appends a single supported BCP-47 locale tag.
    ///
    /// # Arguments
    ///
    /// - `S` - BCP-47 locale tag convertible into `String`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_supported_locale<S>(mut self, locale: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_supported_locales().push(locale.into());
        self
    }

    /// Sets the default fallback BCP-47 locale tag.
    ///
    /// # Arguments
    ///
    /// - `S` - Default locale tag convertible into `String`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_default_locale<S>(mut self, locale: S) -> Self
    where
        S: Into<String>,
    {
        self.set_default_locale(locale.into());
        self
    }

    /// Replaces the ordered precedence of locale resolution sources.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator yielding [`LocaleSource`] items.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_source_order<I>(mut self, sources: I) -> Self
    where
        I: IntoIterator<Item = LocaleSource>,
    {
        self.set_source_order(sources.into_iter().collect());
        self
    }

    /// Sets the query parameter name inspected for [`LocaleSource::Query`].
    ///
    /// # Arguments
    ///
    /// - `S` - Query parameter name.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_query_param<S>(mut self, name: S) -> Self
    where
        S: Into<String>,
    {
        self.set_query_param(name.into());
        self
    }

    /// Sets the HTTP cookie name inspected for [`LocaleSource::Cookie`].
    ///
    /// # Arguments
    ///
    /// - `S` - Cookie name.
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

    /// Sets the custom HTTP request header inspected for [`LocaleSource::Header`].
    ///
    /// # Arguments
    ///
    /// - `S` - Header name.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_custom_header<S>(mut self, name: S) -> Self
    where
        S: Into<String>,
    {
        self.set_custom_header(name.into());
        self
    }

    /// Enables or disables propagating resolved locale and direction headers onto incoming requests.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to stamp `request_locale_header` and `request_direction_header`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_propagate_request_headers(mut self, enabled: bool) -> Self {
        self.set_propagate_request_headers(enabled);
        self
    }

    /// Sets the request header name populated with the resolved locale tag.
    ///
    /// # Arguments
    ///
    /// - `S` - Header name.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_request_locale_header<S>(mut self, name: S) -> Self
    where
        S: Into<String>,
    {
        self.set_request_locale_header(name.into());
        self
    }

    /// Sets the request header name populated with the resolved writing direction (`ltr`/`rtl`).
    ///
    /// # Arguments
    ///
    /// - `S` - Header name.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_request_direction_header<S>(mut self, name: S) -> Self
    where
        S: Into<String>,
    {
        self.set_request_direction_header(name.into());
        self
    }

    /// Enables or disables emitting `Content-Language` on outgoing responses.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to set `Content-Language` when absent.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_set_content_language(mut self, enabled: bool) -> Self {
        self.set_set_content_language(enabled);
        self
    }

    /// Enables or disables merging `Vary: Accept-Language` on outgoing responses.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to merge `Accept-Language` into `Vary`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_inject_vary(mut self, enabled: bool) -> Self {
        self.set_inject_vary(enabled);
        self
    }

    /// Sets the maximum `Accept-Language` header byte length inspected.
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum byte length (`>= 1`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_header_bytes(mut self, limit: usize) -> Self {
        self.set_max_header_bytes(limit);
        self
    }

    /// Sets the maximum comma-separated `Accept-Language` ranges scanned per request.
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum token count (`>= 1`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_header_tokens(mut self, limit: usize) -> Self {
        self.set_max_header_tokens(limit);
        self
    }

    /// Adds an exact request path excluded from locale resolution.
    ///
    /// # Arguments
    ///
    /// - `S` - Route path starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_excluded_path<S>(mut self, path: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_excluded_paths().push(path.into());
        self
    }

    /// Adds a segment-bounded path prefix excluded from locale resolution.
    ///
    /// # Arguments
    ///
    /// - `S` - Route prefix starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_excluded_prefix<S>(mut self, prefix: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_excluded_prefixes().push(prefix.into());
        self
    }

    /// Adds an HTTP method excluded from locale resolution.
    ///
    /// # Arguments
    ///
    /// - `Method` - HTTP method to exclude.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_excluded_method(mut self, method: Method) -> Self {
        self.get_mut_excluded_methods().push(method);
        self
    }
}

/// Inherent construction helpers for [`I18nCatalogBuilder`].
impl I18nCatalogBuilder {
    /// Creates an [`I18nCatalogBuilder`] rooted at `default_locale`.
    ///
    /// # Arguments
    ///
    /// - `S` - Fallback BCP-47 locale tag.
    ///
    /// # Returns
    ///
    /// - `Self` - Empty catalog builder.
    pub fn new<S>(default_locale: S) -> Self
    where
        S: Into<String>,
    {
        Self {
            default_locale: default_locale.into(),
            entries: Vec::new(),
        }
    }

    /// Inserts a single `(locale, key, message)` translation entry.
    ///
    /// # Arguments
    ///
    /// - `L` - BCP-47 locale tag.
    /// - `K` - Message key.
    /// - `M` - Localized message text.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated catalog builder.
    pub fn insert<L, K, M>(mut self, locale: L, key: K, message: M) -> Self
    where
        L: Into<String>,
        K: Into<String>,
        M: Into<String>,
    {
        let Self { entries, .. } = &mut self;
        entries.push((locale.into(), key.into(), message.into()));
        self
    }

    /// Inserts multiple `(key, message)` pairs for a single `locale`.
    ///
    /// # Arguments
    ///
    /// - `L` - BCP-47 locale tag.
    /// - `I` - Iterator yielding `(key, message)` pairs.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated catalog builder.
    pub fn insert_many<L, I, K, M>(mut self, locale: L, pairs: I) -> Self
    where
        L: Into<String>,
        I: IntoIterator<Item = (K, M)>,
        K: Into<String>,
        M: Into<String>,
    {
        let loc: String = locale.into();
        let Self { entries, .. } = &mut self;
        for (k, m) in pairs {
            entries.push((loc.clone(), k.into(), m.into()));
        }
        self
    }

    /// Compiles all staged messages into a frozen zero-copy [`I18nCatalog`] with precomputed BCP-47 fallback chains.
    ///
    /// # Returns
    ///
    /// - `Result<I18nCatalog, I18nError>` - Compiled message catalog or validation error.
    pub fn build(self) -> Result<I18nCatalog, I18nError> {
        let Self {
            default_locale,
            entries,
        } = self;
        let default_parsed: ParsedBcp47 = parse_bcp47_tag(default_locale.as_str())?;
        let mut parsed_locales: Vec<ParsedBcp47> = Vec::new();
        let mut message_maps: Vec<HashMapXxHash3_64<String, String>> = Vec::new();
        let mut exact_map: HashMapXxHash3_64<String, usize> =
            HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
        let mut lang_script_map: HashMapXxHash3_64<String, usize> =
            HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
        let mut lang_region_map: HashMapXxHash3_64<String, usize> =
            HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
        let mut base_lang_map: HashMapXxHash3_64<String, usize> =
            HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
        let default_lower: String = default_parsed.lower.clone();
        let _: Option<usize> = exact_map.insert(default_lower.clone(), 0);
        if let Some(ref ls) = default_parsed.lang_script_key {
            let _: &mut usize = lang_script_map.entry(ls.clone()).or_insert(0);
        }
        if let Some(ref lr) = default_parsed.lang_region_key {
            let _: &mut usize = lang_region_map.entry(lr.clone()).or_insert(0);
        }
        let _: &mut usize = base_lang_map
            .entry(default_parsed.language.clone())
            .or_insert(0);
        parsed_locales.push(default_parsed);
        message_maps.push(HashMapXxHash3_64Factory::hash_map_xx_hash3_64());
        for (raw_loc, key, msg) in entries {
            let parsed: ParsedBcp47 = parse_bcp47_tag(raw_loc.as_str())?;
            let loc_idx: usize = if let Some(&existing) = exact_map.get(parsed.lower.as_str()) {
                existing
            } else {
                let next_idx: usize = parsed_locales.len();
                let _: Option<usize> = exact_map.insert(parsed.lower.clone(), next_idx);
                if let Some(ref ls) = parsed.lang_script_key {
                    let _: &mut usize = lang_script_map.entry(ls.clone()).or_insert(next_idx);
                }
                if let Some(ref lr) = parsed.lang_region_key {
                    let _: &mut usize = lang_region_map.entry(lr.clone()).or_insert(next_idx);
                }
                let _: &mut usize = base_lang_map
                    .entry(parsed.language.clone())
                    .or_insert(next_idx);
                parsed_locales.push(parsed);
                message_maps.push(HashMapXxHash3_64Factory::hash_map_xx_hash3_64());
                next_idx
            };
            let _: Option<String> = message_maps[loc_idx].insert(key, msg);
        }
        let mut canonical_pairs: Vec<CanonicalLocaleEntry> =
            if parsed_locales.len() <= LOCALE_SMALL_TABLE_MAX {
                Vec::with_capacity(parsed_locales.len())
            } else {
                Vec::new()
            };
        let mut compiled: Vec<CompiledCatalogLocale> = Vec::with_capacity(parsed_locales.len());
        for (idx, (parsed, messages)) in parsed_locales.into_iter().zip(message_maps).enumerate() {
            if canonical_pairs.capacity() > 0 {
                canonical_pairs.push(CanonicalLocaleEntry {
                    canonical: Box::from(parsed.canonical.as_str()),
                    idx,
                });
            }
            let mut chain: Vec<usize> = Vec::with_capacity(5);
            chain.push(idx);
            if let Some(ref ls) = parsed.lang_script_key {
                let cand: usize = lang_script_map[ls.as_str()];
                if !chain.contains(&cand) {
                    chain.push(cand);
                }
            }
            if let Some(ref lr) = parsed.lang_region_key {
                let cand: usize = lang_region_map[lr.as_str()];
                if !chain.contains(&cand) {
                    chain.push(cand);
                }
            }
            if let Some(&cand) = exact_map.get(parsed.language.as_str()) {
                if !chain.contains(&cand) {
                    chain.push(cand);
                }
            } else {
                let cand: usize = base_lang_map[parsed.language.as_str()];
                if !chain.contains(&cand) {
                    chain.push(cand);
                }
            }
            if !chain.contains(&0) {
                chain.push(0);
            }
            compiled.push(CompiledCatalogLocale {
                messages,
                fallback_chain: chain.into_boxed_slice(),
            });
        }
        let canonical_small: Box<[CanonicalLocaleEntry]> = canonical_pairs.into_boxed_slice();
        Ok(I18nCatalog {
            inner: Arc::new(I18nCatalogInner {
                locales: compiled.into_boxed_slice(),
                canonical_small,
                exact_map,
                lang_script_map,
                lang_region_map,
                base_lang_map,
                default_idx: 0,
            }),
        })
    }
}

/// Inherent lookup and template rendering methods for [`I18nCatalog`].
impl I18nCatalog {
    /// Resolves a raw BCP-47 locale tag to its starting catalog locale index without heap allocation.
    ///
    /// # Arguments
    ///
    /// - `&str` - Client or resolved BCP-47 tag.
    ///
    /// # Returns
    ///
    /// - `usize` - Starting index in `locales` (falls back to `default_idx`).
    #[inline]
    fn resolve_locale_index(&self, locale: &str) -> usize {
        let Self { inner } = self;
        let lb: &[u8] = locale.as_bytes();
        let llen: usize = lb.len();
        for entry in &inner.canonical_small {
            let eb: &[u8] = entry.canonical.as_bytes();
            if eb.len() == llen && eb == lb {
                return entry.idx;
            }
        }
        let mut norm_buf: MaybeUninit<[u8; MAX_BCP47_TAG_BYTES]> = MaybeUninit::uninit();
        let Some(norm) = normalize_tag_stack(locale.as_bytes(), &mut norm_buf) else {
            return inner.default_idx;
        };
        if let Some(&idx) = inner.exact_map.get(norm) {
            return idx;
        }
        let (lang, opt_script, opt_region): (&str, Option<&str>, Option<&str>) =
            split_normalized_subtags(norm);
        let mut pair_buf: MaybeUninit<[u8; MAX_BCP47_TAG_BYTES]> = MaybeUninit::uninit();
        if let Some(script) = opt_script {
            let ls: &str = join_pair_stack(lang, script, &mut pair_buf);
            if let Some(&idx) = inner.lang_script_map.get(ls) {
                return idx;
            }
        }
        if let Some(region) = opt_region {
            let lr: &str = join_pair_stack(lang, region, &mut pair_buf);
            if let Some(&idx) = inner.lang_region_map.get(lr) {
                return idx;
            }
        }
        if let Some(&idx) = inner.exact_map.get(lang) {
            return idx;
        }
        if let Some(&idx) = inner.base_lang_map.get(lang) {
            return idx;
        }
        inner.default_idx
    }

    /// Looks up `key` for `locale` traversing the precomputed BCP-47 fallback chain with zero heap allocations.
    ///
    /// # Arguments
    ///
    /// - `&str` - Requested BCP-47 locale tag.
    /// - `&str` - Message key.
    ///
    /// # Returns
    ///
    /// - `Option<&str>` - Borrowed localized message string, or `None` when missing across the entire chain.
    #[inline]
    pub fn translate(&self, locale: &str, key: &str) -> Option<&str> {
        let Self { inner } = self;
        let start_idx: usize = self.resolve_locale_index(locale);
        for &loc_idx in inner.locales[start_idx].fallback_chain.iter() {
            if let Some(msg) = inner.locales[loc_idx].messages.get(key) {
                return Some(msg.as_str());
            }
        }
        None
    }

    /// Looks up `key` for a [`ResolvedLocale`] using its canonical BCP-47 tag.
    ///
    /// # Arguments
    ///
    /// - `&ResolvedLocale` - Negotiated request locale.
    /// - `&str` - Message key.
    ///
    /// # Returns
    ///
    /// - `Option<&str>` - Borrowed localized message string, if present.
    #[inline(always)]
    pub fn translate_for(&self, resolved: &ResolvedLocale, key: &str) -> Option<&str> {
        self.translate(resolved.get_tag().as_str(), key)
    }

    /// Looks up `key` for `locale`, returning `fallback` if no translation exists in the fallback chain.
    ///
    /// # Arguments
    ///
    /// - `&'a self` - Shared reference to self.
    /// - `&str` - Requested BCP-47 locale tag.
    /// - `&str` - Message key.
    /// - `&'a str` - Default text returned when missing.
    ///
    /// # Returns
    ///
    /// - `&'a str` - Resolved localized message or `fallback`.
    #[inline(always)]
    pub fn translate_or<'a>(&'a self, locale: &str, key: &str, fallback: &'a str) -> &'a str {
        self.translate(locale, key).unwrap_or(fallback)
    }

    /// Looks up `key` for `locale` and substitutes `{name}` placeholders from `args`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Requested BCP-47 locale tag.
    /// - `&str` - Message key.
    /// - `&[(&str, &str)]` - Named placeholder substitutions.
    ///
    /// # Returns
    ///
    /// - `Option<String>` - Rendered localized string, or `None` when `key` is missing.
    pub fn format(&self, locale: &str, key: &str, args: &[(&str, &str)]) -> Option<String> {
        let template: &str = self.translate(locale, key)?;
        Some(format_template_args(template, args))
    }

    /// Returns the number of distinct locales compiled into this catalog.
    ///
    /// # Returns
    ///
    /// - `usize` - Compiled locale count.
    #[inline(always)]
    pub fn locale_count(&self) -> usize {
        let Self { inner } = self;
        inner.locales.len()
    }

    /// Returns the number of direct message keys stored in `locale` (excluding fallback entries).
    ///
    /// # Arguments
    ///
    /// - `&str` - BCP-47 locale tag.
    ///
    /// # Returns
    ///
    /// - `usize` - Direct message count for `locale`, or `0` if `locale` is not registered.
    pub fn key_count(&self, locale: &str) -> usize {
        let Self { inner } = self;
        let mut norm_buf: MaybeUninit<[u8; MAX_BCP47_TAG_BYTES]> = MaybeUninit::uninit();
        let Some(norm) = normalize_tag_stack(locale.as_bytes(), &mut norm_buf) else {
            return 0;
        };
        inner
            .exact_map
            .get(norm)
            .map(|&idx: &usize| inner.locales[idx].messages.len())
            .unwrap_or(0)
    }
}

/// Internal lookup and helper methods for [`I18nEngineInner`].
impl I18nEngineInner {
    /// Constructs a [`ResolvedLocale`] from compiled locale index `idx` with source metadata.
    ///
    /// # Arguments
    ///
    /// - `usize` - Index inside `self.locales`.
    /// - `LocaleSource` - Source that matched this locale.
    /// - `LocaleMatchKind` - Specificity tier of the match.
    /// - `u16` - Fixed-point quality score (`0..=1000`).
    ///
    /// # Returns
    ///
    /// - `ResolvedLocale` - Materialized locale descriptor.
    #[inline]
    pub(crate) fn build_resolved(
        &self,
        idx: usize,
        source: LocaleSource,
        match_kind: LocaleMatchKind,
        quality: u16,
    ) -> ResolvedLocale {
        let Self { locales, .. } = self;
        let entry: &CompiledLocale = &locales[idx];
        ResolvedLocale {
            tag: entry.canonical.clone(),
            language: entry.language.clone(),
            script: entry.script.clone(),
            region: entry.region.clone(),
            direction: entry.direction,
            source,
            match_kind,
            quality,
        }
    }

    /// Checks whether `(path, method)` is excluded from locale resolution.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    /// - `&Method` - Incoming HTTP request method.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the request must be bypassed.
    #[inline(always)]
    pub(crate) fn is_excluded(&self, path: &str, method: &Method) -> bool {
        let Self {
            has_exclusions,
            excluded_methods_mask,
            excluded_paths_small,
            excluded_paths_set,
            excluded_path_mask,
            excluded_path_len_mask,
            excluded_path_min_len,
            excluded_path_max_len,
            excluded_path_has_root,
            excluded_prefixes,
            excluded_prefix_mask,
            excluded_prefix_min_len,
            excluded_prefix_has_root,
            ..
        } = self;
        if !*has_exclusions {
            return false;
        }
        if (*excluded_methods_mask & method_to_bit(method)) != 0 {
            return true;
        }
        let pb: &[u8] = path.as_bytes();
        let plen: usize = pb.len();
        if *excluded_path_has_root && plen == 1 && pb[0] == BYTE_SLASH {
            return true;
        }
        if plen >= *excluded_path_min_len
            && plen <= *excluded_path_max_len
            && (*excluded_path_len_mask & len_bit(plen)) != 0
            && mask256_contains(excluded_path_mask, pb[1])
        {
            if let Some(set) = excluded_paths_set {
                if set.contains(path) {
                    return true;
                }
            } else if excluded_paths_small
                .iter()
                .any(|exact: &String| exact.as_bytes() == pb)
            {
                return true;
            }
        }
        if !excluded_prefixes.is_empty() {
            if *excluded_prefix_has_root {
                return true;
            }
            if plen >= *excluded_prefix_min_len && mask256_contains(excluded_prefix_mask, pb[1]) {
                for prefix in excluded_prefixes.iter() {
                    if matches_segment_prefix(path, prefix.as_str()) {
                        return true;
                    }
                }
            }
        }
        false
    }

    /// Matches a raw client BCP-47 tag slice against compiled locale maps in exact -> script -> region -> base order.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Raw client language tag bytes.
    ///
    /// # Returns
    ///
    /// - `Option<(usize, LocaleMatchKind)>` - Matched locale index and specificity tier, or `None`.
    #[inline]
    pub(crate) fn match_tag_bytes(&self, raw: &[u8]) -> Option<(usize, LocaleMatchKind)> {
        let Self {
            exact_small,
            exact_map,
            lang_script_map,
            lang_region_map,
            base_lang_map,
            ..
        } = self;
        let raw_len: usize = raw.len();
        if !exact_small.is_empty() && raw_len > 0 && raw_len <= MAX_BCP47_TAG_BYTES {
            for entry in exact_small.iter() {
                let c_bytes: &[u8] = entry.canonical.as_bytes();
                if c_bytes.len() == raw_len && (c_bytes == raw || entry.lower.as_bytes() == raw) {
                    return Some((entry.idx, LocaleMatchKind::Exact));
                }
            }
        }
        let mut norm_buf: MaybeUninit<[u8; MAX_BCP47_TAG_BYTES]> = MaybeUninit::uninit();
        let norm: &str = normalize_tag_stack(raw, &mut norm_buf)?;
        if !exact_small.is_empty() {
            let norm_bytes: &[u8] = norm.as_bytes();
            let norm_len: usize = norm_bytes.len();
            for entry in exact_small.iter() {
                if entry.lower.len() == norm_len && entry.lower.as_bytes() == norm_bytes {
                    return Some((entry.idx, LocaleMatchKind::Exact));
                }
            }
        } else if let Some(&idx) = exact_map.get(norm) {
            return Some((idx, LocaleMatchKind::Exact));
        }
        let (lang, opt_script, opt_region): (&str, Option<&str>, Option<&str>) =
            split_normalized_subtags(norm);
        let mut pair_buf: MaybeUninit<[u8; MAX_BCP47_TAG_BYTES]> = MaybeUninit::uninit();
        if !lang_script_map.is_empty()
            && let Some(script) = opt_script
        {
            let ls: &str = join_pair_stack(lang, script, &mut pair_buf);
            if let Some(&idx) = lang_script_map.get(ls) {
                return Some((idx, LocaleMatchKind::LanguageScript));
            }
        }
        if let Some(region) = opt_region {
            let lr: &str = join_pair_stack(lang, region, &mut pair_buf);
            if let Some(&idx) = lang_region_map.get(lr) {
                return Some((idx, LocaleMatchKind::LanguageRegion));
            }
        }
        if lang.len() != norm.len()
            && let Some(&idx) = exact_map.get(lang)
        {
            return Some((idx, LocaleMatchKind::BaseLanguage));
        }
        if let Some(&idx) = base_lang_map.get(lang) {
            return Some((idx, LocaleMatchKind::BaseLanguage));
        }
        None
    }

    /// Evaluates an `Accept-Language` header in a single zero-alloc SIMD pass, returning `(best_match, had_invalid)`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Raw `Accept-Language` header value.
    ///
    /// # Returns
    ///
    /// - `(Option<(usize, LocaleMatchKind, u16)>, bool)` - Best `(locale_idx, match_kind, quality)` and invalid-header flag.
    #[inline]
    pub(crate) fn evaluate_accept_language(
        &self,
        header: &str,
    ) -> (Option<(usize, LocaleMatchKind, u16)>, bool) {
        let Self {
            default_idx,
            max_header_bytes,
            max_header_tokens,
            ..
        } = self;
        let bytes: &[u8] = header.as_bytes();
        if bytes.len() > *max_header_bytes {
            return (None, true);
        }
        if !has_comma_or_semi_simd(bytes) {
            let trimmed: &[u8] = trim_ows(bytes);
            if trimmed.is_empty() {
                return (None, false);
            }
            if trimmed == WILDCARD_TOKEN.as_bytes() {
                return (
                    Some((*default_idx, LocaleMatchKind::Fallback, MAX_QUALITY_VALUE)),
                    false,
                );
            }
            if let Some((idx, kind)) = self.match_tag_bytes(trimmed) {
                return (Some((idx, kind, MAX_QUALITY_VALUE)), false);
            }
            return (None, false);
        }
        let mut best: Option<(usize, LocaleMatchKind, u16)> = None;
        let mut had_invalid: bool = false;
        let mut rest: &[u8] = bytes;
        let mut token_count: usize = 0;
        loop {
            let (item, next_rest): (&[u8], &[u8]) = match find_byte_simd(rest, BYTE_COMMA) {
                Some(pos) => (&rest[..pos], &rest[pos + 1..]),
                None => (rest, &[]),
            };
            let trimmed: &[u8] = trim_ows(item);
            if !trimmed.is_empty() {
                token_count += 1;
                if token_count > *max_header_tokens {
                    had_invalid = true;
                    break;
                }
                match parse_weighted_language(trimmed) {
                    Ok((range, q_val)) => {
                        if q_val > ZERO_QUALITY_VALUE {
                            let candidate: Option<(usize, LocaleMatchKind)> =
                                if range == WILDCARD_TOKEN.as_bytes() {
                                    Some((*default_idx, LocaleMatchKind::Fallback))
                                } else {
                                    self.match_tag_bytes(range)
                                };
                            if let Some((cand_idx, cand_kind)) = candidate {
                                let is_better: bool = match best {
                                    None => true,
                                    Some((best_idx, best_kind, best_q)) => {
                                        q_val > best_q
                                            || (q_val == best_q
                                                && (cand_kind.rank() > best_kind.rank()
                                                    || (cand_kind.rank() == best_kind.rank()
                                                        && cand_idx < best_idx)))
                                    }
                                };
                                if is_better {
                                    best = Some((cand_idx, cand_kind, q_val));
                                }
                            }
                        }
                    }
                    Err(()) => {
                        had_invalid = true;
                    }
                }
            }
            if next_rest.is_empty() {
                break;
            }
            rest = next_rest;
        }
        (best, had_invalid)
    }

    /// Resolves `request` across the configured `source_order`, returning `((idx, source, match_kind, quality), had_invalid)` with zero allocations.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    ///
    /// # Returns
    ///
    /// - `((usize, LocaleSource, LocaleMatchKind, u16), bool)` - Matched locale tuple and invalid-header flag.
    pub(crate) fn resolve_non_excluded_raw(
        &self,
        request: &Request,
    ) -> ((usize, LocaleSource, LocaleMatchKind, u16), bool) {
        let Self {
            default_idx,
            source_order,
            query_param,
            cookie_name,
            custom_header,
            ..
        } = self;
        let headers: &RequestHeaders = request.get_headers();
        let mut had_invalid: bool = false;
        for &source in source_order.iter() {
            match source {
                LocaleSource::Query => {
                    if let Some(vals) = request.get_querys().get(query_param.as_str())
                        && let Some(raw_val) = vals.back()
                        && let Some((idx, kind)) = self.match_tag_bytes(raw_val.as_bytes())
                    {
                        return (
                            (idx, LocaleSource::Query, kind, MAX_QUALITY_VALUE),
                            had_invalid,
                        );
                    }
                }
                LocaleSource::Cookie => {
                    if let Some(raw_cookie) = last_header_value(headers, COOKIE)
                        && let Some(val) = find_cookie_value(raw_cookie, cookie_name.as_str())
                        && let Some((idx, kind)) = self.match_tag_bytes(val.as_bytes())
                    {
                        return (
                            (idx, LocaleSource::Cookie, kind, MAX_QUALITY_VALUE),
                            had_invalid,
                        );
                    }
                }
                LocaleSource::Header => {
                    if let Some(val) = last_header_value(headers, custom_header.as_str())
                        && let Some((idx, kind)) = self.match_tag_bytes(val.as_bytes())
                    {
                        return (
                            (idx, LocaleSource::Header, kind, MAX_QUALITY_VALUE),
                            had_invalid,
                        );
                    }
                }
                LocaleSource::AcceptLanguage => {
                    if let Some(raw_al) = last_header_value(headers, ACCEPT_LANGUAGE) {
                        let (matched, inv): (Option<(usize, LocaleMatchKind, u16)>, bool) =
                            self.evaluate_accept_language(raw_al);
                        if inv {
                            had_invalid = true;
                        }
                        if let Some((idx, kind, q_val)) = matched {
                            return (
                                (idx, LocaleSource::AcceptLanguage, kind, q_val),
                                had_invalid,
                            );
                        }
                    }
                }
                LocaleSource::Default => {
                    return (
                        (
                            *default_idx,
                            LocaleSource::Default,
                            LocaleMatchKind::Fallback,
                            MAX_QUALITY_VALUE,
                        ),
                        had_invalid,
                    );
                }
            }
        }
        (
            (
                *default_idx,
                LocaleSource::Default,
                LocaleMatchKind::Fallback,
                MAX_QUALITY_VALUE,
            ),
            had_invalid,
        )
    }

    /// Resolves `request` across the configured `source_order`, returning `(resolved, had_invalid_header)`.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    ///
    /// # Returns
    ///
    /// - `(ResolvedLocale, bool)` - Resolved locale and whether an invalid/oversized `Accept-Language` was observed.
    pub(crate) fn resolve_non_excluded(&self, request: &Request) -> (ResolvedLocale, bool) {
        let ((idx, source, kind, q_val), had_invalid): (
            (usize, LocaleSource, LocaleMatchKind, u16),
            bool,
        ) = self.resolve_non_excluded_raw(request);
        (self.build_resolved(idx, source, kind, q_val), had_invalid)
    }
}

/// Inherent compilation, locale negotiation, middleware execution, and telemetry APIs for [`I18nEngine`].
impl I18nEngine {
    /// Constructs a pre-allocated shared [`ResolvedLocale`] attribute value for steady-state zero-alloc caching.
    ///
    /// # Arguments
    ///
    /// - `&str` - Canonical BCP-47 locale tag.
    /// - `&str` - Lowercased ISO 639 primary language subtag.
    /// - `Option<&str>` - Optional ISO 15924 script subtag.
    /// - `Option<&str>` - Optional ISO 3166-1 / UN M.49 region subtag.
    /// - `LocaleDirection` - Text direction.
    /// - `LocaleSource` - Negotiation signal source.
    /// - `LocaleMatchKind` - Specificity match tier.
    ///
    /// # Returns
    ///
    /// - `ArcAnySendSync` - Shared `Arc<ResolvedLocale>` boxed as [`ArcAnySendSync`].
    fn make_resolved_arc(
        tag: &str,
        language: &str,
        script: Option<&str>,
        region: Option<&str>,
        direction: LocaleDirection,
        source: LocaleSource,
        match_kind: LocaleMatchKind,
    ) -> ArcAnySendSync {
        Arc::new(ResolvedLocale {
            tag: tag.to_owned(),
            language: language.to_owned(),
            script: script.map(str::to_owned),
            region: region.map(str::to_owned),
            direction,
            source,
            match_kind,
            quality: MAX_QUALITY_VALUE,
        })
    }

    /// Validates and compiles `config` into an immutable zero-allocation-hot-path [`I18nEngine`].
    ///
    /// # Arguments
    ///
    /// - `I18nConfig` - Locale negotiation, source precedence, header, and exclusion settings.
    ///
    /// # Returns
    ///
    /// - `Result<Self, I18nError>` - Compiled engine handle or configuration error.
    pub fn compile(config: I18nConfig) -> Result<Self, I18nError> {
        if config.get_supported_locales().is_empty() {
            return Err(I18nError::EmptySupportedLocales);
        }
        if config.get_source_order().is_empty() {
            return Err(I18nError::EmptySourceOrder);
        }
        if config.get_max_header_bytes() == 0 {
            return Err(I18nError::InvalidMaxHeaderBytes);
        }
        if config.get_max_header_tokens() == 0 {
            return Err(I18nError::InvalidMaxHeaderTokens);
        }
        let mut seen_sources: u8 = 0;
        for &src in config.get_source_order() {
            let bit: u8 = match src {
                LocaleSource::Query => 1 << 0,
                LocaleSource::Cookie => 1 << 1,
                LocaleSource::Header => 1 << 2,
                LocaleSource::AcceptLanguage => 1 << 3,
                LocaleSource::Default => 1 << 4,
            };
            if (seen_sources & bit) != 0 {
                return Err(I18nError::DuplicateSource(src));
            }
            seen_sources |= bit;
        }
        for param in [
            config.get_query_param().as_str(),
            config.get_cookie_name().as_str(),
        ] {
            if !is_valid_param_name(param) {
                return Err(I18nError::InvalidParamName(param.to_owned()));
            }
        }
        for hdr in [
            config.get_custom_header().as_str(),
            config.get_request_locale_header().as_str(),
            config.get_request_direction_header().as_str(),
        ] {
            if !is_valid_header_name(hdr) {
                return Err(I18nError::InvalidHeaderName(hdr.to_owned()));
            }
        }
        let mut locales: Vec<CompiledLocale> =
            Vec::with_capacity(config.get_supported_locales().len());
        let mut exact_map: HashMapXxHash3_64<String, usize> =
            HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
        let mut lang_script_map: HashMapXxHash3_64<String, usize> =
            HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
        let mut lang_region_map: HashMapXxHash3_64<String, usize> =
            HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
        let mut base_lang_map: HashMapXxHash3_64<String, usize> =
            HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
        let mut exact_small_vec: Vec<SmallExactLocale> = Vec::new();
        for raw_tag in config.get_supported_locales() {
            let parsed: ParsedBcp47 = parse_bcp47_tag(raw_tag.as_str())?;
            if exact_map.contains_key(parsed.lower.as_str()) {
                continue;
            }
            let idx: usize = locales.len();
            exact_small_vec.push(SmallExactLocale {
                canonical: parsed.canonical.as_str().into(),
                lower: parsed.lower.as_str().into(),
                idx,
            });
            let _: Option<usize> = exact_map.insert(parsed.lower, idx);
            if let Some(ls) = parsed.lang_script_key {
                let _: &mut usize = lang_script_map.entry(ls).or_insert(idx);
            }
            if let Some(lr) = parsed.lang_region_key {
                let _: &mut usize = lang_region_map.entry(lr).or_insert(idx);
            }
            let _: &mut usize = base_lang_map.entry(parsed.language.clone()).or_insert(idx);
            let arc_al_exact: ArcAnySendSync = Self::make_resolved_arc(
                &parsed.canonical,
                &parsed.language,
                parsed.script.as_deref(),
                parsed.region.as_deref(),
                parsed.direction,
                LocaleSource::AcceptLanguage,
                LocaleMatchKind::Exact,
            );
            let arc_al_base: ArcAnySendSync = Self::make_resolved_arc(
                &parsed.canonical,
                &parsed.language,
                parsed.script.as_deref(),
                parsed.region.as_deref(),
                parsed.direction,
                LocaleSource::AcceptLanguage,
                LocaleMatchKind::BaseLanguage,
            );
            let arc_query_exact: ArcAnySendSync = Self::make_resolved_arc(
                &parsed.canonical,
                &parsed.language,
                parsed.script.as_deref(),
                parsed.region.as_deref(),
                parsed.direction,
                LocaleSource::Query,
                LocaleMatchKind::Exact,
            );
            let arc_cookie_exact: ArcAnySendSync = Self::make_resolved_arc(
                &parsed.canonical,
                &parsed.language,
                parsed.script.as_deref(),
                parsed.region.as_deref(),
                parsed.direction,
                LocaleSource::Cookie,
                LocaleMatchKind::Exact,
            );
            let arc_header_exact: ArcAnySendSync = Self::make_resolved_arc(
                &parsed.canonical,
                &parsed.language,
                parsed.script.as_deref(),
                parsed.region.as_deref(),
                parsed.direction,
                LocaleSource::Header,
                LocaleMatchKind::Exact,
            );
            let arc_default: ArcAnySendSync = Self::make_resolved_arc(
                &parsed.canonical,
                &parsed.language,
                parsed.script.as_deref(),
                parsed.region.as_deref(),
                parsed.direction,
                LocaleSource::Default,
                LocaleMatchKind::Fallback,
            );
            locales.push(CompiledLocale {
                canonical: parsed.canonical,
                language: parsed.language,
                script: parsed.script,
                region: parsed.region,
                direction: parsed.direction,
                arc_al_exact,
                arc_al_base,
                arc_query_exact,
                arc_cookie_exact,
                arc_header_exact,
                arc_default,
            });
        }
        let exact_small: Box<[SmallExactLocale]> =
            if exact_small_vec.len() <= LOCALE_SMALL_TABLE_MAX {
                exact_small_vec.into_boxed_slice()
            } else {
                Box::new([])
            };
        let default_parsed: ParsedBcp47 = parse_bcp47_tag(config.get_default_locale().as_str())?;
        let Some(&default_idx) = exact_map.get(default_parsed.lower.as_str()) else {
            return Err(I18nError::DefaultLocaleNotSupported(
                config.get_default_locale().clone(),
            ));
        };
        let mut norm_excluded_paths: Vec<String> =
            Vec::with_capacity(config.get_excluded_paths().len());
        let mut excluded_path_mask: [u64; 4] = [0u64; 4];
        let mut excluded_path_len_mask: u64 = 0;
        let mut excluded_path_min_len: usize = usize::MAX;
        let mut excluded_path_max_len: usize = 0;
        let mut excluded_path_has_root: bool = false;
        for raw in config.get_excluded_paths() {
            let norm: String = normalize_route_path(raw.as_str())?;
            let nb: &[u8] = norm.as_bytes();
            let nlen: usize = nb.len();
            if nlen == 1 {
                excluded_path_has_root = true;
            } else {
                mask256_set(&mut excluded_path_mask, nb[1]);
                excluded_path_len_mask |= len_bit(nlen);
                if nlen < excluded_path_min_len {
                    excluded_path_min_len = nlen;
                }
                if nlen > excluded_path_max_len {
                    excluded_path_max_len = nlen;
                }
            }
            norm_excluded_paths.push(norm);
        }
        let mut norm_excluded_prefixes: Vec<String> =
            Vec::with_capacity(config.get_excluded_prefixes().len());
        let mut excluded_prefix_mask: [u64; 4] = [0u64; 4];
        let mut excluded_prefix_min_len: usize = usize::MAX;
        let mut excluded_prefix_has_root: bool = false;
        for raw in config.get_excluded_prefixes() {
            let norm: String = normalize_route_path(raw.as_str())?;
            let nb: &[u8] = norm.as_bytes();
            if nb.len() == 1 {
                excluded_prefix_has_root = true;
            } else {
                mask256_set(&mut excluded_prefix_mask, nb[1]);
                if nb.len() < excluded_prefix_min_len {
                    excluded_prefix_min_len = nb.len();
                }
            }
            norm_excluded_prefixes.push(norm);
        }
        let mut excluded_methods_mask: u16 = 0;
        for method in config.get_excluded_methods() {
            excluded_methods_mask |= method_to_bit(method);
        }
        let (excluded_paths_small, excluded_paths_set): (
            Box<[String]>,
            Option<HashSetXxHash3_64<String>>,
        ) = if norm_excluded_paths.len() > EXCLUDE_HASH_THRESHOLD {
            let mut set: HashSetXxHash3_64<String> =
                HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
            for path in norm_excluded_paths {
                let _: bool = set.insert(path);
            }
            (Box::new([]), Some(set))
        } else {
            (norm_excluded_paths.into_boxed_slice(), None)
        };
        let has_exclusions: bool = excluded_methods_mask != 0
            || excluded_paths_set.is_some()
            || !excluded_paths_small.is_empty()
            || !norm_excluded_prefixes.is_empty();
        let telemetry: Box<[I18nTelemetryStripe; TELEMETRY_STRIPE_COUNT]> =
            Box::new(from_fn(|_: usize| I18nTelemetryStripe::default()));
        Ok(Self {
            inner: Arc::new(I18nEngineInner {
                mode: config.get_mode(),
                locales: locales.into_boxed_slice(),
                exact_small,
                default_idx,
                exact_map,
                lang_script_map,
                lang_region_map,
                base_lang_map,
                source_order: config.get_source_order().clone().into_boxed_slice(),
                query_param: config.get_query_param().clone(),
                cookie_name: config.get_cookie_name().clone(),
                custom_header: config.get_custom_header().to_ascii_lowercase(),
                propagate_request_headers: config.get_propagate_request_headers(),
                request_locale_header: config.get_request_locale_header().to_ascii_lowercase(),
                request_direction_header: config
                    .get_request_direction_header()
                    .to_ascii_lowercase(),
                set_content_language: config.get_set_content_language(),
                inject_vary: config.get_inject_vary(),
                max_header_bytes: config.get_max_header_bytes(),
                max_header_tokens: config.get_max_header_tokens(),
                excluded_methods_mask,
                excluded_paths_small,
                excluded_paths_set,
                excluded_path_mask,
                excluded_path_len_mask,
                excluded_path_min_len,
                excluded_path_max_len,
                excluded_path_has_root,
                excluded_prefixes: norm_excluded_prefixes.into_boxed_slice(),
                excluded_prefix_mask,
                excluded_prefix_min_len,
                excluded_prefix_has_root,
                has_exclusions,
                telemetry,
            }),
        })
    }

    /// Directly negotiates an RFC 9110 / RFC 4647 `Accept-Language` header without mutating telemetry.
    ///
    /// # Arguments
    ///
    /// - `&str` - Raw `Accept-Language` header value.
    ///
    /// # Returns
    ///
    /// - `Option<ResolvedLocale>` - Best supported locale match, or `None` when none match.
    #[inline]
    pub fn resolve_accept_language(&self, header: &str) -> Option<ResolvedLocale> {
        let Self { inner } = self;
        let (matched, _): (Option<(usize, LocaleMatchKind, u16)>, bool) =
            inner.evaluate_accept_language(header);
        matched.map(|(idx, kind, q_val): (usize, LocaleMatchKind, u16)| {
            inner.build_resolved(idx, LocaleSource::AcceptLanguage, kind, q_val)
        })
    }

    /// Directly resolves a single BCP-47 locale tag against supported locales.
    ///
    /// # Arguments
    ///
    /// - `&str` - Candidate BCP-47 tag.
    /// - `LocaleSource` - Source tag attributed to the returned [`ResolvedLocale`].
    ///
    /// # Returns
    ///
    /// - `Option<ResolvedLocale>` - Matched locale, or `None` when unsupported.
    #[inline]
    pub fn resolve_tag(&self, raw_tag: &str, source: LocaleSource) -> Option<ResolvedLocale> {
        let Self { inner } = self;
        let (idx, kind): (usize, LocaleMatchKind) = inner.match_tag_bytes(raw_tag.as_bytes())?;
        Some(inner.build_resolved(idx, source, kind, MAX_QUALITY_VALUE))
    }

    /// Resolves the active locale for `request` without mutating `Context` or telemetry.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    ///
    /// # Returns
    ///
    /// - `Option<ResolvedLocale>` - Resolved locale, or `None` when `request` is excluded.
    pub fn resolve_request(&self, request: &Request) -> Option<ResolvedLocale> {
        let Self { inner } = self;
        if inner.is_excluded(request.get_path().as_str(), request.get_method()) {
            return None;
        }
        let (resolved, _): (ResolvedLocale, bool) = inner.resolve_non_excluded(request);
        Some(resolved)
    }

    /// Core locale resolution implementation shared by [`Self::apply_request`] and [`I18nRequestHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    /// - `bool` - Whether to materialize and return an owned [`ResolvedLocale`] for caller inspection.
    ///
    /// # Returns
    ///
    /// - `Option<ResolvedLocale>` - Owned resolved locale when `need_return` is `true` and request is not excluded.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn apply_request_core(
        &self,
        ctx: &mut Context,
        need_return: bool,
    ) -> Option<ResolvedLocale> {
        let Self { inner } = self;
        let stripe: &I18nTelemetryStripe = current_telemetry_stripe(&inner.telemetry);
        let _: u64 = stripe.evaluated.fetch_add(1, Ordering::Relaxed);
        let request: &Request = ctx.get_request();
        if inner.is_excluded(request.get_path().as_str(), request.get_method()) {
            let _: u64 = stripe.skipped.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let ((idx, source, kind, q_val), had_invalid): (
            (usize, LocaleSource, LocaleMatchKind, u16),
            bool,
        ) = inner.resolve_non_excluded_raw(request);
        if had_invalid {
            let _: u64 = stripe.invalid_headers.fetch_add(1, Ordering::Relaxed);
        }
        match source {
            LocaleSource::Query => {
                let _: u64 = stripe.resolved_query.fetch_add(1, Ordering::Relaxed);
            }
            LocaleSource::Cookie => {
                let _: u64 = stripe.resolved_cookie.fetch_add(1, Ordering::Relaxed);
            }
            LocaleSource::Header => {
                let _: u64 = stripe.resolved_header.fetch_add(1, Ordering::Relaxed);
            }
            LocaleSource::AcceptLanguage => {
                let _: u64 = stripe
                    .resolved_accept_language
                    .fetch_add(1, Ordering::Relaxed);
            }
            LocaleSource::Default => {
                let _: u64 = stripe.resolved_default.fetch_add(1, Ordering::Relaxed);
            }
        }
        let entry: &CompiledLocale = &inner.locales[idx];
        if inner.mode == I18nMode::Enforce && inner.propagate_request_headers {
            let req_mut: &mut Request = ctx.get_mut_request();
            set_request_header(
                req_mut,
                inner.request_locale_header.as_str(),
                entry.canonical.as_str(),
            );
            set_request_header(
                req_mut,
                inner.request_direction_header.as_str(),
                entry.direction.as_label(),
            );
        }
        let cached: ArcAnySendSync = match (source, kind, q_val) {
            (LocaleSource::AcceptLanguage, LocaleMatchKind::Exact, MAX_QUALITY_VALUE) => {
                Arc::clone(&entry.arc_al_exact)
            }
            (LocaleSource::AcceptLanguage, LocaleMatchKind::BaseLanguage, MAX_QUALITY_VALUE) => {
                Arc::clone(&entry.arc_al_base)
            }
            (LocaleSource::Query, LocaleMatchKind::Exact, MAX_QUALITY_VALUE) => {
                Arc::clone(&entry.arc_query_exact)
            }
            (LocaleSource::Cookie, LocaleMatchKind::Exact, MAX_QUALITY_VALUE) => {
                Arc::clone(&entry.arc_cookie_exact)
            }
            (LocaleSource::Header, LocaleMatchKind::Exact, MAX_QUALITY_VALUE) => {
                Arc::clone(&entry.arc_header_exact)
            }
            (LocaleSource::Default, LocaleMatchKind::Fallback, MAX_QUALITY_VALUE) => {
                Arc::clone(&entry.arc_default)
            }
            _ => Arc::new(inner.build_resolved(idx, source, kind, q_val)),
        };
        let returned: Option<ResolvedLocale> = if need_return {
            cached.downcast_ref::<ResolvedLocale>().cloned()
        } else {
            None
        };
        store_resolved_locale_arc(ctx, cached);
        returned
    }

    /// Resolves locale for `ctx`, records telemetry, stores [`ResolvedLocale`] in [`Context`], and propagates headers in `Enforce` mode.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<ResolvedLocale>` - Resolved locale, or `None` when excluded.
    pub fn apply_request(&self, ctx: &mut Context) -> Option<ResolvedLocale> {
        self.apply_request_core(ctx, true)
    }

    /// Emits `Content-Language` (if absent) and merges `Vary: Accept-Language` onto the response in `Enforce` mode.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane context carrying the resolved locale attribute.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when at least one response header was inserted or updated.
    pub fn apply_response(&self, ctx: &mut Context) -> bool {
        let Self { inner } = self;
        if inner.mode != I18nMode::Enforce || (!inner.set_content_language && !inner.inject_vary) {
            return false;
        }
        let mut tag_buf: [MaybeUninit<u8>; MAX_BCP47_TAG_BYTES] =
            [const { MaybeUninit::uninit() }; MAX_BCP47_TAG_BYTES];
        let Some(tag_str) = read_resolved_locale_tag_stack(ctx, &mut tag_buf) else {
            return false;
        };
        let cl_opt: Option<&str> = if inner.set_content_language {
            Some(tag_str)
        } else {
            None
        };
        let modified: bool =
            apply_i18n_response_headers(ctx.get_mut_response(), cl_opt, inner.inject_vary);
        if modified {
            let stripe: &I18nTelemetryStripe = current_telemetry_stripe(&inner.telemetry);
            let _: u64 = stripe
                .response_headers_applied
                .fetch_add(1, Ordering::Relaxed);
        }
        modified
    }

    /// Aggregates a point-in-time [`I18nMetricsSnapshot`] across all 32 cache-line-aligned atomic stripes.
    ///
    /// # Returns
    ///
    /// - `I18nMetricsSnapshot` - Aggregated negotiation and telemetry counters.
    pub fn metrics(&self) -> I18nMetricsSnapshot {
        let Self { inner } = self;
        let mut snap: I18nMetricsSnapshot = I18nMetricsSnapshot::default();
        for stripe in inner.telemetry.iter() {
            snap.evaluated += stripe.evaluated.load(Ordering::Relaxed);
            snap.resolved_query += stripe.resolved_query.load(Ordering::Relaxed);
            snap.resolved_cookie += stripe.resolved_cookie.load(Ordering::Relaxed);
            snap.resolved_header += stripe.resolved_header.load(Ordering::Relaxed);
            snap.resolved_accept_language +=
                stripe.resolved_accept_language.load(Ordering::Relaxed);
            snap.resolved_default += stripe.resolved_default.load(Ordering::Relaxed);
            snap.skipped += stripe.skipped.load(Ordering::Relaxed);
            snap.invalid_headers += stripe.invalid_headers.load(Ordering::Relaxed);
            snap.response_headers_applied +=
                stripe.response_headers_applied.load(Ordering::Relaxed);
        }
        snap
    }
}

/// Process-wide lifecycle and helper APIs for [`I18nPlugin`].
impl I18nPlugin {
    /// Compiles a standalone [`I18nEngine`] from `config`.
    ///
    /// # Arguments
    ///
    /// - `I18nConfig` - Locale negotiation configuration.
    ///
    /// # Returns
    ///
    /// - `Result<I18nEngine, I18nError>` - Compiled engine handle or validation error.
    pub fn compile(config: I18nConfig) -> Result<I18nEngine, I18nError> {
        I18nEngine::compile(config)
    }

    /// Compiles `config` and installs it as the global process-wide [`I18nEngine`] once.
    ///
    /// # Arguments
    ///
    /// - `I18nConfig` - Locale negotiation configuration.
    ///
    /// # Returns
    ///
    /// - `Result<I18nEngine, I18nError>` - Cloned handle to the installed global engine or error.
    pub fn init(config: I18nConfig) -> Result<I18nEngine, I18nError> {
        let engine: I18nEngine = I18nEngine::compile(config)?;
        Self::init_engine(engine)
    }

    /// Installs a pre-compiled [`I18nEngine`] as the global process-wide engine once.
    ///
    /// # Arguments
    ///
    /// - `I18nEngine` - Pre-compiled engine handle.
    ///
    /// # Returns
    ///
    /// - `Result<I18nEngine, I18nError>` - Cloned handle to the installed engine or [`I18nError::AlreadyInitialized`].
    pub fn init_engine(engine: I18nEngine) -> Result<I18nEngine, I18nError> {
        GLOBAL_I18N
            .set(engine.clone())
            .map_err(|_: I18nEngine| I18nError::AlreadyInitialized)?;
        Ok(engine)
    }

    /// Returns the installed global [`I18nEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<&'static I18nEngine>` - Installed global engine, or `None`.
    #[inline(always)]
    pub fn get() -> Option<&'static I18nEngine> {
        GLOBAL_I18N.get()
    }

    /// Reads the [`ResolvedLocale`] attached to `ctx` by [`I18nRequestHook`] or [`I18nEngine::apply_request`].
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane context.
    ///
    /// # Returns
    ///
    /// - `Option<ResolvedLocale>` - Resolved locale descriptor, if present.
    #[inline(always)]
    pub fn locale(ctx: &Context) -> Option<ResolvedLocale> {
        read_resolved_locale(ctx)
    }

    /// Returns a point-in-time [`I18nMetricsSnapshot`] from the global engine, if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<I18nMetricsSnapshot>` - Aggregated telemetry snapshot, or `None`.
    #[inline]
    pub fn metrics() -> Option<I18nMetricsSnapshot> {
        Self::get().map(I18nEngine::metrics)
    }
}

/// Implements [`ServerHook`] for [`I18nRequestHook`].
impl ServerHook for I18nRequestHook {
    /// Constructs a per-request [`I18nRequestHook`].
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

    /// Resolves request locale synchronously with zero async future allocation.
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
        if let Some(engine) = I18nPlugin::get() {
            let _: Option<ResolvedLocale> = engine.apply_request_core(ctx, false);
        }
        Some(Status::Continue)
    }

    /// Fallback async handler executing locale resolution when invoked directly.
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
        if let Some(engine) = I18nPlugin::get() {
            let _: Option<ResolvedLocale> = engine.apply_request_core(ctx, false);
        }
        Status::Continue
    }
}

/// Implements [`ServerHook`] for [`I18nResponseHook`].
impl ServerHook for I18nResponseHook {
    /// Constructs a per-response [`I18nResponseHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request/response context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    #[inline(always)]
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Applies `Content-Language` and `Vary: Accept-Language` synchronously with zero async future allocation.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request/response context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        if let Some(engine) = I18nPlugin::get() {
            let _: bool = engine.apply_response(ctx);
        }
        Some(Status::Continue)
    }

    /// Fallback async handler applying response headers when invoked directly.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request/response context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always `Status::Continue`.
    async fn handle(self, _: &mut Stream, ctx: &mut Context) -> Status {
        if let Some(engine) = I18nPlugin::get() {
            let _: bool = engine.apply_response(ctx);
        }
        Status::Continue
    }
}
