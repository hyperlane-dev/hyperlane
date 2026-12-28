use super::*;

/// Implements [`Display`] for [`AcceptLanguageRedirectError`].
impl Display for AcceptLanguageRedirectError {
    /// Formats the configuration or lifecycle error as a human-readable message.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Destination formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptySupportedLocales => f.write_str(ERR_EMPTY_LOCALES),
            Self::InvalidLocaleTag(tag) => write!(f, "{ERR_INVALID_LOCALE_PREFIX}{tag}"),
            Self::DuplicateLocaleTag(tag) => write!(f, "{ERR_DUPLICATE_LOCALE_PREFIX}{tag}"),
            Self::DefaultLocaleNotSupported(tag) => {
                write!(f, "{ERR_DEFAULT_NOT_SUPPORTED_PREFIX}{tag}")
            }
            Self::InvalidSubdomainBaseDomain(dom) => {
                write!(f, "{ERR_INVALID_BASE_DOMAIN_PREFIX}{dom}")
            }
            Self::InvalidCookieName(name) => write!(f, "{ERR_INVALID_COOKIE_NAME_PREFIX}{name}"),
            Self::InvalidQueryParamName(name) => {
                write!(f, "{ERR_INVALID_QUERY_PARAM_PREFIX}{name}")
            }
            Self::InvalidExcludedPath(path) => {
                write!(f, "{ERR_INVALID_EXCLUDED_PATH_PREFIX}{path}")
            }
            Self::AlreadyInitialized => f.write_str(ERR_ALREADY_INITIALIZED),
        }
    }
}

/// Implements [`Error`] for [`AcceptLanguageRedirectError`].
impl Error for AcceptLanguageRedirectError {}

/// Inherent helpers for [`AcceptLanguageRedirectStatus`].
impl AcceptLanguageRedirectStatus {
    /// Returns the numeric HTTP status code (`301`, `302`, `307`, or `308`).
    ///
    /// # Returns
    ///
    /// - `usize` - Numeric HTTP redirect status code.
    #[inline(always)]
    pub const fn status_code(self) -> usize {
        match self {
            Self::MovedPermanently => STATUS_MOVED_PERMANENTLY,
            Self::Found => STATUS_FOUND,
            Self::TemporaryRedirect => STATUS_TEMPORARY_REDIRECT,
            Self::PermanentRedirect => STATUS_PERMANENT_REDIRECT,
        }
    }
}

/// Implements [`Default`] for [`AcceptLanguageRedirectConfig`].
impl Default for AcceptLanguageRedirectConfig {
    /// Builds the default `prefix_global_site` multilingual configuration.
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration supporting `en`, `zh-Hans`, `ja`, `de`, and `fr`.
    fn default() -> Self {
        Self::prefix_global_site()
    }
}

/// Enterprise preset constructors and builders for [`AcceptLanguageRedirectConfig`].
impl AcceptLanguageRedirectConfig {
    /// Builds a configuration from one of the five built-in enterprise presets.
    ///
    /// # Arguments
    ///
    /// - `AcceptLanguageRedirectPreset` - Preset identifier.
    ///
    /// # Returns
    ///
    /// - `Self` - Configured preset instance.
    pub fn from_preset(preset: AcceptLanguageRedirectPreset) -> Self {
        match preset {
            AcceptLanguageRedirectPreset::PrefixGlobalSite => Self::prefix_global_site(),
            AcceptLanguageRedirectPreset::CookieStickyStorefront => {
                Self::cookie_sticky_storefront()
            }
            AcceptLanguageRedirectPreset::BotSafeSeo => Self::bot_safe_seo(),
            AcceptLanguageRedirectPreset::HeaderOnlyApi => Self::header_only_api(),
            AcceptLanguageRedirectPreset::MonitorAudit => Self::monitor_audit(),
        }
    }

    /// Preset 1: global multilingual site using `/en`, `/zh-hans`, `/ja`, `/de`, `/fr` path prefixes and `302 Found`.
    ///
    /// # Returns
    ///
    /// - `Self` - Global prefix redirect configuration.
    pub fn prefix_global_site() -> Self {
        Self {
            enabled: true,
            mode: AcceptLanguageRedirectMode::Redirect,
            strategy: AcceptLanguageRoutingStrategy::PathPrefix,
            redirect_status: AcceptLanguageRedirectStatus::Found,
            supported_locales: vec![
                PRESET_LOCALE_EN.to_owned(),
                PRESET_LOCALE_ZH_HANS.to_owned(),
                PRESET_LOCALE_JA.to_owned(),
                PRESET_LOCALE_DE.to_owned(),
                PRESET_LOCALE_FR.to_owned(),
            ],
            default_locale: PRESET_LOCALE_EN.to_owned(),
            subdomain_base_domain: String::new(),
            subdomain_scheme: DEFAULT_HTTPS_SCHEME.to_owned(),
            cookie_name: DEFAULT_LOCALE_COOKIE_NAME.to_owned(),
            enable_cookie_override: true,
            persist_cookie: false,
            cookie_max_age_secs: DEFAULT_COOKIE_MAX_AGE_SECS,
            cookie_secure: true,
            query_param: DEFAULT_LOCALE_QUERY_PARAM.to_owned(),
            enable_query_override: true,
            strip_override_query_param: true,
            preserve_query_string: true,
            only_safe_methods: true,
            skip_bots: false,
            bot_tokens: DEFAULT_BOT_TOKENS
                .iter()
                .map(|tok: &&str| (*tok).to_owned())
                .collect(),
            excluded_paths: vec![
                EXCLUDE_API.to_owned(),
                EXCLUDE_ASSETS.to_owned(),
                EXCLUDE_STATIC.to_owned(),
                EXCLUDE_HEALTHZ.to_owned(),
            ],
            excluded_extensions: DEFAULT_EXCLUDED_EXTENSIONS
                .iter()
                .map(|ext: &&str| (*ext).to_owned())
                .collect(),
            emit_vary: true,
            emit_content_language: true,
            emit_diagnostic_header: true,
        }
    }

    /// Preset 2: sticky e-commerce storefront persisting user locale choices via `Set-Cookie`.
    ///
    /// # Returns
    ///
    /// - `Self` - Cookie-sticky storefront redirect configuration.
    pub fn cookie_sticky_storefront() -> Self {
        let mut cfg: Self = Self::prefix_global_site();
        let _: &mut Self = cfg.set_persist_cookie(true);
        cfg
    }

    /// Preset 3: SEO-hardened multilingual site skipping search/AI crawlers, `robots.txt`, sitemaps, and static assets.
    ///
    /// # Returns
    ///
    /// - `Self` - Bot-safe SEO redirect configuration.
    pub fn bot_safe_seo() -> Self {
        let mut cfg: Self = Self::prefix_global_site();
        let _: &mut Self = cfg.set_skip_bots(true);
        cfg.get_mut_excluded_paths()
            .push(EXCLUDE_ROBOTS_TXT.to_owned());
        cfg.get_mut_excluded_paths()
            .push(EXCLUDE_SITEMAP_XML.to_owned());
        cfg.get_mut_excluded_paths()
            .push(EXCLUDE_FAVICON.to_owned());
        cfg
    }

    /// Preset 4: API gateway mode negotiating locale without redirecting and stamping `Content-Language`/`Vary`.
    ///
    /// # Returns
    ///
    /// - `Self` - Header-only API negotiation configuration.
    pub fn header_only_api() -> Self {
        let mut cfg: Self = Self::prefix_global_site();
        let _: &mut Self = cfg
            .set_mode(AcceptLanguageRedirectMode::RewriteHeaderOnly)
            .set_only_safe_methods(false)
            .set_enable_cookie_override(false);
        cfg.get_mut_excluded_paths().clear();
        cfg.get_mut_excluded_extensions().clear();
        cfg
    }

    /// Preset 5: non-blocking `MonitorOnly` dry-run audit configuration for safe production rollout.
    ///
    /// # Returns
    ///
    /// - `Self` - Monitor-only audit configuration.
    pub fn monitor_audit() -> Self {
        let mut cfg: Self = Self::prefix_global_site();
        let _: &mut Self = cfg.set_mode(AcceptLanguageRedirectMode::MonitorOnly);
        cfg
    }
}

/// Core compilation, locale negotiation, middleware execution, and telemetry APIs for [`AcceptLanguageRedirectEngine`].
impl AcceptLanguageRedirectEngine {
    /// Validates and compiles `config` into a thread-safe [`AcceptLanguageRedirectEngine`].
    ///
    /// # Arguments
    ///
    /// - `AcceptLanguageRedirectConfig` - Declarative redirect and negotiation configuration.
    ///
    /// # Returns
    ///
    /// - `Result<Self, AcceptLanguageRedirectError>` - Compiled engine or validation error.
    pub fn new(config: AcceptLanguageRedirectConfig) -> Result<Self, AcceptLanguageRedirectError> {
        let inner: AcceptLanguageRedirectEngineInner = compile_engine_inner(config)?;
        Ok(Self {
            inner: Arc::new(inner),
        })
    }

    /// Compiles one of the five built-in enterprise presets into a ready [`AcceptLanguageRedirectEngine`].
    ///
    /// # Arguments
    ///
    /// - `AcceptLanguageRedirectPreset` - Preset identifier.
    ///
    /// # Returns
    ///
    /// - `Result<Self, AcceptLanguageRedirectError>` - Compiled engine instance or validation error.
    pub fn from_preset(
        preset: AcceptLanguageRedirectPreset,
    ) -> Result<Self, AcceptLanguageRedirectError> {
        Self::new(AcceptLanguageRedirectConfig::from_preset(preset))
    }

    /// Negotiates the best supported locale directly from an `Accept-Language` header value.
    ///
    /// # Arguments
    ///
    /// - `&str` - Raw RFC 9110 `Accept-Language` header value.
    ///
    /// # Returns
    ///
    /// - `(String, AcceptLanguageMatchSource, u16)` - `(canonical_locale, match_source, quality_milli)`.
    pub fn negotiate_header(&self, header: &str) -> (String, AcceptLanguageMatchSource, u16) {
        let Self { inner } = self;
        match negotiate_accept_language(header, &inner.locales, inner.default_idx) {
            Some((idx, source, q)) => (inner.locales[idx].canonical.clone(), source, q),
            None => (
                inner.locales[inner.default_idx].canonical.clone(),
                AcceptLanguageMatchSource::DefaultFallback,
                0,
            ),
        }
    }

    /// Internal synchronous request evaluation returning `Ok(Status)` or `Err(PendingRedirectPayload)`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Result<Status, PendingRedirectPayload>` - Continue status or deferred redirect payload.
    fn evaluate_request_internal(
        &self,
        ctx: &mut Context,
    ) -> Result<Status, PendingRedirectPayload> {
        let Self { inner } = self;
        let stripe: &AcceptLanguageRedirectTelemetryStripe =
            &inner.telemetry[current_telemetry_stripe()];
        stripe
            .total_requests
            .fetch_add(1, atomic::Ordering::Relaxed);
        if !inner.enabled {
            stripe
                .bypass_disabled
                .fetch_add(1, atomic::Ordering::Relaxed);
            let mut summary: AcceptLanguageRedirectSummary =
                AcceptLanguageRedirectSummary::default();
            let _: &mut AcceptLanguageRedirectSummary = summary
                .set_decision(AcceptLanguageRedirectDecision::BypassDisabled)
                .set_negotiated_locale(inner.locales[inner.default_idx].canonical.clone())
                .set_bypassed(true);
            stash_summary_reusing_slot(ctx, summary);
            return Ok(Status::Continue);
        }
        if let Some(existing) = ctx.try_get_attribute_ref::<AcceptLanguageRedirectSummary, &str>(
            ACCEPT_LANGUAGE_REDIRECT_ATTR,
        ) && existing.get_decision() == AcceptLanguageRedirectDecision::BypassManual
        {
            stripe.bypass_manual.fetch_add(1, atomic::Ordering::Relaxed);
            return Ok(Status::Continue);
        }
        let method: &Method = ctx.get_request().get_method();
        if inner.only_safe_methods && !method.is_get() && !method.is_head() {
            stripe.bypass_method.fetch_add(1, atomic::Ordering::Relaxed);
            let mut summary: AcceptLanguageRedirectSummary =
                AcceptLanguageRedirectSummary::default();
            let _: &mut AcceptLanguageRedirectSummary = summary
                .set_decision(AcceptLanguageRedirectDecision::BypassMethod)
                .set_negotiated_locale(inner.locales[inner.default_idx].canonical.clone())
                .set_bypassed(true);
            stash_summary_reusing_slot(ctx, summary);
            return Ok(Status::Continue);
        }
        let path: String = ctx.get_request().get_path().clone();
        if is_path_excluded(&path, &inner.exclusions) {
            stripe
                .bypass_excluded_path
                .fetch_add(1, atomic::Ordering::Relaxed);
            let mut summary: AcceptLanguageRedirectSummary =
                AcceptLanguageRedirectSummary::default();
            let _: &mut AcceptLanguageRedirectSummary = summary
                .set_decision(AcceptLanguageRedirectDecision::BypassExcludedPath)
                .set_negotiated_locale(inner.locales[inner.default_idx].canonical.clone())
                .set_bypassed(true);
            stash_summary_reusing_slot(ctx, summary);
            return Ok(Status::Continue);
        }
        if inner.skip_bots
            && let Some(ua) = request_header_first(ctx.get_request(), HEADER_USER_AGENT_LOWER)
            && is_bot_user_agent(ua, &inner.exclusions.bot_tokens)
        {
            stripe.bypass_bot.fetch_add(1, atomic::Ordering::Relaxed);
            let mut summary: AcceptLanguageRedirectSummary =
                AcceptLanguageRedirectSummary::default();
            let _: &mut AcceptLanguageRedirectSummary = summary
                .set_decision(AcceptLanguageRedirectDecision::BypassBotCrawler)
                .set_negotiated_locale(inner.locales[inner.default_idx].canonical.clone())
                .set_bypassed(true);
            stash_summary_reusing_slot(ctx, summary);
            return Ok(Status::Continue);
        }
        let raw_query: Option<String> = extract_request_query_string(ctx);
        let explicit_query_locale: Option<usize> = if inner.enable_query_override {
            raw_query
                .as_deref()
                .and_then(|q: &str| extract_query_param_value(q, &inner.query_param))
                .and_then(|val: &str| match_explicit_override_locale(val, &inner.locales))
        } else {
            None
        };
        let already_localized_idx: Option<usize> = match inner.strategy {
            AcceptLanguageRoutingStrategy::PathPrefix => {
                detect_path_prefix_locale(&path, &inner.locales, &inner.locale_first_byte_mask)
            }
            AcceptLanguageRoutingStrategy::Subdomain => detect_subdomain_locale(
                ctx.get_request().get_host(),
                &inner.subdomain_base_domain,
                &inner.locales,
                &inner.locale_first_byte_mask,
            ),
        };
        if let Some(current_idx) = already_localized_idx {
            let requested_different: bool = explicit_query_locale
                .is_some_and(|override_idx: usize| override_idx != current_idx);
            if !requested_different {
                stripe
                    .already_localized
                    .fetch_add(1, atomic::Ordering::Relaxed);
                let persist: bool = inner.persist_cookie && explicit_query_locale.is_some();
                let mut summary: AcceptLanguageRedirectSummary =
                    AcceptLanguageRedirectSummary::default();
                let _: &mut AcceptLanguageRedirectSummary = summary
                    .set_decision(AcceptLanguageRedirectDecision::AlreadyLocalized)
                    .set_match_source(AcceptLanguageMatchSource::AlreadyLocalized)
                    .set_negotiated_locale(inner.locales[current_idx].canonical.clone())
                    .set_quality_milli(QUALITY_MAX)
                    .set_should_persist_cookie(persist);
                stash_summary_reusing_slot(ctx, summary);
                return Ok(Status::Continue);
            }
        }
        let (target_idx, match_source, quality_milli): NegotiatedLocaleMatch = if let Some(q_idx) =
            explicit_query_locale
        {
            stripe
                .query_overrides
                .fetch_add(1, atomic::Ordering::Relaxed);
            (q_idx, AcceptLanguageMatchSource::QueryParam, QUALITY_MAX)
        } else if inner.enable_cookie_override
            && let Some(cookie_hdr) = request_header_first(ctx.get_request(), HEADER_COOKIE_LOWER)
            && let Some(cookie_val) = extract_cookie_value(cookie_hdr, &inner.cookie_name)
            && let Some(c_idx) = match_explicit_override_locale(cookie_val, &inner.locales)
        {
            stripe
                .cookie_overrides
                .fetch_add(1, atomic::Ordering::Relaxed);
            (c_idx, AcceptLanguageMatchSource::Cookie, QUALITY_MAX)
        } else if let Some(al_hdr) =
            request_header_first(ctx.get_request(), HEADER_ACCEPT_LANGUAGE_LOWER)
            && let Some(matched) =
                negotiate_accept_language(al_hdr, &inner.locales, inner.default_idx)
        {
            stripe
                .accept_language_matches
                .fetch_add(1, atomic::Ordering::Relaxed);
            matched
        } else {
            stripe
                .default_fallbacks
                .fetch_add(1, atomic::Ordering::Relaxed);
            (
                inner.default_idx,
                AcceptLanguageMatchSource::DefaultFallback,
                0,
            )
        };
        let target_entry: &CompiledLocaleEntry = &inner.locales[target_idx];
        let should_persist: bool =
            inner.persist_cookie && match_source != AcceptLanguageMatchSource::Cookie;
        match inner.mode {
            AcceptLanguageRedirectMode::RewriteHeaderOnly => {
                stripe
                    .header_only_rewrites
                    .fetch_add(1, atomic::Ordering::Relaxed);
                let mut summary: AcceptLanguageRedirectSummary =
                    AcceptLanguageRedirectSummary::default();
                let _: &mut AcceptLanguageRedirectSummary = summary
                    .set_decision(AcceptLanguageRedirectDecision::RewrittenHeaderOnly)
                    .set_match_source(match_source)
                    .set_negotiated_locale(target_entry.canonical.clone())
                    .set_quality_milli(quality_milli)
                    .set_should_persist_cookie(should_persist);
                stash_summary_reusing_slot(ctx, summary);
                Ok(Status::Continue)
            }
            AcceptLanguageRedirectMode::MonitorOnly => {
                let effective_path: &str = strip_current_locale_prefix(
                    &path,
                    already_localized_idx,
                    &inner.locales,
                    inner.strategy,
                );
                let location: Option<String> = build_redirect_location(
                    inner,
                    target_entry,
                    effective_path,
                    raw_query.as_deref(),
                    inner.strip_override_query_param
                        && match_source == AcceptLanguageMatchSource::QueryParam,
                );
                stripe
                    .monitor_would_redirect
                    .fetch_add(1, atomic::Ordering::Relaxed);
                let mut summary: AcceptLanguageRedirectSummary =
                    AcceptLanguageRedirectSummary::default();
                let _: &mut AcceptLanguageRedirectSummary = summary
                    .set_decision(AcceptLanguageRedirectDecision::MonitorWouldRedirect)
                    .set_match_source(match_source)
                    .set_negotiated_locale(target_entry.canonical.clone())
                    .set_quality_milli(quality_milli)
                    .set_redirect_location(location)
                    .set_redirect_status(Some(inner.redirect_status.status_code()));
                stash_summary_reusing_slot(ctx, summary);
                Ok(Status::Continue)
            }
            AcceptLanguageRedirectMode::Redirect => {
                let effective_path: &str = strip_current_locale_prefix(
                    &path,
                    already_localized_idx,
                    &inner.locales,
                    inner.strategy,
                );
                let Some(location) = build_redirect_location(
                    inner,
                    target_entry,
                    effective_path,
                    raw_query.as_deref(),
                    inner.strip_override_query_param
                        && match_source == AcceptLanguageMatchSource::QueryParam,
                ) else {
                    let mut summary: AcceptLanguageRedirectSummary =
                        AcceptLanguageRedirectSummary::default();
                    let _: &mut AcceptLanguageRedirectSummary = summary
                        .set_decision(AcceptLanguageRedirectDecision::Passthrough)
                        .set_match_source(match_source)
                        .set_negotiated_locale(target_entry.canonical.clone())
                        .set_quality_milli(quality_milli);
                    stash_summary_reusing_slot(ctx, summary);
                    return Ok(Status::Continue);
                };
                let status_code: usize = inner.redirect_status.status_code();
                let mut summary: AcceptLanguageRedirectSummary =
                    AcceptLanguageRedirectSummary::default();
                let _: &mut AcceptLanguageRedirectSummary = summary
                    .set_decision(AcceptLanguageRedirectDecision::Redirected)
                    .set_match_source(match_source)
                    .set_negotiated_locale(target_entry.canonical.clone())
                    .set_quality_milli(quality_milli)
                    .set_redirect_location(Some(location.clone()))
                    .set_redirect_status(Some(status_code))
                    .set_should_persist_cookie(should_persist);
                stash_summary_reusing_slot(ctx, summary);
                Err(PendingRedirectPayload {
                    location,
                    locale: target_entry.canonical.clone(),
                    persist_cookie: should_persist,
                })
            }
        }
    }

    /// Evaluates an incoming request synchronously, returning `Some(Status::Continue)` when no redirect wire write is needed.
    ///
    /// When a redirect must be transmitted on the wire, stashes the validated redirect payload in `ctx`
    /// and returns `None` so [`AcceptLanguageRedirectRequestHook::handle`] emits the frozen wire frame asynchronously.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when allowed, or `None` to trigger async redirect emission.
    pub fn process_request_sync(&self, ctx: &mut Context) -> Option<Status> {
        match self.evaluate_request_internal(ctx) {
            Ok(status) => Some(status),
            Err(pending) => {
                let _: &mut Context = ctx.set_attribute(PENDING_REDIRECT_ATTR, pending);
                None
            }
        }
    }

    /// Executes the async request hook path, emitting frozen HTTP/1.1 or HTTP/2/3 redirect responses.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client transport stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Status` - [`Status::Reject`] when a redirect response was written, or [`Status::Continue`].
    pub async fn process_request_async(&self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let pending_opt: Option<PendingRedirectPayload> = ctx
            .try_get_attribute_ref::<PendingRedirectPayload, &str>(PENDING_REDIRECT_ATTR)
            .cloned();
        let pending: PendingRedirectPayload = match pending_opt {
            Some(existing) => existing,
            None => match self.evaluate_request_internal(ctx) {
                Ok(status) => return status,
                Err(created) => created,
            },
        };
        let _: &mut Context = ctx.remove_attribute(PENDING_REDIRECT_ATTR);
        let Self { inner } = self;
        let stripe: &AcceptLanguageRedirectTelemetryStripe =
            &inner.telemetry[current_telemetry_stripe()];
        stripe
            .redirects_issued
            .fetch_add(1, atomic::Ordering::Relaxed);
        if pending.persist_cookie {
            stripe
                .cookies_persisted
                .fetch_add(1, atomic::Ordering::Relaxed);
        }
        let version: HttpVersion = ctx.get_request().get_version().clone();
        let status_code: usize = inner.redirect_status.status_code();
        if version.is_http1_1() {
            let keep_alive: bool = ctx.get_request().is_enable_keep_alive();
            let wire: Vec<u8> = build_h11_redirect_wire(inner, &pending, keep_alive);
            let _: Result<(), ResponseError> = stream.try_send(wire).await;
            let _: &mut Response = ctx.get_mut_response().set_status_code(status_code);
            return Status::Reject;
        }
        let resp: &mut Response = ctx.get_mut_response();
        let _: &mut Response = resp
            .set_version(version)
            .set_status_code(status_code)
            .set_header(HEADER_LOCATION, &pending.location)
            .set_body(Vec::new());
        if inner.emit_vary {
            if inner.enable_cookie_override {
                merge_vary_tokens(resp, &[VARY_TOKEN_ACCEPT_LANGUAGE, VARY_TOKEN_COOKIE]);
            } else {
                merge_vary_tokens(resp, &[VARY_TOKEN_ACCEPT_LANGUAGE]);
            }
        }
        if inner.emit_content_language {
            let _: &mut Response = resp.set_header(HEADER_CONTENT_LANGUAGE, &pending.locale);
        }
        if inner.emit_diagnostic_header {
            let _: &mut Response = resp.set_header(HEADER_NEGOTIATED_LANGUAGE, &pending.locale);
        }
        if pending.persist_cookie {
            let cookie_val: String = build_locale_set_cookie(
                &inner.cookie_name,
                &pending.locale,
                inner.cookie_max_age_secs,
                inner.cookie_secure,
            );
            let _: &mut Response = resp.add_header(HEADER_SET_COOKIE, cookie_val);
        }
        let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
        Status::Reject
    }

    /// Stamps `Vary`, `Content-Language`, `X-Negotiated-Language`, and optional sticky `Set-Cookie` on outgoing responses.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `AcceptLanguageRedirectSummary` - Effective summary for this request/response pair.
    pub fn evaluate_response(&self, ctx: &mut Context) -> AcceptLanguageRedirectSummary {
        let Self { inner } = self;
        let stripe: &AcceptLanguageRedirectTelemetryStripe =
            &inner.telemetry[current_telemetry_stripe()];
        stripe
            .total_responses
            .fetch_add(1, atomic::Ordering::Relaxed);
        let Some(summary) = ctx
            .try_get_attribute_ref::<AcceptLanguageRedirectSummary, &str>(
                ACCEPT_LANGUAGE_REDIRECT_ATTR,
            )
            .cloned()
        else {
            return AcceptLanguageRedirectSummary::default();
        };
        if !inner.enabled
            || summary.get_bypassed()
            || inner.mode == AcceptLanguageRedirectMode::MonitorOnly
            || summary.get_decision() == AcceptLanguageRedirectDecision::Redirected
        {
            return summary;
        }
        let locale: &str = summary.get_negotiated_locale().as_str();
        let resp: &mut Response = ctx.get_mut_response();
        if inner.emit_vary {
            if inner.enable_cookie_override {
                merge_vary_tokens(resp, &[VARY_TOKEN_ACCEPT_LANGUAGE, VARY_TOKEN_COOKIE]);
            } else {
                merge_vary_tokens(resp, &[VARY_TOKEN_ACCEPT_LANGUAGE]);
            }
        }
        if inner.emit_content_language {
            let _: &mut Response = resp.set_header(HEADER_CONTENT_LANGUAGE, locale);
        }
        if inner.emit_diagnostic_header {
            let _: &mut Response = resp.set_header(HEADER_NEGOTIATED_LANGUAGE, locale);
        }
        if summary.get_should_persist_cookie() {
            let cookie_val: String = build_locale_set_cookie(
                &inner.cookie_name,
                locale,
                inner.cookie_max_age_secs,
                inner.cookie_secure,
            );
            let _: &mut Response = resp.add_header(HEADER_SET_COOKIE, cookie_val);
            stripe
                .cookies_persisted
                .fetch_add(1, atomic::Ordering::Relaxed);
        }
        summary
    }

    /// Aggregates lock-free telemetry counters across all 32 cache-line-aligned stripes.
    ///
    /// # Returns
    ///
    /// - `AcceptLanguageRedirectStats` - Point-in-time aggregated telemetry snapshot.
    pub fn stats(&self) -> AcceptLanguageRedirectStats {
        let Self { inner } = self;
        let mut stats: AcceptLanguageRedirectStats = AcceptLanguageRedirectStats::default();
        for stripe in inner.telemetry.iter() {
            stats.total_requests += stripe.total_requests.load(atomic::Ordering::Relaxed);
            stats.total_responses += stripe.total_responses.load(atomic::Ordering::Relaxed);
            stats.redirects_issued += stripe.redirects_issued.load(atomic::Ordering::Relaxed);
            stats.already_localized += stripe.already_localized.load(atomic::Ordering::Relaxed);
            stats.header_only_rewrites +=
                stripe.header_only_rewrites.load(atomic::Ordering::Relaxed);
            stats.query_overrides += stripe.query_overrides.load(atomic::Ordering::Relaxed);
            stats.cookie_overrides += stripe.cookie_overrides.load(atomic::Ordering::Relaxed);
            stats.accept_language_matches += stripe
                .accept_language_matches
                .load(atomic::Ordering::Relaxed);
            stats.default_fallbacks += stripe.default_fallbacks.load(atomic::Ordering::Relaxed);
            stats.bypass_disabled += stripe.bypass_disabled.load(atomic::Ordering::Relaxed);
            stats.bypass_method += stripe.bypass_method.load(atomic::Ordering::Relaxed);
            stats.bypass_excluded_path +=
                stripe.bypass_excluded_path.load(atomic::Ordering::Relaxed);
            stats.bypass_bot += stripe.bypass_bot.load(atomic::Ordering::Relaxed);
            stats.bypass_manual += stripe.bypass_manual.load(atomic::Ordering::Relaxed);
            stats.monitor_would_redirect += stripe
                .monitor_would_redirect
                .load(atomic::Ordering::Relaxed);
            stats.cookies_persisted += stripe.cookies_persisted.load(atomic::Ordering::Relaxed);
        }
        stats
    }

    /// Zeroes all 32 lock-free telemetry stripes.
    pub fn reset_stats(&self) {
        let Self { inner } = self;
        for stripe in inner.telemetry.iter() {
            stripe.total_requests.store(0, atomic::Ordering::Relaxed);
            stripe.total_responses.store(0, atomic::Ordering::Relaxed);
            stripe.redirects_issued.store(0, atomic::Ordering::Relaxed);
            stripe.already_localized.store(0, atomic::Ordering::Relaxed);
            stripe
                .header_only_rewrites
                .store(0, atomic::Ordering::Relaxed);
            stripe.query_overrides.store(0, atomic::Ordering::Relaxed);
            stripe.cookie_overrides.store(0, atomic::Ordering::Relaxed);
            stripe
                .accept_language_matches
                .store(0, atomic::Ordering::Relaxed);
            stripe.default_fallbacks.store(0, atomic::Ordering::Relaxed);
            stripe.bypass_disabled.store(0, atomic::Ordering::Relaxed);
            stripe.bypass_method.store(0, atomic::Ordering::Relaxed);
            stripe
                .bypass_excluded_path
                .store(0, atomic::Ordering::Relaxed);
            stripe.bypass_bot.store(0, atomic::Ordering::Relaxed);
            stripe.bypass_manual.store(0, atomic::Ordering::Relaxed);
            stripe
                .monitor_would_redirect
                .store(0, atomic::Ordering::Relaxed);
            stripe.cookies_persisted.store(0, atomic::Ordering::Relaxed);
        }
    }
}

/// Process-wide lifecycle and per-request [`Context`] helper namespace [`AcceptLanguageRedirectPlugin`].
impl AcceptLanguageRedirectPlugin {
    /// Compiles `config` and installs the resulting [`AcceptLanguageRedirectEngine`] as the global singleton.
    ///
    /// # Arguments
    ///
    /// - `AcceptLanguageRedirectConfig` - Declarative configuration.
    ///
    /// # Returns
    ///
    /// - `Result<AcceptLanguageRedirectEngine, AcceptLanguageRedirectError>` - Installed engine or error.
    pub fn init(
        config: AcceptLanguageRedirectConfig,
    ) -> Result<AcceptLanguageRedirectEngine, AcceptLanguageRedirectError> {
        let engine: AcceptLanguageRedirectEngine = AcceptLanguageRedirectEngine::new(config)?;
        Self::init_engine(engine)
    }

    /// Installs an already-compiled [`AcceptLanguageRedirectEngine`] as the process-wide singleton.
    ///
    /// # Arguments
    ///
    /// - `AcceptLanguageRedirectEngine` - Compiled engine handle.
    ///
    /// # Returns
    ///
    /// - `Result<AcceptLanguageRedirectEngine, AcceptLanguageRedirectError>` - Installed handle or [`AcceptLanguageRedirectError::AlreadyInitialized`].
    pub fn init_engine(
        engine: AcceptLanguageRedirectEngine,
    ) -> Result<AcceptLanguageRedirectEngine, AcceptLanguageRedirectError> {
        GLOBAL_ENGINE
            .set(engine.clone())
            .map_err(|_: AcceptLanguageRedirectEngine| {
                AcceptLanguageRedirectError::AlreadyInitialized
            })?;
        Ok(engine)
    }

    /// Installs one of the five enterprise presets as the process-wide singleton.
    ///
    /// # Arguments
    ///
    /// - `AcceptLanguageRedirectPreset` - Preset identifier.
    ///
    /// # Returns
    ///
    /// - `Result<AcceptLanguageRedirectEngine, AcceptLanguageRedirectError>` - Installed handle or error.
    pub fn init_preset(
        preset: AcceptLanguageRedirectPreset,
    ) -> Result<AcceptLanguageRedirectEngine, AcceptLanguageRedirectError> {
        Self::init(AcceptLanguageRedirectConfig::from_preset(preset))
    }

    /// Returns a cloned handle to the globally installed [`AcceptLanguageRedirectEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<AcceptLanguageRedirectEngine>` - Installed global engine handle.
    #[inline]
    pub fn engine() -> Option<AcceptLanguageRedirectEngine> {
        GLOBAL_ENGINE.get().cloned()
    }

    /// Retrieves the per-request [`AcceptLanguageRedirectSummary`] recorded on `ctx`, if present.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<AcceptLanguageRedirectSummary>` - Recorded summary for the active request.
    #[inline]
    pub fn summary(ctx: &Context) -> Option<AcceptLanguageRedirectSummary> {
        ctx.try_get_attribute_ref::<AcceptLanguageRedirectSummary, &str>(
            ACCEPT_LANGUAGE_REDIRECT_ATTR,
        )
        .cloned()
    }

    /// Marks the active request to bypass locale negotiation and redirect completely.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    #[inline]
    pub fn bypass_request(ctx: &mut Context) {
        let mut summary: AcceptLanguageRedirectSummary = AcceptLanguageRedirectSummary::default();
        let _: &mut AcceptLanguageRedirectSummary = summary
            .set_decision(AcceptLanguageRedirectDecision::BypassManual)
            .set_bypassed(true);
        stash_summary_reusing_slot(ctx, summary);
    }

    /// Returns aggregated telemetry counters from the globally installed engine, or zeroes if uninitialized.
    ///
    /// # Returns
    ///
    /// - `AcceptLanguageRedirectStats` - Aggregated global telemetry snapshot.
    #[inline]
    pub fn stats() -> AcceptLanguageRedirectStats {
        match GLOBAL_ENGINE.get() {
            Some(engine) => engine.stats(),
            None => AcceptLanguageRedirectStats::default(),
        }
    }
}

/// Implements [`ServerHook`] for [`AcceptLanguageRedirectRequestHook`] (`#[request_middleware(-179)]`).
impl ServerHook for AcceptLanguageRedirectRequestHook {
    /// Creates a zero-sized request hook instance.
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

    /// Zero-future synchronous request fast path for localized, bypassed, header-only, and monitor-only traffic.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when allowed, or `None` when async redirect emission is required.
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = GLOBAL_ENGINE.get() else {
            return Some(Status::Continue);
        };
        engine.process_request_sync(ctx)
    }

    /// Emits frozen HTTP/1.1 or HTTP/2/3 redirect responses asynchronously when negotiation triggers a redirect.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - [`Status::Reject`] when redirected, or [`Status::Continue`].
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(engine) = GLOBAL_ENGINE.get() else {
            return Status::Continue;
        };
        engine.process_request_async(stream, ctx).await
    }
}

/// Implements [`ServerHook`] for [`AcceptLanguageRedirectResponseHook`] (`#[response_middleware(-87)]`).
impl ServerHook for AcceptLanguageRedirectResponseHook {
    /// Creates a zero-sized response hook instance.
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

    /// Zero-future synchronous response fast path stamping `Vary`, `Content-Language`, diagnostic header, and `Set-Cookie`.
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
        let Some(engine) = GLOBAL_ENGINE.get() else {
            return Some(Status::Continue);
        };
        let _: AcceptLanguageRedirectSummary = engine.evaluate_response(ctx);
        Some(Status::Continue)
    }

    /// Executes response stamping asynchronously when invoked outside the inline sync fast path.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always [`Status::Continue`].
    async fn handle(self, _: &mut Stream, ctx: &mut Context) -> Status {
        let Some(engine) = GLOBAL_ENGINE.get() else {
            return Status::Continue;
        };
        let _: AcceptLanguageRedirectSummary = engine.evaluate_response(ctx);
        Status::Continue
    }
}
