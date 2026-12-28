use super::*;

/// Implements [`Display`] for [`RobotsError`].
impl Display for RobotsError {
    /// Formats a human-readable configuration or initialization error message.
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
            Self::EmptyUserAgent => formatter.write_str(ERR_EMPTY_USER_AGENT),
            Self::InvalidPath(path) => write!(formatter, "{ERR_INVALID_PATH_PREFIX}{path}"),
            Self::InvalidHeaderValue(val) => {
                write!(formatter, "{ERR_INVALID_HEADER_PREFIX}{val}")
            }
            Self::InvalidHost(host) => write!(formatter, "{ERR_INVALID_HOST_PREFIX}{host}"),
            Self::InvalidSitemap(url) => write!(formatter, "{ERR_INVALID_SITEMAP_PREFIX}{url}"),
            Self::InvalidRulePattern(pat) => {
                write!(formatter, "{ERR_INVALID_RULE_PREFIX}{pat}")
            }
            Self::DuplicateHostOverride(host) => {
                write!(formatter, "{ERR_DUPLICATE_HOST_PREFIX}{host}")
            }
            Self::EmptyTagDirectives => formatter.write_str(ERR_EMPTY_TAG_DIRECTIVES),
            Self::AlreadyInitialized => formatter.write_str(ERR_ALREADY_INITIALIZED),
        }
    }
}

/// Implements [`Error`] for [`RobotsError`].
impl Error for RobotsError {}

/// Inherent constructors and fluent builders for [`RobotsGroup`].
impl RobotsGroup {
    /// Creates a new RFC 9309 rule group targeting one or more crawler `user_agents`.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterable of user-agent product tokens (for example `["*"]` or `["GPTBot"]`).
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed rule group with empty allow/disallow lists.
    pub fn new<I, S>(user_agents: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            user_agents: user_agents.into_iter().map(Into::into).collect(),
            allows: Vec::new(),
            disallows: Vec::new(),
            crawl_delay: None,
        }
    }

    /// Appends an RFC 9309 `Allow` path pattern (supports `*` wildcards and trailing `$` anchor).
    ///
    /// # Arguments
    ///
    /// - `S` - Path pattern string.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated rule group.
    pub fn with_allow<S>(mut self, pattern: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_allows().push(pattern.into());
        self
    }

    /// Appends an RFC 9309 `Disallow` path pattern (empty `""` permits all paths).
    ///
    /// # Arguments
    ///
    /// - `S` - Path pattern string.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated rule group.
    pub fn with_disallow<S>(mut self, pattern: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_disallows().push(pattern.into());
        self
    }

    /// Sets the optional `Crawl-delay` hint in seconds emitted in `/robots.txt`.
    ///
    /// # Arguments
    ///
    /// - `u32` - Crawl delay in seconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated rule group.
    pub fn with_crawl_delay(mut self, delay_secs: u32) -> Self {
        self.set_crawl_delay(Some(delay_secs));
        self
    }
}

/// Inherent constructors and fluent builders for [`RobotsHostPolicy`].
impl RobotsHostPolicy {
    /// Creates a host-specific `/robots.txt` and crawler enforcement policy override.
    ///
    /// # Arguments
    ///
    /// - `S` - Target hostname (case-insensitive, port ignored during lookup).
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed host policy override.
    pub fn new<S>(host: S) -> Self
    where
        S: Into<String>,
    {
        Self {
            host: host.into(),
            groups: Vec::new(),
            sitemaps: Vec::new(),
            canonical_host: None,
        }
    }

    /// Appends an RFC 9309 [`RobotsGroup`] to this host policy.
    ///
    /// # Arguments
    ///
    /// - `RobotsGroup` - User-agent rule group.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated host policy.
    pub fn with_group(mut self, group: RobotsGroup) -> Self {
        self.get_mut_groups().push(group);
        self
    }

    /// Appends a curated [`RobotsAiPreset`] group to this host policy.
    ///
    /// # Arguments
    ///
    /// - `RobotsAiPreset` - Built-in AI crawler governance preset.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated host policy.
    pub fn with_ai_preset(mut self, preset: RobotsAiPreset) -> Self {
        self.get_mut_groups().push(group_for_ai_preset(preset));
        self
    }

    /// Appends a `Sitemap:` URL to this host's `/robots.txt` document.
    ///
    /// # Arguments
    ///
    /// - `S` - Absolute sitemap URL.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated host policy.
    pub fn with_sitemap<S>(mut self, url: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_sitemaps().push(url.into());
        self
    }

    /// Sets the optional `Host:` directive emitted at the end of this host's `/robots.txt`.
    ///
    /// # Arguments
    ///
    /// - `S` - Canonical hostname.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated host policy.
    pub fn with_canonical_host<S>(mut self, canonical_host: S) -> Self
    where
        S: Into<String>,
    {
        self.set_canonical_host(Some(canonical_host.into()));
        self
    }
}

/// Inherent constructors and fluent builders for [`RobotsTagRule`].
impl RobotsTagRule {
    /// Creates an exact-path `X-Robots-Tag` response rule.
    ///
    /// # Arguments
    ///
    /// - `S` - Exact route path starting with `/`.
    /// - `I` - Ordered [`RobotsDirective`] values.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed exact-path tag rule.
    pub fn exact<S, I>(path: S, directives: I) -> Self
    where
        S: Into<String>,
        I: IntoIterator<Item = RobotsDirective>,
    {
        Self {
            match_kind: RobotsPathMatchKind::Exact,
            pattern: path.into(),
            bot_name: None,
            directives: directives.into_iter().collect(),
        }
    }

    /// Creates a segment-bounded prefix `X-Robots-Tag` response rule.
    ///
    /// # Arguments
    ///
    /// - `S` - Path prefix starting with `/` (for example `"/admin"`).
    /// - `I` - Ordered [`RobotsDirective`] values.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed prefix tag rule.
    pub fn prefix<S, I>(prefix: S, directives: I) -> Self
    where
        S: Into<String>,
        I: IntoIterator<Item = RobotsDirective>,
    {
        Self {
            match_kind: RobotsPathMatchKind::Prefix,
            pattern: prefix.into(),
            bot_name: None,
            directives: directives.into_iter().collect(),
        }
    }

    /// Creates a path-suffix `X-Robots-Tag` response rule (for example `".pdf"`).
    ///
    /// # Arguments
    ///
    /// - `S` - Non-empty path suffix.
    /// - `I` - Ordered [`RobotsDirective`] values.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed suffix tag rule.
    pub fn suffix<S, I>(suffix: S, directives: I) -> Self
    where
        S: Into<String>,
        I: IntoIterator<Item = RobotsDirective>,
    {
        Self {
            match_kind: RobotsPathMatchKind::Suffix,
            pattern: suffix.into(),
            bot_name: None,
            directives: directives.into_iter().collect(),
        }
    }

    /// Scopes this `X-Robots-Tag` rule to a specific crawler token (emitting `"<bot>: <directives>"`).
    ///
    /// # Arguments
    ///
    /// - `S` - Crawler token name (for example `"googlebot"` or `"gptbot"`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated bot-scoped tag rule.
    pub fn for_bot<S>(mut self, bot_name: S) -> Self
    where
        S: Into<String>,
    {
        self.set_bot_name(Some(bot_name.into()));
        self
    }
}

/// Implements [`Default`] for [`RobotsConfig`].
impl Default for RobotsConfig {
    /// Creates a default `Enforce`-mode configuration serving `/robots.txt` with `ETag` and `Cache-Control`.
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self {
            mode: RobotsMode::Enforce,
            enforce_crawlers: false,
            serve_robots_txt: true,
            robots_path: DEFAULT_ROBOTS_PATH.to_owned(),
            cache_control: DEFAULT_CACHE_CONTROL.to_owned(),
            emit_etag: true,
            groups: Vec::new(),
            sitemaps: Vec::new(),
            canonical_host: None,
            host_overrides: Vec::new(),
            tag_rules: Vec::new(),
            default_tag_directives: Vec::new(),
            excluded_paths: Vec::new(),
            excluded_prefixes: Vec::new(),
            excluded_methods: Vec::new(),
            blocked_body: DEFAULT_BLOCKED_BODY.to_owned(),
        }
    }
}

/// Fluent builder methods for [`RobotsConfig`].
impl RobotsConfig {
    /// Sets the operating mode (`Enforce` or `Monitor`).
    ///
    /// # Arguments
    ///
    /// - `RobotsMode` - Desired operating mode.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_mode(mut self, mode: RobotsMode) -> Self {
        self.set_mode(mode);
        self
    }

    /// Enables or disables active crawler enforcement against compiled `Disallow` rules.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether incoming crawler requests are evaluated and blocked/monitored.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_enforce_crawlers(mut self, enforce: bool) -> Self {
        self.set_enforce_crawlers(enforce);
        self
    }

    /// Enables or disables automatic serving of `/robots.txt` (`GET` & `HEAD`).
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether `/robots.txt` is served by [`RobotsRequestHook`].
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_serve_robots_txt(mut self, serve: bool) -> Self {
        self.set_serve_robots_txt(serve);
        self
    }

    /// Sets the URL path at which the compiled robots document is served (default `"/robots.txt"`).
    ///
    /// # Arguments
    ///
    /// - `S` - Route path starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_robots_path<S>(mut self, path: S) -> Self
    where
        S: Into<String>,
    {
        self.set_robots_path(path.into());
        self
    }

    /// Sets the `Cache-Control` header value emitted on `/robots.txt` responses.
    ///
    /// # Arguments
    ///
    /// - `S` - `Cache-Control` header value (empty string omits the header).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_cache_control<S>(mut self, cache_control: S) -> Self
    where
        S: Into<String>,
    {
        self.set_cache_control(cache_control.into());
        self
    }

    /// Enables or disables strong `ETag` emission and `If-None-Match` (`304`) conditional handling.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether `ETag`/`304` handling is enabled.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_emit_etag(mut self, emit: bool) -> Self {
        self.set_emit_etag(emit);
        self
    }

    /// Appends an RFC 9309 [`RobotsGroup`] to the default `/robots.txt` policy.
    ///
    /// # Arguments
    ///
    /// - `RobotsGroup` - User-agent rule group.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_group(mut self, group: RobotsGroup) -> Self {
        self.get_mut_groups().push(group);
        self
    }

    /// Appends a built-in [`RobotsAiPreset`] rule group to the default policy.
    ///
    /// # Arguments
    ///
    /// - `RobotsAiPreset` - Curated AI crawler governance preset.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_ai_preset(mut self, preset: RobotsAiPreset) -> Self {
        self.get_mut_groups().push(group_for_ai_preset(preset));
        self
    }

    /// Appends a `Sitemap:` URL to the default `/robots.txt` document.
    ///
    /// # Arguments
    ///
    /// - `S` - Absolute sitemap URL.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_sitemap<S>(mut self, url: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_sitemaps().push(url.into());
        self
    }

    /// Sets the optional `Host:` directive emitted at the end of the default `/robots.txt`.
    ///
    /// # Arguments
    ///
    /// - `S` - Canonical hostname.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_canonical_host<S>(mut self, host: S) -> Self
    where
        S: Into<String>,
    {
        self.set_canonical_host(Some(host.into()));
        self
    }

    /// Registers a host-specific [`RobotsHostPolicy`] override.
    ///
    /// # Arguments
    ///
    /// - `RobotsHostPolicy` - Host-specific robots policy override.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_host_override(mut self, policy: RobotsHostPolicy) -> Self {
        self.get_mut_host_overrides().push(policy);
        self
    }

    /// Appends a path-scoped [`RobotsTagRule`] emitting `X-Robots-Tag` headers on matching responses.
    ///
    /// # Arguments
    ///
    /// - `RobotsTagRule` - Path-scoped `X-Robots-Tag` rule.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_tag_rule(mut self, rule: RobotsTagRule) -> Self {
        self.get_mut_tag_rules().push(rule);
        self
    }

    /// Sets fallback `X-Robots-Tag` directives applied when no specific `tag_rules` entry matches.
    ///
    /// # Arguments
    ///
    /// - `I` - Ordered fallback [`RobotsDirective`] values.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_default_tag_directives<I>(mut self, directives: I) -> Self
    where
        I: IntoIterator<Item = RobotsDirective>,
    {
        self.set_default_tag_directives(directives.into_iter().collect());
        self
    }

    /// Excludes an exact route path from crawler enforcement and `X-Robots-Tag` injection.
    ///
    /// # Arguments
    ///
    /// - `S` - Exact route path starting with `/`.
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

    /// Excludes a segment-bounded path prefix from crawler enforcement and `X-Robots-Tag` injection.
    ///
    /// # Arguments
    ///
    /// - `S` - Path prefix starting with `/`.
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

    /// Excludes an HTTP method from crawler enforcement and `X-Robots-Tag` injection.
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

    /// Customizes the plain-text response body returned on `403 Forbidden` crawler rejections.
    ///
    /// # Arguments
    ///
    /// - `S` - Plain-text rejection body.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_blocked_body<S>(mut self, body: S) -> Self
    where
        S: Into<String>,
    {
        self.set_blocked_body(body.into());
        self
    }
}

/// Inherent internals for [`RobotsEngineInner`].
impl RobotsEngineInner {
    /// Returns the calling worker's cache-line-aligned telemetry stripe.
    ///
    /// # Returns
    ///
    /// - `&RobotsTelemetryStripe` - Active telemetry stripe.
    #[inline(always)]
    pub(crate) fn stripe(&self) -> &RobotsTelemetryStripe {
        let Self { telemetry, .. } = self;
        &telemetry[current_stripe_idx()]
    }

    /// Resolves the host-override index matching `host_header`, or `None` for the default policy.
    ///
    /// # Arguments
    ///
    /// - `Option<&str>` - Raw `Host` header value, if present.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Index into `host_policies`, or `None` to use `default_policy`.
    #[inline]
    pub(crate) fn resolve_host_policy_idx(&self, host_header: Option<&str>) -> Option<usize> {
        let Self {
            host_small,
            host_index,
            ..
        } = self;
        if host_small.is_empty() && host_index.is_empty() {
            return None;
        }
        let bare: &str = strip_host_port(host_header?);
        let bytes: &[u8] = bare.as_bytes();
        if bytes.is_empty() {
            return None;
        }
        if !host_small.is_empty() {
            let blen: usize = bytes.len();
            for (h, idx) in host_small.iter() {
                if h.len() == blen && h.eq_ignore_ascii_case(bare) {
                    return Some(*idx);
                }
            }
            return None;
        }
        if !bytes.iter().any(|b: &u8| b.is_ascii_uppercase()) {
            return host_index.get(bare).copied();
        }
        if bytes.len() <= 256 {
            let mut stack_buf: [MaybeUninit<u8>; 256] = [const { MaybeUninit::uninit() }; 256];
            for (dst, &src) in stack_buf.iter_mut().zip(bytes.iter()) {
                dst.write(src.to_ascii_lowercase());
            }
            let lowered: &str = unsafe {
                from_utf8_unchecked(from_raw_parts(stack_buf.as_ptr().cast::<u8>(), bytes.len()))
            };
            return host_index.get(lowered).copied();
        }
        let lower: String = bare.to_ascii_lowercase();
        host_index.get(&lower).copied()
    }

    /// Returns the compiled [`CompiledPolicyDoc`] for an optional host-override index.
    ///
    /// # Arguments
    ///
    /// - `Option<usize>` - Host override index returned by [`Self::resolve_host_policy_idx`].
    ///
    /// # Returns
    ///
    /// - `&CompiledPolicyDoc` - Selected compiled policy document.
    #[inline(always)]
    pub(crate) fn policy_by_idx(&self, idx: Option<usize>) -> &CompiledPolicyDoc {
        let Self {
            default_policy,
            host_policies,
            ..
        } = self;
        match idx {
            Some(i) => &host_policies[i],
            None => default_policy,
        }
    }

    /// Checks whether a request is excluded from crawler enforcement and `X-Robots-Tag` injection.
    ///
    /// # Arguments
    ///
    /// - `&Method` - Incoming HTTP method.
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when excluded.
    #[inline]
    pub(crate) fn is_excluded(&self, method: &Method, path: &str) -> bool {
        let Self {
            has_exclusions,
            excluded_methods_mask,
            excluded_paths_small,
            excluded_paths_set,
            excluded_path_len_mask,
            excluded_prefixes,
            min_excluded_prefix_len,
            excluded_prefix_byte1_mask,
            has_root_excluded_prefix,
            ..
        } = self;
        if !*has_exclusions {
            return false;
        }
        if (*excluded_methods_mask & method_to_bit(method)) != 0 {
            return true;
        }
        let normalized: &str = if path.len() > 1 && path.as_bytes()[path.len() - 1] == BYTE_SLASH {
            path.trim_end_matches('/')
        } else {
            path
        };
        if (*excluded_path_len_mask & len_bit(normalized.len())) != 0 {
            if let Some(set) = excluded_paths_set {
                if set.contains(normalized) {
                    return true;
                }
            } else if excluded_paths_small
                .iter()
                .any(|p: &String| p.len() == normalized.len() && p.as_str() == normalized)
            {
                return true;
            }
        }
        if excluded_prefixes.is_empty() {
            return false;
        }
        if !*has_root_excluded_prefix {
            let nb: &[u8] = normalized.as_bytes();
            if nb.len() < *min_excluded_prefix_len {
                return false;
            }
            let b1: usize = usize::from(nb[1]);
            if (excluded_prefix_byte1_mask[b1 >> 6] & (1u64 << (b1 & 63))) == 0 {
                return false;
            }
        }
        excluded_prefixes
            .iter()
            .any(|prefix: &String| path_matches_prefix(normalized, prefix))
    }

    /// Populates `ctx.response` with a structured `/robots.txt` `200 OK` or `304 Not Modified` response for non-HTTP/1.1 transports.
    ///
    /// # Arguments
    ///
    /// - `&mut Response` - Target response object.
    /// - `&CompiledPolicyDoc` - Selected compiled policy document.
    /// - `bool` - `true` for `304 Not Modified`, `false` for `200 OK`.
    /// - `bool` - `true` for `HEAD` (omit body).
    pub(crate) fn write_structured_robots_response(
        &self,
        resp: &mut Response,
        policy: &CompiledPolicyDoc,
        not_modified: bool,
        is_head: bool,
    ) {
        let Self {
            cache_control,
            emit_etag,
            ..
        } = self;
        if not_modified {
            resp.set_status_code(HttpStatus::NotModified.code())
                .set_reason_phrase(HttpStatus::phrase(HttpStatus::NotModified.code()))
                .set_body(Vec::new());
        } else {
            resp.set_status_code(HttpStatus::Ok.code())
                .set_reason_phrase(HttpStatus::phrase(HttpStatus::Ok.code()))
                .set_header(CONTENT_TYPE, ROBOTS_CONTENT_TYPE);
            if is_head {
                resp.set_body(Vec::new());
            } else {
                resp.set_body(&policy.body);
            }
        }
        if !cache_control.is_empty() {
            resp.set_header(CACHE_CONTROL, cache_control);
        }
        if *emit_etag {
            resp.set_header(ETAG, &policy.etag);
        }
    }

    /// Populates `ctx.response` with a structured `403 Forbidden` crawler block response for non-HTTP/1.1 or `HEAD` requests.
    ///
    /// # Arguments
    ///
    /// - `&mut Response` - Target response object.
    /// - `bool` - `true` for `HEAD` (omit body).
    pub(crate) fn write_structured_blocked_response(&self, resp: &mut Response, is_head: bool) {
        let Self { blocked_body, .. } = self;
        resp.set_status_code(HttpStatus::Forbidden.code())
            .set_reason_phrase(HttpStatus::phrase(HttpStatus::Forbidden.code()))
            .set_header(CONTENT_TYPE, BLOCKED_CONTENT_TYPE);
        if is_head {
            resp.set_body(Vec::new());
        } else {
            resp.set_body(blocked_body);
        }
    }

    /// Returns the frozen HTTP/1.1 wire slice corresponding to `action`.
    ///
    /// # Arguments
    ///
    /// - `PendingWireAction` - Pending HTTP/1.1 wire action.
    ///
    /// # Returns
    ///
    /// - `&[u8]` - Frozen pre-serialized HTTP/1.1 wire bytes.
    #[inline(always)]
    pub(crate) fn wire_for_action(&self, action: PendingWireAction) -> &[u8] {
        let Self { wire_403, .. } = self;
        match action {
            PendingWireAction::ServeGet(idx) => &self.policy_by_idx(idx).wire_200_get,
            PendingWireAction::ServeHead(idx) => &self.policy_by_idx(idx).wire_200_head,
            PendingWireAction::ServeNotModified(idx) => &self.policy_by_idx(idx).wire_304,
            PendingWireAction::BlockCrawler => wire_403,
        }
    }
}

/// Inherent compilation, evaluation, response-tagging, and telemetry APIs for [`RobotsEngine`].
impl RobotsEngine {
    /// Validates and compiles a [`RobotsConfig`] into an immutable zero-allocation hot-path [`RobotsEngine`].
    ///
    /// # Arguments
    ///
    /// - `RobotsConfig` - Source robots configuration.
    ///
    /// # Returns
    ///
    /// - `Result<Self, RobotsError>` - Compiled engine or validation error.
    pub fn compile(config: RobotsConfig) -> Result<Self, RobotsError> {
        let robots_path: String = normalize_path(config.get_robots_path())?;
        if has_invalid_header_byte_simd(config.get_cache_control().as_bytes()) {
            return Err(RobotsError::InvalidHeaderValue(
                config.get_cache_control().clone(),
            ));
        }
        let cache_control: String = config.get_cache_control().trim().to_owned();
        let emit_etag: bool = config.get_emit_etag();
        let default_policy: CompiledPolicyDoc = compile_policy_doc(
            config.get_groups(),
            config.get_sitemaps(),
            config.try_get_canonical_host().as_deref(),
            &cache_control,
            emit_etag,
        )?;
        let mut host_policies: Vec<CompiledPolicyDoc> =
            Vec::with_capacity(config.get_host_overrides().len());
        let mut host_index: HashMapXxHash3_64<String, usize> =
            HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
        for override_policy in config.get_host_overrides() {
            let norm_host: String = normalize_host(override_policy.get_host())?;
            if host_index.contains_key(&norm_host) {
                return Err(RobotsError::DuplicateHostOverride(norm_host));
            }
            let compiled_doc: CompiledPolicyDoc = compile_policy_doc(
                override_policy.get_groups(),
                override_policy.get_sitemaps(),
                override_policy.try_get_canonical_host().as_deref(),
                &cache_control,
                emit_etag,
            )?;
            let idx: usize = host_policies.len();
            host_policies.push(compiled_doc);
            let _: Option<usize> = host_index.insert(norm_host, idx);
        }
        let mut tag_rules: Vec<CompiledTagRule> = Vec::with_capacity(config.get_tag_rules().len());
        let mut tag_exact_first_mask: [u64; 4] = [0u64; 4];
        let mut tag_exact_len_mask: u64 = 0;
        let mut tag_prefix_first_mask: [u64; 4] = [0u64; 4];
        let mut tag_has_root_prefix: bool = false;
        let mut tag_min_prefix_len: usize = usize::MAX;
        let mut tag_suffix_last_mask: [u64; 4] = [0u64; 4];
        let mut tag_min_suffix_len: usize = usize::MAX;
        for rule in config.get_tag_rules() {
            let pattern: String = match rule.get_match_kind() {
                RobotsPathMatchKind::Exact | RobotsPathMatchKind::Prefix => {
                    normalize_path(rule.get_pattern())?
                }
                RobotsPathMatchKind::Suffix => {
                    if has_invalid_header_byte_simd(rule.get_pattern().as_bytes())
                        || rule.get_pattern().trim().is_empty()
                    {
                        return Err(RobotsError::InvalidPath(rule.get_pattern().clone()));
                    }
                    rule.get_pattern().trim().to_owned()
                }
            };
            let pb: &[u8] = pattern.as_bytes();
            match rule.get_match_kind() {
                RobotsPathMatchKind::Exact => {
                    tag_exact_len_mask |= len_bit(pb.len());
                    if pb.len() >= 2 {
                        mask256_set(&mut tag_exact_first_mask, pb[1]);
                    }
                }
                RobotsPathMatchKind::Prefix => {
                    if pb.len() == 1 {
                        tag_has_root_prefix = true;
                    } else {
                        mask256_set(&mut tag_prefix_first_mask, pb[1]);
                        if pb.len() < tag_min_prefix_len {
                            tag_min_prefix_len = pb.len();
                        }
                    }
                }
                RobotsPathMatchKind::Suffix => {
                    mask256_set(&mut tag_suffix_last_mask, pb[pb.len() - 1]);
                    if pb.len() < tag_min_suffix_len {
                        tag_min_suffix_len = pb.len();
                    }
                }
            }
            let header_value: String =
                format_directives(rule.try_get_bot_name().as_deref(), rule.get_directives())?;
            tag_rules.push(CompiledTagRule {
                match_kind: rule.get_match_kind(),
                pattern,
                header_value,
            });
        }
        let default_tag_value: Option<String> = if config.get_default_tag_directives().is_empty() {
            None
        } else {
            Some(format_directives(
                None,
                config.get_default_tag_directives(),
            )?)
        };
        let mut excluded_methods_mask: u16 = 0;
        for method in config.get_excluded_methods() {
            excluded_methods_mask |= method_to_bit(method);
        }
        let mut excluded_paths: Vec<String> = Vec::with_capacity(config.get_excluded_paths().len());
        let mut excluded_path_len_mask: u64 = 0;
        for path in config.get_excluded_paths() {
            let norm: String = normalize_path(path)?;
            excluded_path_len_mask |= len_bit(norm.len());
            excluded_paths.push(norm);
        }
        let host_small: Box<[(Box<str>, usize)]> = if host_index.len() <= SMALL_HOST_OVERRIDE_LIMIT
        {
            host_index
                .iter()
                .map(|(h, &i): (&String, &usize)| (h.clone().into_boxed_str(), i))
                .collect::<Vec<(Box<str>, usize)>>()
                .into_boxed_slice()
        } else {
            Box::new([])
        };
        let (excluded_paths_small, excluded_paths_set): (
            Box<[String]>,
            Option<HashSetXxHash3_64<String>>,
        ) = if excluded_paths.len() > EXCLUDE_HASH_THRESHOLD {
            let mut set: HashSetXxHash3_64<String> =
                HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
            for p in excluded_paths {
                let _: bool = set.insert(p);
            }
            (Box::new([]), Some(set))
        } else {
            (excluded_paths.into_boxed_slice(), None)
        };
        let mut excluded_prefixes: Vec<String> =
            Vec::with_capacity(config.get_excluded_prefixes().len());
        let mut min_excluded_prefix_len: usize = usize::MAX;
        let mut excluded_prefix_byte1_mask: [u64; 4] = [0u64; 4];
        let mut has_root_excluded_prefix: bool = false;
        for prefix in config.get_excluded_prefixes() {
            let norm: String = normalize_path(prefix)?;
            let pb: &[u8] = norm.as_bytes();
            if norm == ROOT_PATH {
                has_root_excluded_prefix = true;
            } else {
                if pb.len() < min_excluded_prefix_len {
                    min_excluded_prefix_len = pb.len();
                }
                let b1: usize = usize::from(pb[1]);
                excluded_prefix_byte1_mask[b1 >> 6] |= 1u64 << (b1 & 63);
            }
            excluded_prefixes.push(norm);
        }
        let has_exclusions: bool = excluded_methods_mask != 0
            || !excluded_paths_small.is_empty()
            || excluded_paths_set.is_some()
            || !excluded_prefixes.is_empty();
        let blocked_body: Box<[u8]> = config
            .get_blocked_body()
            .as_bytes()
            .to_vec()
            .into_boxed_slice();
        let wire_403: Box<[u8]> = build_403_wire(&blocked_body);
        let telemetry: Box<[RobotsTelemetryStripe; TELEMETRY_STRIPE_COUNT]> =
            Box::new(from_fn(|_: usize| RobotsTelemetryStripe::default()));
        Ok(Self {
            inner: Arc::new(RobotsEngineInner {
                mode: config.get_mode(),
                enforce_crawlers: config.get_enforce_crawlers(),
                serve_robots_txt: config.get_serve_robots_txt(),
                robots_path,
                cache_control,
                emit_etag,
                default_policy,
                host_policies: host_policies.into_boxed_slice(),
                host_small,
                host_index,
                tag_rules: tag_rules.into_boxed_slice(),
                tag_exact_first_mask,
                tag_exact_len_mask,
                tag_prefix_first_mask,
                tag_has_root_prefix,
                tag_min_prefix_len,
                tag_suffix_last_mask,
                tag_min_suffix_len,
                default_tag_value,
                excluded_methods_mask,
                excluded_paths_small,
                excluded_paths_set,
                excluded_path_len_mask,
                excluded_prefixes: excluded_prefixes.into_boxed_slice(),
                min_excluded_prefix_len,
                excluded_prefix_byte1_mask,
                has_root_excluded_prefix,
                has_exclusions,
                blocked_body,
                wire_403,
                telemetry,
            }),
        })
    }

    /// Returns the pre-serialized `/robots.txt` UTF-8 text for the default or matching `host` override.
    ///
    /// # Arguments
    ///
    /// - `Option<&str>` - Optional incoming `Host` header value.
    ///
    /// # Returns
    ///
    /// - `&str` - Pre-serialized `/robots.txt` text.
    #[inline]
    pub fn robots_txt_for_host(&self, host: Option<&str>) -> &str {
        let Self { inner } = self;
        let idx: Option<usize> = inner.resolve_host_policy_idx(host);
        let bytes: &[u8] = &inner.policy_by_idx(idx).body;
        unsafe { from_utf8_unchecked(bytes) }
    }

    /// Returns the pre-computed strong quoted `ETag` for the default or matching `host` override.
    ///
    /// # Arguments
    ///
    /// - `Option<&str>` - Optional incoming `Host` header value.
    ///
    /// # Returns
    ///
    /// - `&str` - Quoted strong ETag string.
    #[inline]
    pub fn etag_for_host(&self, host: Option<&str>) -> &str {
        let Self { inner } = self;
        let idx: Option<usize> = inner.resolve_host_policy_idx(host);
        &inner.policy_by_idx(idx).etag
    }

    /// Evaluates whether `user_agent` is permitted to access `path` under the default or `host`-specific RFC 9309 rules.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming `User-Agent` header value.
    /// - `&str` - Request path (for example `"/admin/users"`).
    /// - `Option<&str>` - Optional `Host` header value for host-override lookup.
    ///
    /// # Returns
    ///
    /// - `RobotsEvaluation` - Permission decision plus matched group and rule details.
    #[inline]
    pub fn evaluate_crawler(
        &self,
        user_agent: &str,
        path: &str,
        host: Option<&str>,
    ) -> RobotsEvaluation {
        let Self { inner } = self;
        let idx: Option<usize> = inner.resolve_host_policy_idx(host);
        evaluate_policy_doc(inner.policy_by_idx(idx), user_agent, path)
    }

    /// Evaluates incoming request `ctx` for `/robots.txt` serving and active crawler enforcement,
    /// returning both the pipeline action and the recorded [`RobotsDecision`] without re-reading attributes.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `(Result<Status, PendingWireAction>, RobotsDecision)` - Pipeline action and classification decision.
    pub(crate) fn evaluate_request_with_decision(
        &self,
        ctx: &mut Context,
    ) -> (Result<Status, PendingWireAction>, RobotsDecision) {
        let Self { inner } = self;
        let stripe: &RobotsTelemetryStripe = inner.stripe();
        let path: &str = ctx.get_request().get_path();
        let method: &Method = ctx.get_request().get_method();
        let is_get: bool = method.is_get();
        let is_head: bool = method.is_head();
        let is_http11: bool = ctx.get_request().get_version().is_http1_1();
        let host_idx: Option<usize> = if inner.host_index.is_empty() {
            None
        } else {
            inner
                .resolve_host_policy_idx(request_header_back(ctx.get_request().get_headers(), HOST))
        };
        if inner.serve_robots_txt
            && (is_get || is_head)
            && path.len() == inner.robots_path.len()
            && path == inner.robots_path
        {
            let policy: &CompiledPolicyDoc = inner.policy_by_idx(host_idx);
            let is_not_modified: bool = inner.emit_etag
                && request_header_back(ctx.get_request().get_headers(), IF_NONE_MATCH)
                    .is_some_and(|inm: &str| if_none_match_matches(inm, &policy.etag));
            if is_not_modified {
                stripe
                    .robots_txt_not_modified
                    .fetch_add(1, Ordering::Relaxed);
                set_decision_attr_reusing_slot(ctx, RobotsDecision::ServedNotModified);
                if is_http11 {
                    return (
                        Err(PendingWireAction::ServeNotModified(host_idx)),
                        RobotsDecision::ServedNotModified,
                    );
                }
                inner.write_structured_robots_response(
                    ctx.get_mut_response(),
                    policy,
                    true,
                    is_head,
                );
                return (Ok(Status::Reject), RobotsDecision::ServedNotModified);
            }
            stripe.robots_txt_served.fetch_add(1, Ordering::Relaxed);
            set_decision_attr_reusing_slot(ctx, RobotsDecision::ServedRobotsTxt);
            if is_http11 {
                let act: PendingWireAction = if is_head {
                    PendingWireAction::ServeHead(host_idx)
                } else {
                    PendingWireAction::ServeGet(host_idx)
                };
                return (Err(act), RobotsDecision::ServedRobotsTxt);
            }
            inner.write_structured_robots_response(ctx.get_mut_response(), policy, false, is_head);
            return (Ok(Status::Reject), RobotsDecision::ServedRobotsTxt);
        }
        if inner.is_excluded(method, path) {
            stripe.skipped.fetch_add(1, Ordering::Relaxed);
            set_decision_attr_reusing_slot(ctx, RobotsDecision::Skipped);
            return (Ok(Status::Continue), RobotsDecision::Skipped);
        }
        if !inner.enforce_crawlers {
            set_decision_attr_reusing_slot(ctx, RobotsDecision::Allowed);
            return (Ok(Status::Continue), RobotsDecision::Allowed);
        }
        let policy: &CompiledPolicyDoc = inner.policy_by_idx(host_idx);
        if !policy.has_disallow_rules {
            set_decision_attr_reusing_slot(ctx, RobotsDecision::Allowed);
            return (Ok(Status::Continue), RobotsDecision::Allowed);
        }
        let user_agent: &str =
            request_header_back(ctx.get_request().get_headers(), USER_AGENT).unwrap_or_default();
        let (allowed, matched_agent, matched_rule): (bool, Option<&str>, Option<&str>) =
            evaluate_policy_doc_borrowed(policy, user_agent, path);
        if allowed {
            set_eval_and_decision_reusing_slot(
                ctx,
                true,
                matched_agent,
                matched_rule,
                RobotsDecision::Allowed,
            );
            return (Ok(Status::Continue), RobotsDecision::Allowed);
        }
        if inner.mode == RobotsMode::Monitor {
            stripe.crawlers_monitored.fetch_add(1, Ordering::Relaxed);
            set_eval_and_decision_reusing_slot(
                ctx,
                false,
                matched_agent,
                matched_rule,
                RobotsDecision::Monitored,
            );
            return (Ok(Status::Continue), RobotsDecision::Monitored);
        }
        stripe.crawlers_blocked.fetch_add(1, Ordering::Relaxed);
        set_eval_and_decision_reusing_slot(
            ctx,
            false,
            matched_agent,
            matched_rule,
            RobotsDecision::Blocked,
        );
        if is_http11 && !is_head {
            return (
                Err(PendingWireAction::BlockCrawler),
                RobotsDecision::Blocked,
            );
        }
        inner.write_structured_blocked_response(ctx.get_mut_response(), is_head);
        (Ok(Status::Reject), RobotsDecision::Blocked)
    }

    /// Evaluates incoming request `ctx` for `/robots.txt` serving and optional active crawler enforcement.
    ///
    /// Returns `Ok(Status::Continue)` when downstream handling should proceed, `Ok(Status::Reject)`
    /// when a structured non-HTTP/1.1 response has been populated in `ctx.response`, or
    /// `Err(action)` when HTTP/1.1 should flush a frozen pre-serialized wire buffer asynchronously.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Result<Status, PendingWireAction>` - Synchronous status or pending frozen wire flush.
    #[inline]
    pub(crate) fn evaluate_request_internal(
        &self,
        ctx: &mut Context,
    ) -> Result<Status, PendingWireAction> {
        self.evaluate_request_with_decision(ctx).0
    }

    /// Evaluates `ctx` for `/robots.txt` serving and active crawler enforcement, returning the recorded [`RobotsDecision`].
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `RobotsDecision` - Classification outcome recorded on `ctx`.
    pub fn evaluate_request(&self, ctx: &mut Context) -> RobotsDecision {
        self.evaluate_request_with_decision(ctx).1
    }

    /// Stamps matching compiled `X-Robots-Tag` headers onto `ctx.response` with zero heap allocation on non-matching paths.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `usize` - Number of `X-Robots-Tag` headers emitted onto the response.
    pub fn apply_response_headers(&self, ctx: &mut Context) -> usize {
        let Self { inner } = self;
        if inner.mode == RobotsMode::Monitor
            || (inner.tag_rules.is_empty() && inner.default_tag_value.is_none())
        {
            return 0;
        }
        let req: &Request = ctx.get_request();
        let path: &str = req.get_path();
        if inner.serve_robots_txt && path == inner.robots_path {
            return 0;
        }
        if inner.is_excluded(req.get_method(), path) {
            return 0;
        }
        let pb: &[u8] = path.as_bytes();
        let normalized: &str = if pb.len() > 1 && pb[pb.len() - 1] == BYTE_SLASH {
            path.trim_end_matches('/')
        } else {
            path
        };
        let nb: &[u8] = normalized.as_bytes();
        let may_match_exact: bool = (inner.tag_exact_len_mask & len_bit(nb.len())) != 0
            && (nb.len() == 1 || mask256_contains(&inner.tag_exact_first_mask, nb[1]));
        let may_match_prefix: bool = inner.tag_has_root_prefix
            || (pb.len() >= inner.tag_min_prefix_len
                && mask256_contains(&inner.tag_prefix_first_mask, pb[1]));
        let may_match_suffix: bool = pb.len() >= inner.tag_min_suffix_len
            && mask256_contains(&inner.tag_suffix_last_mask, pb[pb.len() - 1]);
        let mut matched_indices: [usize; 16] = [0; 16];
        let mut matched_len: usize = 0;
        let mut extra_indices: Vec<usize> = Vec::new();
        let may_match_exact_or_prefix: bool = may_match_exact || may_match_prefix;
        if may_match_exact_or_prefix || may_match_suffix {
            for (idx, rule) in inner.tag_rules.iter().enumerate() {
                if matches_tag_rule(rule, path, normalized) {
                    if matched_len < matched_indices.len() {
                        matched_indices[matched_len] = idx;
                        matched_len += 1;
                    } else {
                        extra_indices.push(idx);
                    }
                }
            }
        }
        let total_matched: usize = matched_len + extra_indices.len();
        if total_matched == 0 {
            let Some(default_val) = inner.default_tag_value.as_deref() else {
                return 0;
            };
            add_robots_tag_header_reuse(ctx.get_mut_response(), default_val);
            inner
                .stripe()
                .x_robots_tagged
                .fetch_add(1, Ordering::Relaxed);
            return 1;
        }
        let resp: &mut Response = ctx.get_mut_response();
        for &idx in &matched_indices[..matched_len] {
            add_robots_tag_header_reuse(resp, &inner.tag_rules[idx].header_value);
        }
        for idx in extra_indices {
            add_robots_tag_header_reuse(resp, &inner.tag_rules[idx].header_value);
        }
        inner
            .stripe()
            .x_robots_tagged
            .fetch_add(1, Ordering::Relaxed);
        total_matched
    }

    /// Aggregates all 32 cache-line-aligned atomic telemetry stripes into a [`RobotsMetricsSnapshot`].
    ///
    /// # Returns
    ///
    /// - `RobotsMetricsSnapshot` - Aggregated point-in-time telemetry snapshot.
    pub fn metrics(&self) -> RobotsMetricsSnapshot {
        let Self { inner } = self;
        let mut snap: RobotsMetricsSnapshot = RobotsMetricsSnapshot::default();
        for stripe in inner.telemetry.iter() {
            snap.robots_txt_served += stripe.robots_txt_served.load(Ordering::Relaxed);
            snap.robots_txt_not_modified += stripe.robots_txt_not_modified.load(Ordering::Relaxed);
            snap.x_robots_tagged += stripe.x_robots_tagged.load(Ordering::Relaxed);
            snap.crawlers_blocked += stripe.crawlers_blocked.load(Ordering::Relaxed);
            snap.crawlers_monitored += stripe.crawlers_monitored.load(Ordering::Relaxed);
            snap.skipped += stripe.skipped.load(Ordering::Relaxed);
        }
        snap
    }

    /// Resets all 32 atomic telemetry stripes back to zero.
    pub fn reset_metrics(&self) {
        let Self { inner } = self;
        for stripe in inner.telemetry.iter() {
            stripe.robots_txt_served.store(0, Ordering::Relaxed);
            stripe.robots_txt_not_modified.store(0, Ordering::Relaxed);
            stripe.x_robots_tagged.store(0, Ordering::Relaxed);
            stripe.crawlers_blocked.store(0, Ordering::Relaxed);
            stripe.crawlers_monitored.store(0, Ordering::Relaxed);
            stripe.skipped.store(0, Ordering::Relaxed);
        }
    }
}

/// Inherent process-wide lifecycle, context access, and telemetry APIs for [`RobotsPlugin`].
impl RobotsPlugin {
    /// Compiles and installs the global [`RobotsEngine`] once before starting the server.
    ///
    /// # Arguments
    ///
    /// - `RobotsConfig` - Robots configuration to compile and install.
    ///
    /// # Returns
    ///
    /// - `Result<RobotsEngine, RobotsError>` - Cloned handle to the installed engine, or validation/already-initialized error.
    pub fn init(config: RobotsConfig) -> Result<RobotsEngine, RobotsError> {
        let engine: RobotsEngine = RobotsEngine::compile(config)?;
        GLOBAL_ROBOTS
            .set(engine.clone())
            .map_err(|_: RobotsEngine| RobotsError::AlreadyInitialized)?;
        Ok(engine)
    }

    /// Reports whether [`RobotsPlugin::init`] has installed a global engine.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` after a successful [`Self::init`] call.
    #[inline(always)]
    pub fn is_initialized() -> bool {
        GLOBAL_ROBOTS.get().is_some()
    }

    /// Returns a cloned handle to the global [`RobotsEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<RobotsEngine>` - Installed engine handle, or `None`.
    #[inline(always)]
    pub fn engine() -> Option<RobotsEngine> {
        GLOBAL_ROBOTS.get().cloned()
    }

    /// Reads the [`RobotsDecision`] recorded on `ctx` by [`RobotsRequestHook`], if any.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<RobotsDecision>` - Recorded decision when present.
    #[inline]
    pub fn decision(ctx: &Context) -> Option<RobotsDecision> {
        find_attr_ref(ctx, ROBOTS_DECISION_MAP_KEY)
            .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<RobotsDecision>())
            .copied()
    }

    /// Reads the [`RobotsEvaluation`] attached to `ctx` when crawler rules were evaluated.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<RobotsEvaluation>` - Recorded crawler evaluation when present.
    #[inline]
    pub fn evaluation(ctx: &Context) -> Option<RobotsEvaluation> {
        find_attr_ref(ctx, ROBOTS_EVALUATION_MAP_KEY)
            .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<RobotsEvaluation>())
            .cloned()
    }

    /// Returns aggregated global telemetry, or zeroed defaults when uninitialized.
    ///
    /// # Returns
    ///
    /// - `RobotsMetricsSnapshot` - Aggregated global metrics.
    pub fn metrics() -> RobotsMetricsSnapshot {
        GLOBAL_ROBOTS
            .get()
            .map_or_else(RobotsMetricsSnapshot::default, RobotsEngine::metrics)
    }

    /// Resets global telemetry counters when initialized.
    pub fn reset_metrics() {
        if let Some(engine) = GLOBAL_ROBOTS.get() {
            engine.reset_metrics();
        }
    }
}

/// Implements [`ServerHook`] for [`RobotsRequestHook`].
impl ServerHook for RobotsRequestHook {
    /// Evaluates `/robots.txt` and active crawler rules synchronously with zero future allocation unless an HTTP/1.1 frozen wire flush is needed.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Synchronous continuation/rejection, or `None` to flush frozen HTTP/1.1 wire bytes asynchronously.
    #[inline(always)]
    fn try_handle_sync(_stream: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = GLOBAL_ROBOTS.get() else {
            return Some(Status::Continue);
        };
        match engine.evaluate_request_internal(ctx) {
            Ok(status) => Some(status),
            Err(action) => {
                stash_pending_action(ctx, action);
                None
            }
        }
    }

    /// Constructs the request hook.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed request hook.
    async fn new(_stream: &mut Stream, _ctx: &mut Context) -> Self {
        Self
    }

    /// Flushes a frozen HTTP/1.1 `/robots.txt` or `403 Forbidden` wire response when staged by `try_handle_sync`, or evaluates directly.
    ///
    /// # Arguments
    ///
    /// - `Self` - Constructed request hook.
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Reject` when a response was emitted, otherwise `Status::Continue`.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(engine) = GLOBAL_ROBOTS.get() else {
            return Status::Continue;
        };
        if let Some(action) = take_pending_action(ctx) {
            let wire: &[u8] = engine.inner.wire_for_action(action);
            let _: Result<(), ResponseError> = stream.try_send(wire).await;
            let _: Result<(), ResponseError> = stream.try_flush().await;
            return Status::Reject;
        }
        match engine.evaluate_request_internal(ctx) {
            Ok(status) => status,
            Err(action) => {
                let wire: &[u8] = engine.inner.wire_for_action(action);
                let _: Result<(), ResponseError> = stream.try_send(wire).await;
                let _: Result<(), ResponseError> = stream.try_flush().await;
                Status::Reject
            }
        }
    }
}

/// Implements [`ServerHook`] for [`RobotsResponseHook`].
impl ServerHook for RobotsResponseHook {
    /// Emits compiled `X-Robots-Tag` headers synchronously with zero future allocation.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[inline(always)]
    fn try_handle_sync(_stream: &mut Stream, ctx: &mut Context) -> Option<Status> {
        if let Some(engine) = GLOBAL_ROBOTS.get() {
            let _: usize = engine.apply_response_headers(ctx);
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

    /// Applies compiled `X-Robots-Tag` headers on the async fallback path.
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
        if let Some(engine) = GLOBAL_ROBOTS.get() {
            let _: usize = engine.apply_response_headers(ctx);
        }
        Status::Continue
    }
}
