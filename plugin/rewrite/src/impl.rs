use super::*;

/// Formats [`RewriteError`] for display diagnostics.
impl Display for RewriteError {
    /// Renders a human-readable rewrite compilation error.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRegex { pattern, message } => {
                write!(f, "{ERR_INVALID_REGEX} `{pattern}`: {message}")
            }
            Self::UnsafeLocation(raw) => write!(f, "{ERR_UNSAFE_LOCATION}: {raw:?}"),
        }
    }
}

/// Marks [`RewriteError`] as a standard error type.
impl error::Error for RewriteError {}

/// Inherent status-code mapping for [`RedirectStatus`].
impl RedirectStatus {
    /// Converts this redirect variant into its numeric HTTP status code (`301`/`302`/`307`/`308`).
    ///
    /// # Returns
    ///
    /// - `usize` - Numeric HTTP status code.
    #[inline]
    pub fn code(self) -> usize {
        match self {
            Self::MovedPermanently301 => HttpStatus::MovedPermanently.code(),
            Self::Found302 => HttpStatus::Found.code(),
            Self::Temporary307 => HttpStatus::TemporaryRedirect.code(),
            Self::Permanent308 => HttpStatus::PermanentRedirect.code(),
        }
    }
}

/// Default construction for [`RewriteConfig`].
impl Default for RewriteConfig {
    /// Constructs a no-op default [`RewriteConfig`] preserving incoming host, scheme, and path.
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self {
            force_https: false,
            canonical_host: None,
            canonical_redirect_status: RedirectStatus::Permanent308,
            trust_forwarded_proto: true,
            collapse_duplicate_slashes: false,
            trailing_slash: TrailingSlashMode::Keep,
            normalization_action: RewriteAction::InternalRewrite,
            exact_rules: Vec::new(),
            prefix_rules: Vec::new(),
            regex_rules: Vec::new(),
        }
    }
}

/// Fluent configuration builders for [`RewriteConfig`].
impl RewriteConfig {
    /// Enables or disables redirecting non-HTTPS requests to `https://`.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether HTTPS is enforced.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_force_https(mut self, force_https: bool) -> Self {
        self.set_force_https(force_https);
        self
    }

    /// Sets the canonical host (for example `"example.com"`), redirecting mismatches in a single hop.
    ///
    /// # Arguments
    ///
    /// - `S` - Canonical host value.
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

    /// Sets the redirect status code used for canonical host and HTTPS redirects.
    ///
    /// # Arguments
    ///
    /// - `RedirectStatus` - Redirect HTTP status (`301`/`302`/`307`/`308`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_canonical_redirect_status(mut self, status: RedirectStatus) -> Self {
        self.set_canonical_redirect_status(status);
        self
    }

    /// Enables or disables trusting `X-Forwarded-Proto` and `Forwarded` when detecting HTTPS.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether forwarded protocol headers are trusted.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_trust_forwarded_proto(mut self, trust: bool) -> Self {
        self.set_trust_forwarded_proto(trust);
        self
    }

    /// Enables or disables collapsing consecutive duplicate slashes (`"//"` -> `"/"`).
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether duplicate slashes are collapsed.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_collapse_duplicate_slashes(mut self, collapse: bool) -> Self {
        self.set_collapse_duplicate_slashes(collapse);
        self
    }

    /// Configures trailing-slash normalization (`Keep`, `Strip`, or `Enforce`) and its [`RewriteAction`].
    ///
    /// # Arguments
    ///
    /// - `TrailingSlashMode` - Desired trailing-slash policy.
    /// - `RewriteAction` - Whether normalization rewrites internally or redirects.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_trailing_slash(mut self, mode: TrailingSlashMode, action: RewriteAction) -> Self {
        self.set_trailing_slash(mode)
            .set_normalization_action(action);
        self
    }

    /// Adds an `O(1)` exact-path internal rewrite rule (`from` -> `to`).
    ///
    /// # Arguments
    ///
    /// - `F` - Exact incoming path.
    /// - `T` - Rewritten internal path.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_exact_rewrite<F, T>(mut self, from: F, to: T) -> Self
    where
        F: Into<String>,
        T: Into<String>,
    {
        self.get_mut_exact_rules().push(ExactRewriteRule {
            from: from.into(),
            to: to.into(),
            action: RewriteAction::InternalRewrite,
            preserve_query: true,
        });
        self
    }

    /// Adds an `O(1)` exact-path short-circuit HTTP redirect rule (`from` -> `to`).
    ///
    /// # Arguments
    ///
    /// - `F` - Exact incoming path.
    /// - `T` - Redirect destination path or URL.
    /// - `RedirectStatus` - Redirect HTTP status code.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_exact_redirect<F, T>(mut self, from: F, to: T, status: RedirectStatus) -> Self
    where
        F: Into<String>,
        T: Into<String>,
    {
        self.get_mut_exact_rules().push(ExactRewriteRule {
            from: from.into(),
            to: to.into(),
            action: RewriteAction::Redirect(status),
            preserve_query: true,
        });
        self
    }

    /// Adds a segment-bounded prefix strip rule (for example `"/api/v1"` strips `"/api/v1"` internally).
    ///
    /// # Arguments
    ///
    /// - `F` - Incoming path prefix to strip.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_strip_prefix<F>(mut self, from: F) -> Self
    where
        F: Into<String>,
    {
        self.get_mut_prefix_rules().push(PrefixRewriteRule {
            from: from.into(),
            to: String::new(),
            action: RewriteAction::InternalRewrite,
            preserve_query: true,
        });
        self
    }

    /// Adds a segment-bounded prefix rewrite or redirect rule (`from` -> `to`).
    ///
    /// # Arguments
    ///
    /// - `F` - Incoming path prefix.
    /// - `T` - Replacement prefix.
    /// - `RewriteAction` - Internal rewrite or HTTP redirect.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_prefix_rule<F, T>(mut self, from: F, to: T, action: RewriteAction) -> Self
    where
        F: Into<String>,
        T: Into<String>,
    {
        self.get_mut_prefix_rules().push(PrefixRewriteRule {
            from: from.into(),
            to: to.into(),
            action,
            preserve_query: true,
        });
        self
    }

    /// Adds a regular-expression rewrite or redirect rule supporting capture replacements (`$1`, `$2`).
    ///
    /// # Arguments
    ///
    /// - `P` - Regular expression pattern.
    /// - `R` - Replacement template.
    /// - `RewriteAction` - Internal rewrite or HTTP redirect.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_regex_rule<P, R>(
        mut self,
        pattern: P,
        replacement: R,
        action: RewriteAction,
    ) -> Self
    where
        P: Into<String>,
        R: Into<String>,
    {
        self.get_mut_regex_rules().push(RegexRewriteRule {
            pattern: pattern.into(),
            replacement: replacement.into(),
            action,
            preserve_query: true,
        });
        self
    }
}

/// Inherent compilation and hot-path request evaluation for [`CompiledRewrite`].
impl CompiledRewrite {
    /// Compiles and validates `config` into `O(1)` hash tables and precompiled regex engines.
    ///
    /// # Arguments
    ///
    /// - `RewriteConfig` - Source rewrite configuration.
    ///
    /// # Returns
    ///
    /// - `Result<Self, RewriteError>` - Compiled rewrite engine or validation/regex error.
    pub fn compile(config: RewriteConfig) -> Result<Self, RewriteError> {
        let canonical_host_lower: Option<String> = match config.try_get_canonical_host() {
            Some(host) => {
                let trimmed: &str = host.trim();
                if has_unsafe_header_chars(trimmed) {
                    return Err(RewriteError::UnsafeLocation(trimmed.to_owned()));
                }
                if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.to_ascii_lowercase())
                }
            }
            None => None,
        };
        let mut exact_map: HashMapXxHash3_64<String, CompiledExactTarget> = hash_map_xx_hash3_64();
        for rule in config.get_exact_rules() {
            if has_unsafe_header_chars(rule.get_to()) {
                return Err(RewriteError::UnsafeLocation(rule.get_to().clone()));
            }
            exact_map.insert(
                rule.get_from().clone(),
                CompiledExactTarget {
                    to: rule.get_to().clone(),
                    action: rule.get_action(),
                    preserve_query: rule.get_preserve_query(),
                },
            );
        }
        let mut prefix_rules: Vec<CompiledPrefixRule> =
            Vec::with_capacity(config.get_prefix_rules().len());
        for rule in config.get_prefix_rules() {
            if has_unsafe_header_chars(rule.get_to()) {
                return Err(RewriteError::UnsafeLocation(rule.get_to().clone()));
            }
            let norm_from: String = normalize_rule_prefix(rule.get_from());
            if norm_from.is_empty() {
                continue;
            }
            let norm_to: String = if rule.get_to().is_empty() {
                String::new()
            } else {
                normalize_rule_prefix(rule.get_to())
            };
            prefix_rules.push(CompiledPrefixRule {
                from: norm_from,
                to: norm_to,
                action: rule.get_action(),
                preserve_query: rule.get_preserve_query(),
            });
        }
        prefix_rules.sort_by_key(|rule: &CompiledPrefixRule| Reverse(rule.from.len()));
        let mut regex_rules: Vec<CompiledRegexRule> =
            Vec::with_capacity(config.get_regex_rules().len());
        for rule in config.get_regex_rules() {
            if has_unsafe_header_chars(rule.get_replacement()) {
                return Err(RewriteError::UnsafeLocation(rule.get_replacement().clone()));
            }
            let compiled_regex: Regex =
                Regex::new(rule.get_pattern()).map_err(|e: Error| RewriteError::InvalidRegex {
                    pattern: rule.get_pattern().clone(),
                    message: e.to_string(),
                })?;
            regex_rules.push(CompiledRegexRule {
                regex: compiled_regex,
                replacement: rule.get_replacement().clone(),
                action: rule.get_action(),
                preserve_query: rule.get_preserve_query(),
            });
        }
        Ok(Self {
            config,
            canonical_host_lower,
            exact_map,
            prefix_rules,
            regex_rules,
        })
    }

    /// Returns the source [`RewriteConfig`].
    ///
    /// # Returns
    ///
    /// - `&RewriteConfig` - Active configuration.
    pub fn get_config(&self) -> &RewriteConfig {
        let Self { config, .. } = self;
        config
    }

    /// Evaluates canonical host/HTTPS, path normalization, exact, prefix, and regex rules against `ctx`.
    ///
    /// On an internal rewrite, updates `ctx.get_mut_request().set_path(...)` and stores the original
    /// path under [`ATTR_ORIGINAL_PATH`]. On a redirect, populates `ctx.get_mut_response()` with the
    /// redirect status code and sanitized `Location` header.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request/response context.
    ///
    /// # Returns
    ///
    /// - `RewriteOutcome` - Whether the request was unchanged, rewritten internally, or redirected.
    pub fn apply(&self, ctx: &mut Context) -> RewriteOutcome {
        let Self {
            config,
            canonical_host_lower,
            exact_map,
            prefix_rules,
            regex_rules,
        } = self;
        if config.get_force_https() || canonical_host_lower.is_some() {
            let headers: &RequestHeaders = ctx.get_request().get_headers();
            let req_https: bool = is_request_https(headers, config.get_trust_forwarded_proto());
            let needs_https: bool = config.get_force_https() && !req_https;
            let req_host_ref: Option<&str> = find_header_back_ref(headers, HOST);
            let needs_host_redirect: bool = match (canonical_host_lower.as_deref(), req_host_ref) {
                (Some(canonical), Some(incoming)) => !host_matches_canonical(incoming, canonical),
                (Some(_), None) => true,
                (None, _) => false,
            };
            if needs_https || needs_host_redirect {
                let target_host: Option<&str> = canonical_host_lower.as_deref().or(req_host_ref);
                if let Some(host) = target_host
                    && !host.is_empty()
                    && !has_unsafe_header_chars(host)
                {
                    let scheme: &str = if config.get_force_https() || req_https {
                        SCHEME_HTTPS
                    } else {
                        SCHEME_HTTP
                    };
                    let raw_path: &str = ctx.get_request().get_path();
                    let query: Option<String> = extract_query_string(ctx);
                    let mut location: String = String::with_capacity(
                        scheme.len() + SCHEME_SEPARATOR.len() + host.len() + raw_path.len() + 16,
                    );
                    location.push_str(scheme);
                    location.push_str(SCHEME_SEPARATOR);
                    location.push_str(host);
                    location.push_str(raw_path);
                    let final_loc: String =
                        append_query_if_needed(location, query.as_deref(), true);
                    let status_code: usize = config.get_canonical_redirect_status().code();
                    let resp: &mut Response = ctx.get_mut_response();
                    resp.set_status_code(status_code)
                        .set_header(LOCATION, &final_loc)
                        .set_body(Vec::new());
                    return RewriteOutcome::Redirected {
                        status_code,
                        location: final_loc,
                    };
                }
            }
        }
        let original_path: &str = ctx.get_request().get_path();
        let after_slash: Cow<'_, str> = if config.get_collapse_duplicate_slashes() {
            collapse_slashes(original_path)
        } else {
            Cow::Borrowed(original_path)
        };
        let normalized_path: Cow<'_, str> =
            match normalize_trailing_slash(after_slash.as_ref(), config.get_trailing_slash()) {
                Cow::Borrowed(_) => after_slash,
                Cow::Owned(s) => Cow::Owned(s),
            };
        let normalized_changed: bool = matches!(normalized_path, Cow::Owned(_));
        if normalized_changed
            && let RewriteAction::Redirect(status) = config.get_normalization_action()
        {
            let target: String = normalized_path.into_owned();
            if !has_unsafe_header_chars(&target) {
                let query: Option<String> = extract_query_string(ctx);
                let location: String = append_query_if_needed(target, query.as_deref(), true);
                let status_code: usize = status.code();
                ctx.get_mut_response()
                    .set_status_code(status_code)
                    .set_header(LOCATION, &location)
                    .set_body(Vec::new());
                return RewriteOutcome::Redirected {
                    status_code,
                    location,
                };
            }
            return RewriteOutcome::Unchanged;
        }
        let working_path: &str = normalized_path.as_ref();
        let matched: Option<(String, RewriteAction, bool)> = if !exact_map.is_empty()
            && let Some(hit) = exact_map.get(working_path)
        {
            Some((hit.to.clone(), hit.action, hit.preserve_query))
        } else {
            let mut found: Option<(String, RewriteAction, bool)> = None;
            for rule in prefix_rules {
                if let Some(rest) = strip_prefix_segment(working_path, &rule.from) {
                    let replaced: String = join_prefix_replacement(&rule.to, rest);
                    found = Some((replaced, rule.action, rule.preserve_query));
                    break;
                }
            }
            if found.is_none() {
                for rule in regex_rules {
                    if let Cow::Owned(replaced) =
                        rule.regex.replace(working_path, rule.replacement.as_str())
                    {
                        found = Some((replaced, rule.action, rule.preserve_query));
                        break;
                    }
                }
            }
            found
        };
        if let Some((target, action, preserve_query)) = matched {
            match action {
                RewriteAction::Redirect(status) => {
                    if has_unsafe_header_chars(&target) {
                        return RewriteOutcome::Unchanged;
                    }
                    let query: Option<String> = extract_query_string(ctx);
                    let location: String =
                        append_query_if_needed(target, query.as_deref(), preserve_query);
                    let status_code: usize = status.code();
                    ctx.get_mut_response()
                        .set_status_code(status_code)
                        .set_header(LOCATION, &location)
                        .set_body(Vec::new());
                    return RewriteOutcome::Redirected {
                        status_code,
                        location,
                    };
                }
                RewriteAction::InternalRewrite => {
                    let prev: String = original_path.to_owned();
                    ctx.set_attribute(ATTR_ORIGINAL_PATH, prev);
                    ctx.get_mut_request().set_path(target.clone());
                    return RewriteOutcome::Rewritten(target);
                }
            }
        }
        if normalized_changed {
            let new_path: String = normalized_path.into_owned();
            let prev: String = original_path.to_owned();
            ctx.set_attribute(ATTR_ORIGINAL_PATH, prev);
            ctx.get_mut_request().set_path(new_path.clone());
            return RewriteOutcome::Rewritten(new_path);
        }
        RewriteOutcome::Unchanged
    }
}

/// Process-wide singleton management for [`RewritePlugin`].
impl RewritePlugin {
    /// Compiles `config` and initializes the global [`RewritePlugin`] once.
    ///
    /// # Arguments
    ///
    /// - `RewriteConfig` - Rewrite and redirect configuration.
    ///
    /// # Returns
    ///
    /// - `Result<&'static Self, RewriteError>` - Reference to the initialized global plugin or compilation error.
    pub fn init(config: RewriteConfig) -> Result<&'static Self, RewriteError> {
        let compiled: CompiledRewrite = CompiledRewrite::compile(config)?;
        Ok(REWRITE_PLUGIN.get_or_init(|| Self { compiled }))
    }

    /// Returns the initialized global [`RewritePlugin`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<&'static Self>` - Reference to the global plugin, or `None`.
    #[inline]
    pub fn get() -> Option<&'static Self> {
        REWRITE_PLUGIN.get()
    }

    /// Returns the compiled [`CompiledRewrite`] engine.
    ///
    /// # Returns
    ///
    /// - `&CompiledRewrite` - Precompiled rewrite engine.
    #[inline]
    pub fn get_compiled(&self) -> &CompiledRewrite {
        let Self { compiled } = self;
        compiled
    }
}

/// Implements [`ServerHook`] for [`RewriteHook`].
impl ServerHook for RewriteHook {
    /// Constructs a per-request [`RewriteHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Applies rewrite/redirect rules, short-circuiting on HTTP redirects or continuing on rewrites.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Reject` after sending redirect bytes; `Status::Continue` otherwise.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(plugin) = RewritePlugin::get() else {
            return Status::Continue;
        };
        if matches!(
            plugin.get_compiled().apply(ctx),
            RewriteOutcome::Redirected { .. }
        ) {
            let wire: ResponseData = ctx.get_mut_response().build();
            let _: Result<(), ResponseError> = stream.try_send(&wire).await;
            return Status::Reject;
        }
        Status::Continue
    }
}
