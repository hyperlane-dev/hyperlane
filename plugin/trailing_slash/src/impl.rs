use super::*;

/// Implements [`Display`] for [`TrailingSlashError`].
impl Display for TrailingSlashError {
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
            Self::InvalidPath(path) => write!(formatter, "{ERR_INVALID_PATH}{path}"),
            Self::InvalidCacheControl(val) => {
                write!(formatter, "{ERR_INVALID_CACHE_CONTROL}{val}")
            }
            Self::InvalidCanonicalOrigin(origin) => {
                write!(formatter, "{ERR_INVALID_CANONICAL_ORIGIN}{origin}")
            }
            Self::DuplicateRule(rule) => write!(formatter, "{ERR_DUPLICATE_RULE}{rule}"),
            Self::AlreadyInitialized => formatter.write_str(ERR_ALREADY_INITIALIZED),
        }
    }
}

/// Implements [`Error`] for [`TrailingSlashError`].
impl Error for TrailingSlashError {}

/// Inherent status metadata helpers for [`TrailingSlashRedirectStatus`].
impl TrailingSlashRedirectStatus {
    /// Returns the numeric HTTP status code (`301`, `302`, `307`, or `308`).
    ///
    /// # Returns
    ///
    /// - `u16` - Numeric HTTP redirect status code.
    #[inline(always)]
    pub fn code(self) -> u16 {
        match self {
            Self::MovedPermanently => HttpStatus::MovedPermanently.code() as u16,
            Self::Found => HttpStatus::Found.code() as u16,
            Self::TemporaryRedirect => HttpStatus::TemporaryRedirect.code() as u16,
            Self::PermanentRedirect => HttpStatus::PermanentRedirect.code() as u16,
        }
    }

    /// Returns the canonical HTTP reason phrase for this redirect status.
    ///
    /// # Returns
    ///
    /// - `&'static str` - Canonical HTTP reason phrase.
    #[inline(always)]
    pub fn reason_phrase(self) -> &'static str {
        match self {
            Self::MovedPermanently => REASON_301,
            Self::Found => REASON_302,
            Self::TemporaryRedirect => REASON_307,
            Self::PermanentRedirect => REASON_308,
        }
    }

    /// Returns the pre-formatted HTTP/1.1 status line including trailing `\r\n`.
    ///
    /// # Returns
    ///
    /// - `&'static str` - HTTP/1.1 status line.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn status_line(self) -> &'static str {
        match self {
            Self::MovedPermanently => WIRE_STATUS_301,
            Self::Found => WIRE_STATUS_302,
            Self::TemporaryRedirect => WIRE_STATUS_307,
            Self::PermanentRedirect => WIRE_STATUS_308,
        }
    }
}

/// Implements [`Default`] for [`TrailingSlashPolicy`] using [`TrailingSlashPreset::SeoStrip301`].
impl Default for TrailingSlashPolicy {
    /// Constructs the default SEO trailing-slash stripping policy (`301 Moved Permanently`).
    ///
    /// # Returns
    ///
    /// - `Self` - Default trailing-slash policy.
    fn default() -> Self {
        Self::from_preset(TrailingSlashPreset::SeoStrip301)
    }
}

/// Inherent constructors and fluent builders for [`TrailingSlashPolicy`].
impl TrailingSlashPolicy {
    /// Builds a [`TrailingSlashPolicy`] from a curated [`TrailingSlashPreset`].
    ///
    /// # Arguments
    ///
    /// - `TrailingSlashPreset` - Deployment preset to expand.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed policy.
    pub fn from_preset(preset: TrailingSlashPreset) -> Self {
        match preset {
            TrailingSlashPreset::SeoStrip301 => Self {
                mode: TrailingSlashMode::Strip,
                status: TrailingSlashRedirectStatus::MovedPermanently,
                enforced_methods: METHOD_MASK_SAFE_REDIRECT,
                skip_file_extensions: true,
                preserve_query: true,
                block_open_redirect: true,
                emit_canonical_link: true,
                emit_canonical_header: false,
                cache_control: Some(DEFAULT_REDIRECT_CACHE_CONTROL.to_owned()),
            },
            TrailingSlashPreset::SeoAppend301 => Self {
                mode: TrailingSlashMode::Append,
                status: TrailingSlashRedirectStatus::MovedPermanently,
                enforced_methods: METHOD_MASK_SAFE_REDIRECT,
                skip_file_extensions: true,
                preserve_query: true,
                block_open_redirect: true,
                emit_canonical_link: true,
                emit_canonical_header: false,
                cache_control: Some(DEFAULT_REDIRECT_CACHE_CONTROL.to_owned()),
            },
            TrailingSlashPreset::StrictStrip308 => Self {
                mode: TrailingSlashMode::Strip,
                status: TrailingSlashRedirectStatus::PermanentRedirect,
                enforced_methods: METHOD_MASK_ALL_STANDARD,
                skip_file_extensions: true,
                preserve_query: true,
                block_open_redirect: true,
                emit_canonical_link: true,
                emit_canonical_header: false,
                cache_control: Some(DEFAULT_REDIRECT_CACHE_CONTROL.to_owned()),
            },
            TrailingSlashPreset::Disabled => Self {
                mode: TrailingSlashMode::Disabled,
                status: TrailingSlashRedirectStatus::MovedPermanently,
                enforced_methods: METHOD_MASK_SAFE_REDIRECT,
                skip_file_extensions: true,
                preserve_query: true,
                block_open_redirect: true,
                emit_canonical_link: false,
                emit_canonical_header: false,
                cache_control: None,
            },
        }
    }

    /// Sets the trailing-slash normalization mode (`Strip`, `Append`, or `Disabled`).
    ///
    /// # Arguments
    ///
    /// - `TrailingSlashMode` - Desired normalization mode.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_mode(mut self, mode: TrailingSlashMode) -> Self {
        self.set_mode(mode);
        self
    }

    /// Sets the HTTP redirect status code (`301`, `302`, `307`, or `308`).
    ///
    /// # Arguments
    ///
    /// - `TrailingSlashRedirectStatus` - Redirect status code variant.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_status(mut self, status: TrailingSlashRedirectStatus) -> Self {
        self.set_status(status);
        self
    }

    /// Sets the bitmask of HTTP methods eligible for trailing-slash redirection.
    ///
    /// # Arguments
    ///
    /// - `u16` - Bitmask composed of [`METHOD_BIT_*`] constants.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_enforced_methods(mut self, methods: u16) -> Self {
        self.set_enforced_methods(methods);
        self
    }

    /// Configures whether paths ending in a file extension (such as `/app.js`) are skipped.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to skip file-like paths.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_skip_file_extensions(mut self, skip: bool) -> Self {
        self.set_skip_file_extensions(skip);
        self
    }

    /// Configures whether incoming query parameters are preserved on redirect `Location` headers.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to preserve query parameters.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_preserve_query(mut self, preserve: bool) -> Self {
        self.set_preserve_query(preserve);
        self
    }

    /// Configures whether leading `//` open-redirect smuggling is blocked with `400 Bad Request` (`true`) or collapsed (`false`).
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to block leading `//`, `false` to collapse safely to single `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_block_open_redirect(mut self, block: bool) -> Self {
        self.set_block_open_redirect(block);
        self
    }

    /// Enables or disables RFC 8288 `Link: <canonical>; rel="canonical"` emission on responses and redirects.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to emit canonical `Link` headers.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_emit_canonical_link(mut self, emit: bool) -> Self {
        self.set_emit_canonical_link(emit);
        self
    }

    /// Enables or disables `X-Canonical-Path` diagnostic header emission on responses and redirects.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to emit `X-Canonical-Path`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_emit_canonical_header(mut self, emit: bool) -> Self {
        self.set_emit_canonical_header(emit);
        self
    }

    /// Sets or clears the `Cache-Control` header emitted on redirect responses.
    ///
    /// # Arguments
    ///
    /// - `Option<S>` - Optional `Cache-Control` header value.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_cache_control<S>(mut self, cache_control: Option<S>) -> Self
    where
        S: Into<String>,
    {
        self.set_cache_control(cache_control.map(Into::into));
        self
    }
}

/// Inherent constructors for [`TrailingSlashPathRule`].
impl TrailingSlashPathRule {
    /// Creates an exact-path override rule applying `policy` when the normalized path equals `path`.
    ///
    /// # Arguments
    ///
    /// - `S` - Exact route path starting with `/`.
    /// - `TrailingSlashPolicy` - Policy applied on exact match.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed exact-path rule.
    pub fn exact<S>(path: S, policy: TrailingSlashPolicy) -> Self
    where
        S: Into<String>,
    {
        Self {
            pattern: path.into(),
            match_kind: TrailingSlashPathMatch::Exact,
            policy,
        }
    }

    /// Creates a segment-bounded prefix override rule applying `policy` beneath `prefix`.
    ///
    /// # Arguments
    ///
    /// - `S` - Path prefix starting with `/`.
    /// - `TrailingSlashPolicy` - Policy applied on prefix match.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed prefix rule.
    pub fn prefix<S>(prefix: S, policy: TrailingSlashPolicy) -> Self
    where
        S: Into<String>,
    {
        Self {
            pattern: prefix.into(),
            match_kind: TrailingSlashPathMatch::Prefix,
            policy,
        }
    }
}

/// Implements [`Default`] for [`TrailingSlashConfig`].
impl Default for TrailingSlashConfig {
    /// Constructs a default configuration using [`TrailingSlashPreset::SeoStrip301`].
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self::from_preset(TrailingSlashPreset::SeoStrip301)
    }
}

/// Inherent constructors and fluent builders for [`TrailingSlashConfig`].
impl TrailingSlashConfig {
    /// Creates a [`TrailingSlashConfig`] seeded with a [`TrailingSlashPreset`].
    ///
    /// # Arguments
    ///
    /// - `TrailingSlashPreset` - Built-in deployment preset.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed configuration.
    pub fn from_preset(preset: TrailingSlashPreset) -> Self {
        Self {
            default_policy: TrailingSlashPolicy::from_preset(preset),
            rules: Vec::new(),
            canonical_origin: None,
            skip_if_present: true,
        }
    }

    /// Replaces the default fallback [`TrailingSlashPolicy`].
    ///
    /// # Arguments
    ///
    /// - `TrailingSlashPolicy` - Fallback policy when no path rule matches.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_default_policy(mut self, policy: TrailingSlashPolicy) -> Self {
        self.set_default_policy(policy);
        self
    }

    /// Appends a path-scoped [`TrailingSlashPathRule`] override.
    ///
    /// # Arguments
    ///
    /// - `TrailingSlashPathRule` - Exact or segment-bounded prefix override rule.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_rule(mut self, rule: TrailingSlashPathRule) -> Self {
        self.get_mut_rules().push(rule);
        self
    }

    /// Sets an optional canonical origin (`"https://example.com"`) prepended to canonical `Link` headers.
    ///
    /// # Arguments
    ///
    /// - `S` - Origin URL beginning with `http://` or `https://`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_canonical_origin<S>(mut self, origin: S) -> Self
    where
        S: Into<String>,
    {
        self.set_canonical_origin(Some(origin.into()));
        self
    }

    /// Configures whether existing response `Link` or `X-Canonical-Path` headers are preserved untouched.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to skip overwriting existing headers.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_skip_if_present(mut self, skip: bool) -> Self {
        self.set_skip_if_present(skip);
        self
    }
}

/// Inherent internals for [`TrailingSlashEngineInner`].
impl TrailingSlashEngineInner {
    /// Returns the calling thread's cache-line-aligned telemetry stripe.
    ///
    /// # Returns
    ///
    /// - `&TrailingSlashTelemetryStripe` - Active telemetry stripe.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn stripe(&self) -> &TrailingSlashTelemetryStripe {
        let Self { telemetry, .. } = self;
        &telemetry[current_stripe_idx()]
    }

    /// Resolves `(policy_idx, matched_override)` for an incoming request `path`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming raw request path.
    ///
    /// # Returns
    ///
    /// - `(usize, bool)` - Matching policy index (`0` = default) and override flag.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn resolve_policy_idx(&self, path: &str) -> (usize, bool) {
        let Self {
            exact_map,
            exact_first_mask,
            exact_has_root,
            exact_min_len,
            exact_max_len,
            prefix_rules,
            prefix_first_mask,
            prefix_has_root,
            prefix_min_len,
            has_exact,
            has_prefixes,
            ..
        } = self;
        if !*has_exact && !*has_prefixes {
            return (0, false);
        }
        let lookup: &str = normalize_lookup_path(path);
        let lb: &[u8] = lookup.as_bytes();
        let llen: usize = lb.len();
        if *has_exact
            && ((llen == 1 && *exact_has_root)
                || (llen >= *exact_min_len
                    && llen <= *exact_max_len
                    && (exact_first_mask[(lb[1] >> 6) as usize] & (1u64 << (lb[1] & 63))) != 0))
            && let Some(&idx) = exact_map.get(lookup)
        {
            return (idx, true);
        }
        if *has_prefixes
            && (*prefix_has_root
                || (llen >= *prefix_min_len
                    && (prefix_first_mask[(lb[1] >> 6) as usize] & (1u64 << (lb[1] & 63))) != 0))
        {
            for rule in prefix_rules.iter() {
                if matches_segment_prefix(lookup, &rule.prefix) {
                    return (rule.policy_idx, true);
                }
            }
        }
        (0, false)
    }

    /// Reconstructs a public [`TrailingSlashDecision`] from an internal [`TrailingSlashContextSlot`].
    ///
    /// # Arguments
    ///
    /// - `&TrailingSlashContextSlot` - Stored compact decision slot.
    /// - `&str` - Active request path used when `slot.canonical_path` is elided for canonical/extension passes.
    ///
    /// # Returns
    ///
    /// - `TrailingSlashDecision` - Public decision metadata.
    pub(crate) fn materialize_decision(
        slot: &TrailingSlashContextSlot,
        request_path: &str,
    ) -> TrailingSlashDecision {
        let canonical_path: String = match slot.canonical_path.as_deref() {
            Some(canon) => canon.to_owned(),
            None if matches!(
                slot.outcome,
                TrailingSlashOutcome::PassedCanonical | TrailingSlashOutcome::SkippedFileExtension
            ) =>
            {
                request_path.to_owned()
            }
            None => String::new(),
        };
        TrailingSlashDecision {
            outcome: slot.outcome,
            canonical_path,
            redirect_location: slot.redirect_location.as_deref().map(str::to_owned),
            redirect_status: slot.redirect_status,
            matched_override: slot.matched_override,
        }
    }

    /// Populates a structured redirect response on `ctx.response` for HTTP/2, HTTP/3, or `HEAD` fallbacks.
    ///
    /// # Arguments
    ///
    /// - `&mut Response` - Target response object.
    /// - `&CompiledPolicy` - Active compiled policy.
    /// - `&str` - Validated redirect `Location` target.
    /// - `&str` - Canonical path string.
    /// - `HttpVersion` - Active request HTTP protocol version.
    #[cold]
    #[inline(never)]
    pub(crate) fn write_structured_redirect(
        &self,
        resp: &mut Response,
        policy: &CompiledPolicy,
        location: &str,
        canonical_path: &str,
        version: HttpVersion,
    ) {
        let Self {
            canonical_origin, ..
        } = self;
        let code: usize = usize::from(policy.status.code());
        resp.reset()
            .set_version(version)
            .set_status_code(code)
            .set_reason_phrase(policy.status.reason_phrase())
            .set_body(Vec::new());
        let headers: &mut ResponseHeaders = resp.get_mut_headers();
        let _: bool = write_response_header(headers, LOCATION, location, false);
        if let Some(cc) = policy.cache_control.as_deref() {
            let _: bool = write_response_header(headers, CACHE_CONTROL, cc, false);
        }
        if policy.emit_canonical_link {
            let link_val: String =
                format_canonical_link(canonical_origin.as_deref(), canonical_path);
            let _: bool = write_response_header(headers, HEADER_LINK, &link_val, false);
        }
        if policy.emit_canonical_header {
            let _: bool =
                write_response_header(headers, HEADER_X_CANONICAL_PATH, canonical_path, false);
        }
    }

    /// Populates a structured `400 Bad Request` response on `ctx.response` for HTTP/2, HTTP/3, or `HEAD`.
    ///
    /// # Arguments
    ///
    /// - `&mut Response` - Target response object.
    /// - `HttpVersion` - Active request HTTP protocol version.
    /// - `bool` - `true` for `HEAD` (omit body, emit `Content-Length`).
    #[cold]
    #[inline(never)]
    pub(crate) fn write_structured_400(resp: &mut Response, version: HttpVersion, is_head: bool) {
        let code: usize = HttpStatus::BadRequest.code();
        resp.reset()
            .set_version(version)
            .set_status_code(code)
            .set_reason_phrase(HttpStatus::phrase(code));
        let headers: &mut ResponseHeaders = resp.get_mut_headers();
        let _: bool = write_response_header(headers, CONTENT_TYPE, REJECT_400_CONTENT_TYPE, false);
        if is_head {
            let _: bool = write_response_header(
                headers,
                CONTENT_LENGTH,
                &REJECT_400_BODY.len().to_string(),
                false,
            );
            resp.set_body(Vec::new());
        } else {
            resp.set_body(REJECT_400_BODY);
        }
    }

    /// Evaluates incoming request `ctx` synchronously, returning `Ok(Status)` or `Err(wire)` for HTTP/1.1 direct flush.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Result<Status, Arc<[u8]>>` - Synchronous continuation/rejection or prebuilt HTTP/1.1 wire bytes.
    pub(crate) fn evaluate_internal(&self, ctx: &mut Context) -> Result<Status, Arc<[u8]>> {
        let Self {
            policies,
            canonical_origin,
            wire_400_full,
            wire_400_head,
            ..
        } = self;
        let stripe: &TrailingSlashTelemetryStripe = self.stripe();
        stripe.requests_evaluated.fetch_add(1, Ordering::Relaxed);
        let req: &Request = ctx.get_request();
        let path: &str = req.get_path();
        let method: &Method = req.get_method();
        let (policy_idx, matched_override): (usize, bool) = self.resolve_policy_idx(path);
        let policy: &CompiledPolicy = &policies[policy_idx];
        if policy.mode == TrailingSlashMode::Disabled {
            stripe.skipped_disabled.fetch_add(1, Ordering::Relaxed);
            set_context_attr_reusing_slot(
                ctx,
                ATTR_MAP_KEY_DECISION,
                Arc::clone(&policy.disabled_slot_attr),
            );
            return Ok(Status::Continue);
        }
        if (policy.enforced_methods & method_to_bit(method)) == 0 {
            stripe.skipped_method.fetch_add(1, Ordering::Relaxed);
            set_context_attr_reusing_slot(
                ctx,
                ATTR_MAP_KEY_DECISION,
                Arc::clone(&policy.skipped_method_slot_attr),
            );
            return Ok(Status::Continue);
        }
        match evaluate_path_canonical(
            path,
            policy.mode,
            policy.skip_file_extensions,
            policy.block_open_redirect,
        ) {
            PathEvalKind::Canonical => {
                stripe.passed_canonical.fetch_add(1, Ordering::Relaxed);
                set_context_attr_reusing_slot(
                    ctx,
                    ATTR_MAP_KEY_DECISION,
                    Arc::clone(&policy.pass_slot_attr),
                );
                Ok(Status::Continue)
            }
            PathEvalKind::SkippedExtension => {
                stripe.skipped_extension.fetch_add(1, Ordering::Relaxed);
                set_context_attr_reusing_slot(
                    ctx,
                    ATTR_MAP_KEY_DECISION,
                    Arc::clone(&policy.skipped_ext_slot_attr),
                );
                Ok(Status::Continue)
            }
            PathEvalKind::Unsafe => {
                let is_head: bool = method.is_head();
                let is_http11: bool = req.get_version().is_http1_1();
                stripe.rejected_unsafe.fetch_add(1, Ordering::Relaxed);
                set_context_attr_reusing_slot(
                    ctx,
                    ATTR_MAP_KEY_DECISION,
                    Arc::clone(&policy.unsafe_slot_attr),
                );
                if is_http11 {
                    return Err(Arc::clone(if is_head {
                        wire_400_head
                    } else {
                        wire_400_full
                    }));
                }
                let version: HttpVersion = ctx.get_request().get_version().clone();
                Self::write_structured_400(ctx.get_mut_response(), version, is_head);
                Ok(Status::Reject)
            }
            PathEvalKind::Redirect(canon_cow) => {
                let is_head: bool = method.is_head();
                let is_http11: bool = req.get_version().is_http1_1();
                let Some(location) = build_redirect_location(
                    canon_cow.as_ref(),
                    req.get_querys(),
                    policy.preserve_query,
                ) else {
                    stripe.rejected_unsafe.fetch_add(1, Ordering::Relaxed);
                    set_context_attr_reusing_slot(
                        ctx,
                        ATTR_MAP_KEY_DECISION,
                        Arc::clone(&policy.unsafe_slot_attr),
                    );
                    if is_http11 {
                        return Err(Arc::clone(if is_head {
                            wire_400_head
                        } else {
                            wire_400_full
                        }));
                    }
                    let version: HttpVersion = ctx.get_request().get_version().clone();
                    Self::write_structured_400(ctx.get_mut_response(), version, is_head);
                    return Ok(Status::Reject);
                };
                stripe.redirected_total.fetch_add(1, Ordering::Relaxed);
                if policy.mode == TrailingSlashMode::Strip {
                    stripe.redirected_strip.fetch_add(1, Ordering::Relaxed);
                } else {
                    stripe.redirected_append.fetch_add(1, Ordering::Relaxed);
                }
                if policy.emit_canonical_link {
                    stripe
                        .canonical_link_injected
                        .fetch_add(1, Ordering::Relaxed);
                }
                if policy.emit_canonical_header {
                    stripe
                        .canonical_header_injected
                        .fetch_add(1, Ordering::Relaxed);
                }
                let status_code: u16 = policy.status.code();
                let canon_box: Box<str> = Box::from(canon_cow.as_ref());
                let wire_opt: Option<Arc<[u8]>> = if is_http11 {
                    Some(build_redirect_wire_h1(
                        policy,
                        canonical_origin.as_deref(),
                        &location,
                        &canon_box,
                    ))
                } else {
                    None
                };
                let slot: ArcAnySendSync = Arc::new(TrailingSlashContextSlot {
                    policy_idx,
                    matched_override,
                    outcome: TrailingSlashOutcome::Redirected,
                    redirect_status: Some(status_code),
                    canonical_path: Some(canon_box.clone()),
                    redirect_location: Some(Box::from(location.as_str())),
                });
                let version: HttpVersion = ctx.get_request().get_version().clone();
                set_context_attr_reusing_slot(ctx, ATTR_MAP_KEY_DECISION, slot);
                if let Some(wire) = wire_opt {
                    return Err(wire);
                }
                self.write_structured_redirect(
                    ctx.get_mut_response(),
                    policy,
                    &location,
                    &canon_box,
                    version,
                );
                Ok(Status::Reject)
            }
        }
    }

    /// Injects optional canonical `Link` and `X-Canonical-Path` headers onto passthrough responses.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request/response context.
    ///
    /// # Returns
    ///
    /// - `usize` - Number of canonical response headers injected.
    pub(crate) fn apply_response_internal(&self, ctx: &mut Context) -> usize {
        let Self {
            policies,
            canonical_origin,
            skip_if_present,
            has_any_response_headers,
            ..
        } = self;
        if !*has_any_response_headers {
            return 0;
        }
        let Some((policy_idx, outcome)) =
            find_attr_ref(ctx.get_attributes(), ATTR_MAP_KEY_DECISION)
                .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<TrailingSlashContextSlot>())
                .map(|slot: &TrailingSlashContextSlot| (slot.policy_idx, slot.outcome))
        else {
            return 0;
        };
        if outcome != TrailingSlashOutcome::PassedCanonical {
            return 0;
        }
        let policy: &CompiledPolicy = &policies[policy_idx];
        if !policy.has_response_headers {
            return 0;
        }
        let stripe: &TrailingSlashTelemetryStripe = self.stripe();
        let req_path_len: usize = ctx.get_request().get_path().len();
        let mut path_stack: [MaybeUninit<u8>; LINK_HEADER_STACK_CAP] =
            [const { MaybeUninit::uninit() }; LINK_HEADER_STACK_CAP];
        let path_owned: String;
        let canonical_path: &str = if req_path_len <= LINK_HEADER_STACK_CAP {
            let src: &[u8] = ctx.get_request().get_path().as_bytes();
            let dst: *mut u8 = path_stack.as_mut_ptr().cast::<u8>();
            // SAFETY: `req_path_len <= LINK_HEADER_STACK_CAP` and `src` is valid UTF-8.
            unsafe {
                copy_nonoverlapping(src.as_ptr(), dst, req_path_len);
                from_utf8_unchecked(from_raw_parts(dst.cast_const(), req_path_len))
            }
        } else {
            path_owned = ctx.get_request().get_path().clone();
            path_owned.as_str()
        };
        let headers: &mut ResponseHeaders = ctx.get_mut_response().get_mut_headers();
        let mut written: usize = 0;
        if policy.emit_canonical_link
            && write_canonical_link_header(
                headers,
                canonical_origin.as_deref(),
                canonical_path,
                *skip_if_present,
            )
        {
            stripe
                .canonical_link_injected
                .fetch_add(1, Ordering::Relaxed);
            written += 1;
        }
        if policy.emit_canonical_header
            && write_response_header(
                headers,
                HEADER_X_CANONICAL_PATH,
                canonical_path,
                *skip_if_present,
            )
        {
            stripe
                .canonical_header_injected
                .fetch_add(1, Ordering::Relaxed);
            written += 1;
        }
        written
    }
}

/// Inherent compilation, evaluation, response-header, and telemetry APIs for [`TrailingSlashEngine`].
impl TrailingSlashEngine {
    /// Validates and compiles a [`TrailingSlashConfig`] into an immutable zero-allocation engine.
    ///
    /// # Arguments
    ///
    /// - `TrailingSlashConfig` - Declarative trailing-slash configuration.
    ///
    /// # Returns
    ///
    /// - `TrailingSlashResult<Self>` - Ready compiled engine or validation error.
    pub fn compile(config: TrailingSlashConfig) -> TrailingSlashResult<Self> {
        let canonical_origin: Option<Box<str>> = match config.try_get_canonical_origin().as_deref()
        {
            Some(raw) => Some(validate_canonical_origin(raw)?),
            None => None,
        };
        let mut policies: Vec<CompiledPolicy> = Vec::with_capacity(1 + config.get_rules().len());
        policies.push(compile_policy(config.get_default_policy(), 0, false)?);
        let mut exact_map: HashMapXxHash3_64<Box<str>, usize> =
            HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
        let mut prefix_rules: Vec<CompiledPrefixRule> = Vec::new();
        for rule in config.get_rules() {
            let norm_path: Box<str> = normalize_rule_path(rule.get_pattern())?;
            let policy_idx: usize = policies.len();
            match rule.get_match_kind() {
                TrailingSlashPathMatch::Exact => {
                    if exact_map.contains_key(&norm_path) {
                        return Err(TrailingSlashError::DuplicateRule(norm_path.into_string()));
                    }
                    policies.push(compile_policy(rule.get_policy(), policy_idx, true)?);
                    let _: Option<usize> = exact_map.insert(norm_path, policy_idx);
                }
                TrailingSlashPathMatch::Prefix => {
                    if prefix_rules
                        .iter()
                        .any(|r: &CompiledPrefixRule| r.prefix == norm_path)
                    {
                        return Err(TrailingSlashError::DuplicateRule(norm_path.into_string()));
                    }
                    policies.push(compile_policy(rule.get_policy(), policy_idx, true)?);
                    prefix_rules.push(CompiledPrefixRule {
                        prefix: norm_path,
                        policy_idx,
                    });
                }
            }
        }
        prefix_rules.sort_by(|a: &CompiledPrefixRule, b: &CompiledPrefixRule| {
            b.prefix.len().cmp(&a.prefix.len())
        });
        let has_exact: bool = !exact_map.is_empty();
        let has_prefixes: bool = !prefix_rules.is_empty();
        let mut exact_first_mask: [u64; 4] = [0u64; 4];
        let mut exact_has_root: bool = false;
        let mut exact_min_len: usize = usize::MAX;
        let mut exact_max_len: usize = 0;
        for key in exact_map.keys() {
            let kb: &[u8] = key.as_bytes();
            if kb.len() == 1 {
                exact_has_root = true;
            } else {
                if kb.len() < exact_min_len {
                    exact_min_len = kb.len();
                }
                if kb.len() > exact_max_len {
                    exact_max_len = kb.len();
                }
                let b: u8 = kb[1];
                exact_first_mask[(b >> 6) as usize] |= 1u64 << (b & 63);
            }
        }
        let mut prefix_first_mask: [u64; 4] = [0u64; 4];
        let mut prefix_has_root: bool = false;
        let mut prefix_min_len: usize = usize::MAX;
        for rule in &prefix_rules {
            let pb: &[u8] = rule.prefix.as_bytes();
            if pb.len() == 1 {
                prefix_has_root = true;
            } else {
                if pb.len() < prefix_min_len {
                    prefix_min_len = pb.len();
                }
                let b: u8 = pb[1];
                prefix_first_mask[(b >> 6) as usize] |= 1u64 << (b & 63);
            }
        }
        let has_any_response_headers: bool = policies
            .iter()
            .any(|p: &CompiledPolicy| p.has_response_headers);
        let telemetry: Box<[TrailingSlashTelemetryStripe; TELEMETRY_STRIPES]> =
            Box::new(from_fn(|_: usize| TrailingSlashTelemetryStripe::default()));
        Ok(Self {
            inner: Arc::new(TrailingSlashEngineInner {
                policies: policies.into_boxed_slice(),
                exact_map,
                exact_first_mask,
                exact_has_root,
                exact_min_len,
                exact_max_len,
                prefix_rules: prefix_rules.into_boxed_slice(),
                prefix_first_mask,
                prefix_has_root,
                prefix_min_len,
                has_exact,
                has_prefixes,
                has_any_response_headers,
                canonical_origin,
                skip_if_present: config.get_skip_if_present(),
                wire_400_full: build_400_wire(false),
                wire_400_head: build_400_wire(true),
                telemetry,
            }),
        })
    }

    /// Evaluates the incoming request in `ctx` and returns the recorded [`TrailingSlashDecision`].
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `TrailingSlashDecision` - Recorded normalization or redirect decision.
    #[inline]
    pub fn evaluate_request(&self, ctx: &mut Context) -> TrailingSlashDecision {
        let Self { inner } = self;
        let _: Result<Status, Arc<[u8]>> = inner.evaluate_internal(ctx);
        TrailingSlashPlugin::get_decision(ctx).unwrap_or_default()
    }

    /// Executes the full request lifecycle, writing HTTP/1.1 redirect or `400` wire frames directly onto `stream`.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client transport stream.
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Continue` to proceed or `Status::Reject` after sending a redirect/rejection.
    pub async fn handle_request(&self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Self { inner } = self;
        match inner.evaluate_internal(ctx) {
            Ok(status) => {
                if status == Status::Reject {
                    let is_head: bool = ctx.get_request().get_method().is_head();
                    let resp: &mut Response = ctx.get_mut_response();
                    let _: Result<(), ResponseError> = if is_head {
                        stream.try_send_response_head(resp).await
                    } else {
                        stream.try_send_response(resp).await
                    };
                }
                status
            }
            Err(wire) => {
                let _: Result<(), ResponseError> = stream.try_send(wire.as_ref()).await;
                let _: Result<(), ResponseError> = stream.try_flush().await;
                Status::Reject
            }
        }
    }

    /// Injects configured canonical `Link` and `X-Canonical-Path` headers onto passthrough responses in `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `usize` - Number of headers injected.
    #[inline]
    pub fn apply_response_headers(&self, ctx: &mut Context) -> usize {
        let Self { inner } = self;
        inner.apply_response_internal(ctx)
    }

    /// Aggregates all 32 cache-line-aligned atomic telemetry stripes into a [`TrailingSlashMetricsSnapshot`].
    ///
    /// # Returns
    ///
    /// - `TrailingSlashMetricsSnapshot` - Aggregated point-in-time telemetry snapshot.
    pub fn metrics(&self) -> TrailingSlashMetricsSnapshot {
        let Self { inner } = self;
        let mut snap: TrailingSlashMetricsSnapshot = TrailingSlashMetricsSnapshot::default();
        for stripe in inner.telemetry.iter() {
            snap.requests_evaluated += stripe.requests_evaluated.load(Ordering::Relaxed);
            snap.passed_canonical += stripe.passed_canonical.load(Ordering::Relaxed);
            snap.redirected_total += stripe.redirected_total.load(Ordering::Relaxed);
            snap.redirected_strip += stripe.redirected_strip.load(Ordering::Relaxed);
            snap.redirected_append += stripe.redirected_append.load(Ordering::Relaxed);
            snap.skipped_extension += stripe.skipped_extension.load(Ordering::Relaxed);
            snap.skipped_method += stripe.skipped_method.load(Ordering::Relaxed);
            snap.skipped_disabled += stripe.skipped_disabled.load(Ordering::Relaxed);
            snap.rejected_unsafe += stripe.rejected_unsafe.load(Ordering::Relaxed);
            snap.canonical_link_injected += stripe.canonical_link_injected.load(Ordering::Relaxed);
            snap.canonical_header_injected +=
                stripe.canonical_header_injected.load(Ordering::Relaxed);
        }
        snap
    }

    /// Resets all 32 atomic telemetry stripes back to zero.
    pub fn reset_metrics(&self) {
        let Self { inner } = self;
        for stripe in inner.telemetry.iter() {
            stripe.requests_evaluated.store(0, Ordering::Relaxed);
            stripe.passed_canonical.store(0, Ordering::Relaxed);
            stripe.redirected_total.store(0, Ordering::Relaxed);
            stripe.redirected_strip.store(0, Ordering::Relaxed);
            stripe.redirected_append.store(0, Ordering::Relaxed);
            stripe.skipped_extension.store(0, Ordering::Relaxed);
            stripe.skipped_method.store(0, Ordering::Relaxed);
            stripe.skipped_disabled.store(0, Ordering::Relaxed);
            stripe.rejected_unsafe.store(0, Ordering::Relaxed);
            stripe.canonical_link_injected.store(0, Ordering::Relaxed);
            stripe.canonical_header_injected.store(0, Ordering::Relaxed);
        }
    }
}

/// Inherent global lifecycle, context inspection, and telemetry APIs for [`TrailingSlashPlugin`].
impl TrailingSlashPlugin {
    /// Compiles and installs the global [`TrailingSlashEngine`] once before starting the server.
    ///
    /// # Arguments
    ///
    /// - `TrailingSlashConfig` - Configuration to compile and install.
    ///
    /// # Returns
    ///
    /// - `TrailingSlashResult<TrailingSlashEngine>` - Cloned engine handle or error.
    pub fn init(config: TrailingSlashConfig) -> TrailingSlashResult<TrailingSlashEngine> {
        let engine: TrailingSlashEngine = TrailingSlashEngine::compile(config)?;
        GLOBAL_TRAILING_SLASH_ENGINE
            .set(engine.clone())
            .map_err(|_: TrailingSlashEngine| TrailingSlashError::AlreadyInitialized)?;
        Ok(engine)
    }

    /// Reports whether [`TrailingSlashPlugin::init`] has installed a global engine.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` after a successful [`Self::init`] call.
    #[inline(always)]
    pub fn is_initialized() -> bool {
        GLOBAL_TRAILING_SLASH_ENGINE.get().is_some()
    }

    /// Returns a cloned handle to the global [`TrailingSlashEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<TrailingSlashEngine>` - Installed engine handle, or `None`.
    #[inline(always)]
    pub fn engine() -> Option<TrailingSlashEngine> {
        GLOBAL_TRAILING_SLASH_ENGINE.get().cloned()
    }

    /// Reads the [`TrailingSlashDecision`] recorded on `ctx` by [`TrailingSlashRequestHook`], if any.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<TrailingSlashDecision>` - Materialized decision metadata, if present.
    #[inline]
    pub fn get_decision(ctx: &Context) -> Option<TrailingSlashDecision> {
        let req_path: &str = ctx.get_request().get_path();
        find_attr_ref(ctx.get_attributes(), ATTR_MAP_KEY_DECISION)
            .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<TrailingSlashContextSlot>())
            .map(|slot: &TrailingSlashContextSlot| {
                TrailingSlashEngineInner::materialize_decision(slot, req_path)
            })
    }

    /// Aggregates global telemetry metrics, or returns zeroed defaults when uninitialized.
    ///
    /// # Returns
    ///
    /// - `TrailingSlashMetricsSnapshot` - Aggregated global metrics.
    pub fn metrics() -> TrailingSlashMetricsSnapshot {
        GLOBAL_TRAILING_SLASH_ENGINE.get().map_or_else(
            TrailingSlashMetricsSnapshot::default,
            TrailingSlashEngine::metrics,
        )
    }

    /// Resets global telemetry counters when initialized.
    pub fn reset_metrics() {
        if let Some(engine) = GLOBAL_TRAILING_SLASH_ENGINE.get() {
            engine.reset_metrics();
        }
    }
}

/// Implements [`ServerHook`] for [`TrailingSlashRequestHook`] (`#[request_middleware(-138)]`).
impl ServerHook for TrailingSlashRequestHook {
    /// Zero-future synchronous fast path for uninitialized, canonical, skipped, and non-HTTP/1.1 requests.
    ///
    /// Only defers to [`Self::handle`] when an HTTP/1.1 redirect or `400 Bad Request` wire frame must
    /// be flushed asynchronously onto `stream`.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client transport stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Synchronous continuation/rejection, or `None` to flush asynchronously.
    #[inline(always)]
    fn try_handle_sync(_stream: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = GLOBAL_TRAILING_SLASH_ENGINE.get() else {
            return Some(Status::Continue);
        };
        match engine.inner.evaluate_internal(ctx) {
            Ok(status) => Some(status),
            Err(wire) => {
                stash_pending_wire(ctx, wire);
                None
            }
        }
    }

    /// Constructs the request hook, consuming any staged HTTP/1.1 wire frame from `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client transport stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed request hook.
    async fn new(_stream: &mut Stream, ctx: &mut Context) -> Self {
        Self {
            pending_wire: take_pending_wire(ctx),
        }
    }

    /// Flushes a staged HTTP/1.1 redirect/`400` wire frame or evaluates directly on async fallback.
    ///
    /// # Arguments
    ///
    /// - `Self` - Constructed request hook.
    /// - `&mut Stream` - Active client transport stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Reject` after redirecting/rejecting, or `Status::Continue`.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Self { pending_wire } = self;
        if let Some(wire) = pending_wire {
            let _: Result<(), ResponseError> = stream.try_send(wire.as_ref()).await;
            let _: Result<(), ResponseError> = stream.try_flush().await;
            return Status::Reject;
        }
        let Some(engine) = GLOBAL_TRAILING_SLASH_ENGINE.get() else {
            return Status::Continue;
        };
        engine.handle_request(stream, ctx).await
    }
}

/// Implements [`ServerHook`] for [`TrailingSlashResponseHook`] (`#[response_middleware(-28)]`).
impl ServerHook for TrailingSlashResponseHook {
    /// Zero-future synchronous fast path injecting configured canonical `Link` and `X-Canonical-Path` headers.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client transport stream.
    /// - `&mut Context` - Active Hyperlane request/response context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[inline(always)]
    fn try_handle_sync(_stream: &mut Stream, ctx: &mut Context) -> Option<Status> {
        if let Some(engine) = GLOBAL_TRAILING_SLASH_ENGINE.get() {
            let _: usize = engine.apply_response_headers(ctx);
        }
        Some(Status::Continue)
    }

    /// Constructs the response hook instance.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client transport stream.
    /// - `&mut Context` - Active Hyperlane request/response context.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed response hook.
    async fn new(_stream: &mut Stream, _ctx: &mut Context) -> Self {
        Self
    }

    /// Fallback async entry point injecting canonical response headers.
    ///
    /// # Arguments
    ///
    /// - `Self` - Constructed response hook.
    /// - `&mut Stream` - Active client transport stream.
    /// - `&mut Context` - Active Hyperlane request/response context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always `Status::Continue`.
    async fn handle(self, _stream: &mut Stream, ctx: &mut Context) -> Status {
        if let Some(engine) = GLOBAL_TRAILING_SLASH_ENGINE.get() {
            let _: usize = engine.apply_response_headers(ctx);
        }
        Status::Continue
    }
}
