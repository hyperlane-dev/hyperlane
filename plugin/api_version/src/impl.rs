use super::*;

/// Formats [`ApiVersionConfigError`] as a human-readable English error message.
impl Display for ApiVersionConfigError {
    /// Writes the configuration error description into `formatter`.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting result.
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        let msg: &str = match self {
            Self::EmptyPolicies => ERR_EMPTY_POLICIES,
            Self::TooManyPolicies => ERR_TOO_MANY_POLICIES,
            Self::EmptyStrategies => ERR_EMPTY_STRATEGIES,
            Self::InvalidVersion => ERR_INVALID_VERSION,
            Self::DuplicateVersion => ERR_DUPLICATE_VERSION,
            Self::UnknownDefaultVersion => ERR_UNKNOWN_DEFAULT,
            Self::InvalidHeaderName => ERR_INVALID_HEADER_NAME,
            Self::InvalidParamName => ERR_INVALID_PARAM_NAME,
            Self::InvalidHeaderValue => ERR_INVALID_HEADER_VALUE,
            Self::InvalidVendorPrefix => ERR_INVALID_VENDOR_PREFIX,
            Self::InvalidPath => ERR_INVALID_PATH,
            Self::AlreadyInitialized => ERR_ALREADY_INITIALIZED,
        };
        formatter.write_str(msg)
    }
}

/// Implements [`Error`] for [`ApiVersionConfigError`].
impl Error for ApiVersionConfigError {}

/// Inherent builder helpers for [`ApiVersionPolicy`].
impl ApiVersionPolicy {
    /// Creates a new API version policy for `version` with the specified `lifecycle`.
    ///
    /// # Arguments
    ///
    /// - `V` - Canonical version identifier (e.g., `"v1"`, `"v2"`).
    /// - `VersionLifecycle` - Lifecycle state (`Active`, `Deprecated`, or `Sunset`).
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed policy ready for optional alias chaining.
    pub fn new<V>(version: V, lifecycle: VersionLifecycle) -> Self
    where
        V: Into<String>,
    {
        Self {
            version: version.into(),
            lifecycle,
            aliases: Vec::new(),
        }
    }

    /// Registers an alternative token alias mapping to this policy's canonical version.
    ///
    /// # Arguments
    ///
    /// - `A` - Alias token (e.g., `"1"` for `"v1"`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_alias<A>(mut self, alias: A) -> Self
    where
        A: Into<String>,
    {
        self.get_mut_aliases().push(alias.into());
        self
    }

    /// Registers multiple alternative token aliases mapping to this policy's canonical version.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator yielding alias strings.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_aliases<I, A>(mut self, aliases: I) -> Self
    where
        I: IntoIterator<Item = A>,
        A: Into<String>,
    {
        for alias in aliases {
            self.get_mut_aliases().push(alias.into());
        }
        self
    }
}

/// Constructs a production-ready default [`ApiVersionConfig`].
impl Default for ApiVersionConfig {
    /// Creates a default configuration checking path prefix, custom headers (`API-Version`,
    /// `X-API-Version`), `Accept` parameter (`version`), and query parameter (`api-version`).
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration awaiting `.with_policy(...)` entries.
    fn default() -> Self {
        Self {
            mode: ApiVersionMode::Enforce,
            strategies: vec![
                VersionSource::PathPrefix,
                VersionSource::Header,
                VersionSource::AcceptMediaType,
                VersionSource::QueryParam,
            ],
            policies: Vec::new(),
            default_version: None,
            unknown_status: UnsupportedVersionStatus::BadRequest,
            path_prefix_base: String::new(),
            strip_version_prefix: false,
            header_names: vec![
                DEFAULT_API_VERSION_HEADER.to_owned(),
                DEFAULT_X_API_VERSION_HEADER.to_owned(),
            ],
            vendor_prefix: None,
            accept_param_name: DEFAULT_ACCEPT_PARAM_NAME.to_owned(),
            query_param_name: DEFAULT_QUERY_PARAM_NAME.to_owned(),
            response_version_header: Some(DEFAULT_RESPONSE_VERSION_HEADER.to_owned()),
            resolved_request_header: Some(DEFAULT_RESOLVED_REQUEST_HEADER.to_owned()),
            emit_vary: true,
            exempt_paths: Vec::new(),
            exempt_prefixes: Vec::new(),
            methods_mask: METHOD_MASK_ALL,
        }
    }
}

/// Fluent builder helpers for [`ApiVersionConfig`].
impl ApiVersionConfig {
    /// Sets the enforcement mode (`Enforce` or `Monitor`).
    ///
    /// # Arguments
    ///
    /// - `ApiVersionMode` - Desired enforcement mode.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_mode(mut self, mode: ApiVersionMode) -> Self {
        self.set_mode(mode);
        self
    }

    /// Replaces the ordered extraction strategy precedence list.
    ///
    /// # Arguments
    ///
    /// - `Vec<VersionSource>` - Ordered strategies evaluated left-to-right.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_strategies(mut self, strategies: Vec<VersionSource>) -> Self {
        self.set_strategies(strategies);
        self
    }

    /// Appends one [`ApiVersionPolicy`] to the configuration.
    ///
    /// # Arguments
    ///
    /// - `ApiVersionPolicy` - Version lifecycle policy to register.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_policy(mut self, policy: ApiVersionPolicy) -> Self {
        self.get_mut_policies().push(policy);
        self
    }

    /// Configures a fallback default version used when no extraction strategy matches.
    ///
    /// # Arguments
    ///
    /// - `V` - Canonical version or alias registered in `policies`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_default_version<V>(mut self, version: V) -> Self
    where
        V: Into<String>,
    {
        self.set_default_version(Some(version.into()));
        self
    }

    /// Sets the HTTP rejection status emitted for unsupported or missing versions (`400` or `406`).
    ///
    /// # Arguments
    ///
    /// - `UnsupportedVersionStatus` - Rejection status variant.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_unknown_status(mut self, status: UnsupportedVersionStatus) -> Self {
        self.set_unknown_status(status);
        self
    }

    /// Configures an optional base path prefix preceding the version segment (e.g., `"/api"`).
    ///
    /// # Arguments
    ///
    /// - `P` - Base prefix string starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_path_prefix_base<P>(mut self, prefix: P) -> Self
    where
        P: Into<String>,
    {
        self.set_path_prefix_base(prefix.into());
        self
    }

    /// Configures whether matched path-prefix version segments are stripped from `request.path`.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to normalize `/v1/users` to `/users` before route matching.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_strip_version_prefix(mut self, strip: bool) -> Self {
        self.set_strip_version_prefix(strip);
        self
    }

    /// Replaces the ordered list of custom request headers checked by [`VersionSource::Header`].
    ///
    /// # Arguments
    ///
    /// - `Vec<String>` - Ordered header names.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_header_names(mut self, header_names: Vec<String>) -> Self {
        self.set_header_names(header_names);
        self
    }

    /// Configures the RFC 9110 `Accept` vendor media-type prefix (e.g., `"application/vnd.acme."`).
    ///
    /// # Arguments
    ///
    /// - `P` - Vendor media-type prefix ending right before the version token.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_vendor_prefix<P>(mut self, prefix: P) -> Self
    where
        P: Into<String>,
    {
        self.set_vendor_prefix(Some(prefix.into()));
        self
    }

    /// Configures the `Accept` media-type parameter name carrying the version (default `"version"`).
    ///
    /// # Arguments
    ///
    /// - `P` - Parameter name.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_accept_param_name<P>(mut self, param_name: P) -> Self
    where
        P: Into<String>,
    {
        self.set_accept_param_name(param_name.into());
        self
    }

    /// Configures the query parameter name carrying the version (default `"api-version"`).
    ///
    /// # Arguments
    ///
    /// - `P` - Query parameter name.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_query_param_name<P>(mut self, param_name: P) -> Self
    where
        P: Into<String>,
    {
        self.set_query_param_name(param_name.into());
        self
    }

    /// Configures or disables the response header echoing the resolved canonical API version.
    ///
    /// # Arguments
    ///
    /// - `Option<String>` - Header name or `None` to omit.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_response_version_header(mut self, header: Option<String>) -> Self {
        self.set_response_version_header(header);
        self
    }

    /// Configures or disables the request header propagating the resolved canonical API version.
    ///
    /// # Arguments
    ///
    /// - `Option<String>` - Header name or `None` to omit.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_resolved_request_header(mut self, header: Option<String>) -> Self {
        self.set_resolved_request_header(header);
        self
    }

    /// Enables or disables automatic `Vary` header merging for header/`Accept` extraction strategies.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to emit and merge `Vary`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_emit_vary(mut self, emit: bool) -> Self {
        self.set_emit_vary(emit);
        self
    }

    /// Exempts an exact request path from API versioning (e.g., `"/healthz"`).
    ///
    /// # Arguments
    ///
    /// - `P` - Exact path starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_exempt_path<P>(mut self, path: P) -> Self
    where
        P: Into<String>,
    {
        self.get_mut_exempt_paths().push(path.into());
        self
    }

    /// Exempts a segment-bounded path prefix from API versioning (e.g., `"/internal"`).
    ///
    /// # Arguments
    ///
    /// - `P` - Prefix starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_exempt_prefix<P>(mut self, prefix: P) -> Self
    where
        P: Into<String>,
    {
        self.get_mut_exempt_prefixes().push(prefix.into());
        self
    }

    /// Sets the active HTTP method bitmask governing which methods undergo API versioning.
    ///
    /// # Arguments
    ///
    /// - `u16` - Bitmask composed of [`METHOD_BIT_*`] constants.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_methods_mask(mut self, mask: u16) -> Self {
        self.set_methods_mask(mask);
        self
    }
}

/// Inherent implementation of [`ApiVersionEngineInner`].
impl ApiVersionEngineInner {
    /// Checks whether `path` is exempted via exact path or segment-bounded prefix rules.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when exempted.
    #[inline(always)]
    pub(crate) fn is_exempt_path(&self, path: &str) -> bool {
        let Self {
            has_exemptions,
            exempt_small,
            exempt_set,
            exempt_exact_mask,
            exempt_exact_min_len,
            exempt_exact_max_len,
            exempt_exact_has_root,
            exempt_prefixes,
            min_exempt_prefix_len,
            exempt_prefix_byte1_mask,
            has_root_exempt_prefix,
            ..
        } = self;
        if !*has_exemptions {
            return false;
        }
        let pb: &[u8] = path.as_bytes();
        let plen: usize = pb.len();
        if !exempt_small.is_empty() || exempt_set.is_some() {
            let exact_possible: bool = if plen <= 1 {
                *exempt_exact_has_root
            } else if plen < *exempt_exact_min_len || plen > *exempt_exact_max_len {
                false
            } else {
                let b: usize = path_filter_bit(pb, *exempt_exact_min_len);
                (exempt_exact_mask[b >> 6] & (1u64 << (b & 63))) != 0
            };
            if exact_possible {
                if let Some(set) = exempt_set.as_ref() {
                    if set.contains(path) {
                        return true;
                    }
                } else if exempt_small.iter().any(|p: &String| p == path) {
                    return true;
                }
            }
        }
        if exempt_prefixes.is_empty() {
            return false;
        }
        if !*has_root_exempt_prefix {
            if plen < *min_exempt_prefix_len {
                return false;
            }
            let b: usize = path_filter_bit(pb, *min_exempt_prefix_len);
            if (exempt_prefix_byte1_mask[b >> 6] & (1u64 << (b & 63))) == 0 {
                return false;
            }
        }
        exempt_prefixes
            .iter()
            .any(|prefix: &String| path_matches_segment_prefix(path, prefix))
    }

    /// Looks up a compiled policy index by canonical version name or alias without hashing on small tables.
    ///
    /// # Arguments
    ///
    /// - `&str` - Candidate version token.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Matched policy index in `self.policies`, or `None`.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn lookup_policy(&self, token: &str) -> Option<usize> {
        let Self {
            policy_len_mask,
            policy_lookup_small,
            policy_lookup,
            ..
        } = self;
        let t_bytes: &[u8] = token.as_bytes();
        let bit: usize = t_bytes.len().min(63);
        if (*policy_len_mask & (1u64 << bit)) == 0 {
            return None;
        }
        if let Some(map) = policy_lookup.as_ref() {
            return map.get(token).copied();
        }
        for (key, idx) in policy_lookup_small.iter() {
            if key.as_bytes() == t_bytes {
                return Some(*idx);
            }
        }
        None
    }

    /// Extracts a borrowed candidate from `req` in strategy order, forwarding pre-resolved `PathPrefix` indices.
    ///
    /// # Arguments
    ///
    /// - `&'a Request` - Incoming HTTP request.
    ///
    /// # Returns
    ///
    /// - `Option<ExtractedVersionCandidate<'a>>` - Borrowed version candidate if any strategy matched.
    fn extract_candidate<'a>(&self, req: &'a Request) -> Option<ExtractedVersionCandidate<'a>> {
        let Self {
            strategies,
            path_prefix_base,
            strip_version_prefix,
            header_names,
            vendor_prefix,
            accept_param_name,
            query_param_name,
            ..
        } = self;
        for &strategy in strategies.iter() {
            match strategy {
                VersionSource::PathPrefix => {
                    if let Some((seg, tail)) =
                        split_path_prefix_segment(req.get_path(), path_prefix_base)
                        && let Some(idx) = self.lookup_policy(seg)
                    {
                        let next_tail: Option<&'a str> = if *strip_version_prefix {
                            Some(tail)
                        } else {
                            None
                        };
                        return Some(ExtractedVersionCandidate {
                            token: seg,
                            resolved_index: Some(idx),
                            source: VersionSource::PathPrefix,
                            tail: next_tail,
                        });
                    }
                }
                VersionSource::Header => {
                    let headers: &RequestHeaders = req.get_headers();
                    for name in header_names.iter() {
                        if let Some(vals) = find_request_header_values(headers, name)
                            && let Some(first) = vals.front()
                        {
                            let trimmed: &'a str = first.trim();
                            if !trimmed.is_empty() {
                                return Some(ExtractedVersionCandidate {
                                    token: trimmed,
                                    resolved_index: None,
                                    source: VersionSource::Header,
                                    tail: None,
                                });
                            }
                        }
                    }
                }
                VersionSource::AcceptMediaType => {
                    if let Some(vals) = find_request_header_values(req.get_headers(), ACCEPT) {
                        for val in vals.iter() {
                            if let Some(token) = extract_accept_version(
                                val,
                                vendor_prefix.as_deref(),
                                accept_param_name,
                            ) {
                                return Some(ExtractedVersionCandidate {
                                    token,
                                    resolved_index: None,
                                    source: VersionSource::AcceptMediaType,
                                    tail: None,
                                });
                            }
                        }
                    }
                }
                VersionSource::QueryParam => {
                    if let Some(first) = find_query_param_front(req.get_querys(), query_param_name)
                    {
                        let trimmed: &'a str = first.trim();
                        if !trimmed.is_empty() {
                            return Some(ExtractedVersionCandidate {
                                token: trimmed,
                                resolved_index: None,
                                source: VersionSource::QueryParam,
                                tail: None,
                            });
                        }
                    }
                }
                VersionSource::DefaultFallback => {}
            }
        }
        None
    }

    /// Evaluates an incoming request in place, propagating headers/path/context attributes and
    /// updating atomic telemetry.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `ApiVersionDecision` - Resolution or rejection decision.
    pub(crate) fn evaluate_request(&self, ctx: &mut Context) -> ApiVersionDecision {
        let Self {
            mode,
            policies,
            default_policy_index,
            path_prefix_base,
            resolved_request_header,
            methods_mask,
            telemetry,
            ..
        } = self;
        let stripe: &ApiVersionTelemetryStripe = &telemetry[current_stripe_index()];
        let method_bit: u16 = method_to_bit(ctx.get_request().get_method());
        if (*methods_mask & method_bit) == 0 || self.is_exempt_path(ctx.get_request().get_path()) {
            stripe.skipped.fetch_add(1, Ordering::Relaxed);
            return ApiVersionDecision::Skipped;
        }
        let (policy_index, matched_token, source, stripped_path): (
            usize,
            String,
            VersionSource,
            Option<String>,
        ) = match self.extract_candidate(ctx.get_request()) {
            Some(cand) => match cand
                .resolved_index
                .or_else(|| self.lookup_policy(cand.token))
            {
                Some(idx) => {
                    let stripped: Option<String> = cand
                        .tail
                        .map(|tail: &str| build_stripped_path(path_prefix_base, tail));
                    (idx, cand.token.to_owned(), cand.source, stripped)
                }
                None => {
                    stripe.unsupported_rejected.fetch_add(1, Ordering::Relaxed);
                    if *mode == ApiVersionMode::Monitor {
                        return ApiVersionDecision::Skipped;
                    }
                    return ApiVersionDecision::RejectUnsupported(Some(cand.token.to_owned()));
                }
            },
            None => match *default_policy_index {
                Some(idx) => {
                    stripe.defaulted.fetch_add(1, Ordering::Relaxed);
                    (
                        idx,
                        policies[idx].canonical_version.clone(),
                        VersionSource::DefaultFallback,
                        None,
                    )
                }
                None => {
                    stripe.unsupported_rejected.fetch_add(1, Ordering::Relaxed);
                    if *mode == ApiVersionMode::Monitor {
                        return ApiVersionDecision::Skipped;
                    }
                    return ApiVersionDecision::RejectUnsupported(None);
                }
            },
        };
        let policy: &CompiledPolicy = &policies[policy_index];
        let is_deprecated: bool = policy.kind == CompiledLifecycleKind::Deprecated;
        let is_sunset: bool = policy.kind == CompiledLifecycleKind::Sunset;
        let resolved: ResolvedApiVersion = ResolvedApiVersion {
            canonical_version: policy.canonical_version.clone(),
            matched_token,
            source,
            is_deprecated,
            is_sunset,
            policy_index,
        };
        if is_sunset {
            stripe.sunset_rejected.fetch_add(1, Ordering::Relaxed);
            if *mode == ApiVersionMode::Enforce {
                return ApiVersionDecision::RejectSunset(resolved);
            }
        }
        stripe.resolved.fetch_add(1, Ordering::Relaxed);
        if is_deprecated {
            stripe.deprecated_served.fetch_add(1, Ordering::Relaxed);
        }
        if let Some(new_path) = stripped_path {
            ctx.get_mut_request().set_path(new_path);
        }
        if let Some(req_hdr) = resolved_request_header.as_deref() {
            set_request_header_reusing_slot(
                ctx.get_mut_request().get_mut_headers(),
                req_hdr,
                &policy.canonical_version,
            );
        }
        if resolved.matched_token == policy.canonical_version {
            set_context_attr_ref_reusing_slot(
                ctx,
                ATTR_API_VERSION_MAP_KEY,
                &policy.canonical_attrs[version_source_slot(source)],
            );
        } else {
            set_context_attr_reusing_slot(
                ctx,
                ATTR_API_VERSION_MAP_KEY,
                Arc::new(resolved.clone()),
            );
        }
        ApiVersionDecision::Allowed(resolved)
    }

    /// Zero-allocation synchronous request evaluation for [`ApiVersionRequestHook::try_handle_sync`].
    ///
    /// Avoids cloning `canonical_version` and `matched_token` whenever the request resolves to a
    /// canonical active/deprecated version token, reusing pre-allocated `canonical_attrs` slots.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when handled synchronously, or `None` to reject asynchronously.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn evaluate_hook_sync(&self, ctx: &mut Context) -> Option<Status> {
        let Self {
            mode,
            policies,
            default_policy_index,
            path_prefix_base,
            resolved_request_header,
            methods_mask,
            telemetry,
            ..
        } = self;
        let stripe: &ApiVersionTelemetryStripe = &telemetry[current_stripe_index()];
        let method_bit: u16 = method_to_bit(ctx.get_request().get_method());
        if (*methods_mask & method_bit) == 0 || self.is_exempt_path(ctx.get_request().get_path()) {
            stripe.skipped.fetch_add(1, Ordering::Relaxed);
            return Some(Status::Continue);
        }
        let (policy_index, is_canonical, alias_token, source, stripped_path): (
            usize,
            bool,
            Option<String>,
            VersionSource,
            Option<String>,
        ) = match self.extract_candidate(ctx.get_request()) {
            Some(cand) => match cand
                .resolved_index
                .or_else(|| self.lookup_policy(cand.token))
            {
                Some(idx) => {
                    let stripped: Option<String> = cand
                        .tail
                        .map(|tail: &str| build_stripped_path(path_prefix_base, tail));
                    let canonical_hit: bool =
                        cand.token == policies[idx].canonical_version.as_str();
                    let alias: Option<String> = if canonical_hit {
                        None
                    } else {
                        Some(cand.token.to_owned())
                    };
                    (idx, canonical_hit, alias, cand.source, stripped)
                }
                None => {
                    stripe.unsupported_rejected.fetch_add(1, Ordering::Relaxed);
                    if *mode == ApiVersionMode::Monitor {
                        return Some(Status::Continue);
                    }
                    return None;
                }
            },
            None => match *default_policy_index {
                Some(idx) => {
                    stripe.defaulted.fetch_add(1, Ordering::Relaxed);
                    (idx, true, None, VersionSource::DefaultFallback, None)
                }
                None => {
                    stripe.unsupported_rejected.fetch_add(1, Ordering::Relaxed);
                    if *mode == ApiVersionMode::Monitor {
                        return Some(Status::Continue);
                    }
                    return None;
                }
            },
        };
        let policy: &CompiledPolicy = &policies[policy_index];
        let is_deprecated: bool = policy.kind == CompiledLifecycleKind::Deprecated;
        let is_sunset: bool = policy.kind == CompiledLifecycleKind::Sunset;
        if is_sunset {
            stripe.sunset_rejected.fetch_add(1, Ordering::Relaxed);
            if *mode == ApiVersionMode::Enforce {
                let slot: ArcAnySendSync = if is_canonical {
                    Arc::clone(&policy.canonical_attrs[version_source_slot(source)])
                } else {
                    Arc::new(ResolvedApiVersion {
                        canonical_version: policy.canonical_version.clone(),
                        matched_token: alias_token.unwrap_or_default(),
                        source,
                        is_deprecated,
                        is_sunset,
                        policy_index,
                    })
                };
                set_context_attr_reusing_slot(ctx, ATTR_API_VERSION_MAP_KEY, slot);
                return None;
            }
        }
        stripe.resolved.fetch_add(1, Ordering::Relaxed);
        if is_deprecated {
            stripe.deprecated_served.fetch_add(1, Ordering::Relaxed);
        }
        if let Some(new_path) = stripped_path {
            ctx.get_mut_request().set_path(new_path);
        }
        if let Some(req_hdr) = resolved_request_header.as_deref() {
            set_request_header_reusing_slot(
                ctx.get_mut_request().get_mut_headers(),
                req_hdr,
                &policy.canonical_version,
            );
        }
        if is_canonical {
            set_context_attr_ref_reusing_slot(
                ctx,
                ATTR_API_VERSION_MAP_KEY,
                &policy.canonical_attrs[version_source_slot(source)],
            );
        } else {
            let attr_val: ArcAnySendSync = Arc::new(ResolvedApiVersion {
                canonical_version: policy.canonical_version.clone(),
                matched_token: alias_token.unwrap_or_default(),
                source,
                is_deprecated,
                is_sunset,
                policy_index,
            });
            set_context_attr_reusing_slot(ctx, ATTR_API_VERSION_MAP_KEY, attr_val);
        }
        Some(Status::Continue)
    }

    /// Applies pre-formatted RFC 8594 `Deprecation`, `Sunset`, `Link`, `X-API-Version`, and
    /// `Vary` headers to the outgoing response in `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when headers were applied from a resolved API version.
    pub(crate) fn apply_response(&self, ctx: &mut Context) -> bool {
        let Self {
            policies,
            response_version_header,
            vary_tokens,
            vary_joined,
            ..
        } = self;
        let Some(policy_index) =
            find_resolved_attr_ref(ctx).map(|resolved: &ResolvedApiVersion| resolved.policy_index)
        else {
            return false;
        };
        let policy: &CompiledPolicy = &policies[policy_index];
        let headers: &mut ResponseHeaders = ctx.get_mut_response().get_mut_headers();
        if headers.is_empty() {
            let mut batch: [(&str, &str); 5] = [("", ""); 5];
            let mut batch_len: usize = 0;
            if let Some(ver_hdr) = response_version_header.as_deref() {
                batch[batch_len] = (ver_hdr, policy.canonical_version.as_str());
                batch_len += 1;
            }
            if let Some(dep) = policy.deprecation_header.as_deref() {
                batch[batch_len] = (DEPRECATION_HEADER, dep);
                batch_len += 1;
            }
            if let Some(sunset) = policy.sunset_header.as_deref() {
                batch[batch_len] = (SUNSET_HEADER, sunset);
                batch_len += 1;
            }
            if let Some(link) = policy.link_header.as_deref() {
                batch[batch_len] = (LINK_HEADER, link);
                batch_len += 1;
            }
            if let Some(joined) = vary_joined.as_deref() {
                batch[batch_len] = (VARY, joined);
                batch_len += 1;
            }
            if batch_len > 0 {
                headers.reserve(batch_len);
                for &(name, val) in &batch[..batch_len] {
                    insert_fresh_response_header(headers, name, val);
                }
            }
            return true;
        }
        if headers.capacity() <= SMALL_MAP_CAPACITY_LIMIT {
            let ver_hdr_opt: Option<&str> = response_version_header.as_deref();
            let ver_hdr_len: usize = ver_hdr_opt.map_or(0, str::len);
            let mut found_mask: u8 = 0;
            for (k, existing) in headers.iter_mut() {
                let klen: usize = k.len();
                let ks: &str = k.as_str();
                if let Some(ver_hdr) = ver_hdr_opt
                    && klen == ver_hdr_len
                    && ks == ver_hdr
                {
                    found_mask |= 1;
                    if let Some(slot) = existing.front_mut() {
                        if slot.as_str() != policy.canonical_version.as_str() {
                            slot.clear();
                            slot.push_str(policy.canonical_version.as_str());
                        }
                        existing.truncate(1);
                    } else {
                        existing.push_back(policy.canonical_version.clone());
                    }
                    continue;
                }
                match klen {
                    4 => {
                        if ks == VARY {
                            found_mask |= 16;
                            if let Some(joined) = vary_joined.as_deref() {
                                merge_vary_values_in_place(existing, vary_tokens, joined);
                            }
                        } else if ks == LINK_HEADER {
                            found_mask |= 8;
                            if let Some(link) = policy.link_header.as_deref()
                                && !existing.iter().any(|v: &String| v == link)
                            {
                                existing.push_back(link.to_owned());
                            }
                        }
                    }
                    6 if ks == SUNSET_HEADER => {
                        found_mask |= 4;
                        if let Some(sunset) = policy.sunset_header.as_deref() {
                            if let Some(slot) = existing.front_mut() {
                                if slot.as_str() != sunset {
                                    slot.clear();
                                    slot.push_str(sunset);
                                }
                                existing.truncate(1);
                            } else {
                                existing.push_back(sunset.to_owned());
                            }
                        }
                    }
                    11 if ks == DEPRECATION_HEADER => {
                        found_mask |= 2;
                        if let Some(dep) = policy.deprecation_header.as_deref() {
                            if let Some(slot) = existing.front_mut() {
                                if slot.as_str() != dep {
                                    slot.clear();
                                    slot.push_str(dep);
                                }
                                existing.truncate(1);
                            } else {
                                existing.push_back(dep.to_owned());
                            }
                        }
                    }
                    _ => {}
                }
            }
            let mut missing: [(&str, &str); 5] = [("", ""); 5];
            let mut missing_len: usize = 0;
            if (found_mask & 1) == 0
                && let Some(ver_hdr) = ver_hdr_opt
            {
                missing[missing_len] = (ver_hdr, policy.canonical_version.as_str());
                missing_len += 1;
            }
            if (found_mask & 2) == 0
                && let Some(dep) = policy.deprecation_header.as_deref()
            {
                missing[missing_len] = (DEPRECATION_HEADER, dep);
                missing_len += 1;
            }
            if (found_mask & 4) == 0
                && let Some(sunset) = policy.sunset_header.as_deref()
            {
                missing[missing_len] = (SUNSET_HEADER, sunset);
                missing_len += 1;
            }
            if (found_mask & 8) == 0
                && let Some(link) = policy.link_header.as_deref()
            {
                missing[missing_len] = (LINK_HEADER, link);
                missing_len += 1;
            }
            if (found_mask & 16) == 0
                && let Some(joined) = vary_joined.as_deref()
            {
                missing[missing_len] = (VARY, joined);
                missing_len += 1;
            }
            if missing_len > 0 {
                headers.reserve(missing_len);
                for &(name, val) in &missing[..missing_len] {
                    insert_fresh_response_header(headers, name, val);
                }
            }
            return true;
        }
        if let Some(ver_hdr) = response_version_header.as_deref() {
            set_response_header(headers, ver_hdr, &policy.canonical_version);
        }
        if let Some(dep) = policy.deprecation_header.as_deref() {
            set_response_header(headers, DEPRECATION_HEADER, dep);
        }
        if let Some(sunset) = policy.sunset_header.as_deref() {
            set_response_header(headers, SUNSET_HEADER, sunset);
        }
        if let Some(link) = policy.link_header.as_deref() {
            append_response_header_unique(headers, LINK_HEADER, link);
        }
        if let Some(joined) = vary_joined.as_deref() {
            merge_vary_header(headers, vary_tokens, joined);
        }
        true
    }
}

/// Inherent compilation, evaluation, and telemetry API for [`ApiVersionEngine`].
impl ApiVersionEngine {
    /// Validates and compiles an [`ApiVersionConfig`] into an immutable zero-allocation engine.
    ///
    /// # Arguments
    ///
    /// - `ApiVersionConfig` - Declarative API versioning configuration.
    ///
    /// # Returns
    ///
    /// - `Result<Self, ApiVersionConfigError>` - Ready compiled engine or validation error.
    pub fn compile(config: ApiVersionConfig) -> Result<Self, ApiVersionConfigError> {
        if config.get_policies().is_empty() {
            return Err(ApiVersionConfigError::EmptyPolicies);
        }
        if config.get_policies().len() > MAX_POLICY_COUNT {
            return Err(ApiVersionConfigError::TooManyPolicies);
        }
        if config.get_strategies().is_empty() {
            return Err(ApiVersionConfigError::EmptyStrategies);
        }
        let path_prefix_base: String = if config.get_path_prefix_base().is_empty() {
            String::new()
        } else {
            let norm: String = normalize_path(config.get_path_prefix_base())?;
            if norm == ROOT_PATH {
                String::new()
            } else {
                norm
            }
        };
        let mut header_names: Vec<String> = Vec::with_capacity(config.get_header_names().len());
        let mut raw_header_names_for_vary: Vec<String> =
            Vec::with_capacity(config.get_header_names().len());
        for raw_hdr in config.get_header_names() {
            if !is_valid_token(raw_hdr.as_bytes(), MAX_NAME_LEN) {
                return Err(ApiVersionConfigError::InvalidHeaderName);
            }
            header_names.push(raw_hdr.to_ascii_lowercase());
            raw_header_names_for_vary.push(raw_hdr.clone());
        }
        let vendor_prefix: Option<String> = match config.try_get_vendor_prefix() {
            Some(prefix) => {
                if prefix.is_empty()
                    || prefix.len() > MAX_NAME_LEN
                    || has_invalid_header_bytes(prefix.as_bytes())
                {
                    return Err(ApiVersionConfigError::InvalidVendorPrefix);
                }
                Some(prefix.to_ascii_lowercase())
            }
            None => None,
        };
        if !is_valid_token(config.get_accept_param_name().as_bytes(), MAX_NAME_LEN)
            || !is_valid_token(config.get_query_param_name().as_bytes(), MAX_NAME_LEN)
        {
            return Err(ApiVersionConfigError::InvalidParamName);
        }
        let accept_param_name: String = config.get_accept_param_name().to_ascii_lowercase();
        let query_param_name: String = config.get_query_param_name().clone();
        let response_version_header: Option<String> = match config.try_get_response_version_header()
        {
            Some(hdr) => {
                if !is_valid_token(hdr.as_bytes(), MAX_NAME_LEN) {
                    return Err(ApiVersionConfigError::InvalidHeaderName);
                }
                Some(hdr.to_ascii_lowercase())
            }
            None => None,
        };
        let resolved_request_header: Option<String> = match config.try_get_resolved_request_header()
        {
            Some(hdr) => {
                if !is_valid_token(hdr.as_bytes(), MAX_NAME_LEN) {
                    return Err(ApiVersionConfigError::InvalidHeaderName);
                }
                Some(hdr.to_ascii_lowercase())
            }
            None => None,
        };
        let mut policy_lookup: HashMapXxHash3_64<String, usize> =
            HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
        let mut compiled_policies: Vec<CompiledPolicy> =
            Vec::with_capacity(config.get_policies().len());
        let mut supported_versions: Vec<String> = Vec::with_capacity(config.get_policies().len());
        for policy in config.get_policies() {
            let ver: &str = policy.get_version();
            if !is_valid_token(ver.as_bytes(), MAX_VERSION_TOKEN_LEN) {
                return Err(ApiVersionConfigError::InvalidVersion);
            }
            let idx: usize = compiled_policies.len();
            if policy_lookup.insert(ver.to_owned(), idx).is_some() {
                return Err(ApiVersionConfigError::DuplicateVersion);
            }
            for alias in policy.get_aliases() {
                if !is_valid_token(alias.as_bytes(), MAX_VERSION_TOKEN_LEN) {
                    return Err(ApiVersionConfigError::InvalidVersion);
                }
                if policy_lookup.insert(alias.clone(), idx).is_some() {
                    return Err(ApiVersionConfigError::DuplicateVersion);
                }
            }
            let compiled_policy: CompiledPolicy = match policy.get_lifecycle() {
                VersionLifecycle::Active => {
                    supported_versions.push(ver.to_owned());
                    let canonical_attrs: [ArcAnySendSync; VERSION_SOURCE_SLOTS] =
                        build_canonical_attr_slots(ver, CompiledLifecycleKind::Active, idx);
                    CompiledPolicy {
                        canonical_version: ver.to_owned(),
                        kind: CompiledLifecycleKind::Active,
                        deprecation_header: None,
                        sunset_header: None,
                        link_header: None,
                        sunset_body: Arc::from(&[][..]),
                        sunset_wire: Arc::from(&[][..]),
                        canonical_attrs,
                    }
                }
                VersionLifecycle::Deprecated {
                    deprecation_ts,
                    sunset_http_date,
                    successor_link,
                } => {
                    supported_versions.push(ver.to_owned());
                    let dep_val: String = match deprecation_ts {
                        Some(ts) => format!("{DEPRECATION_TS_PREFIX}{ts}"),
                        None => DEPRECATION_TRUE_VALUE.to_owned(),
                    };
                    let sunset_val: Option<String> = match sunset_http_date {
                        Some(date) => {
                            if date.is_empty()
                                || date.len() > MAX_HEADER_VALUE_LEN
                                || has_invalid_header_bytes(date.as_bytes())
                            {
                                return Err(ApiVersionConfigError::InvalidHeaderValue);
                            }
                            Some(date.clone())
                        }
                        None => None,
                    };
                    let link_val: Option<String> = match successor_link {
                        Some(uri) => {
                            if uri.is_empty()
                                || uri.len() > MAX_HEADER_VALUE_LEN
                                || has_invalid_header_bytes(uri.as_bytes())
                                || uri.contains('<')
                                || uri.contains('>')
                            {
                                return Err(ApiVersionConfigError::InvalidHeaderValue);
                            }
                            Some(format!("{LINK_PREFIX}{uri}{LINK_SUCCESSOR_SUFFIX}"))
                        }
                        None => None,
                    };
                    let canonical_attrs: [ArcAnySendSync; VERSION_SOURCE_SLOTS] =
                        build_canonical_attr_slots(ver, CompiledLifecycleKind::Deprecated, idx);
                    CompiledPolicy {
                        canonical_version: ver.to_owned(),
                        kind: CompiledLifecycleKind::Deprecated,
                        deprecation_header: Some(dep_val),
                        sunset_header: sunset_val,
                        link_header: link_val,
                        sunset_body: Arc::from(&[][..]),
                        sunset_wire: Arc::from(&[][..]),
                        canonical_attrs,
                    }
                }
                VersionLifecycle::Sunset {
                    sunset_http_date,
                    successor_link,
                } => {
                    let sunset_val: Option<String> = match sunset_http_date {
                        Some(date) => {
                            if date.is_empty()
                                || date.len() > MAX_HEADER_VALUE_LEN
                                || has_invalid_header_bytes(date.as_bytes())
                            {
                                return Err(ApiVersionConfigError::InvalidHeaderValue);
                            }
                            Some(date.clone())
                        }
                        None => None,
                    };
                    let link_val: Option<String> = match successor_link {
                        Some(uri) => {
                            if uri.is_empty()
                                || uri.len() > MAX_HEADER_VALUE_LEN
                                || has_invalid_header_bytes(uri.as_bytes())
                                || uri.contains('<')
                                || uri.contains('>')
                            {
                                return Err(ApiVersionConfigError::InvalidHeaderValue);
                            }
                            Some(format!("{LINK_PREFIX}{uri}{LINK_SUCCESSOR_SUFFIX}"))
                        }
                        None => None,
                    };
                    let body_str: String = format!("{SUNSET_BODY_PREFIX}{ver}{SUNSET_BODY_SUFFIX}");
                    let body: Arc<[u8]> = Arc::from(body_str.into_bytes());
                    let wire: Arc<[u8]> = build_sunset_wire(
                        ver,
                        sunset_val.as_deref(),
                        link_val.as_deref(),
                        response_version_header.as_deref(),
                        &body,
                    );
                    let canonical_attrs: [ArcAnySendSync; VERSION_SOURCE_SLOTS] =
                        build_canonical_attr_slots(ver, CompiledLifecycleKind::Sunset, idx);
                    CompiledPolicy {
                        canonical_version: ver.to_owned(),
                        kind: CompiledLifecycleKind::Sunset,
                        deprecation_header: Some(DEPRECATION_TRUE_VALUE.to_owned()),
                        sunset_header: sunset_val,
                        link_header: link_val,
                        sunset_body: body,
                        sunset_wire: wire,
                        canonical_attrs,
                    }
                }
            };
            compiled_policies.push(compiled_policy);
        }
        let default_policy_index: Option<usize> = match config.try_get_default_version() {
            Some(default_ver) => {
                let Some(&idx) = policy_lookup.get(default_ver) else {
                    return Err(ApiVersionConfigError::UnknownDefaultVersion);
                };
                Some(idx)
            }
            None => None,
        };
        let mut vary_tokens: Vec<String> = Vec::new();
        if config.get_emit_vary() {
            for &strategy in config.get_strategies() {
                if strategy == VersionSource::AcceptMediaType
                    && !vary_tokens
                        .iter()
                        .any(|t: &String| t.eq_ignore_ascii_case(VARY_ACCEPT_TOKEN))
                {
                    vary_tokens.push(VARY_ACCEPT_TOKEN.to_owned());
                } else if strategy == VersionSource::Header {
                    for hdr in &raw_header_names_for_vary {
                        if !vary_tokens
                            .iter()
                            .any(|t: &String| t.eq_ignore_ascii_case(hdr))
                        {
                            vary_tokens.push(hdr.clone());
                        }
                    }
                }
            }
        }
        let vary_joined: Option<String> = if vary_tokens.is_empty() {
            None
        } else {
            Some(vary_tokens.join(COMMA_SPACE))
        };
        let supported_versions_header: Option<String> = if supported_versions.is_empty() {
            None
        } else {
            Some(supported_versions.join(COMMA_SPACE))
        };
        let unsupported_wire: Arc<[u8]> = build_unsupported_wire(
            config.get_unknown_status(),
            supported_versions_header.as_deref(),
            vary_joined.as_deref(),
        );
        let mut exempt_exact_list: Vec<String> =
            Vec::with_capacity(config.get_exempt_paths().len());
        let mut exempt_exact_min_len: usize = usize::MAX;
        let mut exempt_exact_max_len: usize = 0;
        let mut exempt_exact_has_root: bool = false;
        for path in config.get_exempt_paths() {
            let norm: String = normalize_path(path)?;
            let nb: &[u8] = norm.as_bytes();
            if nb.len() <= 1 {
                exempt_exact_has_root = true;
            } else {
                if nb.len() < exempt_exact_min_len {
                    exempt_exact_min_len = nb.len();
                }
                if nb.len() > exempt_exact_max_len {
                    exempt_exact_max_len = nb.len();
                }
            }
            exempt_exact_list.push(norm);
        }
        let mut exempt_exact_mask: [u64; 4] = [0u64; 4];
        for path in &exempt_exact_list {
            let nb: &[u8] = path.as_bytes();
            if nb.len() > 1 {
                let b: usize = path_filter_bit(nb, exempt_exact_min_len);
                exempt_exact_mask[b >> 6] |= 1u64 << (b & 63);
            }
        }
        let (exempt_small, exempt_set): (Box<[String]>, Option<HashSetXxHash3_64<String>>) =
            if exempt_exact_list.len() > EXACT_SET_THRESHOLD {
                let mut set: HashSetXxHash3_64<String> =
                    HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
                for path in exempt_exact_list {
                    set.insert(path);
                }
                (Box::new([]), Some(set))
            } else {
                (exempt_exact_list.into_boxed_slice(), None)
            };
        let mut exempt_prefixes: Vec<String> =
            Vec::with_capacity(config.get_exempt_prefixes().len());
        let mut min_exempt_prefix_len: usize = usize::MAX;
        let mut has_root_exempt_prefix: bool = false;
        for prefix in config.get_exempt_prefixes() {
            let norm: String = normalize_path(prefix)?;
            let pb: &[u8] = norm.as_bytes();
            if norm == ROOT_PATH {
                has_root_exempt_prefix = true;
            } else if pb.len() < min_exempt_prefix_len {
                min_exempt_prefix_len = pb.len();
            }
            exempt_prefixes.push(norm);
        }
        let mut exempt_prefix_byte1_mask: [u64; 4] = [0u64; 4];
        for prefix in &exempt_prefixes {
            let pb: &[u8] = prefix.as_bytes();
            if pb.len() > 1 {
                let b: usize = path_filter_bit(pb, min_exempt_prefix_len);
                exempt_prefix_byte1_mask[b >> 6] |= 1u64 << (b & 63);
            }
        }
        let has_exemptions: bool =
            !exempt_small.is_empty() || exempt_set.is_some() || !exempt_prefixes.is_empty();
        let mut policy_len_mask: u64 = 0;
        for k in policy_lookup.keys() {
            policy_len_mask |= 1u64 << k.len().min(63);
        }
        let mut policy_lookup_small: Box<[(Box<str>, usize)]> = Box::new([]);
        let mut policy_lookup_opt: Option<HashMapXxHash3_64<String, usize>> = None;
        if policy_lookup.len() > EXACT_SET_THRESHOLD {
            policy_lookup_opt = Some(policy_lookup);
        } else {
            let mut entries: Vec<(Box<str>, usize)> = Vec::with_capacity(policy_lookup.len());
            for (k, v) in policy_lookup {
                entries.push((k.into_boxed_str(), v));
            }
            policy_lookup_small = entries.into_boxed_slice();
        }
        let telemetry: Box<[ApiVersionTelemetryStripe; TELEMETRY_STRIPE_COUNT]> =
            Box::new(from_fn(|_: usize| ApiVersionTelemetryStripe::default()));
        Ok(Self {
            inner: Arc::new(ApiVersionEngineInner {
                mode: config.get_mode(),
                strategies: config.get_strategies().clone().into_boxed_slice(),
                policies: compiled_policies.into_boxed_slice(),
                policy_len_mask,
                policy_lookup_small,
                policy_lookup: policy_lookup_opt,
                default_policy_index,
                unknown_status: config.get_unknown_status(),
                supported_versions_header,
                unsupported_wire,
                path_prefix_base,
                strip_version_prefix: config.get_strip_version_prefix(),
                header_names: header_names.into_boxed_slice(),
                vendor_prefix,
                accept_param_name,
                query_param_name,
                response_version_header,
                resolved_request_header,
                vary_tokens: vary_tokens.into_boxed_slice(),
                vary_joined,
                has_exemptions,
                exempt_small,
                exempt_set,
                exempt_exact_mask,
                exempt_exact_min_len,
                exempt_exact_max_len,
                exempt_exact_has_root,
                exempt_prefixes: exempt_prefixes.into_boxed_slice(),
                min_exempt_prefix_len,
                exempt_prefix_byte1_mask,
                has_root_exempt_prefix,
                methods_mask: config.get_methods_mask(),
                telemetry,
            }),
        })
    }

    /// Evaluates the incoming request in `ctx` against compiled version extraction and policy rules.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `ApiVersionDecision` - Resolution or rejection decision.
    #[inline(always)]
    pub fn evaluate_request(&self, ctx: &mut Context) -> ApiVersionDecision {
        let Self { inner } = self;
        inner.evaluate_request(ctx)
    }

    /// Injects pre-formatted RFC 8594 `Deprecation`, `Sunset`, `Link`, `X-API-Version`, and
    /// `Vary` headers onto the response in `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when headers were applied.
    #[inline(always)]
    pub fn apply_response(&self, ctx: &mut Context) -> bool {
        let Self { inner } = self;
        inner.apply_response(ctx)
    }

    /// Executes the full request hook lifecycle, writing a frozen `410`/`400`/`406` rejection on
    /// sunset or unsupported versions in `Enforce` mode.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client transport stream.
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Continue` to proceed or `Status::Reject` after writing a rejection.
    pub async fn handle_request(&self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Self { inner } = self;
        match inner.evaluate_request(ctx) {
            ApiVersionDecision::Skipped | ApiVersionDecision::Allowed(_) => Status::Continue,
            ApiVersionDecision::RejectSunset(resolved) => {
                send_sunset_rejection(inner, resolved.policy_index, stream, ctx).await;
                Status::Reject
            }
            ApiVersionDecision::RejectUnsupported(_) => {
                send_unsupported_rejection(inner, stream, ctx).await;
                Status::Reject
            }
        }
    }

    /// Returns a point-in-time aggregated snapshot across all 32 atomic telemetry stripes.
    ///
    /// # Returns
    ///
    /// - `ApiVersionMetricsSnapshot` - Aggregated counters.
    pub fn metrics(&self) -> ApiVersionMetricsSnapshot {
        let Self { inner } = self;
        let mut snapshot: ApiVersionMetricsSnapshot = ApiVersionMetricsSnapshot::default();
        for stripe in inner.telemetry.iter() {
            snapshot.resolved += stripe.resolved.load(Ordering::Relaxed);
            snapshot.deprecated_served += stripe.deprecated_served.load(Ordering::Relaxed);
            snapshot.sunset_rejected += stripe.sunset_rejected.load(Ordering::Relaxed);
            snapshot.unsupported_rejected += stripe.unsupported_rejected.load(Ordering::Relaxed);
            snapshot.defaulted += stripe.defaulted.load(Ordering::Relaxed);
            snapshot.skipped += stripe.skipped.load(Ordering::Relaxed);
        }
        snapshot
    }
}

/// Process-wide lifecycle controller for [`ApiVersionRequestHook`] and [`ApiVersionResponseHook`].
impl ApiVersionPlugin {
    /// Compiles and installs the global [`ApiVersionEngine`] once before starting the server.
    ///
    /// # Arguments
    ///
    /// - `ApiVersionConfig` - Declarative API versioning configuration.
    ///
    /// # Returns
    ///
    /// - `Result<ApiVersionEngine, ApiVersionConfigError>` - Cloned handle to the installed engine.
    pub fn init(config: ApiVersionConfig) -> Result<ApiVersionEngine, ApiVersionConfigError> {
        let engine: ApiVersionEngine = ApiVersionEngine::compile(config)?;
        GLOBAL_API_VERSION_ENGINE
            .set(engine.clone())
            .map_err(|_: ApiVersionEngine| ApiVersionConfigError::AlreadyInitialized)?;
        Ok(engine)
    }

    /// Returns the globally installed [`ApiVersionEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<ApiVersionEngine>` - Cloned handle when initialized, or `None`.
    #[inline(always)]
    pub fn engine() -> Option<ApiVersionEngine> {
        GLOBAL_API_VERSION_ENGINE.get().cloned()
    }

    /// Reads the [`ResolvedApiVersion`] attached to `ctx` by [`ApiVersionRequestHook`].
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `Option<ResolvedApiVersion>` - Resolved version metadata when available.
    #[inline(always)]
    pub fn resolved(ctx: &Context) -> Option<ResolvedApiVersion> {
        find_resolved_attr_ref(ctx).cloned()
    }

    /// Returns aggregated telemetry counters from the global engine, or default zeroes when uninitialized.
    ///
    /// # Returns
    ///
    /// - `ApiVersionMetricsSnapshot` - Aggregated counters.
    pub fn metrics() -> ApiVersionMetricsSnapshot {
        GLOBAL_API_VERSION_ENGINE.get().map_or_else(
            ApiVersionMetricsSnapshot::default,
            ApiVersionEngine::metrics,
        )
    }
}

/// Implements [`ServerHook`] for [`ApiVersionRequestHook`].
impl ServerHook for ApiVersionRequestHook {
    /// Constructs the request hook instance.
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

    /// Zero-future synchronous fast path avoiding async state machines for uninitialized,
    /// exempted, active, deprecated, and `Monitor`-mode requests.
    ///
    /// Only defers to [`Self::handle`] when an HTTP `410`/`400`/`406` rejection must be written
    /// asynchronously onto `stream`.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active stream.
    /// - `&mut Context` - Active context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when resolved synchronously, or `None` to reject asynchronously.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = GLOBAL_API_VERSION_ENGINE.get() else {
            return Some(Status::Continue);
        };
        let ApiVersionEngine { inner } = engine;
        inner.evaluate_hook_sync(ctx)
    }

    /// Writes the deferred `410 Gone` or `400`/`406` rejection frame onto `stream`.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active stream.
    /// - `&mut Context` - Active context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Reject` when rejecting, or `Status::Continue` when transparent.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(engine) = GLOBAL_API_VERSION_ENGINE.get() else {
            return Status::Continue;
        };
        if let Some(resolved) =
            ctx.try_get_attribute::<ResolvedApiVersion, _>(API_VERSION_CONTEXT_ATTR)
            && resolved.is_sunset
        {
            send_sunset_rejection(&engine.inner, resolved.policy_index, stream, ctx).await;
            return Status::Reject;
        }
        send_unsupported_rejection(&engine.inner, stream, ctx).await;
        Status::Reject
    }
}

/// Implements [`ServerHook`] for [`ApiVersionResponseHook`].
impl ServerHook for ApiVersionResponseHook {
    /// Constructs the response hook instance.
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

    /// Zero-future synchronous fast path injecting pre-formatted RFC 8594 headers onto responses.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active stream.
    /// - `&mut Context` - Active context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        if let Some(engine) = GLOBAL_API_VERSION_ENGINE.get() {
            let _: bool = engine.apply_response(ctx);
        }
        Some(Status::Continue)
    }

    /// Fallback async entry point delegating to [`Self::try_handle_sync`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active stream.
    /// - `&mut Context` - Active context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always `Status::Continue`.
    async fn handle(self, _: &mut Stream, ctx: &mut Context) -> Status {
        if let Some(engine) = GLOBAL_API_VERSION_ENGINE.get() {
            let _: bool = engine.apply_response(ctx);
        }
        Status::Continue
    }
}
