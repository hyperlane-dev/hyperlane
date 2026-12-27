use super::*;

/// Formats [`AltSvcError`] into human-readable diagnostics.
impl Display for AltSvcError {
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
            Self::EmptyServices => formatter.write_str(ERR_EMPTY_SERVICES),
            Self::InvalidProtocolId(proto) => write!(formatter, "{ERR_INVALID_PROTOCOL}{proto}"),
            Self::InvalidAuthority(auth) => write!(formatter, "{ERR_INVALID_AUTHORITY}{auth}"),
            Self::InvalidPathRule(rule) => write!(formatter, "{ERR_INVALID_PATH_RULE}{rule}"),
            Self::InvalidAllowedHost(host) => write!(formatter, "{ERR_INVALID_ALLOWED_HOST}{host}"),
            Self::InvalidRejectStatus(code) => write!(formatter, "{ERR_INVALID_STATUS}{code}"),
            Self::InvalidHeaderValue(val) => write!(formatter, "{ERR_INVALID_HEADER_VAL}{val}"),
            Self::AlreadyInitialized => formatter.write_str(ERR_ALREADY_INITIALIZED),
        }
    }
}

/// Implements [`Error`] for [`AltSvcError`].
impl Error for AltSvcError {}

/// Inherent builders for [`AltSvcEntry`].
impl AltSvcEntry {
    /// Creates a standard HTTP/3 alternative service entry (`h3=":<port>"; ma=<max_age>`).
    ///
    /// # Arguments
    ///
    /// - `u16` - UDP port serving HTTP/3 (must be `>= 1`).
    /// - `u64` - Freshness lifetime (`ma`) in seconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Configured HTTP/3 alternative service entry.
    #[must_use]
    pub fn h3(port: u16, max_age: u64) -> Self {
        Self {
            protocol_id: PROTOCOL_H3.to_owned(),
            authority: format!(":{port}"),
            max_age: Some(max_age),
            persist: false,
        }
    }

    /// Creates a persistent HTTP/3 alternative service entry (`h3=":<port>"; ma=<max_age>; persist=1`).
    ///
    /// # Arguments
    ///
    /// - `u16` - UDP port serving HTTP/3 (must be `>= 1`).
    /// - `u64` - Freshness lifetime (`ma`) in seconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Configured persistent HTTP/3 alternative service entry.
    #[must_use]
    pub fn h3_persistent(port: u16, max_age: u64) -> Self {
        Self {
            protocol_id: PROTOCOL_H3.to_owned(),
            authority: format!(":{port}"),
            max_age: Some(max_age),
            persist: true,
        }
    }

    /// Creates a custom RFC 7838 alternative service entry.
    ///
    /// # Arguments
    ///
    /// - `P` - ALPN protocol identifier (e.g. `"h3"`, `"h3-29"`, `"h2"`).
    /// - `A` - Alternative authority in `[host]:port` syntax (e.g. `":443"`, `"edge.example.com:8443"`).
    /// - `Option<u64>` - Optional `ma` freshness lifetime in seconds.
    /// - `bool` - Whether to append `; persist=1`.
    ///
    /// # Returns
    ///
    /// - `Self` - Configured custom alternative service entry.
    #[must_use]
    pub fn custom<P, A>(protocol_id: P, authority: A, max_age: Option<u64>, persist: bool) -> Self
    where
        P: Into<String>,
        A: Into<String>,
    {
        Self {
            protocol_id: protocol_id.into(),
            authority: authority.into(),
            max_age,
            persist,
        }
    }
}

/// Inherent constructors for [`AltSvcPathRule`].
impl AltSvcPathRule {
    /// Creates an exact-path `Alt-Svc` directive override rule.
    ///
    /// # Arguments
    ///
    /// - `P` - Normalized request path starting with `/`.
    /// - `AltSvcDirective` - Directive applied to exact matches.
    ///
    /// # Returns
    ///
    /// - `Self` - Configured exact path rule.
    #[must_use]
    pub fn exact<P>(pattern: P, directive: AltSvcDirective) -> Self
    where
        P: Into<String>,
    {
        Self {
            pattern: pattern.into(),
            match_kind: AltSvcPathMatch::Exact,
            directive,
        }
    }

    /// Creates a segment-bounded prefix `Alt-Svc` directive override rule.
    ///
    /// # Arguments
    ///
    /// - `P` - Normalized path prefix starting with `/`.
    /// - `AltSvcDirective` - Directive applied to matching prefix paths.
    ///
    /// # Returns
    ///
    /// - `Self` - Configured prefix path rule.
    #[must_use]
    pub fn prefix<P>(pattern: P, directive: AltSvcDirective) -> Self
    where
        P: Into<String>,
    {
        Self {
            pattern: pattern.into(),
            match_kind: AltSvcPathMatch::Prefix,
            directive,
        }
    }
}

/// Provides the default standard HTTP/3 configuration for [`AltSvcConfig`].
impl Default for AltSvcConfig {
    /// Builds [`AltSvcPreset::Http3Standard`].
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration advertising `h3=":443"; ma=86400`.
    fn default() -> Self {
        Self::from_preset(AltSvcPreset::Http3Standard)
    }
}

/// Inherent builders and presets for [`AltSvcConfig`].
impl AltSvcConfig {
    /// Constructs a configuration from one of the curated [`AltSvcPreset`] profiles.
    ///
    /// # Arguments
    ///
    /// - `AltSvcPreset` - Preset profile to apply.
    ///
    /// # Returns
    ///
    /// - `Self` - Configured [`AltSvcConfig`].
    #[must_use]
    pub fn from_preset(preset: AltSvcPreset) -> Self {
        let (directive, skip_if_present, skip_on_h3): (AltSvcDirective, bool, bool) = match preset {
            AltSvcPreset::Http3Standard => (
                AltSvcDirective::Services(vec![AltSvcEntry {
                    protocol_id: PROTOCOL_H3.to_owned(),
                    authority: DEFAULT_H3_AUTHORITY.to_owned(),
                    max_age: Some(DEFAULT_ALT_SVC_MAX_AGE),
                    persist: false,
                }]),
                true,
                true,
            ),
            AltSvcPreset::Http3Persistent => (
                AltSvcDirective::Services(vec![AltSvcEntry {
                    protocol_id: PROTOCOL_H3.to_owned(),
                    authority: DEFAULT_H3_AUTHORITY.to_owned(),
                    max_age: Some(PERSISTENT_ALT_SVC_MAX_AGE),
                    persist: true,
                }]),
                true,
                true,
            ),
            AltSvcPreset::ClearAltSvc => (AltSvcDirective::Clear, false, false),
            AltSvcPreset::Disabled => (AltSvcDirective::Disabled, true, true),
        };
        Self {
            directive,
            path_rules: Vec::new(),
            skip_if_present,
            skip_on_h3,
            only_on_tls: false,
            only_on_success: false,
            alt_used_guard_mode: AltUsedGuardMode::Disabled,
            allowed_alt_used_hosts: Vec::new(),
            allow_missing_alt_used: true,
            allow_same_host_alt_used: true,
            reject_status: DEFAULT_REJECT_STATUS,
            reject_content_type: DEFAULT_REJECT_CONTENT_TYPE.to_owned(),
            reject_body: DEFAULT_REJECT_BODY.to_owned(),
        }
    }

    /// Appends a path-scoped directive override rule.
    ///
    /// # Arguments
    ///
    /// - `AltSvcPathRule` - Path rule to append.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - Mutable builder reference.
    pub fn add_path_rule(&mut self, rule: AltSvcPathRule) -> &mut Self {
        self.get_mut_path_rules().push(rule);
        self
    }

    /// Appends an allowed `Alt-Used` authority (`host[:port]`) to the guard allowlist.
    ///
    /// # Arguments
    ///
    /// - `H` - Authority string accepted by the inbound `Alt-Used` guard.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - Mutable builder reference.
    pub fn add_allowed_alt_used_host<H>(&mut self, host: H) -> &mut Self
    where
        H: Into<String>,
    {
        self.get_mut_allowed_alt_used_hosts().push(host.into());
        self
    }
}

/// Formats [`AltSvcEngine`] safely without exposing raw telemetry internals.
impl Debug for AltSvcEngine {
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
        let path_rule_count: usize = inner.exact_path_count + inner.prefix_path_rules.len();
        formatter
            .debug_struct(DEBUG_ENGINE_NAME)
            .field(DEBUG_FIELD_HEADER, &inner.default_header)
            .field(DEBUG_FIELD_GUARD_MODE, &inner.alt_used_guard_mode)
            .field(DEBUG_FIELD_PATH_RULES, &path_rule_count)
            .field(DEBUG_FIELD_ALLOWED_HOSTS, &inner.allowed_alt_used_count)
            .finish()
    }
}

/// Inherent compilation, evaluation, and telemetry APIs for [`AltSvcEngine`].
impl AltSvcEngine {
    /// Validates and compiles an [`AltSvcConfig`] into an immutable zero-allocation engine.
    ///
    /// # Arguments
    ///
    /// - `AltSvcConfig` - Declarative plugin configuration.
    ///
    /// # Returns
    ///
    /// - `Result<Self, AltSvcError>` - Compiled engine or validation error.
    pub fn compile(config: AltSvcConfig) -> Result<Self, AltSvcError> {
        let default_header: Option<Arc<str>> = compile_directive(config.get_directive())?;
        let mut exact_staging: HashMapXxHash3_64<Box<str>, Option<Arc<str>>> =
            HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
        let mut prefix_map: HashMap<Box<str>, Option<Arc<str>>> = HashMap::new();
        for rule in config.get_path_rules() {
            let norm: Box<str> = normalize_path_pattern(rule.get_pattern())?;
            let compiled: Option<Arc<str>> = compile_directive(rule.get_directive())?;
            match rule.get_match_kind() {
                AltSvcPathMatch::Exact => {
                    let _: Option<Option<Arc<str>>> = exact_staging.insert(norm, compiled);
                }
                AltSvcPathMatch::Prefix => {
                    let _: Option<Option<Arc<str>>> = prefix_map.insert(norm, compiled);
                }
            }
        }
        let exact_path_count: usize = exact_staging.len();
        let exact_filter: AltSvcExactFilter =
            build_exact_filter(exact_staging.keys().map(Box::as_ref));
        let (exact_path_small, exact_path_map): ExactPathPartition =
            if exact_path_count <= EXACT_LINEAR_THRESHOLD {
                (
                    exact_staging
                        .into_iter()
                        .collect::<Vec<(Box<str>, Option<Arc<str>>)>>()
                        .into_boxed_slice(),
                    None,
                )
            } else {
                (Box::from([]), Some(exact_staging))
            };
        let mut prefix_vec: Vec<CompiledAltSvcPrefixRule> = prefix_map
            .into_iter()
            .map(
                |(prefix, header): (Box<str>, Option<Arc<str>>)| CompiledAltSvcPrefixRule {
                    prefix,
                    header,
                },
            )
            .collect();
        prefix_vec.sort_by(
            |a: &CompiledAltSvcPrefixRule, b: &CompiledAltSvcPrefixRule| {
                b.prefix
                    .len()
                    .cmp(&a.prefix.len())
                    .then_with(|| a.prefix.cmp(&b.prefix))
            },
        );
        let prefix_filter: AltSvcPrefixFilter = build_prefix_filter(
            prefix_vec
                .iter()
                .map(|r: &CompiledAltSvcPrefixRule| r.prefix.as_ref()),
        );
        let has_path_rules: bool = exact_path_count > 0 || !prefix_vec.is_empty();
        let mut allowed_staging: HashSetXxHash3_64<Box<str>> =
            HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
        for host in config.get_allowed_alt_used_hosts() {
            let norm: Box<str> = normalize_alt_used_host(host)?;
            let _: bool = allowed_staging.insert(norm);
        }
        let allowed_alt_used_count: usize = allowed_staging.len();
        let (allowed_alt_used_small, allowed_alt_used_set): AllowedHostPartition =
            if allowed_alt_used_count <= ALLOWED_HOST_LINEAR_THRESHOLD {
                (
                    allowed_staging
                        .into_iter()
                        .collect::<Vec<Box<str>>>()
                        .into_boxed_slice(),
                    None,
                )
            } else {
                (Box::from([]), Some(allowed_staging))
            };
        let reject_status: usize = config.get_reject_status();
        if !(MIN_REJECT_STATUS..=MAX_REJECT_STATUS).contains(&reject_status) {
            return Err(AltSvcError::InvalidRejectStatus(reject_status));
        }
        let reject_ct: &str = config.get_reject_content_type().as_str();
        if !is_safe_header_value(reject_ct.as_bytes()) {
            return Err(AltSvcError::InvalidHeaderValue(reject_ct.to_owned()));
        }
        let reject_body_bytes: &[u8] = config.get_reject_body().as_bytes();
        let (prebuilt_reject_wire, prebuilt_reject_head_len): (Box<[u8]>, usize) =
            build_frozen_reject_wire(reject_status, reject_ct, reject_body_bytes);
        let telemetry: Box<[AltSvcTelemetryStripe; TELEMETRY_STRIPES]> =
            Box::new(from_fn(|_: usize| AltSvcTelemetryStripe::default()));
        Ok(Self {
            inner: Arc::new(AltSvcEngineInner {
                default_header,
                exact_path_small,
                exact_path_map,
                exact_path_count,
                exact_filter,
                prefix_path_rules: prefix_vec.into_boxed_slice(),
                prefix_filter,
                has_path_rules,
                skip_if_present: config.get_skip_if_present(),
                skip_on_h3: config.get_skip_on_h3(),
                only_on_tls: config.get_only_on_tls(),
                only_on_success: config.get_only_on_success(),
                alt_used_guard_mode: config.get_alt_used_guard_mode(),
                allowed_alt_used_small,
                allowed_alt_used_set,
                allowed_alt_used_count,
                allow_missing_alt_used: config.get_allow_missing_alt_used(),
                allow_same_host_alt_used: config.get_allow_same_host_alt_used(),
                reject_status,
                reject_content_type: reject_ct.into(),
                reject_body: reject_body_bytes.into(),
                prebuilt_reject_wire,
                prebuilt_reject_head_len,
                telemetry,
            }),
        })
    }

    /// Returns the precompiled default `Alt-Svc` header value, if enabled.
    ///
    /// # Returns
    ///
    /// - `Option<&str>` - Frozen compiled header value or `None` when [`AltSvcDirective::Disabled`].
    #[must_use]
    pub fn default_header(&self) -> Option<&str> {
        let Self { inner } = self;
        inner.default_header.as_deref()
    }

    /// Resolves the effective compiled `Alt-Svc` header value for `path`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Normalized incoming request path.
    ///
    /// # Returns
    ///
    /// - `Option<&str>` - Effective `Alt-Svc` header value, or `None` if disabled/suppressed for `path`.
    #[must_use]
    pub fn resolve_header_for_path(&self, path: &str) -> Option<&str> {
        let Self { inner } = self;
        if inner.has_path_rules {
            let trimmed: &str = path.trim_end_matches('/');
            let normalized: &str = if trimmed.is_empty() {
                ROOT_PATH
            } else {
                trimmed
            };
            if !inner.exact_path_small.is_empty() {
                if matches_exact_filter(&inner.exact_filter, normalized) {
                    for (pat, header) in inner.exact_path_small.iter() {
                        if pat.as_ref() == normalized {
                            return header.as_deref();
                        }
                    }
                }
            } else if let Some(ref map) = inner.exact_path_map
                && matches_exact_filter(&inner.exact_filter, normalized)
                && let Some(exact) = map.get(normalized)
            {
                return exact.as_deref();
            }
            if !inner.prefix_path_rules.is_empty()
                && matches_prefix_filter(&inner.prefix_filter, normalized)
            {
                for rule in inner.prefix_path_rules.iter() {
                    if matches_segment_prefix(normalized, &rule.prefix) {
                        return rule.header.as_deref();
                    }
                }
            }
        }
        inner.default_header.as_deref()
    }

    /// Aggregates a point-in-time telemetry snapshot across all 32 cache-line-aligned stripes.
    ///
    /// # Returns
    ///
    /// - `AltSvcMetricsSnapshot` - Aggregated counters.
    #[must_use]
    pub fn metrics(&self) -> AltSvcMetricsSnapshot {
        let Self { inner } = self;
        let mut snap: AltSvcMetricsSnapshot = AltSvcMetricsSnapshot::default();
        for stripe in inner.telemetry.iter() {
            snap.total_requests += stripe.total_requests.load(Ordering::Relaxed);
            snap.headers_written += stripe.headers_written.load(Ordering::Relaxed);
            snap.clear_headers_written += stripe.clear_headers_written.load(Ordering::Relaxed);
            snap.skipped_disabled += stripe.skipped_disabled.load(Ordering::Relaxed);
            snap.skipped_existing += stripe.skipped_existing.load(Ordering::Relaxed);
            snap.skipped_h3 += stripe.skipped_h3.load(Ordering::Relaxed);
            snap.skipped_non_tls += stripe.skipped_non_tls.load(Ordering::Relaxed);
            snap.skipped_status += stripe.skipped_status.load(Ordering::Relaxed);
            snap.skipped_path_rule += stripe.skipped_path_rule.load(Ordering::Relaxed);
            snap.override_applied += stripe.override_applied.load(Ordering::Relaxed);
            snap.alt_used_parsed += stripe.alt_used_parsed.load(Ordering::Relaxed);
            snap.alt_used_missing += stripe.alt_used_missing.load(Ordering::Relaxed);
            snap.alt_used_invalid += stripe.alt_used_invalid.load(Ordering::Relaxed);
            snap.guard_allowed += stripe.guard_allowed.load(Ordering::Relaxed);
            snap.guard_blocked_enforced += stripe.guard_blocked_enforced.load(Ordering::Relaxed);
            snap.guard_blocked_report_only +=
                stripe.guard_blocked_report_only.load(Ordering::Relaxed);
            snap.fast_path_hits += stripe.fast_path_hits.load(Ordering::Relaxed);
        }
        snap
    }

    /// Evaluates inbound `Alt-Used` headers and HTTP/3 protocol state on `ctx`.
    ///
    /// Returns `true` when request processing should continue, or `false` when
    /// [`AltUsedGuardMode::Enforce`] rejected the request.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` to continue, `false` to reject.
    pub fn evaluate_request(&self, ctx: &mut Context) -> bool {
        let Self { inner } = self;
        let stripe: &AltSvcTelemetryStripe = &inner.telemetry[current_stripe_index()];
        stripe.total_requests.fetch_add(1, Ordering::Relaxed);
        let is_h3: bool = *ctx.get_request().get_version() == HttpVersion::Http3;
        let mut alt_used_stack: [MaybeUninit<u8>; AUTHORITY_STACK_CAP] =
            [const { MaybeUninit::uninit() }; AUTHORITY_STACK_CAP];
        let mut alt_used_heap: Option<String> = None;
        let mut alt_used_len: usize = 0;
        let has_alt_used: bool = if let Some(raw) = find_request_header_front(
            ctx.get_request().get_headers(),
            ALT_USED_REQUEST_HEADER_NAME,
        ) {
            let trimmed: &str = raw.trim();
            let tb: &[u8] = trimmed.as_bytes();
            if tb.len() <= AUTHORITY_STACK_CAP {
                for (i, &b) in tb.iter().enumerate() {
                    alt_used_stack[i].write(b);
                }
                alt_used_len = tb.len();
            } else {
                alt_used_heap = Some(trimmed.to_owned());
            }
            true
        } else {
            false
        };
        if inner.alt_used_guard_mode == AltUsedGuardMode::Disabled {
            if !has_alt_used {
                stripe.alt_used_missing.fetch_add(1, Ordering::Relaxed);
                if !is_h3 {
                    stripe.fast_path_hits.fetch_add(1, Ordering::Relaxed);
                    return true;
                }
                mutate_alt_svc_ctx_slot(ctx, &mut |state: &mut AltSvcContext| {
                    state.set_is_h3_request(true);
                    state.set_guard_decision(AltUsedDecision::GuardDisabled);
                });
                return true;
            }
            let trimmed: &str = match alt_used_heap.as_deref() {
                Some(s) => s,
                // SAFETY: `alt_used_stack[..alt_used_len]` holds valid UTF-8 bytes copied from `trimmed`.
                None => unsafe {
                    from_utf8_unchecked(from_raw_parts(
                        alt_used_stack.as_ptr().cast::<u8>(),
                        alt_used_len,
                    ))
                },
            };
            let valid: bool = validate_authority_syntax(trimmed, false, false);
            if valid {
                stripe.alt_used_parsed.fetch_add(1, Ordering::Relaxed);
            } else {
                stripe.alt_used_invalid.fetch_add(1, Ordering::Relaxed);
            }
            mutate_alt_svc_ctx_slot(ctx, &mut |state: &mut AltSvcContext| {
                if valid {
                    set_opt_ascii_lower_reuse(&mut state.alt_used, trimmed);
                } else {
                    state.set_alt_used(None);
                }
                state.set_is_h3_request(is_h3);
                state.set_guard_decision(AltUsedDecision::GuardDisabled);
            });
            return true;
        }
        if !has_alt_used {
            stripe.alt_used_missing.fetch_add(1, Ordering::Relaxed);
            if inner.allow_missing_alt_used {
                stripe.guard_allowed.fetch_add(1, Ordering::Relaxed);
                mutate_alt_svc_ctx_slot(ctx, &mut |state: &mut AltSvcContext| {
                    state.set_is_h3_request(is_h3);
                    state.set_alt_used(None);
                    state.set_guard_decision(AltUsedDecision::AllowedMissing);
                });
                return true;
            }
            let enforced: bool = inner.alt_used_guard_mode == AltUsedGuardMode::Enforce;
            let decision: AltUsedDecision = if enforced {
                stripe
                    .guard_blocked_enforced
                    .fetch_add(1, Ordering::Relaxed);
                AltUsedDecision::BlockedEnforced
            } else {
                stripe
                    .guard_blocked_report_only
                    .fetch_add(1, Ordering::Relaxed);
                AltUsedDecision::BlockedReportOnly
            };
            mutate_alt_svc_ctx_slot(ctx, &mut |state: &mut AltSvcContext| {
                state.set_is_h3_request(is_h3);
                state.set_alt_used(None);
                state.set_guard_decision(decision);
            });
            return !enforced;
        }
        let trimmed: &str = match alt_used_heap.as_deref() {
            Some(s) => s,
            // SAFETY: `alt_used_stack[..alt_used_len]` holds valid UTF-8 bytes copied from `trimmed`.
            None => unsafe {
                from_utf8_unchecked(from_raw_parts(
                    alt_used_stack.as_ptr().cast::<u8>(),
                    alt_used_len,
                ))
            },
        };
        if !validate_authority_syntax(trimmed, false, false) {
            stripe.alt_used_invalid.fetch_add(1, Ordering::Relaxed);
            let enforced: bool = inner.alt_used_guard_mode == AltUsedGuardMode::Enforce;
            let decision: AltUsedDecision = if enforced {
                stripe
                    .guard_blocked_enforced
                    .fetch_add(1, Ordering::Relaxed);
                AltUsedDecision::BlockedEnforced
            } else {
                stripe
                    .guard_blocked_report_only
                    .fetch_add(1, Ordering::Relaxed);
                AltUsedDecision::BlockedReportOnly
            };
            mutate_alt_svc_ctx_slot(ctx, &mut |state: &mut AltSvcContext| {
                state.set_is_h3_request(is_h3);
                state.set_alt_used(None);
                state.set_guard_decision(decision);
            });
            return !enforced;
        }
        stripe.alt_used_parsed.fetch_add(1, Ordering::Relaxed);
        let same_host: bool = inner.allow_same_host_alt_used && matches_request_host(ctx, trimmed);
        let listed: bool = !same_host
            && matches_allowed_alt_used_fast(
                trimmed,
                &inner.allowed_alt_used_small,
                inner.allowed_alt_used_set.as_ref(),
            );
        if same_host {
            stripe.guard_allowed.fetch_add(1, Ordering::Relaxed);
            mutate_alt_svc_ctx_slot(ctx, &mut |state: &mut AltSvcContext| {
                state.set_is_h3_request(is_h3);
                set_opt_ascii_lower_reuse(&mut state.alt_used, trimmed);
                state.set_guard_decision(AltUsedDecision::AllowedSameHost);
            });
            return true;
        }
        if listed {
            stripe.guard_allowed.fetch_add(1, Ordering::Relaxed);
            mutate_alt_svc_ctx_slot(ctx, &mut |state: &mut AltSvcContext| {
                state.set_is_h3_request(is_h3);
                set_opt_ascii_lower_reuse(&mut state.alt_used, trimmed);
                state.set_guard_decision(AltUsedDecision::AllowedListed);
            });
            return true;
        }
        let enforced: bool = inner.alt_used_guard_mode == AltUsedGuardMode::Enforce;
        let decision: AltUsedDecision = if enforced {
            stripe
                .guard_blocked_enforced
                .fetch_add(1, Ordering::Relaxed);
            AltUsedDecision::BlockedEnforced
        } else {
            stripe
                .guard_blocked_report_only
                .fetch_add(1, Ordering::Relaxed);
            AltUsedDecision::BlockedReportOnly
        };
        mutate_alt_svc_ctx_slot(ctx, &mut |state: &mut AltSvcContext| {
            state.set_is_h3_request(is_h3);
            set_opt_ascii_lower_reuse(&mut state.alt_used, trimmed);
            state.set_guard_decision(decision);
        });
        !enforced
    }

    /// Applies the resolved or overridden `Alt-Svc` response header to `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when an `Alt-Svc` header was written to the response.
    pub fn apply_response(&self, ctx: &mut Context) -> bool {
        let Self { inner } = self;
        let stripe: &AltSvcTelemetryStripe = &inner.telemetry[current_stripe_index()];
        if inner.skip_if_present && response_has_alt_svc(ctx.get_response().get_headers()) {
            stripe.skipped_existing.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        if inner.skip_on_h3 && *ctx.get_request().get_version() == HttpVersion::Http3 {
            stripe.skipped_h3.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        if inner.only_on_tls && !is_tls_request(ctx) {
            stripe.skipped_non_tls.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        if inner.only_on_success {
            let status: usize = ctx.get_response().get_status_code();
            if !(SUCCESS_STATUS_MIN..=SUCCESS_STATUS_MAX).contains(&status) {
                stripe.skipped_status.fetch_add(1, Ordering::Relaxed);
                return false;
            }
        }
        let (override_val, suppressed): (Option<Arc<str>>, bool) = find_alt_svc_ctx_ref(ctx)
            .map_or((None, false), |state: &AltSvcContext| {
                (
                    state.try_get_override_header().clone(),
                    state.get_suppress_response(),
                )
            });
        if suppressed {
            stripe.skipped_path_rule.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        if let Some(custom_header) = override_val {
            write_alt_svc_header(ctx.get_mut_response(), &custom_header);
            stripe.override_applied.fetch_add(1, Ordering::Relaxed);
            stripe.headers_written.fetch_add(1, Ordering::Relaxed);
            if custom_header.as_ref() == ALT_SVC_CLEAR_VALUE {
                stripe.clear_headers_written.fetch_add(1, Ordering::Relaxed);
            }
            return true;
        }
        let path: &str = ctx.get_request().get_path().as_str();
        let resolved: Option<&str> = self.resolve_header_for_path(path);
        let Some(header_val) = resolved else {
            if inner.has_path_rules && inner.default_header.is_some() {
                stripe.skipped_path_rule.fetch_add(1, Ordering::Relaxed);
            } else {
                stripe.skipped_disabled.fetch_add(1, Ordering::Relaxed);
            }
            return false;
        };
        write_alt_svc_header(ctx.get_mut_response(), header_val);
        stripe.headers_written.fetch_add(1, Ordering::Relaxed);
        if header_val == ALT_SVC_CLEAR_VALUE {
            stripe.clear_headers_written.fetch_add(1, Ordering::Relaxed);
        }
        true
    }
}

/// Inherent lifecycle and per-request [`Context`] helpers for [`AltSvcPlugin`].
impl AltSvcPlugin {
    /// Compiles `config` and installs the global [`AltSvcEngine`] once per process.
    ///
    /// # Arguments
    ///
    /// - `AltSvcConfig` - Declarative plugin configuration.
    ///
    /// # Returns
    ///
    /// - `Result<AltSvcEngine, AltSvcError>` - Installed engine handle or error.
    pub fn init(config: AltSvcConfig) -> Result<AltSvcEngine, AltSvcError> {
        let engine: AltSvcEngine = AltSvcEngine::compile(config)?;
        Self::init_with_engine(engine.clone())?;
        Ok(engine)
    }

    /// Installs an already-compiled [`AltSvcEngine`] as the process-wide engine.
    ///
    /// # Arguments
    ///
    /// - `AltSvcEngine` - Compiled engine instance.
    ///
    /// # Returns
    ///
    /// - `Result<(), AltSvcError>` - `Ok(())` on first install, or [`AltSvcError::AlreadyInitialized`].
    pub fn init_with_engine(engine: AltSvcEngine) -> Result<(), AltSvcError> {
        GLOBAL_ENGINE
            .set(engine)
            .map_err(|_: AltSvcEngine| AltSvcError::AlreadyInitialized)
    }

    /// Returns a cloned handle to the globally installed engine, if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<AltSvcEngine>` - Global engine handle or `None`.
    #[must_use]
    pub fn engine() -> Option<AltSvcEngine> {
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
    /// - `Option<AltSvcMetricsSnapshot>` - Telemetry snapshot or `None`.
    #[must_use]
    pub fn metrics() -> Option<AltSvcMetricsSnapshot> {
        GLOBAL_ENGINE.get().map(AltSvcEngine::metrics)
    }

    /// Overrides the `Alt-Svc` response header dynamically for the current request.
    ///
    /// Passing [`AltSvcDirective::Disabled`] suppresses emission for this request.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    /// - `&AltSvcDirective` - Directive to apply for this request.
    ///
    /// # Returns
    ///
    /// - `Result<(), AltSvcError>` - `Ok(())` on success, or directive validation error.
    pub fn override_alt_svc(
        ctx: &mut Context,
        directive: &AltSvcDirective,
    ) -> Result<(), AltSvcError> {
        let mut compiled: Option<Arc<str>> = compile_directive(directive)?;
        mutate_alt_svc_ctx_slot(
            ctx,
            &mut |state: &mut AltSvcContext| match compiled.take() {
                Some(header) => {
                    state.set_override_header(Some(header));
                    state.set_suppress_response(false);
                }
                None => {
                    state.set_override_header(None);
                    state.set_suppress_response(true);
                }
            },
        );
        Ok(())
    }

    /// Emits `Alt-Svc: clear` on the response for the current request.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    pub fn clear_alt_svc(ctx: &mut Context) {
        mutate_alt_svc_ctx_slot(ctx, &mut |state: &mut AltSvcContext| {
            state.set_override_header(Some(Arc::from(ALT_SVC_CLEAR_VALUE)));
            state.set_suppress_response(false);
        });
    }

    /// Suppresses emitting `Alt-Svc` on the response for the current request.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    pub fn suppress_alt_svc(ctx: &mut Context) {
        mutate_alt_svc_ctx_slot(ctx, &mut |state: &mut AltSvcContext| {
            state.set_override_header(None);
            state.set_suppress_response(true);
        });
    }

    /// Returns the normalized inbound `Alt-Used` authority (`host[:port]`) extracted for `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<String>` - Normalized inbound `Alt-Used` authority, if present and valid.
    #[must_use]
    pub fn get_alt_used(ctx: &Context) -> Option<String> {
        find_alt_svc_ctx_ref(ctx).and_then(|state: &AltSvcContext| state.try_get_alt_used().clone())
    }

    /// Reports whether the incoming request in `ctx` was served over HTTP/3.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when request arrived over HTTP/3.
    #[must_use]
    pub fn is_h3_request(ctx: &Context) -> bool {
        find_alt_svc_ctx_ref(ctx).map_or(
            *ctx.get_request().get_version() == HttpVersion::Http3,
            |state: &AltSvcContext| state.get_is_h3_request(),
        )
    }

    /// Returns the inbound `Alt-Used` guard evaluation decision recorded for `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<AltUsedDecision>` - Recorded guard decision, if evaluated.
    #[must_use]
    pub fn get_guard_decision(ctx: &Context) -> Option<AltUsedDecision> {
        find_alt_svc_ctx_ref(ctx).map(|state: &AltSvcContext| state.get_guard_decision())
    }
}

/// Implements [`ServerHook`] for [`AltSvcRequestHook`] (`#[request_middleware(-135)]`).
impl ServerHook for AltSvcRequestHook {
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

    /// Zero-future synchronous fast path evaluating inbound `Alt-Used` without heap or future overhead.
    ///
    /// Returns `Some(Status::Continue)` immediately for allowed/disabled/report-only requests, or
    /// stages [`AltUsedRejectSlot`] and returns `None` so [`Self::handle`] transmits the rejection.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Synchronous continuation decision, or `None` to dispatch async rejection.
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = GLOBAL_ENGINE.get() else {
            return Some(Status::Continue);
        };
        if engine.evaluate_request(ctx) {
            Some(Status::Continue)
        } else {
            set_alt_used_reject_slot(ctx);
            None
        }
    }

    /// Handles request evaluation asynchronously or completes a rejection staged by [`Self::try_handle_sync`].
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Continue` when allowed, or `Status::Reject` after sending rejection.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(engine) = GLOBAL_ENGINE.get() else {
            return Status::Continue;
        };
        if take_alt_used_reject_slot(ctx) {
            send_guard_rejection(&engine.inner, stream, ctx).await;
            return Status::Reject;
        }
        if engine.evaluate_request(ctx) {
            Status::Continue
        } else {
            send_guard_rejection(&engine.inner, stream, ctx).await;
            Status::Reject
        }
    }
}

/// Implements [`ServerHook`] for [`AltSvcResponseHook`] (`#[response_middleware(-31)]`).
impl ServerHook for AltSvcResponseHook {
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

    /// Zero-future synchronous fast path emitting the precompiled `Alt-Svc` header.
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
            let _: bool = engine.apply_response(ctx);
        }
        Some(Status::Continue)
    }

    /// Fallback async path delegating to [`AltSvcEngine::apply_response`].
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
            let _: bool = engine.apply_response(ctx);
        }
        Status::Continue
    }
}
