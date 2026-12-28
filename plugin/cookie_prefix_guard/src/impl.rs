use super::*;

/// Implements [`Display`] for [`CookiePrefixError`].
impl Display for CookiePrefixError {
    /// Formats a human-readable validation or initialization error message.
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
            Self::InvalidPathRule(pattern) => write!(f, "{ERR_INVALID_PATH_RULE}{pattern}"),
            Self::AlreadyInitialized => f.write_str(ERR_ALREADY_INITIALIZED),
        }
    }
}

/// Implements [`Error`] for [`CookiePrefixError`].
impl Error for CookiePrefixError {}

/// Inherent constructors for [`CookiePrefixPathRule`].
impl CookiePrefixPathRule {
    /// Creates an exact-path override rule.
    ///
    /// # Arguments
    ///
    /// - `P` - Normalized request path starting with `/`.
    /// - `CookiePrefixPathAction` - Enforcement action for matching requests.
    ///
    /// # Returns
    ///
    /// - `Self` - Configured exact-path rule.
    #[must_use]
    pub fn exact<P>(pattern: P, action: CookiePrefixPathAction) -> Self
    where
        P: Into<String>,
    {
        Self {
            pattern: pattern.into(),
            match_kind: CookiePrefixPathMatch::Exact,
            action,
        }
    }

    /// Creates a segment-bounded prefix override rule.
    ///
    /// # Arguments
    ///
    /// - `P` - Normalized path prefix starting with `/`.
    /// - `CookiePrefixPathAction` - Enforcement action for matching requests.
    ///
    /// # Returns
    ///
    /// - `Self` - Configured prefix rule.
    #[must_use]
    pub fn prefix<P>(pattern: P, action: CookiePrefixPathAction) -> Self
    where
        P: Into<String>,
    {
        Self {
            pattern: pattern.into(),
            match_kind: CookiePrefixPathMatch::Prefix,
            action,
        }
    }
}

/// Implements [`Default`] for [`CookiePrefixGuardConfig`], returning [`CookiePrefixPreset::StrictRfc6265bis`].
impl Default for CookiePrefixGuardConfig {
    /// Returns the default [`CookiePrefixPreset::StrictRfc6265bis`] configuration.
    ///
    /// # Returns
    ///
    /// - `Self` - Default strict RFC 6265bis configuration.
    fn default() -> Self {
        Self::from_preset(CookiePrefixPreset::StrictRfc6265bis)
    }
}

/// Inherent builder methods for [`CookiePrefixGuardConfig`].
impl CookiePrefixGuardConfig {
    /// Builds a configuration from a curated [`CookiePrefixPreset`].
    ///
    /// # Arguments
    ///
    /// - `CookiePrefixPreset` - Preset profile to materialize.
    ///
    /// # Returns
    ///
    /// - `Self` - Materialized configuration.
    #[must_use]
    pub fn from_preset(preset: CookiePrefixPreset) -> Self {
        match preset {
            CookiePrefixPreset::StrictRfc6265bis => Self {
                inbound_prefix_action: InboundPrefixAction::Block,
                malformed_cookie_action: MalformedCookieAction::Block,
                trust_forwarded_proto: true,
                assume_secure_transport: false,
                response_prefix_mode: ResponsePrefixMode::RejectStrip,
                enforce_http_only: false,
                enforce_secure: false,
                default_same_site: None,
                path_rules: Vec::new(),
            },
            CookiePrefixPreset::AutoHardenAll => Self {
                inbound_prefix_action: InboundPrefixAction::Strip,
                malformed_cookie_action: MalformedCookieAction::Strip,
                trust_forwarded_proto: true,
                assume_secure_transport: false,
                response_prefix_mode: ResponsePrefixMode::AutoHarden,
                enforce_http_only: true,
                enforce_secure: true,
                default_same_site: Some(CookieSameSite::Lax),
                path_rules: Vec::new(),
            },
            CookiePrefixPreset::AuditOnly => Self {
                inbound_prefix_action: InboundPrefixAction::AuditOnly,
                malformed_cookie_action: MalformedCookieAction::AuditOnly,
                trust_forwarded_proto: true,
                assume_secure_transport: false,
                response_prefix_mode: ResponsePrefixMode::AuditOnly,
                enforce_http_only: false,
                enforce_secure: false,
                default_same_site: None,
                path_rules: Vec::new(),
            },
            CookiePrefixPreset::Disabled => Self {
                inbound_prefix_action: InboundPrefixAction::Disabled,
                malformed_cookie_action: MalformedCookieAction::Disabled,
                trust_forwarded_proto: false,
                assume_secure_transport: false,
                response_prefix_mode: ResponsePrefixMode::Disabled,
                enforce_http_only: false,
                enforce_secure: false,
                default_same_site: None,
                path_rules: Vec::new(),
            },
        }
    }

    /// Configures the inbound insecure prefix cookie action.
    ///
    /// # Arguments
    ///
    /// - `InboundPrefixAction` - Action for insecure `__Host-*`/`__Secure-*` cookies.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_inbound_prefix_action(mut self, action: InboundPrefixAction) -> Self {
        self.set_inbound_prefix_action(action);
        self
    }

    /// Configures the inbound malformed/CTL cookie action.
    ///
    /// # Arguments
    ///
    /// - `MalformedCookieAction` - Action for malformed syntax or CTL bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_malformed_cookie_action(mut self, action: MalformedCookieAction) -> Self {
        self.set_malformed_cookie_action(action);
        self
    }

    /// Enables or disables trusting `X-Forwarded-Proto` and `Forwarded` HTTPS hints.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether forwarded HTTPS headers are trusted.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_trust_forwarded_proto(mut self, trust: bool) -> Self {
        self.set_trust_forwarded_proto(trust);
        self
    }

    /// Sets whether all requests on this server are assumed to arrive over direct TLS.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether direct TLS termination is assumed.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_assume_secure_transport(mut self, assume: bool) -> Self {
        self.set_assume_secure_transport(assume);
        self
    }

    /// Configures the outbound `Set-Cookie` prefix enforcement mode.
    ///
    /// # Arguments
    ///
    /// - `ResponsePrefixMode` - Enforcement strategy for `__Host-*` and `__Secure-*`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_response_prefix_mode(mut self, mode: ResponsePrefixMode) -> Self {
        self.set_response_prefix_mode(mode);
        self
    }

    /// Enables or disables global `HttpOnly` injection on outbound `Set-Cookie` headers.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether to enforce `HttpOnly`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_enforce_http_only(mut self, enforce: bool) -> Self {
        self.set_enforce_http_only(enforce);
        self
    }

    /// Enables or disables global `Secure` injection on outbound `Set-Cookie` headers.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether to enforce `Secure`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_enforce_secure(mut self, enforce: bool) -> Self {
        self.set_enforce_secure(enforce);
        self
    }

    /// Configures an optional default `SameSite` attribute injected when absent.
    ///
    /// # Arguments
    ///
    /// - `Option<CookieSameSite>` - Default `SameSite` policy (`None` disables default injection).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_default_same_site(mut self, same_site: Option<CookieSameSite>) -> Self {
        self.set_default_same_site(same_site);
        self
    }

    /// Appends a path-scoped override rule.
    ///
    /// # Arguments
    ///
    /// - `CookiePrefixPathRule` - Exact or segment-bounded prefix path override.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_path_rule(mut self, rule: CookiePrefixPathRule) -> Self {
        self.get_mut_path_rules().push(rule);
        self
    }
}

/// Implements [`Debug`] for [`CookiePrefixGuardEngine`].
impl Debug for CookiePrefixGuardEngine {
    /// Formats summary configuration metadata for diagnostic output.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting status.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let Self { inner } = self;
        f.debug_struct(DEBUG_ENGINE_NAME)
            .field(DEBUG_FIELD_INBOUND_PREFIX, &inner.inbound_prefix_action)
            .field(DEBUG_FIELD_MALFORMED, &inner.malformed_cookie_action)
            .field(DEBUG_FIELD_RESPONSE_PREFIX, &inner.response_prefix_mode)
            .field(
                DEBUG_FIELD_PATH_RULES,
                &(inner.exact_path_rules.len() + inner.prefix_path_rules.len()),
            )
            .finish()
    }
}

/// Inherent compilation, execution, and telemetry methods for [`CookiePrefixGuardEngine`].
impl CookiePrefixGuardEngine {
    /// Compiles and validates a [`CookiePrefixGuardConfig`] into an immutable engine.
    ///
    /// # Arguments
    ///
    /// - `CookiePrefixGuardConfig` - Declarative guard configuration.
    ///
    /// # Returns
    ///
    /// - `Result<Self, CookiePrefixError>` - Compiled engine or validation error.
    pub fn compile(config: CookiePrefixGuardConfig) -> Result<Self, CookiePrefixError> {
        let mut exact_path_rules: HashMapXxHash3_64<Box<str>, CookiePrefixPathAction> =
            HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
        let mut exact_root_action: Option<CookiePrefixPathAction> = None;
        let mut exact_mask: [u64; 4] = [0u64; 4];
        let mut exact_len_mask: u64 = 0;
        let mut exact_has_long: bool = false;
        let mut prefix_vec: Vec<CompiledCookiePrefixRule> = Vec::new();
        for rule in config.get_path_rules() {
            let normalized: Box<str> = normalize_path_pattern(rule.get_pattern())?;
            let action: CookiePrefixPathAction = rule.get_action();
            match rule.get_match_kind() {
                CookiePrefixPathMatch::Exact => {
                    let nb: &[u8] = normalized.as_bytes();
                    if nb.len() <= 1 {
                        exact_root_action = Some(action);
                    } else {
                        bitset256_set(&mut exact_mask, nb[1]);
                        if nb.len() < 64 {
                            exact_len_mask |= 1u64 << nb.len();
                        } else {
                            exact_has_long = true;
                        }
                    }
                    let _: Option<CookiePrefixPathAction> =
                        exact_path_rules.insert(normalized, action);
                }
                CookiePrefixPathMatch::Prefix => {
                    prefix_vec.push(CompiledCookiePrefixRule {
                        prefix: normalized,
                        action,
                    });
                }
            }
        }
        prefix_vec.sort_by(
            |a: &CompiledCookiePrefixRule, b: &CompiledCookiePrefixRule| {
                b.prefix.len().cmp(&a.prefix.len())
            },
        );
        let mut prefix_has_root: bool = false;
        let mut prefix_mask: [u64; 4] = [0u64; 4];
        let mut prefix_min_len: usize = usize::MAX;
        for rule in &prefix_vec {
            let rb: &[u8] = rule.prefix.as_bytes();
            if rb.len() <= 1 {
                prefix_has_root = true;
            } else {
                bitset256_set(&mut prefix_mask, rb[1]);
                if rb.len() < prefix_min_len {
                    prefix_min_len = rb.len();
                }
            }
        }
        let has_path_rules: bool = !exact_path_rules.is_empty() || !prefix_vec.is_empty();
        let inbound_prefix_action: InboundPrefixAction = config.get_inbound_prefix_action();
        let malformed_cookie_action: MalformedCookieAction = config.get_malformed_cookie_action();
        let response_prefix_mode: ResponsePrefixMode = config.get_response_prefix_mode();
        let enforce_http_only: bool = config.get_enforce_http_only();
        let enforce_secure: bool = config.get_enforce_secure();
        let default_same_site: Option<CookieSameSite> = config.get_default_same_site();
        let any_request_work: bool = inbound_prefix_action != InboundPrefixAction::Disabled
            || malformed_cookie_action != MalformedCookieAction::Disabled;
        let any_response_work: bool = response_prefix_mode != ResponsePrefixMode::Disabled
            || enforce_http_only
            || enforce_secure
            || default_same_site.is_some();
        let telemetry: Box<[CookiePrefixTelemetryStripe; TELEMETRY_STRIPES]> =
            Box::new(from_fn(|_: usize| CookiePrefixTelemetryStripe::default()));
        Ok(Self {
            inner: Arc::new(CookiePrefixGuardEngineInner {
                inbound_prefix_action,
                malformed_cookie_action,
                trust_forwarded_proto: config.get_trust_forwarded_proto(),
                assume_secure_transport: config.get_assume_secure_transport(),
                response_prefix_mode,
                enforce_http_only,
                enforce_secure,
                default_same_site,
                any_request_work,
                any_response_work,
                wire_400_insecure: Arc::from(WIRE_400_INSECURE_PREFIX),
                wire_400_malformed: Arc::from(WIRE_400_MALFORMED_COOKIE),
                exact_path_rules,
                exact_root_action,
                exact_mask,
                exact_len_mask,
                exact_has_long,
                prefix_path_rules: prefix_vec.into_boxed_slice(),
                prefix_has_root,
                prefix_mask,
                prefix_min_len,
                has_path_rules,
                telemetry,
            }),
        })
    }

    /// Resolves the effective [`CookiePrefixPathAction`] for a normalized request path.
    ///
    /// # Arguments
    ///
    /// - `&str` - Request path.
    ///
    /// # Returns
    ///
    /// - `CookiePrefixPathAction` - Matching rule action, or [`CookiePrefixPathAction::Enforce`].
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn resolve_path_action(&self, path: &str) -> CookiePrefixPathAction {
        let Self { inner } = self;
        if !inner.has_path_rules {
            return CookiePrefixPathAction::Enforce;
        }
        let lookup: &str = if path.len() > 1 {
            path.trim_end_matches('/')
        } else {
            path
        };
        let normalized: &str = if lookup.is_empty() { ROOT_PATH } else { lookup };
        let bytes: &[u8] = normalized.as_bytes();
        if !inner.exact_path_rules.is_empty() {
            if bytes.len() <= 1 {
                if let Some(action) = inner.exact_root_action {
                    return action;
                }
            } else if bitset256_contains(&inner.exact_mask, bytes[1]) {
                let len_ok: bool = if bytes.len() < 64 {
                    ((inner.exact_len_mask >> bytes.len()) & 1) != 0
                } else {
                    inner.exact_has_long
                };
                if len_ok && let Some(&action) = inner.exact_path_rules.get(normalized) {
                    return action;
                }
            }
        }
        if !inner.prefix_path_rules.is_empty() {
            let may_match: bool = if inner.prefix_has_root {
                true
            } else {
                bytes.len() >= inner.prefix_min_len
                    && bitset256_contains(&inner.prefix_mask, bytes[1])
            };
            if may_match {
                for rule in inner.prefix_path_rules.iter() {
                    if matches_segment_prefix(normalized, &rule.prefix) {
                        return rule.action;
                    }
                }
            }
        }
        CookiePrefixPathAction::Enforce
    }

    /// Evaluates inbound `Cookie` headers on `ctx` without blocking async I/O.
    ///
    /// Returns `Ok(Status::Continue)` when allowed, `Err(None)` when rejected synchronously on
    /// HTTP/2, HTTP/3, or `HEAD`, and `Err(Some(wire))` when an HTTP/1.x `400` frame must be flushed.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane context.
    ///
    /// # Returns
    ///
    /// - `RequestGuardOutcome` - Sync continuation or rejection wire frame.
    pub(crate) fn evaluate_request_shared(&self, ctx: &mut Context) -> RequestGuardOutcome {
        let Self { inner } = self;
        let stripe: &CookiePrefixTelemetryStripe = &inner.telemetry[current_stripe_index()];
        stripe.total_requests.fetch_add(1, Ordering::Relaxed);
        let path_action: CookiePrefixPathAction =
            self.resolve_path_action(ctx.get_request().get_path());
        let skip_request: bool = !inner.any_request_work
            || path_action == CookiePrefixPathAction::Bypass
            || path_action == CookiePrefixPathAction::ResponseOnly;
        if skip_request {
            stripe.requests_bypassed.fetch_add(1, Ordering::Relaxed);
            if path_action == CookiePrefixPathAction::Bypass
                || path_action == CookiePrefixPathAction::RequestOnly
            {
                let mut state: CookiePrefixState = CookiePrefixState::default();
                state.set_effective_action(path_action);
                state.set_suppress_response(true);
                stash_state_in_place(ctx, state);
            }
            return Ok(Status::Continue);
        }
        let (is_secure, cookie_vals_opt): (bool, Option<&VecDeque<String>>) =
            scan_secure_and_cookie(
                ctx,
                inner.assume_secure_transport,
                inner.trust_forwarded_proto,
            );
        let effective_prefix_action: InboundPrefixAction = if path_action
            == CookiePrefixPathAction::AuditOnly
            && inner.inbound_prefix_action != InboundPrefixAction::Disabled
        {
            InboundPrefixAction::AuditOnly
        } else {
            inner.inbound_prefix_action
        };
        let effective_malformed_action: MalformedCookieAction = if path_action
            == CookiePrefixPathAction::AuditOnly
            && inner.malformed_cookie_action != MalformedCookieAction::Disabled
        {
            MalformedCookieAction::AuditOnly
        } else {
            inner.malformed_cookie_action
        };
        let mut total_host_seen: u32 = 0;
        let mut total_secure_seen: u32 = 0;
        let mut total_insecure_violations: u32 = 0;
        let mut total_malformed_violations: u32 = 0;
        let mut last_violation: Option<CookiePrefixViolationKind> = None;
        let mut any_stripped: bool = false;
        let mut rebuilt_values: Option<VecDeque<String>> = None;
        let Some(cookie_vals) = cookie_vals_opt else {
            let mut state: CookiePrefixState = CookiePrefixState::default();
            state.set_is_secure_transport(is_secure);
            state.set_effective_action(path_action);
            if path_action == CookiePrefixPathAction::RequestOnly {
                state.set_suppress_response(true);
            }
            stash_state_in_place(ctx, state);
            return Ok(Status::Continue);
        };
        let need_rebuild_track: bool = (!is_secure
            && effective_prefix_action == InboundPrefixAction::Strip)
            || effective_malformed_action == MalformedCookieAction::Strip;
        let mut staged_opt: Option<VecDeque<String>> = None;
        for (raw_idx, raw) in cookie_vals.iter().enumerate() {
            let (h_seen, s_seen, insec, malf, last_v, stripped, rebuilt): CookieHeaderScanResult =
                scan_inbound_cookie_header(
                    raw,
                    is_secure,
                    effective_prefix_action,
                    effective_malformed_action,
                );
            total_host_seen = total_host_seen.saturating_add(h_seen);
            total_secure_seen = total_secure_seen.saturating_add(s_seen);
            total_insecure_violations = total_insecure_violations.saturating_add(insec);
            total_malformed_violations = total_malformed_violations.saturating_add(malf);
            if last_v.is_some() {
                last_violation = last_v;
            }
            if stripped {
                any_stripped = true;
            }
            if need_rebuild_track {
                if let Some(updated) = rebuilt {
                    let staged: &mut VecDeque<String> = staged_opt.get_or_insert_with(|| {
                        let mut dq: VecDeque<String> = VecDeque::with_capacity(cookie_vals.len());
                        for prev in cookie_vals.iter().take(raw_idx) {
                            dq.push_back(prev.clone());
                        }
                        dq
                    });
                    if !updated.is_empty() {
                        staged.push_back(updated);
                    }
                } else if let Some(staged) = staged_opt.as_mut() {
                    staged.push_back(raw.clone());
                }
            }
        }
        if any_stripped {
            rebuilt_values = staged_opt;
        }
        if total_host_seen > 0 {
            stripe
                .host_prefix_seen
                .fetch_add(u64::from(total_host_seen), Ordering::Relaxed);
        }
        if total_secure_seen > 0 {
            stripe
                .secure_prefix_seen
                .fetch_add(u64::from(total_secure_seen), Ordering::Relaxed);
        }
        let block_malformed: bool = total_malformed_violations > 0
            && effective_malformed_action == MalformedCookieAction::Block;
        let block_insecure: bool =
            total_insecure_violations > 0 && effective_prefix_action == InboundPrefixAction::Block;
        let mut state: CookiePrefixState = CookiePrefixState {
            is_secure_transport: is_secure,
            host_prefix_cookies_seen: total_host_seen,
            secure_prefix_cookies_seen: total_secure_seen,
            insecure_prefix_violations: total_insecure_violations,
            malformed_cookie_violations: total_malformed_violations,
            blocked: block_malformed || block_insecure,
            stripped: any_stripped,
            suppress_response: path_action == CookiePrefixPathAction::RequestOnly,
            last_violation,
            effective_action: path_action,
        };
        if block_malformed {
            stripe.malformed_blocked.fetch_add(1, Ordering::Relaxed);
            state.set_suppress_response(true);
            stash_state_in_place(ctx, state);
            if can_emit_frozen_h1_400(ctx) {
                return Err(Some(Arc::clone(&inner.wire_400_malformed)));
            }
            populate_400_response(
                ctx,
                REJECT_400_MALFORMED_BODY,
                ctx.get_request().get_method().is_head(),
            );
            return Err(None);
        }
        if block_insecure {
            stripe
                .insecure_prefix_blocked
                .fetch_add(1, Ordering::Relaxed);
            state.set_suppress_response(true);
            stash_state_in_place(ctx, state);
            if can_emit_frozen_h1_400(ctx) {
                return Err(Some(Arc::clone(&inner.wire_400_insecure)));
            }
            populate_400_response(
                ctx,
                REJECT_400_INSECURE_BODY,
                ctx.get_request().get_method().is_head(),
            );
            return Err(None);
        }
        if total_malformed_violations > 0 {
            if effective_malformed_action == MalformedCookieAction::Strip {
                stripe.malformed_stripped.fetch_add(1, Ordering::Relaxed);
            } else {
                stripe.malformed_audited.fetch_add(1, Ordering::Relaxed);
            }
        }
        if total_insecure_violations > 0 {
            if effective_prefix_action == InboundPrefixAction::Strip {
                stripe
                    .insecure_prefix_stripped
                    .fetch_add(1, Ordering::Relaxed);
            } else {
                stripe
                    .insecure_prefix_audited
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
        if let Some(updated_deque) = rebuilt_values {
            let headers: &mut RequestHeaders = ctx.get_mut_request().get_mut_headers();
            if updated_deque.is_empty() {
                let _: Option<VecDeque<String>> = headers.remove(COOKIE_HEADER);
            } else {
                let _: Option<VecDeque<String>> =
                    headers.insert(COOKIE_HEADER.to_owned(), updated_deque);
            }
        }
        stash_state_in_place(ctx, state);
        Ok(Status::Continue)
    }

    /// Evaluates inbound request `Cookie` headers directly on `ctx` (standalone engine API).
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane context.
    ///
    /// # Returns
    ///
    /// - `Status` - [`Status::Continue`] when allowed, or [`Status::Reject`] when blocked.
    pub fn apply_request(&self, ctx: &mut Context) -> Status {
        let Self { inner } = self;
        match self.evaluate_request_shared(ctx) {
            Ok(status) => status,
            Err(None) => Status::Reject,
            Err(Some(wire)) => {
                let is_malformed: bool = Arc::ptr_eq(&wire, &inner.wire_400_malformed);
                let body: &[u8] = if is_malformed {
                    REJECT_400_MALFORMED_BODY
                } else {
                    REJECT_400_INSECURE_BODY
                };
                populate_400_response(ctx, body, ctx.get_request().get_method().is_head());
                Status::Reject
            }
        }
    }

    /// Audits, hardens, or strips outbound `Set-Cookie` headers on `ctx`.
    ///
    /// Takes a zero-allocation fast path when the response carries no `Set-Cookie` headers.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane context.
    ///
    /// # Returns
    ///
    /// - `usize` - Number of `Set-Cookie` headers modified or removed.
    pub fn apply_response(&self, ctx: &mut Context) -> usize {
        let Self { inner } = self;
        let stripe: &CookiePrefixTelemetryStripe = &inner.telemetry[current_stripe_index()];
        stripe.responses_checked.fetch_add(1, Ordering::Relaxed);
        if !inner.any_response_work {
            stripe.responses_bypassed.fetch_add(1, Ordering::Relaxed);
            return 0;
        }
        let state_ref: Option<&CookiePrefixState> = find_state_ref(ctx);
        let (suppressed, effective_action): (bool, CookiePrefixPathAction) = match state_ref {
            Some(state) => (state.get_suppress_response(), state.get_effective_action()),
            None => (
                false,
                self.resolve_path_action(ctx.get_request().get_path()),
            ),
        };
        if suppressed
            || effective_action == CookiePrefixPathAction::Bypass
            || effective_action == CookiePrefixPathAction::RequestOnly
        {
            stripe.responses_bypassed.fetch_add(1, Ordering::Relaxed);
            return 0;
        }
        let headers_mut: &mut ResponseHeaders = ctx.get_mut_response().get_mut_headers();
        if headers_mut.is_empty() {
            stripe
                .responses_no_set_cookie_fast
                .fetch_add(1, Ordering::Relaxed);
            return 0;
        }
        let effective_mode: ResponsePrefixMode = if effective_action
            == CookiePrefixPathAction::AuditOnly
            && inner.response_prefix_mode != ResponsePrefixMode::Disabled
        {
            ResponsePrefixMode::AuditOnly
        } else {
            inner.response_prefix_mode
        };
        let mut modified_count: usize = 0;
        let mut compliant_add: u64 = 0;
        let mut hardened_add: u64 = 0;
        let mut stripped_add: u64 = 0;
        let mut audited_add: u64 = 0;
        let mut http_only_add: u64 = 0;
        let mut secure_add: u64 = 0;
        let mut same_site_add: u64 = 0;
        let mut domain_add: u64 = 0;
        let mut path_add: u64 = 0;
        let mut drop_indices: Vec<usize> = Vec::new();
        let mut found_set_cookie: bool = false;
        let mut remove_empty_key: Option<String> = None;
        for (key, values) in headers_mut.iter_mut() {
            if key.len() != SET_COOKIE_HEADER.len()
                || (key.as_str() != SET_COOKIE_HEADER
                    && !key.eq_ignore_ascii_case(SET_COOKIE_HEADER))
            {
                continue;
            }
            found_set_cookie = true;
            for (idx, val) in values.iter_mut().enumerate() {
                let (decision, prefix_violated, counts): SetCookieEvalResult =
                    evaluate_set_cookie_header(
                        val.as_str(),
                        effective_mode,
                        inner.enforce_http_only,
                        inner.enforce_secure,
                        inner.default_same_site,
                    );
                match decision {
                    SetCookieDecision::KeepUnchanged => {
                        if prefix_violated {
                            audited_add += 1;
                        } else {
                            compliant_add += 1;
                        }
                    }
                    SetCookieDecision::Replace(updated) => {
                        *val = updated;
                        modified_count += 1;
                        hardened_add += 1;
                        http_only_add += counts.0;
                        secure_add += counts.1;
                        same_site_add += counts.2;
                        domain_add += counts.3;
                        path_add += counts.4;
                    }
                    SetCookieDecision::DropHeader => {
                        drop_indices.push(idx);
                        modified_count += 1;
                        stripped_add += 1;
                    }
                }
            }
            for &drop_idx in drop_indices.iter().rev() {
                let _: Option<String> = values.remove(drop_idx);
            }
            if values.is_empty() {
                remove_empty_key = Some(key.clone());
            }
            break;
        }
        if !found_set_cookie {
            stripe
                .responses_no_set_cookie_fast
                .fetch_add(1, Ordering::Relaxed);
            return 0;
        }
        if let Some(empty_key) = remove_empty_key {
            let _: Option<VecDeque<String>> = headers_mut.remove(&empty_key);
        }
        if compliant_add > 0 {
            stripe
                .set_cookie_compliant
                .fetch_add(compliant_add, Ordering::Relaxed);
        }
        if hardened_add > 0 {
            stripe
                .set_cookie_auto_hardened
                .fetch_add(hardened_add, Ordering::Relaxed);
        }
        if stripped_add > 0 {
            stripe
                .set_cookie_rejected_stripped
                .fetch_add(stripped_add, Ordering::Relaxed);
        }
        if audited_add > 0 {
            stripe
                .set_cookie_audited
                .fetch_add(audited_add, Ordering::Relaxed);
        }
        if http_only_add > 0 {
            stripe
                .set_cookie_http_only_added
                .fetch_add(http_only_add, Ordering::Relaxed);
        }
        if secure_add > 0 {
            stripe
                .set_cookie_secure_added
                .fetch_add(secure_add, Ordering::Relaxed);
        }
        if same_site_add > 0 {
            stripe
                .set_cookie_same_site_added
                .fetch_add(same_site_add, Ordering::Relaxed);
        }
        if domain_add > 0 {
            stripe
                .set_cookie_domain_stripped
                .fetch_add(domain_add, Ordering::Relaxed);
        }
        if path_add > 0 {
            stripe
                .set_cookie_path_fixed
                .fetch_add(path_add, Ordering::Relaxed);
        }
        modified_count
    }

    /// Aggregates all 32 atomic telemetry stripes into a point-in-time [`CookiePrefixGuardMetricsSnapshot`].
    ///
    /// # Returns
    ///
    /// - `CookiePrefixGuardMetricsSnapshot` - Aggregated telemetry counts.
    #[must_use]
    pub fn metrics(&self) -> CookiePrefixGuardMetricsSnapshot {
        let Self { inner } = self;
        let mut snap: CookiePrefixGuardMetricsSnapshot =
            CookiePrefixGuardMetricsSnapshot::default();
        for stripe in inner.telemetry.iter() {
            snap.total_requests += stripe.total_requests.load(Ordering::Relaxed);
            snap.requests_bypassed += stripe.requests_bypassed.load(Ordering::Relaxed);
            snap.host_prefix_seen += stripe.host_prefix_seen.load(Ordering::Relaxed);
            snap.secure_prefix_seen += stripe.secure_prefix_seen.load(Ordering::Relaxed);
            snap.insecure_prefix_blocked += stripe.insecure_prefix_blocked.load(Ordering::Relaxed);
            snap.insecure_prefix_stripped +=
                stripe.insecure_prefix_stripped.load(Ordering::Relaxed);
            snap.insecure_prefix_audited += stripe.insecure_prefix_audited.load(Ordering::Relaxed);
            snap.malformed_blocked += stripe.malformed_blocked.load(Ordering::Relaxed);
            snap.malformed_stripped += stripe.malformed_stripped.load(Ordering::Relaxed);
            snap.malformed_audited += stripe.malformed_audited.load(Ordering::Relaxed);
            snap.responses_checked += stripe.responses_checked.load(Ordering::Relaxed);
            snap.responses_no_set_cookie_fast +=
                stripe.responses_no_set_cookie_fast.load(Ordering::Relaxed);
            snap.responses_bypassed += stripe.responses_bypassed.load(Ordering::Relaxed);
            snap.set_cookie_compliant += stripe.set_cookie_compliant.load(Ordering::Relaxed);
            snap.set_cookie_auto_hardened +=
                stripe.set_cookie_auto_hardened.load(Ordering::Relaxed);
            snap.set_cookie_rejected_stripped +=
                stripe.set_cookie_rejected_stripped.load(Ordering::Relaxed);
            snap.set_cookie_audited += stripe.set_cookie_audited.load(Ordering::Relaxed);
            snap.set_cookie_http_only_added +=
                stripe.set_cookie_http_only_added.load(Ordering::Relaxed);
            snap.set_cookie_secure_added += stripe.set_cookie_secure_added.load(Ordering::Relaxed);
            snap.set_cookie_same_site_added +=
                stripe.set_cookie_same_site_added.load(Ordering::Relaxed);
            snap.set_cookie_domain_stripped +=
                stripe.set_cookie_domain_stripped.load(Ordering::Relaxed);
            snap.set_cookie_path_fixed += stripe.set_cookie_path_fixed.load(Ordering::Relaxed);
        }
        snap
    }
}

/// Process-wide lifecycle controller and per-request helper namespace.
impl CookiePrefixGuardPlugin {
    /// Compiles `config` and installs the global [`CookiePrefixGuardEngine`] once per process.
    ///
    /// # Arguments
    ///
    /// - `CookiePrefixGuardConfig` - Declarative cookie prefix guard configuration.
    ///
    /// # Returns
    ///
    /// - `Result<CookiePrefixGuardEngine, CookiePrefixError>` - Installed engine or error.
    pub fn init(
        config: CookiePrefixGuardConfig,
    ) -> Result<CookiePrefixGuardEngine, CookiePrefixError> {
        let engine: CookiePrefixGuardEngine = CookiePrefixGuardEngine::compile(config)?;
        GLOBAL_ENGINE
            .set(engine.clone())
            .map_err(|_: CookiePrefixGuardEngine| CookiePrefixError::AlreadyInitialized)?;
        Ok(engine)
    }

    /// Returns a cloned handle to the globally initialized [`CookiePrefixGuardEngine`], if any.
    ///
    /// # Returns
    ///
    /// - `Option<CookiePrefixGuardEngine>` - Global engine handle.
    #[must_use]
    pub fn get() -> Option<CookiePrefixGuardEngine> {
        GLOBAL_ENGINE.get().cloned()
    }

    /// Reports whether [`Self::init`] has already installed a global engine.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when initialized.
    #[must_use]
    pub fn is_initialized() -> bool {
        GLOBAL_ENGINE.get().is_some()
    }

    /// Returns a telemetry snapshot from the global engine, if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<CookiePrefixGuardMetricsSnapshot>` - Aggregated telemetry counts.
    #[must_use]
    pub fn metrics() -> Option<CookiePrefixGuardMetricsSnapshot> {
        GLOBAL_ENGINE.get().map(CookiePrefixGuardEngine::metrics)
    }

    /// Retrieves a cloned copy of the per-request [`CookiePrefixState`] stored on `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<CookiePrefixState>` - Per-request inspection state, if recorded.
    #[must_use]
    pub fn get_state(ctx: &Context) -> Option<CookiePrefixState> {
        find_state_ref(ctx).cloned()
    }

    /// Suppresses outbound `Set-Cookie` processing for the current request.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    pub fn suppress_response_for_request(ctx: &mut Context) {
        let mut state: CookiePrefixState = Self::get_state(ctx).unwrap_or_default();
        state.set_suppress_response(true);
        stash_state_in_place(ctx, state);
    }
}

/// Implements [`ServerHook`] for [`CookiePrefixGuardRequestHook`] (`#[request_middleware(-142)]`).
impl ServerHook for CookiePrefixGuardRequestHook {
    /// Synchronously enforces inbound cookie prefix and syntax rules with zero future overhead
    /// whenever no HTTP/1.x `400 Bad Request` wire flush is required.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Synchronous decision, or `None` to flush a frozen HTTP/1.x `400` frame asynchronously.
    fn try_handle_sync(_stream: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = GLOBAL_ENGINE.get() else {
            return Some(Status::Continue);
        };
        match engine.evaluate_request_shared(ctx) {
            Ok(status) => Some(status),
            Err(None) => Some(Status::Reject),
            Err(Some(wire)) => {
                set_context_attr_reusing_slot(ctx, ATTR_MAP_KEY_PENDING_400, Arc::new(wire));
                None
            }
        }
    }

    /// Constructs [`CookiePrefixGuardRequestHook`], consuming any deferred HTTP/1.x `400` frame staged by `try_handle_sync`.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed request hook.
    async fn new(_stream: &mut Stream, ctx: &mut Context) -> Self {
        if let Some(wire) = ctx
            .get_mut_attributes()
            .remove(ATTR_MAP_KEY_PENDING_400)
            .and_then(|any: ArcAnySendSync| any.downcast_ref::<Arc<[u8]>>().cloned())
        {
            return Self {
                reject_wire: Some(wire),
            };
        }
        let Some(engine) = GLOBAL_ENGINE.get() else {
            return Self { reject_wire: None };
        };
        match engine.evaluate_request_shared(ctx) {
            Err(Some(wire)) => Self {
                reject_wire: Some(wire),
            },
            _ => Self { reject_wire: None },
        }
    }

    /// Flushes a frozen HTTP/1.x `400 Bad Request` wire frame when staged and rejects the pipeline.
    ///
    /// # Arguments
    ///
    /// - `Self` - Constructed request hook.
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Status` - [`Status::Reject`] when a `400` frame was emitted, otherwise [`Status::Continue`].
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

/// Implements [`ServerHook`] for [`CookiePrefixGuardResponseHook`] (`#[response_middleware(-24)]`).
impl ServerHook for CookiePrefixGuardResponseHook {
    /// Synchronously enforces and hardens outbound `Set-Cookie` headers with zero future overhead.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane request/response context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    fn try_handle_sync(_stream: &mut Stream, ctx: &mut Context) -> Option<Status> {
        if let Some(engine) = GLOBAL_ENGINE.get() {
            let _: usize = engine.apply_response(ctx);
        }
        Some(Status::Continue)
    }

    /// Constructs [`CookiePrefixGuardResponseHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    async fn new(_stream: &mut Stream, _ctx: &mut Context) -> Self {
        Self
    }

    /// Fallback async response handler delegating directly to [`Self::try_handle_sync`].
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always [`Status::Continue`].
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let _: Option<Status> = Self::try_handle_sync(stream, ctx);
        Status::Continue
    }
}
