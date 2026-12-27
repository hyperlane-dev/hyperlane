use super::*;

/// Implements [`Display`] for [`PathTraversalGuardError`].
impl Display for PathTraversalGuardError {
    /// Formats a human-readable error message for [`PathTraversalGuardError`].
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Destination formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting result.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPath(path) => write!(f, "{ERR_INVALID_PATH}{path}"),
            Self::InvalidMaxSegmentDepth(depth) => write!(f, "{ERR_INVALID_MAX_DEPTH}{depth}"),
            Self::DuplicateRule(pattern) => write!(f, "{ERR_DUPLICATE_RULE}{pattern}"),
            Self::AlreadyInitialized => f.write_str(ERR_ALREADY_INITIALIZED),
        }
    }
}

/// Implements [`Error`] for [`PathTraversalGuardError`].
impl Error for PathTraversalGuardError {}

/// Inherent status helpers for [`PathTraversalRejectStatus`].
impl PathTraversalRejectStatus {
    /// Returns the numeric HTTP status code (`400` or `403`).
    ///
    /// # Returns
    ///
    /// - `u16` - Numeric HTTP status code.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub const fn as_u16(self) -> u16 {
        match self {
            Self::BadRequest400 => 400,
            Self::Forbidden403 => 403,
        }
    }

    /// Returns the matching [`HttpStatus`] variant for HTTP/2 and HTTP/3 structured responses.
    ///
    /// # Returns
    ///
    /// - `HttpStatus` - `HttpStatus::BadRequest` or `HttpStatus::Forbidden`.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub const fn to_http_status(self) -> HttpStatus {
        match self {
            Self::BadRequest400 => HttpStatus::BadRequest,
            Self::Forbidden403 => HttpStatus::Forbidden,
        }
    }
}

/// Inherent diagnostic header value helpers for [`PathTraversalOutcome`].
impl PathTraversalOutcome {
    /// Returns the frozen static `X-Path-Guard` header token corresponding to this outcome.
    ///
    /// # Returns
    ///
    /// - `&'static str` - `"allow"`, `"monitor"`, `"block"`, or `"bypass"`.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub const fn as_header_value(self) -> &'static str {
        match self {
            Self::Allowed => VALUE_PATH_GUARD_ALLOW,
            Self::Monitored => VALUE_PATH_GUARD_MONITOR,
            Self::Blocked => VALUE_PATH_GUARD_BLOCK,
            Self::Bypassed => VALUE_PATH_GUARD_BYPASS,
        }
    }
}

/// Implements [`Default`] for [`PathTraversalGuardPolicy`] using [`PathTraversalPreset::StrictEdge`].
impl Default for PathTraversalGuardPolicy {
    /// Returns the default `StrictEdge` OWASP path traversal guard policy.
    ///
    /// # Returns
    ///
    /// - `Self` - Default strict edge policy.
    fn default() -> Self {
        Self::from_preset(PathTraversalPreset::StrictEdge)
    }
}

/// Inherent preset constructors and fluent builders for [`PathTraversalGuardPolicy`].
impl PathTraversalGuardPolicy {
    /// Constructs a [`PathTraversalGuardPolicy`] from a built-in [`PathTraversalPreset`].
    ///
    /// # Arguments
    ///
    /// - `PathTraversalPreset` - Desired OWASP security posture preset.
    ///
    /// # Returns
    ///
    /// - `Self` - Populated policy matching `preset`.
    pub fn from_preset(preset: PathTraversalPreset) -> Self {
        match preset {
            PathTraversalPreset::StrictEdge => Self {
                enabled: true,
                monitor_only: false,
                reject_status: PathTraversalRejectStatus::BadRequest400,
                enforced_methods: METHOD_MASK_ALL,
                block_encoded_traversal: true,
                block_backslash: true,
                block_overlong_utf8: true,
                block_null_and_control: true,
                block_semicolon_segments: true,
                block_double_slashes: true,
                max_segment_depth: DEFAULT_MAX_SEGMENT_DEPTH,
                emit_guard_header: true,
            },
            PathTraversalPreset::ApiStandard => Self {
                enabled: true,
                monitor_only: false,
                reject_status: PathTraversalRejectStatus::Forbidden403,
                enforced_methods: METHOD_MASK_ALL,
                block_encoded_traversal: true,
                block_backslash: true,
                block_overlong_utf8: true,
                block_null_and_control: true,
                block_semicolon_segments: true,
                block_double_slashes: false,
                max_segment_depth: DEFAULT_MAX_SEGMENT_DEPTH,
                emit_guard_header: false,
            },
            PathTraversalPreset::AuditOnly => Self {
                enabled: true,
                monitor_only: true,
                reject_status: PathTraversalRejectStatus::BadRequest400,
                enforced_methods: METHOD_MASK_ALL,
                block_encoded_traversal: true,
                block_backslash: true,
                block_overlong_utf8: true,
                block_null_and_control: true,
                block_semicolon_segments: true,
                block_double_slashes: true,
                max_segment_depth: DEFAULT_MAX_SEGMENT_DEPTH,
                emit_guard_header: true,
            },
            PathTraversalPreset::Disabled => Self {
                enabled: false,
                monitor_only: false,
                reject_status: PathTraversalRejectStatus::BadRequest400,
                enforced_methods: METHOD_MASK_ALL,
                block_encoded_traversal: false,
                block_backslash: false,
                block_overlong_utf8: false,
                block_null_and_control: false,
                block_semicolon_segments: false,
                block_double_slashes: false,
                max_segment_depth: DEFAULT_MAX_SEGMENT_DEPTH,
                emit_guard_header: false,
            },
        }
    }

    /// Enables or disables path traversal inspection for this policy.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to enable inspection; `false` to bypass transparently.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_enabled(mut self, enabled: bool) -> Self {
        self.set_enabled(enabled);
        self
    }

    /// Enables or disables non-blocking `monitor_only` audit mode.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to record `Monitored` telemetry without rejecting requests.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_monitor_only(mut self, monitor_only: bool) -> Self {
        self.set_monitor_only(monitor_only);
        self
    }

    /// Configures the HTTP error status emitted when blocking threats (`400` or `403`).
    ///
    /// # Arguments
    ///
    /// - `PathTraversalRejectStatus` - Desired rejection status.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_reject_status(mut self, status: PathTraversalRejectStatus) -> Self {
        self.set_reject_status(status);
        self
    }

    /// Configures the bitmask of HTTP methods enforced by this policy.
    ///
    /// # Arguments
    ///
    /// - `u16` - Bitmask of [`METHOD_BIT_*`](crate::METHOD_BIT_GET) flags.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_enforced_methods(mut self, mask: u16) -> Self {
        self.set_enforced_methods(mask);
        self
    }

    /// Controls blocking of single- and double-percent-encoded dot-segments (`%2e%2e`, `%252e%252e`).
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to block percent-encoded dot-segments.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_block_encoded_traversal(mut self, block: bool) -> Self {
        self.set_block_encoded_traversal(block);
        self
    }

    /// Controls blocking of raw and percent-encoded backslashes (`\`, `%5c`, `%255c`).
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to block backslash traversal.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_block_backslash(mut self, block: bool) -> Self {
        self.set_block_backslash(block);
        self
    }

    /// Controls blocking of overlong UTF-8 smuggling sequences (`%c0%af`, `%c0%ae`, `%e0%80%af`).
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to block overlong UTF-8 sequences.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_block_overlong_utf8(mut self, block: bool) -> Self {
        self.set_block_overlong_utf8(block);
        self
    }

    /// Controls blocking of raw and percent-encoded NUL bytes and ASCII control characters.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to block NUL and control characters.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_block_null_and_control(mut self, block: bool) -> Self {
        self.set_block_null_and_control(block);
        self
    }

    /// Controls blocking of semicolon matrix-parameter segments (`;`, `..;/`).
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to block semicolon path parameters.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_block_semicolon_segments(mut self, block: bool) -> Self {
        self.set_block_semicolon_segments(block);
        self
    }

    /// Controls blocking of consecutive slashes (`//`).
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to block double slashes.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_block_double_slashes(mut self, block: bool) -> Self {
        self.set_block_double_slashes(block);
        self
    }

    /// Sets the maximum permitted non-empty path segment depth (`1..=256`).
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum allowed segment depth.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_max_segment_depth(mut self, max_depth: usize) -> Self {
        self.set_max_segment_depth(max_depth);
        self
    }

    /// Enables or disables diagnostic `X-Path-Guard` response header emission.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to emit `X-Path-Guard`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_emit_guard_header(mut self, emit: bool) -> Self {
        self.set_emit_guard_header(emit);
        self
    }
}

/// Inherent constructors for [`PathTraversalPathRule`].
impl PathTraversalPathRule {
    /// Creates an exact-path override rule mapping `pattern` to `policy`.
    ///
    /// # Arguments
    ///
    /// - `P` - Exact path starting with `/`.
    /// - `PathTraversalGuardPolicy` - Override policy.
    ///
    /// # Returns
    ///
    /// - `Self` - Exact path rule.
    pub fn exact<P>(pattern: P, policy: PathTraversalGuardPolicy) -> Self
    where
        P: Into<String>,
    {
        Self {
            pattern: pattern.into(),
            match_kind: PathTraversalPathMatch::Exact,
            policy,
        }
    }

    /// Creates a segment-bounded prefix override rule mapping `prefix` to `policy`.
    ///
    /// # Arguments
    ///
    /// - `P` - Segment-bounded prefix starting with `/`.
    /// - `PathTraversalGuardPolicy` - Override policy.
    ///
    /// # Returns
    ///
    /// - `Self` - Prefix path rule.
    pub fn prefix<P>(prefix: P, policy: PathTraversalGuardPolicy) -> Self
    where
        P: Into<String>,
    {
        Self {
            pattern: prefix.into(),
            match_kind: PathTraversalPathMatch::Prefix,
            policy,
        }
    }
}

/// Implements [`Default`] for [`PathTraversalGuardConfig`].
impl Default for PathTraversalGuardConfig {
    /// Returns a default `StrictEdge` configuration with no path overrides and `skip_if_present = true`.
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self {
            default_policy: PathTraversalGuardPolicy::default(),
            rules: Vec::new(),
            skip_if_present: true,
        }
    }
}

/// Inherent constructors and fluent builders for [`PathTraversalGuardConfig`].
impl PathTraversalGuardConfig {
    /// Creates a configuration from a built-in [`PathTraversalPreset`].
    ///
    /// # Arguments
    ///
    /// - `PathTraversalPreset` - Desired default preset.
    ///
    /// # Returns
    ///
    /// - `Self` - New configuration with `preset` as default policy.
    pub fn from_preset(preset: PathTraversalPreset) -> Self {
        Self {
            default_policy: PathTraversalGuardPolicy::from_preset(preset),
            ..Self::default()
        }
    }

    /// Replaces the default fallback [`PathTraversalGuardPolicy`].
    ///
    /// # Arguments
    ///
    /// - `PathTraversalGuardPolicy` - Default policy applied when no path rule matches.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_default_policy(mut self, policy: PathTraversalGuardPolicy) -> Self {
        self.set_default_policy(policy);
        self
    }

    /// Appends an exact or prefix [`PathTraversalPathRule`] override.
    ///
    /// # Arguments
    ///
    /// - `PathTraversalPathRule` - Path-scoped override rule.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_rule(mut self, rule: PathTraversalPathRule) -> Self {
        self.get_mut_rules().push(rule);
        self
    }

    /// Appends an exact-path override rule.
    ///
    /// # Arguments
    ///
    /// - `P` - Exact path starting with `/`.
    /// - `PathTraversalGuardPolicy` - Override policy.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_exact_rule<P>(self, pattern: P, policy: PathTraversalGuardPolicy) -> Self
    where
        P: Into<String>,
    {
        self.with_rule(PathTraversalPathRule::exact(pattern, policy))
    }

    /// Appends a segment-bounded prefix override rule.
    ///
    /// # Arguments
    ///
    /// - `P` - Segment-bounded path prefix starting with `/`.
    /// - `PathTraversalGuardPolicy` - Override policy.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_prefix_rule<P>(self, prefix: P, policy: PathTraversalGuardPolicy) -> Self
    where
        P: Into<String>,
    {
        self.with_rule(PathTraversalPathRule::prefix(prefix, policy))
    }

    /// Controls whether an existing `X-Path-Guard` response header is preserved rather than overwritten.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to skip overwriting an already present `X-Path-Guard` header.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_skip_if_present(mut self, skip: bool) -> Self {
        self.set_skip_if_present(skip);
        self
    }
}

/// Internal evaluation and response helpers for [`PathTraversalGuardEngineInner`].
impl PathTraversalGuardEngineInner {
    /// Resolves the active `(policy_idx, matched_override)` for `raw_path` (exact > longest prefix > default).
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming HTTP request path.
    ///
    /// # Returns
    ///
    /// - `(usize, bool)` - `(policy_idx, matched_override)`.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn resolve_policy_index(&self, raw_path: &str) -> (usize, bool) {
        let Self {
            has_exact,
            has_prefixes,
            exact_small,
            exact_map,
            exact_len_mask,
            exact_first_mask,
            prefix_rules,
            prefix_first_mask,
            prefix_min_len,
            prefix_has_root,
            ..
        } = self;
        if !*has_exact && !*has_prefixes {
            return (0, false);
        }
        let norm: &str = normalize_lookup_path(raw_path);
        let nb: &[u8] = norm.as_bytes();
        if *has_exact
            && (*exact_len_mask & (1u64 << (nb.len().min(63) as u32))) != 0
            && (nb.len() < 2
                || (exact_first_mask[usize::from(nb[1]) >> 6]
                    & (1u64 << (usize::from(nb[1]) & 63)))
                    != 0)
        {
            if !exact_small.is_empty() {
                for (pattern, idx) in exact_small.iter() {
                    if pattern.as_ref() == norm {
                        return (*idx, true);
                    }
                }
            } else if let Some(&idx) = exact_map.get(norm) {
                return (idx, true);
            }
        }
        if *has_prefixes
            && (*prefix_has_root
                || (nb.len() >= *prefix_min_len
                    && (prefix_first_mask[usize::from(nb[1]) >> 6]
                        & (1u64 << (usize::from(nb[1]) & 63)))
                        != 0))
        {
            for rule in prefix_rules.iter() {
                if matches_segment_prefix(norm, rule.prefix.as_ref()) {
                    return (rule.policy_idx, true);
                }
            }
        }
        (0, false)
    }

    /// Evaluates `ctx` against the compiled OWASP path traversal guard rules.
    ///
    /// Returns `Ok(Status::Continue)` when allowed, monitored, or bypassed; `Ok(Status::Reject)` when
    /// an HTTP/2+ structured error response was populated; or `Err(Arc<[u8]>)` with frozen HTTP/1.1
    /// `400`/`403` wire bytes ready for zero-copy streaming.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Result<Status, Arc<[u8]>>` - Synchronous status or frozen HTTP/1.1 rejection wire frame.
    pub(crate) fn evaluate_internal(&self, ctx: &mut Context) -> Result<Status, Arc<[u8]>> {
        let Self {
            policies,
            telemetry,
            ..
        } = self;
        let stripe: &PathTraversalTelemetryStripe = &telemetry[current_stripe_idx()];
        stripe.requests_evaluated.fetch_add(1, Ordering::Relaxed);
        let (policy_idx, matched_override): (usize, bool) =
            self.resolve_policy_index(ctx.get_request().get_path().as_str());
        let policy: &CompiledPolicy = &policies[policy_idx];
        let method_bit: u16 = method_to_bit(ctx.get_request().get_method());
        if !policy.enabled || (policy.enforced_methods & method_bit) == 0 {
            stripe.bypassed.fetch_add(1, Ordering::Relaxed);
            set_context_attr_shared(ctx, ATTR_MAP_KEY_DECISION, &policy.bypass_slot_attr);
            return Ok(Status::Continue);
        }
        let (threat_opt, segment_depth): (Option<PathTraversalThreat>, usize) =
            evaluate_path(ctx.get_request().get_path().as_str(), policy);
        let Some(threat) = threat_opt else {
            stripe.allowed.fetch_add(1, Ordering::Relaxed);
            if segment_depth < policy.allow_depth_slots.len() {
                set_context_attr_shared(
                    ctx,
                    ATTR_MAP_KEY_DECISION,
                    &policy.allow_depth_slots[segment_depth],
                );
            } else {
                set_context_attr_reusing_slot(
                    ctx,
                    ATTR_MAP_KEY_DECISION,
                    Arc::new(PathTraversalContextSlot {
                        policy_idx,
                        decision: PathTraversalDecision {
                            outcome: PathTraversalOutcome::Allowed,
                            threat: None,
                            segment_depth,
                            reject_status: None,
                            matched_override,
                        },
                    }),
                );
            }
            return Ok(Status::Continue);
        };
        record_threat_metric(stripe, threat);
        if policy.monitor_only {
            stripe.monitored.fetch_add(1, Ordering::Relaxed);
            let decision: PathTraversalDecision = PathTraversalDecision {
                outcome: PathTraversalOutcome::Monitored,
                threat: Some(threat),
                segment_depth,
                reject_status: None,
                matched_override,
            };
            set_context_attr_reusing_slot(
                ctx,
                ATTR_MAP_KEY_DECISION,
                Arc::new(PathTraversalContextSlot {
                    policy_idx,
                    decision,
                }),
            );
            return Ok(Status::Continue);
        }
        stripe.blocked_total.fetch_add(1, Ordering::Relaxed);
        let status_u16: u16 = policy.reject_status.as_u16();
        let decision: PathTraversalDecision = PathTraversalDecision {
            outcome: PathTraversalOutcome::Blocked,
            threat: Some(threat),
            segment_depth,
            reject_status: Some(status_u16),
            matched_override,
        };
        set_context_attr_reusing_slot(
            ctx,
            ATTR_MAP_KEY_DECISION,
            Arc::new(PathTraversalContextSlot {
                policy_idx,
                decision,
            }),
        );
        if policy.emit_guard_header {
            stripe.guard_header_injected.fetch_add(1, Ordering::Relaxed);
        }
        let is_head: bool = ctx.get_request().get_method().is_head();
        let is_http1: bool = matches!(
            ctx.get_request().get_version(),
            HttpVersion::Http1_1 | HttpVersion::Http1_0
        );
        if is_http1 {
            return Err(if is_head {
                Arc::clone(&policy.wire_reject_head)
            } else {
                Arc::clone(&policy.wire_reject_full)
            });
        }
        let body: &[u8] = match policy.reject_status {
            PathTraversalRejectStatus::BadRequest400 => REJECT_400_BODY,
            PathTraversalRejectStatus::Forbidden403 => REJECT_403_BODY,
        };
        let response: &mut Response = ctx.get_mut_response();
        response.set_status_code(policy.reject_status.to_http_status().code());
        response.set_header(CONTENT_TYPE, REJECT_CONTENT_TYPE);
        if policy.emit_guard_header {
            response.set_header(HEADER_X_PATH_GUARD, VALUE_PATH_GUARD_BLOCK);
        }
        if !is_head {
            response.set_body(body);
        }
        Ok(Status::Reject)
    }

    /// Injects the optional diagnostic `X-Path-Guard` header onto passthrough responses in `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request/response context.
    ///
    /// # Returns
    ///
    /// - `usize` - `1` when `X-Path-Guard` was written, or `0` when disabled/skipped.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn apply_response_internal(&self, ctx: &mut Context) -> usize {
        let Self {
            policies,
            any_emit_guard_header,
            skip_if_present,
            telemetry,
            ..
        } = self;
        if !*any_emit_guard_header {
            return 0;
        }
        let Some(slot) = find_attr_ref(ctx.get_attributes(), ATTR_MAP_KEY_DECISION)
            .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<PathTraversalContextSlot>())
            .copied()
        else {
            return 0;
        };
        let policy: &CompiledPolicy = &policies[slot.policy_idx];
        if !policy.emit_guard_header {
            return 0;
        }
        let headers: &mut ResponseHeaders = ctx.get_mut_response().get_mut_headers();
        let value: &str = slot.decision.get_outcome().as_header_value();
        if write_response_header(headers, HEADER_X_PATH_GUARD, value, *skip_if_present) {
            let stripe: &PathTraversalTelemetryStripe = &telemetry[current_stripe_idx()];
            stripe.guard_header_injected.fetch_add(1, Ordering::Relaxed);
            return 1;
        }
        0
    }
}

/// Inherent compilation, inspection, middleware evaluation, and telemetry APIs for [`PathTraversalGuardEngine`].
impl PathTraversalGuardEngine {
    /// Compiles and validates `config` into an immutable zero-allocation-hot-path [`PathTraversalGuardEngine`].
    ///
    /// # Arguments
    ///
    /// - `PathTraversalGuardConfig` - Declarative OWASP path traversal guard configuration.
    ///
    /// # Returns
    ///
    /// - `PathTraversalGuardResult<Self>` - Compiled engine handle or validation error.
    pub fn compile(config: PathTraversalGuardConfig) -> PathTraversalGuardResult<Self> {
        let mut policies: Vec<CompiledPolicy> = Vec::with_capacity(config.get_rules().len() + 1);
        policies.push(compile_policy(config.get_default_policy(), 0, false)?);
        let mut exact_map: HashMapXxHash3_64<Box<str>, usize> =
            HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
        let mut prefix_rules: Vec<CompiledPrefixRule> = Vec::new();
        for rule in config.get_rules() {
            let norm: Box<str> = normalize_rule_path(rule.get_pattern().as_str())?;
            let policy_idx: usize = policies.len();
            match rule.get_match_kind() {
                PathTraversalPathMatch::Exact => {
                    if exact_map.contains_key(norm.as_ref()) {
                        return Err(PathTraversalGuardError::DuplicateRule(norm.into_string()));
                    }
                    policies.push(compile_policy(rule.get_policy(), policy_idx, true)?);
                    let _: Option<usize> = exact_map.insert(norm, policy_idx);
                }
                PathTraversalPathMatch::Prefix => {
                    if prefix_rules
                        .iter()
                        .any(|existing: &CompiledPrefixRule| existing.prefix == norm)
                    {
                        return Err(PathTraversalGuardError::DuplicateRule(norm.into_string()));
                    }
                    policies.push(compile_policy(rule.get_policy(), policy_idx, true)?);
                    prefix_rules.push(CompiledPrefixRule {
                        prefix: norm,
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
        let mut exact_len_mask: u64 = 0;
        let mut exact_first_mask: [u64; 4] = [0u64; 4];
        for key in exact_map.keys() {
            let kb: &[u8] = key.as_bytes();
            exact_len_mask |= 1u64 << (kb.len().min(63) as u32);
            if kb.len() >= 2 {
                let b: usize = usize::from(kb[1]);
                exact_first_mask[b >> 6] |= 1u64 << (b & 63);
            }
        }
        let exact_small: Box<[(Box<str>, usize)]> = if exact_map.len() <= EXACT_SMALL_THRESHOLD {
            exact_map
                .drain()
                .collect::<Vec<(Box<str>, usize)>>()
                .into_boxed_slice()
        } else {
            Box::new([])
        };
        let mut prefix_first_mask: [u64; 4] = [0u64; 4];
        let mut prefix_min_len: usize = usize::MAX;
        let mut prefix_has_root: bool = false;
        for rule in &prefix_rules {
            let pb: &[u8] = rule.prefix.as_bytes();
            if pb.len() <= 1 {
                prefix_has_root = true;
            } else {
                let b: usize = usize::from(pb[1]);
                prefix_first_mask[b >> 6] |= 1u64 << (b & 63);
                if pb.len() < prefix_min_len {
                    prefix_min_len = pb.len();
                }
            }
        }
        let any_emit_guard_header: bool = policies
            .iter()
            .any(|p: &CompiledPolicy| p.emit_guard_header);
        let telemetry: Box<[PathTraversalTelemetryStripe; TELEMETRY_STRIPES]> =
            Box::new(from_fn(|_: usize| PathTraversalTelemetryStripe::default()));
        Ok(Self {
            inner: Arc::new(PathTraversalGuardEngineInner {
                policies: policies.into_boxed_slice(),
                exact_small,
                exact_map,
                exact_len_mask,
                exact_first_mask,
                prefix_rules: prefix_rules.into_boxed_slice(),
                prefix_first_mask,
                prefix_min_len,
                prefix_has_root,
                has_exact,
                has_prefixes,
                any_emit_guard_header,
                skip_if_present: config.get_skip_if_present(),
                telemetry,
            }),
        })
    }

    /// Inspects a raw `path` and `method` directly without mutating a [`Context`] or telemetry counters.
    ///
    /// # Arguments
    ///
    /// - `&Method` - Incoming HTTP request method.
    /// - `&str` - Raw incoming HTTP request path.
    ///
    /// # Returns
    ///
    /// - `PathTraversalDecision` - Pure evaluation decision describing outcome, threat, and segment depth.
    pub fn inspect_path(&self, method: &Method, path: &str) -> PathTraversalDecision {
        let Self { inner } = self;
        let (policy_idx, matched_override): (usize, bool) = inner.resolve_policy_index(path);
        let policy: &CompiledPolicy = &inner.policies[policy_idx];
        let method_bit: u16 = method_to_bit(method);
        if !policy.enabled || (policy.enforced_methods & method_bit) == 0 {
            return PathTraversalDecision {
                outcome: PathTraversalOutcome::Bypassed,
                threat: None,
                segment_depth: 0,
                reject_status: None,
                matched_override,
            };
        }
        let (threat_opt, segment_depth): (Option<PathTraversalThreat>, usize) =
            evaluate_path(path, policy);
        match threat_opt {
            None => PathTraversalDecision {
                outcome: PathTraversalOutcome::Allowed,
                threat: None,
                segment_depth,
                reject_status: None,
                matched_override,
            },
            Some(threat) if policy.monitor_only => PathTraversalDecision {
                outcome: PathTraversalOutcome::Monitored,
                threat: Some(threat),
                segment_depth,
                reject_status: None,
                matched_override,
            },
            Some(threat) => PathTraversalDecision {
                outcome: PathTraversalOutcome::Blocked,
                threat: Some(threat),
                segment_depth,
                reject_status: Some(policy.reject_status.as_u16()),
                matched_override,
            },
        }
    }

    /// Evaluates incoming request path traversal protection on `ctx`.
    ///
    /// Returns `Ok(Status::Continue)` when allowed/monitored/bypassed, `Ok(Status::Reject)` for HTTP/2+
    /// structured rejections, or `Err(Vec<u8>)` containing the frozen HTTP/1.1 `400`/`403` wire frame.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Result<Status, Vec<u8>>` - Pipeline status or serialized HTTP/1.1 wire bytes.
    pub fn evaluate_request(&self, ctx: &mut Context) -> Result<Status, Vec<u8>> {
        let Self { inner } = self;
        inner
            .evaluate_internal(ctx)
            .map_err(|wire: Arc<[u8]>| wire.to_vec())
    }

    /// Evaluates `ctx` and flushes any HTTP/1.1 or HTTP/2+ rejection directly onto `stream`.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client transport stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Continue` to proceed or `Status::Reject` after sending rejection.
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

    /// Injects the configured `X-Path-Guard` diagnostic header onto passthrough responses in `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request/response context.
    ///
    /// # Returns
    ///
    /// - `usize` - Number of diagnostic headers written (`0` or `1`).
    #[inline]
    pub fn apply_response_headers(&self, ctx: &mut Context) -> usize {
        let Self { inner } = self;
        inner.apply_response_internal(ctx)
    }

    /// Aggregates all 32 cache-line-aligned atomic telemetry stripes into a [`PathTraversalMetricsSnapshot`].
    ///
    /// # Returns
    ///
    /// - `PathTraversalMetricsSnapshot` - Aggregated point-in-time telemetry snapshot.
    pub fn metrics(&self) -> PathTraversalMetricsSnapshot {
        let Self { inner } = self;
        let mut snap: PathTraversalMetricsSnapshot = PathTraversalMetricsSnapshot::default();
        for stripe in inner.telemetry.iter() {
            snap.requests_evaluated += stripe.requests_evaluated.load(Ordering::Relaxed);
            snap.allowed += stripe.allowed.load(Ordering::Relaxed);
            snap.monitored += stripe.monitored.load(Ordering::Relaxed);
            snap.blocked_total += stripe.blocked_total.load(Ordering::Relaxed);
            snap.bypassed += stripe.bypassed.load(Ordering::Relaxed);
            snap.threat_dot_dot += stripe.threat_dot_dot.load(Ordering::Relaxed);
            snap.threat_encoded_dot_dot += stripe.threat_encoded_dot_dot.load(Ordering::Relaxed);
            snap.threat_backslash += stripe.threat_backslash.load(Ordering::Relaxed);
            snap.threat_overlong_utf8 += stripe.threat_overlong_utf8.load(Ordering::Relaxed);
            snap.threat_null_or_control += stripe.threat_null_or_control.load(Ordering::Relaxed);
            snap.threat_semicolon += stripe.threat_semicolon.load(Ordering::Relaxed);
            snap.threat_double_slash += stripe.threat_double_slash.load(Ordering::Relaxed);
            snap.threat_excessive_depth += stripe.threat_excessive_depth.load(Ordering::Relaxed);
            snap.guard_header_injected += stripe.guard_header_injected.load(Ordering::Relaxed);
        }
        snap
    }

    /// Resets all 32 atomic telemetry stripes back to zero.
    pub fn reset_metrics(&self) {
        let Self { inner } = self;
        for stripe in inner.telemetry.iter() {
            stripe.requests_evaluated.store(0, Ordering::Relaxed);
            stripe.allowed.store(0, Ordering::Relaxed);
            stripe.monitored.store(0, Ordering::Relaxed);
            stripe.blocked_total.store(0, Ordering::Relaxed);
            stripe.bypassed.store(0, Ordering::Relaxed);
            stripe.threat_dot_dot.store(0, Ordering::Relaxed);
            stripe.threat_encoded_dot_dot.store(0, Ordering::Relaxed);
            stripe.threat_backslash.store(0, Ordering::Relaxed);
            stripe.threat_overlong_utf8.store(0, Ordering::Relaxed);
            stripe.threat_null_or_control.store(0, Ordering::Relaxed);
            stripe.threat_semicolon.store(0, Ordering::Relaxed);
            stripe.threat_double_slash.store(0, Ordering::Relaxed);
            stripe.threat_excessive_depth.store(0, Ordering::Relaxed);
            stripe.guard_header_injected.store(0, Ordering::Relaxed);
        }
    }
}

/// Inherent global lifecycle, context inspection, and telemetry APIs for [`PathTraversalGuardPlugin`].
impl PathTraversalGuardPlugin {
    /// Compiles and installs the global [`PathTraversalGuardEngine`] once before starting the server.
    ///
    /// # Arguments
    ///
    /// - `PathTraversalGuardConfig` - Configuration to compile and install.
    ///
    /// # Returns
    ///
    /// - `PathTraversalGuardResult<PathTraversalGuardEngine>` - Cloned engine handle or error.
    pub fn init(
        config: PathTraversalGuardConfig,
    ) -> PathTraversalGuardResult<PathTraversalGuardEngine> {
        let engine: PathTraversalGuardEngine = PathTraversalGuardEngine::compile(config)?;
        GLOBAL_PATH_TRAVERSAL_GUARD_ENGINE
            .set(engine.clone())
            .map_err(|_: PathTraversalGuardEngine| PathTraversalGuardError::AlreadyInitialized)?;
        Ok(engine)
    }

    /// Reports whether [`PathTraversalGuardPlugin::init`] has installed a global engine.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` after a successful [`Self::init`] call.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub fn is_initialized() -> bool {
        GLOBAL_PATH_TRAVERSAL_GUARD_ENGINE.get().is_some()
    }

    /// Returns a cloned handle to the global [`PathTraversalGuardEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<PathTraversalGuardEngine>` - Installed engine handle, or `None`.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub fn engine() -> Option<PathTraversalGuardEngine> {
        GLOBAL_PATH_TRAVERSAL_GUARD_ENGINE.get().cloned()
    }

    /// Reads the [`PathTraversalDecision`] recorded on `ctx` by [`PathTraversalGuardRequestHook`], if any.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<PathTraversalDecision>` - Recorded decision metadata, if present.
    #[inline]
    pub fn get_decision(ctx: &Context) -> Option<PathTraversalDecision> {
        find_attr_ref(ctx.get_attributes(), ATTR_MAP_KEY_DECISION)
            .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<PathTraversalContextSlot>())
            .map(|slot: &PathTraversalContextSlot| slot.decision)
    }

    /// Aggregates global telemetry metrics, or returns zeroed defaults when uninitialized.
    ///
    /// # Returns
    ///
    /// - `PathTraversalMetricsSnapshot` - Aggregated global metrics.
    pub fn metrics() -> PathTraversalMetricsSnapshot {
        GLOBAL_PATH_TRAVERSAL_GUARD_ENGINE.get().map_or_else(
            PathTraversalMetricsSnapshot::default,
            PathTraversalGuardEngine::metrics,
        )
    }

    /// Resets global telemetry counters when initialized.
    pub fn reset_metrics() {
        if let Some(engine) = GLOBAL_PATH_TRAVERSAL_GUARD_ENGINE.get() {
            engine.reset_metrics();
        }
    }
}

/// Implements [`ServerHook`] for [`PathTraversalGuardRequestHook`] (`#[request_middleware(-141)]`).
impl ServerHook for PathTraversalGuardRequestHook {
    /// Zero-future synchronous fast path for uninitialized, clean, monitored, bypassed, and HTTP/2+ requests.
    ///
    /// Only defers to [`Self::handle`] when a frozen HTTP/1.1 `400`/`403` wire frame must be flushed
    /// asynchronously onto `stream`.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client transport stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Synchronous continuation/rejection, or `None` to flush asynchronously.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    fn try_handle_sync(_stream: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = GLOBAL_PATH_TRAVERSAL_GUARD_ENGINE.get() else {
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

    /// Constructs the request hook, consuming any staged HTTP/1.1 rejection wire frame from `ctx`.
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

    /// Flushes a staged HTTP/1.1 rejection wire frame or evaluates directly on async fallback.
    ///
    /// # Arguments
    ///
    /// - `Self` - Constructed request hook.
    /// - `&mut Stream` - Active client transport stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Reject` after blocking, or `Status::Continue`.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Self { pending_wire } = self;
        if let Some(wire) = pending_wire {
            let _: Result<(), ResponseError> = stream.try_send(wire.as_ref()).await;
            let _: Result<(), ResponseError> = stream.try_flush().await;
            return Status::Reject;
        }
        let Some(engine) = GLOBAL_PATH_TRAVERSAL_GUARD_ENGINE.get() else {
            return Status::Continue;
        };
        engine.handle_request(stream, ctx).await
    }
}

/// Implements [`ServerHook`] for [`PathTraversalGuardResponseHook`] (`#[response_middleware(-25)]`).
impl ServerHook for PathTraversalGuardResponseHook {
    /// Zero-future synchronous fast path injecting the optional `X-Path-Guard` diagnostic header.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client transport stream.
    /// - `&mut Context` - Active Hyperlane request/response context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    fn try_handle_sync(_stream: &mut Stream, ctx: &mut Context) -> Option<Status> {
        if let Some(engine) = GLOBAL_PATH_TRAVERSAL_GUARD_ENGINE.get() {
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

    /// Fallback async entry point injecting the diagnostic `X-Path-Guard` response header.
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
        if let Some(engine) = GLOBAL_PATH_TRAVERSAL_GUARD_ENGINE.get() {
            let _: usize = engine.apply_response_headers(ctx);
        }
        Status::Continue
    }
}
