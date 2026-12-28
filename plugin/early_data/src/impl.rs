use super::*;

/// Implements [`Display`] for [`EarlyDataError`].
impl Display for EarlyDataError {
    /// Formats a human-readable error description for `self`.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting result.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPath(raw) => write!(f, "{ERR_INVALID_PATH_PREFIX}{raw}"),
            Self::InvalidRejectedMessage => f.write_str(ERR_INVALID_REJECTED_MESSAGE),
            Self::AlreadyInitialized => f.write_str(ERR_ALREADY_INITIALIZED),
        }
    }
}

/// Implements [`Error`] for [`EarlyDataError`].
impl Error for EarlyDataError {}

/// Convenience constructors and classifiers for [`EarlyDataDecision`].
impl EarlyDataDecision {
    /// Reports whether the incoming request carried a valid `Early-Data: 1` header.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` for requests arriving over 0-RTT early data (`AllowedSafe`, `AllowedByRule`, `RejectedTooEarly`, `MonitoredUnsafe`).
    #[inline(always)]
    pub fn is_early_data(self) -> bool {
        matches!(
            self,
            Self::AllowedSafe
                | Self::AllowedByRule
                | Self::RejectedTooEarly
                | Self::MonitoredUnsafe
        )
    }

    /// Reports whether this decision rejected the request with `425 Too Early`.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` for `RejectedTooEarly` and `RejectedMalformed`.
    #[inline(always)]
    pub fn is_rejected(self) -> bool {
        matches!(self, Self::RejectedTooEarly | Self::RejectedMalformed)
    }
}

/// Convenience constructors for [`EarlyDataPathRule`].
impl EarlyDataPathRule {
    /// Creates an exact-match rule explicitly allowing `Early-Data: 1` on `path`.
    ///
    /// # Arguments
    ///
    /// - `P` - Exact request path starting with `'/'`.
    ///
    /// # Returns
    ///
    /// - `Self` - Exact allow rule.
    pub fn exact_allow<P>(path: P) -> Self
    where
        P: Into<String>,
    {
        Self {
            path: path.into(),
            match_kind: EarlyDataPathMatch::Exact,
            action: EarlyDataPathAction::Allow,
        }
    }

    /// Creates an exact-match rule rejecting `Early-Data: 1` on `path` even for safe methods.
    ///
    /// # Arguments
    ///
    /// - `P` - Exact request path starting with `'/'`.
    ///
    /// # Returns
    ///
    /// - `Self` - Exact reject rule.
    pub fn exact_reject<P>(path: P) -> Self
    where
        P: Into<String>,
    {
        Self {
            path: path.into(),
            match_kind: EarlyDataPathMatch::Exact,
            action: EarlyDataPathAction::Reject,
        }
    }

    /// Creates an exact-match rule completely bypassing early-data enforcement and `Vary` injection on `path`.
    ///
    /// # Arguments
    ///
    /// - `P` - Exact request path starting with `'/'`.
    ///
    /// # Returns
    ///
    /// - `Self` - Exact bypass rule.
    pub fn exact_bypass<P>(path: P) -> Self
    where
        P: Into<String>,
    {
        Self {
            path: path.into(),
            match_kind: EarlyDataPathMatch::Exact,
            action: EarlyDataPathAction::Bypass,
        }
    }

    /// Creates a segment-bounded prefix rule explicitly allowing `Early-Data: 1` under `prefix`.
    ///
    /// # Arguments
    ///
    /// - `P` - Segment-bounded path prefix starting with `'/'`.
    ///
    /// # Returns
    ///
    /// - `Self` - Prefix allow rule.
    pub fn prefix_allow<P>(prefix: P) -> Self
    where
        P: Into<String>,
    {
        Self {
            path: prefix.into(),
            match_kind: EarlyDataPathMatch::Prefix,
            action: EarlyDataPathAction::Allow,
        }
    }

    /// Creates a segment-bounded prefix rule rejecting `Early-Data: 1` under `prefix` even for safe methods.
    ///
    /// # Arguments
    ///
    /// - `P` - Segment-bounded path prefix starting with `'/'`.
    ///
    /// # Returns
    ///
    /// - `Self` - Prefix reject rule.
    pub fn prefix_reject<P>(prefix: P) -> Self
    where
        P: Into<String>,
    {
        Self {
            path: prefix.into(),
            match_kind: EarlyDataPathMatch::Prefix,
            action: EarlyDataPathAction::Reject,
        }
    }

    /// Creates a segment-bounded prefix rule bypassing early-data enforcement and `Vary` injection under `prefix`.
    ///
    /// # Arguments
    ///
    /// - `P` - Segment-bounded path prefix starting with `'/'`.
    ///
    /// # Returns
    ///
    /// - `Self` - Prefix bypass rule.
    pub fn prefix_bypass<P>(prefix: P) -> Self
    where
        P: Into<String>,
    {
        Self {
            path: prefix.into(),
            match_kind: EarlyDataPathMatch::Prefix,
            action: EarlyDataPathAction::Bypass,
        }
    }
}

/// Implements [`Default`] for [`EarlyDataConfig`].
impl Default for EarlyDataConfig {
    /// Builds a production RFC 8470 configuration (`AllowSafe` mode, safe methods `GET`/`HEAD`/`OPTIONS`/`TRACE`, JSON `425 Too Early`, `Retry-After: 1`, `Vary: Early-Data`).
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self {
            mode: EarlyDataMode::AllowSafe,
            safe_methods: vec![Method::Get, Method::Head, Method::Options, Method::Trace],
            path_rules: Vec::new(),
            reject_safe_with_query: false,
            reject_malformed_header: true,
            vary_policy: EarlyDataVaryPolicy::Always,
            emit_status_header: false,
            response_format: EarlyDataResponseFormat::Json,
            retry_after_secs: Some(DEFAULT_RETRY_AFTER_SECS),
            rejected_message: DEFAULT_REJECTED_MESSAGE.to_owned(),
        }
    }
}

/// Fluent builder helpers for [`EarlyDataConfig`].
impl EarlyDataConfig {
    /// Sets the operating [`EarlyDataMode`].
    ///
    /// # Arguments
    ///
    /// - `EarlyDataMode` - `Strict`, `AllowSafe`, or `Monitor`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_mode(mut self, mode: EarlyDataMode) -> Self {
        self.set_mode(mode);
        self
    }

    /// Replaces the safe HTTP methods allowlist used in `AllowSafe` mode.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterable of safe HTTP [`Method`] values.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_safe_methods<I>(mut self, methods: I) -> Self
    where
        I: IntoIterator<Item = Method>,
    {
        self.set_safe_methods(methods.into_iter().collect());
        self
    }

    /// Appends one [`EarlyDataPathRule`] override.
    ///
    /// # Arguments
    ///
    /// - `EarlyDataPathRule` - Path-scoped override rule.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_path_rule(mut self, rule: EarlyDataPathRule) -> Self {
        self.get_mut_path_rules().push(rule);
        self
    }

    /// Replaces all configured [`EarlyDataPathRule`] overrides.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterable of path override rules.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_path_rules<I>(mut self, rules: I) -> Self
    where
        I: IntoIterator<Item = EarlyDataPathRule>,
    {
        self.set_path_rules(rules.into_iter().collect());
        self
    }

    /// Enables or disables rejecting safe-method early-data requests carrying query strings.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to treat safe methods with query parameters as unsafe.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_reject_safe_with_query(mut self, reject: bool) -> Self {
        self.set_reject_safe_with_query(reject);
        self
    }

    /// Enables or disables rejecting malformed `Early-Data` headers with `425 Too Early`.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to reject malformed values in enforcing modes.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_reject_malformed_header(mut self, reject: bool) -> Self {
        self.set_reject_malformed_header(reject);
        self
    }

    /// Sets the `Vary: Early-Data` injection policy.
    ///
    /// # Arguments
    ///
    /// - `EarlyDataVaryPolicy` - `Always`, `WhenEarlyDataPresent`, or `Disabled`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_vary_policy(mut self, policy: EarlyDataVaryPolicy) -> Self {
        self.set_vary_policy(policy);
        self
    }

    /// Enables or disables emitting the diagnostic `Early-Data-Status` response header.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to emit `Early-Data-Status`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_emit_status_header(mut self, emit: bool) -> Self {
        self.set_emit_status_header(emit);
        self
    }

    /// Sets the response payload format (`Json` or `PlainText`) for `425 Too Early` rejections.
    ///
    /// # Arguments
    ///
    /// - `EarlyDataResponseFormat` - Rejection wire format.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_response_format(mut self, format: EarlyDataResponseFormat) -> Self {
        self.set_response_format(format);
        self
    }

    /// Sets or clears the optional `Retry-After` header delay (in seconds) on `425 Too Early` responses.
    ///
    /// # Arguments
    ///
    /// - `Option<u64>` - Delay in seconds, or `None` to omit `Retry-After`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_retry_after_secs(mut self, secs: Option<u64>) -> Self {
        self.set_retry_after_secs(secs);
        self
    }

    /// Sets the custom human-readable rejection message embedded in `425 Too Early` responses.
    ///
    /// # Arguments
    ///
    /// - `S` - Printable ASCII rejection message.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_rejected_message<S>(mut self, message: S) -> Self
    where
        S: Into<String>,
    {
        self.set_rejected_message(message.into());
        self
    }
}

/// Internal path-rule matcher implementation.
impl CompiledPathRules {
    /// Compiles and validates raw [`EarlyDataPathRule`] entries into exact and longest-prefix tables.
    ///
    /// # Arguments
    ///
    /// - `&[EarlyDataPathRule]` - Raw user-supplied path rules.
    ///
    /// # Returns
    ///
    /// - `Result<Self, EarlyDataError>` - Compiled path matcher or validation error.
    pub(crate) fn compile(rules: &[EarlyDataPathRule]) -> Result<Self, EarlyDataError> {
        let mut exact_entries: Vec<(String, EarlyDataPathAction)> = Vec::new();
        let mut prefix_entries: Vec<CompiledPrefixRule> = Vec::new();
        let mut has_bypass_rules: bool = false;
        let mut has_root_exact: bool = false;
        let mut exact_min_len: usize = usize::MAX;
        let mut exact_byte_mask: [u64; 4] = [0u64; 4];
        let mut exact_len_mask: u64 = 0;
        let mut has_root_prefix: bool = false;
        let mut prefix_min_len: usize = usize::MAX;
        let mut prefix_byte_mask: [u64; 4] = [0u64; 4];
        for rule in rules {
            let action: EarlyDataPathAction = rule.get_action();
            if action == EarlyDataPathAction::Bypass {
                has_bypass_rules = true;
            }
            match rule.get_match_kind() {
                EarlyDataPathMatch::Exact => {
                    let normalized: String = validate_path(rule.get_path(), false)?;
                    let bytes: &[u8] = normalized.as_bytes();
                    if bytes.len() == 1 {
                        has_root_exact = true;
                    } else {
                        if bytes.len() < exact_min_len {
                            exact_min_len = bytes.len();
                        }
                        exact_len_mask |= len_mask_bit(bytes.len());
                    }
                    exact_entries.push((normalized, action));
                }
                EarlyDataPathMatch::Prefix => {
                    let normalized: String = validate_path(rule.get_path(), true)?;
                    let bytes: &[u8] = normalized.as_bytes();
                    if bytes.len() == 1 {
                        has_root_prefix = true;
                    } else if bytes.len() < prefix_min_len {
                        prefix_min_len = bytes.len();
                    }
                    prefix_entries.push(CompiledPrefixRule {
                        prefix: normalized,
                        action,
                    });
                }
            }
        }
        for (normalized, _) in &exact_entries {
            let bytes: &[u8] = normalized.as_bytes();
            if bytes.len() > 1 {
                bitset_set(&mut exact_byte_mask, path_mix_byte(bytes, exact_min_len));
            }
        }
        for rule in &prefix_entries {
            let bytes: &[u8] = rule.prefix.as_bytes();
            if bytes.len() > 1 {
                bitset_set(&mut prefix_byte_mask, path_mix_byte(bytes, prefix_min_len));
            }
        }
        prefix_entries.sort_by(|a: &CompiledPrefixRule, b: &CompiledPrefixRule| {
            b.prefix.len().cmp(&a.prefix.len())
        });
        let mut exact_small: Box<[(String, EarlyDataPathAction)]> = Box::new([]);
        let mut exact_map: Option<HashMapXxHash3_64<String, EarlyDataPathAction>> = None;
        if exact_entries.len() > EXACT_RULE_HASH_THRESHOLD {
            let mut map: HashMapXxHash3_64<String, EarlyDataPathAction> =
                HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
            for (path, action) in exact_entries {
                let _: Option<EarlyDataPathAction> = map.insert(path, action);
            }
            exact_map = Some(map);
        } else {
            exact_small = exact_entries.into_boxed_slice();
        }
        let prefixes: Box<[CompiledPrefixRule]> = prefix_entries.into_boxed_slice();
        let has_rules: bool =
            !exact_small.is_empty() || exact_map.is_some() || !prefixes.is_empty();
        Ok(Self {
            has_rules,
            has_bypass_rules,
            has_root_exact,
            exact_min_len,
            exact_byte_mask,
            exact_len_mask,
            exact_small,
            exact_map,
            has_root_prefix,
            prefix_min_len,
            prefix_byte_mask,
            prefixes,
        })
    }

    /// Resolves the highest-precedence [`EarlyDataPathAction`] matching `path`, if any.
    ///
    /// Exact rules take precedence over segment-bounded longest-prefix rules.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `Option<EarlyDataPathAction>` - Matching override action, or `None`.
    #[inline]
    pub(crate) fn match_path(&self, path: &str) -> Option<EarlyDataPathAction> {
        let Self {
            has_rules,
            has_root_exact,
            exact_min_len,
            exact_byte_mask,
            exact_len_mask,
            exact_small,
            exact_map,
            has_root_prefix,
            prefix_min_len,
            prefix_byte_mask,
            prefixes,
            ..
        } = self;
        if !*has_rules {
            return None;
        }
        let bytes: &[u8] = path.as_bytes();
        let len: usize = bytes.len();
        let exact_possible: bool = if len <= 1 {
            *has_root_exact
        } else {
            (*exact_len_mask & len_mask_bit(len)) != 0
                && bitset_contains(exact_byte_mask, path_mix_byte(bytes, *exact_min_len))
        };
        if exact_possible {
            if let Some(map) = exact_map {
                if let Some(&action) = map.get(path) {
                    return Some(action);
                }
            } else {
                for (exact_path, action) in exact_small.iter() {
                    if exact_path.as_str() == path {
                        return Some(*action);
                    }
                }
            }
        }
        let prefix_possible: bool = *has_root_prefix
            || (len >= *prefix_min_len
                && bitset_contains(prefix_byte_mask, path_mix_byte(bytes, *prefix_min_len)));
        if prefix_possible {
            for rule in prefixes.iter() {
                if path_matches_prefix(path, rule.prefix.as_str()) {
                    return Some(rule.action);
                }
            }
        }
        None
    }
}

/// Core compiled RFC 8470 engine operations.
impl EarlyDataEngine {
    /// Compiles and validates `config` into an immutable, zero-allocation [`EarlyDataEngine`].
    ///
    /// # Arguments
    ///
    /// - `EarlyDataConfig` - RFC 8470 early-data protection configuration.
    ///
    /// # Returns
    ///
    /// - `Result<Self, EarlyDataError>` - Compiled engine or validation error.
    pub fn try_new(config: EarlyDataConfig) -> Result<Self, EarlyDataError> {
        let trimmed_msg: &str = config.get_rejected_message().trim();
        if trimmed_msg.is_empty() || !is_printable_ascii_simd(trimmed_msg.as_bytes()) {
            return Err(EarlyDataError::InvalidRejectedMessage);
        }
        let path_rules: CompiledPathRules = CompiledPathRules::compile(config.get_path_rules())?;
        let mut safe_methods_mask: u16 = 0;
        for method in config.get_safe_methods() {
            safe_methods_mask |= method_to_bit(method);
        }
        let content_type: &'static str = match config.get_response_format() {
            EarlyDataResponseFormat::Json => CONTENT_TYPE_JSON,
            EarlyDataResponseFormat::PlainText => CONTENT_TYPE_PLAIN,
        };
        let retry_after_str: Option<String> = config
            .get_retry_after_secs()
            .map(|secs: u64| secs.to_string());
        let rejected_body: Box<[u8]> = build_425_body(config.get_response_format(), trimmed_msg);
        let include_vary: bool = config.get_vary_policy() != EarlyDataVaryPolicy::Disabled;
        let emit_status_header: bool = config.get_emit_status_header();
        let wire_425: Box<[u8]> = build_425_wire(
            content_type,
            retry_after_str.as_deref(),
            include_vary,
            emit_status_header,
            &rejected_body,
        );
        let wire_425_head: Box<[u8]> = build_425_wire(
            content_type,
            retry_after_str.as_deref(),
            include_vary,
            emit_status_header,
            &[],
        );
        let vary_policy: EarlyDataVaryPolicy = config.get_vary_policy();
        let response_fast_mode: u8 =
            if vary_policy == EarlyDataVaryPolicy::Disabled && !emit_status_header {
                0
            } else if vary_policy == EarlyDataVaryPolicy::Always
                && !emit_status_header
                && !path_rules.has_bypass_rules
            {
                1
            } else {
                2
            };
        let telemetry: Box<[EarlyDataTelemetryStripe; TELEMETRY_STRIPE_COUNT]> =
            Box::new(from_fn(|_: usize| EarlyDataTelemetryStripe::default()));
        Ok(Self {
            inner: Arc::new(EarlyDataEngineInner {
                mode: config.get_mode(),
                safe_methods_mask,
                path_rules,
                reject_safe_with_query: config.get_reject_safe_with_query(),
                reject_malformed_header: config.get_reject_malformed_header(),
                vary_policy,
                emit_status_header,
                response_fast_mode,
                content_type,
                retry_after_str,
                rejected_body,
                wire_425,
                wire_425_head,
                telemetry,
            }),
        })
    }

    /// Returns the default RFC 8470 safe-method bitmask (`GET | HEAD | OPTIONS | TRACE`).
    ///
    /// # Returns
    ///
    /// - `u16` - Default safe-method bitmask.
    #[inline(always)]
    pub fn default_safe_methods_mask() -> u16 {
        DEFAULT_SAFE_METHODS_MASK
    }

    /// Returns the calling thread's dedicated telemetry stripe.
    ///
    /// # Returns
    ///
    /// - `&EarlyDataTelemetryStripe` - Cache-line-isolated atomic stripe.
    #[inline(always)]
    pub(crate) fn stripe(&self) -> &EarlyDataTelemetryStripe {
        let Self { inner } = self;
        &inner.telemetry[current_telemetry_stripe()]
    }

    /// Evaluates an incoming HTTP [`Request`] without mutating telemetry counters or context state.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    ///
    /// # Returns
    ///
    /// - `EarlyDataDecision` - RFC 8470 admission or rejection decision.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub fn evaluate(&self, request: &Request) -> EarlyDataDecision {
        let Self { inner } = self;
        if !inner.path_rules.has_bypass_rules {
            let header_state: EarlyDataHeaderState = inspect_early_data_headers(request);
            if header_state == EarlyDataHeaderState::Absent {
                return EarlyDataDecision::NotEarlyData;
            }
            let path_action: Option<EarlyDataPathAction> =
                if header_state == EarlyDataHeaderState::ValidOne {
                    inner.path_rules.match_path(request.get_path().as_str())
                } else {
                    None
                };
            return self.evaluate_parsed(request, path_action, header_state);
        }
        let path_action: Option<EarlyDataPathAction> =
            inner.path_rules.match_path(request.get_path().as_str());
        if path_action == Some(EarlyDataPathAction::Bypass) {
            return EarlyDataDecision::Bypassed;
        }
        let header_state: EarlyDataHeaderState = inspect_early_data_headers(request);
        self.evaluate_parsed(request, path_action, header_state)
    }

    /// Evaluates an incoming HTTP [`Request`] given a pre-inspected `Early-Data` header state.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    /// - `Option<EarlyDataPathAction>` - Optional matched path action.
    /// - `EarlyDataHeaderState` - Pre-inspected `Early-Data` header state.
    ///
    /// # Returns
    ///
    /// - `EarlyDataDecision` - RFC 8470 admission or rejection decision.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    fn evaluate_parsed(
        &self,
        request: &Request,
        path_action: Option<EarlyDataPathAction>,
        header_state: EarlyDataHeaderState,
    ) -> EarlyDataDecision {
        let Self { inner } = self;
        match header_state {
            EarlyDataHeaderState::Absent => EarlyDataDecision::NotEarlyData,
            EarlyDataHeaderState::Malformed => {
                if inner.mode == EarlyDataMode::Monitor || !inner.reject_malformed_header {
                    EarlyDataDecision::MonitoredMalformed
                } else {
                    EarlyDataDecision::RejectedMalformed
                }
            }
            EarlyDataHeaderState::ValidOne => {
                if path_action == Some(EarlyDataPathAction::Allow) {
                    return EarlyDataDecision::AllowedByRule;
                }
                if path_action == Some(EarlyDataPathAction::Reject) {
                    return if inner.mode == EarlyDataMode::Monitor {
                        EarlyDataDecision::MonitoredUnsafe
                    } else {
                        EarlyDataDecision::RejectedTooEarly
                    };
                }
                match inner.mode {
                    EarlyDataMode::Strict => EarlyDataDecision::RejectedTooEarly,
                    EarlyDataMode::AllowSafe | EarlyDataMode::Monitor => {
                        let method_bit: u16 = method_to_bit(request.get_method());
                        let method_safe: bool = (method_bit & inner.safe_methods_mask) != 0;
                        let query_blocked: bool =
                            inner.reject_safe_with_query && !request.get_querys().is_empty();
                        if method_safe && !query_blocked {
                            EarlyDataDecision::AllowedSafe
                        } else if inner.mode == EarlyDataMode::Monitor {
                            EarlyDataDecision::MonitoredUnsafe
                        } else {
                            EarlyDataDecision::RejectedTooEarly
                        }
                    }
                }
            }
        }
    }

    /// Evaluates `ctx` synchronously on request entry, updating telemetry and context attributes.
    ///
    /// Returns `Some(Status::Continue)` for all admitted, monitored, bypassed, and non-0-RTT
    /// requests with zero async future construction. Returns `None` only when a `425 Too Early`
    /// rejection must be transmitted asynchronously over `Stream`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when handled synchronously, or `None` to send `425`.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn handle_request_sync(&self, ctx: &mut Context) -> Option<Status> {
        let stripe: &EarlyDataTelemetryStripe = self.stripe();
        let _: u64 = stripe.total_requests.fetch_add(1, Ordering::Relaxed);
        let req: &Request = ctx.get_request();
        let decision: EarlyDataDecision = self.evaluate(req);
        match decision {
            EarlyDataDecision::NotEarlyData => Some(Status::Continue),
            EarlyDataDecision::Bypassed => {
                set_decision_attr(ctx, decision);
                Some(Status::Continue)
            }
            EarlyDataDecision::AllowedSafe | EarlyDataDecision::AllowedByRule => {
                let _: u64 = stripe.early_data_requests.fetch_add(1, Ordering::Relaxed);
                let _: u64 = stripe.allowed_early_data.fetch_add(1, Ordering::Relaxed);
                set_decision_attr(ctx, decision);
                Some(Status::Continue)
            }
            EarlyDataDecision::MonitoredUnsafe => {
                let _: u64 = stripe.early_data_requests.fetch_add(1, Ordering::Relaxed);
                let _: u64 = stripe.monitored_unsafe.fetch_add(1, Ordering::Relaxed);
                set_decision_attr(ctx, decision);
                Some(Status::Continue)
            }
            EarlyDataDecision::MonitoredMalformed => {
                let _: u64 = stripe.early_data_requests.fetch_add(1, Ordering::Relaxed);
                let _: u64 = stripe.malformed_header.fetch_add(1, Ordering::Relaxed);
                let _: u64 = stripe.monitored_unsafe.fetch_add(1, Ordering::Relaxed);
                set_decision_attr(ctx, decision);
                Some(Status::Continue)
            }
            EarlyDataDecision::RejectedTooEarly => {
                let _: u64 = stripe.early_data_requests.fetch_add(1, Ordering::Relaxed);
                let _: u64 = stripe.rejected_425.fetch_add(1, Ordering::Relaxed);
                set_decision_attr(ctx, decision);
                mark_pending_reject(ctx);
                None
            }
            EarlyDataDecision::RejectedMalformed => {
                let _: u64 = stripe.early_data_requests.fetch_add(1, Ordering::Relaxed);
                let _: u64 = stripe.malformed_header.fetch_add(1, Ordering::Relaxed);
                let _: u64 = stripe.rejected_425.fetch_add(1, Ordering::Relaxed);
                set_decision_attr(ctx, decision);
                mark_pending_reject(ctx);
                None
            }
        }
    }

    /// Transmits a pre-baked HTTP/1.1 `425 Too Early` wire response or full H2/H3 fallback.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request/response context.
    pub(crate) async fn send_425(&self, stream: &mut Stream, ctx: &mut Context) {
        let Self { inner } = self;
        let is_head: bool = ctx.get_request().get_method().is_head();
        let can_fast_wire: bool = ctx.get_request().get_version().is_http1_1()
            && ctx.get_response().get_headers().is_empty();
        if can_fast_wire {
            let wire: &[u8] = if is_head {
                &inner.wire_425_head
            } else {
                &inner.wire_425
            };
            ctx.get_mut_response()
                .set_status_code(HttpStatus::TooEarly.code());
            let _: Result<(), ResponseError> = stream.try_send(wire).await;
            return;
        }
        let resp: &mut Response = ctx.get_mut_response();
        resp.set_status_code(HttpStatus::TooEarly.code())
            .set_header(CONTENT_TYPE, inner.content_type)
            .set_header(CACHE_CONTROL, CACHE_CONTROL_NO_STORE);
        if let Some(secs) = inner.retry_after_str.as_deref() {
            resp.set_header(RETRY_AFTER, secs);
        }
        if inner.vary_policy != EarlyDataVaryPolicy::Disabled {
            let _: bool = inject_vary_early_data(resp);
        }
        if inner.emit_status_header {
            resp.set_header(HEADER_EARLY_DATA_STATUS, STATUS_REJECTED);
        }
        if is_head {
            resp.set_body(&[] as &[u8]);
            let _: Result<(), ResponseError> =
                stream.try_send_response_head(ctx.get_mut_response()).await;
        } else {
            resp.set_body(inner.rejected_body.as_ref());
            let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
        }
    }

    /// Executes the async request hook against this engine, consuming any deferred rejection marker.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Reject` after sending `425 Too Early`, or `Status::Continue`.
    pub async fn handle_request(&self, stream: &mut Stream, ctx: &mut Context) -> Status {
        if take_pending_reject(ctx) {
            self.send_425(stream, ctx).await;
            return Status::Reject;
        }
        match self.handle_request_sync(ctx) {
            Some(status) => status,
            None => {
                let _: bool = take_pending_reject(ctx);
                self.send_425(stream, ctx).await;
                Status::Reject
            }
        }
    }

    /// Applies `Vary: Early-Data` and optional `Early-Data-Status` response headers synchronously.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always `Status::Continue`.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub fn handle_response(&self, ctx: &mut Context) -> Status {
        let Self { inner } = self;
        match inner.response_fast_mode {
            0 => return Status::Continue,
            1 => {
                if inject_vary_early_data(ctx.get_mut_response()) {
                    let _: u64 = self.stripe().vary_injected.fetch_add(1, Ordering::Relaxed);
                }
                return Status::Continue;
            }
            _ => {}
        }
        let decision: EarlyDataDecision =
            get_decision_attr(ctx).unwrap_or(EarlyDataDecision::NotEarlyData);
        let should_vary: bool = if decision == EarlyDataDecision::Bypassed {
            false
        } else {
            match inner.vary_policy {
                EarlyDataVaryPolicy::Always => true,
                EarlyDataVaryPolicy::WhenEarlyDataPresent => {
                    decision != EarlyDataDecision::NotEarlyData
                }
                EarlyDataVaryPolicy::Disabled => false,
            }
        };
        let status_val: Option<&str> = inner
            .emit_status_header
            .then(|| decision_status_str(decision));
        if apply_response_headers(ctx.get_mut_response(), should_vary, status_val) {
            let _: u64 = self.stripe().vary_injected.fetch_add(1, Ordering::Relaxed);
        }
        Status::Continue
    }

    /// Aggregates a point-in-time snapshot across all 32 cache-line-aligned atomic telemetry stripes.
    ///
    /// # Returns
    ///
    /// - `EarlyDataMetricsSnapshot` - Aggregated counter snapshot.
    pub fn metrics(&self) -> EarlyDataMetricsSnapshot {
        let Self { inner } = self;
        let mut snap: EarlyDataMetricsSnapshot = EarlyDataMetricsSnapshot::default();
        for stripe in inner.telemetry.iter() {
            snap.total_requests += stripe.total_requests.load(Ordering::Relaxed);
            snap.early_data_requests += stripe.early_data_requests.load(Ordering::Relaxed);
            snap.allowed_early_data += stripe.allowed_early_data.load(Ordering::Relaxed);
            snap.rejected_425 += stripe.rejected_425.load(Ordering::Relaxed);
            snap.monitored_unsafe += stripe.monitored_unsafe.load(Ordering::Relaxed);
            snap.malformed_header += stripe.malformed_header.load(Ordering::Relaxed);
            snap.vary_injected += stripe.vary_injected.load(Ordering::Relaxed);
        }
        snap
    }
}

/// Process-wide singleton facade for [`EarlyDataPlugin`].
impl EarlyDataPlugin {
    /// Installs a validated [`EarlyDataConfig`] into `slot` once.
    ///
    /// # Arguments
    ///
    /// - `&'a OnceLock<EarlyDataEngine>` - Target initialization slot.
    /// - `EarlyDataConfig` - RFC 8470 configuration.
    ///
    /// # Returns
    ///
    /// - `Result<&'a EarlyDataEngine, EarlyDataError>` - Reference to installed engine or error.
    pub(crate) fn init_in<'a>(
        slot: &'a OnceLock<EarlyDataEngine>,
        config: EarlyDataConfig,
    ) -> Result<&'a EarlyDataEngine, EarlyDataError> {
        let engine: EarlyDataEngine = EarlyDataEngine::try_new(config)?;
        let mut initialized_here: bool = false;
        let installed: &'a EarlyDataEngine = slot.get_or_init(|| {
            initialized_here = true;
            engine
        });
        if !initialized_here {
            return Err(EarlyDataError::AlreadyInitialized);
        }
        Ok(installed)
    }

    /// Initializes the global [`EarlyDataEngine`] singleton once before server startup.
    ///
    /// # Arguments
    ///
    /// - `EarlyDataConfig` - RFC 8470 configuration.
    ///
    /// # Returns
    ///
    /// - `Result<&'static EarlyDataEngine, EarlyDataError>` - Reference to the global engine or error.
    pub fn init(config: EarlyDataConfig) -> Result<&'static EarlyDataEngine, EarlyDataError> {
        Self::init_in(&EARLY_DATA_ENGINE, config)
    }

    /// Returns the initialized global [`EarlyDataEngine`], if installed.
    ///
    /// # Returns
    ///
    /// - `Option<&'static EarlyDataEngine>` - Reference to the global engine, or `None`.
    #[inline(always)]
    pub fn get() -> Option<&'static EarlyDataEngine> {
        EARLY_DATA_ENGINE.get()
    }

    /// Reads the [`EarlyDataDecision`] stored on `ctx` by [`EarlyDataRequestHook`].
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<EarlyDataDecision>` - Recorded decision, or `None` when not evaluated or absent.
    #[inline(always)]
    pub fn decision(ctx: &Context) -> Option<EarlyDataDecision> {
        get_decision_attr(ctx)
    }

    /// Reports whether the active request arrived over valid TLS 0-RTT early data (`Early-Data: 1`).
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the request carried valid `Early-Data: 1`.
    #[inline(always)]
    pub fn is_early_data(ctx: &Context) -> bool {
        get_decision_attr(ctx).is_some_and(EarlyDataDecision::is_early_data)
    }

    /// Captures an aggregated telemetry snapshot from the global [`EarlyDataEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<EarlyDataMetricsSnapshot>` - Counter snapshot when initialized.
    #[inline]
    pub fn metrics() -> Option<EarlyDataMetricsSnapshot> {
        Self::get().map(EarlyDataEngine::metrics)
    }
}

/// Implements [`ServerHook`] for [`EarlyDataRequestHook`].
impl ServerHook for EarlyDataRequestHook {
    /// Constructs a per-request [`EarlyDataRequestHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    #[inline(always)]
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Zero-future synchronous fast path admitting non-0-RTT, safe, monitored, and bypassed requests.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when admitted synchronously; `None` when sending `425 Too Early`.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = EarlyDataPlugin::get() else {
            return Some(Status::Continue);
        };
        engine.handle_request_sync(ctx)
    }

    /// Enforces RFC 8470 replay protection and sends frozen `425 Too Early` wire responses on rejection.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Reject` on `425 Too Early`, `Status::Continue` otherwise.
    #[inline(always)]
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(engine) = EarlyDataPlugin::get() else {
            return Status::Continue;
        };
        engine.handle_request(stream, ctx).await
    }
}

/// Implements [`ServerHook`] for [`EarlyDataResponseHook`].
impl ServerHook for EarlyDataResponseHook {
    /// Constructs a per-response [`EarlyDataResponseHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    #[inline(always)]
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Zero-future synchronous response hook merging `Vary: Early-Data` and optional `Early-Data-Status`.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = EarlyDataPlugin::get() else {
            return Some(Status::Continue);
        };
        Some(engine.handle_response(ctx))
    }

    /// Async fallback delegating directly to the synchronous response header merger.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always `Status::Continue`.
    #[inline(always)]
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        Self::try_handle_sync(stream, ctx).unwrap_or(Status::Continue)
    }
}
