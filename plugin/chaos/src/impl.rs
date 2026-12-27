use super::*;

/// Implements [`Default`] for [`ChaosFault`].
impl Default for ChaosFault {
    /// Returns the default `503 Service Unavailable` abort fault.
    ///
    /// # Returns
    ///
    /// - `Self` - `ChaosFault::Abort(ChaosAbortStatus::ServiceUnavailable)`.
    fn default() -> Self {
        Self::Abort(ChaosAbortStatus::ServiceUnavailable)
    }
}

/// Implements [`Display`] for [`ChaosError`].
impl Display for ChaosError {
    /// Formats a human-readable diagnostic message for the chaos configuration error.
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
            Self::InvalidPath(path) => write!(f, "{ERR_INVALID_PATH_PREFIX}{path}"),
            Self::InvalidHeaderName(name) => write!(f, "{ERR_INVALID_HEADER_NAME_PREFIX}{name}"),
            Self::InvalidHeaderValue(value) => {
                write!(f, "{ERR_INVALID_HEADER_VALUE_PREFIX}{value}")
            }
            Self::InvalidFaultRate => f.write_str(ERR_INVALID_FAULT_RATE),
            Self::InvalidDelayRange => f.write_str(ERR_INVALID_DELAY_RANGE),
            Self::AlreadyInitialized => f.write_str(ERR_ALREADY_INITIALIZED),
        }
    }
}

/// Implements [`Error`] for [`ChaosError`].
impl Error for ChaosError {}

/// Implements [`Default`] for [`ChaosConfig`].
impl Default for ChaosConfig {
    /// Returns a safe default [`ChaosConfig`] with `0` bps fault probability and `503` abort fault.
    ///
    /// # Returns
    ///
    /// - `Self` - Default chaos configuration.
    fn default() -> Self {
        Self {
            mode: ChaosMode::Active,
            initially_enabled: true,
            fault_bps: DEFAULT_FAULT_BPS,
            sampling_strategy: ChaosSamplingStrategy::Random,
            fault: ChaosFault::default(),
            allowed_methods: METHOD_MASK_ALL,
            activation_header: None,
            include_prefixes: Vec::new(),
            exclude_paths: Vec::new(),
            exclude_prefixes: Vec::new(),
            abort_content_type: DEFAULT_ABORT_CONTENT_TYPE.to_owned(),
            abort_body: DEFAULT_ABORT_BODY.to_owned(),
            diagnostic_header: DEFAULT_CHAOS_HEADER.to_owned(),
            inject_headers: Vec::new(),
        }
    }
}

/// Inherent implementation of [`Xoroshiro128PlusPlus`].
impl Xoroshiro128PlusPlus {
    /// Initializes a non-zero `xoroshiro128++` state from a 64-bit seed via SplitMix64.
    ///
    /// # Arguments
    ///
    /// - `u64` - Initial 64-bit seed.
    ///
    /// # Returns
    ///
    /// - `Self` - Seeded PRNG state.
    pub(crate) fn from_seed(seed: u64) -> Self {
        let mut sm: u64 = seed;
        let s0: u64 = splitmix64_next(&mut sm);
        let s1: u64 = splitmix64_next(&mut sm);
        Self { s0, s1 }
    }

    /// Generates the next 64-bit pseudorandom word using `xoroshiro128++`.
    ///
    /// # Returns
    ///
    /// - `u64` - Uniform 64-bit pseudorandom output.
    #[inline(always)]
    pub(crate) fn next_u64(&mut self) -> u64 {
        let Self { s0, s1 } = self;
        let a: u64 = *s0;
        let mut b: u64 = *s1;
        let result: u64 = a.wrapping_add(b).rotate_left(17).wrapping_add(a);
        b ^= a;
        *s0 = a.rotate_left(49) ^ b ^ (b << 21);
        *s1 = b.rotate_left(28);
        result
    }
}

/// Inherent implementation of [`ChaosEngineInner`].
impl ChaosEngineInner {
    /// Returns the worker-local cache-line-aligned atomic telemetry stripe.
    ///
    /// # Returns
    ///
    /// - `&ChaosTelemetryStripe` - Reference to the current thread's stripe.
    #[inline(always)]
    pub(crate) fn stripe(&self) -> &ChaosTelemetryStripe {
        let Self { telemetry, .. } = self;
        let idx: usize = TELEMETRY_STRIPE_IDX.with(|slot: &usize| *slot);
        &telemetry[idx]
    }

    /// Evaluates route inclusion and exclusion scoping for `path` with zero allocations.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `path` is eligible for fault injection.
    #[inline(always)]
    pub(crate) fn matches_route(&self, path: &str) -> bool {
        let Self {
            include_prefixes,
            include_first_mask,
            has_root_include,
            include_min_len,
            exclude_small,
            exclude_set,
            exclude_prefixes,
            exclude_first_mask,
            exclude_min_len,
            exclude_exact_len_mask,
            has_root_exclude,
            has_exclusions,
            ..
        } = self;
        let pb: &[u8] = path.as_bytes();
        let plen: usize = pb.len();
        if *has_exclusions {
            let exact_len_hit: bool = (*exclude_exact_len_mask & (1u64 << plen.min(63))) != 0;
            if exclude_prefixes.is_empty() {
                if exact_len_hit {
                    if let Some(set) = exclude_set {
                        if set.contains(path) {
                            return false;
                        }
                    } else {
                        for exact in exclude_small.iter() {
                            if exact.as_bytes() == pb {
                                return false;
                            }
                        }
                    }
                }
            } else if *has_root_exclude
                || (plen >= *exclude_min_len
                    && mask256_contains(exclude_first_mask, path_mix_byte(pb, *exclude_min_len)))
            {
                if exact_len_hit {
                    if let Some(set) = exclude_set {
                        if set.contains(path) {
                            return false;
                        }
                    } else {
                        for exact in exclude_small.iter() {
                            if exact.as_bytes() == pb {
                                return false;
                            }
                        }
                    }
                }
                for prefix in exclude_prefixes.iter() {
                    if path_matches_prefix(path, prefix) {
                        return false;
                    }
                }
            }
        }
        if include_prefixes.is_empty() || *has_root_include {
            return true;
        }
        if include_prefixes.len() == 1 {
            return path_matches_prefix(path, &include_prefixes[0]);
        }
        if plen < *include_min_len
            || !mask256_contains(include_first_mask, path_mix_byte(pb, *include_min_len))
        {
            return false;
        }
        for prefix in include_prefixes.iter() {
            if path_matches_prefix(path, prefix) {
                return true;
            }
        }
        false
    }

    /// Evaluates the optional opt-in activation header guard against request `headers`.
    ///
    /// # Arguments
    ///
    /// - `&RequestHeaders` - Incoming request headers.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when no activation guard is configured or the guard matches.
    #[inline(always)]
    pub(crate) fn matches_activation(&self, headers: &RequestHeaders) -> bool {
        let Self {
            activation_header, ..
        } = self;
        let Some((name_lower, expected_opt)) = activation_header else {
            return true;
        };
        let Some(actual) = find_header_value_ci(headers, name_lower) else {
            return false;
        };
        match expected_opt {
            Some(expected) => actual == expected,
            None => true,
        }
    }

    /// Computes a uniform 64-bit sampling/jitter value according to `sampling_strategy`.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    ///
    /// # Returns
    ///
    /// - `u64` - Uniform 64-bit value for basis-point and jitter selection.
    #[inline(always)]
    pub(crate) fn draw_sample_u64(&self, request: &Request) -> u64 {
        let Self {
            sampling_strategy, ..
        } = self;
        match sampling_strategy {
            ChaosSamplingStrategy::Random => next_thread_random_u64(),
            ChaosSamplingStrategy::DeterministicPath => {
                hash_bytes_xxh3(request.get_path().as_bytes())
            }
            ChaosSamplingStrategy::DeterministicHeader(header_lower) => {
                match find_header_value_ci(request.get_headers(), header_lower) {
                    Some(val) => hash_bytes_xxh3(val.as_bytes()),
                    None => hash_bytes_xxh3(request.get_path().as_bytes()),
                }
            }
        }
    }

    /// Checks whether `request` falls inside `fault_bps` and returns the sampled 64-bit value on hit.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    ///
    /// # Returns
    ///
    /// - `Option<u64>` - Sampled 64-bit value when triggered, or `None` when skipped.
    #[inline(always)]
    pub(crate) fn check_probability(&self, request: &Request) -> Option<u64> {
        let Self {
            fault_bps,
            needs_sample_at_full_bps,
            ..
        } = self;
        if *fault_bps == 0 {
            return None;
        }
        if *fault_bps >= MAX_FAULT_BPS && !*needs_sample_at_full_bps {
            return Some(0);
        }
        let sample: u64 = self.draw_sample_u64(request);
        if *fault_bps >= MAX_FAULT_BPS || u64_to_bps_bucket(sample) < *fault_bps {
            Some(sample)
        } else {
            None
        }
    }

    /// Outlined cold path delivering a [`ChaosEvent`] to a registered [`ChaosObserver`].
    ///
    /// # Arguments
    ///
    /// - `&dyn ChaosObserver` - Registered non-blocking observer.
    /// - `ChaosDecision` - Triggered decision.
    /// - `&Request` - Active HTTP request.
    #[cold]
    #[inline(never)]
    fn dispatch_observer_cold(obs: &dyn ChaosObserver, decision: ChaosDecision, request: &Request) {
        let event: ChaosEvent = ChaosEvent {
            decision,
            path: request.get_path().clone(),
            method: request.get_method().clone(),
        };
        obs.on_chaos_event(&event);
    }

    /// Emits a non-blocking [`ChaosEvent`] to the registered [`ChaosObserver`], if any.
    ///
    /// # Arguments
    ///
    /// - `ChaosDecision` - Triggered decision.
    /// - `&Request` - Active HTTP request.
    #[inline(always)]
    pub(crate) fn notify_observer(&self, decision: ChaosDecision, request: &Request) {
        let Self { observer, .. } = self;
        if let Some(obs) = observer {
            Self::dispatch_observer_cold(obs.as_ref(), decision, request);
        }
    }

    /// Applies configured diagnostic and custom response headers onto `response`.
    ///
    /// # Arguments
    ///
    /// - `&mut Response` - Target HTTP response.
    /// - `&str` - Diagnostic fault label (`delay`, `corrupt`, or `headers`).
    #[inline(always)]
    pub(crate) fn stamp_response_headers(&self, response: &mut Response, label: &str) {
        let Self {
            diagnostic_header,
            inject_headers,
            ..
        } = self;
        if !diagnostic_header.is_empty() {
            set_response_header_in_place(response, diagnostic_header.as_str(), label);
        }
        for (name, value) in inject_headers.iter() {
            set_response_header_in_place(response, name.as_str(), value.as_str());
        }
    }
}

/// Inherent implementation of [`ChaosEngine`].
impl ChaosEngine {
    /// Validates and compiles a [`ChaosConfig`] into a lock-free runtime [`ChaosEngine`].
    ///
    /// # Arguments
    ///
    /// - `ChaosConfig` - Configuration to validate and compile.
    ///
    /// # Returns
    ///
    /// - `Result<Self, ChaosError>` - Compiled chaos engine or a validation error.
    pub fn compile(config: ChaosConfig) -> Result<Self, ChaosError> {
        Self::compile_inner(config, None)
    }

    /// Validates and compiles a [`ChaosConfig`] with a non-blocking [`ChaosObserver`].
    ///
    /// # Arguments
    ///
    /// - `ChaosConfig` - Configuration to validate and compile.
    /// - `Arc<dyn ChaosObserver>` - Non-blocking observer invoked on triggered faults.
    ///
    /// # Returns
    ///
    /// - `Result<Self, ChaosError>` - Compiled chaos engine or a validation error.
    pub fn compile_with_observer(
        config: ChaosConfig,
        observer: Arc<dyn ChaosObserver>,
    ) -> Result<Self, ChaosError> {
        Self::compile_inner(config, Some(observer))
    }

    /// Internal shared compiler validating every field, SIMD-checking headers, and freezing wire buffers.
    ///
    /// # Arguments
    ///
    /// - `ChaosConfig` - Configuration to validate and compile.
    /// - `Option<Arc<dyn ChaosObserver>>` - Optional non-blocking observer.
    ///
    /// # Returns
    ///
    /// - `Result<Self, ChaosError>` - Compiled chaos engine or a validation error.
    fn compile_inner(
        config: ChaosConfig,
        observer: Option<Arc<dyn ChaosObserver>>,
    ) -> Result<Self, ChaosError> {
        if config.get_fault_bps() > MAX_FAULT_BPS {
            return Err(ChaosError::InvalidFaultRate);
        }
        if let ChaosFault::Delay { min_ms, max_ms } = config.get_fault()
            && (max_ms == 0 || min_ms > max_ms)
        {
            return Err(ChaosError::InvalidDelayRange);
        }
        let sampling_strategy: ChaosSamplingStrategy = match config.get_sampling_strategy() {
            ChaosSamplingStrategy::DeterministicHeader(name) => {
                if !is_valid_header_name_simd(name) {
                    return Err(ChaosError::InvalidHeaderName(name.clone()));
                }
                ChaosSamplingStrategy::DeterministicHeader(name.to_ascii_lowercase())
            }
            other => other.clone(),
        };
        let activation_header: Option<CompiledHeaderGuard> =
            match config.try_get_activation_header() {
                Some((name, value_opt)) => {
                    if !is_valid_header_name_simd(name) {
                        return Err(ChaosError::InvalidHeaderName(name.clone()));
                    }
                    if let Some(val) = value_opt
                        && !is_valid_header_value_simd(val)
                    {
                        return Err(ChaosError::InvalidHeaderValue(val.clone()));
                    }
                    Some((name.to_ascii_lowercase(), value_opt.clone()))
                }
                None => None,
            };
        let include_prefixes: Box<[String]> = compile_prefixes(config.get_include_prefixes())?;
        let (include_first_mask, has_root_include, include_min_len): ([u64; 4], bool, usize) =
            build_prefix_filter_meta(&include_prefixes);
        let (exclude_small, exclude_set): CompiledExcludePaths =
            compile_exclude_paths(config.get_exclude_paths())?;
        let exclude_prefixes: Box<[String]> = compile_prefixes(config.get_exclude_prefixes())?;
        let mut all_excl: Vec<String> =
            Vec::with_capacity(config.get_exclude_paths().len() + exclude_prefixes.len());
        let mut exclude_exact_len_mask: u64 = 0;
        for path in config.get_exclude_paths() {
            exclude_exact_len_mask |= 1u64 << path.len().min(63);
            all_excl.push(path.clone());
        }
        all_excl.extend(exclude_prefixes.iter().cloned());
        let (exclude_first_mask, has_root_exclude, exclude_min_len): ([u64; 4], bool, usize) =
            build_prefix_filter_meta(&all_excl);
        let has_exclusions: bool =
            !exclude_small.is_empty() || exclude_set.is_some() || !exclude_prefixes.is_empty();
        let needs_sample_at_full_bps: bool = matches!(
            config.get_fault(),
            ChaosFault::Delay { min_ms, max_ms } if min_ms < max_ms
        );
        if config.get_abort_content_type().is_empty()
            || !is_valid_header_value_simd(config.get_abort_content_type())
        {
            return Err(ChaosError::InvalidHeaderValue(
                config.get_abort_content_type().clone(),
            ));
        }
        if !config.get_diagnostic_header().is_empty()
            && !is_valid_header_name_simd(config.get_diagnostic_header())
        {
            return Err(ChaosError::InvalidHeaderName(
                config.get_diagnostic_header().clone(),
            ));
        }
        let mut inject_headers: Vec<(String, String)> =
            Vec::with_capacity(config.get_inject_headers().len());
        for (name, value) in config.get_inject_headers() {
            if !is_valid_header_name_simd(name) {
                return Err(ChaosError::InvalidHeaderName(name.clone()));
            }
            if !is_valid_header_value_simd(value) {
                return Err(ChaosError::InvalidHeaderValue(value.clone()));
            }
            inject_headers.push((name.to_ascii_lowercase(), value.clone()));
        }
        let abort_status: ChaosAbortStatus = match config.get_fault() {
            ChaosFault::Abort(status) => status,
            _ => ChaosAbortStatus::ServiceUnavailable,
        };
        let abort_body: Box<[u8]> = config
            .get_abort_body()
            .as_bytes()
            .to_vec()
            .into_boxed_slice();
        let diagnostic_header: String = config.get_diagnostic_header().to_ascii_lowercase();
        let prebuilt_abort_wire: Box<[u8]> = build_frozen_abort_wire(
            abort_status,
            config.get_abort_content_type(),
            &abort_body,
            &diagnostic_header,
            &inject_headers,
            false,
        );
        let prebuilt_abort_head_wire: Box<[u8]> = build_frozen_abort_wire(
            abort_status,
            config.get_abort_content_type(),
            &abort_body,
            &diagnostic_header,
            &inject_headers,
            true,
        );
        let telemetry: Box<[ChaosTelemetryStripe; TELEMETRY_STRIPE_COUNT]> =
            Box::new(from_fn(|_: usize| ChaosTelemetryStripe::default()));
        Ok(Self {
            inner: Arc::new(ChaosEngineInner {
                mode: config.get_mode(),
                enabled: AtomicBool::new(config.get_initially_enabled()),
                fault_bps: config.get_fault_bps(),
                sampling_strategy,
                fault: config.get_fault(),
                allowed_methods: config.get_allowed_methods(),
                activation_header,
                include_prefixes,
                include_first_mask,
                has_root_include,
                include_min_len,
                exclude_small,
                exclude_set,
                exclude_prefixes,
                exclude_first_mask,
                exclude_min_len,
                exclude_exact_len_mask,
                has_root_exclude,
                has_exclusions,
                needs_sample_at_full_bps,
                abort_content_type: config.get_abort_content_type().clone(),
                abort_body,
                diagnostic_header,
                inject_headers: inject_headers.into_boxed_slice(),
                prebuilt_abort_wire,
                prebuilt_abort_head_wire,
                observer,
                telemetry,
            }),
        })
    }

    /// Arms the lock-free runtime kill-switch so fault evaluation is active.
    #[inline(always)]
    pub fn enable(&self) {
        let Self { inner } = self;
        inner.enabled.store(true, Ordering::Release);
    }

    /// Disarms the lock-free runtime kill-switch for immediate zero-allocation bypass.
    #[inline(always)]
    pub fn disable(&self) {
        let Self { inner } = self;
        inner.enabled.store(false, Ordering::Release);
    }

    /// Reports whether the lock-free runtime kill-switch is currently armed.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when chaos fault evaluation is enabled.
    #[inline(always)]
    pub fn is_enabled(&self) -> bool {
        let Self { inner } = self;
        inner.enabled.load(Ordering::Acquire)
    }

    /// Evaluates one incoming request on the hot path, updating telemetry and scheduling any response fault.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `ChaosDecision` - Fault injection decision for this request.
    #[inline(always)]
    pub fn evaluate_request(&self, ctx: &mut Context) -> ChaosDecision {
        let Self { inner } = self;
        let stripe: &ChaosTelemetryStripe = inner.stripe();
        stripe.evaluated.fetch_add(1, Ordering::Relaxed);
        if !inner.enabled.load(Ordering::Acquire) {
            stripe.bypassed_killswitch.fetch_add(1, Ordering::Relaxed);
            return ChaosDecision::BypassedKillSwitch;
        }
        let request: &Request = ctx.get_request();
        if inner.allowed_methods != METHOD_MASK_ALL
            && (inner.allowed_methods & method_to_bit(request.get_method())) == 0
        {
            stripe.skipped.fetch_add(1, Ordering::Relaxed);
            return ChaosDecision::SkippedMethod;
        }
        if !inner.matches_route(request.get_path()) {
            stripe.skipped.fetch_add(1, Ordering::Relaxed);
            return ChaosDecision::SkippedRoute;
        }
        if !inner.matches_activation(request.get_headers()) {
            stripe.skipped.fetch_add(1, Ordering::Relaxed);
            return ChaosDecision::SkippedActivation;
        }
        let Some(sample) = inner.check_probability(request) else {
            stripe.skipped.fetch_add(1, Ordering::Relaxed);
            return ChaosDecision::SkippedProbability;
        };
        match inner.mode {
            ChaosMode::DryRun => {
                inner.notify_observer(ChaosDecision::DryRunTriggered, request);
                ChaosDecision::DryRunTriggered
            }
            ChaosMode::Monitor => {
                inner.notify_observer(ChaosDecision::Monitored, request);
                let record: ChaosDecisionRecord = ChaosDecisionRecord {
                    decision: ChaosDecision::Monitored,
                    fault_bps: inner.fault_bps,
                };
                put_chaos_decision(ctx, record);
                ChaosDecision::Monitored
            }
            ChaosMode::Active => match inner.fault {
                ChaosFault::Abort(status) => {
                    stripe.injected_abort.fetch_add(1, Ordering::Relaxed);
                    let decision: ChaosDecision = ChaosDecision::InjectedAbort(status);
                    inner.notify_observer(decision, request);
                    decision
                }
                ChaosFault::Delay { min_ms, max_ms } => {
                    stripe.injected_delay.fetch_add(1, Ordering::Relaxed);
                    let delay_ms: u64 =
                        u64_to_bounded_delay(sample.rotate_right(32), min_ms, max_ms);
                    let decision: ChaosDecision = ChaosDecision::InjectedDelay(delay_ms);
                    inner.notify_observer(decision, request);
                    if !inner.diagnostic_header.is_empty() || !inner.inject_headers.is_empty() {
                        put_pending_resp(ctx, ChaosPendingResponse::HeadersOnly);
                    }
                    decision
                }
                ChaosFault::CorruptBody(kind) => {
                    let decision: ChaosDecision = ChaosDecision::InjectedCorrupt(kind);
                    inner.notify_observer(decision, request);
                    put_pending_resp(ctx, ChaosPendingResponse::Corrupt(kind));
                    decision
                }
                ChaosFault::InjectHeaders => {
                    let decision: ChaosDecision = ChaosDecision::InjectedHeaders;
                    inner.notify_observer(decision, request);
                    put_pending_resp(ctx, ChaosPendingResponse::HeadersOnly);
                    decision
                }
            },
        }
    }

    /// Sends the pre-built frozen HTTP/1.1 abort wire response (or H2/H3/HEAD fallback) onto `stream`.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    pub async fn write_abort_response(&self, stream: &mut Stream, ctx: &mut Context) {
        let Self { inner } = self;
        let is_head: bool = ctx.get_request().get_method().is_head();
        if ctx.get_request().get_version().is_http1_1() {
            let wire: &[u8] = if is_head {
                inner.prebuilt_abort_head_wire.as_ref()
            } else {
                inner.prebuilt_abort_wire.as_ref()
            };
            let _: Result<(), ResponseError> = stream.try_send(wire).await;
            return;
        }
        let status: ChaosAbortStatus = match inner.fault {
            ChaosFault::Abort(status) => status,
            _ => ChaosAbortStatus::ServiceUnavailable,
        };
        let resp: &mut Response = ctx.get_mut_response();
        resp.set_status_code(abort_http_status(status).code())
            .set_header(CONTENT_TYPE, inner.abort_content_type.as_str())
            .set_body(inner.abort_body.as_ref());
        inner.stamp_response_headers(resp, CHAOS_LABEL_ABORT);
        let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
    }

    /// Applies any scheduled response-phase body corruption or header injection synchronously.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when a response mutation or header injection was applied.
    #[inline(always)]
    pub fn apply_response(&self, ctx: &mut Context) -> bool {
        let Self { inner } = self;
        if !inner.enabled.load(Ordering::Acquire) {
            return false;
        }
        let action: ChaosPendingResponse = take_pending_resp(ctx);
        match action {
            ChaosPendingResponse::Idle => false,
            ChaosPendingResponse::Corrupt(kind) => {
                let stripe: &ChaosTelemetryStripe = inner.stripe();
                stripe.injected_corrupt.fetch_add(1, Ordering::Relaxed);
                let resp: &mut Response = ctx.get_mut_response();
                apply_body_corruption(resp.get_mut_body(), kind);
                inner.stamp_response_headers(resp, CHAOS_LABEL_CORRUPT);
                true
            }
            ChaosPendingResponse::HeadersOnly => {
                let stripe: &ChaosTelemetryStripe = inner.stripe();
                let label: &str = match inner.fault {
                    ChaosFault::Delay { .. } => CHAOS_LABEL_DELAY,
                    _ => {
                        stripe.injected_headers.fetch_add(1, Ordering::Relaxed);
                        CHAOS_LABEL_HEADERS
                    }
                };
                inner.stamp_response_headers(ctx.get_mut_response(), label);
                true
            }
        }
    }

    /// Executes the synchronous request fast path on this engine, returning `None` when async abort or delay is required.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when handled inline, or `None` to fall through to [`Self::handle_request_async`].
    #[inline(always)]
    pub(crate) fn try_handle_request_sync(&self, ctx: &mut Context) -> Option<Status> {
        match self.evaluate_request(ctx) {
            ChaosDecision::InjectedAbort(_) => {
                put_pending_req(ctx, ChaosPendingRequest::Abort);
                None
            }
            ChaosDecision::InjectedDelay(delay_ms) => {
                put_pending_req(ctx, ChaosPendingRequest::Delay(delay_ms));
                None
            }
            _ => Some(Status::Continue),
        }
    }

    /// Executes any pending or freshly evaluated async abort or delay fault on this engine.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - [`Status::Reject`] after sending an abort response, or [`Status::Continue`].
    pub(crate) async fn handle_request_async(
        &self,
        stream: &mut Stream,
        ctx: &mut Context,
    ) -> Status {
        let pending: ChaosPendingRequest = take_pending_req(ctx);
        let action: ChaosPendingRequest = match pending {
            ChaosPendingRequest::Idle => match self.evaluate_request(ctx) {
                ChaosDecision::InjectedAbort(_) => ChaosPendingRequest::Abort,
                ChaosDecision::InjectedDelay(delay_ms) => ChaosPendingRequest::Delay(delay_ms),
                _ => ChaosPendingRequest::Idle,
            },
            active => active,
        };
        match action {
            ChaosPendingRequest::Abort => {
                self.write_abort_response(stream, ctx).await;
                Status::Reject
            }
            ChaosPendingRequest::Delay(delay_ms) => {
                sleep(Duration::from_millis(delay_ms)).await;
                Status::Continue
            }
            ChaosPendingRequest::Idle => Status::Continue,
        }
    }

    /// Aggregates a point-in-time [`ChaosMetricsSnapshot`] across all 32 atomic telemetry stripes.
    ///
    /// # Returns
    ///
    /// - `ChaosMetricsSnapshot` - Aggregated chaos telemetry counters.
    pub fn metrics(&self) -> ChaosMetricsSnapshot {
        let Self { inner } = self;
        let mut snap: ChaosMetricsSnapshot = ChaosMetricsSnapshot::default();
        for stripe in inner.telemetry.iter() {
            snap.evaluated += stripe.evaluated.load(Ordering::Relaxed);
            snap.injected_abort += stripe.injected_abort.load(Ordering::Relaxed);
            snap.injected_delay += stripe.injected_delay.load(Ordering::Relaxed);
            snap.injected_corrupt += stripe.injected_corrupt.load(Ordering::Relaxed);
            snap.injected_headers += stripe.injected_headers.load(Ordering::Relaxed);
            snap.bypassed_killswitch += stripe.bypassed_killswitch.load(Ordering::Relaxed);
            snap.skipped += stripe.skipped.load(Ordering::Relaxed);
        }
        snap
    }

    /// Resets all 32 atomic telemetry stripes back to zero.
    pub fn reset_metrics(&self) {
        let Self { inner } = self;
        for stripe in inner.telemetry.iter() {
            stripe.evaluated.store(0, Ordering::Relaxed);
            stripe.injected_abort.store(0, Ordering::Relaxed);
            stripe.injected_delay.store(0, Ordering::Relaxed);
            stripe.injected_corrupt.store(0, Ordering::Relaxed);
            stripe.injected_headers.store(0, Ordering::Relaxed);
            stripe.bypassed_killswitch.store(0, Ordering::Relaxed);
            stripe.skipped.store(0, Ordering::Relaxed);
        }
    }
}

/// Inherent implementation of [`ChaosPlugin`].
impl ChaosPlugin {
    /// Installs a pre-compiled [`ChaosEngine`] into the global `OnceLock`.
    ///
    /// # Arguments
    ///
    /// - `ChaosEngine` - Compiled chaos engine to register.
    ///
    /// # Returns
    ///
    /// - `Result<ChaosEngine, ChaosError>` - Installed engine handle or `AlreadyInitialized`.
    fn install_global(engine: ChaosEngine) -> Result<ChaosEngine, ChaosError> {
        CHAOS_ENGINE
            .set(engine.clone())
            .map_err(|_: ChaosEngine| ChaosError::AlreadyInitialized)?;
        Ok(engine)
    }

    /// Installs the global [`ChaosEngine`] once before [`Server::run`](hyperlane::Server::run).
    ///
    /// # Arguments
    ///
    /// - `ChaosConfig` - Validated chaos engineering configuration.
    ///
    /// # Returns
    ///
    /// - `Result<ChaosEngine, ChaosError>` - Cloned handle to the installed engine or an error.
    pub fn init(config: ChaosConfig) -> Result<ChaosEngine, ChaosError> {
        Self::install_global(ChaosEngine::compile(config)?)
    }

    /// Installs the global [`ChaosEngine`] with a custom non-blocking [`ChaosObserver`].
    ///
    /// # Arguments
    ///
    /// - `ChaosConfig` - Validated chaos engineering configuration.
    /// - `Arc<dyn ChaosObserver>` - Non-blocking fault observer.
    ///
    /// # Returns
    ///
    /// - `Result<ChaosEngine, ChaosError>` - Cloned handle to the installed engine or an error.
    pub fn init_with_observer(
        config: ChaosConfig,
        observer: Arc<dyn ChaosObserver>,
    ) -> Result<ChaosEngine, ChaosError> {
        Self::install_global(ChaosEngine::compile_with_observer(config, observer)?)
    }

    /// Returns a reference to the globally installed [`ChaosEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<&'static ChaosEngine>` - Installed engine reference, or `None`.
    #[inline(always)]
    pub fn engine() -> Option<&'static ChaosEngine> {
        CHAOS_ENGINE.get()
    }

    /// Reports whether [`ChaosPlugin::init`] has been called.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the global chaos engine is installed.
    #[inline(always)]
    pub fn is_initialized() -> bool {
        CHAOS_ENGINE.get().is_some()
    }

    /// Arms the global runtime kill-switch if initialized.
    #[inline(always)]
    pub fn enable() {
        if let Some(engine) = CHAOS_ENGINE.get() {
            engine.enable();
        }
    }

    /// Disarms the global runtime kill-switch if initialized.
    #[inline(always)]
    pub fn disable() {
        if let Some(engine) = CHAOS_ENGINE.get() {
            engine.disable();
        }
    }

    /// Reports whether the global chaos engine is initialized and its kill-switch is armed.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when initialized and enabled.
    #[inline(always)]
    pub fn is_enabled() -> bool {
        CHAOS_ENGINE.get().is_some_and(ChaosEngine::is_enabled)
    }

    /// Returns aggregated telemetry for the global chaos engine, if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<ChaosMetricsSnapshot>` - Telemetry snapshot, or `None` when uninitialized.
    #[inline(always)]
    pub fn metrics() -> Option<ChaosMetricsSnapshot> {
        CHAOS_ENGINE.get().map(ChaosEngine::metrics)
    }

    /// Reads the [`ChaosDecisionRecord`] stored in `ctx` under [`ATTR_CHAOS_DECISION`], if any.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Request context inspected in `Monitor` mode.
    ///
    /// # Returns
    ///
    /// - `Option<ChaosDecisionRecord>` - Recorded decision metadata, if present.
    #[inline(always)]
    pub fn decision(ctx: &Context) -> Option<ChaosDecisionRecord> {
        find_attr_ref(ctx.get_attributes(), ATTR_CHAOS_DECISION_MAP_KEY)
            .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<ChaosDecisionRecord>())
            .copied()
    }
}

/// Implements [`ServerHook`] for [`ChaosRequestHook`] with a zero-future synchronous fast path.
impl ServerHook for ChaosRequestHook {
    /// Instantiates [`ChaosRequestHook`] for async abort or delay invocations.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Executes an async latency delay or frozen abort response when triggered.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - [`Status::Reject`] after sending an abort response, or [`Status::Continue`].
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(engine) = CHAOS_ENGINE.get() else {
            return Status::Continue;
        };
        engine.handle_request_async(stream, ctx).await
    }

    /// Zero-future synchronous fast path completing bypasses, skips, dry-run, monitor, and response-fault scheduling inline.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when no async abort/delay is needed, or `None` to fall through to [`Self::handle`].
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = CHAOS_ENGINE.get() else {
            return Some(Status::Continue);
        };
        engine.try_handle_request_sync(ctx)
    }
}

/// Implements [`ServerHook`] for [`ChaosResponseHook`] with a zero-future synchronous fast path.
impl ServerHook for ChaosResponseHook {
    /// Instantiates [`ChaosResponseHook`] for async fallback invocations.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active stream.
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Applies any scheduled response body corruption or header injection and continues the pipeline.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active stream.
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always [`Status::Continue`].
    async fn handle(self, _: &mut Stream, ctx: &mut Context) -> Status {
        if let Some(engine) = CHAOS_ENGINE.get() {
            let _: bool = engine.apply_response(ctx);
        }
        Status::Continue
    }

    /// Zero-future synchronous fast path applying response mutations inline without state-machine overhead.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active stream.
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        if let Some(engine) = CHAOS_ENGINE.get() {
            let _: bool = engine.apply_response(ctx);
        }
        Some(Status::Continue)
    }
}
