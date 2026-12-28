use super::*;

/// Formats [`ShadowError`] into a human-readable diagnostic message.
impl Display for ShadowError {
    /// Writes the formatted error message into `formatter`.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTarget(target) => {
                write!(formatter, "{ERR_INVALID_TARGET_PREFIX}{target}")
            }
            Self::InvalidPath(path) => write!(formatter, "{ERR_INVALID_PATH_PREFIX}{path}"),
            Self::InvalidHeaderName(name) => {
                write!(formatter, "{ERR_INVALID_HEADER_NAME_PREFIX}{name}")
            }
            Self::InvalidHeaderValue(value) => {
                write!(formatter, "{ERR_INVALID_HEADER_VALUE_PREFIX}{value}")
            }
            Self::InvalidSampleRate => formatter.write_str(ERR_INVALID_SAMPLE_RATE),
            Self::InvalidQueueCapacity => formatter.write_str(ERR_INVALID_QUEUE_CAPACITY),
            Self::AlreadyInitialized => formatter.write_str(ERR_ALREADY_INITIALIZED),
        }
    }
}

/// Marks [`ShadowError`] as a standard error type.
impl Error for ShadowError {}

/// Inherent implementation of [`Xoroshiro128PlusPlus`].
impl Xoroshiro128PlusPlus {
    /// Constructs a seeded `xoroshiro128++` generator via SplitMix64 expansion.
    ///
    /// # Arguments
    ///
    /// - `u64` - Arbitrary 64-bit seed.
    ///
    /// # Returns
    ///
    /// - `Self` - Initialized PRNG state with guaranteed non-zero state words.
    #[inline(always)]
    pub(crate) fn from_seed(seed: u64) -> Self {
        let mut state: u64 = seed;
        let s0: u64 = splitmix64_next(&mut state);
        let s1: u64 = splitmix64_next(&mut state) | 1;
        Self { s0, s1 }
    }

    /// Generates the next uniform 64-bit output word and advances the generator state.
    ///
    /// # Returns
    ///
    /// - `u64` - Uniform 64-bit pseudo-random word.
    #[inline(always)]
    pub(crate) fn next_u64(&mut self) -> u64 {
        let Self { s0, s1 } = self;
        let cur0: u64 = *s0;
        let mut cur1: u64 = *s1;
        let result: u64 = cur0.wrapping_add(cur1).rotate_left(17).wrapping_add(cur0);
        cur1 ^= cur0;
        *s0 = cur0.rotate_left(49) ^ cur1 ^ (cur1 << 21);
        *s1 = cur1.rotate_left(28);
        result
    }
}

/// Default production-safe configuration for [`ShadowConfig`].
impl Default for ShadowConfig {
    /// Builds a default [`ShadowConfig`] with 10% random sampling, sensitive-header stripping, and bounded queue.
    ///
    /// # Returns
    ///
    /// - `Self` - Default traffic shadowing configuration.
    fn default() -> Self {
        Self {
            mode: ShadowMode::Active,
            target: DEFAULT_SHADOW_TARGET.to_owned(),
            sample_bps: DEFAULT_SAMPLE_BPS,
            sampling_strategy: ShadowSamplingStrategy::Random,
            queue_capacity: DEFAULT_SHADOW_QUEUE_CAPACITY,
            max_body_bytes: DEFAULT_SHADOW_MAX_BODY_BYTES,
            allowed_methods: METHOD_MASK_ALL,
            include_prefixes: Vec::new(),
            exclude_paths: Vec::new(),
            exclude_prefixes: Vec::new(),
            required_headers: Vec::new(),
            strip_headers: DEFAULT_STRIP_HEADERS
                .iter()
                .map(|header: &&str| (*header).to_owned())
                .collect(),
            inject_headers: Vec::new(),
            marker_header: DEFAULT_SHADOW_MARKER_HEADER.to_owned(),
            target_header: DEFAULT_SHADOW_TARGET_HEADER.to_owned(),
            correlation_header: DEFAULT_SHADOW_CORRELATION_HEADER.to_owned(),
            source_correlation_header: DEFAULT_SOURCE_CORRELATION_HEADER.to_owned(),
        }
    }
}

/// Inherent implementation of [`ShadowEngineInner`].
impl ShadowEngineInner {
    /// Returns the active worker thread's cache-line-aligned telemetry stripe.
    ///
    /// # Returns
    ///
    /// - `&ShadowTelemetryStripe` - Reference to the current thread's telemetry stripe.
    #[inline(always)]
    fn stripe(&self) -> &ShadowTelemetryStripe {
        let Self { telemetry, .. } = self;
        &telemetry[current_telemetry_stripe()]
    }

    /// Reports whether `path` is eligible for shadowing under include/exclude scoping rules.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `path` is included and not excluded.
    #[inline(always)]
    fn matches_route(&self, path: &str) -> bool {
        let Self {
            include_prefixes,
            include_mask,
            include_has_root,
            include_min_len,
            exclude_small,
            exclude_set,
            exclude_exact_mask,
            exclude_exact_min_len,
            exclude_exact_max_len,
            exclude_prefixes,
            exclude_prefix_mask,
            exclude_prefix_has_root,
            exclude_prefix_min_len,
            ..
        } = self;
        let pb: &[u8] = path.as_bytes();
        let plen: usize = pb.len();
        let b1: u8 = if plen >= 2 { pb[1] } else { 0 };
        if !include_prefixes.is_empty() {
            if plen < *include_min_len || (!*include_has_root && !mask256_has(include_mask, b1)) {
                return false;
            }
            if !include_prefixes
                .iter()
                .any(|prefix: &String| matches_segment_prefix(path, prefix))
            {
                return false;
            }
        }
        if plen >= *exclude_exact_min_len
            && plen <= *exclude_exact_max_len
            && (plen == 1 || mask256_has(exclude_exact_mask, b1))
        {
            if let Some(set) = exclude_set {
                if set.contains(path) {
                    return false;
                }
            } else if exclude_small
                .iter()
                .any(|excluded: &String| excluded.len() == plen && excluded.as_str() == path)
            {
                return false;
            }
        }
        exclude_prefixes.is_empty()
            || plen < *exclude_prefix_min_len
            || (!*exclude_prefix_has_root && !mask256_has(exclude_prefix_mask, b1))
            || !exclude_prefixes
                .iter()
                .any(|prefix: &String| matches_segment_prefix(path, prefix))
    }

    /// Reports whether `headers` satisfy every configured `required_headers` cohort rule.
    ///
    /// # Arguments
    ///
    /// - `&RequestHeaders` - Incoming request headers.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when all required headers are present (and match exact values when specified).
    #[inline(always)]
    fn matches_required_headers(&self, headers: &RequestHeaders) -> bool {
        let Self {
            required_headers, ..
        } = self;
        for (req_name, expected_value) in required_headers.iter() {
            let Some(actual) = find_header_value_ci(headers, req_name) else {
                return false;
            };
            if let Some(expected) = expected_value
                && actual != expected.as_str()
            {
                return false;
            }
        }
        true
    }

    /// Scans `marker_header`, optional sampling header, `source_correlation_header`, and single required header in one length-prefiltered pass.
    ///
    /// # Arguments
    ///
    /// - `&'a RequestHeaders` - Incoming request headers.
    ///
    /// # Returns
    ///
    /// - `(bool, Option<&'a str>, Option<&'a str>, bool)` - `(has_marker, deterministic_header_val, source_correlation_val, single_req_ok)`.
    #[inline(always)]
    fn scan_hot_headers<'a>(
        &self,
        headers: &'a RequestHeaders,
    ) -> (bool, Option<&'a str>, Option<&'a str>, bool) {
        let Self {
            marker_header,
            sampling_strategy,
            source_correlation_header,
            required_headers,
            hot_hdr_len_mask,
            ..
        } = self;
        let single_req: Option<&CompiledHeaderFilter> = if required_headers.len() == 1 {
            Some(&required_headers[0])
        } else {
            None
        };
        if headers.is_empty() {
            return (false, None, None, single_req.is_none());
        }
        let sample_hdr: Option<&str> = match sampling_strategy {
            ShadowSamplingStrategy::DeterministicHeader(name) => Some(name.as_str()),
            ShadowSamplingStrategy::Random | ShadowSamplingStrategy::DeterministicPath => None,
        };
        if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
            let mb: &[u8] = marker_header.as_bytes();
            let mlen: usize = mb.len();
            let sb: &[u8] = sample_hdr.map_or(&[], str::as_bytes);
            let slen: usize = sb.len();
            let cb: &[u8] = source_correlation_header.as_bytes();
            let clen: usize = cb.len();
            let rb: &[u8] = single_req.map_or(&[], |(n, _): &CompiledHeaderFilter| n.as_bytes());
            let rlen: usize = rb.len();
            let mut sample_val: Option<&'a str> = None;
            let mut corr_val: Option<&'a str> = None;
            let mut req_ok: bool = single_req.is_none();
            for (name, values) in headers {
                let nb: &[u8] = name.as_bytes();
                let nlen: usize = nb.len();
                if (*hot_hdr_len_mask & len_mask_bit(nlen)) == 0 {
                    continue;
                }
                if nlen == mlen
                    && (nb == mb || name.eq_ignore_ascii_case(marker_header))
                    && !values.is_empty()
                {
                    return (true, None, None, false);
                }
                if let Some((rn, expected)) = single_req
                    && nlen == rlen
                    && (nb == rb || name.eq_ignore_ascii_case(rn))
                    && let Some(actual) = values.front()
                {
                    req_ok = expected
                        .as_ref()
                        .is_none_or(|exp: &String| actual.as_str() == exp.as_str());
                }
                if let Some(sh) = sample_hdr
                    && nlen == slen
                    && (nb == sb || name.eq_ignore_ascii_case(sh))
                {
                    sample_val = values.front().map(String::as_str);
                }
                if nlen == clen
                    && (nb == cb || name.eq_ignore_ascii_case(source_correlation_header))
                {
                    corr_val = values.front().map(String::as_str);
                }
            }
            return (false, sample_val, corr_val, req_ok);
        }
        let has_marker: bool = find_header_value_ci(headers, marker_header).is_some();
        if has_marker {
            return (true, None, None, false);
        }
        let req_ok: bool = match single_req {
            None => true,
            Some((rn, expected)) => {
                find_header_value_ci(headers, rn).is_some_and(|actual: &str| {
                    expected
                        .as_ref()
                        .is_none_or(|exp: &String| actual == exp.as_str())
                })
            }
        };
        let sample_val: Option<&'a str> =
            sample_hdr.and_then(|sh: &str| find_header_value_ci(headers, sh));
        let corr_val: Option<&'a str> = find_header_value_ci(headers, source_correlation_header);
        (false, sample_val, corr_val, req_ok)
    }

    /// Evaluates whether the current request falls within `sample_bps` using a pre-scanned sampling header value.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    /// - `Option<&str>` - Pre-scanned deterministic sampling header value, if any.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the request is selected for mirroring.
    #[inline(always)]
    fn should_sample_with_header(&self, request: &Request, sample_hdr_val: Option<&str>) -> bool {
        let Self {
            sample_bps,
            sampling_strategy,
            ..
        } = self;
        let rate: u16 = *sample_bps;
        if rate == 0 {
            return false;
        }
        if rate >= MAX_SAMPLE_BPS {
            return true;
        }
        let sample_word: u64 = match sampling_strategy {
            ShadowSamplingStrategy::Random => next_thread_random_u64(),
            ShadowSamplingStrategy::DeterministicPath => {
                hash_bytes_xxh3(request.get_path().as_bytes())
            }
            ShadowSamplingStrategy::DeterministicHeader(_) => {
                let key_bytes: &[u8] =
                    sample_hdr_val.map_or_else(|| request.get_path().as_bytes(), str::as_bytes);
                hash_bytes_xxh3(key_bytes)
            }
        };
        u64_to_bps_bucket(sample_word) < rate
    }

    /// Checks whether a request header should be stripped or overwritten during shadow transformation.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request header name.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the header must be omitted from the mirrored copy.
    #[inline(always)]
    fn should_strip_header(&self, name: &str) -> bool {
        let Self {
            strip_headers,
            strip_len_mask,
            strip_first_mask,
            target_header,
            correlation_header,
            ..
        } = self;
        let nb: &[u8] = name.as_bytes();
        if nb.is_empty()
            || (*strip_len_mask & len_mask_bit(nb.len())) == 0
            || (*strip_first_mask & first_byte_ci_mask_bit(nb[0])) == 0
        {
            return false;
        }
        if name.eq_ignore_ascii_case(target_header) || name.eq_ignore_ascii_case(correlation_header)
        {
            return true;
        }
        strip_headers
            .iter()
            .any(|strip: &String| strip.len() == nb.len() && strip.eq_ignore_ascii_case(name))
    }

    /// Constructs a sanitized and transformed [`ShadowRequest`] snapshot from `request`.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Eligible primary HTTP request.
    /// - `Option<&str>` - Pre-scanned source correlation header value, if present.
    ///
    /// # Returns
    ///
    /// - `ShadowRequest` - Owned shadow request ready for non-blocking queue dispatch.
    fn build_shadow_request(
        &self,
        request: &Request,
        source_corr_val: Option<&str>,
    ) -> ShadowRequest {
        let Self {
            target,
            inject_headers,
            marker_header,
            target_header,
            correlation_header,
            ..
        } = self;
        let correlation_id: String = match source_corr_val {
            Some(existing) if !existing.is_empty() => existing.to_owned(),
            _ => format_hex_u64(next_thread_random_u64()),
        };
        let req_headers: &RequestHeaders = request.get_headers();
        let mut headers: Vec<(String, String)> =
            Vec::with_capacity(req_headers.len() + inject_headers.len() + 3);
        for (name, values) in req_headers {
            if self.should_strip_header(name) {
                continue;
            }
            for value in values {
                headers.push((name.clone(), value.clone()));
            }
        }
        headers.push((marker_header.clone(), SHADOW_MARKER_VALUE.to_owned()));
        headers.push((target_header.clone(), target.clone()));
        headers.push((correlation_header.clone(), correlation_id.clone()));
        for (name, value) in inject_headers.iter() {
            headers.push((name.clone(), value.clone()));
        }
        ShadowRequest {
            target: target.clone(),
            method: request.get_method().clone(),
            path: request.get_path().clone(),
            query: serialize_query(request.get_querys()),
            headers,
            body: request.get_body().clone(),
            correlation_id,
        }
    }
}

/// Inherent implementation of [`ShadowEngine`].
impl ShadowEngine {
    /// Compiles and validates a [`ShadowConfig`] into a thread-safe [`ShadowEngine`].
    ///
    /// Validates target URI, route paths/prefixes, basis-point bounds, queue capacity, and all
    /// header names/values using 16-byte NEON/SSE2 (8-byte SWAR fallback) scanning.
    ///
    /// # Arguments
    ///
    /// - `ShadowConfig` - Shadowing policy configuration.
    ///
    /// # Returns
    ///
    /// - `Result<Self, ShadowError>` - Compiled shadow engine or validation error.
    pub fn compile(config: ShadowConfig) -> Result<Self, ShadowError> {
        Self::compile_inner(config, None)
    }

    /// Compiles a [`ShadowConfig`] with an optional non-blocking [`ShadowSink`] observer.
    ///
    /// # Arguments
    ///
    /// - `ShadowConfig` - Shadowing policy configuration.
    /// - `Arc<dyn ShadowSink>` - Non-blocking observer invoked for each prepared mirrored request.
    ///
    /// # Returns
    ///
    /// - `Result<Self, ShadowError>` - Compiled shadow engine or validation error.
    pub fn compile_with_sink(
        config: ShadowConfig,
        sink: Arc<dyn ShadowSink>,
    ) -> Result<Self, ShadowError> {
        Self::compile_inner(config, Some(sink))
    }

    /// Internal shared compiler validating all configuration invariants once at startup.
    ///
    /// # Arguments
    ///
    /// - `ShadowConfig` - Candidate shadowing configuration.
    /// - `Option<Arc<dyn ShadowSink>>` - Optional observer sink.
    ///
    /// # Returns
    ///
    /// - `Result<Self, ShadowError>` - Compiled shadow engine or validation error.
    fn compile_inner(
        config: ShadowConfig,
        sink: Option<Arc<dyn ShadowSink>>,
    ) -> Result<Self, ShadowError> {
        let ShadowConfig {
            mode,
            target,
            sample_bps,
            sampling_strategy,
            queue_capacity,
            max_body_bytes,
            allowed_methods,
            include_prefixes,
            exclude_paths,
            exclude_prefixes,
            required_headers,
            strip_headers,
            inject_headers,
            marker_header,
            target_header,
            correlation_header,
            source_correlation_header,
        } = config;
        if !is_valid_target(&target) {
            return Err(ShadowError::InvalidTarget(target));
        }
        if sample_bps > MAX_SAMPLE_BPS {
            return Err(ShadowError::InvalidSampleRate);
        }
        if queue_capacity == 0 {
            return Err(ShadowError::InvalidQueueCapacity);
        }
        let compiled_strategy: ShadowSamplingStrategy = match sampling_strategy {
            ShadowSamplingStrategy::DeterministicHeader(header_name) => {
                if !is_valid_header_name_simd(&header_name) {
                    return Err(ShadowError::InvalidHeaderName(header_name));
                }
                ShadowSamplingStrategy::DeterministicHeader(header_name.to_ascii_lowercase())
            }
            other => other,
        };
        let compiled_include_prefixes: Box<[String]> = compile_prefixes(&include_prefixes)?;
        let (include_mask, include_has_root, include_min_len): ([u64; 4], bool, usize) =
            build_prefix_prefilter(&compiled_include_prefixes);
        let (exclude_small, exclude_set): CompiledExcludePaths =
            compile_exclude_paths(&exclude_paths)?;
        let (exclude_exact_mask, exclude_exact_min_len, exclude_exact_max_len): (
            [u64; 4],
            usize,
            usize,
        ) = build_exact_prefilter(&exclude_paths);
        let compiled_exclude_prefixes: Box<[String]> = compile_prefixes(&exclude_prefixes)?;
        let (exclude_prefix_mask, exclude_prefix_has_root, exclude_prefix_min_len): (
            [u64; 4],
            bool,
            usize,
        ) = build_prefix_prefilter(&compiled_exclude_prefixes);
        let mut compiled_required: Vec<CompiledHeaderFilter> =
            Vec::with_capacity(required_headers.len());
        for (name, expected) in required_headers {
            if !is_valid_header_name_simd(&name) {
                return Err(ShadowError::InvalidHeaderName(name));
            }
            if let Some(ref val) = expected
                && !is_valid_header_value_simd(val)
            {
                return Err(ShadowError::InvalidHeaderValue(val.clone()));
            }
            compiled_required.push((name.to_ascii_lowercase(), expected));
        }
        let mut compiled_strip: Vec<String> = Vec::with_capacity(strip_headers.len());
        for name in strip_headers {
            if !is_valid_header_name_simd(&name) {
                return Err(ShadowError::InvalidHeaderName(name));
            }
            compiled_strip.push(name.to_ascii_lowercase());
        }
        let mut compiled_inject: Vec<(String, String)> = Vec::with_capacity(inject_headers.len());
        for (name, value) in inject_headers {
            if !is_valid_header_name_simd(&name) {
                return Err(ShadowError::InvalidHeaderName(name));
            }
            if !is_valid_header_value_simd(&value) {
                return Err(ShadowError::InvalidHeaderValue(value));
            }
            compiled_inject.push((name, value));
        }
        for header_name in [
            &marker_header,
            &target_header,
            &correlation_header,
            &source_correlation_header,
        ] {
            if !is_valid_header_name_simd(header_name) {
                return Err(ShadowError::InvalidHeaderName(header_name.clone()));
            }
        }
        let target_header_lower: String = target_header.to_ascii_lowercase();
        let correlation_header_lower: String = correlation_header.to_ascii_lowercase();
        let marker_header_lower: String = marker_header.to_ascii_lowercase();
        let source_corr_lower: String = source_correlation_header.to_ascii_lowercase();
        let mut strip_len_mask: u64 =
            len_mask_bit(target_header_lower.len()) | len_mask_bit(correlation_header_lower.len());
        let mut strip_first_mask: u64 = first_byte_ci_mask_bit(target_header_lower.as_bytes()[0])
            | first_byte_ci_mask_bit(correlation_header_lower.as_bytes()[0]);
        for name in &compiled_strip {
            strip_len_mask |= len_mask_bit(name.len());
            strip_first_mask |= first_byte_ci_mask_bit(name.as_bytes()[0]);
        }
        let mut hot_hdr_len_mask: u64 =
            len_mask_bit(marker_header_lower.len()) | len_mask_bit(source_corr_lower.len());
        if let ShadowSamplingStrategy::DeterministicHeader(ref sh) = compiled_strategy {
            hot_hdr_len_mask |= len_mask_bit(sh.len());
        }
        if compiled_required.len() == 1 {
            hot_hdr_len_mask |= len_mask_bit(compiled_required[0].0.len());
        }
        let (queue_tx, queue_rx): (Sender<ShadowRequest>, Receiver<ShadowRequest>) =
            mpsc::channel(queue_capacity);
        let telemetry: Box<[ShadowTelemetryStripe; TELEMETRY_STRIPE_COUNT]> =
            Box::new(from_fn(|_: usize| ShadowTelemetryStripe::default()));
        Ok(Self {
            inner: Arc::new(ShadowEngineInner {
                mode,
                target,
                sample_bps,
                sampling_strategy: compiled_strategy,
                queue_capacity,
                max_body_bytes,
                allowed_methods,
                include_prefixes: compiled_include_prefixes,
                include_mask,
                include_has_root,
                include_min_len,
                exclude_small,
                exclude_set,
                exclude_exact_mask,
                exclude_exact_min_len,
                exclude_exact_max_len,
                exclude_prefixes: compiled_exclude_prefixes,
                exclude_prefix_mask,
                exclude_prefix_has_root,
                exclude_prefix_min_len,
                required_headers: compiled_required.into_boxed_slice(),
                strip_headers: compiled_strip.into_boxed_slice(),
                strip_len_mask,
                strip_first_mask,
                hot_hdr_len_mask,
                inject_headers: compiled_inject.into_boxed_slice(),
                marker_header: marker_header_lower,
                target_header: target_header_lower,
                correlation_header: correlation_header_lower,
                source_correlation_header: source_corr_lower,
                queue_tx,
                queue_rx: Mutex::new(queue_rx),
                sink,
                telemetry,
            }),
        })
    }

    /// Evaluates one request synchronously with zero heap allocations on all bypassed/dry-run paths.
    ///
    /// Never blocks the primary request pipeline: when the bounded dispatch queue is full,
    /// the shadow copy is dropped immediately and `dropped_full` telemetry is incremented.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `ShadowDecision` - Shadowing outcome for this request.
    #[inline(always)]
    pub fn evaluate(&self, ctx: &mut Context) -> ShadowDecision {
        let Self { inner } = self;
        let stripe: &ShadowTelemetryStripe = inner.stripe();
        stripe.evaluated.fetch_add(1, Ordering::Relaxed);
        let request: &Request = ctx.get_request();
        let (has_marker, sample_hdr_val, source_corr_val, single_req_ok): (
            bool,
            Option<&str>,
            Option<&str>,
            bool,
        ) = inner.scan_hot_headers(request.get_headers());
        if has_marker {
            stripe.skipped_loop.fetch_add(1, Ordering::Relaxed);
            return ShadowDecision::SkippedLoop;
        }
        let method_bit: u16 = method_to_bit(request.get_method());
        if (inner.allowed_methods & method_bit) == 0 {
            stripe.skipped_method.fetch_add(1, Ordering::Relaxed);
            return ShadowDecision::SkippedMethod;
        }
        if !inner.matches_route(request.get_path()) {
            stripe.skipped_route.fetch_add(1, Ordering::Relaxed);
            return ShadowDecision::SkippedRoute;
        }
        let req_headers_ok: bool = if inner.required_headers.len() <= 1 {
            single_req_ok
        } else {
            inner.matches_required_headers(request.get_headers())
        };
        if !req_headers_ok {
            stripe.skipped_header.fetch_add(1, Ordering::Relaxed);
            return ShadowDecision::SkippedHeader;
        }
        if request.get_body().len() > inner.max_body_bytes {
            stripe
                .skipped_body_too_large
                .fetch_add(1, Ordering::Relaxed);
            return ShadowDecision::SkippedBodyTooLarge;
        }
        if !inner.should_sample_with_header(request, sample_hdr_val) {
            stripe.skipped_sample.fetch_add(1, Ordering::Relaxed);
            return ShadowDecision::SkippedSample;
        }
        match inner.mode {
            ShadowMode::DryRun => {
                stripe.mirrored.fetch_add(1, Ordering::Relaxed);
                ShadowDecision::DryRunMirrored
            }
            ShadowMode::Monitor => {
                stripe.mirrored.fetch_add(1, Ordering::Relaxed);
                let record: ShadowDecisionRecord = ShadowDecisionRecord {
                    decision: ShadowDecision::Monitored,
                    sample_bps: inner.sample_bps,
                };
                put_shadow_decision(ctx, record);
                ShadowDecision::Monitored
            }
            ShadowMode::Active => {
                if inner.queue_tx.capacity() == 0 {
                    stripe.dropped_full.fetch_add(1, Ordering::Relaxed);
                    return ShadowDecision::DroppedFull;
                }
                let shadow_req: ShadowRequest =
                    inner.build_shadow_request(request, source_corr_val);
                if let Some(ref sink) = inner.sink {
                    sink.on_shadow_request(&shadow_req);
                }
                match inner.queue_tx.try_send(shadow_req) {
                    Ok(()) => {
                        stripe.mirrored.fetch_add(1, Ordering::Relaxed);
                        ShadowDecision::Mirrored
                    }
                    Err(_) => {
                        stripe.dropped_full.fetch_add(1, Ordering::Relaxed);
                        ShadowDecision::DroppedFull
                    }
                }
            }
        }
    }

    /// Attempts to dequeue the next pending [`ShadowRequest`] without blocking.
    ///
    /// # Returns
    ///
    /// - `Option<ShadowRequest>` - Next queued shadow request, or `None` when empty.
    pub fn try_recv(&self) -> Option<ShadowRequest> {
        let Self { inner } = self;
        let mut guard: MutexGuard<'_, Receiver<ShadowRequest>> = inner
            .queue_rx
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.try_recv().ok()
    }

    /// Drains up to `max_items` queued [`ShadowRequest`] entries without blocking.
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum number of queued items to drain.
    ///
    /// # Returns
    ///
    /// - `Vec<ShadowRequest>` - Drained shadow requests in FIFO order.
    pub fn drain_batch(&self, max_items: usize) -> Vec<ShadowRequest> {
        let Self { inner } = self;
        let mut guard: MutexGuard<'_, Receiver<ShadowRequest>> = inner
            .queue_rx
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut batch: Vec<ShadowRequest> = Vec::with_capacity(max_items.min(inner.queue_capacity));
        while batch.len() < max_items {
            match guard.try_recv() {
                Ok(item) => batch.push(item),
                Err(_) => break,
            }
        }
        batch
    }

    /// Reports the approximate number of queued [`ShadowRequest`] entries currently waiting.
    ///
    /// # Returns
    ///
    /// - `usize` - Occupied queue slots (`<= queue_capacity()`).
    #[inline(always)]
    pub fn queue_len(&self) -> usize {
        let Self { inner } = self;
        inner
            .queue_capacity
            .saturating_sub(inner.queue_tx.capacity())
    }

    /// Reports the configured bounded dispatch queue capacity.
    ///
    /// # Returns
    ///
    /// - `usize` - Maximum queue capacity.
    #[inline(always)]
    pub fn queue_capacity(&self) -> usize {
        let Self { inner } = self;
        inner.queue_capacity
    }

    /// Aggregates a point-in-time [`ShadowMetricsSnapshot`] across all 32 telemetry stripes.
    ///
    /// # Returns
    ///
    /// - `ShadowMetricsSnapshot` - Aggregated shadow telemetry counters.
    pub fn metrics(&self) -> ShadowMetricsSnapshot {
        let Self { inner } = self;
        let mut snap: ShadowMetricsSnapshot = ShadowMetricsSnapshot::default();
        for stripe in inner.telemetry.iter() {
            snap.evaluated += stripe.evaluated.load(Ordering::Relaxed);
            snap.mirrored += stripe.mirrored.load(Ordering::Relaxed);
            snap.dropped_full += stripe.dropped_full.load(Ordering::Relaxed);
            snap.skipped_sample += stripe.skipped_sample.load(Ordering::Relaxed);
            snap.skipped_route += stripe.skipped_route.load(Ordering::Relaxed);
            snap.skipped_method += stripe.skipped_method.load(Ordering::Relaxed);
            snap.skipped_header += stripe.skipped_header.load(Ordering::Relaxed);
            snap.skipped_body_too_large += stripe.skipped_body_too_large.load(Ordering::Relaxed);
            snap.skipped_loop += stripe.skipped_loop.load(Ordering::Relaxed);
        }
        snap
    }

    /// Resets all 32 atomic telemetry stripes back to zero.
    pub fn reset_metrics(&self) {
        let Self { inner } = self;
        for stripe in inner.telemetry.iter() {
            stripe.evaluated.store(0, Ordering::Relaxed);
            stripe.mirrored.store(0, Ordering::Relaxed);
            stripe.dropped_full.store(0, Ordering::Relaxed);
            stripe.skipped_sample.store(0, Ordering::Relaxed);
            stripe.skipped_route.store(0, Ordering::Relaxed);
            stripe.skipped_method.store(0, Ordering::Relaxed);
            stripe.skipped_header.store(0, Ordering::Relaxed);
            stripe.skipped_body_too_large.store(0, Ordering::Relaxed);
            stripe.skipped_loop.store(0, Ordering::Relaxed);
        }
    }
}

/// Inherent implementation of [`ShadowPlugin`].
impl ShadowPlugin {
    /// Installs a pre-compiled [`ShadowEngine`] into the global `OnceLock`.
    ///
    /// # Arguments
    ///
    /// - `ShadowEngine` - Compiled shadow engine to register.
    ///
    /// # Returns
    ///
    /// - `Result<ShadowEngine, ShadowError>` - Installed engine handle or `AlreadyInitialized`.
    fn install_global(engine: ShadowEngine) -> Result<ShadowEngine, ShadowError> {
        SHADOW_ENGINE
            .set(engine.clone())
            .map_err(|_: ShadowEngine| ShadowError::AlreadyInitialized)?;
        Ok(engine)
    }

    /// Installs the global [`ShadowEngine`] once before [`Server::run`](hyperlane::Server::run).
    ///
    /// # Arguments
    ///
    /// - `ShadowConfig` - Validated traffic shadowing configuration.
    ///
    /// # Returns
    ///
    /// - `Result<ShadowEngine, ShadowError>` - Cloned handle to the installed engine or an error.
    pub fn init(config: ShadowConfig) -> Result<ShadowEngine, ShadowError> {
        Self::install_global(ShadowEngine::compile(config)?)
    }

    /// Installs the global [`ShadowEngine`] with a custom [`ShadowSink`] observer.
    ///
    /// # Arguments
    ///
    /// - `ShadowConfig` - Validated traffic shadowing configuration.
    /// - `Arc<dyn ShadowSink>` - Non-blocking observer sink.
    ///
    /// # Returns
    ///
    /// - `Result<ShadowEngine, ShadowError>` - Cloned handle to the installed engine or an error.
    pub fn init_with_sink(
        config: ShadowConfig,
        sink: Arc<dyn ShadowSink>,
    ) -> Result<ShadowEngine, ShadowError> {
        Self::install_global(ShadowEngine::compile_with_sink(config, sink)?)
    }

    /// Returns a reference to the globally installed [`ShadowEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<&'static ShadowEngine>` - Installed engine reference, or `None`.
    #[inline(always)]
    pub fn engine() -> Option<&'static ShadowEngine> {
        SHADOW_ENGINE.get()
    }

    /// Reports whether [`ShadowPlugin::init`] has been called.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the global shadow engine is installed.
    #[inline(always)]
    pub fn is_initialized() -> bool {
        SHADOW_ENGINE.get().is_some()
    }

    /// Returns aggregated telemetry for the global shadow engine, if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<ShadowMetricsSnapshot>` - Telemetry snapshot, or `None` when uninitialized.
    #[inline(always)]
    pub fn metrics() -> Option<ShadowMetricsSnapshot> {
        SHADOW_ENGINE.get().map(ShadowEngine::metrics)
    }

    /// Reads the [`ShadowDecisionRecord`] stored in `ctx` under [`ATTR_SHADOW_DECISION`], if any.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Request context inspected in `Monitor` mode.
    ///
    /// # Returns
    ///
    /// - `Option<ShadowDecisionRecord>` - Recorded decision metadata, if present.
    #[inline(always)]
    pub fn decision(ctx: &Context) -> Option<ShadowDecisionRecord> {
        read_shadow_decision(ctx)
    }
}

/// Implements [`ServerHook`] for [`ShadowHook`] with a zero-future synchronous fast path.
impl ServerHook for ShadowHook {
    /// Instantiates [`ShadowHook`] for async fallback invocations.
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

    /// Evaluates traffic shadowing and always returns [`Status::Continue`] so primary traffic is never blocked.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always [`Status::Continue`].
    async fn handle(self, _: &mut Stream, ctx: &mut Context) -> Status {
        if let Some(engine) = SHADOW_ENGINE.get() {
            let _: ShadowDecision = engine.evaluate(ctx);
        }
        Status::Continue
    }

    /// Zero-future synchronous fast path executing directly inline without state-machine overhead.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        if let Some(engine) = SHADOW_ENGINE.get() {
            let _: ShadowDecision = engine.evaluate(ctx);
        }
        Some(Status::Continue)
    }
}
