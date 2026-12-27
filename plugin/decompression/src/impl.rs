use super::*;

/// Implements [`Display`] for [`DecompressionError`].
impl Display for DecompressionError {
    /// Formats a human-readable diagnostic message for the decompression configuration error.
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
            Self::InvalidMaxBytes => f.write_str(ERR_INVALID_MAX_BYTES),
            Self::InvalidChainDepth => f.write_str(ERR_INVALID_CHAIN_DEPTH),
            Self::AlreadyInitialized => f.write_str(ERR_ALREADY_INITIALIZED),
        }
    }
}

/// Implements [`Error`] for [`DecompressionError`].
impl Error for DecompressionError {}

/// Implements [`Default`] for [`DecompressionConfig`].
impl Default for DecompressionConfig {
    /// Returns a production-safe default [`DecompressionConfig`] (`16 MiB` cap, `100x` ratio, depth `3`, all codecs enabled).
    ///
    /// # Returns
    ///
    /// - `Self` - Default decompression configuration.
    fn default() -> Self {
        Self {
            mode: DecompressionMode::Enforce,
            initially_enabled: true,
            max_decompressed_bytes: DEFAULT_MAX_DECOMPRESSED_BYTES,
            max_expansion_ratio: DEFAULT_MAX_EXPANSION_RATIO,
            ratio_exempt_bytes: DEFAULT_RATIO_EXEMPT_BYTES,
            max_chain_depth: DEFAULT_MAX_CHAIN_DEPTH,
            enable_gzip: true,
            enable_deflate: true,
            enable_brotli: true,
            enable_zstd: true,
            allowed_methods: METHOD_MASK_ALL,
            include_prefixes: Vec::new(),
            exclude_paths: Vec::new(),
            exclude_prefixes: Vec::new(),
            error_content_type: DEFAULT_ERROR_CONTENT_TYPE.to_owned(),
            zip_bomb_body: DEFAULT_ZIP_BOMB_BODY.to_owned(),
            unsupported_body: DEFAULT_UNSUPPORTED_ENCODING_BODY.to_owned(),
            corrupt_body: DEFAULT_CORRUPT_BODY.to_owned(),
            diagnostic_header: String::new(),
        }
    }
}

/// Fluent builder helpers for [`DecompressionConfig`].
impl DecompressionConfig {
    /// Sets the operating mode (`Enforce` or `Monitor`).
    ///
    /// # Arguments
    ///
    /// - `DecompressionMode` - Target operating mode.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_mode(mut self, mode: DecompressionMode) -> Self {
        self.set_mode(mode);
        self
    }

    /// Sets the initial runtime kill-switch state.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to start armed, `false` to start bypassed.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_initially_enabled(mut self, enabled: bool) -> Self {
        self.set_initially_enabled(enabled);
        self
    }

    /// Sets the hard maximum decompressed body size in bytes (`>= 1`).
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum decompressed bytes permitted.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_decompressed_bytes(mut self, max_bytes: usize) -> Self {
        self.set_max_decompressed_bytes(max_bytes);
        self
    }

    /// Sets the maximum expansion ratio (`0` disables ratio capping).
    ///
    /// # Arguments
    ///
    /// - `u32` - Maximum allowed `decompressed / compressed` multiplier.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_expansion_ratio(mut self, ratio: u32) -> Self {
        self.set_max_expansion_ratio(ratio);
        self
    }

    /// Sets the minimum output byte floor below which expansion-ratio checks are waived.
    ///
    /// # Arguments
    ///
    /// - `usize` - Ratio-exempt output byte threshold.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_ratio_exempt_bytes(mut self, bytes: usize) -> Self {
        self.set_ratio_exempt_bytes(bytes);
        self
    }

    /// Sets the maximum number of chained `Content-Encoding` layers (`1..=8`).
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum permitted encoding chain depth.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_chain_depth(mut self, depth: usize) -> Self {
        self.set_max_chain_depth(depth);
        self
    }

    /// Enables or disables `gzip`, `deflate`, `br`, and `zstd` codecs.
    ///
    /// # Arguments
    ///
    /// - `bool` - Enable `gzip` / `x-gzip`.
    /// - `bool` - Enable `deflate`.
    /// - `bool` - Enable `br` (Brotli).
    /// - `bool` - Enable `zstd` (Zstandard).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_codecs(mut self, gzip: bool, deflate: bool, brotli: bool, zstd: bool) -> Self {
        self.set_enable_gzip(gzip)
            .set_enable_deflate(deflate)
            .set_enable_brotli(brotli)
            .set_enable_zstd(zstd);
        self
    }

    /// Restricts decompression to HTTP methods matching `allowed_methods`.
    ///
    /// # Arguments
    ///
    /// - `u16` - Bitmask composed from `METHOD_BIT_*` flags.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_allowed_methods(mut self, allowed_methods: u16) -> Self {
        self.set_allowed_methods(allowed_methods);
        self
    }

    /// Sets the optional diagnostic response header name stamped on rejections.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Header name (empty disables stamping).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_diagnostic_header(mut self, header: impl Into<String>) -> Self {
        self.set_diagnostic_header(header.into());
        self
    }
}

/// Inherent implementation of [`DecompressionEngineInner`].
impl DecompressionEngineInner {
    /// Returns the worker-local cache-line-aligned atomic telemetry stripe.
    ///
    /// # Returns
    ///
    /// - `&DecompressionTelemetryStripe` - Reference to the current thread's stripe.
    #[inline(always)]
    pub(crate) fn stripe(&self) -> &DecompressionTelemetryStripe {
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
    /// - `bool` - `true` when `path` is eligible for decompression.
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
            has_root_exclude,
            has_exclusions,
            ..
        } = self;
        let pb: &[u8] = path.as_bytes();
        if *has_exclusions
            && (*has_root_exclude || (pb.len() >= 2 && mask256_contains(exclude_first_mask, pb[1])))
        {
            if !exclude_small.is_empty() {
                for exact in exclude_small.iter() {
                    if exact == path {
                        return false;
                    }
                }
            } else if let Some(set) = exclude_set
                && set.contains(path)
            {
                return false;
            }
            for prefix in exclude_prefixes.iter() {
                if path_matches_prefix(path, prefix) {
                    return false;
                }
            }
        }
        if include_prefixes.is_empty() {
            return true;
        }
        if pb.len() < *include_min_len
            || (!*has_root_include && !mask256_contains(include_first_mask, pb[1]))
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

    /// Records the rejection counter for `reason` in the active thread's telemetry stripe.
    ///
    /// # Arguments
    ///
    /// - `DecompressionRejectReason` - Rejection classification.
    #[inline(always)]
    pub(crate) fn record_rejection(&self, reason: DecompressionRejectReason) {
        let stripe: &DecompressionTelemetryStripe = self.stripe();
        match reason {
            DecompressionRejectReason::ZipBomb => {
                stripe.rejected_zip_bomb.fetch_add(1, Ordering::Relaxed);
            }
            DecompressionRejectReason::UnsupportedEncoding => {
                stripe.rejected_unsupported.fetch_add(1, Ordering::Relaxed);
            }
            DecompressionRejectReason::CorruptPayload => {
                stripe.rejected_corrupt.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Emits a non-blocking [`DecompressionEvent`] to the registered [`DecompressionObserver`], if any.
    ///
    /// # Arguments
    ///
    /// - `DecompressionDecision` - Decision produced for the request.
    /// - `&Request` - Active HTTP request.
    /// - `usize` - Original compressed body length.
    /// - `usize` - Decompressed body length.
    #[inline(always)]
    pub(crate) fn notify_observer(
        &self,
        decision: DecompressionDecision,
        request: &Request,
        bytes_in: usize,
        bytes_out: usize,
    ) {
        let Self { observer, .. } = self;
        if let Some(obs) = observer {
            let event: DecompressionEvent = DecompressionEvent {
                decision,
                path: request.get_path().clone(),
                method: request.get_method().clone(),
                bytes_in,
                bytes_out,
            };
            obs.on_decompression_event(&event);
        }
    }
}

/// Inherent implementation of [`DecompressionEngine`].
impl DecompressionEngine {
    /// Validates and compiles a [`DecompressionConfig`] into a lock-free runtime [`DecompressionEngine`].
    ///
    /// # Arguments
    ///
    /// - `DecompressionConfig` - Configuration to validate and compile.
    ///
    /// # Returns
    ///
    /// - `Result<Self, DecompressionError>` - Compiled decompression engine or a validation error.
    pub fn compile(config: DecompressionConfig) -> Result<Self, DecompressionError> {
        Self::compile_inner(config, None)
    }

    /// Validates and compiles a [`DecompressionConfig`] with a non-blocking [`DecompressionObserver`].
    ///
    /// # Arguments
    ///
    /// - `DecompressionConfig` - Configuration to validate and compile.
    /// - `Arc<dyn DecompressionObserver>` - Non-blocking observer invoked on decompression outcomes.
    ///
    /// # Returns
    ///
    /// - `Result<Self, DecompressionError>` - Compiled decompression engine or a validation error.
    pub fn compile_with_observer(
        config: DecompressionConfig,
        observer: Arc<dyn DecompressionObserver>,
    ) -> Result<Self, DecompressionError> {
        Self::compile_inner(config, Some(observer))
    }

    /// Shared compiler validating every limit, SIMD-checking header names/values, and freezing wire responses.
    ///
    /// # Arguments
    ///
    /// - `DecompressionConfig` - Configuration to validate and compile.
    /// - `Option<Arc<dyn DecompressionObserver>>` - Optional non-blocking observer.
    ///
    /// # Returns
    ///
    /// - `Result<Self, DecompressionError>` - Compiled engine or validation error.
    fn compile_inner(
        config: DecompressionConfig,
        observer: Option<Arc<dyn DecompressionObserver>>,
    ) -> Result<Self, DecompressionError> {
        if config.get_max_decompressed_bytes() == 0 {
            return Err(DecompressionError::InvalidMaxBytes);
        }
        let max_chain_depth: usize = config.get_max_chain_depth();
        if max_chain_depth == 0 || max_chain_depth > MAX_ALLOWED_CHAIN_DEPTH {
            return Err(DecompressionError::InvalidChainDepth);
        }
        let include_prefixes: Box<[String]> = compile_prefixes(config.get_include_prefixes())?;
        let (include_first_mask, has_root_include, include_min_len): ([u64; 4], bool, usize) =
            build_prefix_filter_meta(&include_prefixes);
        let (exclude_small, exclude_set): CompiledExcludePaths =
            compile_exclude_paths(config.get_exclude_paths())?;
        let exclude_prefixes: Box<[String]> = compile_prefixes(config.get_exclude_prefixes())?;
        let mut all_excl: Vec<String> =
            Vec::with_capacity(config.get_exclude_paths().len() + exclude_prefixes.len());
        all_excl.extend(config.get_exclude_paths().iter().cloned());
        all_excl.extend(exclude_prefixes.iter().cloned());
        let (exclude_first_mask, has_root_exclude, _): ([u64; 4], bool, usize) =
            build_prefix_filter_meta(&all_excl);
        let has_exclusions: bool =
            !exclude_small.is_empty() || exclude_set.is_some() || !exclude_prefixes.is_empty();
        let error_content_type: &str = config.get_error_content_type().as_str();
        if error_content_type.is_empty() || !is_valid_header_value_simd(error_content_type) {
            return Err(DecompressionError::InvalidHeaderValue(
                error_content_type.to_owned(),
            ));
        }
        let diagnostic_header: &str = config.get_diagnostic_header().as_str();
        if !diagnostic_header.is_empty() && !is_valid_header_name_simd(diagnostic_header) {
            return Err(DecompressionError::InvalidHeaderName(
                diagnostic_header.to_owned(),
            ));
        }
        let zip_bomb_body: Box<[u8]> = config.get_zip_bomb_body().as_bytes().into();
        let unsupported_body: Box<[u8]> = config.get_unsupported_body().as_bytes().into();
        let corrupt_body: Box<[u8]> = config.get_corrupt_body().as_bytes().into();
        let prebuilt_413_wire: Box<[u8]> = build_frozen_reject_wire(
            DecompressionRejectReason::ZipBomb,
            error_content_type,
            &zip_bomb_body,
            diagnostic_header,
            false,
        );
        let prebuilt_413_head_wire: Box<[u8]> = build_frozen_reject_wire(
            DecompressionRejectReason::ZipBomb,
            error_content_type,
            &zip_bomb_body,
            diagnostic_header,
            true,
        );
        let prebuilt_415_wire: Box<[u8]> = build_frozen_reject_wire(
            DecompressionRejectReason::UnsupportedEncoding,
            error_content_type,
            &unsupported_body,
            diagnostic_header,
            false,
        );
        let prebuilt_415_head_wire: Box<[u8]> = build_frozen_reject_wire(
            DecompressionRejectReason::UnsupportedEncoding,
            error_content_type,
            &unsupported_body,
            diagnostic_header,
            true,
        );
        let prebuilt_400_wire: Box<[u8]> = build_frozen_reject_wire(
            DecompressionRejectReason::CorruptPayload,
            error_content_type,
            &corrupt_body,
            diagnostic_header,
            false,
        );
        let prebuilt_400_head_wire: Box<[u8]> = build_frozen_reject_wire(
            DecompressionRejectReason::CorruptPayload,
            error_content_type,
            &corrupt_body,
            diagnostic_header,
            true,
        );
        let telemetry: Box<[DecompressionTelemetryStripe; TELEMETRY_STRIPE_COUNT]> =
            Box::new(from_fn(|_: usize| DecompressionTelemetryStripe::default()));
        Ok(Self {
            inner: Arc::new(DecompressionEngineInner {
                mode: config.get_mode(),
                enabled: AtomicBool::new(config.get_initially_enabled()),
                max_decompressed_bytes: config.get_max_decompressed_bytes(),
                max_expansion_ratio: config.get_max_expansion_ratio(),
                ratio_exempt_bytes: config.get_ratio_exempt_bytes(),
                max_chain_depth,
                enable_gzip: config.get_enable_gzip(),
                enable_deflate: config.get_enable_deflate(),
                enable_brotli: config.get_enable_brotli(),
                enable_zstd: config.get_enable_zstd(),
                allowed_methods: config.get_allowed_methods(),
                include_prefixes,
                include_first_mask,
                has_root_include,
                include_min_len,
                exclude_small,
                exclude_set,
                exclude_prefixes,
                exclude_first_mask,
                has_root_exclude,
                has_exclusions,
                error_content_type: error_content_type.to_owned(),
                zip_bomb_body,
                unsupported_body,
                corrupt_body,
                diagnostic_header: diagnostic_header.to_owned(),
                prebuilt_413_wire,
                prebuilt_413_head_wire,
                prebuilt_415_wire,
                prebuilt_415_head_wire,
                prebuilt_400_wire,
                prebuilt_400_head_wire,
                observer,
                telemetry,
            }),
        })
    }

    /// Arms the lock-free runtime kill-switch so decompression is active.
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

    /// Reports whether the runtime kill-switch is currently armed.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when active, `false` when bypassed.
    #[inline(always)]
    pub fn is_enabled(&self) -> bool {
        let Self { inner } = self;
        inner.enabled.load(Ordering::Acquire)
    }

    /// Evaluates and optionally decompresses `ctx`'s request body in place with zero allocations on bypass.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `DecompressionDecision` - Outcome for this request.
    #[inline(always)]
    pub fn evaluate_request(&self, ctx: &mut Context) -> DecompressionDecision {
        let Self { inner } = self;
        let stripe: &DecompressionTelemetryStripe = inner.stripe();
        if !inner.enabled.load(Ordering::Relaxed) {
            stripe.skipped.fetch_add(1, Ordering::Relaxed);
            return DecompressionDecision::BypassedKillSwitch;
        }
        let req: &Request = ctx.get_request();
        if req.get_body().is_empty() || req.get_headers().is_empty() {
            stripe.skipped.fetch_add(1, Ordering::Relaxed);
            return DecompressionDecision::Skipped;
        }
        if (method_to_bit(req.get_method()) & inner.allowed_methods) == 0 {
            stripe.skipped.fetch_add(1, Ordering::Relaxed);
            return DecompressionDecision::Skipped;
        }
        if !inner.matches_route(req.get_path().as_str()) {
            stripe.skipped.fetch_add(1, Ordering::Relaxed);
            return DecompressionDecision::Skipped;
        }
        let headers: &RequestHeaders = req.get_headers();
        let (exact_vals, has_mixed_case): (Option<&VecDeque<String>>, bool) =
            scan_content_encoding_presence(headers);
        if exact_vals.is_none() && !has_mixed_case {
            stripe.skipped.fetch_add(1, Ordering::Relaxed);
            return DecompressionDecision::Skipped;
        }
        let exact_lowercase_only: bool = exact_vals.is_some() && !has_mixed_case;
        let enabled: (bool, bool, bool, bool) = (
            inner.enable_gzip,
            inner.enable_deflate,
            inner.enable_brotli,
            inner.enable_zstd,
        );
        let chain_result: Result<EncodingChain, DecompressionRejectReason> = if let Some(vals) =
            exact_vals
            && !has_mixed_case
        {
            let mut chain: [Option<DecompressionEncoding>; MAX_ALLOWED_CHAIN_DEPTH] =
                [None; MAX_ALLOWED_CHAIN_DEPTH];
            let mut depth: usize = 0;
            parse_content_encoding_values(
                vals,
                inner.max_chain_depth,
                enabled,
                &mut chain,
                &mut depth,
            )
            .map(|()| (chain, depth))
        } else {
            parse_content_encoding_chain(headers, inner.max_chain_depth, enabled)
        };
        self.process_compressed_request(ctx, chain_result, exact_lowercase_only)
    }

    /// Slow path executing bounded streaming decompression and updating request headers and telemetry.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context containing a non-empty body and `Content-Encoding` header.
    /// - `Result<EncodingChain, DecompressionRejectReason>` - Pre-parsed encoding chain result.
    /// - `bool` - Whether only the canonical lowercase `content-encoding` header key is present.
    ///
    /// # Returns
    ///
    /// - `DecompressionDecision` - Final decompression or rejection decision.
    fn process_compressed_request(
        &self,
        ctx: &mut Context,
        chain_result: Result<EncodingChain, DecompressionRejectReason>,
        exact_lowercase_only: bool,
    ) -> DecompressionDecision {
        let Self { inner } = self;
        let stripe: &DecompressionTelemetryStripe = inner.stripe();
        let bytes_in: usize = ctx.get_request().get_body().len();
        let chain: EncodingChain = match chain_result {
            Ok(chain) => chain,
            Err(reason) => {
                inner.record_rejection(reason);
                return self.finalize_rejection(ctx, reason, bytes_in, 0);
            }
        };
        let depth: usize = chain.1;
        if depth == 0 {
            stripe.skipped.fetch_add(1, Ordering::Relaxed);
            return DecompressionDecision::Skipped;
        }
        let limit: usize = compute_effective_limit(
            bytes_in,
            inner.max_decompressed_bytes,
            inner.max_expansion_ratio,
            inner.ratio_exempt_bytes,
        );
        match decompress_chain(ctx.get_request().get_body().as_slice(), &chain, limit) {
            Ok(decoded) => {
                let bytes_out: usize = decoded.len();
                stripe.decompressed.fetch_add(1, Ordering::Relaxed);
                stripe
                    .bytes_in
                    .fetch_add(bytes_in as u64, Ordering::Relaxed);
                stripe
                    .bytes_out
                    .fetch_add(bytes_out as u64, Ordering::Relaxed);
                match inner.mode {
                    DecompressionMode::Enforce => {
                        let req_mut: &mut Request = ctx.get_mut_request();
                        req_mut.set_body(decoded);
                        rewrite_decompressed_headers_fast(
                            req_mut.get_mut_headers(),
                            bytes_out,
                            exact_lowercase_only,
                        );
                        let decision: DecompressionDecision = DecompressionDecision::Decompressed;
                        inner.notify_observer(decision, ctx.get_request(), bytes_in, bytes_out);
                        store_decision_record(
                            ctx,
                            DecompressionDecisionRecord {
                                decision,
                                bytes_in,
                                bytes_out,
                                layers: depth,
                            },
                        );
                        decision
                    }
                    DecompressionMode::Monitor => {
                        let decision: DecompressionDecision =
                            DecompressionDecision::Monitored(None);
                        inner.notify_observer(decision, ctx.get_request(), bytes_in, bytes_out);
                        store_decision_record(
                            ctx,
                            DecompressionDecisionRecord {
                                decision,
                                bytes_in,
                                bytes_out,
                                layers: depth,
                            },
                        );
                        decision
                    }
                }
            }
            Err(reason) => {
                inner.record_rejection(reason);
                self.finalize_rejection(ctx, reason, bytes_in, depth)
            }
        }
    }

    /// Records decision attributes and notifies observers when decompression fails in `Enforce` or `Monitor` mode.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    /// - `DecompressionRejectReason` - Rejection classification.
    /// - `usize` - Original compressed body length.
    /// - `usize` - Number of parsed encoding layers.
    ///
    /// # Returns
    ///
    /// - `DecompressionDecision` - `Rejected(reason)` in `Enforce` mode, or `Monitored(Some(reason))` in `Monitor` mode.
    fn finalize_rejection(
        &self,
        ctx: &mut Context,
        reason: DecompressionRejectReason,
        bytes_in: usize,
        layers: usize,
    ) -> DecompressionDecision {
        let Self { inner } = self;
        let decision: DecompressionDecision = match inner.mode {
            DecompressionMode::Enforce => DecompressionDecision::Rejected(reason),
            DecompressionMode::Monitor => DecompressionDecision::Monitored(Some(reason)),
        };
        inner.notify_observer(decision, ctx.get_request(), bytes_in, 0);
        store_decision_record(
            ctx,
            DecompressionDecisionRecord {
                decision,
                bytes_in,
                bytes_out: 0,
                layers,
            },
        );
        decision
    }

    /// Sends the frozen HTTP/1.1 rejection wire response (or native H2/H3/HEAD fallback) onto `stream`.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    /// - `DecompressionRejectReason` - Rejection classification selecting `413`, `415`, or `400`.
    pub async fn write_reject_response(
        &self,
        stream: &mut Stream,
        ctx: &mut Context,
        reason: DecompressionRejectReason,
    ) {
        let Self { inner } = self;
        let is_head: bool = ctx.get_request().get_method().is_head();
        if ctx.get_request().get_version().is_http1_1() {
            let wire: &[u8] = match (reason, is_head) {
                (DecompressionRejectReason::ZipBomb, false) => inner.prebuilt_413_wire.as_ref(),
                (DecompressionRejectReason::ZipBomb, true) => inner.prebuilt_413_head_wire.as_ref(),
                (DecompressionRejectReason::UnsupportedEncoding, false) => {
                    inner.prebuilt_415_wire.as_ref()
                }
                (DecompressionRejectReason::UnsupportedEncoding, true) => {
                    inner.prebuilt_415_head_wire.as_ref()
                }
                (DecompressionRejectReason::CorruptPayload, false) => {
                    inner.prebuilt_400_wire.as_ref()
                }
                (DecompressionRejectReason::CorruptPayload, true) => {
                    inner.prebuilt_400_head_wire.as_ref()
                }
            };
            let _: Result<(), ResponseError> = stream.try_send(wire).await;
            return;
        }
        let body: &[u8] = match reason {
            DecompressionRejectReason::ZipBomb => inner.zip_bomb_body.as_ref(),
            DecompressionRejectReason::UnsupportedEncoding => inner.unsupported_body.as_ref(),
            DecompressionRejectReason::CorruptPayload => inner.corrupt_body.as_ref(),
        };
        let resp: &mut Response = ctx.get_mut_response();
        resp.set_status_code(reject_http_status(reason).code())
            .set_header(CONTENT_TYPE, inner.error_content_type.as_str())
            .set_body(body);
        if !inner.diagnostic_header.is_empty() {
            resp.set_header(inner.diagnostic_header.as_str(), reject_label(reason));
        }
        let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
    }

    /// Executes the synchronous request fast path, returning `None` only when an async error response is needed.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when bypassed or decompressed, or `None` on rejection.
    #[inline(always)]
    pub(crate) fn try_handle_request_sync(&self, ctx: &mut Context) -> Option<Status> {
        match self.evaluate_request(ctx) {
            DecompressionDecision::Rejected(reason) => {
                put_pending_reject(ctx, reason);
                None
            }
            _ => Some(Status::Continue),
        }
    }

    /// Executes any pending or freshly evaluated async rejection response on this engine.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - [`Status::Reject`] after sending a rejection response, or [`Status::Continue`].
    pub(crate) async fn handle_request_async(
        &self,
        stream: &mut Stream,
        ctx: &mut Context,
    ) -> Status {
        let pending: Option<DecompressionRejectReason> = take_pending_reject(ctx);
        let reason: Option<DecompressionRejectReason> = if pending.is_some() {
            pending
        } else {
            match self.evaluate_request(ctx) {
                DecompressionDecision::Rejected(reason) => Some(reason),
                _ => None,
            }
        };
        match reason {
            Some(reason) => {
                self.write_reject_response(stream, ctx, reason).await;
                Status::Reject
            }
            None => Status::Continue,
        }
    }

    /// Aggregates a point-in-time [`DecompressionMetricsSnapshot`] across all 32 atomic telemetry stripes.
    ///
    /// # Returns
    ///
    /// - `DecompressionMetricsSnapshot` - Aggregated decompression telemetry counters.
    pub fn metrics(&self) -> DecompressionMetricsSnapshot {
        let Self { inner } = self;
        let mut snap: DecompressionMetricsSnapshot = DecompressionMetricsSnapshot::default();
        for stripe in inner.telemetry.iter() {
            snap.decompressed += stripe.decompressed.load(Ordering::Relaxed);
            snap.rejected_zip_bomb += stripe.rejected_zip_bomb.load(Ordering::Relaxed);
            snap.rejected_unsupported += stripe.rejected_unsupported.load(Ordering::Relaxed);
            snap.rejected_corrupt += stripe.rejected_corrupt.load(Ordering::Relaxed);
            snap.bytes_in += stripe.bytes_in.load(Ordering::Relaxed);
            snap.bytes_out += stripe.bytes_out.load(Ordering::Relaxed);
            snap.skipped += stripe.skipped.load(Ordering::Relaxed);
        }
        snap
    }

    /// Resets all 32 atomic telemetry stripes back to zero.
    pub fn reset_metrics(&self) {
        let Self { inner } = self;
        for stripe in inner.telemetry.iter() {
            stripe.decompressed.store(0, Ordering::Relaxed);
            stripe.rejected_zip_bomb.store(0, Ordering::Relaxed);
            stripe.rejected_unsupported.store(0, Ordering::Relaxed);
            stripe.rejected_corrupt.store(0, Ordering::Relaxed);
            stripe.bytes_in.store(0, Ordering::Relaxed);
            stripe.bytes_out.store(0, Ordering::Relaxed);
            stripe.skipped.store(0, Ordering::Relaxed);
        }
    }
}

/// Inherent implementation of [`DecompressionPlugin`].
impl DecompressionPlugin {
    /// Installs a pre-compiled [`DecompressionEngine`] into the global `OnceLock`.
    ///
    /// # Arguments
    ///
    /// - `DecompressionEngine` - Compiled decompression engine to register.
    ///
    /// # Returns
    ///
    /// - `Result<DecompressionEngine, DecompressionError>` - Installed engine handle or `AlreadyInitialized`.
    fn install_global(
        engine: DecompressionEngine,
    ) -> Result<DecompressionEngine, DecompressionError> {
        DECOMPRESSION_ENGINE
            .set(engine.clone())
            .map_err(|_: DecompressionEngine| DecompressionError::AlreadyInitialized)?;
        Ok(engine)
    }

    /// Installs the global [`DecompressionEngine`] once before [`Server::run`](hyperlane::Server::run).
    ///
    /// # Arguments
    ///
    /// - `DecompressionConfig` - Validated decompression configuration.
    ///
    /// # Returns
    ///
    /// - `Result<DecompressionEngine, DecompressionError>` - Cloned handle to the installed engine or an error.
    pub fn init(config: DecompressionConfig) -> Result<DecompressionEngine, DecompressionError> {
        Self::install_global(DecompressionEngine::compile(config)?)
    }

    /// Installs the global [`DecompressionEngine`] with a custom non-blocking [`DecompressionObserver`].
    ///
    /// # Arguments
    ///
    /// - `DecompressionConfig` - Validated decompression configuration.
    /// - `Arc<dyn DecompressionObserver>` - Non-blocking observer.
    ///
    /// # Returns
    ///
    /// - `Result<DecompressionEngine, DecompressionError>` - Cloned handle to the installed engine or an error.
    pub fn init_with_observer(
        config: DecompressionConfig,
        observer: Arc<dyn DecompressionObserver>,
    ) -> Result<DecompressionEngine, DecompressionError> {
        Self::install_global(DecompressionEngine::compile_with_observer(
            config, observer,
        )?)
    }

    /// Returns a reference to the globally installed [`DecompressionEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<&'static DecompressionEngine>` - Installed engine reference, or `None`.
    #[inline(always)]
    pub fn engine() -> Option<&'static DecompressionEngine> {
        DECOMPRESSION_ENGINE.get()
    }

    /// Reports whether [`DecompressionPlugin::init`] has been called.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the global decompression engine is installed.
    #[inline(always)]
    pub fn is_initialized() -> bool {
        DECOMPRESSION_ENGINE.get().is_some()
    }

    /// Arms the global runtime kill-switch if initialized.
    #[inline(always)]
    pub fn enable() {
        if let Some(engine) = DECOMPRESSION_ENGINE.get() {
            engine.enable();
        }
    }

    /// Disarms the global runtime kill-switch if initialized.
    #[inline(always)]
    pub fn disable() {
        if let Some(engine) = DECOMPRESSION_ENGINE.get() {
            engine.disable();
        }
    }

    /// Reports whether the global decompression engine is initialized and its kill-switch is armed.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when initialized and enabled.
    #[inline(always)]
    pub fn is_enabled() -> bool {
        DECOMPRESSION_ENGINE
            .get()
            .is_some_and(DecompressionEngine::is_enabled)
    }

    /// Returns aggregated telemetry for the global decompression engine, if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<DecompressionMetricsSnapshot>` - Telemetry snapshot, or `None` when uninitialized.
    #[inline(always)]
    pub fn metrics() -> Option<DecompressionMetricsSnapshot> {
        DECOMPRESSION_ENGINE.get().map(DecompressionEngine::metrics)
    }

    /// Reads the [`DecompressionDecisionRecord`] stored in `ctx` under [`ATTR_DECOMPRESSION_DECISION`], if any.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Option<DecompressionDecisionRecord>` - Recorded decision metadata, if present.
    #[inline(always)]
    pub fn decision(ctx: &Context) -> Option<DecompressionDecisionRecord> {
        find_attr_ref(ctx.get_attributes(), ATTR_DECOMPRESSION_DECISION_MAP_KEY)
            .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<DecompressionDecisionRecord>())
            .copied()
    }
}

/// Implements [`ServerHook`] for [`DecompressionRequestHook`] with a zero-future synchronous fast path.
impl ServerHook for DecompressionRequestHook {
    /// Instantiates [`DecompressionRequestHook`] for async rejection responses.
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

    /// Sends a frozen `413`/`415`/`400` response (or H2/H3/HEAD fallback) when decompression fails.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - [`Status::Reject`] after sending a rejection response, or [`Status::Continue`].
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(engine) = DECOMPRESSION_ENGINE.get() else {
            return Status::Continue;
        };
        engine.handle_request_async(stream, ctx).await
    }

    /// Zero-future synchronous fast path bypassing uncompressed/empty/out-of-scope requests and decompressing valid bodies inline.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when bypassed or decompressed, or `None` to emit an async rejection response.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = DECOMPRESSION_ENGINE.get() else {
            return Some(Status::Continue);
        };
        engine.try_handle_request_sync(ctx)
    }
}
