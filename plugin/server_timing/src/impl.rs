use super::*;

/// Implements [`Display`] for [`ServerTimingError`].
impl Display for ServerTimingError {
    /// Formats a human-readable error message describing the configuration or initialization failure.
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
            Self::InvalidMetricName(name) => write!(f, "{ERR_INVALID_METRIC_NAME_PREFIX}{name}"),
            Self::InvalidDescription => f.write_str(ERR_INVALID_DESCRIPTION),
            Self::InvalidTimingAllowOrigin => f.write_str(ERR_INVALID_TAO),
            Self::InvalidOptInHeader(name) => {
                write!(f, "{ERR_INVALID_OPT_IN_HEADER_PREFIX}{name}")
            }
            Self::InvalidOptInValue => f.write_str(ERR_INVALID_OPT_IN_VALUE),
            Self::InvalidPath(path) => write!(f, "{ERR_INVALID_PATH_PREFIX}{path}"),
            Self::InvalidMaxMetrics(_) => f.write_str(ERR_INVALID_MAX_METRICS),
            Self::InvalidPrecisionDigits(_) => f.write_str(ERR_INVALID_PRECISION),
            Self::AlreadyInitialized => f.write_str(ERR_ALREADY_INITIALIZED),
        }
    }
}

/// Implements [`Error`] for [`ServerTimingError`].
impl Error for ServerTimingError {}

/// Implements [`Default`] for [`ServerTimingConfig`] matching [`ServerTimingPreset::TotalOnly`].
impl Default for ServerTimingConfig {
    /// Constructs a default W3C Server Timing configuration emitting `total;dur=...` on all requests.
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration instance.
    fn default() -> Self {
        Self::from_preset(ServerTimingPreset::TotalOnly)
    }
}

/// Fluent configuration constructors and builders for [`ServerTimingConfig`].
impl ServerTimingConfig {
    /// Constructs a [`ServerTimingConfig`] initialized from a predefined [`ServerTimingPreset`].
    ///
    /// # Arguments
    ///
    /// - `ServerTimingPreset` - Target operational preset.
    ///
    /// # Returns
    ///
    /// - `Self` - Preset-configured [`ServerTimingConfig`].
    #[must_use]
    pub fn from_preset(preset: ServerTimingPreset) -> Self {
        match preset {
            ServerTimingPreset::TotalOnly => Self {
                enabled: true,
                include_total: true,
                total_metric_name: DEFAULT_TOTAL_METRIC_NAME.to_owned(),
                total_description: None,
                precision_digits: DEFAULT_PRECISION_DIGITS,
                max_metrics: DEFAULT_MAX_METRICS,
                header_mode: ServerTimingHeaderMode::AppendExisting,
                timing_allow_origin: None,
                only_when_allowed: true,
                skip_tao_if_present: true,
                opt_in_header: None,
                opt_in_value: None,
                included_prefixes: Vec::new(),
                excluded_paths: Vec::new(),
                excluded_prefixes: Vec::new(),
            },
            ServerTimingPreset::DetailedWithOrigin => Self {
                enabled: true,
                include_total: true,
                total_metric_name: DEFAULT_TOTAL_METRIC_NAME.to_owned(),
                total_description: Some(DETAILED_TOTAL_DESC.to_owned()),
                precision_digits: DEFAULT_PRECISION_DIGITS,
                max_metrics: DEFAULT_MAX_METRICS,
                header_mode: ServerTimingHeaderMode::AppendExisting,
                timing_allow_origin: Some(TIMING_ALLOW_ORIGIN_WILDCARD.to_owned()),
                only_when_allowed: true,
                skip_tao_if_present: true,
                opt_in_header: None,
                opt_in_value: None,
                included_prefixes: Vec::new(),
                excluded_paths: Vec::new(),
                excluded_prefixes: Vec::new(),
            },
            ServerTimingPreset::InternalOnly => Self {
                enabled: true,
                include_total: true,
                total_metric_name: DEFAULT_TOTAL_METRIC_NAME.to_owned(),
                total_description: Some(DETAILED_TOTAL_DESC.to_owned()),
                precision_digits: MAX_PRECISION_DIGITS,
                max_metrics: DEFAULT_MAX_METRICS,
                header_mode: ServerTimingHeaderMode::AppendExisting,
                timing_allow_origin: None,
                only_when_allowed: true,
                skip_tao_if_present: true,
                opt_in_header: Some(DEFAULT_OPT_IN_HEADER.to_owned()),
                opt_in_value: Some(DEFAULT_OPT_IN_VALUE.to_owned()),
                included_prefixes: Vec::new(),
                excluded_paths: Vec::new(),
                excluded_prefixes: Vec::new(),
            },
            ServerTimingPreset::Disabled => Self {
                enabled: false,
                include_total: false,
                total_metric_name: DEFAULT_TOTAL_METRIC_NAME.to_owned(),
                total_description: None,
                precision_digits: DEFAULT_PRECISION_DIGITS,
                max_metrics: 0,
                header_mode: ServerTimingHeaderMode::AppendExisting,
                timing_allow_origin: None,
                only_when_allowed: true,
                skip_tao_if_present: true,
                opt_in_header: None,
                opt_in_value: None,
                included_prefixes: Vec::new(),
                excluded_paths: Vec::new(),
                excluded_prefixes: Vec::new(),
            },
        }
    }

    /// Sets whether timing capture and emission are enabled.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to enable; `false` for a transparent no-op.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_enabled(mut self, enabled: bool) -> Self {
        self.set_enabled(enabled);
        self
    }

    /// Sets whether the automatic total request duration metric is emitted.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to emit total duration.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_include_total(mut self, include_total: bool) -> Self {
        self.set_include_total(include_total);
        self
    }

    /// Sets the RFC 7230 token name for the automatic total request metric.
    ///
    /// # Arguments
    ///
    /// - `S` - Metric token name.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_total_metric_name<S>(mut self, name: S) -> Self
    where
        S: Into<String>,
    {
        self.set_total_metric_name(name.into());
        self
    }

    /// Sets an optional description for the automatic total request metric.
    ///
    /// # Arguments
    ///
    /// - `S` - Description string.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_total_description<S>(mut self, desc: S) -> Self
    where
        S: Into<String>,
    {
        self.set_total_description(Some(desc.into()));
        self
    }

    /// Sets the fractional millisecond decimal precision (`0..=3`).
    ///
    /// # Arguments
    ///
    /// - `u8` - Decimal digits after the decimal point.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_precision_digits(mut self, digits: u8) -> Self {
        self.set_precision_digits(digits);
        self
    }

    /// Sets the maximum number of custom stage metrics accepted per request (`0..=64`).
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum custom metrics per request.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_max_metrics(mut self, max_metrics: usize) -> Self {
        self.set_max_metrics(max_metrics);
        self
    }

    /// Sets the response header merging strategy (`AppendExisting` or `Replace`).
    ///
    /// # Arguments
    ///
    /// - `ServerTimingHeaderMode` - Header merge mode.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_header_mode(mut self, mode: ServerTimingHeaderMode) -> Self {
        self.set_header_mode(mode);
        self
    }

    /// Configures a frozen `Timing-Allow-Origin` response header value.
    ///
    /// # Arguments
    ///
    /// - `S` - `Timing-Allow-Origin` value (for example `"*"` or `"https://app.example.com"`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_timing_allow_origin<S>(mut self, origin: S) -> Self
    where
        S: Into<String>,
    {
        self.set_timing_allow_origin(Some(origin.into()));
        self
    }

    /// Controls whether `Timing-Allow-Origin` is emitted only when `Server-Timing` is allowed.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to gate `Timing-Allow-Origin` on request allowance.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_only_when_allowed(mut self, only_when_allowed: bool) -> Self {
        self.set_only_when_allowed(only_when_allowed);
        self
    }

    /// Controls whether an existing `Timing-Allow-Origin` response header is preserved.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to preserve existing `Timing-Allow-Origin`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_skip_tao_if_present(mut self, skip: bool) -> Self {
        self.set_skip_tao_if_present(skip);
        self
    }

    /// Configures an optional client opt-in request header and optional expected value.
    ///
    /// # Arguments
    ///
    /// - `H` - Opt-in request header name (normalized to lowercase).
    /// - `Option<V>` - Optional required header value (any non-empty value qualifies when `None`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_opt_in_header<H, V>(mut self, header: H, expected_value: Option<V>) -> Self
    where
        H: Into<String>,
        V: Into<String>,
    {
        self.set_opt_in_header(Some(header.into()));
        self.set_opt_in_value(expected_value.map(Into::into));
        self
    }

    /// Adds a segment-bounded path prefix to the include list.
    ///
    /// # Arguments
    ///
    /// - `S` - Path prefix starting with `'/'`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_included_prefix<S>(mut self, prefix: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_included_prefixes().push(prefix.into());
        self
    }

    /// Adds an exact request path to the exclusion list.
    ///
    /// # Arguments
    ///
    /// - `S` - Exact path starting with `'/'`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_excluded_path<S>(mut self, path: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_excluded_paths().push(path.into());
        self
    }

    /// Adds a segment-bounded path prefix to the exclusion list.
    ///
    /// # Arguments
    ///
    /// - `S` - Path prefix starting with `'/'`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_excluded_prefix<S>(mut self, prefix: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_excluded_prefixes().push(prefix.into());
        self
    }
}

/// Internal hot-path evaluation helpers for [`ServerTimingEngineInner`].
impl ServerTimingEngineInner {
    /// Checks whether `path` satisfies configured `excluded_paths`, `excluded_prefixes`, and `included_prefixes`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `path` is permitted for timing capture and emission.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn is_path_allowed(&self, path: &str) -> bool {
        let Self {
            has_path_filters,
            excluded_small,
            excluded_set,
            excluded_prefixes,
            excluded_first_mask,
            has_root_excluded,
            included_prefixes,
            included_first_mask,
            has_root_included,
            ..
        } = self;
        if !*has_path_filters {
            return true;
        }
        if path_mask_may_match(path, excluded_first_mask, *has_root_excluded) {
            if let Some(set) = excluded_set {
                if set.contains(path) {
                    return false;
                }
            } else {
                for item in excluded_small.iter() {
                    if item.as_ref() == path {
                        return false;
                    }
                }
            }
            for prefix in excluded_prefixes.iter() {
                if path_matches_prefix(path, prefix.as_ref()) {
                    return false;
                }
            }
        }
        if !included_prefixes.is_empty() {
            if !path_mask_may_match(path, included_first_mask, *has_root_included) {
                return false;
            }
            for prefix in included_prefixes.iter() {
                if path_matches_prefix(path, prefix.as_ref()) {
                    return true;
                }
            }
            return false;
        }
        true
    }

    /// Checks whether incoming `headers` satisfy any configured client opt-in header gate.
    ///
    /// # Arguments
    ///
    /// - `&RequestHeaders` - Incoming HTTP request headers.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when no opt-in gate is configured or the request satisfies it.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn is_opt_in_satisfied(&self, headers: &RequestHeaders) -> bool {
        let Self {
            opt_in_header,
            opt_in_value,
            ..
        } = self;
        let Some(header_name) = opt_in_header.as_deref() else {
            return true;
        };
        let Some(raw_val) = request_header_back(headers, header_name) else {
            return false;
        };
        let trimmed: &str = raw_val.trim_ascii();
        if let Some(expected) = opt_in_value.as_deref() {
            trimmed.eq_ignore_ascii_case(expected)
        } else {
            !trimmed.is_empty()
        }
    }

    /// Emits `Timing-Allow-Origin` alone when configured and not suppressed by `skip_tao_if_present`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request/response context.
    /// - `&ServerTimingTelemetryStripe` - Calling thread's telemetry stripe.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    fn maybe_emit_tao_only(&self, ctx: &mut Context, stripe: &ServerTimingTelemetryStripe) {
        let Self {
            timing_allow_origin,
            skip_tao_if_present,
            ..
        } = self;
        if let Some(tao) = timing_allow_origin.as_deref()
            && (!*skip_tao_if_present
                || !response_has_header(
                    ctx.get_response().get_headers(),
                    HEADER_TIMING_ALLOW_ORIGIN,
                ))
        {
            ctx.get_mut_response()
                .set_header(HEADER_TIMING_ALLOW_ORIGIN, tao);
            let _: u64 = stripe.tao_headers_emitted.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Formats `Server-Timing` directly from the borrowed `Context` state without cloning `Vec<ServerTimingMetric>`, then stamps response headers.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request/response context.
    pub(crate) fn apply_response_zero_clone(&self, ctx: &mut Context) {
        let Self {
            include_total,
            total_dur_prefix,
            total_desc_suffix,
            precision_digits,
            header_mode,
            timing_allow_origin,
            only_when_allowed,
            skip_tao_if_present,
            telemetry,
            ..
        } = self;
        let mut stack_buf: [MaybeUninit<u8>; STACK_HEADER_CAP] =
            [const { MaybeUninit::uninit() }; STACK_HEADER_CAP];
        let mut heap_buf: Option<Vec<u8>> = None;
        let mut stack_written: usize = 0;
        let allowed: bool;
        let metrics_len: usize;
        let dropped_metrics: usize;
        let should_emit_header: bool;
        {
            let Some(state) = find_timing_state_ref(ctx) else {
                return;
            };
            allowed = state.allowed;
            metrics_len = state.metrics.len();
            dropped_metrics = state.dropped_metrics;
            should_emit_header = allowed && (*include_total || metrics_len > 0);
            if should_emit_header {
                let total_micros: u64 = state.started_at.elapsed().as_micros() as u64;
                let max_cap: usize = estimate_header_capacity(
                    *include_total,
                    total_dur_prefix.as_ref(),
                    total_desc_suffix.as_deref(),
                    &state.metrics,
                );
                if max_cap <= STACK_HEADER_CAP {
                    let base: *mut u8 = stack_buf.as_mut_ptr().cast::<u8>();
                    stack_written = unsafe {
                        write_server_timing_header_raw(
                            base,
                            *include_total,
                            total_dur_prefix.as_ref(),
                            total_desc_suffix.as_deref(),
                            total_micros,
                            *precision_digits,
                            &state.metrics,
                        )
                    };
                } else {
                    let mut buf: Vec<u8> = Vec::with_capacity(max_cap);
                    unsafe {
                        let n: usize = write_server_timing_header_raw(
                            buf.as_mut_ptr(),
                            *include_total,
                            total_dur_prefix.as_ref(),
                            total_desc_suffix.as_deref(),
                            total_micros,
                            *precision_digits,
                            &state.metrics,
                        );
                        buf.set_len(n);
                    }
                    heap_buf = Some(buf);
                }
            }
        }
        let stripe: &ServerTimingTelemetryStripe = &telemetry[current_telemetry_stripe()];
        if dropped_metrics > 0 {
            let _: u64 = stripe
                .custom_metrics_dropped
                .fetch_add(dropped_metrics as u64, Ordering::Relaxed);
        }
        if !allowed {
            if !*only_when_allowed {
                self.maybe_emit_tao_only(ctx, stripe);
            }
            return;
        }
        if !should_emit_header {
            self.maybe_emit_tao_only(ctx, stripe);
            return;
        }
        let tao_emitted: bool = if let Some(ref buf) = heap_buf {
            let formatted: &str = unsafe { from_utf8_unchecked(buf.as_slice()) };
            stamp_response_headers(
                ctx.get_mut_response(),
                formatted,
                *header_mode,
                timing_allow_origin.as_deref(),
                *skip_tao_if_present,
            )
        } else {
            let formatted: &str = unsafe {
                from_utf8_unchecked(from_raw_parts(
                    stack_buf.as_ptr().cast::<u8>(),
                    stack_written,
                ))
            };
            stamp_response_headers(
                ctx.get_mut_response(),
                formatted,
                *header_mode,
                timing_allow_origin.as_deref(),
                *skip_tao_if_present,
            )
        };
        let _: u64 = stripe.headers_emitted.fetch_add(1, Ordering::Relaxed);
        if metrics_len > 0 {
            let _: u64 = stripe
                .custom_metrics_emitted
                .fetch_add(metrics_len as u64, Ordering::Relaxed);
        }
        if tao_emitted {
            let _: u64 = stripe.tao_headers_emitted.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Compilation, request/response execution, and telemetry APIs for [`ServerTimingEngine`].
impl ServerTimingEngine {
    /// Validates and compiles `config` into an immutable zero-allocation [`ServerTimingEngine`].
    ///
    /// # Arguments
    ///
    /// - `ServerTimingConfig` - Declarative W3C Server Timing configuration.
    ///
    /// # Returns
    ///
    /// - `Result<Self, ServerTimingError>` - Compiled engine or validation error.
    pub fn compile(config: ServerTimingConfig) -> Result<Self, ServerTimingError> {
        let total_name_raw: &str = config.get_total_metric_name().trim();
        if !is_valid_tchar_token(total_name_raw, MAX_METRIC_NAME_LEN) {
            return Err(ServerTimingError::InvalidMetricName(
                config.get_total_metric_name().clone(),
            ));
        }
        let total_desc_suffix: Option<Box<str>> =
            match config.try_get_total_description().as_deref() {
                Some(desc) => {
                    let kind: DescScanKind = scan_description_simd(desc);
                    if kind == DescScanKind::Invalid {
                        return Err(ServerTimingError::InvalidDescription);
                    }
                    Some(format_desc_suffix(desc, kind).into_boxed_str())
                }
                None => None,
            };
        let precision_digits: u8 = config.get_precision_digits();
        if precision_digits > MAX_PRECISION_DIGITS {
            return Err(ServerTimingError::InvalidPrecisionDigits(precision_digits));
        }
        let max_metrics: usize = config.get_max_metrics();
        if max_metrics > MAX_ALLOWED_METRICS {
            return Err(ServerTimingError::InvalidMaxMetrics(max_metrics));
        }
        let timing_allow_origin: Option<Box<str>> =
            match config.try_get_timing_allow_origin().as_deref() {
                Some(raw) => {
                    let trimmed: &str = raw.trim();
                    let bytes: &[u8] = trimmed.as_bytes();
                    if bytes.is_empty()
                        || bytes.len() > MAX_TAO_LEN
                        || has_invalid_header_bytes_simd(bytes)
                    {
                        return Err(ServerTimingError::InvalidTimingAllowOrigin);
                    }
                    Some(trimmed.into())
                }
                None => None,
            };
        let opt_in_header: Option<Box<str>> = match config.try_get_opt_in_header().as_deref() {
            Some(raw) => {
                let trimmed: &str = raw.trim();
                if !is_valid_tchar_token(trimmed, MAX_METRIC_NAME_LEN) {
                    return Err(ServerTimingError::InvalidOptInHeader(raw.to_owned()));
                }
                Some(trimmed.to_ascii_lowercase().into_boxed_str())
            }
            None => None,
        };
        let opt_in_value: Option<Box<str>> = match config.try_get_opt_in_value().as_deref() {
            Some(raw) => {
                let trimmed: &str = raw.trim();
                let bytes: &[u8] = trimmed.as_bytes();
                if bytes.is_empty() || has_invalid_header_bytes_simd(bytes) {
                    return Err(ServerTimingError::InvalidOptInValue);
                }
                Some(trimmed.into())
            }
            None => None,
        };
        let mut included_prefixes: Vec<Box<str>> =
            Vec::with_capacity(config.get_included_prefixes().len());
        for raw in config.get_included_prefixes() {
            included_prefixes.push(normalize_path(raw)?);
        }
        let mut excluded_paths: Vec<Box<str>> =
            Vec::with_capacity(config.get_excluded_paths().len());
        for raw in config.get_excluded_paths() {
            excluded_paths.push(normalize_path(raw)?);
        }
        let mut excluded_prefixes: Vec<Box<str>> =
            Vec::with_capacity(config.get_excluded_prefixes().len());
        for raw in config.get_excluded_prefixes() {
            excluded_prefixes.push(normalize_path(raw)?);
        }
        let (excluded_first_mask, has_root_excluded): ([u64; 4], bool) =
            build_path_first_mask(&excluded_paths, &excluded_prefixes);
        let (included_first_mask, has_root_included): ([u64; 4], bool) =
            build_path_first_mask(&included_prefixes, &[]);
        let (excluded_small, excluded_set): (Box<[Box<str>]>, Option<HashSetXxHash3_64<String>>) =
            if excluded_paths.len() > EXACT_EXEMPT_HASH_THRESHOLD {
                let mut set: HashSetXxHash3_64<String> =
                    HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
                for p in excluded_paths {
                    let _: bool = set.insert(p.into_string());
                }
                (Box::new([]), Some(set))
            } else {
                (excluded_paths.into_boxed_slice(), None)
            };
        let has_path_filters: bool = !included_prefixes.is_empty()
            || !excluded_small.is_empty()
            || excluded_set.is_some()
            || !excluded_prefixes.is_empty();
        let telemetry: Box<[ServerTimingTelemetryStripe; TELEMETRY_STRIPE_COUNT]> =
            Box::new(from_fn(|_: usize| ServerTimingTelemetryStripe::default()));
        let mut total_dur_prefix: Vec<u8> =
            Vec::with_capacity(total_name_raw.len() + PARAM_DUR_PREFIX.len());
        total_dur_prefix.extend_from_slice(total_name_raw.as_bytes());
        total_dur_prefix.extend_from_slice(PARAM_DUR_PREFIX);
        Ok(Self {
            inner: Arc::new(ServerTimingEngineInner {
                enabled: config.get_enabled(),
                include_total: config.get_include_total(),
                total_dur_prefix: total_dur_prefix.into_boxed_slice(),
                total_desc_suffix,
                precision_digits,
                max_metrics,
                header_mode: config.get_header_mode(),
                timing_allow_origin,
                only_when_allowed: config.get_only_when_allowed(),
                skip_tao_if_present: config.get_skip_tao_if_present(),
                opt_in_header,
                opt_in_value,
                included_prefixes: included_prefixes.into_boxed_slice(),
                included_first_mask,
                has_root_included,
                excluded_small,
                excluded_set,
                excluded_prefixes: excluded_prefixes.into_boxed_slice(),
                excluded_first_mask,
                has_root_excluded,
                has_path_filters,
                telemetry,
            }),
        })
    }

    /// Captures the monotonic start timestamp on request entry and stashes reusable timing state in `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    #[inline]
    pub fn apply_request(&self, ctx: &mut Context) {
        let Self { inner } = self;
        let stripe: &ServerTimingTelemetryStripe = &inner.telemetry[current_telemetry_stripe()];
        let _: u64 = stripe.total_requests.fetch_add(1, Ordering::Relaxed);
        if !inner.enabled {
            let _: u64 = stripe.skipped_path.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let path_ok: bool = inner.is_path_allowed(ctx.get_request().get_path().as_str());
        if !path_ok {
            let _: u64 = stripe.skipped_path.fetch_add(1, Ordering::Relaxed);
            upsert_disallowed_timing_state(ctx);
            return;
        }
        let opt_in_ok: bool = inner.is_opt_in_satisfied(ctx.get_request().get_headers());
        if !opt_in_ok {
            let _: u64 = stripe.skipped_opt_in.fetch_add(1, Ordering::Relaxed);
            upsert_disallowed_timing_state(ctx);
            return;
        }
        let _: u64 = stripe.allowed_requests.fetch_add(1, Ordering::Relaxed);
        upsert_timing_state(ctx, Instant::now(), true, inner.max_metrics);
    }

    /// Formats and emits `Server-Timing` and optional `Timing-Allow-Origin` response headers onto `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request/response context.
    #[inline]
    pub fn apply_response(&self, ctx: &mut Context) {
        let Self { inner } = self;
        if !inner.enabled {
            return;
        }
        inner.apply_response_zero_clone(ctx);
    }

    /// Formats a standalone `Server-Timing` header string for `total_micros` and `metrics` using this engine's formatting rules.
    ///
    /// # Arguments
    ///
    /// - `u64` - Total elapsed duration in microseconds (used when `include_total` is `true`).
    /// - `&[ServerTimingMetric]` - Custom stage metrics to serialize.
    ///
    /// # Returns
    ///
    /// - `String` - Formatted W3C `Server-Timing` header value.
    pub fn format_header(&self, total_micros: u64, metrics: &[ServerTimingMetric]) -> String {
        let Self { inner } = self;
        let max_cap: usize = estimate_header_capacity(
            inner.include_total,
            inner.total_dur_prefix.as_ref(),
            inner.total_desc_suffix.as_deref(),
            metrics,
        );
        let mut out: Vec<u8> = Vec::with_capacity(max_cap);
        unsafe {
            let written: usize = write_server_timing_header_raw(
                out.as_mut_ptr(),
                inner.include_total,
                inner.total_dur_prefix.as_ref(),
                inner.total_desc_suffix.as_deref(),
                total_micros,
                inner.precision_digits,
                metrics,
            );
            out.set_len(written);
            String::from_utf8_unchecked(out)
        }
    }

    /// Aggregates a point-in-time telemetry snapshot across all 32 cache-line-aligned atomic stripes.
    ///
    /// # Returns
    ///
    /// - `ServerTimingMetricsSnapshot` - Aggregated telemetry counters.
    pub fn metrics(&self) -> ServerTimingMetricsSnapshot {
        let Self { inner } = self;
        let mut snap: ServerTimingMetricsSnapshot = ServerTimingMetricsSnapshot::default();
        for stripe in inner.telemetry.iter() {
            snap.total_requests += stripe.total_requests.load(Ordering::Relaxed);
            snap.allowed_requests += stripe.allowed_requests.load(Ordering::Relaxed);
            snap.skipped_path += stripe.skipped_path.load(Ordering::Relaxed);
            snap.skipped_opt_in += stripe.skipped_opt_in.load(Ordering::Relaxed);
            snap.headers_emitted += stripe.headers_emitted.load(Ordering::Relaxed);
            snap.tao_headers_emitted += stripe.tao_headers_emitted.load(Ordering::Relaxed);
            snap.custom_metrics_emitted += stripe.custom_metrics_emitted.load(Ordering::Relaxed);
            snap.custom_metrics_dropped += stripe.custom_metrics_dropped.load(Ordering::Relaxed);
        }
        snap
    }

    /// Resets all 32 cache-line-aligned atomic telemetry stripes back to zero.
    pub fn reset_metrics(&self) {
        let Self { inner } = self;
        for stripe in inner.telemetry.iter() {
            stripe.total_requests.store(0, Ordering::Relaxed);
            stripe.allowed_requests.store(0, Ordering::Relaxed);
            stripe.skipped_path.store(0, Ordering::Relaxed);
            stripe.skipped_opt_in.store(0, Ordering::Relaxed);
            stripe.headers_emitted.store(0, Ordering::Relaxed);
            stripe.tao_headers_emitted.store(0, Ordering::Relaxed);
            stripe.custom_metrics_emitted.store(0, Ordering::Relaxed);
            stripe.custom_metrics_dropped.store(0, Ordering::Relaxed);
        }
    }
}

/// Process-wide lifecycle controller and per-request stage recording facade for [`ServerTimingPlugin`].
impl ServerTimingPlugin {
    /// Validates `config`, compiles a [`ServerTimingEngine`], and installs it as the global singleton once.
    ///
    /// # Arguments
    ///
    /// - `ServerTimingConfig` - Declarative W3C Server Timing configuration.
    ///
    /// # Returns
    ///
    /// - `Result<&'static ServerTimingEngine, ServerTimingError>` - Installed engine reference or error.
    pub fn init(
        config: ServerTimingConfig,
    ) -> Result<&'static ServerTimingEngine, ServerTimingError> {
        let engine: ServerTimingEngine = ServerTimingEngine::compile(config)?;
        let mut installed_here: bool = false;
        let engine_ref: &'static ServerTimingEngine = SERVER_TIMING_ENGINE.get_or_init(|| {
            installed_here = true;
            engine
        });
        if !installed_here {
            return Err(ServerTimingError::AlreadyInitialized);
        }
        Ok(engine_ref)
    }

    /// Returns the installed global [`ServerTimingEngine`], if [`ServerTimingPlugin::init`] succeeded.
    ///
    /// # Returns
    ///
    /// - `Option<&'static ServerTimingEngine>` - Active global engine reference, or `None`.
    #[inline(always)]
    pub fn get() -> Option<&'static ServerTimingEngine> {
        SERVER_TIMING_ENGINE.get()
    }

    /// Returns a point-in-time telemetry snapshot from the global engine, or `None` when uninitialized.
    ///
    /// # Returns
    ///
    /// - `Option<ServerTimingMetricsSnapshot>` - Aggregated telemetry counters, if initialized.
    #[inline]
    pub fn metrics() -> Option<ServerTimingMetricsSnapshot> {
        Self::get().map(ServerTimingEngine::metrics)
    }

    /// Borrows the per-request [`ServerTimingState`] stored inside `ctx`, if present.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<&ServerTimingState>` - Borrowed timing state, if captured.
    #[inline(always)]
    pub fn state(ctx: &Context) -> Option<&ServerTimingState> {
        find_timing_state_ref(ctx)
    }

    /// Records a custom stage metric with a [`Duration`] and optional description on `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    /// - `&str` - Validated RFC 7230 metric token name (for example `"db"`).
    /// - `Duration` - Measured stage duration.
    /// - `Option<&str>` - Optional human-readable description.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when recorded; `false` when disallowed, invalid, or capacity reached.
    #[inline]
    pub fn record_metric(
        ctx: &mut Context,
        name: &str,
        duration: Duration,
        description: Option<&str>,
    ) -> bool {
        let micros: u64 = duration.as_micros().min(u128::from(u64::MAX)) as u64;
        record_metric_on_ctx(ctx, name, Some(micros), description)
    }

    /// Records a custom stage metric with an explicit microsecond duration and optional description on `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    /// - `&str` - Validated RFC 7230 metric token name.
    /// - `u64` - Stage duration in microseconds.
    /// - `Option<&str>` - Optional human-readable description.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when recorded; `false` when disallowed, invalid, or capacity reached.
    #[inline]
    pub fn record_duration_micros(
        ctx: &mut Context,
        name: &str,
        duration_micros: u64,
        description: Option<&str>,
    ) -> bool {
        record_metric_on_ctx(ctx, name, Some(duration_micros), description)
    }

    /// Records a durationless W3C Server Timing marker (for example `cache-hit;desc="L1"`) on `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    /// - `&str` - Validated RFC 7230 marker token name.
    /// - `Option<&str>` - Optional human-readable description.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when recorded; `false` when disallowed, invalid, or capacity reached.
    #[inline]
    pub fn record_marker(ctx: &mut Context, name: &str, description: Option<&str>) -> bool {
        record_metric_on_ctx(ctx, name, None, description)
    }

    /// Records elapsed wall-monotonic duration since `started_at` as a custom stage metric on `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    /// - `&str` - Validated RFC 7230 metric token name.
    /// - `Instant` - Monotonic timestamp captured at the start of the stage.
    /// - `Option<&str>` - Optional human-readable description.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when recorded; `false` when disallowed, invalid, or capacity reached.
    #[inline]
    pub fn record_elapsed(
        ctx: &mut Context,
        name: &str,
        started_at: Instant,
        description: Option<&str>,
    ) -> bool {
        Self::record_metric(ctx, name, started_at.elapsed(), description)
    }

    /// Reports whether `name` is a valid RFC 7230 `Server-Timing` metric token.
    ///
    /// # Arguments
    ///
    /// - `&str` - Candidate metric name.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when valid.
    #[inline]
    pub fn is_valid_metric_name(name: &str) -> bool {
        is_valid_tchar_token(name, MAX_METRIC_NAME_LEN)
    }
}

/// Implements [`ServerHook`] for [`ServerTimingRequestHook`] (`#[request_middleware(-134)]`).
impl ServerHook for ServerTimingRequestHook {
    /// Constructs a per-request [`ServerTimingRequestHook`].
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

    /// Zero-future synchronous request fast path capturing the monotonic start timestamp and reusable timing state.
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
        if let Some(engine) = ServerTimingPlugin::get() {
            engine.apply_request(ctx);
        }
        Some(Status::Continue)
    }

    /// Async fallback delegating directly to the synchronous request timing initializer.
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

/// Implements [`ServerHook`] for [`ServerTimingResponseHook`] (`#[response_middleware(-32)]`).
impl ServerHook for ServerTimingResponseHook {
    /// Constructs a per-response [`ServerTimingResponseHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    #[inline(always)]
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Zero-future synchronous response fast path formatting and emitting `Server-Timing` and optional `Timing-Allow-Origin`.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        if let Some(engine) = ServerTimingPlugin::get() {
            engine.apply_response(ctx);
        }
        Some(Status::Continue)
    }

    /// Async fallback delegating directly to the synchronous response header emitter.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always `Status::Continue`.
    #[inline(always)]
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        Self::try_handle_sync(stream, ctx).unwrap_or(Status::Continue)
    }
}
