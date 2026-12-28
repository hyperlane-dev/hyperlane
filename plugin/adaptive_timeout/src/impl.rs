use super::*;

/// Formats [`AdaptiveTimeoutError`] for human-readable diagnostics.
impl Display for AdaptiveTimeoutError {
    /// Writes a descriptive configuration, lifecycle, or execution error message.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidBounds => f.write_str(ERR_INVALID_BOUNDS),
            Self::InvalidMultiplier => f.write_str(ERR_INVALID_MULTIPLIER),
            Self::InvalidPercentile => f.write_str(ERR_INVALID_PERCENTILE),
            Self::InvalidEwmaAlpha => f.write_str(ERR_INVALID_EWMA_ALPHA),
            Self::InvalidRollingWindow => f.write_str(ERR_INVALID_WINDOW),
            Self::InvalidHeaderName(name) => write!(f, "{ERR_INVALID_HEADER_NAME}{name}"),
            Self::InvalidPath(path) => write!(f, "{ERR_INVALID_PATH}{path}"),
            Self::DuplicateRouteRule(prefix) => write!(f, "{ERR_DUPLICATE_ROUTE_RULE}{prefix}"),
            Self::TooManyRouteRules => f.write_str(ERR_TOO_MANY_ROUTE_RULES),
            Self::InvalidContentType => f.write_str(ERR_INVALID_CONTENT_TYPE),
            Self::AlreadyInitialized => f.write_str(ERR_ALREADY_INITIALIZED),
            Self::DeadlineExceeded => f.write_str(ERR_DEADLINE_EXCEEDED),
        }
    }
}

/// Marks [`AdaptiveTimeoutError`] as a standard error type.
impl Error for AdaptiveTimeoutError {}

/// Constructors and fluent builders for [`AdaptiveRouteRule`].
impl AdaptiveRouteRule {
    /// Creates a per-prefix adaptive timeout rule initialized with balanced default parameters.
    ///
    /// # Arguments
    ///
    /// - `P` - Segment-bounded route prefix starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed route rule.
    pub fn new<P>(prefix: P) -> Self
    where
        P: Into<String>,
    {
        Self {
            prefix: prefix.into(),
            min_timeout_ms: DEFAULT_MIN_TIMEOUT_MS,
            initial_timeout_ms: DEFAULT_INITIAL_TIMEOUT_MS,
            max_timeout_ms: DEFAULT_MAX_TIMEOUT_MS,
            base_multiplier_millis: DEFAULT_MULTIPLIER_MILLIS,
            target_percentile_bps: DEFAULT_TARGET_PERCENTILE_BPS,
            min_samples: DEFAULT_MIN_SAMPLES,
            ewma_alpha_256: DEFAULT_EWMA_ALPHA_256,
            rolling_window_samples: DEFAULT_ROLLING_WINDOW_SAMPLES,
        }
    }

    /// Sets the minimum dynamic timeout clamp in milliseconds (`>= 1`).
    ///
    /// # Arguments
    ///
    /// - `u64` - Minimum timeout in milliseconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated route rule.
    pub fn with_min_timeout_ms(mut self, min_timeout_ms: u64) -> Self {
        self.set_min_timeout_ms(min_timeout_ms);
        self
    }

    /// Sets the cold-start initial timeout budget in milliseconds.
    ///
    /// # Arguments
    ///
    /// - `u64` - Cold-start timeout in milliseconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated route rule.
    pub fn with_initial_timeout_ms(mut self, initial_timeout_ms: u64) -> Self {
        self.set_initial_timeout_ms(initial_timeout_ms);
        self
    }

    /// Sets the maximum dynamic timeout clamp in milliseconds.
    ///
    /// # Arguments
    ///
    /// - `u64` - Maximum timeout in milliseconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated route rule.
    pub fn with_max_timeout_ms(mut self, max_timeout_ms: u64) -> Self {
        self.set_max_timeout_ms(max_timeout_ms);
        self
    }

    /// Sets the percentile multiplier in thousandths (`2_500` = `2.5x`).
    ///
    /// # Arguments
    ///
    /// - `u32` - Multiplier in thousandths (`1_000..=100_000`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated route rule.
    pub fn with_base_multiplier_millis(mut self, multiplier_millis: u32) -> Self {
        self.set_base_multiplier_millis(multiplier_millis);
        self
    }

    /// Sets the target latency percentile in basis points (`9_900` = `p99`).
    ///
    /// # Arguments
    ///
    /// - `u16` - Target percentile in basis points (`5_000..=9_999`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated route rule.
    pub fn with_target_percentile_bps(mut self, percentile_bps: u16) -> Self {
        self.set_target_percentile_bps(percentile_bps);
        self
    }

    /// Sets the minimum completed sample count before exiting cold-start mode.
    ///
    /// # Arguments
    ///
    /// - `u64` - Minimum sample threshold.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated route rule.
    pub fn with_min_samples(mut self, min_samples: u64) -> Self {
        self.set_min_samples(min_samples);
        self
    }

    /// Sets the fixed-point EWMA alpha out of `256` (`1..=256`).
    ///
    /// # Arguments
    ///
    /// - `u16` - EWMA alpha numerator over `256`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated route rule.
    pub fn with_ewma_alpha_256(mut self, alpha_256: u16) -> Self {
        self.set_ewma_alpha_256(alpha_256);
        self
    }

    /// Sets the rolling histogram sample cap before atomic halving decay.
    ///
    /// # Arguments
    ///
    /// - `u64` - Rolling window sample cap.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated route rule.
    pub fn with_rolling_window_samples(mut self, window_samples: u64) -> Self {
        self.set_rolling_window_samples(window_samples);
        self
    }
}

/// Default balanced web configuration for [`AdaptiveTimeoutConfig`].
impl Default for AdaptiveTimeoutConfig {
    /// Builds a default [`AdaptiveTimeoutConfig`] matching [`AdaptiveTimeoutPreset::BalancedWeb`].
    ///
    /// # Returns
    ///
    /// - `Self` - Default adaptive timeout configuration.
    fn default() -> Self {
        Self {
            enabled: true,
            monitor_only: false,
            min_timeout_ms: DEFAULT_MIN_TIMEOUT_MS,
            initial_timeout_ms: DEFAULT_INITIAL_TIMEOUT_MS,
            max_timeout_ms: DEFAULT_MAX_TIMEOUT_MS,
            base_multiplier_millis: DEFAULT_MULTIPLIER_MILLIS,
            target_percentile_bps: DEFAULT_TARGET_PERCENTILE_BPS,
            min_samples: DEFAULT_MIN_SAMPLES,
            ewma_alpha_256: DEFAULT_EWMA_ALPHA_256,
            rolling_window_samples: DEFAULT_ROLLING_WINDOW_SAMPLES,
            route_rules: Vec::new(),
            honor_client_timeout: true,
            honor_grpc_timeout: true,
            client_timeout_header: DEFAULT_CLIENT_TIMEOUT_HEADER.to_owned(),
            emit_timeout_header: false,
            timeout_header_name: DEFAULT_ADAPTIVE_TIMEOUT_HEADER.to_owned(),
            emit_p99_header: false,
            p99_header_name: DEFAULT_ADAPTIVE_P99_HEADER.to_owned(),
            retry_after_secs: DEFAULT_RETRY_AFTER_SECS,
            timeout_content_type: DEFAULT_TIMEOUT_CONTENT_TYPE.to_owned(),
            timeout_body: DEFAULT_TIMEOUT_BODY.to_vec(),
            excluded_paths: Vec::new(),
            excluded_prefixes: Vec::new(),
        }
    }
}

/// Five enterprise presets and fluent builders for [`AdaptiveTimeoutConfig`].
impl AdaptiveTimeoutConfig {
    /// Builds an [`AdaptiveTimeoutConfig`] from one of the five [`AdaptiveTimeoutPreset`] profiles.
    ///
    /// # Arguments
    ///
    /// - `AdaptiveTimeoutPreset` - Enterprise preset selector.
    ///
    /// # Returns
    ///
    /// - `Self` - Curated adaptive timeout configuration.
    pub fn from_preset(preset: AdaptiveTimeoutPreset) -> Self {
        match preset {
            AdaptiveTimeoutPreset::LowLatencyApi => Self::low_latency_api(),
            AdaptiveTimeoutPreset::BalancedWeb => Self::balanced_web(),
            AdaptiveTimeoutPreset::StrictGateway => Self::strict_gateway(),
            AdaptiveTimeoutPreset::TolerantBatch => Self::tolerant_batch(),
            AdaptiveTimeoutPreset::MonitorAudit => Self::monitor_audit(),
        }
    }

    /// Low-latency API preset (`25ms..=2s`, `250ms` cold-start, `2.0x p99`, `Retry-After: 1`, emits timeout header).
    ///
    /// # Returns
    ///
    /// - `Self` - Low-latency API configuration.
    pub fn low_latency_api() -> Self {
        Self::default()
            .with_min_timeout_ms(PRESET_LOW_LATENCY_MIN_MS)
            .with_initial_timeout_ms(PRESET_LOW_LATENCY_INITIAL_MS)
            .with_max_timeout_ms(PRESET_LOW_LATENCY_MAX_MS)
            .with_base_multiplier_millis(PRESET_LOW_LATENCY_MULTIPLIER)
            .with_retry_after_secs(1)
            .with_emit_timeout_header(true)
    }

    /// Balanced web preset (`100ms..=15s`, `3s` cold-start, `2.5x p99`, `Retry-After: 2`).
    ///
    /// # Returns
    ///
    /// - `Self` - Balanced web configuration.
    pub fn balanced_web() -> Self {
        Self::default()
    }

    /// Strict gateway preset (`50ms..=5s`, `1s` cold-start, `1.8x p95`, `min_samples=16`, emits both headers).
    ///
    /// # Returns
    ///
    /// - `Self` - Strict gateway configuration.
    pub fn strict_gateway() -> Self {
        Self::default()
            .with_min_timeout_ms(PRESET_STRICT_MIN_MS)
            .with_initial_timeout_ms(PRESET_STRICT_INITIAL_MS)
            .with_max_timeout_ms(PRESET_STRICT_MAX_MS)
            .with_base_multiplier_millis(PRESET_STRICT_MULTIPLIER)
            .with_target_percentile_bps(PRESET_STRICT_PERCENTILE_BPS)
            .with_min_samples(PRESET_STRICT_MIN_SAMPLES)
            .with_retry_after_secs(1)
            .with_emit_timeout_header(true)
            .with_emit_p99_header(true)
    }

    /// Tolerant batch preset (`500ms..=120s`, `30s` cold-start, `3.0x p99.5`, `Retry-After: 5`).
    ///
    /// # Returns
    ///
    /// - `Self` - Tolerant batch configuration.
    pub fn tolerant_batch() -> Self {
        Self::default()
            .with_min_timeout_ms(PRESET_BATCH_MIN_MS)
            .with_initial_timeout_ms(PRESET_BATCH_INITIAL_MS)
            .with_max_timeout_ms(PRESET_BATCH_MAX_MS)
            .with_base_multiplier_millis(PRESET_BATCH_MULTIPLIER)
            .with_target_percentile_bps(PRESET_BATCH_PERCENTILE_BPS)
            .with_min_samples(PRESET_BATCH_MIN_SAMPLES)
            .with_retry_after_secs(PRESET_BATCH_RETRY_AFTER_SECS)
    }

    /// Non-blocking audit preset (`monitor_only = true`, emits timeout and p99 headers without enforcing `504`).
    ///
    /// # Returns
    ///
    /// - `Self` - Monitor-audit configuration.
    pub fn monitor_audit() -> Self {
        Self::default()
            .with_monitor_only(true)
            .with_emit_timeout_header(true)
            .with_emit_p99_header(true)
    }

    /// Enables or disables adaptive timeout processing globally.
    ///
    /// # Arguments
    ///
    /// - `bool` - Enable flag.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_enabled(mut self, enabled: bool) -> Self {
        self.set_enabled(enabled);
        self
    }

    /// Enables or disables dry-run `monitor_only` mode.
    ///
    /// # Arguments
    ///
    /// - `bool` - Monitor-only toggle.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_monitor_only(mut self, monitor_only: bool) -> Self {
        self.set_monitor_only(monitor_only);
        self
    }

    /// Sets the global minimum dynamic timeout clamp in milliseconds (`>= 1`).
    ///
    /// # Arguments
    ///
    /// - `u64` - Minimum timeout in milliseconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_min_timeout_ms(mut self, min_timeout_ms: u64) -> Self {
        self.set_min_timeout_ms(min_timeout_ms);
        self
    }

    /// Sets the global cold-start initial timeout budget in milliseconds.
    ///
    /// # Arguments
    ///
    /// - `u64` - Initial cold-start timeout in milliseconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_initial_timeout_ms(mut self, initial_timeout_ms: u64) -> Self {
        self.set_initial_timeout_ms(initial_timeout_ms);
        self
    }

    /// Sets the global maximum dynamic timeout clamp in milliseconds.
    ///
    /// # Arguments
    ///
    /// - `u64` - Maximum timeout in milliseconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_timeout_ms(mut self, max_timeout_ms: u64) -> Self {
        self.set_max_timeout_ms(max_timeout_ms);
        self
    }

    /// Sets the global percentile multiplier in thousandths (`2_500` = `2.5x`).
    ///
    /// # Arguments
    ///
    /// - `u32` - Multiplier in thousandths (`1_000..=100_000`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_base_multiplier_millis(mut self, multiplier_millis: u32) -> Self {
        self.set_base_multiplier_millis(multiplier_millis);
        self
    }

    /// Sets the global target latency percentile in basis points (`9_900` = `p99`).
    ///
    /// # Arguments
    ///
    /// - `u16` - Target percentile in basis points (`5_000..=9_999`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_target_percentile_bps(mut self, percentile_bps: u16) -> Self {
        self.set_target_percentile_bps(percentile_bps);
        self
    }

    /// Sets the global minimum completed sample count before exiting cold-start mode.
    ///
    /// # Arguments
    ///
    /// - `u64` - Minimum completed samples.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_min_samples(mut self, min_samples: u64) -> Self {
        self.set_min_samples(min_samples);
        self
    }

    /// Sets the global fixed-point EWMA smoothing alpha out of `256` (`1..=256`).
    ///
    /// # Arguments
    ///
    /// - `u16` - EWMA alpha numerator over `256`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_ewma_alpha_256(mut self, alpha_256: u16) -> Self {
        self.set_ewma_alpha_256(alpha_256);
        self
    }

    /// Sets the global rolling histogram sample window before atomic halving decay.
    ///
    /// # Arguments
    ///
    /// - `u64` - Rolling window sample cap.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_rolling_window_samples(mut self, window_samples: u64) -> Self {
        self.set_rolling_window_samples(window_samples);
        self
    }

    /// Appends a segment-bounded per-prefix [`AdaptiveRouteRule`].
    ///
    /// # Arguments
    ///
    /// - `AdaptiveRouteRule` - Route-specific adaptive timeout rule.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_route_rule(mut self, rule: AdaptiveRouteRule) -> Self {
        self.get_mut_route_rules().push(rule);
        self
    }

    /// Controls whether inbound client timeout headers tighten the effective budget.
    ///
    /// # Arguments
    ///
    /// - `bool` - Client timeout header clamping toggle.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_honor_client_timeout(mut self, honor: bool) -> Self {
        self.set_honor_client_timeout(honor);
        self
    }

    /// Controls whether `Grpc-Timeout` is also parsed when the primary client header is absent.
    ///
    /// # Arguments
    ///
    /// - `bool` - `Grpc-Timeout` fallback toggle.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_honor_grpc_timeout(mut self, honor: bool) -> Self {
        self.set_honor_grpc_timeout(honor);
        self
    }

    /// Sets the primary inbound client timeout header name.
    ///
    /// # Arguments
    ///
    /// - `S` - HTTP header name (default `"x-request-timeout"`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_client_timeout_header<S>(mut self, header: S) -> Self
    where
        S: Into<String>,
    {
        self.set_client_timeout_header(header.into());
        self
    }

    /// Controls whether the active effective timeout header is emitted on responses.
    ///
    /// # Arguments
    ///
    /// - `bool` - Effective timeout header emission toggle.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_emit_timeout_header(mut self, emit: bool) -> Self {
        self.set_emit_timeout_header(emit);
        self
    }

    /// Sets the response header name carrying the effective timeout in milliseconds.
    ///
    /// # Arguments
    ///
    /// - `S` - Response header name (default `"x-adaptive-timeout-ms"`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_timeout_header_name<S>(mut self, header: S) -> Self
    where
        S: Into<String>,
    {
        self.set_timeout_header_name(header.into());
        self
    }

    /// Controls whether the observed target percentile latency header is emitted on responses.
    ///
    /// # Arguments
    ///
    /// - `bool` - Percentile latency header emission toggle.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_emit_p99_header(mut self, emit: bool) -> Self {
        self.set_emit_p99_header(emit);
        self
    }

    /// Sets the response header name carrying the observed target percentile latency in milliseconds.
    ///
    /// # Arguments
    ///
    /// - `S` - Response header name (default `"x-adaptive-p99-ms"`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_p99_header_name<S>(mut self, header: S) -> Self
    where
        S: Into<String>,
    {
        self.set_p99_header_name(header.into());
        self
    }

    /// Sets the `Retry-After` delay in seconds emitted on enforced `504 Gateway Timeout` responses.
    ///
    /// # Arguments
    ///
    /// - `u64` - Retry delay in seconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_retry_after_secs(mut self, retry_after_secs: u64) -> Self {
        self.set_retry_after_secs(retry_after_secs);
        self
    }

    /// Sets the `Content-Type` header emitted on enforced `504 Gateway Timeout` responses.
    ///
    /// # Arguments
    ///
    /// - `S` - Valid HTTP `Content-Type` value.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_timeout_content_type<S>(mut self, content_type: S) -> Self
    where
        S: Into<String>,
    {
        self.set_timeout_content_type(content_type.into());
        self
    }

    /// Sets the response body emitted on enforced `504 Gateway Timeout` responses.
    ///
    /// # Arguments
    ///
    /// - `B` - Response body bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_timeout_body<B>(mut self, body: B) -> Self
    where
        B: Into<Vec<u8>>,
    {
        self.set_timeout_body(body.into());
        self
    }

    /// Sets exact request paths excluded from adaptive timeout tracking and enforcement.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterable of exact paths starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_excluded_paths<I, S>(mut self, paths: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.set_excluded_paths(paths.into_iter().map(Into::into).collect());
        self
    }

    /// Sets segment-bounded path prefixes excluded from adaptive timeout tracking and enforcement.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterable of path prefixes starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_excluded_prefixes<I, S>(mut self, prefixes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.set_excluded_prefixes(prefixes.into_iter().map(Into::into).collect());
        self
    }
}

/// Runtime deadline budget helpers for [`AdaptiveTimeoutSummary`].
impl AdaptiveTimeoutSummary {
    /// Returns the remaining duration before deadline expiration (`Duration::ZERO` once expired).
    ///
    /// # Returns
    ///
    /// - `Duration` - Remaining request budget.
    #[inline(always)]
    pub fn remaining(&self) -> Duration {
        self.get_deadline()
            .saturating_duration_since(Instant::now())
    }

    /// Returns the remaining budget in whole milliseconds (`0` once expired).
    ///
    /// # Returns
    ///
    /// - `u64` - Remaining request budget in milliseconds.
    #[inline(always)]
    pub fn remaining_ms(&self) -> u64 {
        let rem: Duration = self.remaining();
        rem.as_secs()
            .saturating_mul(1_000)
            .saturating_add(u64::from(rem.subsec_millis()))
    }

    /// Returns the elapsed duration in milliseconds since request entry.
    ///
    /// # Returns
    ///
    /// - `u64` - Elapsed milliseconds.
    #[inline(always)]
    pub fn elapsed_ms(&self) -> u64 {
        let elapsed: Duration = self.get_started_at().elapsed();
        elapsed
            .as_secs()
            .saturating_mul(1_000)
            .saturating_add(u64::from(elapsed.subsec_millis()))
    }

    /// Reports whether the effective deadline has expired.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `Instant::now() >= deadline`.
    #[inline(always)]
    pub fn is_expired(&self) -> bool {
        Instant::now() >= self.get_deadline()
    }
}

/// Lock-free fixed-point EWMA and rolling log2-bucket percentile tracker implementation.
impl AdaptiveLatencyTracker {
    /// Constructs a new lock-free [`AdaptiveLatencyTracker`] initialized in cold-start mode.
    ///
    /// # Arguments
    ///
    /// - `&TrackerParams` - Validated tracker parameters.
    ///
    /// # Returns
    ///
    /// - `Self` - Initialized latency tracker.
    pub(crate) fn new(params: &TrackerParams) -> Self {
        Self {
            min_timeout_ms: params.min_timeout_ms,
            max_timeout_ms: params.max_timeout_ms,
            base_multiplier_millis: u64::from(params.base_multiplier_millis),
            target_percentile_bps: u64::from(params.target_percentile_bps),
            min_samples: params.min_samples,
            ewma_alpha_256: u64::from(params.ewma_alpha_256),
            rolling_window_samples: params.rolling_window_samples,
            total_samples: AtomicU64::new(0),
            last_decay_total: AtomicU64::new(0),
            ewma_us_fp: AtomicU64::new(0),
            cached_p99_ms: AtomicU64::new(0),
            cached_ewma_ms: AtomicU64::new(0),
            cached_effective_ms: AtomicU64::new(params.initial_timeout_ms),
            groups: from_fn(|_: usize| HistogramBucketGroup::default()),
        }
    }

    /// Reads the cached `(effective_timeout_ms, p99_ms, ewma_ms, in_cold_start)` snapshot lock-free.
    ///
    /// # Returns
    ///
    /// - `TrackerSnapshot` - Lock-free current timeout snapshot.
    #[inline(always)]
    pub(crate) fn snapshot_fast(&self) -> TrackerSnapshot {
        let Self {
            min_samples,
            total_samples,
            cached_effective_ms,
            cached_p99_ms,
            cached_ewma_ms,
            ..
        } = self;
        let samples: u64 = total_samples.load(Ordering::Relaxed);
        let cold: bool = samples < *min_samples;
        let eff: u64 = cached_effective_ms.load(Ordering::Relaxed);
        let p99: u64 = cached_p99_ms.load(Ordering::Relaxed);
        let ewma: u64 = cached_ewma_ms.load(Ordering::Relaxed);
        (eff, p99, ewma, cold)
    }

    /// Records one completed request latency sample in microseconds using zero float arithmetic.
    ///
    /// # Arguments
    ///
    /// - `u64` - Observed request latency in microseconds.
    #[inline]
    pub(crate) fn record_sample_us(&self, latency_us: u64) {
        let Self {
            min_samples,
            ewma_alpha_256,
            rolling_window_samples,
            total_samples,
            last_decay_total,
            ewma_us_fp,
            cached_ewma_ms,
            groups,
            ..
        } = self;
        let bucket: usize = latency_us_to_bucket(latency_us);
        let group_idx: usize = bucket / BUCKETS_PER_GROUP;
        let slot_idx: usize = bucket % BUCKETS_PER_GROUP;
        groups[group_idx].counts[slot_idx].fetch_add(1, Ordering::Relaxed);
        let sample_fp: u64 = latency_us.saturating_mul(EWMA_FP_SCALE);
        let prev_fp: u64 = ewma_us_fp.load(Ordering::Relaxed);
        let new_fp: u64 = if prev_fp == 0 {
            sample_fp
        } else {
            let keep: u64 = EWMA_FP_SCALE - *ewma_alpha_256;
            if (prev_fp | sample_fp) < EWMA_FAST_U64_MAX {
                (prev_fp * keep + sample_fp * (*ewma_alpha_256)) >> EWMA_FP_SHIFT
            } else {
                let blended: u128 = u128::from(prev_fp)
                    .wrapping_mul(u128::from(keep))
                    .wrapping_add(u128::from(sample_fp).wrapping_mul(u128::from(*ewma_alpha_256)));
                (blended >> EWMA_FP_SHIFT) as u64
            }
        };
        ewma_us_fp.store(new_fp, Ordering::Relaxed);
        cached_ewma_ms.store(us_to_ms_ceil(new_fp >> EWMA_FP_SHIFT), Ordering::Relaxed);
        let total: u64 = total_samples.fetch_add(1, Ordering::Relaxed) + 1;
        let last_decay: u64 = last_decay_total.load(Ordering::Relaxed);
        if total.saturating_sub(last_decay) >= *rolling_window_samples {
            self.decay_window();
        }
        if total == *min_samples || (total > *min_samples && (total & RECOMPUTE_INTERVAL_MASK) == 0)
        {
            self.recompute_cached(total);
        }
    }

    /// Halves all 64 atomic histogram buckets to decay stale historical latency observations lock-free.
    #[cold]
    pub(crate) fn decay_window(&self) {
        let Self {
            rolling_window_samples,
            total_samples,
            last_decay_total,
            groups,
            ..
        } = self;
        let total: u64 = total_samples.load(Ordering::Relaxed);
        let prev_decay: u64 = last_decay_total.load(Ordering::Relaxed);
        if total.saturating_sub(prev_decay) < *rolling_window_samples {
            return;
        }
        last_decay_total.store(total, Ordering::Relaxed);
        for group in groups.iter() {
            for cell in group.counts.iter() {
                let cur: u64 = cell.load(Ordering::Relaxed);
                if cur > 0 {
                    cell.store(cur >> 1, Ordering::Relaxed);
                }
            }
        }
    }

    /// Recomputes `cached_p99_ms` and `cached_effective_ms` from the 64-bucket rolling histogram with zero floats.
    ///
    /// # Arguments
    ///
    /// - `u64` - Total completed sample count observed so far.
    #[cold]
    #[inline(never)]
    pub(crate) fn recompute_cached(&self, total_observed: u64) {
        let Self {
            min_timeout_ms,
            max_timeout_ms,
            base_multiplier_millis,
            target_percentile_bps,
            min_samples,
            cached_p99_ms,
            cached_effective_ms,
            groups,
            ..
        } = self;
        let mut counts: [u64; HISTOGRAM_BUCKETS] = [0u64; HISTOGRAM_BUCKETS];
        let mut sum: u64 = 0;
        for (g, group) in groups.iter().enumerate() {
            let base: usize = g * BUCKETS_PER_GROUP;
            for (s, cell) in group.counts.iter().enumerate() {
                let c: u64 = cell.load(Ordering::Relaxed);
                counts[base + s] = c;
                sum = sum.saturating_add(c);
            }
        }
        if sum == 0 {
            return;
        }
        let target_rank: u64 = (sum
            .saturating_mul(*target_percentile_bps)
            .saturating_add(PERCENTILE_BPS_DENOM - 1))
            / PERCENTILE_BPS_DENOM;
        let rank: u64 = target_rank.max(1);
        let mut acc: u64 = 0;
        let mut chosen_bucket: usize = HISTOGRAM_BUCKETS - 1;
        for (b, &count) in counts.iter().enumerate() {
            acc = acc.saturating_add(count);
            if acc >= rank {
                chosen_bucket = b;
                break;
            }
        }
        let p99_ms: u64 = BUCKET_UPPER_MS_LUT[chosen_bucket];
        cached_p99_ms.store(p99_ms, Ordering::Relaxed);
        if total_observed >= *min_samples {
            let scaled_ms: u64 = (p99_ms
                .saturating_mul(*base_multiplier_millis)
                .saturating_add(MULTIPLIER_MILLIS_DENOM / 2))
                / MULTIPLIER_MILLIS_DENOM;
            let clamped: u64 = scaled_ms.clamp(*min_timeout_ms, *max_timeout_ms);
            cached_effective_ms.store(clamped, Ordering::Relaxed);
        }
    }

    /// Returns a structured point-in-time [`AdaptiveTrackerMetrics`] snapshot.
    ///
    /// # Returns
    ///
    /// - `AdaptiveTrackerMetrics` - Current tracker metrics.
    #[inline]
    pub(crate) fn metrics(&self) -> AdaptiveTrackerMetrics {
        let Self {
            min_samples,
            total_samples,
            cached_effective_ms,
            cached_p99_ms,
            cached_ewma_ms,
            ..
        } = self;
        let total: u64 = total_samples.load(Ordering::Relaxed);
        AdaptiveTrackerMetrics {
            total_samples: total,
            effective_timeout_ms: cached_effective_ms.load(Ordering::Relaxed),
            p99_ms: cached_p99_ms.load(Ordering::Relaxed),
            ewma_ms: cached_ewma_ms.load(Ordering::Relaxed),
            in_cold_start: total < *min_samples,
        }
    }
}

/// Concise debug summary of [`AdaptiveTimeoutEngine`].
impl Debug for AdaptiveTimeoutEngine {
    /// Formats key metadata fields of [`AdaptiveTimeoutEngine`].
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let Self { inner } = self;
        f.debug_struct(DEBUG_ENGINE_NAME)
            .field(DEBUG_FIELD_ENABLED, &inner.enabled)
            .field(DEBUG_FIELD_MONITOR_ONLY, &inner.monitor_only)
            .field(DEBUG_FIELD_ROUTE_RULES, &inner.route_rules.len())
            .field(
                DEBUG_FIELD_GLOBAL_EFFECTIVE_MS,
                &inner
                    .global_tracker
                    .cached_effective_ms
                    .load(Ordering::Relaxed),
            )
            .finish()
    }
}

/// Core compilation, dynamic deadline computation, latency observation, and enforcement for [`AdaptiveTimeoutEngine`].
impl AdaptiveTimeoutEngine {
    /// Validates and compiles `config` into an immutable lock-free [`AdaptiveTimeoutEngine`].
    ///
    /// # Arguments
    ///
    /// - `AdaptiveTimeoutConfig` - Declarative adaptive timeout configuration.
    ///
    /// # Returns
    ///
    /// - `Result<Self, AdaptiveTimeoutError>` - Compiled engine or validation error.
    pub fn compile(config: AdaptiveTimeoutConfig) -> Result<Self, AdaptiveTimeoutError> {
        let global_params: TrackerParams = TrackerParams {
            min_timeout_ms: config.get_min_timeout_ms(),
            initial_timeout_ms: config.get_initial_timeout_ms(),
            max_timeout_ms: config.get_max_timeout_ms(),
            base_multiplier_millis: config.get_base_multiplier_millis(),
            target_percentile_bps: config.get_target_percentile_bps(),
            min_samples: config.get_min_samples(),
            ewma_alpha_256: config.get_ewma_alpha_256(),
            rolling_window_samples: config.get_rolling_window_samples(),
        };
        validate_tracker_params(&global_params)?;
        let client_header: &str = config.get_client_timeout_header();
        if !is_valid_http_token(client_header) {
            return Err(AdaptiveTimeoutError::InvalidHeaderName(
                client_header.to_owned(),
            ));
        }
        let timeout_header: &str = config.get_timeout_header_name();
        if !is_valid_http_token(timeout_header) {
            return Err(AdaptiveTimeoutError::InvalidHeaderName(
                timeout_header.to_owned(),
            ));
        }
        let p99_header: &str = config.get_p99_header_name();
        if !is_valid_http_token(p99_header) {
            return Err(AdaptiveTimeoutError::InvalidHeaderName(
                p99_header.to_owned(),
            ));
        }
        let content_type: &str = config.get_timeout_content_type();
        if content_type.is_empty() || contains_ctl_simd(content_type.as_bytes()) {
            return Err(AdaptiveTimeoutError::InvalidContentType);
        }
        let raw_rules: &[AdaptiveRouteRule] = config.get_route_rules();
        if raw_rules.len() > MAX_ROUTE_RULES {
            return Err(AdaptiveTimeoutError::TooManyRouteRules);
        }
        let mut seen_prefixes: HashSetXxHash3_64<String> =
            HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
        let mut compiled_rules: Vec<CompiledAdaptiveRouteRule> =
            Vec::with_capacity(raw_rules.len());
        let mut route_prefix_mask: [u64; 4] = [0u64; 4];
        let mut has_root_route_rule: bool = false;
        let mut min_route_prefix_len: usize = usize::MAX;
        for rule in raw_rules {
            let norm: String = normalize_path(rule.get_prefix())?;
            if !seen_prefixes.insert(norm.clone()) {
                return Err(AdaptiveTimeoutError::DuplicateRouteRule(norm));
            }
            let rule_params: TrackerParams = TrackerParams {
                min_timeout_ms: rule.get_min_timeout_ms(),
                initial_timeout_ms: rule.get_initial_timeout_ms(),
                max_timeout_ms: rule.get_max_timeout_ms(),
                base_multiplier_millis: rule.get_base_multiplier_millis(),
                target_percentile_bps: rule.get_target_percentile_bps(),
                min_samples: rule.get_min_samples(),
                ewma_alpha_256: rule.get_ewma_alpha_256(),
                rolling_window_samples: rule.get_rolling_window_samples(),
            };
            validate_tracker_params(&rule_params)?;
            let pb: &[u8] = norm.as_bytes();
            let is_root: bool = pb.len() == 1;
            if is_root {
                has_root_route_rule = true;
            } else if pb.len() < min_route_prefix_len {
                min_route_prefix_len = pb.len();
            }
            let tracker: AdaptiveLatencyTracker = AdaptiveLatencyTracker::new(&rule_params);
            compiled_rules.push(CompiledAdaptiveRouteRule {
                prefix: norm.into_boxed_str(),
                is_root,
                tracker,
            });
        }
        for rule in compiled_rules.iter() {
            if !rule.is_root {
                let mix: u8 = route_mix_byte(rule.prefix.as_bytes(), min_route_prefix_len);
                mask256_set(&mut route_prefix_mask, mix);
            }
        }
        compiled_rules.sort_by_key(|r: &CompiledAdaptiveRouteRule| Reverse(r.prefix.len()));
        let (
            (excluded_small, excluded_set),
            (excluded_first_mask, excluded_len_mask, min_excluded_len, max_excluded_len),
        ): (CompiledExcludedPaths, ExactExclusionMeta) =
            compile_exact_exclusions(config.get_excluded_paths())?;
        let (
            excluded_prefixes,
            (excluded_prefix_mask, has_root_excluded_prefix, min_excluded_prefix_len),
        ): CompiledExcludedPrefixes = compile_prefix_exclusions(config.get_excluded_prefixes())?;
        let has_exclusions: bool =
            !excluded_small.is_empty() || excluded_set.is_some() || !excluded_prefixes.is_empty();
        let timeout_header_lower: Box<str> = timeout_header.to_ascii_lowercase().into_boxed_str();
        let retry_after_str: Box<str> = config.get_retry_after_secs().to_string().into_boxed_str();
        let timeout_body: Box<[u8]> = config.get_timeout_body().as_slice().into();
        let wire_504_prefix: Box<[u8]> = build_wire_504_prefix(
            content_type,
            &retry_after_str,
            timeout_body.len(),
            &timeout_header_lower,
        );
        let global_tracker: AdaptiveLatencyTracker = AdaptiveLatencyTracker::new(&global_params);
        let telemetry: Box<[AdaptiveTelemetryStripe; TELEMETRY_STRIPES]> =
            Box::new(from_fn(|_: usize| AdaptiveTelemetryStripe::default()));
        Ok(Self {
            inner: Arc::new(AdaptiveTimeoutEngineInner {
                enabled: config.get_enabled(),
                monitor_only: config.get_monitor_only(),
                global_tracker,
                route_rules: compiled_rules.into_boxed_slice(),
                route_prefix_mask,
                has_root_route_rule,
                min_route_prefix_len,
                honor_client_timeout: config.get_honor_client_timeout(),
                honor_grpc_timeout: config.get_honor_grpc_timeout(),
                client_timeout_header_lower: client_header.to_ascii_lowercase().into_boxed_str(),
                emit_timeout_header: config.get_emit_timeout_header(),
                timeout_header_lower,
                emit_p99_header: config.get_emit_p99_header(),
                p99_header_lower: p99_header.to_ascii_lowercase().into_boxed_str(),
                retry_after_str,
                timeout_content_type: content_type.to_owned().into_boxed_str(),
                timeout_body,
                wire_504_prefix,
                has_exclusions,
                excluded_small,
                excluded_set,
                excluded_first_mask,
                excluded_len_mask,
                min_excluded_len,
                max_excluded_len,
                excluded_prefixes,
                excluded_prefix_mask,
                has_root_excluded_prefix,
                min_excluded_prefix_len,
                telemetry,
            }),
        })
    }

    /// Checks whether `path` is excluded by exact-path or segment-bounded prefix rules.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when bypassed.
    #[inline]
    pub(crate) fn is_path_excluded(&self, path: &str) -> bool {
        let Self { inner } = self;
        if !inner.has_exclusions {
            return false;
        }
        let pb: &[u8] = path.as_bytes();
        let plen: usize = pb.len();
        if plen >= inner.min_excluded_len
            && plen <= inner.max_excluded_len
            && (inner.excluded_len_mask & len_bit(plen)) != 0
            && (plen == 1 || mask256_contains(&inner.excluded_first_mask, pb[1]))
        {
            if let Some(ref set) = inner.excluded_set {
                if set.contains(path) {
                    return true;
                }
            } else {
                for excluded in inner.excluded_small.iter() {
                    if excluded.len() == plen && excluded.as_ref() == path {
                        return true;
                    }
                }
            }
        }
        if !inner.excluded_prefixes.is_empty() {
            if inner.has_root_excluded_prefix {
                return true;
            }
            if plen >= inner.min_excluded_prefix_len
                && mask256_contains(&inner.excluded_prefix_mask, pb[1])
            {
                for prefix in inner.excluded_prefixes.iter() {
                    if path_matches_prefix(path, prefix.as_ref()) {
                        return true;
                    }
                }
            }
        }
        false
    }

    /// Matches `path` against longest-prefix-first route rules using a 256-bit first-byte prefilter.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Matched route rule index, or `None` for global fallback.
    #[inline]
    pub(crate) fn match_route_rule(&self, path: &str) -> Option<usize> {
        let Self { inner } = self;
        if inner.route_rules.is_empty() {
            return None;
        }
        let pb: &[u8] = path.as_bytes();
        if !inner.has_root_route_rule
            && (pb.len() < inner.min_route_prefix_len
                || !mask256_contains(
                    &inner.route_prefix_mask,
                    route_mix_byte(pb, inner.min_route_prefix_len),
                ))
        {
            return None;
        }
        for (idx, rule) in inner.route_rules.iter().enumerate() {
            if rule.is_root || path_matches_prefix(path, rule.prefix.as_ref()) {
                return Some(idx);
            }
        }
        None
    }

    /// Returns a reference to the tracker associated with `rule_index` (or global fallback when `None`).
    ///
    /// # Arguments
    ///
    /// - `Option<usize>` - Matched route rule index.
    ///
    /// # Returns
    ///
    /// - `&AdaptiveLatencyTracker` - Owning latency tracker.
    #[inline(always)]
    pub(crate) fn tracker_for(&self, rule_index: Option<usize>) -> &AdaptiveLatencyTracker {
        let Self { inner } = self;
        match rule_index {
            Some(idx) => &inner.route_rules[idx].tracker,
            None => &inner.global_tracker,
        }
    }

    /// Directly records a latency sample (in microseconds) for `path` into the matching tracker.
    ///
    /// Useful for synthetic warm-up, external latency feeds, or deterministic testing.
    ///
    /// # Arguments
    ///
    /// - `&str` - Route path selecting the route rule or global tracker.
    /// - `u64` - Observed latency in microseconds.
    #[inline]
    pub fn record_latency_us(&self, path: &str, latency_us: u64) {
        let Self { inner } = self;
        let rule_index: Option<usize> = self.match_route_rule(path);
        self.tracker_for(rule_index).record_sample_us(latency_us);
        inner.telemetry[current_stripe_idx()]
            .samples_no_header
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Returns a point-in-time [`AdaptiveTrackerMetrics`] snapshot for the global fallback tracker.
    ///
    /// # Returns
    ///
    /// - `AdaptiveTrackerMetrics` - Global tracker metrics.
    #[inline]
    pub fn global_tracker_metrics(&self) -> AdaptiveTrackerMetrics {
        let Self { inner } = self;
        inner.global_tracker.metrics()
    }

    /// Returns a point-in-time [`AdaptiveTrackerMetrics`] snapshot for the tracker matching `path`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Request path to resolve against configured route rules.
    ///
    /// # Returns
    ///
    /// - `AdaptiveTrackerMetrics` - Matching route tracker metrics (or global fallback).
    #[inline]
    pub fn tracker_metrics_for_path(&self, path: &str) -> AdaptiveTrackerMetrics {
        let rule_index: Option<usize> = self.match_route_rule(path);
        self.tracker_for(rule_index).metrics()
    }

    /// Cold-path handler recording a bypassed request summary for disabled configs or excluded paths.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    /// - `&AdaptiveTelemetryStripe` - Pre-selected telemetry stripe.
    /// - `Instant` - Request entry timestamp.
    ///
    /// # Returns
    ///
    /// - `AdaptiveTimeoutSummary` - Bypassed summary.
    #[cold]
    #[inline(never)]
    fn bypass_request_cold(
        &self,
        ctx: &mut Context,
        stripe: &AdaptiveTelemetryStripe,
        now: Instant,
    ) -> AdaptiveTimeoutSummary {
        let Self { inner } = self;
        stripe.bypassed.fetch_add(1, Ordering::Relaxed);
        let summary: AdaptiveTimeoutSummary = AdaptiveTimeoutSummary {
            started_at: now,
            deadline: now,
            effective_timeout_ms: 0,
            budget_ms: 0,
            p99_ms: 0,
            ewma_ms: 0,
            client_requested_ms: None,
            rule_index: None,
            action: AdaptiveTimeoutAction::Bypassed,
            timed_out: false,
            monitor_only: inner.monitor_only,
            bypassed: true,
        };
        store_summary_attr_reuse(ctx, summary);
        summary
    }

    /// Evaluates the incoming request phase, computes the adaptive deadline budget, and stores [`AdaptiveTimeoutSummary`] in `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `AdaptiveTimeoutSummary` - Computed per-request deadline summary.
    #[inline]
    pub fn evaluate_request(&self, ctx: &mut Context) -> AdaptiveTimeoutSummary {
        let Self { inner } = self;
        let stripe: &AdaptiveTelemetryStripe = &inner.telemetry[current_stripe_idx()];
        let now: Instant = Instant::now();
        let path: &str = ctx.get_request().get_path();
        if !inner.enabled || self.is_path_excluded(path) {
            return self.bypass_request_cold(ctx, stripe, now);
        }
        let req: &Request = ctx.get_request();
        let rule_index: Option<usize> = self.match_route_rule(path);
        let is_route: bool = rule_index.is_some();
        let tracker: &AdaptiveLatencyTracker = self.tracker_for(rule_index);
        let (effective_timeout_ms, p99_ms, ewma_ms, in_cold_start): TrackerSnapshot =
            tracker.snapshot_fast();
        let mut client_requested_ms: Option<u64> = None;
        if inner.honor_client_timeout {
            let (primary_hdr, grpc_hdr): ScannedTimeoutHeaders<'_> = scan_client_timeout_headers(
                req.get_headers(),
                inner.client_timeout_header_lower.as_ref(),
                inner.honor_grpc_timeout,
            );
            client_requested_ms = primary_hdr
                .and_then(parse_http_timeout_ms)
                .or_else(|| grpc_hdr.and_then(parse_grpc_timeout_ms));
        }
        let (budget_ms, action): (u64, AdaptiveTimeoutAction) = match client_requested_ms {
            Some(client_ms) if client_ms < effective_timeout_ms => {
                let clamped: u64 = client_ms.max(tracker.min_timeout_ms);
                if is_route {
                    stripe.route_clamped.fetch_add(1, Ordering::Relaxed);
                } else {
                    stripe.global_clamped.fetch_add(1, Ordering::Relaxed);
                }
                (clamped, AdaptiveTimeoutAction::ClientClamped)
            }
            _ => {
                if in_cold_start {
                    if is_route {
                        stripe.route_cold.fetch_add(1, Ordering::Relaxed);
                    } else {
                        stripe.global_cold.fetch_add(1, Ordering::Relaxed);
                    }
                    (effective_timeout_ms, AdaptiveTimeoutAction::ColdStart)
                } else {
                    if is_route {
                        stripe.route_adaptive.fetch_add(1, Ordering::Relaxed);
                    } else {
                        stripe.global_adaptive.fetch_add(1, Ordering::Relaxed);
                    }
                    (effective_timeout_ms, AdaptiveTimeoutAction::Adaptive)
                }
            }
        };
        let deadline: Instant = now
            .checked_add(Duration::from_millis(budget_ms))
            .unwrap_or(now);
        let summary: AdaptiveTimeoutSummary = AdaptiveTimeoutSummary {
            started_at: now,
            deadline,
            effective_timeout_ms,
            budget_ms,
            p99_ms,
            ewma_ms,
            client_requested_ms,
            rule_index,
            action,
            timed_out: false,
            monitor_only: inner.monitor_only,
            bypassed: false,
        };
        store_summary_attr_reuse(ctx, summary);
        summary
    }

    /// Populates `response` with `504 Gateway Timeout`, `Retry-After`, `X-Adaptive-Timeout-Ms`, `Content-Type`, and body (`HEAD`-aware).
    ///
    /// # Arguments
    ///
    /// - `&mut Response` - Outgoing HTTP response.
    /// - `u64` - Active request timeout budget in milliseconds.
    /// - `bool` - `true` when the request method is `HEAD` (omits body).
    pub fn apply_timeout_response(&self, response: &mut Response, budget_ms: u64, is_head: bool) {
        let Self { inner } = self;
        let mut num_buf: MaybeUninit<[u8; U64_STACK_CAP]> = MaybeUninit::uninit();
        let budget_str: &str = format_u64_stack(budget_ms, &mut num_buf);
        response.set_status_code(HttpStatus::GatewayTimeout.code());
        set_response_header_reused(response, CONTENT_TYPE, inner.timeout_content_type.as_ref());
        set_response_header_reused(response, HEADER_RETRY_AFTER, inner.retry_after_str.as_ref());
        set_response_header_reused(response, inner.timeout_header_lower.as_ref(), budget_str);
        if is_head {
            response.set_body(Vec::new());
        } else {
            response.set_body(inner.timeout_body.as_ref());
        }
    }

    /// Cold-path handler invoked when a request exceeds its adaptive deadline at response time.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request/response context.
    /// - `&AdaptiveTelemetryStripe` - Pre-selected telemetry stripe.
    /// - `AdaptiveTimeoutSummary` - Request summary snapshot.
    ///
    /// # Returns
    ///
    /// - `Result<Status, PendingTimeoutWire>` - Enforcement result or pending HTTP/1.1 wire flush.
    #[cold]
    #[inline(never)]
    fn handle_expired_response_cold(
        &self,
        ctx: &mut Context,
        stripe: &AdaptiveTelemetryStripe,
        mut summary: AdaptiveTimeoutSummary,
    ) -> Result<Status, PendingTimeoutWire> {
        let Self { inner } = self;
        summary.timed_out = true;
        if inner.monitor_only {
            summary.action = AdaptiveTimeoutAction::MonitorExceeded;
            store_summary_attr_reuse(ctx, summary);
            stripe.monitor_observations.fetch_add(1, Ordering::Relaxed);
            self.emit_response_headers(ctx, stripe, summary.budget_ms, summary.p99_ms);
            return Ok(Status::Continue);
        }
        summary.action = AdaptiveTimeoutAction::EnforcedTimeout;
        store_summary_attr_reuse(ctx, summary);
        stripe.samples_no_header.fetch_add(1, Ordering::Relaxed);
        stripe.timeouts_enforced.fetch_add(1, Ordering::Relaxed);
        let is_head: bool = ctx.get_request().get_method().is_head();
        let is_h1: bool = ctx.get_request().get_version().is_http1_1();
        self.apply_timeout_response(ctx.get_mut_response(), summary.budget_ms, is_head);
        if is_h1 {
            return Err(PendingTimeoutWire {
                budget_ms: summary.budget_ms,
                is_head,
            });
        }
        Ok(Status::Reject)
    }

    /// Evaluates the response phase, records observed latency, emits optional headers, and enforces `504` on expired deadlines.
    ///
    /// Returns `Ok(Status::Continue)` when the response proceeds synchronously, `Ok(Status::Reject)`
    /// when a structured non-HTTP/1.1 `504` response was written, or `Err(pending)` when HTTP/1.1
    /// should flush a frozen `504` wire frame asynchronously.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `Result<Status, PendingTimeoutWire>` - Synchronous continuation or pending frozen HTTP/1.1 wire flush.
    pub(crate) fn evaluate_response_internal(
        &self,
        ctx: &mut Context,
    ) -> Result<Status, PendingTimeoutWire> {
        let Self { inner } = self;
        let Some(summary_ref) = read_summary_attr_ref(ctx) else {
            return Ok(Status::Continue);
        };
        if summary_ref.bypassed {
            return Ok(Status::Continue);
        }
        let now: Instant = Instant::now();
        let elapsed: Duration = now.saturating_duration_since(summary_ref.started_at);
        let elapsed_us: u64 = elapsed
            .as_secs()
            .saturating_mul(1_000_000)
            .saturating_add(u64::from(elapsed.subsec_micros()));
        let stripe: &AdaptiveTelemetryStripe = &inner.telemetry[current_stripe_idx()];
        let tracker: &AdaptiveLatencyTracker = self.tracker_for(summary_ref.rule_index);
        tracker.record_sample_us(elapsed_us);
        if now >= summary_ref.deadline {
            let expired: AdaptiveTimeoutSummary = *summary_ref;
            return self.handle_expired_response_cold(ctx, stripe, expired);
        }
        let budget_ms: u64 = summary_ref.budget_ms;
        let p99_ms: u64 = summary_ref.p99_ms;
        self.emit_response_headers(ctx, stripe, budget_ms, p99_ms);
        Ok(Status::Continue)
    }

    /// Evaluates the response phase directly without network I/O, returning the updated [`AdaptiveTimeoutSummary`].
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `Option<AdaptiveTimeoutSummary>` - Updated summary when present.
    #[inline]
    pub fn evaluate_response(&self, ctx: &mut Context) -> Option<AdaptiveTimeoutSummary> {
        let _: Result<Status, PendingTimeoutWire> = self.evaluate_response_internal(ctx);
        read_summary_attr(ctx)
    }

    /// Emits optional `X-Adaptive-Timeout-Ms` and `X-Adaptive-P99-Ms` headers onto `ctx.response`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request/response context.
    /// - `&AdaptiveTelemetryStripe` - Pre-selected telemetry stripe for this thread.
    /// - `u64` - Active request timeout budget in milliseconds.
    /// - `u64` - Observed rolling target percentile latency in milliseconds.
    #[inline]
    pub(crate) fn emit_response_headers(
        &self,
        ctx: &mut Context,
        stripe: &AdaptiveTelemetryStripe,
        budget_ms: u64,
        p99_ms: u64,
    ) {
        let Self { inner } = self;
        if !inner.emit_timeout_header && !inner.emit_p99_header {
            stripe.samples_no_header.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let response: &mut Response = ctx.get_mut_response();
        if inner.emit_timeout_header && inner.emit_p99_header {
            let mut b1: MaybeUninit<[u8; U64_STACK_CAP]> = MaybeUninit::uninit();
            let v1: &str = format_u64_stack(budget_ms, &mut b1);
            let mut b2: MaybeUninit<[u8; U64_STACK_CAP]> = MaybeUninit::uninit();
            let v2: &str = format_u64_stack(p99_ms, &mut b2);
            set_response_headers_pair_reused(
                response,
                inner.timeout_header_lower.as_ref(),
                v1,
                inner.p99_header_lower.as_ref(),
                v2,
            );
        } else if inner.emit_timeout_header {
            let mut buf: MaybeUninit<[u8; U64_STACK_CAP]> = MaybeUninit::uninit();
            let val: &str = format_u64_stack(budget_ms, &mut buf);
            set_response_header_reused(response, inner.timeout_header_lower.as_ref(), val);
        } else {
            let mut buf: MaybeUninit<[u8; U64_STACK_CAP]> = MaybeUninit::uninit();
            let val: &str = format_u64_stack(p99_ms, &mut buf);
            set_response_header_reused(response, inner.p99_header_lower.as_ref(), val);
        }
        stripe.headers_emitted.fetch_add(1, Ordering::Relaxed);
    }

    /// Aggregates a point-in-time telemetry snapshot across all 32 cache-line-aligned atomic stripes.
    ///
    /// # Returns
    ///
    /// - `AdaptiveTimeoutStats` - Aggregated telemetry counters.
    pub fn stats(&self) -> AdaptiveTimeoutStats {
        let Self { inner } = self;
        let mut snap: AdaptiveTimeoutStats = AdaptiveTimeoutStats::default();
        for stripe in inner.telemetry.iter() {
            let r_cold: u64 = stripe.route_cold.load(Ordering::Relaxed);
            let r_adap: u64 = stripe.route_adaptive.load(Ordering::Relaxed);
            let r_clamp: u64 = stripe.route_clamped.load(Ordering::Relaxed);
            let g_cold: u64 = stripe.global_cold.load(Ordering::Relaxed);
            let g_adap: u64 = stripe.global_adaptive.load(Ordering::Relaxed);
            let g_clamp: u64 = stripe.global_clamped.load(Ordering::Relaxed);
            let s_no_hdr: u64 = stripe.samples_no_header.load(Ordering::Relaxed);
            let hdr_emitted: u64 = stripe.headers_emitted.load(Ordering::Relaxed);
            snap.bypassed += stripe.bypassed.load(Ordering::Relaxed);
            snap.cold_start_requests += r_cold + g_cold;
            snap.adaptive_requests += r_adap + g_adap;
            snap.client_clamped += r_clamp + g_clamp;
            snap.route_rule_hits += r_cold + r_adap + r_clamp;
            snap.global_fallback_hits += g_cold + g_adap + g_clamp;
            snap.headers_emitted += hdr_emitted;
            snap.samples_recorded += s_no_hdr + hdr_emitted;
            snap.timeouts_enforced += stripe.timeouts_enforced.load(Ordering::Relaxed);
            snap.monitor_observations += stripe.monitor_observations.load(Ordering::Relaxed);
        }
        snap.total_requests = snap
            .bypassed
            .saturating_add(snap.route_rule_hits)
            .saturating_add(snap.global_fallback_hits);
        snap
    }

    /// Resets all 32 cache-line-aligned telemetry stripes to zero.
    pub fn reset_stats(&self) {
        let Self { inner } = self;
        for stripe in inner.telemetry.iter() {
            stripe.bypassed.store(0, Ordering::Relaxed);
            stripe.route_cold.store(0, Ordering::Relaxed);
            stripe.route_adaptive.store(0, Ordering::Relaxed);
            stripe.route_clamped.store(0, Ordering::Relaxed);
            stripe.global_cold.store(0, Ordering::Relaxed);
            stripe.global_adaptive.store(0, Ordering::Relaxed);
            stripe.global_clamped.store(0, Ordering::Relaxed);
            stripe.samples_no_header.store(0, Ordering::Relaxed);
            stripe.timeouts_enforced.store(0, Ordering::Relaxed);
            stripe.monitor_observations.store(0, Ordering::Relaxed);
            stripe.headers_emitted.store(0, Ordering::Relaxed);
        }
    }
}

/// Process-wide lifecycle, context budget helpers, and telemetry APIs for [`AdaptiveTimeoutPlugin`].
impl AdaptiveTimeoutPlugin {
    /// Compiles `config` and installs the global [`AdaptiveTimeoutEngine`] once before server startup.
    ///
    /// # Arguments
    ///
    /// - `AdaptiveTimeoutConfig` - Declarative adaptive timeout configuration.
    ///
    /// # Returns
    ///
    /// - `Result<AdaptiveTimeoutEngine, AdaptiveTimeoutError>` - Cloned handle to the installed engine, or validation/already-initialized error.
    pub fn init(
        config: AdaptiveTimeoutConfig,
    ) -> Result<AdaptiveTimeoutEngine, AdaptiveTimeoutError> {
        let engine: AdaptiveTimeoutEngine = AdaptiveTimeoutEngine::compile(config)?;
        GLOBAL_ADAPTIVE_TIMEOUT
            .set(engine.clone())
            .map_err(|_: AdaptiveTimeoutEngine| AdaptiveTimeoutError::AlreadyInitialized)?;
        Ok(engine)
    }

    /// Reports whether [`AdaptiveTimeoutPlugin::init`] has installed a global engine.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when initialized.
    #[inline(always)]
    pub fn is_initialized() -> bool {
        GLOBAL_ADAPTIVE_TIMEOUT.get().is_some()
    }

    /// Returns a cloned handle to the globally initialized [`AdaptiveTimeoutEngine`], if installed.
    ///
    /// # Returns
    ///
    /// - `Option<AdaptiveTimeoutEngine>` - Global engine handle, or `None`.
    #[inline(always)]
    pub fn engine() -> Option<AdaptiveTimeoutEngine> {
        GLOBAL_ADAPTIVE_TIMEOUT.get().cloned()
    }

    /// Reads the [`AdaptiveTimeoutSummary`] attached to `ctx` by [`AdaptiveTimeoutRequestHook`].
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<AdaptiveTimeoutSummary>` - Stored summary when present.
    #[inline(always)]
    pub fn summary(ctx: &Context) -> Option<AdaptiveTimeoutSummary> {
        read_summary_attr(ctx)
    }

    /// Returns the remaining request deadline budget in milliseconds from `ctx`, or `None` if bypassed or absent.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<u64>` - Remaining budget in milliseconds (`Some(0)` once expired), or `None` when no budget applies.
    #[inline(always)]
    pub fn remaining_budget_ms(ctx: &Context) -> Option<u64> {
        let summary: AdaptiveTimeoutSummary = read_summary_attr(ctx)?;
        if summary.bypassed {
            return None;
        }
        Some(summary.remaining_ms())
    }

    /// Executes `future` bounded by the active adaptive deadline stored in `ctx`.
    ///
    /// Runs `future` unbounded when no active (non-bypassed) adaptive timeout summary is attached to `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    /// - `F` - Async operation to bound by the remaining deadline budget.
    ///
    /// # Returns
    ///
    /// - `Result<T, AdaptiveTimeoutError>` - Future output or [`AdaptiveTimeoutError::DeadlineExceeded`].
    pub async fn run_with_budget<F, T>(ctx: &Context, future: F) -> Result<T, AdaptiveTimeoutError>
    where
        F: Future<Output = T>,
    {
        let Some(summary) = read_summary_attr(ctx) else {
            return Ok(future.await);
        };
        if summary.bypassed {
            return Ok(future.await);
        }
        let remaining: Duration = summary.remaining();
        if remaining.is_zero() {
            return Err(AdaptiveTimeoutError::DeadlineExceeded);
        }
        timeout(remaining, future)
            .await
            .map_err(|_| AdaptiveTimeoutError::DeadlineExceeded)
    }

    /// Returns aggregated global telemetry counters, or zeros when uninitialized.
    ///
    /// # Returns
    ///
    /// - `AdaptiveTimeoutStats` - Aggregated telemetry snapshot.
    pub fn stats() -> AdaptiveTimeoutStats {
        GLOBAL_ADAPTIVE_TIMEOUT
            .get()
            .map_or_else(AdaptiveTimeoutStats::default, AdaptiveTimeoutEngine::stats)
    }

    /// Resets global telemetry counters when initialized.
    pub fn reset_stats() {
        if let Some(engine) = GLOBAL_ADAPTIVE_TIMEOUT.get() {
            engine.reset_stats();
        }
    }
}

/// Implements [`ServerHook`] for [`AdaptiveTimeoutRequestHook`] (`#[request_middleware(-162)]`).
impl ServerHook for AdaptiveTimeoutRequestHook {
    /// Constructs a per-request [`AdaptiveTimeoutRequestHook`].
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

    /// Synchronously resolves the dynamic EWMA/p99 request deadline without allocating an async future.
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
        if let Some(engine) = GLOBAL_ADAPTIVE_TIMEOUT.get() {
            let _: AdaptiveTimeoutSummary = engine.evaluate_request(ctx);
        }
        Some(Status::Continue)
    }

    /// Fallback async entry point delegating to [`Self::try_handle_sync`].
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

/// Implements [`ServerHook`] for [`AdaptiveTimeoutResponseHook`] (`#[response_middleware(-4)]`).
impl ServerHook for AdaptiveTimeoutResponseHook {
    /// Constructs a per-response [`AdaptiveTimeoutResponseHook`].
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

    /// Synchronously records latency, emits optional headers, and defers to [`Self::handle`] only when flushing a frozen HTTP/1.1 `504` wire frame.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` / `Some(Status::Reject)` synchronously, or `None` to flush HTTP/1.1 `504` wire bytes asynchronously.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = GLOBAL_ADAPTIVE_TIMEOUT.get() else {
            return Some(Status::Continue);
        };
        match engine.evaluate_response_internal(ctx) {
            Ok(status) => Some(status),
            Err(pending) => {
                stash_pending_wire(ctx, pending);
                None
            }
        }
    }

    /// Flushes a frozen HTTP/1.1 `504 Gateway Timeout` wire frame when staged by `try_handle_sync`, or evaluates directly.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Reject` when an enforced `504` response was sent; `Status::Continue` otherwise.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(engine) = GLOBAL_ADAPTIVE_TIMEOUT.get() else {
            return Status::Continue;
        };
        if let Some(pending) = take_pending_wire(ctx) {
            send_h1_504_wire(
                stream,
                engine.inner.wire_504_prefix.as_ref(),
                pending.budget_ms,
                engine.inner.timeout_body.as_ref(),
                pending.is_head,
            )
            .await;
            return Status::Reject;
        }
        match engine.evaluate_response_internal(ctx) {
            Ok(status) => status,
            Err(pending) => {
                send_h1_504_wire(
                    stream,
                    engine.inner.wire_504_prefix.as_ref(),
                    pending.budget_ms,
                    engine.inner.timeout_body.as_ref(),
                    pending.is_head,
                )
                .await;
                Status::Reject
            }
        }
    }
}
