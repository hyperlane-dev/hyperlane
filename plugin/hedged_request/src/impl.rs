use super::*;

/// Implements [`Display`] for [`HedgedRequestError`].
impl Display for HedgedRequestError {
    /// Formats a human-readable validation or initialization error message.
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
            Self::InvalidDelayBounds => f.write_str(ERR_INVALID_DELAY_BOUNDS),
            Self::InvalidQuantile => f.write_str(ERR_INVALID_QUANTILE),
            Self::InvalidRollingWindow => f.write_str(ERR_INVALID_WINDOW),
            Self::InvalidHedgeRatio => f.write_str(ERR_INVALID_HEDGE_RATIO),
            Self::InvalidBudgetCap => f.write_str(ERR_INVALID_BUDGET_CAP),
            Self::InvalidDeadlineBudget => f.write_str(ERR_INVALID_DEADLINE_BUDGET),
            Self::InvalidMaxAttempts => f.write_str(ERR_INVALID_MAX_ATTEMPTS),
            Self::EmptyMethodMask => f.write_str(ERR_EMPTY_METHOD_MASK),
            Self::InvalidHeaderName(name) => write!(f, "{ERR_INVALID_HEADER_NAME}{name}"),
            Self::InvalidPath(path) => write!(f, "{ERR_INVALID_PATH}{path}"),
            Self::DuplicateRouteRule(prefix) => write!(f, "{ERR_DUPLICATE_ROUTE_RULE}{prefix}"),
            Self::TooManyRouteRules => f.write_str(ERR_TOO_MANY_ROUTE_RULES),
            Self::AlreadyInitialized => f.write_str(ERR_ALREADY_INITIALIZED),
        }
    }
}

/// Implements [`Error`] for [`HedgedRequestError`].
impl Error for HedgedRequestError {}

/// Inherent helpers for [`HedgeEligibility`].
impl HedgeEligibility {
    /// Reports whether this eligibility classification allows issuing a live hedge attempt.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` only for [`Self::Eligible`].
    #[inline(always)]
    #[must_use]
    pub const fn can_hedge(self) -> bool {
        matches!(self, Self::Eligible)
    }
}

/// Inherent builders for [`HedgedRouteRule`].
impl HedgedRouteRule {
    /// Creates a new segment-bounded per-prefix hedged request route rule with Tail-at-Scale defaults.
    ///
    /// # Arguments
    ///
    /// - `P` - Segment-bounded route prefix starting with `'/'`.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed route rule.
    #[must_use]
    pub fn new<P>(prefix: P) -> Self
    where
        P: Into<String>,
    {
        Self {
            prefix: prefix.into(),
            delay_mode: HedgeDelayMode::Adaptive,
            min_hedge_delay_ms: DEFAULT_MIN_HEDGE_DELAY_MS,
            initial_hedge_delay_ms: DEFAULT_INITIAL_HEDGE_DELAY_MS,
            max_hedge_delay_ms: DEFAULT_MAX_HEDGE_DELAY_MS,
            target_quantile_bps: DEFAULT_TARGET_QUANTILE_BPS,
            min_samples: DEFAULT_MIN_SAMPLES,
            rolling_window_samples: DEFAULT_ROLLING_WINDOW_SAMPLES,
            max_hedge_ratio_bps: DEFAULT_MAX_HEDGE_RATIO_BPS,
            budget_burst_tokens: DEFAULT_BUDGET_BURST_TOKENS,
            max_inflight_hedges: DEFAULT_MAX_INFLIGHT_HEDGES,
            deadline_budget_ms: DEFAULT_DEADLINE_BUDGET_MS,
            max_attempts: DEFAULT_MAX_ATTEMPTS,
        }
    }

    /// Sets the delay calculation mode (`Adaptive` or `Fixed`).
    ///
    /// # Arguments
    ///
    /// - `HedgeDelayMode` - Delay strategy.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated route rule.
    #[must_use]
    pub fn with_delay_mode(mut self, mode: HedgeDelayMode) -> Self {
        let _: &mut Self = self.set_delay_mode(mode);
        self
    }

    /// Sets the minimum adaptive hedge delay clamp in milliseconds.
    ///
    /// # Arguments
    ///
    /// - `u64` - Minimum delay in milliseconds (`>= 1`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated route rule.
    #[must_use]
    pub fn with_min_hedge_delay_ms(mut self, ms: u64) -> Self {
        let _: &mut Self = self.set_min_hedge_delay_ms(ms);
        self
    }

    /// Sets the cold-start adaptive delay or constant fixed hedge delay in milliseconds.
    ///
    /// # Arguments
    ///
    /// - `u64` - Initial or fixed delay in milliseconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated route rule.
    #[must_use]
    pub fn with_initial_hedge_delay_ms(mut self, ms: u64) -> Self {
        let _: &mut Self = self.set_initial_hedge_delay_ms(ms);
        self
    }

    /// Sets the maximum adaptive hedge delay clamp in milliseconds.
    ///
    /// # Arguments
    ///
    /// - `u64` - Maximum delay in milliseconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated route rule.
    #[must_use]
    pub fn with_max_hedge_delay_ms(mut self, ms: u64) -> Self {
        let _: &mut Self = self.set_max_hedge_delay_ms(ms);
        self
    }

    /// Sets the adaptive target latency quantile in basis points (`5_000..=9_999`).
    ///
    /// # Arguments
    ///
    /// - `u16` - Target quantile in basis points (`9_500` = `p95`, `9_900` = `p99`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated route rule.
    #[must_use]
    pub fn with_target_quantile_bps(mut self, bps: u16) -> Self {
        let _: &mut Self = self.set_target_quantile_bps(bps);
        self
    }

    /// Sets the minimum completed sample count before leaving cold-start mode.
    ///
    /// # Arguments
    ///
    /// - `u64` - Minimum samples.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated route rule.
    #[must_use]
    pub fn with_min_samples(mut self, samples: u64) -> Self {
        let _: &mut Self = self.set_min_samples(samples);
        self
    }

    /// Sets the rolling histogram sample window before atomic halving decay.
    ///
    /// # Arguments
    ///
    /// - `u64` - Rolling window sample count.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated route rule.
    #[must_use]
    pub fn with_rolling_window_samples(mut self, samples: u64) -> Self {
        let _: &mut Self = self.set_rolling_window_samples(samples);
        self
    }

    /// Sets the maximum hedge ratio in basis points (`1..=5_000`, e.g., `1_000` = 10%).
    ///
    /// # Arguments
    ///
    /// - `u16` - Hedge ratio cap in basis points.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated route rule.
    #[must_use]
    pub fn with_max_hedge_ratio_bps(mut self, bps: u16) -> Self {
        let _: &mut Self = self.set_max_hedge_ratio_bps(bps);
        self
    }

    /// Sets the token-bucket burst capacity in whole hedge permits.
    ///
    /// # Arguments
    ///
    /// - `u64` - Burst token capacity (`>= 1`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated route rule.
    #[must_use]
    pub fn with_budget_burst_tokens(mut self, tokens: u64) -> Self {
        let _: &mut Self = self.set_budget_burst_tokens(tokens);
        self
    }

    /// Sets the maximum concurrent in-flight hedge circuit-breaker cap.
    ///
    /// # Arguments
    ///
    /// - `u64` - Maximum in-flight hedges (`>= 1`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated route rule.
    #[must_use]
    pub fn with_max_inflight_hedges(mut self, cap: u64) -> Self {
        let _: &mut Self = self.set_max_inflight_hedges(cap);
        self
    }

    /// Sets the request deadline budget in milliseconds for this route tier.
    ///
    /// # Arguments
    ///
    /// - `u64` - Request deadline budget in milliseconds (`>= 1`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated route rule.
    #[must_use]
    pub fn with_deadline_budget_ms(mut self, ms: u64) -> Self {
        let _: &mut Self = self.set_deadline_budget_ms(ms);
        self
    }

    /// Sets the maximum total attempts (`2..=4`) permitted per request on this route tier.
    ///
    /// # Arguments
    ///
    /// - `u8` - Maximum total attempts (`2..=4`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated route rule.
    #[must_use]
    pub fn with_max_attempts(mut self, attempts: u8) -> Self {
        let _: &mut Self = self.set_max_attempts(attempts);
        self
    }
}

/// Implements [`Default`] for [`HedgedRequestConfig`], matching [`HedgedRequestPreset::TailAtScaleP95`].
impl Default for HedgedRequestConfig {
    /// Returns the default Tail-at-Scale p95 configuration.
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self::tail_at_scale_p95()
    }
}

/// Enterprise presets and fluent builders for [`HedgedRequestConfig`].
impl HedgedRequestConfig {
    /// Builds a [`HedgedRequestConfig`] from one of the five enterprise [`HedgedRequestPreset`] profiles.
    ///
    /// # Arguments
    ///
    /// - `HedgedRequestPreset` - Selected preset profile.
    ///
    /// # Returns
    ///
    /// - `Self` - Pre-configured policy ready for customization or compilation.
    #[must_use]
    pub fn from_preset(preset: HedgedRequestPreset) -> Self {
        match preset {
            HedgedRequestPreset::TailAtScaleP95 => Self::tail_at_scale_p95(),
            HedgedRequestPreset::AggressiveReadP90 => Self::aggressive_read_p90(),
            HedgedRequestPreset::Conservative5PctBudget => Self::conservative_5pct_budget(),
            HedgedRequestPreset::FixedDelayEdge => Self::fixed_delay_edge(),
            HedgedRequestPreset::MonitorAudit => Self::monitor_audit(),
        }
    }

    /// Preset 1: Google "The Tail at Scale" adaptive p95 hedging with 10% token budget.
    ///
    /// # Returns
    ///
    /// - `Self` - Tail-at-Scale p95 configuration.
    #[must_use]
    pub fn tail_at_scale_p95() -> Self {
        Self {
            enabled: true,
            monitor_only: false,
            delay_mode: HedgeDelayMode::Adaptive,
            min_hedge_delay_ms: DEFAULT_MIN_HEDGE_DELAY_MS,
            initial_hedge_delay_ms: DEFAULT_INITIAL_HEDGE_DELAY_MS,
            max_hedge_delay_ms: DEFAULT_MAX_HEDGE_DELAY_MS,
            target_quantile_bps: DEFAULT_TARGET_QUANTILE_BPS,
            min_samples: DEFAULT_MIN_SAMPLES,
            rolling_window_samples: DEFAULT_ROLLING_WINDOW_SAMPLES,
            max_hedge_ratio_bps: DEFAULT_MAX_HEDGE_RATIO_BPS,
            budget_burst_tokens: DEFAULT_BUDGET_BURST_TOKENS,
            max_inflight_hedges: DEFAULT_MAX_INFLIGHT_HEDGES,
            deadline_budget_ms: DEFAULT_DEADLINE_BUDGET_MS,
            max_attempts: DEFAULT_MAX_ATTEMPTS,
            allowed_methods: DEFAULT_SAFE_METHOD_MASK,
            allow_idempotent_writes: true,
            idempotency_key_header: DEFAULT_IDEMPOTENCY_KEY_HEADER.to_owned(),
            emit_headers: true,
            route_rules: Vec::new(),
            excluded_paths: Vec::new(),
            excluded_prefixes: Vec::new(),
        }
    }

    /// Preset 2: Aggressive read-latency cutting profile targeting adaptive p90 with 15% hedge budget.
    ///
    /// # Returns
    ///
    /// - `Self` - Aggressive p90 configuration.
    #[must_use]
    pub fn aggressive_read_p90() -> Self {
        Self::tail_at_scale_p95()
            .with_target_quantile_bps(PRESET_AGGRESSIVE_QUANTILE_BPS)
            .with_min_hedge_delay_ms(PRESET_AGGRESSIVE_MIN_DELAY_MS)
            .with_initial_hedge_delay_ms(PRESET_AGGRESSIVE_INIT_DELAY_MS)
            .with_max_hedge_delay_ms(PRESET_AGGRESSIVE_MAX_DELAY_MS)
            .with_max_hedge_ratio_bps(PRESET_AGGRESSIVE_RATIO_BPS)
            .with_budget_burst_tokens(PRESET_AGGRESSIVE_BURST)
            .with_max_inflight_hedges(PRESET_AGGRESSIVE_INFLIGHT)
    }

    /// Preset 3: Conservative overload-safe profile targeting p99 with a strict 5% hedge ratio cap.
    ///
    /// # Returns
    ///
    /// - `Self` - Conservative 5% budget configuration.
    #[must_use]
    pub fn conservative_5pct_budget() -> Self {
        Self::tail_at_scale_p95()
            .with_target_quantile_bps(PRESET_CONSERVATIVE_QUANTILE_BPS)
            .with_min_hedge_delay_ms(PRESET_CONSERVATIVE_MIN_DELAY_MS)
            .with_initial_hedge_delay_ms(PRESET_CONSERVATIVE_INIT_DELAY_MS)
            .with_max_hedge_delay_ms(PRESET_CONSERVATIVE_MAX_DELAY_MS)
            .with_max_hedge_ratio_bps(PRESET_CONSERVATIVE_RATIO_BPS)
            .with_budget_burst_tokens(PRESET_CONSERVATIVE_BURST)
            .with_max_inflight_hedges(PRESET_CONSERVATIVE_INFLIGHT)
            .with_allow_idempotent_writes(false)
    }

    /// Preset 4: Deterministic fixed-delay edge profile (`35ms` fixed trigger, 10% budget).
    ///
    /// # Returns
    ///
    /// - `Self` - Fixed-delay edge configuration.
    #[must_use]
    pub fn fixed_delay_edge() -> Self {
        Self::tail_at_scale_p95()
            .with_delay_mode(HedgeDelayMode::Fixed)
            .with_initial_hedge_delay_ms(PRESET_FIXED_DELAY_MS)
            .with_max_hedge_ratio_bps(PRESET_FIXED_RATIO_BPS)
    }

    /// Preset 5: Non-intrusive dry-run audit profile observing latencies and eligibility without hedging.
    ///
    /// # Returns
    ///
    /// - `Self` - Monitor-only audit configuration.
    #[must_use]
    pub fn monitor_audit() -> Self {
        Self::tail_at_scale_p95().with_monitor_only(true)
    }

    /// Enables or disables the plugin globally.
    ///
    /// # Arguments
    ///
    /// - `bool` - Enable switch.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_enabled(mut self, enabled: bool) -> Self {
        let _: &mut Self = self.set_enabled(enabled);
        self
    }

    /// Enables or disables `monitor_only` dry-run audit mode.
    ///
    /// # Arguments
    ///
    /// - `bool` - Monitor-only switch.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_monitor_only(mut self, monitor_only: bool) -> Self {
        let _: &mut Self = self.set_monitor_only(monitor_only);
        self
    }

    /// Sets the global delay calculation mode (`Adaptive` or `Fixed`).
    ///
    /// # Arguments
    ///
    /// - `HedgeDelayMode` - Delay strategy.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_delay_mode(mut self, mode: HedgeDelayMode) -> Self {
        let _: &mut Self = self.set_delay_mode(mode);
        self
    }

    /// Sets the global minimum adaptive hedge delay in milliseconds.
    ///
    /// # Arguments
    ///
    /// - `u64` - Minimum delay in milliseconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_min_hedge_delay_ms(mut self, ms: u64) -> Self {
        let _: &mut Self = self.set_min_hedge_delay_ms(ms);
        self
    }

    /// Sets the global cold-start or fixed hedge delay in milliseconds.
    ///
    /// # Arguments
    ///
    /// - `u64` - Initial or fixed delay in milliseconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_initial_hedge_delay_ms(mut self, ms: u64) -> Self {
        let _: &mut Self = self.set_initial_hedge_delay_ms(ms);
        self
    }

    /// Sets the global maximum adaptive hedge delay in milliseconds.
    ///
    /// # Arguments
    ///
    /// - `u64` - Maximum delay in milliseconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_max_hedge_delay_ms(mut self, ms: u64) -> Self {
        let _: &mut Self = self.set_max_hedge_delay_ms(ms);
        self
    }

    /// Sets the global target latency quantile in basis points (`5_000..=9_999`).
    ///
    /// # Arguments
    ///
    /// - `u16` - Target quantile in basis points.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_target_quantile_bps(mut self, bps: u16) -> Self {
        let _: &mut Self = self.set_target_quantile_bps(bps);
        self
    }

    /// Sets the global minimum completed samples before leaving cold-start mode.
    ///
    /// # Arguments
    ///
    /// - `u64` - Minimum sample threshold.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_min_samples(mut self, samples: u64) -> Self {
        let _: &mut Self = self.set_min_samples(samples);
        self
    }

    /// Sets the global rolling histogram window sample count before halving decay.
    ///
    /// # Arguments
    ///
    /// - `u64` - Rolling window sample cap.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_rolling_window_samples(mut self, samples: u64) -> Self {
        let _: &mut Self = self.set_rolling_window_samples(samples);
        self
    }

    /// Sets the global maximum hedge ratio in basis points (`1..=5_000`).
    ///
    /// # Arguments
    ///
    /// - `u16` - Maximum hedge ratio in basis points.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_max_hedge_ratio_bps(mut self, bps: u16) -> Self {
        let _: &mut Self = self.set_max_hedge_ratio_bps(bps);
        self
    }

    /// Sets the global token-bucket burst capacity in whole hedge permits.
    ///
    /// # Arguments
    ///
    /// - `u64` - Burst token cap.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_budget_burst_tokens(mut self, tokens: u64) -> Self {
        let _: &mut Self = self.set_budget_burst_tokens(tokens);
        self
    }

    /// Sets the global maximum concurrent in-flight hedge circuit-breaker cap.
    ///
    /// # Arguments
    ///
    /// - `u64` - Maximum concurrent hedges.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_max_inflight_hedges(mut self, cap: u64) -> Self {
        let _: &mut Self = self.set_max_inflight_hedges(cap);
        self
    }

    /// Sets the global request deadline budget in milliseconds.
    ///
    /// # Arguments
    ///
    /// - `u64` - Deadline budget in milliseconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_deadline_budget_ms(mut self, ms: u64) -> Self {
        let _: &mut Self = self.set_deadline_budget_ms(ms);
        self
    }

    /// Sets the global maximum total attempts (`2..=4`).
    ///
    /// # Arguments
    ///
    /// - `u8` - Maximum total attempts.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_max_attempts(mut self, attempts: u8) -> Self {
        let _: &mut Self = self.set_max_attempts(attempts);
        self
    }

    /// Sets the bitmask of safe HTTP methods eligible for hedging.
    ///
    /// # Arguments
    ///
    /// - `u16` - Allowed `METHOD_BIT_*` bitmask.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_allowed_methods(mut self, mask: u16) -> Self {
        let _: &mut Self = self.set_allowed_methods(mask);
        self
    }

    /// Controls whether `POST`/`PUT` requests carrying `idempotency_key_header` may opt into hedging.
    ///
    /// # Arguments
    ///
    /// - `bool` - Enable idempotent write opt-in.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_allow_idempotent_writes(mut self, allow: bool) -> Self {
        let _: &mut Self = self.set_allow_idempotent_writes(allow);
        self
    }

    /// Sets the inbound header name checked for idempotent write opt-in.
    ///
    /// # Arguments
    ///
    /// - `S` - Header name string (default `"idempotency-key"`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_idempotency_key_header<S>(mut self, name: S) -> Self
    where
        S: Into<String>,
    {
        let _: &mut Self = self.set_idempotency_key_header(name.into());
        self
    }

    /// Controls whether `X-Hedge-*` coordination metadata headers are emitted on responses.
    ///
    /// # Arguments
    ///
    /// - `bool` - Header emission switch.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_emit_headers(mut self, emit: bool) -> Self {
        let _: &mut Self = self.set_emit_headers(emit);
        self
    }

    /// Appends a segment-bounded [`HedgedRouteRule`] override.
    ///
    /// # Arguments
    ///
    /// - `HedgedRouteRule` - Route-specific hedging policy.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_route_rule(mut self, rule: HedgedRouteRule) -> Self {
        self.get_mut_route_rules().push(rule);
        self
    }

    /// Appends exact request paths excluded from hedging and latency observation.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterable of exact paths starting with `'/'`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_excluded_paths<I, S>(mut self, paths: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let list: &mut Vec<String> = self.get_mut_excluded_paths();
        for path in paths {
            list.push(path.into());
        }
        self
    }

    /// Appends segment-bounded request path prefixes excluded from hedging and latency observation.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterable of path prefixes starting with `'/'`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_excluded_prefixes<I, S>(mut self, prefixes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let list: &mut Vec<String> = self.get_mut_excluded_prefixes();
        for prefix in prefixes {
            list.push(prefix.into());
        }
        self
    }
}

/// Inherent accessors and RAII lifecycle for [`HedgePermit`].
impl HedgePermit {
    /// Returns the assigned hedge attempt number (`>= 2`) carried by this permit.
    ///
    /// # Returns
    ///
    /// - `u8` - Attempt number (`2` for first hedge).
    #[inline(always)]
    #[must_use]
    pub const fn attempt_number(&self) -> u8 {
        let Self { attempt_number, .. } = self;
        *attempt_number
    }

    /// Returns the matched route rule index, or `None` when bound to the global tier.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Route rule index or `None`.
    #[inline(always)]
    #[must_use]
    pub const fn rule_index(&self) -> Option<usize> {
        let Self { rule_index, .. } = self;
        *rule_index
    }
}

/// Implements [`Drop`] for [`HedgePermit`] to release the in-flight circuit-breaker slot lock-free.
impl Drop for HedgePermit {
    /// Decrements the tier's `inflight_hedges` atomic counter when the permit goes out of scope.
    fn drop(&mut self) {
        let Self {
            inner, rule_index, ..
        } = self;
        let tier: &HedgeRouteTier = inner.tier_for_index(*rule_index);
        let _: u64 = tier.inflight_hedges.fetch_sub(1, Ordering::Release);
    }
}

/// Implements [`Debug`] for [`HedgePermit`].
impl Debug for HedgePermit {
    /// Formats a concise diagnostic view of the active hedge permit.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting result.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("HedgePermit")
            .field("rule_index", &self.rule_index)
            .field("attempt_number", &self.attempt_number)
            .finish()
    }
}

/// Internal lock-free 32-bucket histogram and sliding-window token-budget operations for [`HedgeRouteTier`].
impl HedgeRouteTier {
    /// Constructs a new lock-free [`HedgeRouteTier`] from validated [`TierParams`].
    ///
    /// # Arguments
    ///
    /// - `TierParams` - Validated delay, histogram, and budget settings.
    ///
    /// # Returns
    ///
    /// - `Self` - Initialized tier seeded with full initial burst budget.
    pub(crate) fn new(params: TierParams) -> Self {
        let max_budget_fp: u64 = params.budget_burst_tokens.saturating_mul(BPS_DENOM);
        Self {
            delay_mode: params.delay_mode,
            min_hedge_delay_ms: params.min_hedge_delay_ms,
            max_hedge_delay_ms: params.max_hedge_delay_ms,
            target_quantile_bps: u64::from(params.target_quantile_bps),
            min_samples: params.min_samples,
            rolling_window_samples: params.rolling_window_samples,
            credit_per_request_fp: u64::from(params.max_hedge_ratio_bps),
            max_budget_fp,
            max_inflight_hedges: params.max_inflight_hedges,
            deadline_budget_ms: params.deadline_budget_ms,
            max_attempts: params.max_attempts,
            total_samples: AtomicU64::new(0),
            window_samples: AtomicU64::new(0),
            cached_delay_ms: AtomicU64::new(params.initial_hedge_delay_ms),
            budget_fp: AtomicU64::new(max_budget_fp),
            inflight_hedges: AtomicU64::new(0),
            buckets: from_fn(|_: usize| AtomicU64::new(0)),
        }
    }

    /// Returns the active hedge delay in milliseconds via a single relaxed atomic load.
    ///
    /// # Returns
    ///
    /// - `u64` - Active hedge delay in milliseconds.
    #[inline(always)]
    pub(crate) fn current_delay_ms(&self) -> u64 {
        let Self {
            cached_delay_ms, ..
        } = self;
        cached_delay_ms.load(Ordering::Relaxed)
    }

    /// Returns the current remaining whole hedge token count (`budget_fp / BPS_DENOM`).
    ///
    /// # Returns
    ///
    /// - `u64` - Whole hedge tokens currently available.
    #[inline(always)]
    pub(crate) fn remaining_tokens(&self) -> u64 {
        let Self { budget_fp, .. } = self;
        budget_fp.load(Ordering::Relaxed) / BPS_DENOM
    }

    /// Replenishes `credit_per_request_fp` fixed-point tokens into the sliding-window budget lock-free.
    ///
    /// Skips atomic RMW completely when the token bucket is already at `max_budget_fp`.
    ///
    /// # Returns
    ///
    /// - `u64` - Remaining whole hedge tokens after replenishment.
    #[inline(always)]
    pub(crate) fn replenish_on_eligible_request(&self) -> u64 {
        let Self {
            credit_per_request_fp,
            max_budget_fp,
            budget_fp,
            ..
        } = self;
        let current: u64 = budget_fp.load(Ordering::Relaxed);
        if current >= *max_budget_fp {
            return *max_budget_fp / BPS_DENOM;
        }
        let prev: u64 = budget_fp
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |observed: u64| {
                Some(
                    observed
                        .saturating_add(*credit_per_request_fp)
                        .min(*max_budget_fp),
                )
            })
            .unwrap_or(current);
        prev.saturating_add(*credit_per_request_fp)
            .min(*max_budget_fp)
            / BPS_DENOM
    }

    /// Reports whether both token budget (`>= 1` whole token) and in-flight circuit breaker permit hedging.
    ///
    /// # Returns
    ///
    /// - `(bool, u64)` - `(has_capacity, remaining_whole_tokens)`.
    #[inline(always)]
    pub(crate) fn check_budget_capacity(&self) -> (bool, u64) {
        let Self {
            max_inflight_hedges,
            inflight_hedges,
            ..
        } = self;
        let remaining: u64 = self.replenish_on_eligible_request();
        let inflight: u64 = inflight_hedges.load(Ordering::Relaxed);
        (remaining >= 1 && inflight < *max_inflight_hedges, remaining)
    }

    /// Atomically consumes one whole hedge token (`BPS_DENOM`) and reserves one in-flight circuit-breaker slot.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when both token and in-flight slot were reserved cleanly; `false` when throttled.
    #[inline]
    pub(crate) fn try_reserve_hedge_slot(&self) -> bool {
        let Self {
            max_inflight_hedges,
            budget_fp,
            inflight_hedges,
            ..
        } = self;
        if inflight_hedges
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur: u64| {
                (cur < *max_inflight_hedges).then_some(cur + 1)
            })
            .is_err()
        {
            return false;
        }
        if budget_fp
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur: u64| {
                cur.checked_sub(BPS_DENOM)
            })
            .is_err()
        {
            let _: u64 = inflight_hedges.fetch_sub(1, Ordering::Release);
            return false;
        }
        true
    }

    /// Records a completed latency sample in milliseconds into the 32-bucket histogram and refreshes adaptive delay.
    ///
    /// # Arguments
    ///
    /// - `u64` - Observed request latency in milliseconds.
    #[inline]
    pub(crate) fn record_latency_ms(&self, latency_ms: u64) {
        let Self {
            delay_mode,
            min_samples,
            rolling_window_samples,
            total_samples,
            window_samples,
            buckets,
            ..
        } = self;
        let bucket_idx: usize = latency_ms_to_bucket(latency_ms);
        let _: u64 = buckets[bucket_idx].fetch_add(1, Ordering::Relaxed);
        let total: u64 = total_samples.fetch_add(1, Ordering::Relaxed) + 1;
        let win: u64 = window_samples.fetch_add(1, Ordering::Relaxed) + 1;
        if win == *rolling_window_samples {
            self.decay_histogram_window();
        }
        if *delay_mode == HedgeDelayMode::Adaptive
            && total >= *min_samples
            && (total == *min_samples || (total & RECOMPUTE_INTERVAL_MASK) == 0)
        {
            self.recompute_adaptive_delay();
        }
    }

    /// Halves all 32 atomic histogram bucket counters once per rolling window so adaptive delays track recent latency.
    #[cold]
    #[inline(never)]
    fn decay_histogram_window(&self) {
        let Self {
            rolling_window_samples,
            window_samples,
            buckets,
            ..
        } = self;
        let _: u64 = window_samples.fetch_sub(*rolling_window_samples >> 1, Ordering::Relaxed);
        let mut idx: usize = 0;
        while idx < HISTOGRAM_BUCKETS {
            let cur: u64 = buckets[idx].load(Ordering::Relaxed);
            if cur > 0 {
                let half: u64 = cur >> 1;
                let _: u64 = buckets[idx].fetch_sub(cur - half, Ordering::Relaxed);
            }
            idx += 1;
        }
    }

    /// Scans the 32 logarithmic buckets lock-free to compute the clamped target quantile delay in milliseconds.
    #[cold]
    #[inline(never)]
    fn recompute_adaptive_delay(&self) {
        let Self {
            min_hedge_delay_ms,
            max_hedge_delay_ms,
            target_quantile_bps,
            cached_delay_ms,
            buckets,
            ..
        } = self;
        let mut counts: [u64; HISTOGRAM_BUCKETS] = [0u64; HISTOGRAM_BUCKETS];
        let mut total: u64 = 0;
        let mut idx: usize = 0;
        while idx < HISTOGRAM_BUCKETS {
            let c: u64 = buckets[idx].load(Ordering::Relaxed);
            counts[idx] = c;
            total = total.saturating_add(c);
            idx += 1;
        }
        let rank: u64 = total
            .max(1)
            .saturating_mul(*target_quantile_bps)
            .div_ceil(BPS_DENOM)
            .max(1);
        let mut cumulative: u64 = 0;
        let mut chosen_bucket: usize = HISTOGRAM_BUCKETS - 1;
        let mut found: bool = false;
        let mut b: usize = 0;
        while b < HISTOGRAM_BUCKETS {
            cumulative = cumulative.saturating_add(counts[b]);
            if !found && cumulative >= rank {
                chosen_bucket = b;
                found = true;
            }
            b += 1;
        }
        let raw_delay: u64 = bucket_to_latency_ms(chosen_bucket);
        let clamped: u64 = raw_delay.clamp(*min_hedge_delay_ms, *max_hedge_delay_ms);
        cached_delay_ms.store(clamped, Ordering::Relaxed);
    }

    /// Captures a point-in-time [`HedgeTierSnapshot`] of this route tier.
    ///
    /// # Returns
    ///
    /// - `HedgeTierSnapshot` - Current sample count, delay, budget, and in-flight state.
    pub(crate) fn snapshot(&self) -> HedgeTierSnapshot {
        let Self {
            delay_mode,
            min_samples,
            total_samples,
            cached_delay_ms,
            inflight_hedges,
            ..
        } = self;
        let samples: u64 = total_samples.load(Ordering::Relaxed);
        HedgeTierSnapshot {
            total_samples: samples,
            hedge_delay_ms: cached_delay_ms.load(Ordering::Relaxed),
            budget_remaining: self.remaining_tokens(),
            inflight_hedges: inflight_hedges.load(Ordering::Relaxed),
            in_cold_start: *delay_mode == HedgeDelayMode::Adaptive && samples < *min_samples,
        }
    }
}

/// Internal hot-path evaluation helpers for [`HedgedRequestEngineInner`].
impl HedgedRequestEngineInner {
    /// Returns the route tier for `rule_index` (`None` maps to `global_tier`).
    ///
    /// # Arguments
    ///
    /// - `Option<usize>` - Matched route rule index or `None`.
    ///
    /// # Returns
    ///
    /// - `&HedgeRouteTier` - Target route tier.
    #[inline(always)]
    pub(crate) fn tier_for_index(&self, rule_index: Option<usize>) -> &HedgeRouteTier {
        let Self {
            global_tier,
            route_rules,
            ..
        } = self;
        match rule_index {
            Some(idx) => &route_rules[idx].tier,
            None => global_tier,
        }
    }

    /// Checks whether normalized `path` is excluded by exact or prefix exclusion lists.
    ///
    /// # Arguments
    ///
    /// - `&str` - Normalized incoming request path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when hedging and latency observation should be bypassed.
    #[inline(always)]
    pub(crate) fn is_excluded(&self, path: &str) -> bool {
        let Self {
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
            ..
        } = self;
        let bytes: &[u8] = path.as_bytes();
        let len: usize = bytes.len();
        if len >= *min_excluded_len
            && len <= *max_excluded_len
            && (*excluded_len_mask & (1u64 << (len.min(63) as u32))) != 0
            && (len < 2
                || (excluded_first_mask[usize::from(bytes[1]) >> 6]
                    & (1u64 << (usize::from(bytes[1]) & 63)))
                    != 0)
        {
            if let Some(set) = excluded_set {
                if set.contains(path) {
                    return true;
                }
            } else {
                for exact in excluded_small.iter() {
                    if exact.as_ref() == path {
                        return true;
                    }
                }
            }
        }
        if !excluded_prefixes.is_empty()
            && prefix_prefilter_may_match(
                path,
                excluded_prefix_mask,
                *has_root_excluded_prefix,
                *min_excluded_prefix_len,
            )
        {
            for prefix in excluded_prefixes.iter() {
                let is_root: bool = prefix.len() == 1;
                if matches_segment_prefix(path, prefix.as_ref(), is_root) {
                    return true;
                }
            }
        }
        false
    }

    /// Resolves the longest matching segment-bounded route rule index for normalized `path`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Normalized incoming request path.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Matched route rule index, or `None` for the global tier.
    #[inline(always)]
    pub(crate) fn resolve_route_rule(&self, path: &str) -> Option<usize> {
        let Self {
            route_rules,
            route_prefix_mask,
            has_root_route_rule,
            min_route_prefix_len,
            ..
        } = self;
        if route_rules.is_empty()
            || !prefix_prefilter_may_match(
                path,
                route_prefix_mask,
                *has_root_route_rule,
                *min_route_prefix_len,
            )
        {
            return None;
        }
        for (idx, rule) in route_rules.iter().enumerate() {
            if matches_segment_prefix(path, rule.prefix.as_ref(), rule.is_root) {
                return Some(idx);
            }
        }
        None
    }

    /// Executes the zero-future request phase: evaluates eligibility, replenishes budget, and stashes summary.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `HedgedRequestSummary` - Evaluated per-request coordination summary.
    #[inline]
    pub(crate) fn evaluate_request_sync(&self, ctx: &mut Context) -> HedgedRequestSummary {
        let Self {
            enabled,
            monitor_only,
            allowed_methods,
            allow_idempotent_writes,
            idempotency_key_header_lower,
            has_exclusions,
            route_rules,
            telemetry,
            ..
        } = self;
        let stripe: &HedgedTelemetryStripe = &telemetry[current_telemetry_stripe()];
        stripe.total_requests.fetch_add(1, Ordering::Relaxed);
        let now: Instant = Instant::now();
        if !*enabled {
            stripe.bypassed_requests.fetch_add(1, Ordering::Relaxed);
            let summary: HedgedRequestSummary = HedgedRequestSummary {
                started_at: now,
                deadline: now,
                hedge_delay_ms: 0,
                deadline_budget_ms: 0,
                budget_remaining: 0,
                attempt_number: 1,
                max_attempts: 1,
                rule_index: None,
                delay_mode: HedgeDelayMode::Adaptive,
                eligibility: HedgeEligibility::SkippedBypass,
                monitor_only: *monitor_only,
                idempotent_write_opt_in: false,
            };
            stash_summary_reusing_slot(ctx, summary);
            return summary;
        }
        let req: &Request = ctx.get_request();
        let need_path: bool = *has_exclusions || !route_rules.is_empty();
        let norm_path: &str = if need_path {
            normalize_runtime_path(req.get_path().as_str())
        } else {
            ROOT_PATH
        };
        if *has_exclusions && self.is_excluded(norm_path) {
            stripe.bypassed_requests.fetch_add(1, Ordering::Relaxed);
            let summary: HedgedRequestSummary = HedgedRequestSummary {
                started_at: now,
                deadline: now,
                hedge_delay_ms: 0,
                deadline_budget_ms: 0,
                budget_remaining: 0,
                attempt_number: 1,
                max_attempts: 1,
                rule_index: None,
                delay_mode: HedgeDelayMode::Adaptive,
                eligibility: HedgeEligibility::SkippedBypass,
                monitor_only: *monitor_only,
                idempotent_write_opt_in: false,
            };
            stash_summary_reusing_slot(ctx, summary);
            return summary;
        }
        let rule_index: Option<usize> = self.resolve_route_rule(norm_path);
        let tier: &HedgeRouteTier = self.tier_for_index(rule_index);
        if rule_index.is_some() {
            stripe.route_rule_hits.fetch_add(1, Ordering::Relaxed);
        } else {
            stripe.global_tier_hits.fetch_add(1, Ordering::Relaxed);
        }
        let delay_ms: u64 = tier.current_delay_ms();
        let deadline_ms: u64 = tier.deadline_budget_ms;
        let deadline: Instant = now + Duration::from_millis(deadline_ms);
        let method_bit: u16 = method_to_bit(req.get_method());
        let is_safe_method: bool = (method_bit & *allowed_methods) != 0;
        let is_write_candidate: bool = *allow_idempotent_writes
            && (method_bit == METHOD_BIT_POST || method_bit == METHOD_BIT_PUT);
        let (cc_hdr, no_hedge_hdr, attempt_hdr, idemp_hdr): RequestHedgeSignals<'_> =
            extract_request_hedge_signals(
                req.get_headers(),
                !is_safe_method && is_write_candidate,
                idempotency_key_header_lower.as_ref(),
            );
        let incoming_attempt: u8 = attempt_hdr
            .and_then(parse_hedge_attempt_header)
            .unwrap_or(1);
        let idempotent_write_opt_in: bool = !is_safe_method
            && is_write_candidate
            && idemp_hdr.is_some_and(|val: &str| !val.trim().is_empty());
        let (eligibility, budget_remaining): (HedgeEligibility, u64) = if incoming_attempt >= 2 {
            stripe
                .suppressed_upstream_probes
                .fetch_add(1, Ordering::Relaxed);
            (
                HedgeEligibility::SkippedUpstreamProbe,
                tier.remaining_tokens(),
            )
        } else if !is_safe_method && !idempotent_write_opt_in {
            stripe.skipped_method.fetch_add(1, Ordering::Relaxed);
            (HedgeEligibility::SkippedMethod, tier.remaining_tokens())
        } else if no_hedge_hdr.is_some_and(is_no_hedge_opt_out)
            || cc_hdr.is_some_and(cache_control_has_no_store)
        {
            stripe.skipped_opt_out.fetch_add(1, Ordering::Relaxed);
            (HedgeEligibility::SkippedOptOut, tier.remaining_tokens())
        } else {
            let (has_capacity, remaining): (bool, u64) = tier.check_budget_capacity();
            if *monitor_only {
                stripe
                    .monitor_only_observations
                    .fetch_add(1, Ordering::Relaxed);
                (HedgeEligibility::MonitorOnly, remaining)
            } else if !has_capacity {
                stripe.throttled_budget.fetch_add(1, Ordering::Relaxed);
                (HedgeEligibility::ThrottledBudget, remaining)
            } else {
                stripe.eligible_requests.fetch_add(1, Ordering::Relaxed);
                (HedgeEligibility::Eligible, remaining)
            }
        };
        let summary: HedgedRequestSummary = HedgedRequestSummary {
            started_at: now,
            deadline,
            hedge_delay_ms: delay_ms,
            deadline_budget_ms: deadline_ms,
            budget_remaining,
            attempt_number: incoming_attempt,
            max_attempts: tier.max_attempts,
            rule_index,
            delay_mode: tier.delay_mode,
            eligibility,
            monitor_only: *monitor_only,
            idempotent_write_opt_in,
        };
        stash_summary_reusing_slot(ctx, summary);
        summary
    }

    /// Executes the zero-future response phase: records observed latency and emits `X-Hedge-*` headers.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request/response context.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `X-Hedge-*` response headers were written.
    #[inline]
    pub(crate) fn apply_response_sync(&self, ctx: &mut Context) -> bool {
        let Self {
            enabled,
            emit_headers,
            telemetry,
            ..
        } = self;
        if !*enabled {
            return false;
        }
        let Some(summary) = find_summary_ref(ctx.get_attributes()).copied() else {
            return false;
        };
        let stripe: &HedgedTelemetryStripe = &telemetry[current_telemetry_stripe()];
        if summary.eligibility == HedgeEligibility::SkippedBypass {
            if *emit_headers {
                let headers: &mut ResponseHeaders = ctx.get_mut_response().get_mut_headers();
                upsert_response_header_fast(headers, HEADER_X_HEDGE_POLICY, POLICY_LABEL_BYPASS);
                upsert_response_header_fast(headers, HEADER_X_HEDGE_ELIGIBLE, ELIGIBLE_FALSE_STR);
                stripe.headers_emitted.fetch_add(1, Ordering::Relaxed);
                return true;
            }
            return false;
        }
        let elapsed_ms: u64 = summary.started_at.elapsed().as_millis() as u64;
        let tier: &HedgeRouteTier = self.tier_for_index(summary.rule_index);
        tier.record_latency_ms(elapsed_ms);
        stripe
            .latency_samples_recorded
            .fetch_add(1, Ordering::Relaxed);
        if !*emit_headers {
            return false;
        }
        let policy_label: &str = if summary.monitor_only {
            POLICY_LABEL_MONITOR
        } else {
            match summary.delay_mode {
                HedgeDelayMode::Adaptive => POLICY_LABEL_ADAPTIVE,
                HedgeDelayMode::Fixed => POLICY_LABEL_FIXED,
            }
        };
        let eligible_str: &str = if summary.eligibility.can_hedge() {
            ELIGIBLE_TRUE_STR
        } else {
            ELIGIBLE_FALSE_STR
        };
        let mut delay_buf: MaybeUninit<[u8; U64_STACK_CAP]> = MaybeUninit::uninit();
        let delay_str: &str = format_u64_stack(summary.hedge_delay_ms, &mut delay_buf);
        let mut budget_buf: MaybeUninit<[u8; U64_STACK_CAP]> = MaybeUninit::uninit();
        let budget_str: &str = format_u64_stack(tier.remaining_tokens(), &mut budget_buf);
        let mut attempt_buf: MaybeUninit<[u8; U64_STACK_CAP]> = MaybeUninit::uninit();
        let attempt_str: &str =
            format_u64_stack(u64::from(summary.attempt_number), &mut attempt_buf);
        let headers: &mut ResponseHeaders = ctx.get_mut_response().get_mut_headers();
        upsert_response_header_fast(headers, HEADER_X_HEDGE_POLICY, policy_label);
        upsert_response_header_fast(headers, HEADER_X_HEDGE_DELAY_MS, delay_str);
        upsert_response_header_fast(headers, HEADER_X_HEDGE_ELIGIBLE, eligible_str);
        upsert_response_header_fast(headers, HEADER_X_HEDGE_BUDGET_REMAINING, budget_str);
        upsert_response_header_fast(headers, HEADER_X_HEDGE_ATTEMPT, attempt_str);
        stripe.headers_emitted.fetch_add(1, Ordering::Relaxed);
        true
    }
}

/// Implements [`Debug`] for [`HedgedRequestEngine`].
impl Debug for HedgedRequestEngine {
    /// Formats a concise structural summary of the compiled hedged request engine.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting result.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let Self { inner } = self;
        f.debug_struct(DEBUG_ENGINE_NAME)
            .field(DEBUG_FIELD_ENABLED, &inner.enabled)
            .field(DEBUG_FIELD_MONITOR_ONLY, &inner.monitor_only)
            .field(DEBUG_FIELD_ROUTE_RULES, &inner.route_rules.len())
            .field(
                DEBUG_FIELD_GLOBAL_DELAY_MS,
                &inner.global_tier.current_delay_ms(),
            )
            .finish()
    }
}

/// Compilation, hot-path request/response evaluation, permit reservation, and telemetry APIs for [`HedgedRequestEngine`].
impl HedgedRequestEngine {
    /// Validates and compiles `config` into an immutable lock-free [`HedgedRequestEngine`].
    ///
    /// # Arguments
    ///
    /// - `HedgedRequestConfig` - Declarative configuration to compile.
    ///
    /// # Returns
    ///
    /// - `Result<Self, HedgedRequestError>` - Compiled engine or validation error.
    pub fn compile(config: HedgedRequestConfig) -> Result<Self, HedgedRequestError> {
        let allowed_methods: u16 = config.get_allowed_methods();
        if allowed_methods == 0 {
            return Err(HedgedRequestError::EmptyMethodMask);
        }
        let idempotency_key_header_lower: Box<str> =
            validate_header_name(config.get_idempotency_key_header().as_str())?;
        let global_params: TierParams = TierParams {
            delay_mode: config.get_delay_mode(),
            min_hedge_delay_ms: config.get_min_hedge_delay_ms(),
            initial_hedge_delay_ms: config.get_initial_hedge_delay_ms(),
            max_hedge_delay_ms: config.get_max_hedge_delay_ms(),
            target_quantile_bps: config.get_target_quantile_bps(),
            min_samples: config.get_min_samples(),
            rolling_window_samples: config.get_rolling_window_samples(),
            max_hedge_ratio_bps: config.get_max_hedge_ratio_bps(),
            budget_burst_tokens: config.get_budget_burst_tokens(),
            max_inflight_hedges: config.get_max_inflight_hedges(),
            deadline_budget_ms: config.get_deadline_budget_ms(),
            max_attempts: config.get_max_attempts(),
        };
        validate_tier_params(&global_params)?;
        if config.get_route_rules().len() > MAX_ROUTE_RULES {
            return Err(HedgedRequestError::TooManyRouteRules);
        }
        let mut compiled_rules: Vec<CompiledHedgedRouteRule> =
            Vec::with_capacity(config.get_route_rules().len());
        for rule in config.get_route_rules() {
            let prefix: Box<str> = normalize_config_path(rule.get_prefix().as_str())?;
            if compiled_rules
                .iter()
                .any(|existing: &CompiledHedgedRouteRule| existing.prefix == prefix)
            {
                return Err(HedgedRequestError::DuplicateRouteRule(prefix.into_string()));
            }
            let params: TierParams = TierParams {
                delay_mode: rule.get_delay_mode(),
                min_hedge_delay_ms: rule.get_min_hedge_delay_ms(),
                initial_hedge_delay_ms: rule.get_initial_hedge_delay_ms(),
                max_hedge_delay_ms: rule.get_max_hedge_delay_ms(),
                target_quantile_bps: rule.get_target_quantile_bps(),
                min_samples: rule.get_min_samples(),
                rolling_window_samples: rule.get_rolling_window_samples(),
                max_hedge_ratio_bps: rule.get_max_hedge_ratio_bps(),
                budget_burst_tokens: rule.get_budget_burst_tokens(),
                max_inflight_hedges: rule.get_max_inflight_hedges(),
                deadline_budget_ms: rule.get_deadline_budget_ms(),
                max_attempts: rule.get_max_attempts(),
            };
            validate_tier_params(&params)?;
            let is_root: bool = prefix.len() == 1;
            compiled_rules.push(CompiledHedgedRouteRule {
                prefix,
                is_root,
                tier: HedgeRouteTier::new(params),
            });
        }
        compiled_rules.sort_by_key(|rule: &CompiledHedgedRouteRule| Reverse(rule.prefix.len()));
        let (route_prefix_mask, has_root_route_rule, min_route_prefix_len): PrefixPrefilter =
            build_prefix_prefilter(
                compiled_rules
                    .iter()
                    .map(|rule: &CompiledHedgedRouteRule| rule.prefix.as_ref()),
            );
        let mut normalized_excl_paths: Vec<Box<str>> =
            Vec::with_capacity(config.get_excluded_paths().len());
        for raw in config.get_excluded_paths() {
            normalized_excl_paths.push(normalize_config_path(raw.as_str())?);
        }
        let (
            excluded_small,
            excluded_set,
            excluded_first_mask,
            excluded_len_mask,
            min_excluded_len,
            max_excluded_len,
        ): CompiledExactExclusions = compile_exact_exclusions(normalized_excl_paths);
        let mut excluded_prefixes: Vec<Box<str>> =
            Vec::with_capacity(config.get_excluded_prefixes().len());
        for raw in config.get_excluded_prefixes() {
            excluded_prefixes.push(normalize_config_path(raw.as_str())?);
        }
        let (excluded_prefix_mask, has_root_excluded_prefix, min_excluded_prefix_len): PrefixPrefilter =
            build_prefix_prefilter(excluded_prefixes.iter().map(Box::as_ref));
        let has_exclusions: bool =
            !excluded_small.is_empty() || excluded_set.is_some() || !excluded_prefixes.is_empty();
        let telemetry: Box<[HedgedTelemetryStripe; TELEMETRY_STRIPES]> =
            Box::new(from_fn(|_: usize| HedgedTelemetryStripe::default()));
        Ok(Self {
            inner: Arc::new(HedgedRequestEngineInner {
                enabled: config.get_enabled(),
                monitor_only: config.get_monitor_only(),
                allowed_methods,
                allow_idempotent_writes: config.get_allow_idempotent_writes(),
                idempotency_key_header_lower,
                emit_headers: config.get_emit_headers(),
                global_tier: HedgeRouteTier::new(global_params),
                route_rules: compiled_rules.into_boxed_slice(),
                route_prefix_mask,
                has_root_route_rule,
                min_route_prefix_len,
                has_exclusions,
                excluded_small,
                excluded_set,
                excluded_first_mask,
                excluded_len_mask,
                min_excluded_len,
                max_excluded_len,
                excluded_prefixes: excluded_prefixes.into_boxed_slice(),
                excluded_prefix_mask,
                has_root_excluded_prefix,
                min_excluded_prefix_len,
                telemetry,
            }),
        })
    }

    /// Evaluates request hedge eligibility synchronously, updating token credits and `Context` summary.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `HedgedRequestSummary` - Evaluated per-request coordination summary.
    #[inline]
    pub fn process_request(&self, ctx: &mut Context) -> HedgedRequestSummary {
        let Self { inner } = self;
        inner.evaluate_request_sync(ctx)
    }

    /// Records observed request latency into the tier histogram and emits `X-Hedge-*` response headers.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request/response context.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `X-Hedge-*` response headers were emitted.
    #[inline]
    pub fn process_response(&self, ctx: &mut Context) -> bool {
        let Self { inner } = self;
        inner.apply_response_sync(ctx)
    }

    /// Manually feeds a latency sample in milliseconds into the matching route tier (or global tier).
    ///
    /// # Arguments
    ///
    /// - `Option<usize>` - Route rule index (`None` for global tier).
    /// - `u64` - Latency sample in milliseconds.
    #[inline]
    pub fn observe_latency_ms(&self, rule_index: Option<usize>, latency_ms: u64) {
        let Self { inner } = self;
        let idx: Option<usize> = rule_index.filter(|&i: &usize| i < inner.route_rules.len());
        inner.tier_for_index(idx).record_latency_ms(latency_ms);
        let stripe: &HedgedTelemetryStripe = &inner.telemetry[current_telemetry_stripe()];
        stripe
            .latency_samples_recorded
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Atomically reserves a [`HedgePermit`] from the route tier's token budget and in-flight cap for `ctx`.
    ///
    /// Returns `None` when the request is ineligible, in `monitor_only` mode, or when token budget or
    /// `max_inflight_hedges` is exhausted.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context evaluated by [`Self::process_request`].
    ///
    /// # Returns
    ///
    /// - `Option<HedgePermit>` - RAII permit releasing the in-flight slot on drop, or `None`.
    pub fn try_acquire_hedge_permit(&self, ctx: &Context) -> Option<HedgePermit> {
        let Self { inner } = self;
        let summary: HedgedRequestSummary = find_summary_ref(ctx.get_attributes()).copied()?;
        if !summary.eligibility.can_hedge() {
            return None;
        }
        let tier: &HedgeRouteTier = inner.tier_for_index(summary.rule_index);
        let stripe: &HedgedTelemetryStripe = &inner.telemetry[current_telemetry_stripe()];
        if !tier.try_reserve_hedge_slot() {
            stripe.throttled_budget.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        stripe.hedges_dispatched.fetch_add(1, Ordering::Relaxed);
        Some(HedgePermit {
            inner: Arc::clone(inner),
            rule_index: summary.rule_index,
            attempt_number: summary.attempt_number.saturating_add(1),
        })
    }

    /// Resolves the active hedge wait [`Duration`] for `ctx`, or `None` when `ctx` must run primary-only.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<Duration>` - Delay before dispatching a secondary hedge, or `None` if ineligible or monitor-only.
    #[inline]
    pub(crate) fn resolve_hedge_delay(&self, ctx: &Context) -> Option<Duration> {
        let summary: HedgedRequestSummary = find_summary_ref(ctx.get_attributes()).copied()?;
        if !summary.eligibility.can_hedge() {
            return None;
        }
        Some(Duration::from_millis(summary.hedge_delay_ms))
    }

    /// Coordinates a Google "The Tail at Scale" hedged async call for `ctx`.
    ///
    /// Starts `primary_future`; if `ctx` is hedge-eligible and `primary_future` has not completed
    /// after `summary.hedge_delay_ms`, acquires a token-budgeted [`HedgePermit`] and races `make_hedge`
    /// against the in-flight primary attempt, returning whichever completes first and cancelling the slower future.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    /// - `F1` - Primary asynchronous operation future.
    /// - `H` - Closure constructing the secondary hedged future with the granted [`HedgePermit`].
    ///
    /// # Returns
    ///
    /// - `HedgeExecutionOutcome<T>` - Winning result, winner tag, and whether a hedge was dispatched.
    pub async fn execute_hedged<T, F1, F2, H>(
        &self,
        ctx: &Context,
        primary_future: F1,
        make_hedge: H,
    ) -> HedgeExecutionOutcome<T>
    where
        F1: Future<Output = T>,
        F2: Future<Output = T>,
        H: FnOnce(HedgePermit) -> F2,
    {
        let Self { inner } = self;
        let stripe: &HedgedTelemetryStripe = &inner.telemetry[current_telemetry_stripe()];
        let Some(delay) = self.resolve_hedge_delay(ctx) else {
            let value: T = primary_future.await;
            stripe.primary_wins.fetch_add(1, Ordering::Relaxed);
            return HedgeExecutionOutcome {
                value,
                winner: HedgeExecutionWinner::Primary,
                hedge_dispatched: false,
            };
        };
        let mut primary_pinned: Pin<&mut F1> = pin!(primary_future);
        select! {
            value = &mut primary_pinned => {
                stripe.primary_wins.fetch_add(1, Ordering::Relaxed);
                HedgeExecutionOutcome {
                    value,
                    winner: HedgeExecutionWinner::Primary,
                    hedge_dispatched: false,
                }
            }
            () = sleep(delay) => {
                let Some(permit) = self.try_acquire_hedge_permit(ctx) else {
                    let value: T = primary_pinned.await;
                    stripe.primary_wins.fetch_add(1, Ordering::Relaxed);
                    return HedgeExecutionOutcome {
                        value,
                        winner: HedgeExecutionWinner::Primary,
                        hedge_dispatched: false,
                    };
                };
                let hedge_future: F2 = make_hedge(permit);
                select! {
                    value = &mut primary_pinned => {
                        stripe.primary_wins.fetch_add(1, Ordering::Relaxed);
                        HedgeExecutionOutcome {
                            value,
                            winner: HedgeExecutionWinner::Primary,
                            hedge_dispatched: true,
                        }
                    }
                    value = hedge_future => {
                        stripe.hedge_wins.fetch_add(1, Ordering::Relaxed);
                        HedgeExecutionOutcome {
                            value,
                            winner: HedgeExecutionWinner::Hedge,
                            hedge_dispatched: true,
                        }
                    }
                }
            }
        }
    }

    /// Returns a point-in-time snapshot of the global fallback tier's histogram and token budget.
    ///
    /// # Returns
    ///
    /// - `HedgeTierSnapshot` - Global tier snapshot.
    #[must_use]
    pub fn global_tier_snapshot(&self) -> HedgeTierSnapshot {
        let Self { inner } = self;
        inner.global_tier.snapshot()
    }

    /// Returns a point-in-time snapshot of the route tier at `rule_index`, if in bounds.
    ///
    /// # Arguments
    ///
    /// - `usize` - Zero-based route rule index (ordered longest-prefix first).
    ///
    /// # Returns
    ///
    /// - `Option<HedgeTierSnapshot>` - Route tier snapshot, or `None` if out of bounds.
    #[must_use]
    pub fn route_tier_snapshot(&self, rule_index: usize) -> Option<HedgeTierSnapshot> {
        let Self { inner } = self;
        inner
            .route_rules
            .get(rule_index)
            .map(|r: &CompiledHedgedRouteRule| r.tier.snapshot())
    }

    /// Aggregates a point-in-time [`HedgedRequestStats`] snapshot across all 32 atomic stripes.
    ///
    /// # Returns
    ///
    /// - `HedgedRequestStats` - Summed telemetry counters.
    #[must_use]
    pub fn stats(&self) -> HedgedRequestStats {
        let Self { inner } = self;
        let mut snap: HedgedRequestStats = HedgedRequestStats::default();
        for stripe in inner.telemetry.iter() {
            snap.total_requests += stripe.total_requests.load(Ordering::Relaxed);
            snap.eligible_requests += stripe.eligible_requests.load(Ordering::Relaxed);
            snap.bypassed_requests += stripe.bypassed_requests.load(Ordering::Relaxed);
            snap.skipped_method += stripe.skipped_method.load(Ordering::Relaxed);
            snap.skipped_opt_out += stripe.skipped_opt_out.load(Ordering::Relaxed);
            snap.suppressed_upstream_probes +=
                stripe.suppressed_upstream_probes.load(Ordering::Relaxed);
            snap.throttled_budget += stripe.throttled_budget.load(Ordering::Relaxed);
            snap.monitor_only_observations +=
                stripe.monitor_only_observations.load(Ordering::Relaxed);
            snap.hedges_dispatched += stripe.hedges_dispatched.load(Ordering::Relaxed);
            snap.primary_wins += stripe.primary_wins.load(Ordering::Relaxed);
            snap.hedge_wins += stripe.hedge_wins.load(Ordering::Relaxed);
            snap.latency_samples_recorded +=
                stripe.latency_samples_recorded.load(Ordering::Relaxed);
            snap.headers_emitted += stripe.headers_emitted.load(Ordering::Relaxed);
            snap.route_rule_hits += stripe.route_rule_hits.load(Ordering::Relaxed);
            snap.global_tier_hits += stripe.global_tier_hits.load(Ordering::Relaxed);
        }
        snap
    }

    /// Resets all 32 atomic telemetry stripes back to zero.
    pub fn reset_stats(&self) {
        let Self { inner } = self;
        for stripe in inner.telemetry.iter() {
            stripe.total_requests.store(0, Ordering::Relaxed);
            stripe.eligible_requests.store(0, Ordering::Relaxed);
            stripe.bypassed_requests.store(0, Ordering::Relaxed);
            stripe.skipped_method.store(0, Ordering::Relaxed);
            stripe.skipped_opt_out.store(0, Ordering::Relaxed);
            stripe
                .suppressed_upstream_probes
                .store(0, Ordering::Relaxed);
            stripe.throttled_budget.store(0, Ordering::Relaxed);
            stripe.monitor_only_observations.store(0, Ordering::Relaxed);
            stripe.hedges_dispatched.store(0, Ordering::Relaxed);
            stripe.primary_wins.store(0, Ordering::Relaxed);
            stripe.hedge_wins.store(0, Ordering::Relaxed);
            stripe.latency_samples_recorded.store(0, Ordering::Relaxed);
            stripe.headers_emitted.store(0, Ordering::Relaxed);
            stripe.route_rule_hits.store(0, Ordering::Relaxed);
            stripe.global_tier_hits.store(0, Ordering::Relaxed);
        }
    }
}

/// Process-wide lifecycle controller, summary lookup, permit acquisition, and async hedge coordinator for [`HedgedRequestPlugin`].
impl HedgedRequestPlugin {
    /// Compiles `config` and installs the global [`HedgedRequestEngine`] singleton once.
    ///
    /// # Arguments
    ///
    /// - `HedgedRequestConfig` - Declarative configuration to compile and install.
    ///
    /// # Returns
    ///
    /// - `Result<HedgedRequestEngine, HedgedRequestError>` - Installed engine handle or error.
    pub fn init(config: HedgedRequestConfig) -> Result<HedgedRequestEngine, HedgedRequestError> {
        let engine: HedgedRequestEngine = HedgedRequestEngine::compile(config)?;
        GLOBAL_HEDGED_REQUEST
            .set(engine.clone())
            .map_err(|_: HedgedRequestEngine| HedgedRequestError::AlreadyInitialized)?;
        Ok(engine)
    }

    /// Returns a reference to the globally installed [`HedgedRequestEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<&'static HedgedRequestEngine>` - Active global engine reference, or `None`.
    #[inline(always)]
    #[must_use]
    pub fn engine() -> Option<&'static HedgedRequestEngine> {
        GLOBAL_HEDGED_REQUEST.get()
    }

    /// Reads the per-request [`HedgedRequestSummary`] recorded in `ctx`, if present.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<HedgedRequestSummary>` - Stored coordination summary, if present.
    #[inline(always)]
    #[must_use]
    pub fn summary(ctx: &Context) -> Option<HedgedRequestSummary> {
        find_summary_ref(ctx.get_attributes()).copied()
    }

    /// Returns the remaining request deadline budget in milliseconds for `ctx`, if evaluated.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<u64>` - Remaining milliseconds until deadline (`0` if expired), or `None`.
    #[inline]
    #[must_use]
    pub fn remaining_deadline_ms(ctx: &Context) -> Option<u64> {
        let summary: HedgedRequestSummary = Self::summary(ctx)?;
        let now: Instant = Instant::now();
        Some(summary.deadline.saturating_duration_since(now).as_millis() as u64)
    }

    /// Reserves a token-budgeted [`HedgePermit`] from the global engine for `ctx`, if initialized and eligible.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<HedgePermit>` - Granted RAII permit, or `None`.
    #[inline]
    pub fn try_acquire_hedge_permit(ctx: &Context) -> Option<HedgePermit> {
        Self::engine()?.try_acquire_hedge_permit(ctx)
    }

    /// Executes a hedged async operation using the globally installed engine (or primary-only when uninitialized).
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    /// - `F1` - Primary asynchronous operation future.
    /// - `H` - Closure constructing the secondary hedged future with the granted [`HedgePermit`].
    ///
    /// # Returns
    ///
    /// - `HedgeExecutionOutcome<T>` - Winning result and race metadata.
    pub async fn execute_hedged<T, F1, F2, H>(
        ctx: &Context,
        primary_future: F1,
        make_hedge: H,
    ) -> HedgeExecutionOutcome<T>
    where
        F1: Future<Output = T>,
        F2: Future<Output = T>,
        H: FnOnce(HedgePermit) -> F2,
    {
        match Self::engine() {
            Some(engine) => engine.execute_hedged(ctx, primary_future, make_hedge).await,
            None => HedgeExecutionOutcome {
                value: primary_future.await,
                winner: HedgeExecutionWinner::Primary,
                hedge_dispatched: false,
            },
        }
    }

    /// Returns aggregated telemetry from the global engine, or zeroed defaults when uninitialized.
    ///
    /// # Returns
    ///
    /// - `HedgedRequestStats` - Telemetry snapshot.
    #[must_use]
    pub fn stats() -> HedgedRequestStats {
        match Self::engine() {
            Some(engine) => engine.stats(),
            None => HedgedRequestStats::default(),
        }
    }
}

/// Implements [`ServerHook`] for [`HedgedRequestHook`] (`#[request_middleware(-168)]`).
impl ServerHook for HedgedRequestHook {
    /// Zero-future synchronous request fast path evaluating hedge eligibility and stashing summary.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane connection stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        if let Some(engine) = GLOBAL_HEDGED_REQUEST.get() {
            let _: HedgedRequestSummary = engine.process_request(ctx);
        }
        Some(Status::Continue)
    }

    /// Constructs a stateless request hook instance.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane connection stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    #[inline(always)]
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Async fallback delegating directly to [`Self::try_handle_sync`].
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active Hyperlane connection stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always [`Status::Continue`].
    #[inline(always)]
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        Self::try_handle_sync(stream, ctx).unwrap_or(Status::Continue)
    }
}

/// Implements [`ServerHook`] for [`HedgedResponseHook`] (`#[response_middleware(-73)]`).
impl ServerHook for HedgedResponseHook {
    /// Zero-future synchronous response fast path feeding latency into histograms and emitting `X-Hedge-*` headers.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane connection stream.
    /// - `&mut Context` - Active Hyperlane request/response context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        if let Some(engine) = GLOBAL_HEDGED_REQUEST.get() {
            let _: bool = engine.process_response(ctx);
        }
        Some(Status::Continue)
    }

    /// Constructs a stateless response hook instance.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane connection stream.
    /// - `&mut Context` - Active Hyperlane request/response context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    #[inline(always)]
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Async fallback delegating directly to [`Self::try_handle_sync`].
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active Hyperlane connection stream.
    /// - `&mut Context` - Active Hyperlane request/response context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always [`Status::Continue`].
    #[inline(always)]
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        Self::try_handle_sync(stream, ctx).unwrap_or(Status::Continue)
    }
}
