use super::*;

/// Inherent helpers for [`LoadPriority`].
impl LoadPriority {
    /// Returns the canonical lowercase label for this priority class.
    ///
    /// # Returns
    ///
    /// - `&'static str` - Canonical lowercase priority label.
    #[inline(always)]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Background => PRIORITY_BACKGROUND,
            Self::Low => PRIORITY_LOW,
            Self::Normal => PRIORITY_NORMAL,
            Self::High => PRIORITY_HIGH,
            Self::Critical => PRIORITY_CRITICAL,
        }
    }

    /// Parses a priority class from a case-insensitive header value (`"critical"`..`"background"` or `"4"`..`"0"`).
    ///
    /// # Arguments
    ///
    /// - `&str` - Raw inbound header value.
    ///
    /// # Returns
    ///
    /// - `Option<Self>` - Parsed [`LoadPriority`], or `None` when unrecognized.
    #[inline]
    pub fn from_header_value(raw: &str) -> Option<Self> {
        let trimmed: &str = raw.trim_ascii();
        match trimmed.len() {
            1 => match trimmed.as_bytes()[0] {
                b'4' => Some(Self::Critical),
                b'3' => Some(Self::High),
                b'2' => Some(Self::Normal),
                b'1' => Some(Self::Low),
                b'0' => Some(Self::Background),
                _ => None,
            },
            3 => trimmed
                .eq_ignore_ascii_case(PRIORITY_LOW)
                .then_some(Self::Low),
            4 => trimmed
                .eq_ignore_ascii_case(PRIORITY_HIGH)
                .then_some(Self::High),
            6 => trimmed
                .eq_ignore_ascii_case(PRIORITY_NORMAL)
                .then_some(Self::Normal),
            8 => trimmed
                .eq_ignore_ascii_case(PRIORITY_CRITICAL)
                .then_some(Self::Critical),
            10 => trimmed
                .eq_ignore_ascii_case(PRIORITY_BACKGROUND)
                .then_some(Self::Background),
            _ => None,
        }
    }
}

/// Implements [`Display`] for [`LoadPriority`].
impl Display for LoadPriority {
    /// Formats this priority class as its canonical lowercase label.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Destination formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Implements [`Display`] for [`LoadShedReason`].
impl Display for LoadShedReason {
    /// Formats this rejection reason as a stable lowercase identifier.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Destination formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let label: &str = match self {
            Self::CoDel => REASON_CODEL,
            Self::Red => REASON_RED,
            Self::Overload => REASON_OVERLOAD,
        };
        f.write_str(label)
    }
}

/// Inherent constructor for [`PriorityRouteRule`].
impl PriorityRouteRule {
    /// Creates a route-prefix priority classification rule.
    ///
    /// # Arguments
    ///
    /// - `P` - Segment-bounded route prefix.
    /// - `LoadPriority` - Authoritative priority assigned to matching requests.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed route priority rule.
    pub fn new<P>(prefix: P, priority: LoadPriority) -> Self
    where
        P: Into<String>,
    {
        Self {
            prefix: prefix.into(),
            priority,
        }
    }
}

/// Default construction for [`LoadShedConfig`].
impl Default for LoadShedConfig {
    /// Constructs a production-safe default [`LoadShedConfig`] (`target = 20 ms`, `interval = 100 ms`, `soft = 512`, `hard = 1024`).
    ///
    /// # Returns
    ///
    /// - `Self` - Default load-shedding configuration.
    fn default() -> Self {
        Self {
            target_sojourn_ms: DEFAULT_TARGET_SOJOURN_MS,
            interval_ms: DEFAULT_CODEL_INTERVAL_MS,
            soft_inflight: DEFAULT_SOFT_INFLIGHT,
            hard_inflight: DEFAULT_HARD_INFLIGHT,
            protect_critical: true,
            priority_header: DEFAULT_PRIORITY_HEADER.to_owned(),
            honor_priority_header: true,
            default_priority: LoadPriority::Normal,
            route_priorities: Vec::new(),
            exempt_paths: Vec::new(),
            emit_headers: false,
            retry_after_secs: DEFAULT_RETRY_AFTER_SECS,
            reject_content_type: DEFAULT_LOAD_SHED_REJECT_CONTENT_TYPE.to_owned(),
            reject_body: DEFAULT_LOAD_SHED_REJECT_BODY.to_vec(),
        }
    }
}

/// Fluent configuration builders for [`LoadShedConfig`].
impl LoadShedConfig {
    /// Creates a [`LoadShedConfig`] with explicit CoDel `target_sojourn_ms` and `interval_ms`.
    ///
    /// # Arguments
    ///
    /// - `u64` - Target sojourn latency in milliseconds (`>= 1`).
    /// - `u64` - CoDel observation interval in milliseconds (`>= 1`).
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed configuration.
    pub fn new(target_sojourn_ms: u64, interval_ms: u64) -> Self {
        Self {
            target_sojourn_ms: target_sojourn_ms.max(1),
            interval_ms: interval_ms.max(1),
            ..Self::default()
        }
    }

    /// Sets the soft and hard in-flight concurrency thresholds governing RED and hard shedding.
    ///
    /// # Arguments
    ///
    /// - `usize` - Soft threshold where RED probabilistic shedding begins (`>= 1`).
    /// - `usize` - Hard overload ceiling (`>= soft_inflight`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_inflight_thresholds(mut self, soft_inflight: usize, hard_inflight: usize) -> Self {
        let soft: usize = soft_inflight.max(1);
        let hard: usize = hard_inflight.max(soft);
        self.set_soft_inflight(soft).set_hard_inflight(hard);
        self
    }

    /// Configures whether [`LoadPriority::Critical`] requests are protected under overload.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to protect `Critical` requests from CoDel, RED, and hard overload shedding.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_protect_critical(mut self, protect: bool) -> Self {
        self.set_protect_critical(protect);
        self
    }

    /// Sets the inbound request header name used for caller priority hints.
    ///
    /// # Arguments
    ///
    /// - `H` - Header name (matched case-insensitively).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_priority_header<H>(mut self, header_name: H) -> Self
    where
        H: Into<String>,
    {
        self.set_priority_header(header_name.into());
        self
    }

    /// Enables or disables honoring the inbound priority header when no route rule matches.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to accept priority hints from `priority_header`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_honor_priority_header(mut self, honor: bool) -> Self {
        self.set_honor_priority_header(honor);
        self
    }

    /// Sets the fallback [`LoadPriority`] for requests without matching rules or valid headers.
    ///
    /// # Arguments
    ///
    /// - `LoadPriority` - Fallback priority class.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_default_priority(mut self, priority: LoadPriority) -> Self {
        self.set_default_priority(priority);
        self
    }

    /// Appends an authoritative segment-bounded route prefix priority rule.
    ///
    /// # Arguments
    ///
    /// - `P` - Segment-bounded route prefix.
    /// - `LoadPriority` - Assigned priority class.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_route_priority<P>(mut self, prefix: P, priority: LoadPriority) -> Self
    where
        P: Into<String>,
    {
        self.get_mut_route_priorities()
            .push(PriorityRouteRule::new(prefix, priority));
        self
    }

    /// Adds an exact request path exempted from load shedding.
    ///
    /// # Arguments
    ///
    /// - `P` - Exact request path (for example `"/healthz"`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_exempt_path<P>(mut self, path: P) -> Self
    where
        P: Into<String>,
    {
        self.get_mut_exempt_paths().push(path.into());
        self
    }

    /// Enables or disables `X-Load-Priority` and `X-Load-Shed-State` diagnostic response headers.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to stamp diagnostic headers on responses.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_emit_headers(mut self, emit: bool) -> Self {
        self.set_emit_headers(emit);
        self
    }

    /// Sets the `Retry-After` delay in seconds emitted on `503 Service Unavailable` rejections.
    ///
    /// # Arguments
    ///
    /// - `u64` - Retry delay in seconds (`>= 1`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_retry_after_secs(mut self, secs: u64) -> Self {
        self.set_retry_after_secs(secs.max(1));
        self
    }

    /// Customizes the `Content-Type` and body bytes emitted on `503 Service Unavailable` rejections.
    ///
    /// # Arguments
    ///
    /// - `C` - `Content-Type` header value.
    /// - `B` - Rejection body bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_reject_body<C, B>(mut self, content_type: C, body: B) -> Self
    where
        C: Into<String>,
        B: Into<Vec<u8>>,
    {
        self.set_reject_content_type(content_type.into())
            .set_reject_body(body.into());
        self
    }
}

/// Default construction for [`LoadShedMetrics`].
impl Default for LoadShedMetrics {
    /// Allocates 32 zero-initialized cache-line-aligned telemetry stripes.
    ///
    /// # Returns
    ///
    /// - `Self` - Zero-initialized sharded telemetry state.
    fn default() -> Self {
        Self {
            stripes: Box::new(from_fn(|_: usize| LoadShedMetricStripe::default())),
        }
    }
}

/// Inherent helpers for [`LoadShedMetrics`].
impl LoadShedMetrics {
    /// Returns the calling thread's dedicated telemetry stripe.
    ///
    /// # Returns
    ///
    /// - `&LoadShedMetricStripe` - Cache-line-isolated counter stripe.
    #[inline(always)]
    pub(crate) fn stripe(&self) -> &LoadShedMetricStripe {
        let Self { stripes } = self;
        &stripes[current_load_shed_stripe()]
    }

    /// Sums all 32 per-thread stripes into a single telemetry tuple.
    ///
    /// # Returns
    ///
    /// - `(u64, u64, u64, u64, u64)` - `(admitted, shed_codel, shed_red, shed_overload, protected_critical)`.
    #[inline]
    pub(crate) fn sum_stripes(&self) -> (u64, u64, u64, u64, u64) {
        let Self { stripes } = self;
        let mut admitted: u64 = 0;
        let mut shed_codel: u64 = 0;
        let mut shed_red: u64 = 0;
        let mut shed_overload: u64 = 0;
        let mut protected_critical: u64 = 0;
        for stripe in stripes.iter() {
            admitted += stripe.admitted.load(Ordering::Relaxed);
            shed_codel += stripe.shed_codel.load(Ordering::Relaxed);
            shed_red += stripe.shed_red.load(Ordering::Relaxed);
            shed_overload += stripe.shed_overload.load(Ordering::Relaxed);
            protected_critical += stripe.protected_critical.load(Ordering::Relaxed);
        }
        (
            admitted,
            shed_codel,
            shed_red,
            shed_overload,
            protected_critical,
        )
    }
}

/// Default construction for [`CoDelState`].
impl Default for CoDelState {
    /// Initializes an idle non-dropping CoDel state machine.
    ///
    /// # Returns
    ///
    /// - `Self` - Idle CoDel state.
    fn default() -> Self {
        Self {
            first_above_us: AtomicU64::new(0),
            drop_next_us: AtomicU64::new(0),
            ewma_sojourn_us: AtomicU64::new(0),
            drop_state: CoDelDropState::default(),
        }
    }
}

/// Lock-free Nichols-Jacobson CoDel sojourn-time state machine implementation.
/// Fast invariant-divisor unsigned 64-bit reciprocal division for RED drop pressure math.
impl FastDiv64 {
    /// Precomputes multiplier and shift constants for `divisor` (`>= 1`).
    ///
    /// # Arguments
    ///
    /// - `u64` - Positive divisor.
    ///
    /// # Returns
    ///
    /// - `Self` - Precomputed fast divider.
    pub(crate) fn new(divisor: u64) -> Self {
        let d: u64 = divisor.max(1);
        if d.is_power_of_two() {
            return Self {
                divisor: d,
                magic: 0,
                shift: d.trailing_zeros(),
            };
        }
        if d >= FAST_DIV_MAX {
            return Self {
                divisor: d,
                magic: 0,
                shift: u32::MAX,
            };
        }
        let sh: u32 = 63 - d.leading_zeros();
        let magic: u64 = (((1u128 << (64 + sh)) / u128::from(d)) + 1) as u64;
        Self {
            divisor: d,
            magic,
            shift: sh,
        }
    }

    /// Computes `n / self.divisor` without hardware division on the common path.
    ///
    /// # Arguments
    ///
    /// - `u64` - Dividend.
    ///
    /// # Returns
    ///
    /// - `u64` - Exact quotient.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn div(self, n: u64) -> u64 {
        let Self {
            divisor,
            magic,
            shift,
        } = self;
        if magic != 0 && n < FAST_DIV_MAX {
            return ((u128::from(n).wrapping_mul(u128::from(magic))) >> (64 + shift)) as u64;
        }
        if shift != u32::MAX && magic == 0 {
            return n >> shift;
        }
        n / divisor
    }
}

/// Inherent implementation of [`CoDelState`].
impl CoDelState {
    /// Records a completed request's sojourn latency at monotonic timestamp `now_us`.
    ///
    /// Updates the shift-only EWMA estimator and advances the CoDel `interval / sqrt(count)`
    /// congestion control schedule with zero locks and zero background threads.
    ///
    /// # Arguments
    ///
    /// - `u64` - Measured request sojourn latency in microseconds.
    /// - `u64` - Monotonic timestamp in microseconds since engine epoch.
    /// - `u64` - Configured CoDel target sojourn latency in microseconds.
    /// - `u64` - Configured CoDel observation interval in microseconds.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn record_sojourn_at(
        &self,
        sojourn_us: u64,
        now_us: u64,
        target_us: u64,
        interval_us: u64,
    ) {
        let Self {
            first_above_us,
            ewma_sojourn_us,
            drop_state,
            ..
        } = self;
        let prev_ewma: u64 = ewma_sojourn_us.load(Ordering::Relaxed);
        let next_ewma: u64 = if prev_ewma == 0 {
            sojourn_us
        } else {
            (prev_ewma.saturating_mul(7).saturating_add(sojourn_us)) >> 3
        };
        if next_ewma != prev_ewma {
            ewma_sojourn_us.store(next_ewma, Ordering::Relaxed);
        }
        if sojourn_us < target_us {
            if first_above_us.load(Ordering::Relaxed) != 0 {
                first_above_us.store(0, Ordering::Relaxed);
            }
            if drop_state.dropping.load(Ordering::Relaxed) {
                drop_state.dropping.store(false, Ordering::Release);
            }
            return;
        }
        self.record_above_target_cold(now_us, interval_us);
    }

    /// Cold path advancing CoDel above-target sojourn tracking and `interval / sqrt(count)` escalation.
    ///
    /// # Arguments
    ///
    /// - `u64` - Monotonic timestamp in microseconds since engine epoch.
    /// - `u64` - Configured CoDel observation interval in microseconds.
    #[cold]
    #[inline(never)]
    pub(crate) fn record_above_target_cold(&self, now_us: u64, interval_us: u64) {
        let Self {
            first_above_us,
            drop_next_us,
            drop_state,
            ..
        } = self;
        let first_above: u64 = first_above_us.load(Ordering::Relaxed);
        if first_above == 0 {
            let next_first: u64 = now_us.saturating_add(interval_us).max(1);
            let _: Result<u64, u64> =
                first_above_us.compare_exchange(0, next_first, Ordering::AcqRel, Ordering::Relaxed);
            return;
        }
        if now_us < first_above {
            return;
        }
        if !drop_state.dropping.load(Ordering::Acquire) {
            let prev_count: u32 = drop_state.drop_count.load(Ordering::Relaxed);
            let prev_next: u64 = drop_next_us.load(Ordering::Relaxed);
            let restarted: u32 = if prev_count > 2
                && now_us.saturating_sub(prev_next) < interval_us.saturating_mul(8)
            {
                prev_count - 2
            } else {
                1
            };
            drop_state.drop_count.store(restarted, Ordering::Release);
            let step: u64 = (interval_us / u64::from(restarted.isqrt().max(1))).max(1);
            drop_next_us.store(now_us.saturating_add(step), Ordering::Release);
            drop_state.dropping.store(true, Ordering::Release);
            return;
        }
        let next_drop: u64 = drop_next_us.load(Ordering::Acquire);
        if now_us >= next_drop {
            let new_count: u32 = drop_state
                .drop_count
                .fetch_add(1, Ordering::AcqRel)
                .saturating_add(1)
                .max(1);
            let step: u64 = (interval_us / u64::from(new_count.isqrt().max(1))).max(1);
            drop_next_us.store(now_us.saturating_add(step), Ordering::Release);
        }
    }
}

/// Inherent helpers for [`LoadShedEngineInner`].
impl LoadShedEngineInner {
    /// Returns monotonic elapsed microseconds since `self.epoch`.
    ///
    /// # Returns
    ///
    /// - `u64` - Monotonic elapsed microseconds.
    #[inline(always)]
    pub(crate) fn now_us(&self) -> u64 {
        let Self { epoch, .. } = self;
        let elapsed: Duration = epoch.elapsed();
        elapsed
            .as_secs()
            .saturating_mul(1_000_000)
            .saturating_add(u64::from(elapsed.subsec_micros()))
    }

    /// Checks whether `path` is configured as an exact exempt bypass path.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `path` bypasses load shedding.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn is_exempt(&self, path: &str) -> bool {
        let Self {
            exempt_small,
            exempt_set,
            exempt_first_mask,
            exempt_len_mask,
            exempt_min_len,
            exempt_max_len,
            has_root_exempt,
            has_exempt_paths,
            ..
        } = self;
        let plen: usize = path.len();
        if !*has_exempt_paths
            || plen > *exempt_max_len
            || (*exempt_len_mask & len_bit(plen)) == 0
            || !path_mix_may_match(path, exempt_first_mask, *exempt_min_len, *has_root_exempt)
        {
            return false;
        }
        if let Some(set) = exempt_set {
            return set.contains(path);
        }
        exempt_small
            .iter()
            .any(|exact: &String| exact.len() == plen && exact.as_str() == path)
    }

    /// Classifies `request` into a [`LoadPriority`] using authoritative route rules first, then optional header.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    ///
    /// # Returns
    ///
    /// - `LoadPriority` - Effective priority class.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn classify_priority(&self, request: &Request) -> LoadPriority {
        let Self {
            fixed_default_priority,
            priority_header_lower,
            route_bytes,
            route_rules,
            route_first_mask,
            route_min_len,
            has_root_route,
            has_route_rules,
            honor_priority_header,
            default_priority,
            ..
        } = self;
        if *fixed_default_priority {
            return *default_priority;
        }
        if *has_route_rules {
            let path: &str = request.get_path().as_str();
            if path_mix_may_match(path, route_first_mask, *route_min_len, *has_root_route) {
                let path_bytes: &[u8] = path.as_bytes();
                for rule in route_rules.iter() {
                    if flat_rule_matches(path_bytes, rule, route_bytes) {
                        return rule.priority;
                    }
                }
            }
        }
        if *honor_priority_header
            && let Some(first) =
                find_req_header_front(request.get_headers(), priority_header_lower.as_str())
            && let Some(parsed) = LoadPriority::from_header_value(first)
        {
            return parsed;
        }
        *default_priority
    }

    /// Evaluates admission for `priority` with an optional caller-supplied RED roll (`None` draws lazily on pressure).
    ///
    /// # Arguments
    ///
    /// - `LoadPriority` - Classified request priority.
    /// - `Option<u64>` - Optional explicit RED roll in `0..RED_BASIS_POINTS`.
    ///
    /// # Returns
    ///
    /// - `LoadShedDecision` - Admission or shedding decision with reason.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn evaluate_with_roll(
        &self,
        priority: LoadPriority,
        roll_bp_opt: Option<u64>,
    ) -> LoadShedDecision {
        let Self {
            soft_inflight,
            in_flight,
            codel,
            ..
        } = self;
        let current_inflight: usize = in_flight.count.load(Ordering::Relaxed);
        let soft_inflight: usize = *soft_inflight;
        if current_inflight < soft_inflight && !codel.drop_state.dropping.load(Ordering::Relaxed) {
            return LoadShedDecision::Admit {
                priority,
                protected_critical: false,
            };
        }
        self.evaluate_pressure_cold(priority, current_inflight, roll_bp_opt)
    }

    /// Cold admission evaluator engaged only when in-flight concurrency exceeds soft threshold or CoDel is dropping.
    ///
    /// # Arguments
    ///
    /// - `LoadPriority` - Classified request priority.
    /// - `usize` - Observed active in-flight concurrency count.
    /// - `Option<u64>` - Optional explicit RED roll in `0..RED_BASIS_POINTS`.
    ///
    /// # Returns
    ///
    /// - `LoadShedDecision` - Admission or shedding decision with reason.
    #[cold]
    #[inline(never)]
    pub(crate) fn evaluate_pressure_cold(
        &self,
        priority: LoadPriority,
        current_inflight: usize,
        roll_bp_opt: Option<u64>,
    ) -> LoadShedDecision {
        let Self {
            soft_inflight,
            hard_inflight,
            protect_critical,
            red_span_div,
            codel,
            ..
        } = self;
        let soft_inflight: usize = *soft_inflight;
        let protect_critical: bool = *protect_critical;
        let hard_inflight: usize = *hard_inflight;
        if current_inflight >= hard_inflight {
            if priority == LoadPriority::Critical && protect_critical {
                return LoadShedDecision::Admit {
                    priority,
                    protected_critical: true,
                };
            }
            return LoadShedDecision::Shed {
                priority,
                reason: LoadShedReason::Overload,
            };
        }
        if codel.drop_state.dropping.load(Ordering::Acquire) {
            let drop_count: u32 = codel.drop_state.drop_count.load(Ordering::Acquire).max(1);
            if priority == LoadPriority::Critical && protect_critical {
                return LoadShedDecision::Admit {
                    priority,
                    protected_critical: true,
                };
            }
            if codel_should_shed_priority(priority, drop_count) {
                return LoadShedDecision::Shed {
                    priority,
                    reason: LoadShedReason::CoDel,
                };
            }
            if current_inflight < soft_inflight {
                return LoadShedDecision::Admit {
                    priority,
                    protected_critical: false,
                };
            }
        }
        if priority == LoadPriority::Critical && protect_critical {
            return LoadShedDecision::Admit {
                priority,
                protected_critical: true,
            };
        }
        let drop_bp: u64 = compute_red_drop_bp_fast(
            current_inflight,
            soft_inflight,
            *red_span_div,
            priority,
            protect_critical,
        );
        let roll_bp: u64 = roll_bp_opt.unwrap_or_else(next_red_roll_bp);
        if roll_bp < drop_bp {
            return LoadShedDecision::Shed {
                priority,
                reason: LoadShedReason::Red,
            };
        }
        LoadShedDecision::Admit {
            priority,
            protected_critical: false,
        }
    }

    /// Sends a `503 Service Unavailable` rejection using prebuilt HTTP/1.1 wire bytes or H2/H3 fallback.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client connection stream.
    /// - `&mut Context` - Active request/response context.
    pub(crate) async fn send_reject(&self, stream: &mut Stream, ctx: &mut Context) {
        let Self {
            config,
            prebuilt_reject_wire,
            prebuilt_reject_head_wire,
            retry_after_header,
            ..
        } = self;
        let is_head: bool = ctx.get_request().get_method().is_head();
        if ctx.get_request().get_version().is_http1_1()
            && ctx.get_response().get_headers().is_empty()
        {
            let wire: &[u8] = if is_head {
                prebuilt_reject_head_wire.as_ref()
            } else {
                prebuilt_reject_wire.as_slice()
            };
            let _: Result<(), ResponseError> = stream.try_send(wire).await;
            return;
        }
        ctx.get_mut_response()
            .set_status_code(HttpStatus::ServiceUnavailable.code())
            .set_header(RETRY_AFTER, retry_after_header.as_str())
            .set_header(CONTENT_TYPE, config.get_reject_content_type())
            .set_body(config.get_reject_body().as_slice());
        if is_head {
            let _: Result<(), ResponseError> =
                stream.try_send_response_head(ctx.get_mut_response()).await;
        } else {
            let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
        }
    }
}

/// Inherent helpers for keep-alive [`ContextLoadShedSlot`].
impl ContextLoadShedSlot {
    /// Releases the active in-flight slot and records sojourn latency into CoDel.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn release_active(&mut self) {
        let Self {
            engine,
            started_at_us,
            active,
            ..
        } = self;
        *active = false;
        let now_us: u64 = engine.now_us();
        let sojourn_us: u64 = now_us.saturating_sub(*started_at_us);
        engine.in_flight.count.fetch_sub(1, Ordering::Relaxed);
        engine
            .codel
            .record_sojourn_at(sojourn_us, now_us, engine.target_us, engine.interval_us);
    }
}

/// Ensures dropped keep-alive slots always release in-flight accounting on panic or connection close.
impl Drop for ContextLoadShedSlot {
    /// Releases the active load-shedding slot if still active.
    fn drop(&mut self) {
        let Self { active, .. } = self;
        if *active {
            self.release_active();
        }
    }
}

/// Inherent release helpers for [`LoadShedTicketInner`].
impl LoadShedTicketInner {
    /// Releases this ticket's in-flight slot and records request sojourn time into CoDel once.
    #[inline]
    pub(crate) fn release_once(&self) {
        let Self {
            engine,
            started_at_us,
            released,
            ..
        } = self;
        if released.swap(true, Ordering::Relaxed) {
            return;
        }
        let now_us: u64 = engine.now_us();
        let sojourn_us: u64 = now_us.saturating_sub(*started_at_us);
        engine.in_flight.count.fetch_sub(1, Ordering::Relaxed);
        engine
            .codel
            .record_sojourn_at(sojourn_us, now_us, engine.target_us, engine.interval_us);
    }
}

/// Ensures dropped tickets always release in-flight accounting and feed sojourn timing on panic or cancel.
impl Drop for LoadShedTicketInner {
    /// Releases the active load-shedding slot if not already explicitly released.
    fn drop(&mut self) {
        let Self { released, .. } = self;
        if !*released.get_mut() {
            self.release_once();
        }
    }
}

/// Inherent API for [`LoadShedTicket`].
impl LoadShedTicket {
    /// Returns the classified [`LoadPriority`] of the request holding this ticket.
    ///
    /// # Returns
    ///
    /// - `LoadPriority` - Classified priority class.
    #[inline(always)]
    pub fn priority(&self) -> LoadPriority {
        let Self { inner } = self;
        inner.priority
    }

    /// Explicitly releases the ticket, decrementing `in_flight` and recording sojourn latency once.
    #[inline]
    pub fn release(&self) {
        let Self { inner } = self;
        inner.release_once();
    }
}

/// Inherent API for [`LoadShedEngine`].
impl LoadShedEngine {
    /// Compiles a new lock-free [`LoadShedEngine`] from `config`.
    ///
    /// # Arguments
    ///
    /// - `LoadShedConfig` - CoDel, RED, and priority-classification policy.
    ///
    /// # Returns
    ///
    /// - `Self` - Compiled load-shedding engine.
    pub fn new(config: LoadShedConfig) -> Self {
        let target_us: u64 = config
            .get_target_sojourn_ms()
            .max(1)
            .saturating_mul(MICROS_PER_MS);
        let interval_us: u64 = config
            .get_interval_ms()
            .max(1)
            .saturating_mul(MICROS_PER_MS);
        let priority_header_lower: String =
            config.get_priority_header().trim().to_ascii_lowercase();
        let mut normalized_rules: Vec<(String, LoadPriority)> = config
            .get_route_priorities()
            .iter()
            .map(|rule: &PriorityRouteRule| {
                (normalize_prefix(rule.get_prefix()), rule.get_priority())
            })
            .collect();
        normalized_rules.sort_by(|a: &(String, LoadPriority), b: &(String, LoadPriority)| {
            b.0.len().cmp(&a.0.len())
        });
        let route_refs: Vec<&str> = normalized_rules
            .iter()
            .map(|r: &(String, LoadPriority)| r.0.as_str())
            .collect();
        let (route_first_mask, route_min_len, has_root_route): ([u64; 4], usize, bool) =
            build_path_mix_mask(&route_refs);
        let total_route_bytes: usize = normalized_rules
            .iter()
            .map(|r: &(String, LoadPriority)| r.0.len())
            .sum();
        let mut route_bytes_vec: Vec<u8> = Vec::with_capacity(total_route_bytes);
        let mut route_rules_vec: Vec<FlatRouteRule> = Vec::with_capacity(normalized_rules.len());
        for (prefix, priority) in &normalized_rules {
            let pb: &[u8] = prefix.as_bytes();
            let offset: u32 = route_bytes_vec.len() as u32;
            let len: u16 = pb.len() as u16;
            let tail8: u64 = if pb.len() >= 8 {
                read_u64_unaligned_at(pb, pb.len() - 8)
            } else {
                0
            };
            route_bytes_vec.extend_from_slice(pb);
            route_rules_vec.push(FlatRouteRule {
                tail8,
                offset,
                len,
                priority: *priority,
            });
        }
        let route_bytes: Box<[u8]> = route_bytes_vec.into_boxed_slice();
        let route_rules: Box<[FlatRouteRule]> = route_rules_vec.into_boxed_slice();
        let exempt_clean: Vec<String> = config
            .get_exempt_paths()
            .iter()
            .map(|p: &String| p.trim().to_owned())
            .filter(|p: &String| !p.is_empty())
            .collect();
        let has_exempt_paths: bool = !exempt_clean.is_empty();
        let exempt_max_len: usize = exempt_clean.iter().map(String::len).max().unwrap_or(0);
        let mut exempt_len_mask: u64 = 0;
        for path in &exempt_clean {
            exempt_len_mask |= len_bit(path.len());
        }
        let exempt_refs: Vec<&str> = exempt_clean.iter().map(String::as_str).collect();
        let (exempt_first_mask, exempt_min_len, has_root_exempt): ([u64; 4], usize, bool) =
            build_path_mix_mask(&exempt_refs);
        let has_route_rules: bool = !route_rules.is_empty();
        let fixed_default_priority: bool = !has_route_rules && !config.get_honor_priority_header();
        let emit_headers: bool = config.get_emit_headers();
        let soft_inflight: usize = config.get_soft_inflight();
        let hard_inflight: usize = config.get_hard_inflight();
        let protect_critical: bool = config.get_protect_critical();
        let honor_priority_header: bool = config.get_honor_priority_header();
        let default_priority: LoadPriority = config.get_default_priority();
        let red_span: u64 = hard_inflight.saturating_sub(soft_inflight).max(1) as u64;
        let red_span_div: FastDiv64 = FastDiv64::new(red_span);
        let (exempt_small, exempt_set): (Box<[String]>, Option<HashSetXxHash3_64<String>>) =
            if exempt_clean.len() > EXEMPT_HASH_THRESHOLD {
                let mut set: HashSetXxHash3_64<String> =
                    HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
                for path in exempt_clean {
                    let _: bool = set.insert(path);
                }
                (Box::new([]), Some(set))
            } else {
                (exempt_clean.into_boxed_slice(), None)
            };
        let retry_after_header: String = config.get_retry_after_secs().max(1).to_string();
        let (prebuilt_reject_wire, prebuilt_reject_head_wire): (Vec<u8>, Box<[u8]>) =
            build_reject_wires(&config, retry_after_header.as_str());
        Self {
            inner: Arc::new(LoadShedEngineInner {
                config,
                epoch: Instant::now(),
                target_us,
                interval_us,
                red_span_div,
                fixed_default_priority,
                priority_header_lower,
                route_bytes,
                route_rules,
                route_first_mask,
                route_min_len,
                has_root_route,
                exempt_small,
                exempt_set,
                exempt_first_mask,
                exempt_len_mask,
                exempt_min_len,
                exempt_max_len,
                has_root_exempt,
                emit_headers,
                soft_inflight,
                hard_inflight,
                protect_critical,
                honor_priority_header,
                default_priority,
                prebuilt_reject_wire,
                prebuilt_reject_head_wire,
                retry_after_header,
                has_exempt_paths,
                has_route_rules,
                in_flight: PaddedInFlight::default(),
                codel: CoDelState::default(),
                metrics: LoadShedMetrics::default(),
            }),
        }
    }

    /// Returns the active [`LoadShedConfig`].
    ///
    /// # Returns
    ///
    /// - `&LoadShedConfig` - Active configuration.
    #[inline(always)]
    pub fn get_config(&self) -> &LoadShedConfig {
        let Self { inner } = self;
        &inner.config
    }

    /// Reports whether `path` bypasses load shedding via configured exact exempt paths.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `path` is exempt.
    #[inline(always)]
    pub fn is_exempt(&self, path: &str) -> bool {
        let Self { inner } = self;
        inner.is_exempt(path)
    }

    /// Classifies `request` into its effective [`LoadPriority`].
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    ///
    /// # Returns
    ///
    /// - `LoadPriority` - Effective request priority class.
    #[inline]
    pub fn classify_priority(&self, request: &Request) -> LoadPriority {
        let Self { inner } = self;
        inner.classify_priority(request)
    }

    /// Manually records an observed request sojourn duration into the CoDel state machine.
    ///
    /// # Arguments
    ///
    /// - `Duration` - Measured request latency / queue sojourn time.
    #[inline]
    pub fn record_sojourn(&self, duration: Duration) {
        let Self { inner } = self;
        let sojourn_us: u64 = duration.as_micros().min(u64::MAX as u128) as u64;
        let now_us: u64 = inner.now_us();
        inner
            .codel
            .record_sojourn_at(sojourn_us, now_us, inner.target_us, inner.interval_us);
    }

    /// Deterministic internal hook driving CoDel with explicit timestamps for unit verification.
    ///
    /// # Arguments
    ///
    /// - `u64` - Sojourn time in microseconds.
    /// - `u64` - Monotonic timestamp in microseconds.
    #[cfg(test)]
    pub(crate) fn record_sojourn_at_us(&self, sojourn_us: u64, now_us: u64) {
        let Self { inner } = self;
        inner
            .codel
            .record_sojourn_at(sojourn_us, now_us, inner.target_us, inner.interval_us);
    }

    /// Evaluates one request and returns an RAII [`LoadShedTicket`] when admitted or [`LoadShedDecision::Shed`].
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    ///
    /// # Returns
    ///
    /// - `Result<LoadShedTicket, LoadShedDecision>` - Active RAII ticket on admission, or shedding decision.
    #[inline]
    pub fn try_admit(&self, request: &Request) -> Result<LoadShedTicket, LoadShedDecision> {
        self.try_admit_with_optional_roll(request, None)
    }

    /// Evaluates admission using an explicit RED roll (`0..RED_BASIS_POINTS`).
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    /// - `u64` - Deterministic RED roll in `0..RED_BASIS_POINTS`.
    ///
    /// # Returns
    ///
    /// - `Result<LoadShedTicket, LoadShedDecision>` - Active RAII ticket on admission, or shedding decision.
    #[cfg(test)]
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn try_admit_with_roll(
        &self,
        request: &Request,
        roll_bp: u64,
    ) -> Result<LoadShedTicket, LoadShedDecision> {
        self.try_admit_with_optional_roll(request, Some(roll_bp))
    }

    /// Evaluates admission with an optional deterministic RED roll (drawing lazily only under pressure).
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    /// - `Option<u64>` - Optional explicit RED roll in `0..RED_BASIS_POINTS`.
    ///
    /// # Returns
    ///
    /// - `Result<LoadShedTicket, LoadShedDecision>` - Active RAII ticket on admission, or shedding decision.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    fn try_admit_with_optional_roll(
        &self,
        request: &Request,
        roll_bp_opt: Option<u64>,
    ) -> Result<LoadShedTicket, LoadShedDecision> {
        let Self { inner } = self;
        match self.admit_decision_internal(request, roll_bp_opt) {
            Ok((admitted_prio, started_at_us)) => Ok(LoadShedTicket {
                inner: Arc::new(LoadShedTicketInner {
                    engine: Arc::clone(inner),
                    priority: admitted_prio,
                    started_at_us,
                    released: AtomicBool::new(false),
                }),
            }),
            Err(decision) => Err(decision),
        }
    }

    /// Evaluates admission, increments `in_flight` & telemetry, and returns `(priority, started_at_us)` without allocating a ticket.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    /// - `Option<u64>` - Optional explicit RED roll.
    ///
    /// # Returns
    ///
    /// - `Result<(LoadPriority, u64), LoadShedDecision>` - Admitted metadata or shedding decision.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    fn admit_decision_internal(
        &self,
        request: &Request,
        roll_bp_opt: Option<u64>,
    ) -> Result<(LoadPriority, u64), LoadShedDecision> {
        let Self { inner } = self;
        let priority: LoadPriority = inner.classify_priority(request);
        let decision: LoadShedDecision = inner.evaluate_with_roll(priority, roll_bp_opt);
        let stripe: &LoadShedMetricStripe = inner.metrics.stripe();
        match decision {
            LoadShedDecision::Admit {
                priority: admitted_prio,
                protected_critical,
            } => {
                inner.in_flight.count.fetch_add(1, Ordering::Relaxed);
                stripe.admitted.fetch_add(1, Ordering::Relaxed);
                if protected_critical {
                    stripe.protected_critical.fetch_add(1, Ordering::Relaxed);
                }
                let started_at_us: u64 = inner.now_us();
                Ok((admitted_prio, started_at_us))
            }
            LoadShedDecision::Shed { reason, .. } => {
                match reason {
                    LoadShedReason::CoDel => {
                        stripe.shed_codel.fetch_add(1, Ordering::Relaxed);
                    }
                    LoadShedReason::Red => {
                        stripe.shed_red.fetch_add(1, Ordering::Relaxed);
                    }
                    LoadShedReason::Overload => {
                        stripe.shed_overload.fetch_add(1, Ordering::Relaxed);
                    }
                }
                Err(decision)
            }
        }
    }

    /// Captures a point-in-time snapshot of sharded telemetry counters and CoDel state.
    ///
    /// # Returns
    ///
    /// - `LoadShedMetricsSnapshot` - Aggregated operational metrics.
    #[inline]
    pub fn metrics(&self) -> LoadShedMetricsSnapshot {
        let Self { inner } = self;
        let (admitted, shed_codel, shed_red, shed_overload, protected_critical): (
            u64,
            u64,
            u64,
            u64,
            u64,
        ) = inner.metrics.sum_stripes();
        LoadShedMetricsSnapshot {
            admitted,
            shed_codel,
            shed_red,
            shed_overload,
            protected_critical,
            in_flight: inner.in_flight.count.load(Ordering::Relaxed),
            codel_dropping: inner.codel.drop_state.dropping.load(Ordering::Acquire),
            codel_drop_count: inner.codel.drop_state.drop_count.load(Ordering::Acquire),
            ewma_sojourn_us: inner.codel.ewma_sojourn_us.load(Ordering::Relaxed),
        }
    }

    /// Synchronously evaluates request admission and updates the keep-alive [`ContextLoadShedSlot`] in place.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when exempt or admitted; `false` when shed.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn try_admit_context_sync(&self, ctx: &mut Context) -> bool {
        let Self { inner } = self;
        if inner.has_exempt_paths && inner.is_exempt(ctx.get_request().get_path().as_str()) {
            return true;
        }
        match self.admit_decision_internal(ctx.get_request(), None) {
            Ok((priority, started_at_us)) => {
                store_context_load_shed_admitted(ctx, inner, priority, started_at_us);
                true
            }
            Err(_) => false,
        }
    }

    /// Releases any active keep-alive [`ContextLoadShedSlot`] and emits optional diagnostic headers on response.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request/response context.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn complete_context_sync(&self, ctx: &mut Context) {
        if ctx.get_attributes().is_empty() {
            return;
        }
        let Self { inner } = self;
        let emit_headers: bool = inner.emit_headers;
        let (priority, is_dropping): (LoadPriority, bool) = if let Some(slot) =
            find_attr_mut(ctx.get_mut_attributes(), ATTR_LOAD_SHED_TICKET)
            && let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<ContextLoadShedSlot>()
            && existing.active
        {
            let prio: LoadPriority = existing.priority;
            let dropping: bool = if emit_headers {
                inner.codel.drop_state.dropping.load(Ordering::Relaxed)
            } else {
                false
            };
            existing.release_active();
            (prio, dropping)
        } else {
            return;
        };
        if emit_headers {
            let state_label: &str = if is_dropping {
                STATE_LABEL_DROPPING
            } else {
                STATE_LABEL_NORMAL
            };
            upsert_load_shed_headers_fast(ctx.get_mut_response(), priority.as_str(), state_label);
        }
    }

    /// Flushes a `503 Service Unavailable` rejection onto `stream` using prebuilt wire bytes when eligible.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client connection stream.
    /// - `&mut Context` - Active request/response context.
    pub(crate) async fn send_reject(&self, stream: &mut Stream, ctx: &mut Context) {
        let Self { inner } = self;
        inner.send_reject(stream, ctx).await;
    }
}

/// Inherent API for [`LoadShedPlugin`].
impl LoadShedPlugin {
    /// Initializes the global [`LoadShedPlugin`] singleton once before server startup.
    ///
    /// # Arguments
    ///
    /// - `LoadShedConfig` - Load-shedding policy configuration.
    ///
    /// # Returns
    ///
    /// - `&'static Self` - Reference to the initialized global plugin.
    pub fn init(config: LoadShedConfig) -> &'static Self {
        LOAD_SHED_PLUGIN.get_or_init(|| Self {
            engine: LoadShedEngine::new(config),
        })
    }

    /// Returns the initialized global [`LoadShedPlugin`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<&'static Self>` - Reference to the global plugin, or `None`.
    #[inline(always)]
    pub fn get() -> Option<&'static Self> {
        LOAD_SHED_PLUGIN.get()
    }

    /// Returns the underlying compiled [`LoadShedEngine`].
    ///
    /// # Returns
    ///
    /// - `&LoadShedEngine` - Compiled load-shedding engine.
    #[inline(always)]
    pub fn get_engine(&self) -> &LoadShedEngine {
        let Self { engine } = self;
        engine
    }
}

/// Implements [`ServerHook`] for [`LoadShedRequestHook`].
impl ServerHook for LoadShedRequestHook {
    /// Constructs a per-request [`LoadShedRequestHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Evaluates load shedding synchronously with zero future allocation on all admitted and exempt traffic.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when uninitialized, exempt, or admitted; `None` when shedding.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(plugin) = LoadShedPlugin::get() else {
            return Some(Status::Continue);
        };
        if plugin.get_engine().try_admit_context_sync(ctx) {
            return Some(Status::Continue);
        }
        mark_load_shed_rejected(ctx, &plugin.get_engine().inner);
        None
    }

    /// Flushes a prebuilt `503 Service Unavailable` response when a request is shed.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Continue` when admitted/uninitialized/exempt, `Status::Reject` when shed.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(plugin) = LoadShedPlugin::get() else {
            return Status::Continue;
        };
        if take_load_shed_rejected(ctx) {
            plugin.get_engine().send_reject(stream, ctx).await;
            return Status::Reject;
        }
        if plugin.get_engine().try_admit_context_sync(ctx) {
            return Status::Continue;
        }
        plugin.get_engine().send_reject(stream, ctx).await;
        Status::Reject
    }
}

/// Implements [`ServerHook`] for [`LoadShedResponseHook`].
impl ServerHook for LoadShedResponseHook {
    /// Constructs a per-response [`LoadShedResponseHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request/response context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Synchronously releases the active [`LoadShedTicket`], updates CoDel sojourn latency, and emits optional headers.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request/response context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        if let Some(plugin) = LoadShedPlugin::get() {
            plugin.get_engine().complete_context_sync(ctx);
        }
        Some(Status::Continue)
    }

    /// Async fallback delegating to [`Self::try_handle_sync`].
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request/response context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always `Status::Continue`.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        Self::try_handle_sync(stream, ctx).unwrap_or(Status::Continue)
    }
}
