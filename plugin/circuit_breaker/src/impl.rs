use super::*;

/// Formats [`BreakerRule`] for debugging without requiring `Debug` on the status predicate closure.
impl Debug for BreakerRule {
    /// Renders rule parameters and a placeholder for any custom failure predicate.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct(DEBUG_BREAKER_RULE)
            .field("prefix", &self.prefix)
            .field("failure_rate_threshold", &self.failure_rate_threshold)
            .field("minimum_requests", &self.minimum_requests)
            .field("window_ms", &self.window_ms)
            .field("bucket_count", &self.bucket_count)
            .field("open_duration_ms", &self.open_duration_ms)
            .field("half_open_max_probes", &self.half_open_max_probes)
            .field(
                "half_open_success_threshold",
                &self.half_open_success_threshold,
            )
            .field(
                "failure_predicate",
                &self
                    .failure_predicate
                    .as_ref()
                    .map(|_: &FailureStatusPredicate| DEBUG_FAILURE_PREDICATE),
            )
            .finish()
    }
}

/// Default construction for [`BreakerRule`].
impl Default for BreakerRule {
    /// Constructs a catch-all `"/"` rule (50% failure rate, 20 min requests, 10 s window, 30 s open cooldown).
    ///
    /// # Returns
    ///
    /// - `Self` - Default breaker rule.
    fn default() -> Self {
        Self {
            prefix: "/".to_owned(),
            failure_rate_threshold: DEFAULT_FAILURE_RATE_THRESHOLD,
            minimum_requests: DEFAULT_MINIMUM_REQUESTS,
            window_ms: DEFAULT_WINDOW_MS,
            bucket_count: DEFAULT_BUCKET_COUNT,
            open_duration_ms: DEFAULT_OPEN_DURATION_MS,
            half_open_max_probes: DEFAULT_HALF_OPEN_MAX_PROBES,
            half_open_success_threshold: DEFAULT_HALF_OPEN_SUCCESS_THRESHOLD,
            retry_after_secs: DEFAULT_RETRY_AFTER_SECS,
            reject_content_type: DEFAULT_OPEN_CONTENT_TYPE.to_owned(),
            reject_body: DEFAULT_OPEN_BODY.to_vec(),
            failure_predicate: None,
        }
    }
}

/// Fluent builders for [`BreakerRule`].
impl BreakerRule {
    /// Creates a route-prefix-scoped [`BreakerRule`] with sensible production defaults.
    ///
    /// # Arguments
    ///
    /// - `S` - Route path prefix (for example `"/api/payments"` or `"/"`).
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed breaker rule.
    pub fn new<S>(prefix: S) -> Self
    where
        S: Into<String>,
    {
        let mut rule: Self = Self::default();
        rule.set_prefix(prefix.into());
        rule
    }

    /// Sets the failure-rate threshold in `(0.0, 1.0]` required to trip the circuit open.
    ///
    /// # Arguments
    ///
    /// - `f64` - Failure ratio clamped to `[0.01, 1.0]`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated rule.
    pub fn with_failure_rate_threshold(mut self, threshold: f64) -> Self {
        self.set_failure_rate_threshold(threshold.clamp(0.01, 1.0));
        self
    }

    /// Sets the minimum requests in the sliding window before failure-rate evaluation triggers.
    ///
    /// # Arguments
    ///
    /// - `u64` - Minimum request count (`>= 1`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated rule.
    pub fn with_minimum_requests(mut self, min_requests: u64) -> Self {
        self.set_minimum_requests(min_requests.max(1));
        self
    }

    /// Sets the sliding-window duration in milliseconds and ring bucket count.
    ///
    /// # Arguments
    ///
    /// - `u64` - Total sliding-window duration in milliseconds (`>= 10`).
    /// - `usize` - Number of atomic ring buckets (`>= 1`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated rule.
    pub fn with_window(mut self, window_ms: u64, bucket_count: usize) -> Self {
        self.set_window_ms(window_ms.max(10))
            .set_bucket_count(bucket_count.max(1));
        self
    }

    /// Sets how long the breaker remains `Open` before transitioning to `HalfOpen`.
    ///
    /// # Arguments
    ///
    /// - `u64` - Cooldown duration in milliseconds (`>= 1`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated rule.
    pub fn with_open_duration_ms(mut self, open_duration_ms: u64) -> Self {
        self.set_open_duration_ms(open_duration_ms.max(1));
        self
    }

    /// Configures `HalfOpen` concurrent probe cap and consecutive successes required to close.
    ///
    /// # Arguments
    ///
    /// - `u32` - Maximum concurrent probe requests (`>= 1`).
    /// - `u32` - Consecutive probe successes required to close (`>= 1`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated rule.
    pub fn with_half_open(mut self, max_probes: u32, success_threshold: u32) -> Self {
        self.set_half_open_max_probes(max_probes.max(1))
            .set_half_open_success_threshold(success_threshold.max(1));
        self
    }

    /// Sets the `Retry-After` header seconds emitted on open-circuit `503` responses.
    ///
    /// # Arguments
    ///
    /// - `u64` - Retry delay in seconds (`>= 1`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated rule.
    pub fn with_retry_after_secs(mut self, secs: u64) -> Self {
        self.set_retry_after_secs(secs.max(1));
        self
    }

    /// Customizes the `Content-Type` and body emitted on open-circuit `503` responses.
    ///
    /// # Arguments
    ///
    /// - `C` - `Content-Type` header value.
    /// - `B` - Response body bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated rule.
    pub fn with_reject_body<C, B>(mut self, content_type: C, body: B) -> Self
    where
        C: Into<String>,
        B: Into<Vec<u8>>,
    {
        self.set_reject_content_type(content_type.into())
            .set_reject_body(body.into());
        self
    }

    /// Installs a custom response status failure predicate (replaces default `status >= 500`).
    ///
    /// # Arguments
    ///
    /// - `F` - Thread-safe predicate returning `true` when the HTTP status code is a failure.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated rule.
    pub fn with_failure_predicate<F>(mut self, predicate: F) -> Self
    where
        F: Fn(usize) -> bool + Send + Sync + 'static,
    {
        self.set_failure_predicate(Some(Arc::new(predicate)));
        self
    }
}

/// Default construction for [`CircuitBreakerConfig`].
impl Default for CircuitBreakerConfig {
    /// Constructs an empty [`CircuitBreakerConfig`] with no active rules.
    ///
    /// # Returns
    ///
    /// - `Self` - Empty configuration.
    fn default() -> Self {
        Self { rules: Vec::new() }
    }
}

/// Fluent configuration builders for [`CircuitBreakerConfig`].
impl CircuitBreakerConfig {
    /// Creates a [`CircuitBreakerConfig`] starting with one global or prefix [`BreakerRule`].
    ///
    /// # Arguments
    ///
    /// - `BreakerRule` - Initial breaker rule.
    ///
    /// # Returns
    ///
    /// - `Self` - Configuration containing `rule`.
    pub fn new(rule: BreakerRule) -> Self {
        Self { rules: vec![rule] }
    }

    /// Appends another route-scoped [`BreakerRule`].
    ///
    /// # Arguments
    ///
    /// - `BreakerRule` - Additional breaker rule.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_rule(mut self, rule: BreakerRule) -> Self {
        self.get_mut_rules().push(rule);
        self
    }
}

/// Fast invariant-divisor unsigned 64-bit division and remainder implementation.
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
        let magic: u64 = (((1u128 << (64 + sh)) / (d as u128)) + 1) as u64;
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
    #[inline(always)]
    pub(crate) fn div(self, n: u64) -> u64 {
        let Self {
            divisor,
            magic,
            shift,
        } = self;
        if magic != 0 && n < FAST_DIV_MAX {
            return (((n as u128).wrapping_mul(magic as u128)) >> (64 + shift)) as u64;
        }
        if shift != u32::MAX && magic == 0 {
            return n >> shift;
        }
        n / divisor
    }

    /// Computes `n % self.divisor` without hardware division on the common path.
    ///
    /// # Arguments
    ///
    /// - `u64` - Dividend.
    ///
    /// # Returns
    ///
    /// - `usize` - Exact remainder.
    #[inline(always)]
    pub(crate) fn rem(self, n: u64) -> usize {
        let Self {
            divisor,
            magic,
            shift,
        } = self;
        if magic == 0 && shift != u32::MAX {
            return (n & (divisor - 1)) as usize;
        }
        let q: u64 = self.div(n);
        (n - q.wrapping_mul(divisor)) as usize
    }
}

/// Ensures an abandoned `HalfOpen` probe releases its probe slot atomically.
impl Drop for HalfOpenProbeGuardInner {
    /// Decrements `half_open_in_flight` and engine-wide `active_probes` if [`HalfOpenProbeGuard::mark_completed`] was never invoked.
    fn drop(&mut self) {
        let Self {
            completed,
            breakers,
            active_probes,
            slot_idx,
        } = self;
        if !*completed.get_mut() {
            breakers[*slot_idx]
                .counters
                .half_open_in_flight
                .fetch_sub(1, Ordering::Release);
            active_probes.count.fetch_sub(1, Ordering::Release);
        }
    }
}

/// Inherent helpers for [`HalfOpenProbeGuard`].
impl HalfOpenProbeGuard {
    /// Marks the probe completed and releases its in-flight probe slot and engine probe counter exactly once.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` if this call performed the completion transition; `false` if already completed.
    pub(crate) fn mark_completed(&self) -> bool {
        let Self { inner } = self;
        if inner.completed.swap(true, Ordering::AcqRel) {
            return false;
        }
        inner.breakers[inner.slot_idx]
            .counters
            .half_open_in_flight
            .fetch_sub(1, Ordering::Release);
        inner.active_probes.count.fetch_sub(1, Ordering::Release);
        true
    }

    /// Returns the compiled breaker index owned by this probe guard.
    ///
    /// # Returns
    ///
    /// - `usize` - Breaker index.
    #[inline(always)]
    pub(crate) fn slot_idx(&self) -> usize {
        let Self { inner } = self;
        inner.slot_idx
    }
}

/// Lock-free atomic sliding-window and state-machine implementation for [`CompiledBreaker`].
impl CompiledBreaker {
    /// Compiles one [`BreakerRule`] with prebuilt `503` wire bytes and ring buckets.
    ///
    /// # Arguments
    ///
    /// - `BreakerRule` - Source rule configuration.
    ///
    /// # Returns
    ///
    /// - `Self` - Ready lock-free breaker.
    pub(crate) fn compile(rule: BreakerRule) -> Self {
        let prefix: String = normalize_prefix(rule.get_prefix());
        let is_catch_all: bool = prefix == "/";
        let bucket_count: usize = rule.get_bucket_count().max(1);
        let stripe_count: usize = if bucket_count <= WINDOW_MID_BUCKET_THRESHOLD {
            WINDOW_MAX_STRIPES
        } else if bucket_count <= WINDOW_MIN_BUCKET_THRESHOLD {
            WINDOW_MID_STRIPES
        } else {
            WINDOW_MIN_STRIPES
        };
        let stripe_mask: usize = stripe_count - 1;
        let stripe_stride: usize = (bucket_count + 3) & !3;
        let total_buckets: usize = stripe_count * stripe_stride;
        let bucket_ms: u64 = (rule.get_window_ms() / (bucket_count as u64)).max(1);
        let is_one_sec_bucket: bool = bucket_ms == MILLIS_PER_SECOND;
        let bucket_mask: usize = if bucket_count.is_power_of_two() {
            bucket_count - 1
        } else {
            usize::MAX
        };
        let bucket_ms_div: FastDiv64 = FastDiv64::new(bucket_ms);
        let bucket_len_div: FastDiv64 = FastDiv64::new(bucket_count as u64);
        let mut buckets_vec: Vec<WindowBucket> = Vec::with_capacity(total_buckets);
        for _ in 0..total_buckets {
            buckets_vec.push(WindowBucket {
                epoch_slot: AtomicU64::new(0),
                total: AtomicU64::new(0),
                failures: AtomicU64::new(0),
            });
        }
        let buckets: Box<[WindowBucket]> = buckets_vec.into_boxed_slice();
        let retry_after_header: String = rule.get_retry_after_secs().to_string();
        let mut reject_resp: Response = Response::default();
        reject_resp
            .set_status_code(HttpStatus::ServiceUnavailable.code())
            .set_header(RETRY_AFTER, &retry_after_header)
            .set_header(CONTENT_TYPE, rule.get_reject_content_type())
            .set_body(rule.get_reject_body().clone());
        let prebuilt_reject_wire: Vec<u8> = reject_resp.build();
        let prebuilt_reject_head_wire: Box<[u8]> = reject_resp.build_head().into_boxed_slice();
        Self {
            state: AtomicU8::new(STATE_CLOSED),
            is_catch_all,
            is_one_sec_bucket,
            bucket_count,
            stripe_stride,
            bucket_mask,
            stripe_mask,
            bucket_ms_div,
            bucket_len_div,
            epoch: Instant::now(),
            counters: AlignedBreakerCounters {
                opened_at_ms: AtomicU64::new(0),
                active_window_stripes: AtomicU64::new(0),
                active_reject_stripes: AtomicU64::new(0),
                half_open_in_flight: AtomicU32::new(0),
                half_open_successes: AtomicU32::new(0),
                rejected_stripes: Box::new(from_fn(|_: usize| BreakerRejectStripe::default())),
                tripped_count: AtomicU64::new(0),
            },
            buckets,
            prefix,
            rule,
            retry_after_header,
            prebuilt_reject_wire,
            prebuilt_reject_head_wire,
        }
    }

    /// Returns monotonic elapsed milliseconds since this breaker was created without `u128` division.
    ///
    /// # Returns
    ///
    /// - `u64` - Monotonic milliseconds.
    #[inline(always)]
    pub(crate) fn now_ms(&self) -> u64 {
        let Self { epoch, .. } = self;
        let elapsed: Duration = epoch.elapsed();
        elapsed
            .as_secs()
            .wrapping_mul(MILLIS_PER_SECOND)
            .wrapping_add(u64::from(elapsed.subsec_millis()))
    }

    /// Computes the current monotonic bucket time-slice identifier using precomputed fast division.
    ///
    /// # Returns
    ///
    /// - `u64` - Monotonic bucket time-slice identifier.
    #[inline(always)]
    pub(crate) fn current_slot_fast(&self) -> u64 {
        let Self {
            epoch,
            is_one_sec_bucket,
            bucket_ms_div,
            ..
        } = self;
        let elapsed: Duration = epoch.elapsed();
        if *is_one_sec_bucket {
            return elapsed.as_secs().wrapping_add(1);
        }
        let now_ms: u64 = elapsed
            .as_secs()
            .wrapping_mul(MILLIS_PER_SECOND)
            .wrapping_add(u64::from(elapsed.subsec_millis()));
        bucket_ms_div.div(now_ms).wrapping_add(1)
    }

    /// Evaluates whether `status_code` counts as a failure under this rule.
    ///
    /// # Arguments
    ///
    /// - `usize` - HTTP response status code.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the status code is classified as a failure.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn is_failure_status(&self, status_code: usize) -> bool {
        let Self { rule, .. } = self;
        match rule.failure_predicate.as_deref() {
            Some(pred) => pred(status_code),
            None => is_default_failure_status(status_code),
        }
    }

    /// Clears all touched sliding-window buckets atomically when closing after `HalfOpen` recovery.
    pub(crate) fn reset_window(&self) {
        let Self {
            buckets,
            bucket_count,
            stripe_stride,
            counters,
            ..
        } = self;
        let mut mask: u64 = counters.active_window_stripes.swap(0, Ordering::AcqRel);
        let bcount: usize = *bucket_count;
        let stride: usize = *stripe_stride;
        while mask != 0 {
            let stripe: usize = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            let base: usize = stripe * stride;
            for bucket in &buckets[base..base + bcount] {
                bucket.epoch_slot.store(0, Ordering::Release);
                bucket.total.store(0, Ordering::Relaxed);
                bucket.failures.store(0, Ordering::Relaxed);
            }
        }
    }

    /// Sums live `(total, failures)` counts across all touched sliding-window stripes.
    ///
    /// # Arguments
    ///
    /// - `u64` - Active monotonic bucket slot identifier.
    ///
    /// # Returns
    ///
    /// - `(u64, u64)` - `(window_total, window_failures)`.
    #[inline]
    pub(crate) fn read_window_totals_for_slot(&self, current_slot: u64) -> (u64, u64) {
        let Self {
            buckets,
            bucket_count,
            stripe_stride,
            counters,
            ..
        } = self;
        let bcount: usize = *bucket_count;
        let stride: usize = *stripe_stride;
        let min_live_slot: u64 = current_slot.saturating_sub((bcount as u64) - 1);
        let mut mask: u64 = counters.active_window_stripes.load(Ordering::Acquire);
        let mut total: u64 = 0;
        let mut failures: u64 = 0;
        while mask != 0 {
            let stripe: usize = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            let base: usize = stripe * stride;
            for bucket in &buckets[base..base + bcount] {
                let slot: u64 = bucket.epoch_slot.load(Ordering::Relaxed);
                if slot >= min_live_slot && slot <= current_slot {
                    total = total.wrapping_add(bucket.total.load(Ordering::Relaxed));
                    failures = failures.wrapping_add(bucket.failures.load(Ordering::Relaxed));
                }
            }
        }
        (total, failures)
    }

    /// Outlined cold path handling time-slice epoch rollover on a sliding-window bucket.
    ///
    /// # Arguments
    ///
    /// - `&WindowBucket` - Target sliding-window bucket.
    /// - `u64` - Previously observed `epoch_slot` value.
    /// - `u64` - Active monotonic bucket slot identifier.
    /// - `bool` - `true` when the request failed.
    #[cold]
    #[inline(never)]
    fn record_bucket_rollover(
        bucket: &WindowBucket,
        observed: u64,
        current_slot: u64,
        is_failure: bool,
    ) {
        let fail_inc: u64 = u64::from(is_failure);
        if bucket
            .epoch_slot
            .compare_exchange(observed, current_slot, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            bucket.total.store(1, Ordering::Release);
            bucket.failures.store(fail_inc, Ordering::Release);
            return;
        }
        bucket.total.fetch_add(1, Ordering::Relaxed);
        if is_failure {
            bucket.failures.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Records one completed request outcome into `bucket` using a preloaded `observed` slot epoch.
    ///
    /// # Arguments
    ///
    /// - `&WindowBucket` - Target sliding-window bucket.
    /// - `u64` - Preloaded `epoch_slot` value.
    /// - `u64` - Active monotonic bucket slot identifier.
    /// - `bool` - `true` when the request failed.
    #[inline(always)]
    pub(crate) fn record_bucket_sample(
        bucket: &WindowBucket,
        observed: u64,
        current_slot: u64,
        is_failure: bool,
    ) {
        if observed == current_slot {
            bucket.total.fetch_add(1, Ordering::Relaxed);
            if is_failure {
                bucket.failures.fetch_add(1, Ordering::Relaxed);
            }
            return;
        }
        Self::record_bucket_rollover(bucket, observed, current_slot, is_failure);
    }

    /// Records one completed request outcome into this thread's cache-line-aligned window stripe.
    ///
    /// # Arguments
    ///
    /// - `u64` - Active monotonic bucket slot identifier.
    /// - `bool` - `true` when the request failed.
    #[inline(always)]
    pub(crate) fn record_window_sample_slot(&self, current_slot: u64, is_failure: bool) {
        let Self {
            buckets,
            stripe_stride,
            bucket_mask,
            stripe_mask,
            bucket_len_div,
            counters,
            ..
        } = self;
        let stripe: usize = current_thread_stripe() & *stripe_mask;
        let idx: usize = if *bucket_mask != usize::MAX {
            (current_slot as usize) & *bucket_mask
        } else {
            bucket_len_div.rem(current_slot)
        };
        let bucket: &WindowBucket = &buckets[stripe * (*stripe_stride) + idx];
        let observed: u64 = bucket.epoch_slot.load(Ordering::Relaxed);
        if observed != current_slot {
            mark_stripe_active(&counters.active_window_stripes, stripe);
        }
        Self::record_bucket_sample(bucket, observed, current_slot, is_failure);
    }

    /// Transitions the breaker to `Open` and updates `opened_at_ms`.
    ///
    /// # Arguments
    ///
    /// - `u8` - Expected current state (`STATE_CLOSED` or `STATE_HALF_OPEN`).
    /// - `u64` - Current monotonic timestamp in milliseconds.
    #[cold]
    pub(crate) fn trip_open(&self, expected_state: u8, now_ms: u64) {
        let Self {
            state, counters, ..
        } = self;
        if state
            .compare_exchange(
                expected_state,
                STATE_OPEN,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
        {
            counters.opened_at_ms.store(now_ms, Ordering::Release);
            counters.half_open_successes.store(0, Ordering::Release);
            counters.tripped_count.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Evaluates whether an incoming request may proceed through this breaker.
    ///
    /// # Arguments
    ///
    /// - `&Arc<[Self]>` - Shared reference to the compiled breaker slice.
    /// - `&Arc<PaddedHalfOpenProbes>` - Shared engine-wide active probe counter.
    /// - `usize` - Index of this breaker in the parent engine.
    ///
    /// # Returns
    ///
    /// - `Option<BreakerPermit>` - Admitted permit, or `None` when short-circuited (`503`).
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn try_admit(
        breakers: &Arc<[Self]>,
        active_probes: &Arc<PaddedHalfOpenProbes>,
        slot_idx: usize,
    ) -> Option<BreakerPermit> {
        let breaker: &Self = &breakers[slot_idx];
        let current_state: u8 = breaker.state.load(Ordering::Relaxed);
        if current_state == STATE_CLOSED {
            return Some(BreakerPermit::Closed { slot_idx });
        }
        Self::try_admit_non_closed(breakers, active_probes, slot_idx, current_state)
    }

    /// Attempts to claim a `HalfOpen` probe slot starting from a preloaded `inflight` count.
    ///
    /// # Arguments
    ///
    /// - `&Arc<[Self]>` - Shared reference to the compiled breaker slice.
    /// - `&Arc<PaddedHalfOpenProbes>` - Shared engine-wide active probe counter.
    /// - `usize` - Index of this breaker in the parent engine.
    /// - `u32` - Initial observed `half_open_in_flight` count.
    ///
    /// # Returns
    ///
    /// - `Option<BreakerPermit>` - Admitted permit, or `None` when short-circuited (`503`).
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn try_admit_half_open_loop(
        breakers: &Arc<[Self]>,
        active_probes: &Arc<PaddedHalfOpenProbes>,
        slot_idx: usize,
        inflight: u32,
    ) -> Option<BreakerPermit> {
        let _: u32 = inflight;
        let breaker: &Self = &breakers[slot_idx];
        let max_probes: u32 = breaker.rule.get_half_open_max_probes();
        let mut live_state: u8 = STATE_HALF_OPEN;
        match breaker.counters.half_open_in_flight.try_update(
            Ordering::AcqRel,
            Ordering::Acquire,
            |cur: u32| {
                live_state = breaker.state.load(Ordering::Acquire);
                ((live_state == STATE_HALF_OPEN) & (cur < max_probes))
                    .then_some(cur.wrapping_add(1))
            },
        ) {
            Ok(_) => {
                active_probes.count.fetch_add(1, Ordering::Release);
                Some(BreakerPermit::HalfOpenProbe(HalfOpenProbeGuard {
                    inner: Arc::new(HalfOpenProbeGuardInner {
                        completed: AtomicBool::new(false),
                        breakers: Arc::clone(breakers),
                        active_probes: Arc::clone(active_probes),
                        slot_idx,
                    }),
                }))
            }
            Err(_) => {
                if live_state == STATE_CLOSED {
                    return Some(BreakerPermit::Closed { slot_idx });
                }
                let r_stripe: usize = current_thread_stripe() & (WINDOW_MAX_STRIPES - 1);
                mark_stripe_active(&breaker.counters.active_reject_stripes, r_stripe);
                breaker.counters.rejected_stripes[r_stripe]
                    .rejected_count
                    .fetch_add(1, Ordering::Relaxed);
                None
            }
        }
    }

    /// Handles `Open` cooldown transitions and `HalfOpen` probe gating off the `Closed` fast path.
    ///
    /// # Arguments
    ///
    /// - `&Arc<[Self]>` - Shared reference to the compiled breaker slice.
    /// - `&Arc<PaddedHalfOpenProbes>` - Shared engine-wide active probe counter.
    /// - `usize` - Index of this breaker in the parent engine.
    /// - `u8` - Observed non-closed state tag.
    ///
    /// # Returns
    ///
    /// - `Option<BreakerPermit>` - Admitted permit, or `None` when short-circuited (`503`).
    #[cold]
    pub(crate) fn try_admit_non_closed(
        breakers: &Arc<[Self]>,
        active_probes: &Arc<PaddedHalfOpenProbes>,
        slot_idx: usize,
        current_state: u8,
    ) -> Option<BreakerPermit> {
        let breaker: &Self = &breakers[slot_idx];
        if current_state == STATE_OPEN {
            let now_ms: u64 = breaker.now_ms();
            let opened: u64 = breaker.counters.opened_at_ms.load(Ordering::Acquire);
            if now_ms.saturating_sub(opened) < breaker.rule.get_open_duration_ms() {
                let r_stripe: usize = current_thread_stripe() & (WINDOW_MAX_STRIPES - 1);
                mark_stripe_active(&breaker.counters.active_reject_stripes, r_stripe);
                breaker.counters.rejected_stripes[r_stripe]
                    .rejected_count
                    .fetch_add(1, Ordering::Relaxed);
                return None;
            }
            if breaker
                .state
                .compare_exchange(
                    STATE_OPEN,
                    STATE_HALF_OPEN,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
            {
                breaker
                    .counters
                    .half_open_in_flight
                    .store(0, Ordering::Release);
                breaker
                    .counters
                    .half_open_successes
                    .store(0, Ordering::Release);
            }
        }
        let inflight: u32 = breaker.counters.half_open_in_flight.load(Ordering::Acquire);
        Self::try_admit_half_open_loop(breakers, active_probes, slot_idx, inflight)
    }

    /// Outlined cold path evaluating whether a closed circuit should trip open after a failure sample.
    ///
    /// # Arguments
    ///
    /// - `u64` - Active monotonic bucket slot identifier.
    #[cold]
    #[inline(never)]
    fn check_trip_after_failure(&self, current_slot: u64) {
        let Self { state, rule, .. } = self;
        if state.load(Ordering::Relaxed) == STATE_CLOSED {
            let (total, failures): (u64, u64) = self.read_window_totals_for_slot(current_slot);
            if total >= rule.get_minimum_requests()
                && (failures as f64) >= (total as f64) * rule.get_failure_rate_threshold()
            {
                self.trip_open(STATE_CLOSED, self.now_ms());
            }
        }
    }

    /// Records a completed response outcome for a closed-circuit request without permit indirection.
    ///
    /// # Arguments
    ///
    /// - `usize` - Final HTTP response status code.
    #[inline]
    pub(crate) fn record_closed_outcome(&self, status_code: usize) {
        let is_failure: bool = self.is_failure_status(status_code);
        let current_slot: u64 = self.current_slot_fast();
        self.record_window_sample_slot(current_slot, is_failure);
        if is_failure {
            self.check_trip_after_failure(current_slot);
        }
    }

    /// Records the final HTTP response outcome for an admitted request or probe.
    ///
    /// # Arguments
    ///
    /// - `&BreakerPermit` - Request or probe permit produced by [`CompiledBreaker::try_admit`].
    /// - `usize` - Final HTTP response status code.
    #[inline]
    pub(crate) fn record_outcome(&self, permit: &BreakerPermit, status_code: usize) {
        let Self {
            state,
            rule,
            counters,
            ..
        } = self;
        match permit {
            BreakerPermit::Closed { .. } => {
                self.record_closed_outcome(status_code);
            }
            BreakerPermit::HalfOpenProbe(guard) => {
                let is_failure: bool = self.is_failure_status(status_code);
                if !guard.mark_completed() {
                    return;
                }
                if is_failure {
                    self.trip_open(STATE_HALF_OPEN, self.now_ms());
                } else {
                    let successes: u32 =
                        counters.half_open_successes.fetch_add(1, Ordering::AcqRel) + 1;
                    if successes >= rule.get_half_open_success_threshold()
                        && state
                            .compare_exchange(
                                STATE_HALF_OPEN,
                                STATE_CLOSED,
                                Ordering::AcqRel,
                                Ordering::Acquire,
                            )
                            .is_ok()
                    {
                        self.reset_window();
                        counters.half_open_successes.store(0, Ordering::Release);
                    }
                }
            }
        }
    }

    /// Produces a lock-free diagnostic snapshot of this breaker.
    ///
    /// # Returns
    ///
    /// - `BreakerSnapshot` - Live state and sliding-window totals.
    pub(crate) fn snapshot(&self) -> BreakerSnapshot {
        let Self {
            state, counters, ..
        } = self;
        let current_slot: u64 = self.current_slot_fast();
        let (window_total, window_failures): (u64, u64) =
            self.read_window_totals_for_slot(current_slot);
        let mut rejected_count: u64 = 0;
        let mut r_mask: u64 = counters.active_reject_stripes.load(Ordering::Acquire);
        while r_mask != 0 {
            let stripe: usize = r_mask.trailing_zeros() as usize;
            r_mask &= r_mask - 1;
            rejected_count += counters.rejected_stripes[stripe]
                .rejected_count
                .load(Ordering::Relaxed);
        }
        BreakerSnapshot {
            state: decode_state(state.load(Ordering::Acquire)),
            window_total,
            window_failures,
            rejected_count,
            tripped_count: counters.tripped_count.load(Ordering::Acquire),
            half_open_in_flight: counters.half_open_in_flight.load(Ordering::Acquire),
        }
    }

    /// Sends this breaker's `503 Service Unavailable` rejection using prebuilt wire bytes on HTTP/1.1 or framed response on HTTP/2/HTTP/3.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    pub(crate) async fn send_reject(&self, stream: &mut Stream, ctx: &mut Context) {
        let Self {
            rule,
            retry_after_header,
            prebuilt_reject_wire,
            prebuilt_reject_head_wire,
            ..
        } = self;
        if ctx.get_request().get_version().is_http1_1() {
            let wire: &[u8] = if ctx.get_request().get_method().is_head() {
                prebuilt_reject_head_wire.as_ref()
            } else {
                prebuilt_reject_wire.as_slice()
            };
            let _: Result<(), ResponseError> = stream.try_send(wire).await;
            return;
        }
        ctx.get_mut_response()
            .set_status_code(HttpStatus::ServiceUnavailable.code())
            .set_header(RETRY_AFTER, retry_after_header)
            .set_header(CONTENT_TYPE, rule.get_reject_content_type())
            .set_body(rule.get_reject_body().as_slice());
        let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
    }
}

/// Inherent compilation, request gating, response recording, and inspection for [`CircuitBreakerEngine`].
impl CircuitBreakerEngine {
    /// Compiles `config` into a lock-free longest-prefix-first [`CircuitBreakerEngine`].
    ///
    /// # Arguments
    ///
    /// - `CircuitBreakerConfig` - Route-scoped circuit breaker rules.
    ///
    /// # Returns
    ///
    /// - `Self` - Compiled engine.
    pub fn new(config: CircuitBreakerConfig) -> Self {
        let mut compiled: Vec<CompiledBreaker> = config
            .get_rules()
            .iter()
            .filter(|r: &&BreakerRule| !r.get_prefix().trim().is_empty())
            .map(|r: &BreakerRule| CompiledBreaker::compile(r.clone()))
            .collect();
        compiled.sort_by_key(|b: &CompiledBreaker| (b.is_catch_all, Reverse(b.prefix.len())));
        let single_catch_all: bool = compiled.len() == 1 && compiled[0].is_catch_all;
        let mut prefix_min_len: usize = usize::MAX;
        let mut non_root_count: usize = 0;
        let mut catch_all_slot: Option<usize> = None;
        let mut prefix_entries: Vec<CompactPrefixEntry> = Vec::new();
        for (idx, breaker) in compiled.iter().enumerate() {
            if breaker.is_catch_all {
                if catch_all_slot.is_none() {
                    catch_all_slot = Some(idx);
                }
            } else {
                non_root_count = idx + 1;
                let bytes: &[u8] = breaker.prefix.as_bytes();
                if bytes.len() >= 2 {
                    prefix_min_len = prefix_min_len.min(bytes.len());
                }
                prefix_entries.push(CompactPrefixEntry {
                    prefix: Box::from(bytes),
                    slot_idx: idx,
                });
            }
        }
        let mut prefix_first_mask: [u64; 4] = [0u64; 4];
        for entry in &prefix_entries {
            if entry.prefix.len() >= 2 {
                let bit: usize = prefix_mix_bit(&entry.prefix, prefix_min_len);
                prefix_first_mask[bit >> 6] |= 1u64 << (bit & 63);
            }
        }
        let (final_entries, prefix_csr_offsets): (
            Arc<[CompactPrefixEntry]>,
            Option<Arc<[u16; PREFIX_CSR_OFFSETS_LEN]>>,
        ) = if prefix_entries.len() > PREFIX_CSR_THRESHOLD {
            let mut counts: [u16; 256] = [0u16; 256];
            for entry in &prefix_entries {
                let b: usize = usize::from(entry.prefix[1]);
                counts[b] += 1;
            }
            let mut offsets: [u16; PREFIX_CSR_OFFSETS_LEN] = [0u16; PREFIX_CSR_OFFSETS_LEN];
            for b in 0..256 {
                offsets[b + 1] = offsets[b] + counts[b];
            }
            let mut buckets_by_byte: Vec<Vec<CompactPrefixEntry>> = (0..256)
                .map(|b: usize| Vec::with_capacity(usize::from(counts[b])))
                .collect();
            for entry in prefix_entries {
                let b: usize = usize::from(entry.prefix[1]);
                buckets_by_byte[b].push(entry);
            }
            let mut flat: Vec<CompactPrefixEntry> = Vec::with_capacity(usize::from(offsets[256]));
            for mut bucket in buckets_by_byte {
                flat.append(&mut bucket);
            }
            (Arc::from(flat), Some(Arc::new(offsets)))
        } else {
            (Arc::from(prefix_entries), None)
        };
        Self {
            breakers: Arc::from(compiled),
            prefix_entries: final_entries,
            prefix_csr_offsets,
            active_probes: Arc::new(PaddedHalfOpenProbes::default()),
            single_catch_all,
            prefix_first_mask,
            prefix_min_len,
            non_root_count,
            catch_all_slot,
        }
    }

    /// Reports whether any compiled breaker currently has an active `HalfOpen` probe in flight.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when at least one `HalfOpen` probe is in flight across the engine.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn has_active_half_open_probes(&self) -> bool {
        let Self { active_probes, .. } = self;
        active_probes.count.load(Ordering::Relaxed) != 0
    }

    /// Finds the index of the longest matching route breaker for `path`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Matched breaker index, if any.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn match_slot(&self, path: &str) -> Option<usize> {
        let Self {
            prefix_entries,
            prefix_csr_offsets,
            single_catch_all,
            prefix_first_mask,
            prefix_min_len,
            non_root_count,
            catch_all_slot,
            ..
        } = self;
        if *single_catch_all {
            return Some(0);
        }
        let path_bytes: &[u8] = path.as_bytes();
        if *non_root_count == 1 {
            if path_matches_non_root_prefix(path_bytes, &prefix_entries[0].prefix) {
                return Some(prefix_entries[0].slot_idx);
            }
            return *catch_all_slot;
        }
        if *non_root_count > 1
            && prefix_mask_may_match(path_bytes, prefix_first_mask, *prefix_min_len)
        {
            let slice: &[CompactPrefixEntry] = if let Some(offsets) = prefix_csr_offsets {
                let b: usize = usize::from(path_bytes[1]);
                let start: usize = usize::from(offsets[b]);
                let end: usize = usize::from(offsets[b + 1]);
                &prefix_entries[start..end]
            } else {
                prefix_entries
            };
            for entry in slice.iter() {
                if path_matches_non_root_prefix(path_bytes, &entry.prefix) {
                    return Some(entry.slot_idx);
                }
            }
        }
        *catch_all_slot
    }

    /// Evaluates breaker admission returning either an admitted permit or the rejected breaker slot index.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `Result<Option<BreakerPermit>, usize>` - Permit when admitted, or rejected breaker slot index.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn before_request_slot(&self, path: &str) -> Result<Option<BreakerPermit>, usize> {
        let Self {
            breakers,
            active_probes,
            ..
        } = self;
        let Some(slot_idx) = self.match_slot(path) else {
            return Ok(None);
        };
        match CompiledBreaker::try_admit(breakers, active_probes, slot_idx) {
            Some(permit) => Ok(Some(permit)),
            None => Err(slot_idx),
        }
    }

    /// Returns the compiled breaker at `slot_idx`, if in bounds.
    ///
    /// # Arguments
    ///
    /// - `usize` - Compiled breaker index.
    ///
    /// # Returns
    ///
    /// - `Option<&CompiledBreaker>` - Matching compiled breaker reference.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn breaker_for_slot(&self, slot_idx: usize) -> Option<&CompiledBreaker> {
        let Self { breakers, .. } = self;
        breakers.get(slot_idx)
    }

    /// Evaluates breaker admission returning either an admitted permit or the rejected [`CompiledBreaker`].
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `Result<Option<BreakerPermit>, &CompiledBreaker>` - Admitted permit or rejected breaker reference.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn before_request_breaker(
        &self,
        path: &str,
    ) -> Result<Option<BreakerPermit>, &CompiledBreaker> {
        let Self {
            breakers,
            active_probes,
            ..
        } = self;
        let Some(slot_idx) = self.match_slot(path) else {
            return Ok(None);
        };
        match CompiledBreaker::try_admit(breakers, active_probes, slot_idx) {
            Some(permit) => Ok(Some(permit)),
            None => Err(&breakers[slot_idx]),
        }
    }

    /// Records the final HTTP `status_code` directly for a closed-circuit request matching `path`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Request path.
    /// - `usize` - Final HTTP response status code.
    #[inline]
    pub(crate) fn record_closed_for_path(&self, path: &str, status_code: usize) {
        let Self { breakers, .. } = self;
        if let Some(slot_idx) = self.match_slot(path) {
            breakers[slot_idx].record_closed_outcome(status_code);
        }
    }

    /// Checks whether a request for `path` is admitted by the matched circuit breaker.
    ///
    /// Returns `Ok(None)` when no rule matches `path`, `Ok(Some(permit))` when admitted, or
    /// `Err(&Vec<u8>)` containing prebuilt `503` wire bytes when open/saturated.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `Result<Option<BreakerPermit>, &Vec<u8>>` - Admitted permit or prebuilt rejection bytes.
    #[inline]
    pub fn before_request(&self, path: &str) -> Result<Option<BreakerPermit>, &Vec<u8>> {
        self.before_request_breaker(path)
            .map_err(|b: &CompiledBreaker| &b.prebuilt_reject_wire)
    }

    /// Records the final HTTP `status_code` for a previously admitted [`BreakerPermit`].
    ///
    /// # Arguments
    ///
    /// - `&BreakerPermit` - Permit produced by [`CircuitBreakerEngine::before_request`].
    /// - `usize` - Final HTTP response status code.
    #[inline]
    pub fn after_response(&self, permit: &BreakerPermit, status_code: usize) {
        let Self { breakers, .. } = self;
        let slot_idx: usize = match permit {
            BreakerPermit::Closed { slot_idx } => *slot_idx,
            BreakerPermit::HalfOpenProbe(guard) => guard.slot_idx(),
        };
        if let Some(breaker) = breakers.get(slot_idx) {
            breaker.record_outcome(permit, status_code);
        }
    }

    /// Synchronously evaluates the request fast path on this engine.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when admitted, or `None` when short-circuited.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn try_handle_request_sync(&self, ctx: &mut Context) -> Option<Status> {
        let Self {
            single_catch_all, ..
        } = self;
        let path: &str = if *single_catch_all {
            ""
        } else {
            ctx.get_request().get_path()
        };
        match self.before_request_slot(path) {
            Ok(Some(BreakerPermit::Closed { .. })) | Ok(None) => Some(Status::Continue),
            Ok(Some(permit)) => {
                ctx.get_mut_attributes().insert(
                    ATTR_CIRCUIT_BREAKER_TOKEN_MAP_KEY.to_owned(),
                    Arc::new(permit),
                );
                Some(Status::Continue)
            }
            Err(slot_idx) => {
                stash_rejected_slot(ctx, slot_idx);
                None
            }
        }
    }

    /// Synchronously observes the response status code on this engine.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn try_handle_response_sync(&self, ctx: &mut Context) {
        let status_code: usize = ctx.get_response().get_status_code();
        if !ctx.get_attributes().is_empty()
            && self.has_active_half_open_probes()
            && let Some(raw_token) = ctx
                .get_mut_attributes()
                .remove(ATTR_CIRCUIT_BREAKER_TOKEN_MAP_KEY)
            && let Some(permit) = raw_token.downcast_ref::<BreakerPermit>()
        {
            self.after_response(permit, status_code);
            return;
        }
        let Self {
            single_catch_all, ..
        } = self;
        let path: &str = if *single_catch_all {
            ""
        } else {
            ctx.get_request().get_path()
        };
        self.record_closed_for_path(path, status_code);
    }

    /// Returns a diagnostic [`BreakerSnapshot`] for the rule matching `prefix`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Configured route prefix.
    ///
    /// # Returns
    ///
    /// - `Option<BreakerSnapshot>` - Live breaker state and counters.
    pub fn snapshot(&self, prefix: &str) -> Option<BreakerSnapshot> {
        let Self { breakers, .. } = self;
        let normalized: String = normalize_prefix(prefix);
        breakers
            .iter()
            .find(|b: &&CompiledBreaker| b.prefix == normalized)
            .map(CompiledBreaker::snapshot)
    }
}

/// Process-wide singleton management for [`CircuitBreakerPlugin`].
impl CircuitBreakerPlugin {
    /// Initializes the global [`CircuitBreakerPlugin`] once with `config`.
    ///
    /// # Arguments
    ///
    /// - `CircuitBreakerConfig` - Route-scoped circuit breaker configuration.
    ///
    /// # Returns
    ///
    /// - `&'static Self` - Reference to the initialized global plugin.
    pub fn init(config: CircuitBreakerConfig) -> &'static Self {
        CIRCUIT_BREAKER_PLUGIN.get_or_init(|| Self {
            engine: CircuitBreakerEngine::new(config),
        })
    }

    /// Returns the initialized global [`CircuitBreakerPlugin`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<&'static Self>` - Reference to the global plugin, or `None`.
    #[inline]
    pub fn get() -> Option<&'static Self> {
        CIRCUIT_BREAKER_PLUGIN.get()
    }

    /// Returns the compiled [`CircuitBreakerEngine`].
    ///
    /// # Returns
    ///
    /// - `&CircuitBreakerEngine` - Active circuit breaker engine.
    #[inline]
    pub fn get_engine(&self) -> &CircuitBreakerEngine {
        let Self { engine } = self;
        engine
    }
}

/// Implements [`ServerHook`] for [`CircuitBreakerRequestHook`].
impl ServerHook for CircuitBreakerRequestHook {
    /// Constructs a per-request [`CircuitBreakerRequestHook`].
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

    /// Synchronously admits closed-circuit, unmatched, and half-open probe requests without async futures.
    ///
    /// Stashes the rejected breaker slot index in `ctx` before returning `None` so [`CircuitBreakerRequestHook::handle`]
    /// transmits the prebuilt `503` wire immediately without re-evaluating prefix rules or double-counting rejections.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when admitted, or `None` when short-circuited (`503`).
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(plugin) = CircuitBreakerPlugin::get() else {
            return Some(Status::Continue);
        };
        plugin.get_engine().try_handle_request_sync(ctx)
    }

    /// Gates incoming requests against the matched breaker, short-circuiting open circuits with `503`.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Continue` when admitted/unconfigured; `Status::Reject` when open.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(plugin) = CircuitBreakerPlugin::get() else {
            return Status::Continue;
        };
        let engine: &CircuitBreakerEngine = plugin.get_engine();
        if let Some(slot_idx) = take_rejected_slot(ctx)
            && let Some(breaker) = engine.breaker_for_slot(slot_idx)
        {
            breaker.send_reject(stream, ctx).await;
            return Status::Reject;
        }
        let path: &str = ctx.get_request().get_path();
        match engine.before_request_breaker(path) {
            Ok(Some(BreakerPermit::Closed { .. })) | Ok(None) => Status::Continue,
            Ok(Some(permit)) => {
                ctx.get_mut_attributes().insert(
                    ATTR_CIRCUIT_BREAKER_TOKEN_MAP_KEY.to_owned(),
                    Arc::new(permit),
                );
                Status::Continue
            }
            Err(breaker) => {
                breaker.send_reject(stream, ctx).await;
                Status::Reject
            }
        }
    }
}

/// Implements [`ServerHook`] for [`CircuitBreakerResponseHook`].
impl ServerHook for CircuitBreakerResponseHook {
    /// Constructs a per-response [`CircuitBreakerResponseHook`].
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

    /// Synchronously observes the final response status code and updates the matched circuit breaker.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(plugin) = CircuitBreakerPlugin::get() else {
            return Some(Status::Continue);
        };
        plugin.get_engine().try_handle_response_sync(ctx);
        Some(Status::Continue)
    }

    /// Observes the final response status code and updates the matched circuit breaker state machine.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always `Status::Continue`.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        Self::try_handle_sync(stream, ctx).unwrap_or(Status::Continue)
    }
}
