use super::*;

/// Formats [`QuotaError`] for diagnostics.
impl Display for QuotaError {
    /// Renders a human-readable quota compilation error.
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
            Self::EmptyPlanName => f.write_str(ERR_EMPTY_PLAN_NAME),
            Self::InvalidWindowSecs => f.write_str(ERR_INVALID_WINDOW_SECS),
            Self::InvalidBudget => f.write_str(ERR_INVALID_BUDGET),
            Self::InvalidSoftWarnBps => f.write_str(ERR_INVALID_SOFT_WARN_BPS),
            Self::NoPlansConfigured => f.write_str(ERR_NO_PLANS),
            Self::UnknownDefaultPlan => f.write_str(ERR_UNKNOWN_DEFAULT_PLAN),
            Self::EmptyRoutePath => f.write_str(ERR_EMPTY_ROUTE_PATH),
            Self::InvalidRouteCost => f.write_str(ERR_INVALID_ROUTE_COST),
        }
    }
}

/// Marks [`QuotaError`] as a standard error type.
impl Error for QuotaError {}

/// Inherent builders for [`QuotaPlan`].
impl QuotaPlan {
    /// Creates a new [`QuotaPlan`] with `name`, `window_secs`, and `budget`.
    ///
    /// # Arguments
    ///
    /// - `S` - Unique plan name.
    /// - `u64` - Sliding window length in seconds.
    /// - `u64` - Nominal budget in cost units per window.
    ///
    /// # Returns
    ///
    /// - `Self` - Plan ready for optional soft-warning and overage configuration.
    pub fn new<S>(name: S, window_secs: u64, budget: u64) -> Self
    where
        S: Into<String>,
    {
        Self {
            name: name.into(),
            window_secs,
            budget,
            soft_warn_bps: 0,
            overage_limit: 0,
        }
    }

    /// Sets the soft-warning threshold in basis points (`0..=10_000`).
    ///
    /// # Arguments
    ///
    /// - `u16` - Threshold basis points (`8000` = `80%`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated plan.
    pub fn with_soft_warn_bps(mut self, bps: u16) -> Self {
        self.set_soft_warn_bps(bps);
        self
    }

    /// Sets additional overage headroom admitted beyond `budget`.
    ///
    /// # Arguments
    ///
    /// - `u64` - Extra cost units admitted as overage.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated plan.
    pub fn with_overage_limit(mut self, overage_limit: u64) -> Self {
        self.set_overage_limit(overage_limit);
        self
    }
}

/// Inherent builders for [`RouteCost`].
impl RouteCost {
    /// Creates an exact-path [`RouteCost`] rule matched across all HTTP methods.
    ///
    /// # Arguments
    ///
    /// - `S` - Exact request path.
    /// - `u64` - Request cost units (`>= 1`).
    ///
    /// # Returns
    ///
    /// - `Self` - Route cost rule.
    pub fn exact<S>(path: S, cost: u64) -> Self
    where
        S: Into<String>,
    {
        Self {
            path: path.into(),
            is_prefix: false,
            method_mask: QUOTA_METHOD_ANY,
            cost,
        }
    }

    /// Creates a segment-bounded prefix [`RouteCost`] rule matched across all HTTP methods.
    ///
    /// # Arguments
    ///
    /// - `S` - Path prefix.
    /// - `u64` - Request cost units (`>= 1`).
    ///
    /// # Returns
    ///
    /// - `Self` - Route cost rule.
    pub fn prefix<S>(path: S, cost: u64) -> Self
    where
        S: Into<String>,
    {
        Self {
            path: path.into(),
            is_prefix: true,
            method_mask: QUOTA_METHOD_ANY,
            cost,
        }
    }

    /// Restricts this route cost rule to the specified HTTP method bitmask.
    ///
    /// # Arguments
    ///
    /// - `u16` - Bitwise OR of `QUOTA_METHOD_*` constants.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated route cost rule.
    pub fn with_methods(mut self, method_mask: u16) -> Self {
        self.set_method_mask(method_mask);
        self
    }
}

/// Inherent builders for [`QuotaSubject`].
impl QuotaSubject {
    /// Creates a [`QuotaSubject`] with partition key `key` and no explicit tier override.
    ///
    /// # Arguments
    ///
    /// - `S` - Caller partition key.
    ///
    /// # Returns
    ///
    /// - `Self` - Quota subject.
    pub fn new<S>(key: S) -> Self
    where
        S: Into<String>,
    {
        Self {
            key: key.into(),
            tier: None,
        }
    }

    /// Attaches an explicit plan/tier override to this subject.
    ///
    /// # Arguments
    ///
    /// - `S` - Plan name.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated subject.
    pub fn with_tier<S>(mut self, tier: S) -> Self
    where
        S: Into<String>,
    {
        self.set_tier(Some(tier.into()));
        self
    }
}

/// Default construction for [`QuotaConfig`].
impl Default for QuotaConfig {
    /// Builds a default [`QuotaConfig`] with one `"default"` plan (`60s`, `1000` budget) in `Block` mode.
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self {
            plans: vec![QuotaPlan::new(DEFAULT_QUOTA_PLAN_NAME, 60, 1_000)],
            default_plan: DEFAULT_QUOTA_PLAN_NAME.to_owned(),
            routes: Vec::new(),
            exempt_prefixes: Vec::new(),
            mode: QuotaMode::Block,
            key_header: DEFAULT_QUOTA_KEY_HEADER.to_owned(),
            tier_header: DEFAULT_QUOTA_TIER_HEADER.to_owned(),
            default_cost: 1,
            max_keys: DEFAULT_QUOTA_MAX_KEYS,
            include_headers: true,
            response_bytes_per_unit: 0,
        }
    }
}

/// Inherent builders for [`QuotaConfig`].
impl QuotaConfig {
    /// Creates an empty [`QuotaConfig`] with no pre-populated plans for custom multi-tier setups.
    ///
    /// # Arguments
    ///
    /// - `S` - Fallback default plan name.
    ///
    /// # Returns
    ///
    /// - `Self` - Empty configuration targeting `default_plan`.
    pub fn with_default_plan_name<S>(default_plan: S) -> Self
    where
        S: Into<String>,
    {
        Self {
            plans: Vec::new(),
            default_plan: default_plan.into(),
            ..Self::default()
        }
    }

    /// Appends a [`QuotaPlan`] tier definition.
    ///
    /// # Arguments
    ///
    /// - `QuotaPlan` - Plan definition.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_plan(mut self, plan: QuotaPlan) -> Self {
        self.get_mut_plans().push(plan);
        self
    }

    /// Appends a weighted [`RouteCost`] rule.
    ///
    /// # Arguments
    ///
    /// - `RouteCost` - Route cost rule.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_route(mut self, route: RouteCost) -> Self {
        self.get_mut_routes().push(route);
        self
    }

    /// Adds a segment-bounded path prefix exempt from quota accounting.
    ///
    /// # Arguments
    ///
    /// - `S` - Exempt path prefix.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_exempt_prefix<S>(mut self, prefix: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_exempt_prefixes().push(prefix.into());
        self
    }

    /// Sets the enforcement mode (`Block` or `Monitor`).
    ///
    /// # Arguments
    ///
    /// - `QuotaMode` - Enforcement mode.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_mode(mut self, mode: QuotaMode) -> Self {
        self.set_mode(mode);
        self
    }

    /// Sets the request header carrying the caller partition key.
    ///
    /// # Arguments
    ///
    /// - `S` - Header name.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_key_header<S>(mut self, header: S) -> Self
    where
        S: Into<String>,
    {
        self.set_key_header(header.into());
        self
    }

    /// Sets the request header carrying the caller tier/plan name.
    ///
    /// # Arguments
    ///
    /// - `S` - Header name.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_tier_header<S>(mut self, header: S) -> Self
    where
        S: Into<String>,
    {
        self.set_tier_header(header.into());
        self
    }

    /// Sets the default cost applied when no route rule matches.
    ///
    /// # Arguments
    ///
    /// - `u64` - Default cost units (`>= 1`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_default_cost(mut self, cost: u64) -> Self {
        self.set_default_cost(cost);
        self
    }

    /// Sets the maximum distinct tracked keys across all 64 shards.
    ///
    /// # Arguments
    ///
    /// - `usize` - Capacity cap (`>= 1`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_keys(mut self, max_keys: usize) -> Self {
        self.set_max_keys(max_keys.max(1));
        self
    }

    /// Configures whether `X-Quota-*` headers are emitted on responses.
    ///
    /// # Arguments
    ///
    /// - `bool` - Enable header emission.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_include_headers(mut self, include: bool) -> Self {
        self.set_include_headers(include);
        self
    }

    /// Enables response payload-byte cost metering (`bytes_per_unit > 0` charges `body.len().div_ceil(bytes_per_unit)`).
    ///
    /// # Arguments
    ///
    /// - `usize` - Bytes per extra quota unit (`0` disables response metering).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_response_bytes_per_unit(mut self, bytes_per_unit: usize) -> Self {
        self.set_response_bytes_per_unit(bytes_per_unit);
        self
    }
}

/// Inherent lock-free sliding-window helpers for [`QuotaSlot`].
/// Fast invariant-divisor unsigned 64-bit reciprocal division for sliding-window quota math.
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

    /// Computes `(n / self.divisor, n % self.divisor)` in one reciprocal multiply.
    ///
    /// # Arguments
    ///
    /// - `u64` - Dividend.
    ///
    /// # Returns
    ///
    /// - `(u64, u64)` - Exact `(quotient, remainder)`.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn div_rem(self, n: u64) -> (u64, u64) {
        let Self { divisor, .. } = self;
        let q: u64 = self.div(n);
        (q, n - q.wrapping_mul(divisor))
    }
}

/// Inherent implementation of [`QuotaSlot`].
impl QuotaSlot {
    /// Creates an empty [`QuotaSlot`] initialized at `now_ms`.
    ///
    /// # Arguments
    ///
    /// - `u64` - Initial monotonic timestamp in milliseconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Zeroed atomic slot.
    pub(crate) fn new(now_ms: u64) -> Self {
        Self {
            state: AtomicU64::new(0),
            prev_used: AtomicU64::new(0),
            last_seen_ms: AtomicU64::new(now_ms),
        }
    }

    /// Resolves effective `(prev_used, curr_used, rotated)` for target window `win_idx`.
    ///
    /// # Arguments
    ///
    /// - `u64` - Packed `(stored_win << 32) | stored_curr` atomic state.
    /// - `&AtomicU64` - Previous window usage atomic counter.
    /// - `u32` - Active target window index.
    ///
    /// # Returns
    ///
    /// - `(u64, u64, bool)` - `(effective_prev, effective_curr, window_rotated)`.
    #[inline(always)]
    fn resolve_window_counts(packed: u64, prev_used: &AtomicU64, win_idx: u32) -> (u64, u64, bool) {
        let stored_win: u32 = (packed >> 32) as u32;
        let stored_curr: u64 = packed & u64::from(u32::MAX);
        if stored_win == win_idx {
            (prev_used.load(Ordering::Relaxed), stored_curr, false)
        } else if stored_win != 0 && win_idx == stored_win.wrapping_add(1) {
            (stored_curr, 0, true)
        } else {
            (0, 0, true)
        }
    }

    /// Atomically evaluates and consumes `cost` units using weighted dual-window estimation.
    ///
    /// # Arguments
    ///
    /// - `&CompiledPlan` - Resolved plan parameters.
    /// - `u64` - Cost units to charge.
    /// - `u64` - Current monotonic timestamp in milliseconds.
    ///
    /// # Returns
    ///
    /// - `(QuotaOutcome, u64, u64, u64, u64)` - `(outcome, used, remaining, reset_secs, retry_secs)`.
    #[inline]
    pub(crate) fn evaluate_and_charge(
        &self,
        plan: &CompiledPlan,
        cost: u64,
        now_ms: u64,
    ) -> (QuotaOutcome, u64, u64, u64, u64) {
        let Self {
            state,
            prev_used,
            last_seen_ms,
        } = self;
        let window_ms: u64 = plan.window_ms;
        let window_ms_div: FastDiv64 = plan.window_ms_div;
        let (win_quot, elapsed_in_win): (u64, u64) = window_ms_div.div_rem(now_ms);
        let win_idx: u32 = (win_quot.saturating_add(1)) as u32;
        let remaining_ms: u64 = window_ms - elapsed_in_win;
        let reset_after_secs: u64 = div_ceil_1000_fast(remaining_ms);
        let hard_ceiling: u64 = plan.hard_ceiling;
        let mut observed_prev: u64 = 0;
        let mut observed_estimated_before: u64 = 0;
        let mut observed_estimated_after: u64 = 0;
        let mut window_rotated: bool = false;
        let update_res: Result<u64, u64> =
            state.try_update(Ordering::AcqRel, Ordering::Acquire, |packed: u64| {
                let (eff_prev, eff_curr, rotated): (u64, u64, bool) =
                    Self::resolve_window_counts(packed, prev_used, win_idx);
                let weighted_prev: u64 = if eff_prev == 0 {
                    0
                } else if remaining_ms <= u64::from(u32::MAX) {
                    window_ms_div.div(eff_prev * remaining_ms)
                } else {
                    let prod: u128 = u128::from(eff_prev) * u128::from(remaining_ms);
                    if prod < u128::from(FAST_DIV_MAX) {
                        window_ms_div.div(prod as u64)
                    } else {
                        (prod / u128::from(window_ms)) as u64
                    }
                };
                let est_before: u64 = weighted_prev.saturating_add(eff_curr);
                let est_after: u64 = est_before.saturating_add(cost);
                observed_prev = eff_prev;
                observed_estimated_before = est_before;
                observed_estimated_after = est_after;
                window_rotated = rotated;
                if est_after > hard_ceiling {
                    return None;
                }
                let next_curr: u64 = eff_curr.saturating_add(cost).min(u64::from(u32::MAX));
                Some((u64::from(win_idx) << 32) | next_curr)
            });
        let prev_seen: u64 = last_seen_ms.load(Ordering::Relaxed);
        if now_ms.saturating_sub(prev_seen) >= (window_ms >> 2) {
            last_seen_ms.store(now_ms, Ordering::Relaxed);
        }
        if update_res.is_err() {
            return (
                QuotaOutcome::Rejected,
                observed_estimated_before,
                0,
                reset_after_secs,
                reset_after_secs,
            );
        }
        if window_rotated {
            prev_used.store(observed_prev, Ordering::Release);
        }
        let remaining: u64 = plan.budget.saturating_sub(observed_estimated_after);
        let outcome: QuotaOutcome = if observed_estimated_after > plan.budget {
            QuotaOutcome::OverageAllowed
        } else if observed_estimated_after >= plan.soft_warn_threshold {
            QuotaOutcome::Warned
        } else {
            QuotaOutcome::Allowed
        };
        (
            outcome,
            observed_estimated_after,
            remaining,
            reset_after_secs,
            0,
        )
    }

    /// Unconditionally adds extra post-response payload cost units into the active window.
    ///
    /// # Arguments
    ///
    /// - `&CompiledPlan` - Resolved plan parameters.
    /// - `u64` - Additional cost units derived from response payload bytes.
    /// - `u64` - Current monotonic timestamp in milliseconds.
    #[inline]
    pub(crate) fn charge_unconditional(&self, plan: &CompiledPlan, extra_cost: u64, now_ms: u64) {
        let Self {
            state,
            prev_used,
            last_seen_ms,
        } = self;
        let win_idx: u32 = (plan.window_ms_div.div(now_ms).saturating_add(1)) as u32;
        let mut observed_prev: u64 = 0;
        let mut window_rotated: bool = false;
        let _: Result<u64, u64> =
            state.try_update(Ordering::AcqRel, Ordering::Acquire, |packed: u64| {
                let (eff_prev, eff_curr, rotated): (u64, u64, bool) =
                    Self::resolve_window_counts(packed, prev_used, win_idx);
                observed_prev = eff_prev;
                window_rotated = rotated;
                let next_curr: u64 = eff_curr.saturating_add(extra_cost).min(u64::from(u32::MAX));
                Some((u64::from(win_idx) << 32) | next_curr)
            });
        if window_rotated {
            prev_used.store(observed_prev, Ordering::Release);
        }
        last_seen_ms.store(now_ms, Ordering::Relaxed);
    }
}

/// Hybrid small-slice / hash-map operations for [`QuotaShardTable`].
impl QuotaShardTable {
    /// Creates an empty [`QuotaShardTable`] without heap allocation.
    ///
    /// # Returns
    ///
    /// - `Self` - Empty shard table.
    #[inline]
    pub(crate) fn new() -> Self {
        Self {
            small: Vec::new(),
            large: None,
        }
    }

    /// Returns the number of tracked keys inside this shard.
    ///
    /// # Returns
    ///
    /// - `usize` - Live key count.
    #[inline(always)]
    pub(crate) fn len(&self) -> usize {
        let Self { small, large } = self;
        match large {
            Some(map) => map.len(),
            None => small.len(),
        }
    }

    /// Looks up `key` with precomputed `hash` using contiguous slice scan when small or `XxHash3_64` when large.
    ///
    /// # Arguments
    ///
    /// - `u64` - Precomputed 64-bit hash from [`quota_key_hash`].
    /// - `&str` - Caller partition key.
    ///
    /// # Returns
    ///
    /// - `Option<&Arc<QuotaSlot>>` - Matching quota slot, if present.
    #[inline(always)]
    pub(crate) fn get_hashed(&self, hash: u64, key: &str) -> Option<&Arc<QuotaSlot>> {
        let Self { small, large } = self;
        if let Some(map) = large {
            return map.get(key);
        }
        let kb: &[u8] = key.as_bytes();
        let klen: usize = kb.len();
        for (h, k, v) in small.iter() {
            if *h == hash && k.len() == klen && k.as_bytes() == kb {
                return Some(v);
            }
        }
        None
    }

    /// Looks up `key` using contiguous slice scan when small or `XxHash3_64` when large.
    ///
    /// # Arguments
    ///
    /// - `&str` - Caller partition key.
    ///
    /// # Returns
    ///
    /// - `Option<&Arc<QuotaSlot>>` - Matching quota slot, if present.
    #[cfg(test)]
    #[inline(always)]
    pub(crate) fn get(&self, key: &str) -> Option<&Arc<QuotaSlot>> {
        self.get_hashed(quota_key_hash(key), key)
    }

    /// Inserts a fresh `(hash, key, slot)` entry, promoting to `HashMapXxHash3_64` once exceeding [`QUOTA_SHARD_SMALL_LIMIT`].
    ///
    /// # Arguments
    ///
    /// - `u64` - Precomputed 64-bit hash from [`quota_key_hash`].
    /// - `String` - Partition key.
    /// - `Arc<QuotaSlot>` - Atomic quota slot.
    #[inline]
    pub(crate) fn insert_new_hashed(&mut self, hash: u64, key: String, slot: Arc<QuotaSlot>) {
        let Self { small, large } = self;
        if let Some(map) = large {
            let _: Option<Arc<QuotaSlot>> = map.insert(key, slot);
            return;
        }
        if small.len() < QUOTA_SHARD_SMALL_LIMIT {
            small.push((hash, key, slot));
            return;
        }
        let mut map: HashMapXxHash3_64<String, Arc<QuotaSlot>> =
            HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
        map.reserve(small.len() + 1);
        for (_, k, v) in small.drain(..) {
            let _: Option<Arc<QuotaSlot>> = map.insert(k, v);
        }
        let _: Option<Arc<QuotaSlot>> = map.insert(key, slot);
        *large = Some(map);
    }

    /// Inserts a fresh `(key, slot)` pair, promoting to `HashMapXxHash3_64` once exceeding [`QUOTA_SHARD_SMALL_LIMIT`].
    ///
    /// # Arguments
    ///
    /// - `String` - Partition key.
    /// - `Arc<QuotaSlot>` - Atomic quota slot.
    #[cfg(test)]
    #[inline]
    pub(crate) fn insert_new(&mut self, key: String, slot: Arc<QuotaSlot>) {
        let hash: u64 = quota_key_hash(&key);
        self.insert_new_hashed(hash, key, slot);
    }

    /// Evicts stale keys and, if still at or above `max_per_shard`, evicts the oldest key.
    ///
    /// # Arguments
    ///
    /// - `u64` - Current monotonic timestamp in milliseconds.
    /// - `u64` - Staleness horizon in milliseconds.
    /// - `usize` - Per-shard capacity cap.
    ///
    /// # Returns
    ///
    /// - `usize` - Total keys evicted.
    pub(crate) fn evict_stale_or_oldest(
        &mut self,
        now_ms: u64,
        stale_after_ms: u64,
        max_per_shard: usize,
    ) -> usize {
        let Self { small, large } = self;
        if let Some(map) = large {
            let before_len: usize = map.len();
            map.retain(|_: &String, slot: &mut Arc<QuotaSlot>| {
                now_ms.saturating_sub(slot.last_seen_ms.load(Ordering::Relaxed)) < stale_after_ms
            });
            let mut evicted: usize = before_len - map.len();
            if map.len() >= max_per_shard {
                let victim: String = map
                    .iter()
                    .min_by_key(|(_, slot): &(&String, &Arc<QuotaSlot>)| {
                        slot.last_seen_ms.load(Ordering::Relaxed)
                    })
                    .map(|(k, _): (&String, &Arc<QuotaSlot>)| k.clone())
                    .unwrap_or_default();
                let _: Option<Arc<QuotaSlot>> = map.remove(&victim);
                evicted += 1;
            }
            return evicted;
        }
        let before_len: usize = small.len();
        small.retain(|(_, _, slot): &(u64, String, Arc<QuotaSlot>)| {
            now_ms.saturating_sub(slot.last_seen_ms.load(Ordering::Relaxed)) < stale_after_ms
        });
        let mut evicted: usize = before_len - small.len();
        if small.len() >= max_per_shard {
            let mut min_idx: usize = 0;
            let mut min_seen: u64 = small[0].2.last_seen_ms.load(Ordering::Relaxed);
            let mut i: usize = 1;
            while i < small.len() {
                let seen: u64 = small[i].2.last_seen_ms.load(Ordering::Relaxed);
                if seen < min_seen {
                    min_seen = seen;
                    min_idx = i;
                }
                i += 1;
            }
            let _: (u64, String, Arc<QuotaSlot>) = small.swap_remove(min_idx);
            evicted += 1;
        }
        evicted
    }
}

/// Inherent 64-way sharded bounded lookup and eviction for [`ShardedQuotaStore`].
impl ShardedQuotaStore {
    /// Creates a new 64-way cache-line-isolated quota store bounded to `max_keys`.
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum total tracked keys across all 64 shards.
    /// - `u64` - Staleness horizon in milliseconds for expired-key eviction.
    ///
    /// # Returns
    ///
    /// - `Self` - Initialized sharded store.
    pub(crate) fn new(max_keys: usize, stale_after_ms: u64) -> Self {
        let cap: usize = max_keys.max(1);
        let max_per_shard: usize = cap.div_ceil(QUOTA_SHARD_COUNT).max(1);
        Self {
            max_keys: cap,
            max_per_shard,
            stale_after_ms: stale_after_ms.max(QUOTA_MS_PER_SEC),
            key_count: PaddedAtomicUsize {
                value: AtomicUsize::new(0),
            },
            shards: Box::new(from_fn(|_: usize| QuotaShard {
                map: RwLock::new(QuotaShardTable::new()),
            })),
        }
    }

    /// Evaluates and charges `key` directly under a shared read lock (zero `Arc` refcount traffic on hits).
    ///
    /// # Arguments
    ///
    /// - `&str` - Caller partition key.
    /// - `&CompiledPlan` - Resolved plan parameters.
    /// - `u64` - Cost units to charge.
    /// - `u64` - Current monotonic timestamp in milliseconds.
    ///
    /// # Returns
    ///
    /// - `(QuotaOutcome, u64, u64, u64, u64)` - Outcome tuple `(outcome, used, remaining, reset_after_secs, retry_after_secs)`.
    #[inline]
    pub(crate) fn evaluate_and_charge(
        &self,
        key: &str,
        plan: &CompiledPlan,
        cost: u64,
        now_ms: u64,
    ) -> (QuotaOutcome, u64, u64, u64, u64) {
        let Self { shards, .. } = self;
        let key_hash: u64 = quota_key_hash(key);
        let shard_idx: usize = (key_hash as usize) & (QUOTA_SHARD_COUNT - 1);
        let shard: &QuotaShard = &shards[shard_idx];
        {
            let read_guard: RwLockReadGuard<'_, QuotaShardTable> =
                shard.map.read().unwrap_or_else(PoisonError::into_inner);
            if let Some(slot) = read_guard.get_hashed(key_hash, key) {
                return slot.evaluate_and_charge(plan, cost, now_ms);
            }
        }
        let slot: Arc<QuotaSlot> = self.get_or_insert_slow(key, shard_idx, now_ms);
        slot.evaluate_and_charge(plan, cost, now_ms)
    }

    /// Unconditionally charges response payload units directly under a shared read lock on hits.
    ///
    /// # Arguments
    ///
    /// - `&str` - Caller partition key.
    /// - `&CompiledPlan` - Resolved plan parameters.
    /// - `u64` - Additional cost units derived from response payload bytes.
    /// - `u64` - Current monotonic timestamp in milliseconds.
    #[inline]
    pub(crate) fn charge_unconditional(
        &self,
        key: &str,
        plan: &CompiledPlan,
        extra_cost: u64,
        now_ms: u64,
    ) {
        let Self { shards, .. } = self;
        let key_hash: u64 = quota_key_hash(key);
        let shard_idx: usize = (key_hash as usize) & (QUOTA_SHARD_COUNT - 1);
        let shard: &QuotaShard = &shards[shard_idx];
        {
            let read_guard: RwLockReadGuard<'_, QuotaShardTable> =
                shard.map.read().unwrap_or_else(PoisonError::into_inner);
            if let Some(slot) = read_guard.get_hashed(key_hash, key) {
                slot.charge_unconditional(plan, extra_cost, now_ms);
                return;
            }
        }
        let slot: Arc<QuotaSlot> = self.get_or_insert_slow(key, shard_idx, now_ms);
        slot.charge_unconditional(plan, extra_cost, now_ms);
    }

    /// Acquires the shard write lock to fetch an already-inserted slot or insert a bounded slot.
    ///
    /// # Arguments
    ///
    /// - `&str` - Caller partition key.
    /// - `usize` - Target shard index (`0..QUOTA_SHARD_COUNT`).
    /// - `u64` - Current monotonic timestamp in milliseconds.
    ///
    /// # Returns
    ///
    /// - `Arc<QuotaSlot>` - Shared lock-free atomic quota slot for `key`.
    #[cold]
    #[inline(never)]
    pub(crate) fn get_or_insert_slow(
        &self,
        key: &str,
        shard_idx: usize,
        now_ms: u64,
    ) -> Arc<QuotaSlot> {
        let Self {
            max_keys,
            max_per_shard,
            stale_after_ms,
            key_count,
            shards,
        } = self;
        let key_hash: u64 = quota_key_hash(key);
        let shard: &QuotaShard = &shards[shard_idx];
        let mut write_guard: RwLockWriteGuard<'_, QuotaShardTable> =
            shard.map.write().unwrap_or_else(PoisonError::into_inner);
        if let Some(slot) = write_guard.get_hashed(key_hash, key) {
            return Arc::clone(slot);
        }
        let at_cap: bool = write_guard.len() >= *max_per_shard
            || key_count.value.load(Ordering::Relaxed) >= *max_keys;
        if at_cap {
            let evicted: usize =
                write_guard.evict_stale_or_oldest(now_ms, *stale_after_ms, *max_per_shard);
            key_count.value.fetch_sub(evicted, Ordering::Relaxed);
        }
        let fresh: Arc<QuotaSlot> = Arc::new(QuotaSlot::new(now_ms));
        write_guard.insert_new_hashed(key_hash, key.to_owned(), Arc::clone(&fresh));
        key_count.value.fetch_add(1, Ordering::Relaxed);
        fresh
    }
}

/// Inherent telemetry helpers for [`QuotaMetrics`].
impl QuotaMetrics {
    /// Creates a zero-initialized 32-stripe cache-line-isolated telemetry table.
    ///
    /// # Returns
    ///
    /// - `Self` - New telemetry store.
    pub(crate) fn new() -> Self {
        Self {
            stripes: Box::new(from_fn(|_: usize| QuotaMetricStripe::default())),
        }
    }

    /// Records one [`QuotaOutcome`] into the calling thread's isolated telemetry stripe.
    ///
    /// # Arguments
    ///
    /// - `QuotaOutcome` - Evaluated quota outcome.
    #[inline(always)]
    pub(crate) fn record(&self, outcome: QuotaOutcome) {
        let Self { stripes } = self;
        let stripe: &QuotaMetricStripe = &stripes[current_quota_stripe()];
        match outcome {
            QuotaOutcome::Allowed => {
                stripe.allowed.fetch_add(1, Ordering::Relaxed);
            }
            QuotaOutcome::Warned => {
                stripe.warned.fetch_add(1, Ordering::Relaxed);
            }
            QuotaOutcome::OverageAllowed => {
                stripe.overage_allowed.fetch_add(1, Ordering::Relaxed);
            }
            QuotaOutcome::Rejected => {
                stripe.rejected_quota.fetch_add(1, Ordering::Relaxed);
            }
            QuotaOutcome::Bypassed => {
                stripe.bypassed.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Sums all 32 stripes into a point-in-time [`QuotaMetricsSnapshot`].
    ///
    /// # Returns
    ///
    /// - `QuotaMetricsSnapshot` - Aggregated counts across all stripes.
    pub(crate) fn snapshot(&self) -> QuotaMetricsSnapshot {
        let Self { stripes } = self;
        let mut snap: QuotaMetricsSnapshot = QuotaMetricsSnapshot::default();
        for stripe in stripes.iter() {
            snap.allowed += stripe.allowed.load(Ordering::Relaxed);
            snap.warned += stripe.warned.load(Ordering::Relaxed);
            snap.overage_allowed += stripe.overage_allowed.load(Ordering::Relaxed);
            snap.rejected_quota += stripe.rejected_quota.load(Ordering::Relaxed);
            snap.bypassed += stripe.bypassed.load(Ordering::Relaxed);
        }
        snap
    }
}

/// Inherent compilation, routing, accounting, and wire rejection helpers for [`CompiledQuota`].
impl CompiledQuota {
    /// Validates and compiles a [`QuotaConfig`] into immutable lookup tables and sharded atomic state.
    ///
    /// # Arguments
    ///
    /// - `QuotaConfig` - Source configuration.
    ///
    /// # Returns
    ///
    /// - `Result<Self, QuotaError>` - Compiled quota runtime or validation error.
    pub(crate) fn compile(config: QuotaConfig) -> Result<Self, QuotaError> {
        if config.get_plans().is_empty() {
            return Err(QuotaError::NoPlansConfigured);
        }
        if config.get_default_cost() == 0 {
            return Err(QuotaError::InvalidRouteCost);
        }
        let mut plans_vec: Vec<CompiledPlan> = Vec::with_capacity(config.get_plans().len());
        let mut plan_index: HashMapXxHash3_64<String, usize> =
            HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
        let mut max_window_ms: u64 = QUOTA_MS_PER_SEC;
        for plan in config.get_plans() {
            let trimmed_name: &str = plan.get_name().trim();
            if trimmed_name.is_empty() {
                return Err(QuotaError::EmptyPlanName);
            }
            if plan.get_window_secs() == 0 {
                return Err(QuotaError::InvalidWindowSecs);
            }
            if plan.get_budget() == 0 {
                return Err(QuotaError::InvalidBudget);
            }
            if plan.get_soft_warn_bps() > QUOTA_BPS_MAX {
                return Err(QuotaError::InvalidSoftWarnBps);
            }
            let window_ms: u64 = plan.get_window_secs().saturating_mul(QUOTA_MS_PER_SEC);
            max_window_ms = max_window_ms.max(window_ms);
            let idx: usize = plans_vec.len();
            plan_index.insert(trimmed_name.to_ascii_lowercase(), idx);
            let budget: u64 = plan.get_budget();
            let soft_warn_bps: u16 = plan.get_soft_warn_bps();
            let soft_warn_threshold: u64 = if soft_warn_bps == 0 {
                u64::MAX
            } else {
                let prod: u128 = u128::from(budget) * u128::from(soft_warn_bps);
                let thresh: u128 = prod.div_ceil(u128::from(QUOTA_BPS_MAX));
                thresh.min(u128::from(u64::MAX)) as u64
            };
            plans_vec.push(CompiledPlan {
                name: trimmed_name.to_owned(),
                window_ms,
                window_ms_div: FastDiv64::new(window_ms),
                budget,
                hard_ceiling: budget.saturating_add(plan.get_overage_limit()),
                soft_warn_threshold,
                limit_str: budget.to_string(),
            });
        }
        let default_lower: String = config.get_default_plan().trim().to_ascii_lowercase();
        let default_plan_idx: usize = *plan_index
            .get(&default_lower)
            .ok_or(QuotaError::UnknownDefaultPlan)?;
        let mut exact_buckets: HashMapXxHash3_64<String, Vec<CompiledRouteCost>> =
            HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
        let mut prefix_list: Vec<CompiledRouteCost> = Vec::new();
        for route in config.get_routes() {
            let raw_path: &str = route.get_path().trim();
            if raw_path.is_empty() {
                return Err(QuotaError::EmptyRoutePath);
            }
            if route.get_cost() == 0 {
                return Err(QuotaError::InvalidRouteCost);
            }
            if route.get_is_prefix() {
                prefix_list.push(CompiledRouteCost {
                    prefix: normalize_prefix(raw_path),
                    method_mask: route.get_method_mask(),
                    cost: route.get_cost(),
                });
            } else {
                exact_buckets
                    .entry(raw_path.to_owned())
                    .or_default()
                    .push(CompiledRouteCost {
                        prefix: String::new(),
                        method_mask: route.get_method_mask(),
                        cost: route.get_cost(),
                    });
            }
        }
        prefix_list.sort_by_key(|rule: &CompiledRouteCost| Reverse(rule.prefix.len()));
        let mut exact_routes: HashMapXxHash3_64<String, Box<[CompiledRouteCost]>> =
            HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
        let mut exact_len_mask: u64 = 0;
        let mut exact_max_len: usize = 0;
        for (path, rules) in exact_buckets {
            let plen: usize = path.len();
            exact_len_mask |= quota_len_bit(plen);
            if plen > exact_max_len {
                exact_max_len = plen;
            }
            exact_routes.insert(path, rules.into_boxed_slice());
        }
        let exact_refs: Vec<&str> = exact_routes.keys().map(String::as_str).collect();
        let (exact_first_mask, exact_min_len, has_root_exact): ([u64; 4], usize, bool) =
            build_path_mix_mask(&exact_refs);
        let exact_small: Box<[QuotaExactRouteEntry]> =
            if exact_routes.len() <= QUOTA_SHARD_SMALL_LIMIT {
                exact_routes
                    .drain()
                    .map(
                        |(p, r): (String, Box<[CompiledRouteCost]>)| QuotaExactRouteEntry {
                            path: p.into_boxed_str(),
                            rules: r,
                        },
                    )
                    .collect::<Vec<QuotaExactRouteEntry>>()
                    .into_boxed_slice()
            } else {
                Box::new([])
            };
        let prefix_refs: Vec<&str> = prefix_list
            .iter()
            .map(|r: &CompiledRouteCost| r.prefix.as_str())
            .collect();
        let (prefix_first_mask, prefix_min_len, has_root_prefix): ([u64; 4], usize, bool) =
            build_path_mix_mask(&prefix_refs);
        let mut root_prefix_vec: Vec<CompiledRouteCost> = Vec::new();
        let (final_prefix_routes, prefix_csr_offsets): (
            Box<[CompiledRouteCost]>,
            Option<Box<[u16; QUOTA_PREFIX_CSR_OFFSETS_LEN]>>,
        ) = if prefix_list.len() > QUOTA_PREFIX_CSR_THRESHOLD {
            let mut counts: [u16; 256] = [0u16; 256];
            for rule in &prefix_list {
                let pb: &[u8] = rule.prefix.as_bytes();
                if pb.len() >= 2 {
                    counts[usize::from(pb[1])] += 1;
                }
            }
            let mut offsets: [u16; QUOTA_PREFIX_CSR_OFFSETS_LEN] =
                [0u16; QUOTA_PREFIX_CSR_OFFSETS_LEN];
            for b in 0..256 {
                offsets[b + 1] = offsets[b] + counts[b];
            }
            let mut buckets: Vec<Vec<CompiledRouteCost>> = (0..256)
                .map(|b: usize| Vec::with_capacity(usize::from(counts[b])))
                .collect();
            for rule in prefix_list {
                let pb: &[u8] = rule.prefix.as_bytes();
                if pb.len() >= 2 {
                    buckets[usize::from(pb[1])].push(rule);
                } else {
                    root_prefix_vec.push(rule);
                }
            }
            let mut flat: Vec<CompiledRouteCost> = Vec::with_capacity(usize::from(offsets[256]));
            for mut bucket in buckets {
                flat.append(&mut bucket);
            }
            (flat.into_boxed_slice(), Some(Box::new(offsets)))
        } else {
            (prefix_list.into_boxed_slice(), None)
        };
        let has_routes: bool = !exact_small.is_empty()
            || !exact_routes.is_empty()
            || !final_prefix_routes.is_empty()
            || !root_prefix_vec.is_empty();
        let exempt_prefixes: Box<[String]> = config
            .get_exempt_prefixes()
            .iter()
            .filter(|p: &&String| !p.trim().is_empty())
            .map(|p: &String| normalize_prefix(p))
            .collect::<Vec<String>>()
            .into_boxed_slice();
        let exempt_refs: Vec<&str> = exempt_prefixes.iter().map(String::as_str).collect();
        let (exempt_first_mask, exempt_min_len, has_root_exempt): ([u64; 4], usize, bool) =
            build_path_mix_mask(&exempt_refs);
        let key_header_lower: String = config.get_key_header().trim().to_ascii_lowercase();
        let tier_header_lower: String = config.get_tier_header().trim().to_ascii_lowercase();
        let stale_after_ms: u64 = max_window_ms.saturating_mul(2);
        Ok(Self {
            epoch: Instant::now(),
            plans: plans_vec.into_boxed_slice(),
            plan_index,
            default_plan_idx,
            exact_routes,
            exact_small,
            exact_first_mask,
            exact_len_mask,
            exact_min_len,
            exact_max_len,
            has_root_exact,
            prefix_routes: final_prefix_routes,
            prefix_csr_offsets,
            root_prefix_routes: root_prefix_vec.into_boxed_slice(),
            prefix_first_mask,
            prefix_min_len,
            has_root_prefix,
            has_routes,
            exempt_prefixes,
            exempt_first_mask,
            exempt_min_len,
            has_root_exempt,
            mode: config.get_mode(),
            key_header_lower,
            tier_header_lower,
            default_cost: config.get_default_cost(),
            include_headers: config.get_include_headers(),
            response_bytes_per_unit: config.get_response_bytes_per_unit(),
            store: ShardedQuotaStore::new(config.get_max_keys(), stale_after_ms),
            metrics: QuotaMetrics::new(),
        })
    }

    /// Returns monotonic elapsed milliseconds since plugin compilation without `u128` division.
    ///
    /// # Returns
    ///
    /// - `u64` - Milliseconds since startup epoch.
    #[inline(always)]
    pub(crate) fn now_ms(&self) -> u64 {
        let Self { epoch, .. } = self;
        let elapsed: Duration = epoch.elapsed();
        elapsed
            .as_secs()
            .wrapping_mul(QUOTA_MS_PER_SEC)
            .wrapping_add(u64::from(elapsed.subsec_millis()))
    }

    /// Resolves the weighted route cost for `path` and `method_bit`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    /// - `u16` - Method bit from [`method_to_bit`].
    ///
    /// # Returns
    ///
    /// - `u64` - Weighted cost units (`>= 1`).
    #[inline]
    fn route_cost(&self, path: &str, method_bit: u16) -> u64 {
        let Self {
            exact_routes,
            exact_small,
            exact_first_mask,
            exact_len_mask,
            exact_min_len,
            exact_max_len,
            has_root_exact,
            prefix_routes,
            prefix_csr_offsets,
            root_prefix_routes,
            prefix_first_mask,
            prefix_min_len,
            has_root_prefix,
            default_cost,
            ..
        } = self;
        let pb: &[u8] = path.as_bytes();
        let plen: usize = pb.len();
        if (!exact_small.is_empty() || !exact_routes.is_empty())
            && plen <= *exact_max_len
            && (*exact_len_mask & quota_len_bit(plen)) != 0
            && path_mix_may_match(path, exact_first_mask, *exact_min_len, *has_root_exact)
        {
            if !exact_small.is_empty() {
                let last: u8 = pb[plen - 1];
                for entry in exact_small.iter() {
                    let eb: &[u8] = entry.path.as_bytes();
                    if eb.len() == plen && eb[plen - 1] == last && eb == pb {
                        for rule in entry.rules.iter() {
                            if rule.method_mask == QUOTA_METHOD_ANY
                                || (rule.method_mask & method_bit) != 0
                            {
                                return rule.cost;
                            }
                        }
                        break;
                    }
                }
            } else if let Some(bucket) = exact_routes.get(path) {
                for rule in bucket.iter() {
                    if rule.method_mask == QUOTA_METHOD_ANY || (rule.method_mask & method_bit) != 0
                    {
                        return rule.cost;
                    }
                }
            }
        }
        if (!prefix_routes.is_empty() || !root_prefix_routes.is_empty())
            && path_mix_may_match(path, prefix_first_mask, *prefix_min_len, *has_root_prefix)
        {
            if let Some(offsets) = prefix_csr_offsets {
                let pb: &[u8] = path.as_bytes();
                if pb.len() >= 2 {
                    let b: usize = usize::from(pb[1]);
                    let start: usize = usize::from(offsets[b]);
                    let end: usize = usize::from(offsets[b + 1]);
                    for rule in &prefix_routes[start..end] {
                        if (rule.method_mask == QUOTA_METHOD_ANY
                            || (rule.method_mask & method_bit) != 0)
                            && path_matches_prefix(path, &rule.prefix)
                        {
                            return rule.cost;
                        }
                    }
                }
                for rule in root_prefix_routes.iter() {
                    if (rule.method_mask == QUOTA_METHOD_ANY
                        || (rule.method_mask & method_bit) != 0)
                        && path_matches_prefix(path, &rule.prefix)
                    {
                        return rule.cost;
                    }
                }
            } else if let Some(rule) = prefix_routes.iter().find(|rule: &&CompiledRouteCost| {
                (rule.method_mask == QUOTA_METHOD_ANY || (rule.method_mask & method_bit) != 0)
                    && path_matches_prefix(path, &rule.prefix)
            }) {
                return rule.cost;
            }
        }
        *default_cost
    }

    /// Resolves `(partition_key, plan_idx)` from [`QuotaSubject`] or configured request headers.
    ///
    /// # Arguments
    ///
    /// - `&'a Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `(&'a str, usize)` - Borrowed partition key and dense compiled plan index.
    #[inline]
    fn resolve_key_and_plan<'a>(&self, ctx: &'a Context) -> (&'a str, usize) {
        let Self {
            plans,
            plan_index,
            default_plan_idx,
            key_header_lower,
            tier_header_lower,
            ..
        } = self;
        let subject_opt: Option<&QuotaSubject> =
            find_attr_ref(ctx.get_attributes(), ATTR_QUOTA_SUBJECT_MAP_KEY)
                .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<QuotaSubject>());
        let subj_key: Option<&str> = subject_opt
            .map(|subject: &QuotaSubject| subject.get_key().trim())
            .filter(|k: &&str| !k.is_empty());
        let subj_tier: Option<&str> = subject_opt
            .and_then(|subject: &QuotaSubject| subject.tier.as_deref())
            .map(str::trim)
            .filter(|t: &&str| !t.is_empty());
        let (hdr_key, hdr_tier): (Option<&str>, Option<&str>) =
            if subj_key.is_some() && subj_tier.is_some() {
                (None, None)
            } else {
                request_key_tier_headers(ctx.get_request(), key_header_lower, tier_header_lower)
            };
        let key: &str = subj_key.or(hdr_key).unwrap_or(QUOTA_ANONYMOUS_KEY);
        let tier_raw: Option<&str> = subj_tier.or(hdr_tier);
        let plan_idx: usize = match tier_raw {
            Some(tier) => {
                if plans.len() <= SMALL_MAP_SCAN_LIMIT {
                    plans
                        .iter()
                        .position(|p: &CompiledPlan| p.name.eq_ignore_ascii_case(tier))
                        .unwrap_or(*default_plan_idx)
                } else {
                    lookup_plan_index_ci(plan_index, tier, *default_plan_idx)
                }
            }
            None => *default_plan_idx,
        };
        (key, plan_idx)
    }

    /// Evaluates quota accounting at `now_ms`, updates headers and keep-alive attributes in place, and returns a stack summary.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    /// - `u64` - Monotonic timestamp in milliseconds.
    ///
    /// # Returns
    ///
    /// - `QuotaEvalSummary` - Stack evaluation summary fields.
    #[inline]
    pub(crate) fn evaluate_core_at_ms(&self, ctx: &mut Context, now_ms: u64) -> QuotaEvalSummary {
        let Self {
            plans,
            default_plan_idx,
            has_routes,
            default_cost,
            exempt_prefixes,
            exempt_first_mask,
            exempt_min_len,
            has_root_exempt,
            include_headers,
            response_bytes_per_unit,
            store,
            metrics,
            ..
        } = self;
        let is_exempt: bool = !exempt_prefixes.is_empty() && {
            let path: &str = ctx.get_request().get_path();
            path_mix_may_match(path, exempt_first_mask, *exempt_min_len, *has_root_exempt)
                && exempt_prefixes
                    .iter()
                    .any(|prefix: &String| path_matches_prefix(path, prefix))
        };
        if is_exempt {
            let default_plan: &CompiledPlan = &plans[*default_plan_idx];
            let summary: QuotaEvalSummary = QuotaEvalSummary {
                outcome: QuotaOutcome::Bypassed,
                plan_idx: *default_plan_idx,
                cost: 0,
                limit: default_plan.budget,
                used: 0,
                remaining: default_plan.budget,
                reset_after_secs: 0,
                retry_after_secs: 0,
            };
            metrics.record(QuotaOutcome::Bypassed);
            store_quota_state_in_place(ctx, summary, default_plan.name.as_str(), None);
            return summary;
        }
        let mut key_stack: [MaybeUninit<u8>; METER_KEY_STACK_CAP] =
            [MaybeUninit::uninit(); METER_KEY_STACK_CAP];
        let mut key_stack_len: usize = 0;
        let mut key_heap: Option<String> = None;
        let need_meter: bool = *response_bytes_per_unit > 0;
        let (plan_idx, cost, outcome, used, remaining, reset_after_secs, retry_after_secs): (
            usize,
            u64,
            QuotaOutcome,
            u64,
            u64,
            u64,
            u64,
        ) = {
            let (key, plan_idx): (&str, usize) = self.resolve_key_and_plan(ctx);
            let req: &Request = ctx.get_request();
            let cost: u64 = if *has_routes {
                self.route_cost(req.get_path(), method_to_bit(req.get_method()))
            } else {
                *default_cost
            };
            let plan: &CompiledPlan = &plans[plan_idx];
            let (outcome, used, remaining, reset_after_secs, retry_after_secs): (
                QuotaOutcome,
                u64,
                u64,
                u64,
                u64,
            ) = store.evaluate_and_charge(key, plan, cost, now_ms);
            if need_meter {
                let kb: &[u8] = key.as_bytes();
                if kb.len() <= METER_KEY_STACK_CAP {
                    // SAFETY: `kb.len() <= METER_KEY_STACK_CAP` and `key_stack` is non-overlapping.
                    unsafe {
                        copy_nonoverlapping(
                            kb.as_ptr(),
                            key_stack.as_mut_ptr().cast::<u8>(),
                            kb.len(),
                        );
                    }
                    key_stack_len = kb.len();
                } else {
                    key_heap = Some(key.to_owned());
                }
            }
            (
                plan_idx,
                cost,
                outcome,
                used,
                remaining,
                reset_after_secs,
                retry_after_secs,
            )
        };
        let plan: &CompiledPlan = &plans[plan_idx];
        metrics.record(outcome);
        if *include_headers {
            let mut rem_buf: [MaybeUninit<u8>; 20] = [MaybeUninit::uninit(); 20];
            let mut reset_buf: [MaybeUninit<u8>; 20] = [MaybeUninit::uninit(); 20];
            let rem_str: &str = format_u64_uninit(remaining, &mut rem_buf);
            let reset_str: &str = format_u64_uninit(reset_after_secs, &mut reset_buf);
            let warning: Option<&str> = match outcome {
                QuotaOutcome::Warned => Some(QUOTA_WARNING_SOFT),
                QuotaOutcome::OverageAllowed => Some(QUOTA_WARNING_OVERAGE),
                _ => None,
            };
            upsert_quota_headers_single_pass(
                ctx.get_mut_response(),
                plan.limit_str.as_str(),
                rem_str,
                reset_str,
                warning,
            );
        }
        let meter_info: Option<(&str, usize)> = if need_meter {
            let mkey: &str = match key_heap.as_deref() {
                Some(h) => h,
                // SAFETY: `key_stack[..key_stack_len]` was copied from valid UTF-8 `key`.
                None => unsafe {
                    from_utf8_unchecked(from_raw_parts(
                        key_stack.as_ptr().cast::<u8>(),
                        key_stack_len,
                    ))
                },
            };
            Some((mkey, plan_idx))
        } else {
            None
        };
        let summary: QuotaEvalSummary = QuotaEvalSummary {
            outcome,
            plan_idx,
            cost,
            limit: plan.budget,
            used,
            remaining,
            reset_after_secs,
            retry_after_secs,
        };
        store_quota_state_in_place(ctx, summary, plan.name.as_str(), meter_info);
        summary
    }

    /// Evaluates quota accounting at `now_ms`, attaches headers/attributes, and updates 32-stripe telemetry.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    /// - `u64` - Monotonic timestamp in milliseconds.
    ///
    /// # Returns
    ///
    /// - `QuotaDecision` - Evaluated quota decision.
    #[inline]
    pub(crate) fn evaluate_at_ms(&self, ctx: &mut Context, now_ms: u64) -> QuotaDecision {
        let Self { plans, .. } = self;
        let summary: QuotaEvalSummary = self.evaluate_core_at_ms(ctx, now_ms);
        QuotaDecision {
            outcome: summary.outcome,
            plan: plans[summary.plan_idx].name.clone(),
            cost: summary.cost,
            limit: summary.limit,
            used: summary.used,
            remaining: summary.remaining,
            reset_after_secs: summary.reset_after_secs,
            retry_after_secs: summary.retry_after_secs,
        }
    }

    /// Charges optional post-response payload byte cost units into the caller's quota slot.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Completed request/response context.
    ///
    /// # Returns
    ///
    /// - `u64` - Extra quota units charged (`0` when disabled or empty body).
    #[inline]
    pub(crate) fn meter_response_bytes(&self, ctx: &Context) -> u64 {
        let Self {
            plans,
            response_bytes_per_unit,
            store,
            ..
        } = self;
        if *response_bytes_per_unit == 0 {
            return 0;
        }
        let body_len: usize = ctx.get_response().get_body().len();
        if body_len == 0 {
            return 0;
        }
        let Some((key, plan_idx)) = find_meter_attrs_single_pass(ctx.get_attributes()) else {
            return 0;
        };
        let plan: &CompiledPlan = &plans[plan_idx];
        let extra_units: u64 = body_len.div_ceil(*response_bytes_per_unit) as u64;
        let now_ms: u64 = self.now_ms();
        store.charge_unconditional(key, plan, extra_units, now_ms);
        extra_units
    }

    /// Emits a `429 Too Many Requests` + `Retry-After` response using a prebuilt H1.1 stack buffer or H2/H3/HEAD fallback.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request/response context.
    /// - `u64` - `Retry-After` seconds.
    pub(crate) async fn send_rejection(
        &self,
        stream: &mut Stream,
        ctx: &mut Context,
        retry_after_secs: u64,
    ) {
        let is_h11_non_head: bool = ctx.get_request().get_version().is_http1_1()
            && !ctx.get_request().get_method().is_head();
        if is_h11_non_head {
            let mut wire_buf: [MaybeUninit<u8>; 256] = [MaybeUninit::uninit(); 256];
            let wire: &[u8] = build_429_wire_uninit(retry_after_secs, &mut wire_buf);
            let _: Result<(), ResponseError> = stream.try_send(wire).await;
            let _: Result<(), ResponseError> = stream.try_flush().await;
            return;
        }
        let mut retry_buf: [MaybeUninit<u8>; 20] = [MaybeUninit::uninit(); 20];
        let retry_str: &str = format_u64_uninit(retry_after_secs, &mut retry_buf);
        ctx.get_mut_response()
            .set_status_code(HttpStatus::TooManyRequests.code())
            .set_header(CONTENT_TYPE, QUOTA_JSON_CONTENT_TYPE)
            .set_header(HEADER_RETRY_AFTER, retry_str)
            .set_body(QUOTA_429_BODY);
        let data: Vec<u8> = ctx.build_response();
        let _: Result<(), ResponseError> = stream.try_send(data).await;
        let _: Result<(), ResponseError> = stream.try_flush().await;
    }
}

/// Inherent public API of [`QuotaPlugin`].
impl QuotaPlugin {
    /// Compiles a [`QuotaConfig`] into a sharded lock-free sliding-quota engine.
    ///
    /// # Arguments
    ///
    /// - `QuotaConfig` - Source configuration.
    ///
    /// # Returns
    ///
    /// - `Result<Self, QuotaError>` - Compiled plugin or validation error.
    pub fn compile(config: QuotaConfig) -> Result<Self, QuotaError> {
        let compiled: CompiledQuota = CompiledQuota::compile(config)?;
        Ok(Self {
            inner: Arc::new(compiled),
        })
    }

    /// Initializes the global [`QuotaPlugin`] singleton once.
    ///
    /// # Arguments
    ///
    /// - `QuotaConfig` - Source configuration.
    ///
    /// # Returns
    ///
    /// - `Result<&'static Self, QuotaError>` - Global plugin handle or compile error.
    pub fn init(config: QuotaConfig) -> Result<&'static Self, QuotaError> {
        let compiled: Self = Self::compile(config)?;
        Ok(QUOTA_PLUGIN.get_or_init(|| compiled))
    }

    /// Returns the initialized global [`QuotaPlugin`], if configured.
    ///
    /// # Returns
    ///
    /// - `Option<&'static Self>` - Global plugin handle, or `None`.
    #[inline(always)]
    pub fn get() -> Option<&'static Self> {
        QUOTA_PLUGIN.get()
    }

    /// Attaches a [`QuotaSubject`] to `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    /// - `QuotaSubject` - Caller key and optional tier override.
    pub fn attach_subject(ctx: &mut Context, subject: QuotaSubject) {
        ctx.set_attribute(ATTR_QUOTA_SUBJECT, subject);
    }

    /// Reads the [`QuotaDecision`] recorded on `ctx`, if evaluated.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<QuotaDecision>` - Recorded quota decision.
    pub fn decision(ctx: &Context) -> Option<QuotaDecision> {
        find_attr_ref(ctx.get_attributes(), ATTR_QUOTA_DECISION_MAP_KEY)
            .and_then(|slot: &ArcAnySendSync| slot.downcast_ref::<QuotaDecision>().cloned())
    }

    /// Evaluates quota for `ctx` using the current monotonic clock.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `QuotaDecision` - Evaluation result.
    #[inline]
    pub fn evaluate(&self, ctx: &mut Context) -> QuotaDecision {
        let Self { inner } = self;
        let now_ms: u64 = inner.now_ms();
        inner.evaluate_at_ms(ctx, now_ms)
    }

    /// Evaluates quota for `ctx` at an explicit monotonic millisecond timestamp `now_ms`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    /// - `u64` - Explicit monotonic millisecond timestamp.
    ///
    /// # Returns
    ///
    /// - `QuotaDecision` - Evaluation result.
    #[inline]
    pub fn evaluate_at_ms(&self, ctx: &mut Context, now_ms: u64) -> QuotaDecision {
        let Self { inner } = self;
        inner.evaluate_at_ms(ctx, now_ms)
    }

    /// Meters response payload bytes against the caller's active quota slot.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `u64` - Extra quota units charged (`0` when disabled or empty body).
    #[inline]
    pub fn meter_response_bytes(&self, ctx: &Context) -> u64 {
        let Self { inner } = self;
        inner.meter_response_bytes(ctx)
    }

    /// Captures a point-in-time snapshot of all 32 telemetry stripes.
    ///
    /// # Returns
    ///
    /// - `QuotaMetricsSnapshot` - Aggregated counts across all stripes.
    #[inline]
    pub fn stats(&self) -> QuotaMetricsSnapshot {
        let Self { inner } = self;
        inner.metrics.snapshot()
    }

    /// Returns the number of distinct partition keys currently tracked across all 64 shards.
    ///
    /// # Returns
    ///
    /// - `usize` - Live tracked key count.
    #[inline]
    pub fn tracked_keys(&self) -> usize {
        let Self { inner } = self;
        inner.store.key_count.value.load(Ordering::Relaxed)
    }

    /// Synchronously enforces quota on `ctx`, stashing `Retry-After` only when blocking.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when permitted (or in `Monitor` mode); `false` when blocking.
    #[inline(always)]
    pub(crate) fn try_enforce_sync(&self, ctx: &mut Context) -> bool {
        let Self { inner } = self;
        let summary: QuotaEvalSummary = inner.evaluate_core_at_ms(ctx, inner.now_ms());
        if summary.outcome != QuotaOutcome::Rejected || inner.mode == QuotaMode::Monitor {
            return true;
        }
        store_quota_reject(ctx, summary.retry_after_secs);
        false
    }

    /// Emits a `429 Too Many Requests` rejection response onto `stream`.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request/response context.
    /// - `u64` - `Retry-After` seconds.
    pub(crate) async fn send_rejection(
        &self,
        stream: &mut Stream,
        ctx: &mut Context,
        retry_after_secs: u64,
    ) {
        let Self { inner } = self;
        inner.send_rejection(stream, ctx, retry_after_secs).await;
    }
}

/// Implements [`ServerHook`] for [`QuotaRequestHook`].
impl ServerHook for QuotaRequestHook {
    /// Constructs a per-request [`QuotaRequestHook`].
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

    /// Synchronously evaluates multi-tier sliding quotas with zero future allocation on permitted traffic.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when permitted; `None` when rejecting in `Block` mode.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(plugin) = QuotaPlugin::get() else {
            return Some(Status::Continue);
        };
        if plugin.try_enforce_sync(ctx) {
            Some(Status::Continue)
        } else {
            None
        }
    }

    /// Emits a prebuilt `429 Too Many Requests` + `Retry-After` response when quota is exhausted.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Continue` when permitted, `Status::Reject` when quota is exhausted.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(plugin) = QuotaPlugin::get() else {
            return Status::Continue;
        };
        if let Some(retry_after) = take_quota_reject(ctx) {
            plugin.send_rejection(stream, ctx, retry_after).await;
            return Status::Reject;
        }
        if plugin.try_enforce_sync(ctx) {
            return Status::Continue;
        }
        let retry_after: u64 = take_quota_reject(ctx).unwrap_or(1);
        plugin.send_rejection(stream, ctx, retry_after).await;
        Status::Reject
    }
}

/// Implements [`ServerHook`] for [`QuotaResponseHook`].
impl ServerHook for QuotaResponseHook {
    /// Constructs a per-response [`QuotaResponseHook`].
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

    /// Synchronously meters response payload bytes without allocating a future.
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
        if let Some(plugin) = QuotaPlugin::get() {
            let _: u64 = plugin.meter_response_bytes(ctx);
        }
        Some(Status::Continue)
    }

    /// Fallback async hook handler for response payload-byte metering.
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
    async fn handle(self, _: &mut Stream, ctx: &mut Context) -> Status {
        if let Some(plugin) = QuotaPlugin::get() {
            let _: u64 = plugin.meter_response_bytes(ctx);
        }
        Status::Continue
    }
}
