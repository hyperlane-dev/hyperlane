use super::*;

/// Inherent constructors and builders for [`PrefixConcurrencyLimit`].
impl PrefixConcurrencyLimit {
    /// Creates a per-route-prefix concurrency limit rule.
    ///
    /// # Arguments
    ///
    /// - `S` - Route path prefix (for example `"/api/export"`).
    /// - `usize` - Maximum concurrent in-flight requests under `prefix`.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed prefix concurrency rule.
    pub fn new<S>(prefix: S, max_in_flight: usize) -> Self
    where
        S: Into<String>,
    {
        Self {
            prefix: prefix.into(),
            max_in_flight: max_in_flight.max(1),
            wait_timeout_ms: 0,
        }
    }

    /// Sets the optional bounded wait timeout in milliseconds for this prefix.
    ///
    /// # Arguments
    ///
    /// - `u64` - Wait timeout in milliseconds (`0` sheds immediately).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated prefix rule.
    pub fn with_wait_timeout_ms(mut self, wait_timeout_ms: u64) -> Self {
        self.set_wait_timeout_ms(wait_timeout_ms);
        self
    }
}

/// Default construction for [`AdaptiveShedConfig`].
impl Default for AdaptiveShedConfig {
    /// Constructs default AIMD adaptive load-shedding settings (100 ms target, min limit 4, 80% backoff).
    ///
    /// # Returns
    ///
    /// - `Self` - Default adaptive shedding configuration.
    fn default() -> Self {
        Self {
            target_latency_ms: DEFAULT_ADAPTIVE_TARGET_LATENCY_MS,
            min_limit: 4,
            additive_increase: 1,
            decrease_percent: 80,
        }
    }
}

/// Inherent fluent builders for [`AdaptiveShedConfig`].
impl AdaptiveShedConfig {
    /// Creates an [`AdaptiveShedConfig`] targeting `target_latency_ms` with a floor of `min_limit`.
    ///
    /// # Arguments
    ///
    /// - `u64` - Target request latency in milliseconds.
    /// - `usize` - Minimum effective concurrency floor.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed adaptive configuration.
    pub fn new(target_latency_ms: u64, min_limit: usize) -> Self {
        Self {
            target_latency_ms: target_latency_ms.max(1),
            min_limit: min_limit.max(1),
            additive_increase: 1,
            decrease_percent: 80,
        }
    }

    /// Sets the additive increase step applied on fast completions.
    ///
    /// # Arguments
    ///
    /// - `usize` - Additive increment (`>= 1`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_additive_increase(mut self, step: usize) -> Self {
        self.set_additive_increase(step.max(1));
        self
    }

    /// Sets the multiplicative backoff percentage (`1..=99`) applied when latency exceeds target.
    ///
    /// # Arguments
    ///
    /// - `usize` - Retained limit percentage (`1..=99`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_decrease_percent(mut self, percent: usize) -> Self {
        self.set_decrease_percent(percent.clamp(1, 99));
        self
    }
}

/// Default construction for [`ConcurrencyConfig`].
impl Default for ConcurrencyConfig {
    /// Constructs a default [`ConcurrencyConfig`] (1 024 max in-flight, immediate shedding, `503` + `Retry-After: 1`).
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self {
            max_in_flight: DEFAULT_MAX_IN_FLIGHT,
            wait_timeout_ms: 0,
            adaptive: None,
            prefix_limits: Vec::new(),
            exempt_paths: Vec::new(),
            retry_after_secs: DEFAULT_RETRY_AFTER_SECS,
            reject_content_type: DEFAULT_SHED_CONTENT_TYPE.to_owned(),
            reject_body: DEFAULT_SHED_BODY.to_vec(),
        }
    }
}

/// Fluent configuration builders for [`ConcurrencyConfig`].
impl ConcurrencyConfig {
    /// Creates a [`ConcurrencyConfig`] capped at `max_in_flight` concurrent requests.
    ///
    /// # Arguments
    ///
    /// - `usize` - Global in-flight limit (`>= 1`).
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed configuration.
    pub fn new(max_in_flight: usize) -> Self {
        Self::default().with_max_in_flight(max_in_flight)
    }

    /// Sets the global maximum concurrent in-flight requests.
    ///
    /// # Arguments
    ///
    /// - `usize` - Global in-flight limit (`>= 1`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_in_flight(mut self, max_in_flight: usize) -> Self {
        self.set_max_in_flight(max_in_flight.max(1));
        self
    }

    /// Sets the global bounded wait timeout in milliseconds (`0` disables queuing).
    ///
    /// # Arguments
    ///
    /// - `u64` - Wait timeout in milliseconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_wait_timeout_ms(mut self, wait_timeout_ms: u64) -> Self {
        self.set_wait_timeout_ms(wait_timeout_ms);
        self
    }

    /// Enables AIMD latency-driven adaptive load shedding.
    ///
    /// # Arguments
    ///
    /// - `AdaptiveShedConfig` - Adaptive shedding parameters.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_adaptive(mut self, adaptive: AdaptiveShedConfig) -> Self {
        self.set_adaptive(Some(adaptive));
        self
    }

    /// Adds a per-route-prefix concurrency limit rule.
    ///
    /// # Arguments
    ///
    /// - `PrefixConcurrencyLimit` - Route-prefix limit rule.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_prefix_limit(mut self, rule: PrefixConcurrencyLimit) -> Self {
        self.get_mut_prefix_limits().push(rule);
        self
    }

    /// Sets exact request paths bypassed by concurrency limiting.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator of exact exempt paths.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_exempt_paths<I, S>(mut self, paths: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.set_exempt_paths(paths.into_iter().map(Into::into).collect());
        self
    }

    /// Sets the `Retry-After` header value in seconds for shed `503` responses.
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

    /// Customizes the `Content-Type` and body emitted on `503 Service Unavailable` responses.
    ///
    /// # Arguments
    ///
    /// - `C` - `Content-Type` header value.
    /// - `B` - Response body bytes.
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

/// Borrows the underlying [`ConcurrencyLimiterInner`] from a [`LimiterRef`].
impl LimiterRef {
    /// Borrows the referenced limiter state, or `None` when this slot is inactive in the pool.
    ///
    /// # Returns
    ///
    /// - `Option<&ConcurrencyLimiterInner>` - Borrowed limiter state.
    #[inline(always)]
    pub(crate) fn as_inner(&self) -> Option<&ConcurrencyLimiterInner> {
        match self {
            Self::Empty => None,
            Self::Static(inner) => Some(inner),
            Self::Shared(arc) => Some(arc),
        }
    }
}

/// Striped metric recording helpers for [`ConcurrencyLimiterInner`].
impl ConcurrencyLimiterInner {
    /// Records one admitted request on this thread's cache-line-aligned metric stripe.
    #[inline(always)]
    pub(crate) fn record_admitted(&self) {
        let Self {
            counter_stripes, ..
        } = self;
        counter_stripes[current_thread_stripe()]
            .admitted
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Records one shed request on this thread's cache-line-aligned metric stripe.
    #[inline(always)]
    pub(crate) fn record_shed(&self) {
        let Self {
            counter_stripes, ..
        } = self;
        counter_stripes[current_thread_stripe()]
            .shed
            .fetch_add(1, Ordering::Relaxed);
    }
}

/// Releases the underlying concurrency slots atomically at most once.
impl ConcurrencyPermitInner {
    /// Decrements in-flight counters, updates adaptive EWMA, and drops queued semaphore permits.
    #[inline]
    pub(crate) fn release_inner(&self) {
        let Self {
            limiter,
            prefix_slot,
            acquired_at_us_plus_one,
            sem_permits,
            ..
        } = self;
        let Some(limiter_inner) = limiter.as_inner() else {
            return;
        };
        let slot: u32 = *prefix_slot;
        if slot != NO_PREFIX_SLOT
            && let Some(rule) = limiter_inner.prefixes.get(slot as usize)
        {
            rule.in_flight.fetch_sub(1, Ordering::Relaxed);
        }
        limiter_inner
            .global_in_flight
            .value
            .fetch_sub(1, Ordering::Relaxed);
        let started_plus_one: u64 = *acquired_at_us_plus_one;
        if started_plus_one != 0 {
            let now_us: u64 = elapsed_micros_u64(limiter_inner.epoch);
            let elapsed_us: u64 = now_us.saturating_sub(started_plus_one - 1);
            record_adaptive_sample(limiter_inner, limiter_inner.adaptive_cfg, elapsed_us);
        }
        if let Some(mutex) = sem_permits
            && let Ok(mut guard) = mutex.lock()
            && let Some(HeldSemaphorePermits { global, prefix }) = guard.take()
        {
            drop(prefix);
            drop(global);
        }
    }

    /// Atomically marks this permit released and releases underlying slots at most once.
    #[inline]
    pub(crate) fn release_once(&self) {
        let Self { released, .. } = self;
        if released.swap(true, Ordering::Relaxed) {
            return;
        }
        self.release_inner();
    }

    /// Releases an exclusively owned permit without an atomic swap on `released`.
    #[inline(always)]
    pub(crate) fn release_unique(&mut self) {
        let Self { released, .. } = self;
        if !*released.get_mut() {
            *released.get_mut() = true;
            self.release_inner();
        }
    }
}

/// Guarantees automatic permit release when dropped on early reject, panic, or connection drop.
impl Drop for ConcurrencyPermitInner {
    /// Releases the permit if it has not already been explicitly released.
    #[inline]
    fn drop(&mut self) {
        self.release_unique();
    }
}

/// Releases the permit on final handle drop and recycles unique `Arc<ConcurrencyPermitInner>` into TLS.
impl Drop for ConcurrencyPermit {
    /// Releases any unreleased permit and returns the unique inner allocation to the thread-local pool.
    #[inline]
    fn drop(&mut self) {
        let Self { inner } = self;
        let Some(mut arc) = inner.take() else {
            return;
        };
        if let Some(inner_mut) = Arc::get_mut(&mut arc) {
            inner_mut.release_unique();
            inner_mut.limiter = LimiterRef::Empty;
            inner_mut.sem_permits = None;
            inner_mut.acquired_at_us_plus_one = 0;
            inner_mut.prefix_slot = NO_PREFIX_SLOT;
            recycle_permit_inner(arc);
        }
    }
}

/// Inherent release and inspection helpers for [`ConcurrencyPermit`].
impl ConcurrencyPermit {
    /// Explicitly releases the concurrency permit immediately (idempotent).
    #[inline(always)]
    pub fn release(&self) {
        let Self { inner } = self;
        if let Some(arc) = inner {
            arc.release_once();
        }
    }

    /// Reports whether this permit has already been released.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when already released.
    #[inline(always)]
    pub fn is_released(&self) -> bool {
        let Self { inner } = self;
        inner
            .as_ref()
            .is_none_or(|arc: &Arc<ConcurrencyPermitInner>| arc.released.load(Ordering::Acquire))
    }

    /// Retrieves the active [`ConcurrencyPermit`] stored in `ctx`, if present.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane context.
    ///
    /// # Returns
    ///
    /// - `Option<Self>` - Permit handle when present.
    pub fn from_context(ctx: &Context) -> Option<Self> {
        find_attr_ref(ctx.get_attributes(), ATTR_CONCURRENCY_PERMIT_MAP_KEY)
            .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<Self>())
            .cloned()
    }
}

/// Inherent construction, acquisition, and metrics methods for [`ConcurrencyLimiter`].
impl ConcurrencyLimiter {
    /// Compiles `config` into a lock-free [`ConcurrencyLimiter`] with a prebuilt `503` response.
    ///
    /// # Arguments
    ///
    /// - `ConcurrencyConfig` - Concurrency and adaptive load-shedding configuration.
    ///
    /// # Returns
    ///
    /// - `Self` - Ready concurrency limiter.
    pub fn new(config: ConcurrencyConfig) -> Self {
        let max_in_flight: usize = config.get_max_in_flight().max(1);
        let (is_adaptive, adaptive_cfg): (bool, AdaptiveShedConfig) =
            match config.try_get_adaptive() {
                Some(cfg) => (true, cfg),
                None => (false, AdaptiveShedConfig::default()),
            };
        let global_semaphore: Option<Arc<Semaphore>> = if config.get_wait_timeout_ms() > 0 {
            Some(Arc::new(Semaphore::new(max_in_flight)))
        } else {
            None
        };
        let mut prefixes_vec: Vec<CompiledPrefixLimit> = config
            .get_prefix_limits()
            .iter()
            .filter(|r: &&PrefixConcurrencyLimit| !r.get_prefix().trim().is_empty())
            .map(|r: &PrefixConcurrencyLimit| {
                let limit: usize = r.get_max_in_flight().max(1);
                let sem: Option<Arc<Semaphore>> = if r.get_wait_timeout_ms() > 0 {
                    Some(Arc::new(Semaphore::new(limit)))
                } else {
                    None
                };
                CompiledPrefixLimit {
                    prefix: normalize_prefix(r.get_prefix()),
                    max_in_flight: limit,
                    wait_timeout_ms: r.get_wait_timeout_ms(),
                    in_flight: AtomicUsize::new(0),
                    semaphore: sem,
                }
            })
            .collect();
        prefixes_vec.sort_by_key(|rule: &CompiledPrefixLimit| Reverse(rule.prefix.len()));
        let has_wait_queue: bool = global_semaphore.is_some()
            || prefixes_vec
                .iter()
                .any(|rule: &CompiledPrefixLimit| rule.semaphore.is_some());
        let prefixes: Box<[CompiledPrefixLimit]> = prefixes_vec.into_boxed_slice();
        let mut prefix_first_mask: [u64; 4] = [0u64; 4];
        let mut has_root_prefix: bool = false;
        let mut min_prefix_len: usize = usize::MAX;
        for rule in prefixes.iter() {
            let pb: &[u8] = rule.prefix.as_bytes();
            if pb.len() == 1 {
                has_root_prefix = true;
            } else if pb.len() < min_prefix_len {
                min_prefix_len = pb.len();
            }
        }
        for rule in prefixes.iter() {
            let pb: &[u8] = rule.prefix.as_bytes();
            if pb.len() > 1 {
                mask256_set(&mut prefix_first_mask, path_mix_byte(pb, min_prefix_len));
            }
        }
        let non_empty_exempt: Vec<String> = config
            .get_exempt_paths()
            .iter()
            .filter(|p: &&String| !p.is_empty())
            .cloned()
            .collect();
        let mut exempt_first_mask: [u64; 4] = [0u64; 4];
        let mut exempt_len_mask: u64 = 0;
        let mut min_exempt_len: usize = usize::MAX;
        let mut max_exempt_len: usize = 0;
        let mut has_root_exempt: bool = false;
        for path in &non_empty_exempt {
            let pb: &[u8] = path.as_bytes();
            exempt_len_mask |= 1u64 << pb.len().min(63);
            if pb.len() > max_exempt_len {
                max_exempt_len = pb.len();
            }
            if path == "/" {
                has_root_exempt = true;
            } else if pb.len() < min_exempt_len {
                min_exempt_len = pb.len();
            }
        }
        for path in &non_empty_exempt {
            let pb: &[u8] = path.as_bytes();
            if pb.len() >= 2 {
                mask256_set(&mut exempt_first_mask, path_mix_byte(pb, min_exempt_len));
            }
        }
        let needs_path: bool = !non_empty_exempt.is_empty() || !prefixes.is_empty();
        let (exempt_small, exempt_set): (Box<[String]>, Option<HashSetXxHash3_64<String>>) =
            if non_empty_exempt.len() > EXEMPT_SET_THRESHOLD {
                let mut set: HashSetXxHash3_64<String> =
                    HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
                for path in non_empty_exempt {
                    set.insert(path);
                }
                (Box::new([]), Some(set))
            } else {
                (non_empty_exempt.into_boxed_slice(), None)
            };
        let mut reject_resp: Response = Response::default();
        reject_resp
            .set_status_code(HttpStatus::ServiceUnavailable.code())
            .set_header(RETRY_AFTER, config.get_retry_after_secs().to_string())
            .set_header(CONTENT_TYPE, config.get_reject_content_type())
            .set_body(config.get_reject_body().clone());
        let prebuilt_reject_wire: Vec<u8> = reject_resp.build();
        let counter_stripes: Box<[CounterStripe; COUNTER_STRIPE_COUNT]> =
            Box::new(from_fn(|_: usize| CounterStripe {
                admitted: AtomicU64::new(0),
                shed: AtomicU64::new(0),
            }));
        Self {
            inner: Arc::new(ConcurrencyLimiterInner {
                config,
                max_in_flight,
                is_adaptive,
                adaptive_cfg,
                has_wait_queue,
                needs_path,
                epoch: Instant::now(),
                global_semaphore,
                prefixes,
                prefix_first_mask,
                has_root_prefix,
                min_prefix_len,
                exempt_small,
                exempt_set,
                exempt_first_mask,
                exempt_len_mask,
                min_exempt_len,
                max_exempt_len,
                has_root_exempt,
                prebuilt_reject_wire,
                global_in_flight: CachePaddedUsize {
                    value: AtomicUsize::new(0),
                },
                effective_limit: CachePaddedUsize {
                    value: AtomicUsize::new(max_in_flight),
                },
                ewma_latency_us: CachePaddedU64 {
                    value: AtomicU64::new(0),
                },
                counter_stripes,
            }),
        }
    }

    /// Returns the source [`ConcurrencyConfig`].
    ///
    /// # Returns
    ///
    /// - `&ConcurrencyConfig` - Active configuration.
    pub fn get_config(&self) -> &ConcurrencyConfig {
        let Self { inner } = self;
        &inner.config
    }

    /// Returns the prebuilt `503 Service Unavailable` + `Retry-After` HTTP wire buffer.
    ///
    /// # Returns
    ///
    /// - `&Vec<u8>` - Pre-serialized wire bytes.
    #[inline(always)]
    pub fn get_prebuilt_reject_wire(&self) -> &Vec<u8> {
        let Self { inner } = self;
        &inner.prebuilt_reject_wire
    }

    /// Reports whether any global or per-prefix bounded wait queue is configured.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when semaphore waiting may be needed.
    #[inline(always)]
    pub(crate) fn has_wait_queue(&self) -> bool {
        let Self { inner } = self;
        inner.has_wait_queue
    }

    /// Reports whether any exempt path or per-prefix limit requires reading the request path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when path inspection is required.
    #[inline(always)]
    pub(crate) fn needs_path(&self) -> bool {
        let Self { inner } = self;
        inner.needs_path
    }

    /// Reports whether `path` is exempted from concurrency enforcement.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when exempt.
    #[inline(always)]
    pub fn is_path_exempt(&self, path: &str) -> bool {
        let Self { inner } = self;
        let pb: &[u8] = path.as_bytes();
        let plen: usize = pb.len();
        if path == "/" {
            return inner.has_root_exempt;
        }
        if plen < inner.min_exempt_len
            || plen > inner.max_exempt_len
            || (inner.exempt_len_mask & (1u64 << plen.min(63))) == 0
        {
            return false;
        }
        if !mask256_contains(
            &inner.exempt_first_mask,
            path_mix_byte(pb, inner.min_exempt_len),
        ) {
            return false;
        }
        if let Some(ref set) = inner.exempt_set {
            return set.contains(path);
        }
        for item in inner.exempt_small.iter() {
            let item_bytes: &[u8] = item.as_bytes();
            if item_bytes.len() == plen && item_bytes == pb {
                return true;
            }
        }
        false
    }

    /// Finds the index of the longest matching per-prefix rule for `path`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `u32` - Index into compiled prefix limits, or [`NO_PREFIX_SLOT`] if unmatched.
    #[inline(always)]
    pub(crate) fn match_prefix_slot(&self, path: &str) -> u32 {
        let Self { inner } = self;
        if inner.prefixes.is_empty() {
            return NO_PREFIX_SLOT;
        }
        let path_bytes: &[u8] = path.as_bytes();
        if inner.prefixes.len() == 1 {
            if inner.has_root_prefix
                || path_matches_prefix_bytes(path_bytes, inner.prefixes[0].prefix.as_bytes())
            {
                return 0;
            }
            return NO_PREFIX_SLOT;
        }
        if !inner.has_root_prefix
            && (path_bytes.len() < inner.min_prefix_len
                || !mask256_contains(
                    &inner.prefix_first_mask,
                    path_mix_byte(path_bytes, inner.min_prefix_len),
                ))
        {
            return NO_PREFIX_SLOT;
        }
        for (idx, rule) in inner.prefixes.iter().enumerate() {
            if path_matches_prefix_bytes(path_bytes, rule.prefix.as_bytes()) {
                return idx as u32;
            }
        }
        NO_PREFIX_SLOT
    }

    /// Fast synchronous lock-free attempt to acquire a permit without waiting.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `Result<ConcurrencyPermit, ShedReason>` - Acquired RAII permit or shed reason.
    #[inline]
    pub fn try_acquire(&self, path: &str) -> Result<ConcurrencyPermit, ShedReason> {
        let Self { inner } = self;
        let effective: usize = if inner.is_adaptive {
            inner.effective_limit.value.load(Ordering::Relaxed)
        } else {
            inner.max_in_flight
        };
        let global_sem_permit: Option<OwnedSemaphorePermit> = match &inner.global_semaphore {
            Some(sem) => {
                let Ok(permit) = Arc::clone(sem).try_acquire_owned() else {
                    inner.record_shed();
                    return Err(ShedReason::GlobalLimitExceeded);
                };
                if !try_increment_bounded(&inner.global_in_flight.value, effective) {
                    drop(permit);
                    inner.record_shed();
                    return Err(ShedReason::GlobalLimitExceeded);
                }
                Some(permit)
            }
            None => {
                if !try_increment_bounded(&inner.global_in_flight.value, effective) {
                    inner.record_shed();
                    return Err(ShedReason::GlobalLimitExceeded);
                }
                None
            }
        };
        let prefix_slot: u32 = self.match_prefix_slot(path);
        let prefix_sem_permit: Option<OwnedSemaphorePermit> = if prefix_slot != NO_PREFIX_SLOT {
            let rule: &CompiledPrefixLimit = &inner.prefixes[prefix_slot as usize];
            match &rule.semaphore {
                Some(sem) => {
                    let Ok(permit) = Arc::clone(sem).try_acquire_owned() else {
                        inner.global_in_flight.value.fetch_sub(1, Ordering::Relaxed);
                        drop(global_sem_permit);
                        inner.record_shed();
                        return Err(ShedReason::PrefixLimitExceeded);
                    };
                    rule.in_flight.fetch_add(1, Ordering::Relaxed);
                    Some(permit)
                }
                None => {
                    if !try_increment_bounded(&rule.in_flight, rule.max_in_flight) {
                        inner.global_in_flight.value.fetch_sub(1, Ordering::Relaxed);
                        drop(global_sem_permit);
                        inner.record_shed();
                        return Err(ShedReason::PrefixLimitExceeded);
                    }
                    None
                }
            }
        } else {
            None
        };
        inner.record_admitted();
        let sem_permits: Option<Box<Mutex<Option<HeldSemaphorePermits>>>> =
            if global_sem_permit.is_some() || prefix_sem_permit.is_some() {
                Some(Box::new(Mutex::new(Some(HeldSemaphorePermits {
                    global: global_sem_permit,
                    prefix: prefix_sem_permit,
                }))))
            } else {
                None
            };
        let acquired_at_us_plus_one: u64 = if inner.is_adaptive {
            elapsed_micros_u64(inner.epoch).wrapping_add(1)
        } else {
            0
        };
        Ok(acquire_pooled_permit(
            LimiterRef::Shared(Arc::clone(inner)),
            sem_permits,
            acquired_at_us_plus_one,
            prefix_slot,
        ))
    }

    /// Synchronous hook fast-path acquisition supporting `try_acquire_owned` even with wait queues enabled.
    ///
    /// Only falls back to [`HookAcquireOutcome::NeedsWaitQueue`] when a configured semaphore is actually
    /// exhausted, and increments `total_shed` at most once on immediate shedding.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `HookAcquireOutcome` - Admitted slot tuple, immediate shed, or async wait-queue fallback.
    #[inline(always)]
    pub(crate) fn try_acquire_for_hook(&self, path: &str) -> HookAcquireOutcome {
        let Self { inner } = self;
        let effective: usize = if inner.is_adaptive {
            inner.effective_limit.value.load(Ordering::Relaxed)
        } else {
            inner.max_in_flight
        };
        let global_sem_permit: Option<OwnedSemaphorePermit> = match &inner.global_semaphore {
            Some(sem) => {
                let Ok(permit) = Arc::clone(sem).try_acquire_owned() else {
                    return HookAcquireOutcome::NeedsWaitQueue;
                };
                if !try_increment_bounded(&inner.global_in_flight.value, effective) {
                    drop(permit);
                    inner.record_shed();
                    return HookAcquireOutcome::Shed;
                }
                Some(permit)
            }
            None => {
                if !try_increment_bounded(&inner.global_in_flight.value, effective) {
                    inner.record_shed();
                    return HookAcquireOutcome::Shed;
                }
                None
            }
        };
        let prefix_slot: u32 = self.match_prefix_slot(path);
        let prefix_sem_permit: Option<OwnedSemaphorePermit> = if prefix_slot != NO_PREFIX_SLOT {
            let rule: &CompiledPrefixLimit = &inner.prefixes[prefix_slot as usize];
            match &rule.semaphore {
                Some(sem) => {
                    let Ok(permit) = Arc::clone(sem).try_acquire_owned() else {
                        inner.global_in_flight.value.fetch_sub(1, Ordering::Relaxed);
                        drop(global_sem_permit);
                        return HookAcquireOutcome::NeedsWaitQueue;
                    };
                    rule.in_flight.fetch_add(1, Ordering::Relaxed);
                    Some(permit)
                }
                None => {
                    if !try_increment_bounded(&rule.in_flight, rule.max_in_flight) {
                        inner.global_in_flight.value.fetch_sub(1, Ordering::Relaxed);
                        drop(global_sem_permit);
                        inner.record_shed();
                        return HookAcquireOutcome::Shed;
                    }
                    None
                }
            }
        } else {
            None
        };
        inner.record_admitted();
        let sem_permits: Option<Box<Mutex<Option<HeldSemaphorePermits>>>> =
            if global_sem_permit.is_some() || prefix_sem_permit.is_some() {
                Some(Box::new(Mutex::new(Some(HeldSemaphorePermits {
                    global: global_sem_permit,
                    prefix: prefix_sem_permit,
                }))))
            } else {
                None
            };
        let acquired_at_us_plus_one: u64 = if inner.is_adaptive {
            elapsed_micros_u64(inner.epoch).wrapping_add(1)
        } else {
            0
        };
        HookAcquireOutcome::Admitted(sem_permits, acquired_at_us_plus_one, prefix_slot)
    }

    /// Acquires a [`ConcurrencyPermit`], using the lock-free fast path first and optional bounded wait queue if saturated.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `Result<ConcurrencyPermit, ShedReason>` - Acquired RAII permit or shed reason.
    #[inline]
    pub async fn acquire(&self, path: &str) -> Result<ConcurrencyPermit, ShedReason> {
        let Self { inner } = self;
        if !inner.has_wait_queue {
            return self.try_acquire(path);
        }
        self.acquire_with_wait_queue(path).await
    }

    /// Cold async path handling bounded Tokio semaphore queuing when wait timeouts are configured.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `Result<ConcurrencyPermit, ShedReason>` - Acquired RAII permit or shed reason.
    #[cold]
    async fn acquire_with_wait_queue(&self, path: &str) -> Result<ConcurrencyPermit, ShedReason> {
        let Self { inner } = self;
        let prefix_slot: u32 = self.match_prefix_slot(path);
        let has_global_wait: bool = inner.global_semaphore.is_some();
        let has_prefix_wait: bool = prefix_slot != NO_PREFIX_SLOT
            && inner
                .prefixes
                .get(prefix_slot as usize)
                .is_some_and(|r: &CompiledPrefixLimit| r.semaphore.is_some());
        if !has_global_wait && !has_prefix_wait {
            return self.try_acquire(path);
        }
        let global_sem_permit: Option<OwnedSemaphorePermit> = match &inner.global_semaphore {
            Some(sem) => {
                let fast: Option<OwnedSemaphorePermit> = Arc::clone(sem).try_acquire_owned().ok();
                let owned: OwnedSemaphorePermit = match fast {
                    Some(p) => p,
                    None => {
                        let dur: Duration =
                            Duration::from_millis(inner.config.get_wait_timeout_ms());
                        match timeout(dur, Arc::clone(sem).acquire_owned()).await {
                            Ok(Ok(p)) => p,
                            _ => {
                                inner.record_shed();
                                return Err(ShedReason::WaitTimedOut);
                            }
                        }
                    }
                };
                let effective: usize = if inner.is_adaptive {
                    inner.effective_limit.value.load(Ordering::Relaxed)
                } else {
                    inner.max_in_flight
                };
                if !try_increment_bounded(&inner.global_in_flight.value, effective) {
                    drop(owned);
                    inner.record_shed();
                    return Err(ShedReason::GlobalLimitExceeded);
                }
                Some(owned)
            }
            None => {
                let effective: usize = if inner.is_adaptive {
                    inner.effective_limit.value.load(Ordering::Relaxed)
                } else {
                    inner.max_in_flight
                };
                if !try_increment_bounded(&inner.global_in_flight.value, effective) {
                    inner.record_shed();
                    return Err(ShedReason::GlobalLimitExceeded);
                }
                None
            }
        };
        let prefix_sem_permit: Option<OwnedSemaphorePermit> = if prefix_slot != NO_PREFIX_SLOT {
            let rule: &CompiledPrefixLimit = &inner.prefixes[prefix_slot as usize];
            match &rule.semaphore {
                Some(sem) => {
                    let fast: Option<OwnedSemaphorePermit> =
                        Arc::clone(sem).try_acquire_owned().ok();
                    let owned: OwnedSemaphorePermit = match fast {
                        Some(p) => p,
                        None => {
                            let dur: Duration = Duration::from_millis(rule.wait_timeout_ms);
                            match timeout(dur, Arc::clone(sem).acquire_owned()).await {
                                Ok(Ok(p)) => p,
                                _ => {
                                    inner.global_in_flight.value.fetch_sub(1, Ordering::Relaxed);
                                    drop(global_sem_permit);
                                    inner.record_shed();
                                    return Err(ShedReason::WaitTimedOut);
                                }
                            }
                        }
                    };
                    rule.in_flight.fetch_add(1, Ordering::Relaxed);
                    Some(owned)
                }
                None => {
                    if !try_increment_bounded(&rule.in_flight, rule.max_in_flight) {
                        inner.global_in_flight.value.fetch_sub(1, Ordering::Relaxed);
                        drop(global_sem_permit);
                        inner.record_shed();
                        return Err(ShedReason::PrefixLimitExceeded);
                    }
                    None
                }
            }
        } else {
            None
        };
        inner.record_admitted();
        let acquired_at_us_plus_one: u64 = if inner.is_adaptive {
            elapsed_micros_u64(inner.epoch).wrapping_add(1)
        } else {
            0
        };
        Ok(acquire_pooled_permit(
            LimiterRef::Shared(Arc::clone(inner)),
            Some(Box::new(Mutex::new(Some(HeldSemaphorePermits {
                global: global_sem_permit,
                prefix: prefix_sem_permit,
            })))),
            acquired_at_us_plus_one,
            prefix_slot,
        ))
    }

    /// Returns a lock-free diagnostic snapshot of live concurrency and latency metrics.
    ///
    /// # Returns
    ///
    /// - `ConcurrencySnapshot` - Current counters and adaptive state.
    pub fn snapshot(&self) -> ConcurrencySnapshot {
        let Self { inner } = self;
        let mut total_admitted: u64 = 0;
        let mut total_shed: u64 = 0;
        for stripe in inner.counter_stripes.iter() {
            total_admitted = total_admitted.wrapping_add(stripe.admitted.load(Ordering::Acquire));
            total_shed = total_shed.wrapping_add(stripe.shed.load(Ordering::Acquire));
        }
        ConcurrencySnapshot {
            in_flight: inner.global_in_flight.value.load(Ordering::Acquire),
            effective_limit: inner.effective_limit.value.load(Ordering::Acquire),
            ewma_latency_us: inner.ewma_latency_us.value.load(Ordering::Acquire),
            total_admitted,
            total_shed,
        }
    }

    /// Returns the live in-flight request count for the rule matching `prefix`, if configured.
    ///
    /// # Arguments
    ///
    /// - `&str` - Route prefix string.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Current in-flight count for that prefix.
    pub fn prefix_in_flight(&self, prefix: &str) -> Option<usize> {
        let Self { inner } = self;
        let normalized: String = normalize_prefix(prefix);
        inner
            .prefixes
            .iter()
            .find(|r: &&CompiledPrefixLimit| r.prefix == normalized)
            .map(|r: &CompiledPrefixLimit| r.in_flight.load(Ordering::Acquire))
    }

    /// Manually injects a synthetic latency sample (in microseconds) to drive adaptive limit adjustment.
    ///
    /// # Arguments
    ///
    /// - `u64` - Observed latency sample in microseconds.
    pub fn record_latency_us(&self, sample_us: u64) {
        let Self { inner } = self;
        if let Some(adaptive) = inner.config.try_get_adaptive() {
            record_adaptive_sample(inner, adaptive, sample_us);
        }
    }
}

/// Process-wide singleton management for [`ConcurrencyPlugin`].
impl ConcurrencyPlugin {
    /// Initializes the global [`ConcurrencyPlugin`] once with `config`.
    ///
    /// # Arguments
    ///
    /// - `ConcurrencyConfig` - Concurrency limiter configuration.
    ///
    /// # Returns
    ///
    /// - `&'static Self` - Reference to the initialized global plugin.
    pub fn init(config: ConcurrencyConfig) -> &'static Self {
        CONCURRENCY_PLUGIN.get_or_init(|| Self {
            limiter: ConcurrencyLimiter::new(config),
        })
    }

    /// Returns the initialized global [`ConcurrencyPlugin`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<&'static Self>` - Reference to the global plugin, or `None`.
    #[inline]
    pub fn get() -> Option<&'static Self> {
        CONCURRENCY_PLUGIN.get()
    }

    /// Returns the shared [`ConcurrencyLimiter`].
    ///
    /// # Returns
    ///
    /// - `&ConcurrencyLimiter` - Active concurrency limiter.
    #[inline]
    pub fn get_limiter(&self) -> &ConcurrencyLimiter {
        let Self { limiter } = self;
        limiter
    }
}

/// Inherent request-gating helper for [`ConcurrencyRequestHook`].
impl ConcurrencyRequestHook {
    /// Executes the async request-gating path against a specific [`ConcurrencyLimiter`].
    ///
    /// # Arguments
    ///
    /// - `&ConcurrencyLimiter` - Target limiter instance.
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Continue` when admitted/exempt; `Status::Reject` when shed.
    pub(crate) async fn handle_with_limiter(
        limiter: &ConcurrencyLimiter,
        stream: &mut Stream,
        ctx: &mut Context,
    ) -> Status {
        if !ctx.get_attributes().is_empty()
            && ctx
                .get_mut_attributes()
                .remove(ATTR_CONCURRENCY_SHED_MAP_KEY)
                .is_some()
        {
            let _: Result<(), ResponseError> =
                stream.try_send(limiter.get_prebuilt_reject_wire()).await;
            return Status::Reject;
        }
        let path: &str = ctx.get_request().get_path();
        if limiter.is_path_exempt(path) {
            return Status::Continue;
        }
        let acquire_res: Result<ConcurrencyPermit, ShedReason> = if limiter.has_wait_queue() {
            limiter.acquire(path).await
        } else {
            limiter.try_acquire(path)
        };
        match acquire_res {
            Ok(permit) => {
                ctx.get_mut_attributes().insert(
                    ATTR_CONCURRENCY_PERMIT_MAP_KEY.to_owned(),
                    Arc::new(permit) as ArcAnySendSync,
                );
                Status::Continue
            }
            Err(_) => {
                let _: Result<(), ResponseError> =
                    stream.try_send(limiter.get_prebuilt_reject_wire()).await;
                Status::Reject
            }
        }
    }

    /// Executes the synchronous request-hook fast path against a specific [`ConcurrencyLimiter`].
    ///
    /// # Arguments
    ///
    /// - `&ConcurrencyLimiter` - Target concurrency limiter.
    /// - `LimiterRef` - Permit ownership reference stored on admission.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when handled synchronously, or `None` to await queue/shedding.
    #[inline(always)]
    pub(crate) fn try_handle_sync_with(
        limiter: &ConcurrencyLimiter,
        limiter_ref: LimiterRef,
        ctx: &mut Context,
    ) -> Option<Status> {
        let path: &str = if limiter.needs_path() {
            let p: &str = ctx.get_request().get_path();
            if limiter.is_path_exempt(p) {
                return Some(Status::Continue);
            }
            p
        } else {
            ""
        };
        match limiter.try_acquire_for_hook(path) {
            HookAcquireOutcome::Admitted(sem_permits, acquired_at_us_plus_one, prefix_slot) => {
                insert_hook_permit(
                    ctx,
                    limiter_ref,
                    sem_permits,
                    acquired_at_us_plus_one,
                    prefix_slot,
                );
                Some(Status::Continue)
            }
            HookAcquireOutcome::Shed => {
                stash_concurrency_shed(ctx);
                None
            }
            HookAcquireOutcome::NeedsWaitQueue => None,
        }
    }
}

/// Implements [`ServerHook`] for [`ConcurrencyRequestHook`].
impl ServerHook for ConcurrencyRequestHook {
    /// Constructs a per-request [`ConcurrencyRequestHook`].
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

    /// Acquires a [`ConcurrencyPermit`] into `Context`, or sheds excess load with prebuilt `503` wire bytes.
    ///
    /// Consumes any stashed synchronous shed marker from [`ConcurrencyRequestHook::try_handle_sync`]
    /// so `total_shed` is never double-counted.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Continue` when admitted/unconfigured/exempt; `Status::Reject` when shed.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(plugin) = ConcurrencyPlugin::get() else {
            return Status::Continue;
        };
        Self::handle_with_limiter(plugin.get_limiter(), stream, ctx).await
    }

    /// Synchronous fast path avoiding future construction when unconfigured, exempt, or immediately admitted.
    ///
    /// Uses `try_acquire_owned` even when bounded wait queues are configured, falling back to the async
    /// wait queue only when permits are actually exhausted, and stashing immediate sheds without double-counting.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when handled synchronously, or `None` to await queue/shedding.
    #[inline(always)]
    fn try_handle_sync(_stream: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(plugin) = ConcurrencyPlugin::get() else {
            return Some(Status::Continue);
        };
        let limiter: &'static ConcurrencyLimiter = plugin.get_limiter();
        Self::try_handle_sync_with(limiter, LimiterRef::Static(&limiter.inner), ctx)
    }
}

/// Implements [`ServerHook`] for [`ConcurrencyResponseHook`].
impl ServerHook for ConcurrencyResponseHook {
    /// Constructs a per-response [`ConcurrencyResponseHook`].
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

    /// Explicitly releases the [`ConcurrencyPermit`] stored in `Context` and removes the attribute.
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
        if ConcurrencyPlugin::get().is_none() {
            return Status::Continue;
        }
        release_and_recycle_hook_permit(ctx);
        Status::Continue
    }

    /// Releases any held concurrency permit synchronously without constructing a future.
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
    fn try_handle_sync(_stream: &mut Stream, ctx: &mut Context) -> Option<Status> {
        if ConcurrencyPlugin::get().is_none() {
            return Some(Status::Continue);
        }
        release_and_recycle_hook_permit(ctx);
        Some(Status::Continue)
    }
}
