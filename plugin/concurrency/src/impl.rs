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

/// Releases the underlying concurrency slots atomically at most once.
impl ConcurrencyPermitInner {
    /// Atomically decrements in-flight counters, updates adaptive EWMA, and drops queued semaphore permits.
    pub(crate) fn release_once(&self) {
        let Self {
            released,
            limiter,
            prefix_slot,
            acquired_at,
            sem_permits,
        } = self;
        if released.swap(true, Ordering::AcqRel) {
            return;
        }
        if let Some(slot_idx) = *prefix_slot
            && let Some(rule) = limiter.prefixes.get(slot_idx)
        {
            rule.in_flight.fetch_sub(1, Ordering::Release);
        }
        limiter.global_in_flight.fetch_sub(1, Ordering::Release);
        if let Some(started) = *acquired_at
            && let Some(adaptive) = limiter.config.try_get_adaptive()
        {
            let elapsed_us: u64 = started.elapsed().as_micros() as u64;
            record_adaptive_sample(limiter, adaptive, elapsed_us);
        }
        if let Some(mutex) = sem_permits
            && let Ok(mut guard) = mutex.lock()
            && let Some(HeldSemaphorePermits { global, prefix }) = guard.take()
        {
            drop(prefix);
            drop(global);
        }
    }
}

/// Guarantees automatic permit release when dropped on early reject, panic, or connection drop.
impl Drop for ConcurrencyPermitInner {
    /// Releases the permit if it has not already been explicitly released.
    fn drop(&mut self) {
        self.release_once();
    }
}

/// Inherent release and inspection helpers for [`ConcurrencyPermit`].
impl ConcurrencyPermit {
    /// Explicitly releases the concurrency permit immediately (idempotent).
    #[inline]
    pub fn release(&self) {
        let Self { inner } = self;
        inner.release_once();
    }

    /// Reports whether this permit has already been released.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when already released.
    #[inline]
    pub fn is_released(&self) -> bool {
        let Self { inner } = self;
        inner.released.load(Ordering::Acquire)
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
        ctx.try_get_attribute::<Self, _>(ATTR_CONCURRENCY_PERMIT)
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
        let global_semaphore: Option<Arc<Semaphore>> = if config.get_wait_timeout_ms() > 0 {
            Some(Arc::new(Semaphore::new(max_in_flight)))
        } else {
            None
        };
        let mut prefixes: Vec<CompiledPrefixLimit> = config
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
        prefixes.sort_by_key(|rule: &CompiledPrefixLimit| Reverse(rule.prefix.len()));
        let mut exempt_exact: HashSetXxHash3_64<String> = hash_set_xx_hash3_64();
        for path in config.get_exempt_paths() {
            if !path.is_empty() {
                exempt_exact.insert(path.clone());
            }
        }
        let mut reject_resp: Response = Response::default();
        reject_resp
            .set_status_code(HttpStatus::ServiceUnavailable.code())
            .set_header(RETRY_AFTER, config.get_retry_after_secs().to_string())
            .set_header(CONTENT_TYPE, config.get_reject_content_type())
            .set_body(config.get_reject_body().clone());
        let prebuilt_reject_wire: ResponseData = reject_resp.build();
        Self {
            inner: Arc::new(ConcurrencyLimiterInner {
                config,
                global_in_flight: AtomicUsize::new(0),
                effective_limit: AtomicUsize::new(max_in_flight),
                ewma_latency_us: AtomicU64::new(0),
                total_admitted: AtomicU64::new(0),
                total_shed: AtomicU64::new(0),
                global_semaphore,
                prefixes,
                exempt_exact,
                prebuilt_reject_wire,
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
    /// - `&ResponseData` - Pre-serialized wire bytes.
    #[inline]
    pub fn get_prebuilt_reject_wire(&self) -> &ResponseData {
        let Self { inner } = self;
        &inner.prebuilt_reject_wire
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
    #[inline]
    pub fn is_path_exempt(&self, path: &str) -> bool {
        let Self { inner } = self;
        !inner.exempt_exact.is_empty() && inner.exempt_exact.contains(path)
    }

    /// Finds the index of the longest matching per-prefix rule for `path`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Index into compiled prefix limits.
    #[inline]
    pub(crate) fn match_prefix_slot(&self, path: &str) -> Option<usize> {
        let Self { inner } = self;
        for (idx, rule) in inner.prefixes.iter().enumerate() {
            if path_matches_prefix(path, &rule.prefix) {
                return Some(idx);
            }
        }
        None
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
        let effective: usize = inner.effective_limit.load(Ordering::Relaxed);
        let global_sem_permit: Option<OwnedSemaphorePermit> = match &inner.global_semaphore {
            Some(sem) => {
                let Ok(permit) = Arc::clone(sem).try_acquire_owned() else {
                    inner.total_shed.fetch_add(1, Ordering::Relaxed);
                    return Err(ShedReason::GlobalLimitExceeded);
                };
                if !try_increment_bounded(&inner.global_in_flight, effective) {
                    drop(permit);
                    inner.total_shed.fetch_add(1, Ordering::Relaxed);
                    return Err(ShedReason::GlobalLimitExceeded);
                }
                Some(permit)
            }
            None => {
                if !try_increment_bounded(&inner.global_in_flight, effective) {
                    inner.total_shed.fetch_add(1, Ordering::Relaxed);
                    return Err(ShedReason::GlobalLimitExceeded);
                }
                None
            }
        };
        let prefix_slot: Option<usize> = self.match_prefix_slot(path);
        let prefix_sem_permit: Option<OwnedSemaphorePermit> = if let Some(slot_idx) = prefix_slot {
            let rule: &CompiledPrefixLimit = &inner.prefixes[slot_idx];
            match &rule.semaphore {
                Some(sem) => {
                    let Ok(permit) = Arc::clone(sem).try_acquire_owned() else {
                        inner.global_in_flight.fetch_sub(1, Ordering::Release);
                        drop(global_sem_permit);
                        inner.total_shed.fetch_add(1, Ordering::Relaxed);
                        return Err(ShedReason::PrefixLimitExceeded);
                    };
                    rule.in_flight.fetch_add(1, Ordering::AcqRel);
                    Some(permit)
                }
                None => {
                    if !try_increment_bounded(&rule.in_flight, rule.max_in_flight) {
                        inner.global_in_flight.fetch_sub(1, Ordering::Release);
                        drop(global_sem_permit);
                        inner.total_shed.fetch_add(1, Ordering::Relaxed);
                        return Err(ShedReason::PrefixLimitExceeded);
                    }
                    None
                }
            }
        } else {
            None
        };
        inner.total_admitted.fetch_add(1, Ordering::Relaxed);
        let sem_permits: Option<Mutex<Option<HeldSemaphorePermits>>> =
            if global_sem_permit.is_some() || prefix_sem_permit.is_some() {
                Some(Mutex::new(Some(HeldSemaphorePermits {
                    global: global_sem_permit,
                    prefix: prefix_sem_permit,
                })))
            } else {
                None
            };
        let acquired_at: Option<Instant> = inner
            .config
            .try_get_adaptive()
            .map(|_: AdaptiveShedConfig| Instant::now());
        Ok(ConcurrencyPermit {
            inner: Arc::new(ConcurrencyPermitInner {
                released: AtomicBool::new(false),
                limiter: Arc::clone(inner),
                prefix_slot,
                acquired_at,
                sem_permits,
            }),
        })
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
    pub async fn acquire(&self, path: &str) -> Result<ConcurrencyPermit, ShedReason> {
        let Self { inner } = self;
        let prefix_slot: Option<usize> = self.match_prefix_slot(path);
        let has_global_wait: bool = inner.global_semaphore.is_some();
        let has_prefix_wait: bool = prefix_slot
            .and_then(|idx: usize| inner.prefixes.get(idx))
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
                                inner.total_shed.fetch_add(1, Ordering::Relaxed);
                                return Err(ShedReason::WaitTimedOut);
                            }
                        }
                    }
                };
                let effective: usize = inner.effective_limit.load(Ordering::Relaxed);
                if !try_increment_bounded(&inner.global_in_flight, effective) {
                    drop(owned);
                    inner.total_shed.fetch_add(1, Ordering::Relaxed);
                    return Err(ShedReason::GlobalLimitExceeded);
                }
                Some(owned)
            }
            None => {
                let effective: usize = inner.effective_limit.load(Ordering::Relaxed);
                if !try_increment_bounded(&inner.global_in_flight, effective) {
                    inner.total_shed.fetch_add(1, Ordering::Relaxed);
                    return Err(ShedReason::GlobalLimitExceeded);
                }
                None
            }
        };
        let prefix_sem_permit: Option<OwnedSemaphorePermit> = if let Some(slot_idx) = prefix_slot {
            let rule: &CompiledPrefixLimit = &inner.prefixes[slot_idx];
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
                                    inner.global_in_flight.fetch_sub(1, Ordering::Release);
                                    drop(global_sem_permit);
                                    inner.total_shed.fetch_add(1, Ordering::Relaxed);
                                    return Err(ShedReason::WaitTimedOut);
                                }
                            }
                        }
                    };
                    rule.in_flight.fetch_add(1, Ordering::AcqRel);
                    Some(owned)
                }
                None => {
                    if !try_increment_bounded(&rule.in_flight, rule.max_in_flight) {
                        inner.global_in_flight.fetch_sub(1, Ordering::Release);
                        drop(global_sem_permit);
                        inner.total_shed.fetch_add(1, Ordering::Relaxed);
                        return Err(ShedReason::PrefixLimitExceeded);
                    }
                    None
                }
            }
        } else {
            None
        };
        inner.total_admitted.fetch_add(1, Ordering::Relaxed);
        let acquired_at: Option<Instant> = inner
            .config
            .try_get_adaptive()
            .map(|_: AdaptiveShedConfig| Instant::now());
        Ok(ConcurrencyPermit {
            inner: Arc::new(ConcurrencyPermitInner {
                released: AtomicBool::new(false),
                limiter: Arc::clone(inner),
                prefix_slot,
                acquired_at,
                sem_permits: Some(Mutex::new(Some(HeldSemaphorePermits {
                    global: global_sem_permit,
                    prefix: prefix_sem_permit,
                }))),
            }),
        })
    }

    /// Returns a lock-free diagnostic snapshot of live concurrency and latency metrics.
    ///
    /// # Returns
    ///
    /// - `ConcurrencySnapshot` - Current counters and adaptive state.
    pub fn snapshot(&self) -> ConcurrencySnapshot {
        let Self { inner } = self;
        ConcurrencySnapshot {
            in_flight: inner.global_in_flight.load(Ordering::Acquire),
            effective_limit: inner.effective_limit.load(Ordering::Acquire),
            ewma_latency_us: inner.ewma_latency_us.load(Ordering::Acquire),
            total_admitted: inner.total_admitted.load(Ordering::Acquire),
            total_shed: inner.total_shed.load(Ordering::Acquire),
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
        let limiter: &ConcurrencyLimiter = plugin.get_limiter();
        let path: &str = ctx.get_request().get_path();
        if limiter.is_path_exempt(path) {
            return Status::Continue;
        }
        match limiter.acquire(path).await {
            Ok(permit) => {
                ctx.set_attribute(ATTR_CONCURRENCY_PERMIT, permit);
                Status::Continue
            }
            Err(_) => {
                let _: Result<(), ResponseError> =
                    stream.try_send(limiter.get_prebuilt_reject_wire()).await;
                Status::Reject
            }
        }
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
        if let Some(permit) = ConcurrencyPermit::from_context(ctx) {
            permit.release();
            ctx.remove_attribute(ATTR_CONCURRENCY_PERMIT);
        }
        Status::Continue
    }
}
