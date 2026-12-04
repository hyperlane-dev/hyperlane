use super::*;

/// Inherent constructors for [`CheckOutcome`].
impl CheckOutcome {
    /// Constructs a healthy [`HealthStatus::Up`] outcome.
    ///
    /// # Returns
    ///
    /// - `Self` - Healthy outcome without extra detail.
    pub fn up() -> Self {
        Self {
            status: HealthStatus::Up,
            detail: None,
        }
    }

    /// Constructs a [`HealthStatus::Degraded`] outcome with diagnostic `detail`.
    ///
    /// # Arguments
    ///
    /// - `D` - Detail string convertible into `String`.
    ///
    /// # Returns
    ///
    /// - `Self` - Degraded outcome.
    pub fn degraded<D>(detail: D) -> Self
    where
        D: Into<String>,
    {
        Self {
            status: HealthStatus::Degraded,
            detail: Some(detail.into()),
        }
    }

    /// Constructs an unhealthy [`HealthStatus::Down`] outcome with diagnostic `detail`.
    ///
    /// # Arguments
    ///
    /// - `D` - Detail string convertible into `String`.
    ///
    /// # Returns
    ///
    /// - `Self` - Down outcome.
    pub fn down<D>(detail: D) -> Self
    where
        D: Into<String>,
    {
        Self {
            status: HealthStatus::Down,
            detail: Some(detail.into()),
        }
    }
}

/// Default construction for [`HealthConfig`].
impl Default for HealthConfig {
    /// Constructs a default [`HealthConfig`] with standard Kubernetes probe paths.
    fn default() -> Self {
        Self {
            health_path: DEFAULT_HEALTH_PATH.to_owned(),
            live_path: DEFAULT_LIVE_PATH.to_owned(),
            ready_path: DEFAULT_READY_PATH.to_owned(),
            check_timeout_ms: DEFAULT_HEALTH_CHECK_TIMEOUT_MS,
            cache_ttl_ms: DEFAULT_HEALTH_CACHE_TTL_MS,
        }
    }
}

/// Inherent fluent builders for [`HealthConfig`].
impl HealthConfig {
    /// Sets the combined health endpoint path.
    ///
    /// # Arguments
    ///
    /// - `P` - Path string convertible into `String`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_health_path<P>(mut self, path: P) -> Self
    where
        P: Into<String>,
    {
        self.set_health_path(path.into());
        self
    }

    /// Sets the liveness endpoint path.
    ///
    /// # Arguments
    ///
    /// - `P` - Path string convertible into `String`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_live_path<P>(mut self, path: P) -> Self
    where
        P: Into<String>,
    {
        self.set_live_path(path.into());
        self
    }

    /// Sets the readiness endpoint path.
    ///
    /// # Arguments
    ///
    /// - `P` - Path string convertible into `String`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_ready_path<P>(mut self, path: P) -> Self
    where
        P: Into<String>,
    {
        self.set_ready_path(path.into());
        self
    }

    /// Sets the per-probe timeout in milliseconds.
    ///
    /// # Arguments
    ///
    /// - `u64` - Timeout in milliseconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_check_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.set_check_timeout_ms(timeout_ms);
        self
    }

    /// Sets the cached probe snapshot TTL in milliseconds (`0` disables caching).
    ///
    /// # Arguments
    ///
    /// - `u64` - Cache TTL in milliseconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_cache_ttl_ms(mut self, ttl_ms: u64) -> Self {
        self.set_cache_ttl_ms(ttl_ms);
        self
    }
}

/// Default construction for [`HealthRegistry`].
impl Default for HealthRegistry {
    /// Constructs an empty [`HealthRegistry`] in ready (non-draining) state.
    fn default() -> Self {
        Self::new()
    }
}

/// Concurrent poll-in-place [`Future`] implementation for [`HealthChecksJoin`].
impl<'a> Future for HealthChecksJoin<'a> {
    type Output = HealthReport;

    /// Polls all remaining probes concurrently with panic isolation and lazy deadline registration.
    ///
    /// # Arguments
    ///
    /// - `Pin<&mut Self>` - Pinned concurrent health check join future.
    /// - `&mut task::Context<'_>` - Async task waker context.
    ///
    /// # Returns
    ///
    /// - `Poll<Self::Output>` - Completed [`HealthReport`] or `Poll::Pending`.
    fn poll(self: Pin<&mut Self>, cx: &mut task::Context<'_>) -> Poll<Self::Output> {
        let Self {
            checks,
            pending,
            reports,
            remaining,
            started,
            deadline,
            timeout_dur,
            draining,
        } = self.get_mut();
        let latency_now: u64 = started.map_or(0, |t: Instant| t.elapsed().as_millis() as u64);
        for idx in 0..pending.len() {
            let Some(fut) = pending[idx].as_mut() else {
                continue;
            };
            match catch_unwind(AssertUnwindSafe(|| fut.as_mut().poll(cx))) {
                Ok(Poll::Ready(outcome)) => {
                    reports[idx] = Some(CheckReport {
                        name: checks[idx].name().to_owned(),
                        status: outcome.get_status(),
                        detail: outcome.get_detail(),
                        latency_ms: latency_now,
                    });
                    pending[idx] = None;
                    *remaining -= 1;
                }
                Ok(Poll::Pending) => {}
                Err(_) => {
                    reports[idx] = Some(CheckReport {
                        name: checks[idx].name().to_owned(),
                        status: HealthStatus::Down,
                        detail: Some(DETAIL_PROBE_PANICKED.to_owned()),
                        latency_ms: 0,
                    });
                    pending[idx] = None;
                    *remaining -= 1;
                }
            }
        }
        if *remaining > 0 {
            if started.is_none() {
                *started = Some(Instant::now());
            }
            let deadline_fut: &mut Pin<Box<Sleep>> =
                deadline.get_or_insert_with(|| Box::pin(sleep(*timeout_dur)));
            if deadline_fut.as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
            let timed_ms: u64 = started.map_or(0, |t: Instant| t.elapsed().as_millis() as u64);
            for idx in 0..pending.len() {
                if pending[idx].take().is_some() {
                    reports[idx] = Some(CheckReport {
                        name: checks[idx].name().to_owned(),
                        status: HealthStatus::Down,
                        detail: Some(DETAIL_PROBE_TIMEOUT.to_owned()),
                        latency_ms: timed_ms,
                    });
                }
            }
            *remaining = 0;
        }
        let mut aggregate: HealthStatus = HealthStatus::Up;
        let mut final_reports: Vec<CheckReport> = Vec::with_capacity(reports.len());
        for slot in reports.iter_mut() {
            if let Some(entry) = slot.take() {
                match entry.get_status() {
                    HealthStatus::Down => aggregate = HealthStatus::Down,
                    HealthStatus::Degraded => {
                        if aggregate == HealthStatus::Up {
                            aggregate = HealthStatus::Degraded;
                        }
                    }
                    HealthStatus::Up => {}
                }
                final_reports.push(entry);
            }
        }
        Poll::Ready(HealthReport {
            status: aggregate,
            draining: draining.load(Ordering::Acquire),
            checks: final_reports,
        })
    }
}

/// Inherent implementation of [`HealthRegistry`].
impl HealthRegistry {
    /// Creates an empty [`HealthRegistry`].
    ///
    /// # Returns
    ///
    /// - `Self` - Ready registry with no registered dependency checks.
    pub fn new() -> Self {
        Self {
            checks: Arc::from(Vec::new()),
            draining: Arc::new(AtomicBool::new(false)),
            cache: Arc::new(RwLock::new(None)),
        }
    }

    /// Appends a [`HealthCheck`] probe to this registry.
    ///
    /// # Arguments
    ///
    /// - `C` - Concrete [`HealthCheck`] implementation.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated registry containing the probe.
    pub fn with_check<C>(self, check: C) -> Self
    where
        C: HealthCheck,
    {
        let Self {
            checks,
            draining,
            cache,
        } = self;
        let mut next: Vec<Arc<dyn HealthCheck>> = checks.to_vec();
        next.push(Arc::new(check));
        Self {
            checks: Arc::from(next),
            draining,
            cache,
        }
    }

    /// Marks the server as draining so readiness and health probes immediately report `Down` (`503`).
    pub fn mark_draining(&self) {
        let Self {
            draining, cache, ..
        } = self;
        draining.store(true, Ordering::Release);
        if let Ok(mut guard) = cache.write() {
            *guard = None;
        }
    }

    /// Clears the draining flag so readiness probes resume normal evaluation.
    pub fn clear_draining(&self) {
        let Self {
            draining, cache, ..
        } = self;
        draining.store(false, Ordering::Release);
        if let Ok(mut guard) = cache.write() {
            *guard = None;
        }
    }

    /// Reports whether the server is currently marked draining.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when draining.
    #[inline(always)]
    pub fn is_draining(&self) -> bool {
        let Self { draining, .. } = self;
        draining.load(Ordering::Acquire)
    }

    /// Reports whether this registry has no registered dependency checks.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when no checks are registered.
    #[inline(always)]
    pub(crate) fn has_no_checks(&self) -> bool {
        let Self { checks, .. } = self;
        checks.is_empty()
    }

    /// Evaluates liveness (fast lock-free check that never fails due to draining).
    ///
    /// # Returns
    ///
    /// - `HealthReport` - Liveness report with `HealthStatus::Up`.
    #[inline]
    pub fn liveness_report(&self) -> HealthReport {
        HealthReport {
            status: HealthStatus::Up,
            draining: self.is_draining(),
            checks: Vec::new(),
        }
    }

    /// Evaluates checks and returns a shared pre-serialized [`CachedHealthSnapshot`].
    ///
    /// # Arguments
    ///
    /// - `u64` - Per-probe timeout in milliseconds.
    /// - `u64` - Snapshot cache TTL in milliseconds (`0` disables caching).
    ///
    /// # Returns
    ///
    /// - `Arc<CachedHealthSnapshot>` - Pre-serialized report snapshot.
    pub(crate) async fn evaluate_snapshot(
        &self,
        check_timeout_ms: u64,
        cache_ttl_ms: u64,
    ) -> Arc<CachedHealthSnapshot> {
        let Self { checks, cache, .. } = self;
        if cache_ttl_ms > 0
            && let Ok(guard) = cache.read()
            && let Some(snapshot) = guard.as_ref()
            && snapshot.captured_at.elapsed() <= Duration::from_millis(cache_ttl_ms)
        {
            return Arc::clone(snapshot);
        }
        let report: HealthReport = self.run_checks(checks, check_timeout_ms).await;
        let status_code: usize = if report.get_status() == HealthStatus::Down {
            HttpStatus::ServiceUnavailable.code()
        } else {
            HttpStatus::Ok.code()
        };
        let json_vec: Vec<u8> = to_vec(&report).unwrap_or_default();
        let http11_wire: Arc<[u8]> = build_health_http11_wire(status_code, &json_vec);
        let snapshot: Arc<CachedHealthSnapshot> = Arc::new(CachedHealthSnapshot {
            captured_at: Instant::now(),
            report,
            json_bytes: Arc::from(json_vec),
            status_code,
            http11_wire,
        });
        if cache_ttl_ms > 0
            && let Ok(mut guard) = cache.write()
        {
            *guard = Some(Arc::clone(&snapshot));
        }
        snapshot
    }

    /// Executes all registered checks concurrently with `check_timeout_ms`.
    ///
    /// # Arguments
    ///
    /// - `&[Arc<dyn HealthCheck>]` - Registered dependency checks.
    /// - `u64` - Per-probe timeout in milliseconds.
    ///
    /// # Returns
    ///
    /// - `HealthReport` - Aggregate health report.
    async fn run_checks(
        &self,
        checks: &[Arc<dyn HealthCheck>],
        check_timeout_ms: u64,
    ) -> HealthReport {
        if checks.is_empty() {
            return HealthReport {
                status: HealthStatus::Up,
                draining: self.is_draining(),
                checks: Vec::new(),
            };
        }
        let Self { draining, .. } = self;
        let count: usize = checks.len();
        let mut pending: Vec<Option<HealthFuture<'_>>> = Vec::with_capacity(count);
        let mut reports: Vec<Option<CheckReport>> = Vec::with_capacity(count);
        let mut remaining: usize = 0;
        for check in checks.iter() {
            match catch_unwind(AssertUnwindSafe(|| check.check())) {
                Ok(fut) => {
                    pending.push(Some(fut));
                    reports.push(None);
                    remaining += 1;
                }
                Err(_) => {
                    pending.push(None);
                    reports.push(Some(CheckReport {
                        name: check.name().to_owned(),
                        status: HealthStatus::Down,
                        detail: Some(DETAIL_PROBE_PANICKED.to_owned()),
                        latency_ms: 0,
                    }));
                }
            }
        }
        HealthChecksJoin {
            checks,
            pending,
            reports,
            remaining,
            timeout_dur: Duration::from_millis(check_timeout_ms.max(1)),
            draining,
            started: None,
            deadline: None,
        }
        .await
    }

    /// Evaluates all registered checks concurrently with `check_timeout_ms` and optional snapshot cache.
    ///
    /// # Arguments
    ///
    /// - `u64` - Per-probe timeout in milliseconds.
    /// - `u64` - Snapshot cache TTL in milliseconds (`0` disables caching).
    ///
    /// # Returns
    ///
    /// - `HealthReport` - Aggregate health report.
    pub async fn evaluate(&self, check_timeout_ms: u64, cache_ttl_ms: u64) -> HealthReport {
        if self.is_draining() {
            return HealthReport {
                status: HealthStatus::Down,
                draining: true,
                checks: Vec::new(),
            };
        }
        let Self { checks, cache, .. } = self;
        if checks.is_empty() {
            return HealthReport {
                status: HealthStatus::Up,
                draining: false,
                checks: Vec::new(),
            };
        }
        if cache_ttl_ms == 0 {
            return self.run_checks(checks, check_timeout_ms).await;
        }
        if let Ok(guard) = cache.read()
            && let Some(snapshot) = guard.as_ref()
            && snapshot.captured_at.elapsed() <= Duration::from_millis(cache_ttl_ms)
        {
            return snapshot.report.clone();
        }
        let snapshot: Arc<CachedHealthSnapshot> =
            self.evaluate_snapshot(check_timeout_ms, cache_ttl_ms).await;
        snapshot.report.clone()
    }
}

/// Inherent implementation of [`HealthPlugin`].
impl HealthPlugin {
    /// Initializes the global [`HealthPlugin`] once with `config` and `registry`.
    ///
    /// # Arguments
    ///
    /// - `HealthConfig` - Endpoint paths, timeouts, and caching settings.
    /// - `HealthRegistry` - Registered health probes and drain state.
    ///
    /// # Returns
    ///
    /// - `&'static Self` - Reference to the initialized global plugin.
    pub fn init(config: HealthConfig, registry: HealthRegistry) -> &'static Self {
        HEALTH_PLUGIN.get_or_init(|| Self {
            config,
            registry,
            wire_up: build_health_http11_wire(HttpStatus::Ok.code(), JSON_HEALTH_UP),
            wire_live_draining: build_health_http11_wire(HttpStatus::Ok.code(), JSON_LIVE_DRAINING),
            wire_ready_draining: build_health_http11_wire(
                HttpStatus::ServiceUnavailable.code(),
                JSON_READY_DRAINING,
            ),
        })
    }

    /// Returns the initialized global [`HealthPlugin`], if [`HealthPlugin::init`] was called.
    ///
    /// # Returns
    ///
    /// - `Option<&'static Self>` - Reference to the global plugin, or `None`.
    #[inline(always)]
    pub fn get() -> Option<&'static Self> {
        HEALTH_PLUGIN.get()
    }

    /// Returns the active [`HealthConfig`].
    ///
    /// # Returns
    ///
    /// - `&HealthConfig` - Probe configuration.
    #[inline(always)]
    pub fn get_config(&self) -> &HealthConfig {
        &self.config
    }

    /// Returns the active [`HealthRegistry`].
    ///
    /// # Returns
    ///
    /// - `&HealthRegistry` - Health check registry and drain controller.
    #[inline(always)]
    pub fn get_registry(&self) -> &HealthRegistry {
        &self.registry
    }
}

/// Implements [`ServerHook`] for [`HealthHook`].
impl ServerHook for HealthHook {
    /// Constructs a per-request [`HealthHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    #[inline(always)]
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Synchronously passes through unconfigured or non-probe requests without constructing an async future.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` for non-probe/unconfigured requests, or `None` for probe endpoints.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(plugin) = HealthPlugin::get() else {
            return Some(Status::Continue);
        };
        let config: &HealthConfig = plugin.get_config();
        let path: &str = ctx.get_request().get_path();
        if path != config.get_live_path()
            && path != config.get_ready_path()
            && path != config.get_health_path()
        {
            return Some(Status::Continue);
        }
        None
    }

    /// Intercepts `/healthz`, `/livez`, and `/readyz` probes and returns JSON status payloads.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Reject` once a probe endpoint was served; `Status::Continue` otherwise.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(plugin) = HealthPlugin::get() else {
            return Status::Continue;
        };
        let config: &HealthConfig = plugin.get_config();
        let req: &Request = ctx.get_request();
        let path: &str = req.get_path();
        let is_live: bool = path == config.get_live_path();
        if !is_live && path != config.get_ready_path() && path != config.get_health_path() {
            return Status::Continue;
        }
        let is_head: bool = req.get_method().is_head();
        let can_use_prebuilt_wire: bool = !is_head
            && ctx.get_response().get_version().is_http1_1()
            && ctx.get_response().get_headers().is_empty();
        let registry: &HealthRegistry = plugin.get_registry();
        if is_live {
            let draining: bool = registry.is_draining();
            let status_code: usize = HttpStatus::Ok.code();
            if can_use_prebuilt_wire {
                let wire: &[u8] = if draining {
                    &plugin.wire_live_draining
                } else {
                    &plugin.wire_up
                };
                ctx.get_mut_response().set_status_code(status_code);
                let _: Result<(), ResponseError> = stream.try_send(wire).await;
                return Status::Reject;
            }
            let body: &[u8] = if is_head {
                &[]
            } else if draining {
                JSON_LIVE_DRAINING
            } else {
                JSON_HEALTH_UP
            };
            let resp: &mut Response = ctx.get_mut_response();
            resp.set_status_code(status_code)
                .set_header(CONTENT_TYPE, APPLICATION_JSON)
                .set_header(CACHE_CONTROL, CACHE_CONTROL_NO_STORE)
                .set_body(body);
            let wire: Vec<u8> = resp.build();
            let _: Result<(), ResponseError> = stream.try_send(&wire).await;
            return Status::Reject;
        }
        if registry.is_draining() {
            let status_code: usize = HttpStatus::ServiceUnavailable.code();
            if can_use_prebuilt_wire {
                ctx.get_mut_response().set_status_code(status_code);
                let _: Result<(), ResponseError> =
                    stream.try_send(&plugin.wire_ready_draining).await;
                return Status::Reject;
            }
            let body: &[u8] = if is_head { &[] } else { JSON_READY_DRAINING };
            let resp: &mut Response = ctx.get_mut_response();
            resp.set_status_code(status_code)
                .set_header(CONTENT_TYPE, APPLICATION_JSON)
                .set_header(CACHE_CONTROL, CACHE_CONTROL_NO_STORE)
                .set_body(body);
            let wire: Vec<u8> = resp.build();
            let _: Result<(), ResponseError> = stream.try_send(&wire).await;
            return Status::Reject;
        }
        if registry.has_no_checks() {
            let status_code: usize = HttpStatus::Ok.code();
            if can_use_prebuilt_wire {
                ctx.get_mut_response().set_status_code(status_code);
                let _: Result<(), ResponseError> = stream.try_send(&plugin.wire_up).await;
                return Status::Reject;
            }
            let body: &[u8] = if is_head { &[] } else { JSON_HEALTH_UP };
            let resp: &mut Response = ctx.get_mut_response();
            resp.set_status_code(status_code)
                .set_header(CONTENT_TYPE, APPLICATION_JSON)
                .set_header(CACHE_CONTROL, CACHE_CONTROL_NO_STORE)
                .set_body(body);
            let wire: Vec<u8> = resp.build();
            let _: Result<(), ResponseError> = stream.try_send(&wire).await;
            return Status::Reject;
        }
        let snapshot: Arc<CachedHealthSnapshot> = registry
            .evaluate_snapshot(config.get_check_timeout_ms(), config.get_cache_ttl_ms())
            .await;
        if can_use_prebuilt_wire {
            ctx.get_mut_response().set_status_code(snapshot.status_code);
            let _: Result<(), ResponseError> = stream.try_send(&snapshot.http11_wire).await;
            return Status::Reject;
        }
        let body: &[u8] = if is_head { &[] } else { &snapshot.json_bytes };
        let resp: &mut Response = ctx.get_mut_response();
        resp.set_status_code(snapshot.status_code)
            .set_header(CONTENT_TYPE, APPLICATION_JSON)
            .set_header(CACHE_CONTROL, CACHE_CONTROL_NO_STORE)
            .set_body(body);
        let wire: Vec<u8> = resp.build();
        let _: Result<(), ResponseError> = stream.try_send(&wire).await;
        Status::Reject
    }
}
