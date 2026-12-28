use super::*;

/// Default construction for [`ShutdownConfig`].
impl Default for ShutdownConfig {
    /// Constructs a default [`ShutdownConfig`] with 30 s drain timeout and `SIGINT`/`SIGTERM` enabled.
    fn default() -> Self {
        Self {
            drain_timeout_ms: DEFAULT_SHUTDOWN_DRAIN_TIMEOUT_MS,
            callback_timeout_ms: DEFAULT_SHUTDOWN_CALLBACK_TIMEOUT_MS,
            handle_sigint: true,
            handle_sigterm: true,
        }
    }
}

/// Inherent builders for [`ShutdownConfig`].
impl ShutdownConfig {
    /// Sets the maximum in-flight drain timeout in milliseconds.
    ///
    /// # Arguments
    ///
    /// - `u64` - Drain timeout in milliseconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_drain_timeout_ms(mut self, drain_timeout_ms: u64) -> Self {
        self.set_drain_timeout_ms(drain_timeout_ms);
        self
    }

    /// Sets the maximum timeout for each [`ShutdownCallback`] in milliseconds.
    ///
    /// # Arguments
    ///
    /// - `u64` - Per-callback timeout in milliseconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_callback_timeout_ms(mut self, callback_timeout_ms: u64) -> Self {
        self.set_callback_timeout_ms(callback_timeout_ms);
        self
    }
}

// SAFETY: `ShutdownGuard` synchronizes shard lifetime and state via atomic operations.
unsafe impl Send for ShutdownGuard {}

// SAFETY: `ShutdownGuard` holds an immutable pointer to an atomically synchronized `ShutdownShard`.
unsafe impl Sync for ShutdownGuard {}

// SAFETY: `ShutdownCoordinatorInner` synchronizes all shard accesses via atomics.
unsafe impl Send for ShutdownCoordinatorInner {}

// SAFETY: `ShutdownCoordinatorInner` synchronizes all shard accesses via atomics.
unsafe impl Sync for ShutdownCoordinatorInner {}

/// Releases coordinator ownership of every intrusive shard when the last [`ShutdownCoordinator`] drops.
impl Drop for ShutdownCoordinatorInner {
    /// Clears [`COORDINATOR_ALIVE_BIT`] on each shard and frees the arena once zero shard owners remain.
    fn drop(&mut self) {
        let Self { arena } = *self;
        // SAFETY: Coordinator owns `COORDINATOR_ALIVE_BIT` on every shard in `arena` until cleared below.
        let arena_ref: &ShutdownArena = unsafe { arena.as_ref() };
        let mut released: usize = 0;
        for shard in &arena_ref.shards {
            let prev: usize = shard
                .state
                .fetch_and(!COORDINATOR_ALIVE_BIT, Ordering::AcqRel);
            if (prev & (IN_FLIGHT_MASK | DRAIN_OWNER_BIT)) == 0 {
                released += 1;
            }
        }
        if arena_ref.live_owners.fetch_sub(released, Ordering::AcqRel) == released {
            // SAFETY: No active `ShutdownGuard` or drain notifier remains referencing `arena`.
            unsafe {
                let _: Box<ShutdownArena> = Box::from_raw(arena.as_ptr());
            }
        }
    }
}

/// Drop implementation for [`ShutdownGuard`].
impl Drop for ShutdownGuard {
    /// Decrements the owning shard's lock-free in-flight counter with a single unconditional `fetch_sub`.
    #[inline(always)]
    fn drop(&mut self) {
        let Self { shard } = *self;
        // SAFETY: Active `ShutdownGuard` keeps `shard` and its owning arena alive until count is decremented.
        let shard_ref: &ShutdownShard = unsafe { shard.as_ref() };
        let prev: usize = shard_ref.state.fetch_sub(1, Ordering::Release);
        if (prev & (SHUTDOWN_BIT | COORDINATOR_ALIVE_BIT)) != COORDINATOR_ALIVE_BIT {
            drop_guard_cold(shard, prev);
        }
    }
}

/// Default construction for [`ShutdownCoordinator`].
impl Default for ShutdownCoordinator {
    /// Constructs a default [`ShutdownCoordinator`].
    fn default() -> Self {
        Self::new(ShutdownConfig::default())
    }
}

/// Inherent implementation of [`ShutdownCoordinator`].
impl ShutdownCoordinator {
    /// Creates a new [`ShutdownCoordinator`] governed by `config`.
    ///
    /// # Arguments
    ///
    /// - `ShutdownConfig` - Drain timeout and signal handling settings.
    ///
    /// # Returns
    ///
    /// - `Self` - Ready shutdown coordinator.
    pub fn new(config: ShutdownConfig) -> Self {
        let core: ShutdownCore = ShutdownCore {
            config,
            triggered: AtomicBool::new(false),
            shards_armed: AtomicBool::new(false),
            shutdown_notify: Notify::new(),
            drained_notify: Notify::new(),
            callbacks: Vec::new(),
        };
        let arena: NonNull<ShutdownArena> = alloc_shutdown_arena(core, COORDINATOR_ALIVE_BIT, 0);
        Self {
            inner: Arc::new(ShutdownCoordinatorInner { arena }),
        }
    }

    /// Registers an async [`ShutdownCallback`] executed in LIFO order during shutdown.
    ///
    /// # Arguments
    ///
    /// - `C` - Concrete [`ShutdownCallback`] implementation.
    ///
    /// # Returns
    ///
    /// - `Self` - New coordinator handle including the registered callback.
    pub fn with_callback<C>(self, callback: C) -> Self
    where
        C: ShutdownCallback,
    {
        let in_flight_count: usize = self.in_flight();
        let Self { inner } = self;
        // SAFETY: `inner` keeps `arena` alive for the duration of this call.
        let prev_core: &ShutdownCore = unsafe { &inner.arena.as_ref().core };
        let mut callbacks: Vec<Arc<dyn ShutdownCallback>> = prev_core.callbacks.clone();
        callbacks.push(Arc::new(callback));
        let already_triggered: bool = prev_core.triggered.load(Ordering::Acquire);
        let core: ShutdownCore = ShutdownCore {
            config: prev_core.config.clone(),
            triggered: AtomicBool::new(already_triggered),
            shards_armed: AtomicBool::new(already_triggered),
            shutdown_notify: Notify::new(),
            drained_notify: Notify::new(),
            callbacks,
        };
        let base_bits: usize =
            COORDINATOR_ALIVE_BIT | if already_triggered { SHUTDOWN_BIT } else { 0 };
        let arena: NonNull<ShutdownArena> = alloc_shutdown_arena(core, base_bits, in_flight_count);
        Self {
            inner: Arc::new(ShutdownCoordinatorInner { arena }),
        }
    }

    /// Returns the active [`ShutdownConfig`].
    ///
    /// # Returns
    ///
    /// - `&ShutdownConfig` - Active configuration.
    #[inline(always)]
    pub fn get_config(&self) -> &ShutdownConfig {
        let Self { inner } = self;
        // SAFETY: `&self` keeps `inner.arena` valid.
        unsafe { &inner.arena.as_ref().core.config }
    }

    /// Reports whether shutdown has been triggered.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` once shutdown has started.
    #[inline(always)]
    pub fn is_shutting_down(&self) -> bool {
        let Self { inner } = self;
        // SAFETY: `&self` keeps `inner.arena` valid.
        unsafe {
            inner
                .arena
                .as_ref()
                .core
                .shards_armed
                .load(Ordering::Acquire)
        }
    }

    /// Returns the current number of active [`ShutdownGuard`] instances across all shards.
    ///
    /// # Returns
    ///
    /// - `usize` - In-flight guard count.
    #[inline]
    pub fn in_flight(&self) -> usize {
        let Self { inner } = self;
        // SAFETY: `&self` keeps `COORDINATOR_ALIVE_BIT` set on all shards inside `arena`.
        let shards: &[ShutdownShard; SHUTDOWN_SHARD_COUNT] =
            unsafe { &inner.arena.as_ref().shards };
        let mut total: usize = 0;
        for shard in shards {
            let state: usize = shard.state.load(Ordering::Acquire);
            total = total.saturating_add(state & IN_FLIGHT_MASK);
        }
        total
    }

    /// Acquires a lock-free RAII [`ShutdownGuard`] on the caller's thread-affine shard if shutdown has not yet started.
    ///
    /// # Returns
    ///
    /// - `Option<ShutdownGuard>` - Active guard, or `None` once shutdown has been triggered.
    #[inline(always)]
    pub fn enter(&self) -> Option<ShutdownGuard> {
        let Self { inner } = self;
        // SAFETY: `&self` guarantees `COORDINATOR_ALIVE_BIT` keeps `inner.arena` valid.
        let arena: &ShutdownArena = unsafe { inner.arena.as_ref() };
        let shard: &ShutdownShard = &arena.shards[shutdown_shard_index()];
        let prev: usize = shard.state.fetch_add(1, Ordering::Relaxed);
        if (prev & SHUTDOWN_BIT) != 0 {
            let undo: usize = shard.state.fetch_sub(1, Ordering::Release);
            if (undo & (SHUTDOWN_BIT | IN_FLIGHT_MASK)) == (SHUTDOWN_BIT | 1) {
                notify_drained_cold(&arena.core);
                let _: usize = shard.state.fetch_and(!DRAIN_OWNER_BIT, Ordering::AcqRel);
            }
            return None;
        }
        Some(ShutdownGuard {
            shard: NonNull::from(shard),
        })
    }

    /// Triggers shutdown immediately across all shards and wakes all tasks awaiting [`ShutdownCoordinator::wait_triggered`].
    pub fn trigger(&self) {
        let Self { inner } = self;
        // SAFETY: `&self` keeps `inner.arena` valid.
        let arena: &ShutdownArena = unsafe { inner.arena.as_ref() };
        if arena.core.shards_armed.load(Ordering::Acquire) {
            return;
        }
        let mut total_in_flight: usize = 0;
        for shard in &arena.shards {
            let mut prev_active: usize = 0;
            let _: Result<usize, usize> =
                shard
                    .state
                    .try_update(Ordering::AcqRel, Ordering::Acquire, |cur: usize| {
                        prev_active = cur & IN_FLIGHT_MASK;
                        let bits: usize = if prev_active > 0 {
                            SHUTDOWN_BIT | DRAIN_OWNER_BIT
                        } else {
                            SHUTDOWN_BIT
                        };
                        Some(cur | bits)
                    });
            total_in_flight = total_in_flight.saturating_add(prev_active);
        }
        arena.core.shards_armed.store(true, Ordering::Release);
        arena.core.triggered.store(true, Ordering::Release);
        arena.core.shutdown_notify.notify_waiters();
        if total_in_flight == 0 {
            arena.core.drained_notify.notify_waiters();
        }
    }

    /// Waits asynchronously until [`ShutdownCoordinator::trigger`] is invoked.
    pub async fn wait_triggered(&self) {
        let Self { inner } = self;
        // SAFETY: `&self` keeps `inner.arena` valid across this async method borrow.
        let core: &ShutdownCore = unsafe { &inner.arena.as_ref().core };
        let mut notified: Pin<&mut Notified<'_>> = pin!(core.shutdown_notify.notified());
        notified.as_mut().enable();
        if core.triggered.load(Ordering::Acquire) {
            return;
        }
        notified.await;
    }

    /// Executes full graceful drain, runs registered callbacks in LIFO order, and optionally stops `control`.
    ///
    /// # Arguments
    ///
    /// - `Option<ServerControlHook>` - Optional Hyperlane server control hook to shut down cleanly.
    ///
    /// # Returns
    ///
    /// - `ShutdownReport` - Detailed drain and callback outcome summary.
    pub async fn execute_shutdown(&self, control: Option<ServerControlHook>) -> ShutdownReport {
        let Self { inner } = self;
        // SAFETY: `&self` keeps `inner.arena` valid across this async method borrow.
        let core: &ShutdownCore = unsafe { &inner.arena.as_ref().core };
        let started: Instant = Instant::now();
        self.trigger();
        let drain_budget: Duration = Duration::from_millis(core.config.get_drain_timeout_ms());
        let drained_cleanly: bool = if self.in_flight() == 0 {
            true
        } else {
            timeout(drain_budget, async {
                loop {
                    let mut notified: Pin<&mut Notified<'_>> = pin!(core.drained_notify.notified());
                    notified.as_mut().enable();
                    fence(Ordering::SeqCst);
                    if self.in_flight() == 0 {
                        break;
                    }
                    notified.await;
                }
            })
            .await
            .is_ok()
        };
        let remaining_in_flight: usize = self.in_flight();
        let cb_budget: Duration =
            Duration::from_millis(core.config.get_callback_timeout_ms().max(1));
        let mut completed_callbacks: Vec<String> = Vec::with_capacity(core.callbacks.len());
        let mut timed_out_callbacks: Vec<String> = Vec::new();
        for callback in core.callbacks.iter().rev() {
            let name: String = callback.name().to_owned();
            if timeout(cb_budget, callback.on_shutdown()).await.is_ok() {
                completed_callbacks.push(name);
            } else {
                timed_out_callbacks.push(name);
            }
        }
        if let Some(hook) = control {
            hook.shutdown().await;
        }
        ShutdownReport {
            drained_cleanly,
            remaining_in_flight,
            completed_callbacks,
            timed_out_callbacks,
            elapsed_ms: started.elapsed().as_millis() as u64,
        }
    }

    /// Arms a background Tokio task waiting for OS signals or manual [`ShutdownCoordinator::trigger`] to stop `control`.
    ///
    /// # Arguments
    ///
    /// - `ServerControlHook` - Hyperlane server control hook returned by `Server::run`.
    ///
    /// # Returns
    ///
    /// - `JoinHandle<ShutdownReport>` - Join handle resolving to the [`ShutdownReport`] once shutdown completes.
    pub fn arm_signals(&self, control: ServerControlHook) -> JoinHandle<ShutdownReport> {
        let coordinator: Self = self.clone();
        spawn(async move {
            let handle_sigint: bool = coordinator.get_config().get_handle_sigint();
            let handle_sigterm: bool = coordinator.get_config().get_handle_sigterm();
            select! {
                _ = coordinator.wait_triggered() => {}
                _ = ctrl_c(), if handle_sigint => {}
                _ = wait_sigterm(handle_sigterm) => {}
            }
            coordinator.execute_shutdown(Some(control)).await
        })
    }
}

/// Inherent implementation of [`ShutdownPlugin`].
impl ShutdownPlugin {
    /// Initializes the global [`ShutdownPlugin`] once with `coordinator`.
    ///
    /// # Arguments
    ///
    /// - `ShutdownCoordinator` - Configured graceful shutdown coordinator.
    ///
    /// # Returns
    ///
    /// - `&'static Self` - Reference to the initialized global plugin.
    pub fn init(coordinator: ShutdownCoordinator) -> &'static Self {
        SHUTDOWN_PLUGIN.get_or_init(|| Self { coordinator })
    }

    /// Returns the initialized global [`ShutdownPlugin`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<&'static Self>` - Reference to the global plugin, or `None`.
    #[inline(always)]
    pub fn get() -> Option<&'static Self> {
        SHUTDOWN_PLUGIN.get()
    }

    /// Returns the shared [`ShutdownCoordinator`].
    ///
    /// # Returns
    ///
    /// - `&ShutdownCoordinator` - Active shutdown coordinator.
    #[inline(always)]
    pub fn get_coordinator(&self) -> &ShutdownCoordinator {
        &self.coordinator
    }
}
