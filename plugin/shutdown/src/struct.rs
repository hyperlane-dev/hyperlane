use super::*;

/// Configuration controlling graceful drain and OS signal handling for [`ShutdownCoordinator`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct ShutdownConfig {
    /// Maximum duration in milliseconds to wait for active in-flight guards to drain.
    #[get(type(copy))]
    pub(crate) drain_timeout_ms: u64,
    /// Maximum duration in milliseconds allowed for each individual [`ShutdownCallback`].
    #[get(type(copy))]
    pub(crate) callback_timeout_ms: u64,
    /// Whether `arm_signals` listens for `SIGINT` (`Ctrl-C`).
    #[get(type(copy))]
    pub(crate) handle_sigint: bool,
    /// Whether `arm_signals` listens for Unix `SIGTERM`.
    #[get(type(copy))]
    pub(crate) handle_sigterm: bool,
}

/// Summary report returned once a graceful shutdown sequence finishes.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct ShutdownReport {
    /// `true` when all tracked in-flight work drained before `drain_timeout_ms` elapsed.
    #[get(type(copy))]
    pub(crate) drained_cleanly: bool,
    /// Number of still-active guards remaining if the drain timed out (`0` when clean).
    #[get(type(copy))]
    pub(crate) remaining_in_flight: usize,
    /// Names of callbacks that completed within their timeout in execution order.
    pub(crate) completed_callbacks: Vec<String>,
    /// Names of callbacks that timed out.
    pub(crate) timed_out_callbacks: Vec<String>,
    /// Total elapsed shutdown duration in milliseconds.
    #[get(type(copy))]
    pub(crate) elapsed_ms: u64,
}

/// Thread-safe lock-free graceful shutdown and request-drain coordinator.
#[derive(Clone)]
pub struct ShutdownCoordinator {
    /// Shared coordinator state.
    pub(crate) inner: Arc<ShutdownCoordinatorInner>,
}

/// RAII guard representing one active unit of in-flight work tracked by [`ShutdownCoordinator`].
pub struct ShutdownGuard {
    /// Intrusively reference-counted pointer to the owning cache-line-isolated shard.
    pub(crate) shard: NonNull<ShutdownShard>,
}

/// Process-wide [`ShutdownPlugin`] singleton wrapping [`ShutdownCoordinator`].
#[derive(Clone)]
pub struct ShutdownPlugin {
    /// Shared process-wide shutdown coordinator.
    pub(crate) coordinator: ShutdownCoordinator,
}

/// Cold coordinator metadata, notifiers, and shutdown callbacks shared across all shards.
pub(crate) struct ShutdownCore {
    /// Active timeout and signal configuration.
    pub(crate) config: ShutdownConfig,
    /// `true` once [`ShutdownCoordinator::trigger`] has armed shutdown notifications.
    pub(crate) triggered: AtomicBool,
    /// `true` once `SHUTDOWN_BIT` has been propagated across all shards.
    pub(crate) shards_armed: AtomicBool,
    /// Notifier woken whenever shutdown is triggered.
    pub(crate) shutdown_notify: Notify,
    /// Notifier woken when any shard's in-flight count transitions down to `0` during shutdown.
    pub(crate) drained_notify: Notify,
    /// Ordered list of cleanup callbacks (executed in reverse LIFO order).
    pub(crate) callbacks: Vec<Arc<dyn ShutdownCallback>>,
}

/// Cache-line-isolated in-flight shard eliminating cross-core contention on state and coordinator refcounts.
#[repr(align(128))]
pub(crate) struct ShutdownShard {
    /// Packed atomic state: high bit = `SHUTDOWN_BIT`, bit 62 = `COORDINATOR_ALIVE_BIT`, low bits = local count.
    pub(crate) state: AtomicUsize,
    /// Back-pointer to the single heap-allocated [`ShutdownArena`] owning `core` and all shards.
    pub(crate) arena: NonNull<ShutdownArena>,
}

/// Single contiguous heap arena holding cold coordinator metadata and all 32 cache-aligned in-flight shards.
pub(crate) struct ShutdownArena {
    /// Shared cold metadata, notifiers, and shutdown callbacks.
    pub(crate) core: ShutdownCore,
    /// Intrusive ownership counter (`SHUTDOWN_SHARD_COUNT` initial shard owners plus active cold-drop pins).
    pub(crate) live_owners: AtomicUsize,
    /// 32-way cache-line-isolated in-flight shards stored inline to avoid 32 per-shard heap allocations.
    pub(crate) shards: [ShutdownShard; SHUTDOWN_SHARD_COUNT],
}

/// Shared lock-free interior state of [`ShutdownCoordinator`].
pub(crate) struct ShutdownCoordinatorInner {
    /// Pointer to the single contiguous [`ShutdownArena`] shared with active [`ShutdownGuard`] handles.
    pub(crate) arena: NonNull<ShutdownArena>,
}
