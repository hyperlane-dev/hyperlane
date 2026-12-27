use super::*;

/// Returns a collision-free thread-local shard index assigned once round-robin per OS thread.
///
/// # Returns
///
/// - `usize` - Shard index in `0..SHUTDOWN_SHARD_COUNT`.
#[inline(always)]
pub(crate) fn shutdown_shard_index() -> usize {
    LOCAL_SHUTDOWN_SHARD.with(|cell: &Cell<usize>| {
        let idx: usize = cell.get();
        if idx < SHUTDOWN_SHARD_COUNT {
            return idx;
        }
        let assigned: usize =
            NEXT_SHUTDOWN_SHARD.fetch_add(1, Ordering::Relaxed) & (SHUTDOWN_SHARD_COUNT - 1);
        cell.set(assigned);
        assigned
    })
}

/// Issues a `SeqCst` fence and wakes graceful-drain waiters once a shard drains to zero during shutdown.
///
/// # Arguments
///
/// - `&ShutdownCore` - Shared coordinator core owning `drained_notify`.
#[cold]
#[inline(never)]
pub(crate) fn notify_drained_cold(core: &ShutdownCore) {
    fence(Ordering::SeqCst);
    core.drained_notify.notify_waiters();
}

/// Handles cold-path [`ShutdownGuard`] drops when shutdown is active or the coordinator has been dropped.
///
/// # Arguments
///
/// - `NonNull<ShutdownShard>` - Pointer to the intrusively reference-counted shard.
#[cold]
#[inline(never)]
pub(crate) fn drop_guard_cold(shard: NonNull<ShutdownShard>) {
    // SAFETY: Caller still holds 1 in-flight count on `shard`, preventing deallocation until `fetch_sub(1)`.
    let core: Arc<ShutdownCore> = unsafe { Arc::clone(&shard.as_ref().core) };
    let prev: usize = unsafe { shard.as_ref().state.fetch_sub(1, Ordering::Release) };
    if (prev & (SHUTDOWN_BIT | IN_FLIGHT_MASK)) == (SHUTDOWN_BIT | 1) {
        notify_drained_cold(&core);
    }
    if (prev & (COORDINATOR_ALIVE_BIT | IN_FLIGHT_MASK)) == 1 {
        fence(Ordering::Acquire);
        // SAFETY: Coordinator cleared `COORDINATOR_ALIVE_BIT` and this drop released the final guard.
        unsafe {
            let _: Box<ShutdownShard> = Box::from_raw(shard.as_ptr());
        }
    }
}

/// Allocates a cache-line-aligned intrusive [`ShutdownShard`] pointer initialized with `initial_state`.
///
/// # Arguments
///
/// - `usize` - Initial packed atomic shard state (must include [`COORDINATOR_ALIVE_BIT`]).
/// - `Arc<ShutdownCore>` - Shared coordinator core handle.
///
/// # Returns
///
/// - `NonNull<ShutdownShard>` - Owned intrusive shard pointer.
#[inline]
pub(crate) fn alloc_shutdown_shard(
    initial_state: usize,
    core: Arc<ShutdownCore>,
) -> NonNull<ShutdownShard> {
    let boxed: Box<ShutdownShard> = Box::new(ShutdownShard {
        state: AtomicUsize::new(initial_state),
        core,
    });
    // SAFETY: `Box::into_raw` always returns a non-null heap pointer.
    Box::into_non_null(boxed)
}

/// Awaits a registered Unix signal stream or remains pending on registration error.
///
/// # Arguments
///
/// - `io::Result<Signal>` - Signal registration outcome.
#[cfg(unix)]
pub(crate) async fn wait_unix_signal(sig: io::Result<Signal>) {
    match sig {
        Ok(mut stream) => {
            let _: Option<()> = stream.recv().await;
        }
        Err(_) => pending::<()>().await,
    }
}

/// Waits for Unix `SIGTERM` when enabled, or remains pending on non-Unix platforms or when disabled.
///
/// # Arguments
///
/// - `bool` - Whether `SIGTERM` handling is enabled.
pub(crate) async fn wait_sigterm(enabled: bool) {
    if !enabled {
        pending::<()>().await;
    }
    #[cfg(unix)]
    wait_unix_signal(signal(SignalKind::terminate())).await;
    #[cfg(not(unix))]
    pending::<()>().await;
}
