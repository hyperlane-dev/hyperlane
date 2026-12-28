use super::*;

/// Returns a collision-free thread-local shard index assigned once round-robin per OS thread.
///
/// # Returns
///
/// - `usize` - Shard index in `0..SHUTDOWN_SHARD_COUNT`.
#[inline(always)]
pub(crate) fn shutdown_shard_index() -> usize {
    LOCAL_SHUTDOWN_SHARD.with(|idx: &usize| *idx)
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

/// Handles cold-path [`ShutdownGuard`] drops after `fetch_sub(1)` when shutdown is active or the coordinator dropped.
///
/// # Arguments
///
/// - `NonNull<ShutdownShard>` - Pointer to the intrusively reference-counted shard.
/// - `usize` - Shard state word observed immediately prior to decrementing the in-flight count.
#[cold]
#[inline(never)]
pub(crate) fn drop_guard_cold(shard: NonNull<ShutdownShard>, prev: usize) {
    if (prev & IN_FLIGHT_MASK) != 1 {
        return;
    }
    fence(Ordering::Acquire);
    // SAFETY: Either `DRAIN_OWNER_BIT` pins the arena (`SHUTDOWN_BIT != 0`) or coordinator dropped
    // while `IN_FLIGHT_MASK >= 1` and left this shard's `live_owners` reference intact.
    let shard_ref: &ShutdownShard = unsafe { shard.as_ref() };
    let arena_ptr: NonNull<ShutdownArena> = shard_ref.arena;
    let arena: &ShutdownArena = unsafe { arena_ptr.as_ref() };
    let mut coord_gone: bool = (prev & COORDINATOR_ALIVE_BIT) == 0;
    if (prev & SHUTDOWN_BIT) != 0 {
        notify_drained_cold(&arena.core);
        let after: usize = shard_ref
            .state
            .fetch_and(!DRAIN_OWNER_BIT, Ordering::AcqRel);
        coord_gone = (after & COORDINATOR_ALIVE_BIT) == 0;
    }
    if coord_gone && arena.live_owners.fetch_sub(1, Ordering::AcqRel) == 1 {
        // SAFETY: Coordinator released all other shard owners and this is the final reference to `arena_ptr`.
        unsafe {
            let _: Box<ShutdownArena> = Box::from_raw(arena_ptr.as_ptr());
        }
    }
}

/// Allocates a single contiguous [`ShutdownArena`] containing `core` and all 32 cache-aligned shards.
///
/// # Arguments
///
/// - `ShutdownCore` - Initialized cold coordinator metadata and callback list.
/// - `usize` - Base atomic state bits written to every shard (must include [`COORDINATOR_ALIVE_BIT`]).
/// - `usize` - Initial carried in-flight count placed in shard 0.
///
/// # Returns
///
/// - `NonNull<ShutdownArena>` - Owned intrusive arena pointer with every shard linked back to it.
#[inline]
pub(crate) fn alloc_shutdown_arena(
    core: ShutdownCore,
    base_bits: usize,
    initial_in_flight: usize,
) -> NonNull<ShutdownArena> {
    let mut boxed: Box<ShutdownArena> = Box::new(ShutdownArena {
        core,
        live_owners: AtomicUsize::new(SHUTDOWN_SHARD_COUNT),
        shards: from_fn(|idx: usize| ShutdownShard {
            state: AtomicUsize::new(if idx == 0 {
                base_bits | initial_in_flight
            } else {
                base_bits
            }),
            arena: NonNull::dangling(),
        }),
    });
    let arena_ptr: NonNull<ShutdownArena> = NonNull::from(boxed.as_mut());
    for shard in &mut boxed.shards {
        shard.arena = arena_ptr;
    }
    // SAFETY: `Box::into_non_null` preserves the heap address referenced by `arena_ptr`.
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
