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
