use super::*;

/// Computes a thread-affine shard index from the caller's OS stack address without TLS or atomics.
///
/// # Returns
///
/// - `usize` - Shard index in `0..SHUTDOWN_SHARD_COUNT`.
#[inline(always)]
pub(crate) fn shutdown_shard_index() -> usize {
    let probe: u8 = 0;
    let addr: usize = (&probe as *const u8) as usize;
    let folded: u64 = ((addr >> 19) ^ (addr >> 21) ^ (addr >> 23)) as u64;
    let mixed: u64 = folded.wrapping_mul(SHARD_HASH_MUL);
    ((mixed >> 59) as usize) & (SHUTDOWN_SHARD_COUNT - 1)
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
    {
        if let Ok(mut sig) = signal(SignalKind::terminate()) {
            let _: Option<()> = sig.recv().await;
            return;
        }
    }
    pending::<()>().await;
}
