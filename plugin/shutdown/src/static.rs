use super::*;

/// Global process-wide [`ShutdownPlugin`] singleton initialized via [`ShutdownPlugin::init`].
pub(crate) static SHUTDOWN_PLUGIN: OnceLock<ShutdownPlugin> = OnceLock::new();

/// Round-robin counter assigning collision-free thread-local shard indices across worker threads.
pub(crate) static NEXT_SHUTDOWN_SHARD: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Cached per-thread shard index assigned once round-robin per OS thread.
    pub(crate) static LOCAL_SHUTDOWN_SHARD: usize =
        NEXT_SHUTDOWN_SHARD.fetch_add(1, Ordering::Relaxed) & (SHUTDOWN_SHARD_COUNT - 1);
}
