use super::*;

/// Global process-wide [`ShutdownPlugin`] singleton initialized via [`ShutdownPlugin::init`].
pub(crate) static SHUTDOWN_PLUGIN: OnceLock<ShutdownPlugin> = OnceLock::new();

/// Round-robin counter assigning collision-free thread-local shard indices across worker threads.
pub(crate) static NEXT_SHUTDOWN_SHARD: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Cached per-thread shard index (`usize::MAX` until lazily assigned once per thread).
    pub(crate) static LOCAL_SHUTDOWN_SHARD: Cell<usize> = const { Cell::new(usize::MAX) };
}
