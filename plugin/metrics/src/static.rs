use super::*;

/// Global process-wide [`MetricsPlugin`] singleton initialized via [`MetricsPlugin::init`].
pub(crate) static METRICS_PLUGIN: OnceLock<MetricsPlugin> = OnceLock::new();

/// Monotonic counter assigning stable shard indices across worker threads.
pub(crate) static METRICS_NEXT_SHARD_ID: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Cached per-thread shard index into [`MetricsRegistryInner::builtin_shards`].
    pub(crate) static WORKER_METRICS_SHARD: Cell<usize> = const { Cell::new(usize::MAX) };
}
