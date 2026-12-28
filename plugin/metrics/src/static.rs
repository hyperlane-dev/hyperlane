use super::*;

/// Global process-wide [`MetricsPlugin`] singleton initialized via [`MetricsPlugin::init`].
pub(crate) static METRICS_PLUGIN: OnceLock<MetricsPlugin> = OnceLock::new();

/// Monotonic counter assigning stable shard indices across worker threads.
pub(crate) static METRICS_NEXT_SHARD_ID: AtomicUsize = AtomicUsize::new(0);

/// Frozen HTTP/1.1 `401 Unauthorized` wire response for unauthenticated `/metrics` scrapes.
pub(crate) static METRICS_WIRE_401: OnceLock<Box<[u8]>> = OnceLock::new();

/// Frozen HTTP/1.1 `200 OK` header-only wire response for `HEAD /metrics` scrapes.
pub(crate) static METRICS_WIRE_200_HEAD: OnceLock<Box<[u8]>> = OnceLock::new();

thread_local! {
    /// Cached per-thread shard index into [`MetricsRegistryInner::builtin_shards`].
    pub(crate) static WORKER_METRICS_SHARD: usize =
        METRICS_NEXT_SHARD_ID.fetch_add(1, Ordering::Relaxed) & METRICS_SHARD_MASK;
    /// Per-thread reusable HTTP/1.1 Prometheus wire buffer pool avoiding per-scrape allocations.
    pub(crate) static METRICS_WIRE_BUF_POOL: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}
