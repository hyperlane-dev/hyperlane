use super::*;

/// Global process-wide [`ConcurrencyPlugin`] singleton initialized via [`ConcurrencyPlugin::init`].
pub(crate) static CONCURRENCY_PLUGIN: OnceLock<ConcurrencyPlugin> = OnceLock::new();

/// Shared preallocated `503` shed marker avoiding per-shed `Arc::new` allocation.
pub(crate) static CONCURRENCY_SHED_TOKEN: OnceLock<ArcAnySendSync> = OnceLock::new();

/// Round-robin counter assigning each thread a distinct cache-line counter stripe.
pub(crate) static CONCURRENCY_NEXT_STRIPE: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Per-thread stripe index (`0..COUNTER_STRIPE_COUNT`) avoiding global counter contention.
    pub(crate) static CONCURRENCY_THREAD_STRIPE: usize =
        CONCURRENCY_NEXT_STRIPE.fetch_add(1, Ordering::Relaxed) & (COUNTER_STRIPE_COUNT - 1);
    /// Single-slot lock-free thread-local cache for the most recently recycled `Arc<ConcurrencyPermitInner>`.
    pub(crate) static PERMIT_INNER_FAST: Cell<Option<Arc<ConcurrencyPermitInner>>> =
        const { Cell::new(None) };
    /// Per-thread free list of unique `Arc<ConcurrencyPermitInner>` allocations.
    pub(crate) static PERMIT_INNER_POOL: RefCell<Vec<Arc<ConcurrencyPermitInner>>> =
        const { RefCell::new(Vec::new()) };
    /// Single-slot lock-free thread-local cache for the most recently recycled `(map_key, Arc<ConcurrencyPermit>)`.
    pub(crate) static PERMIT_ATTR_FAST: Cell<Option<(String, Arc<ConcurrencyPermit>)>> =
        const { Cell::new(None) };
    /// Per-thread free list of `(map_key, Arc<ConcurrencyPermit>)` entries for zero-alloc hooks.
    pub(crate) static PERMIT_ATTR_POOL: RefCell<Vec<(String, Arc<ConcurrencyPermit>)>> =
        const { RefCell::new(Vec::new()) };
}
