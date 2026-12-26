use super::*;

/// Monotonic generator assigning unique non-zero thread tags for [`H3ConnCell`].
pub(crate) static H3_THREAD_TAG_COUNTER: AtomicUsize = AtomicUsize::new(1);

thread_local! {
    /// Per-thread unique non-zero tag used by [`H3ConnCell`] for zero-atomic same-thread access.
    pub(crate) static H3_THREAD_TAG: usize =
        H3_THREAD_TAG_COUNTER.fetch_add(1, sync::atomic::Ordering::Relaxed);
}
