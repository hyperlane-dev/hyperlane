thread_local! {
    /// Per-thread unique non-zero tag used by [`H3ConnCell`] for zero-atomic same-thread access.
    pub(crate) static H3_THREAD_TAG: u8 = const { 0 };
}
