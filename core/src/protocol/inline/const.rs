/// Number of machine words reserved for stack-allocated inline hook futures.
pub(crate) const INLINE_FUTURE_WORDS: usize = 96;

/// Maximum static route count served via direct linear scan instead of hashing.
pub(crate) const SMALL_STATIC_ROUTE_LIMIT: usize = 8;
