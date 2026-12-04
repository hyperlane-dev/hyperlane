/// Number of machine words reserved for stack-allocated inline hook futures.
pub(crate) const INLINE_FUTURE_WORDS: usize = 96;

/// Maximum path segment count stored inline on the stack during trie route matching.
pub(crate) const MAX_STACK_ROUTE_SEGS: usize = 16;

/// Maximum static child edges kept in a flat vector before promoting a trie node to hash lookup.
pub(crate) const SMALL_TRIE_STATIC_LIMIT: usize = 4;

/// Maximum static route count served via direct linear scan instead of hashing.
pub(crate) const SMALL_STATIC_ROUTE_LIMIT: usize = 8;
