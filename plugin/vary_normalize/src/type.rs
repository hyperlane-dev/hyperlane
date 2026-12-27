use super::*;

/// Result of normalizing an outbound `Vary` header value: `(emitted_header, wildcard_collapsed, stripped_count, appended_count, static_fast_hit)`.
pub(crate) type VaryNormalizeOutcome = (Option<VaryEmittedValue>, bool, u64, u64, bool);

/// Parsed encoding acceptance mask and explicit exclusion mask `(accepted_mask, excluded_mask, wildcard_accepted, wildcard_excluded)`.
pub(crate) type ParsedEncodingMasks = (u8, u8, bool, bool);

/// Compiled encoding priority tuple `(order, len, supported_mask, is_default_order)`.
pub(crate) type CompiledEncodingOrder = ([u8; ENCODING_PRIORITY_SLOTS], usize, u8, bool);
