use super::*;

/// 256-bit byte membership bitmask (`4 x u64`) used as an `O(1)` first-byte prefix prefilter.
pub(crate) type ByteBitset256 = [u64; 4];

/// Result of resolving a request path: `(policy, bypassed, matched_rule)`.
pub(crate) type ResolvedCanonicalPolicy<'a> = (&'a CompiledCanonicalPolicy, bool, bool);

/// Result of inspecting outbound response headers: `(has_link, has_canonical_rel, content_type_class)`.
pub(crate) type ResponseLinkInspection = (bool, bool, u8);
