use super::*;

/// 256-bit byte membership bitmask (`4 x u64`) used as an `O(1)` first-byte prefix prefilter.
pub(crate) type ByteBitset256 = [u64; 4];

/// Result of resolving a request path: `(policy, bypassed, matched_rule, profile_name)`.
pub(crate) type ResolvedPathDecision<'a> = (DnsPrefetchControlPolicy, bool, bool, Option<&'a str>);

/// Result of inspecting response headers: `(present_mask, is_html_content_type)`.
pub(crate) type ResponseHeaderInspection = (u8, bool);
