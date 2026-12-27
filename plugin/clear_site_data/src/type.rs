use super::*;

/// Type alias for an immutable boxed slice of compiled exact-path clear rules.
pub(crate) type ExactRuleList = Box<[CompiledClearRule]>;

/// Type alias for the small flat linear exact-path rule slice.
pub(crate) type ExactRuleSmall = Box<[(Box<str>, ExactRuleList)]>;

/// Type alias for the hash-mapped exact-path rule table.
pub(crate) type ExactRuleMap = HashMap<Box<str>, ExactRuleList>;

/// Type alias for the partitioned `(small, map)` exact-path rule pair.
pub(crate) type ExactRulePartition = (ExactRuleSmall, ExactRuleMap);

/// Type alias for `(second_byte_mask, min_prefix_len, has_root_prefix)` path prefilter metadata.
pub(crate) type SecondBytePrefixFilter = ([u64; 4], usize, bool);

/// Type alias for `(mask, min_len, max_len, has_root)` exact-path prefilter metadata.
pub(crate) type ExactPathFilter = ([u64; 4], usize, usize, bool);

/// Type alias for single-pass `(matched_decision, dynamic_header)` context attribute lookup.
pub(crate) type ClearAttrPair<'a> = (Option<&'a MatchedClearDecision>, Option<&'a String>);
