use super::*;

/// Type alias for an immutable boxed slice of compiled exact-path clear rules.
pub(crate) type ExactRuleList = Box<[CompiledClearRule]>;

/// Type alias for the small flat linear exact-path rule slice.
pub(crate) type ExactRuleSmall = Box<[(Box<str>, ExactRuleList)]>;

/// Type alias for the hash-mapped exact-path rule table.
pub(crate) type ExactRuleMap = HashMap<Box<str>, ExactRuleList>;

/// Type alias for the partitioned `(small, map)` exact-path rule pair.
pub(crate) type ExactRulePartition = (ExactRuleSmall, ExactRuleMap);
