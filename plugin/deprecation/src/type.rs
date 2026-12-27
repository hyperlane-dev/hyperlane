use super::*;

/// Result alias for `hyperlane-plugin-deprecation` operations.
pub type DeprecationResult<T> = Result<T, DeprecationError>;

/// Single-pass extracted `(matched_rule_slot, dynamic_state)` context attribute pair.
pub(crate) type DeprecationAttrPair = (Option<MatchedRuleSlot>, Option<ArcAnySendSync>);

/// Summary tuple `(dep_set, sun_set, link_set, skipped)` returned by lifecycle header injection.
pub(crate) type LifecycleApplyResult = (bool, bool, bool, u64);

/// Small flat linear exact-path rule buckets avoiding hash probing.
pub(crate) type ExactSmallBuckets = Box<[(Box<str>, Box<[usize]>)]>;
