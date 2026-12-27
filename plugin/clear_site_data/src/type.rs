use super::*;

/// Type alias for an immutable boxed slice of compiled exact-path clear rules.
pub(crate) type ExactRuleList = Box<[CompiledClearRule]>;
