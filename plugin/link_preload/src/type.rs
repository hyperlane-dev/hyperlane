use super::*;

/// Type alias for a precompiled list of frozen RFC 8288 link fragments.
pub(crate) type FrozenLinkList = Box<[Arc<str>]>;
