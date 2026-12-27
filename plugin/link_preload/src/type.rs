use super::*;

/// Type alias for a precompiled list of frozen RFC 8288 link fragments.
pub(crate) type FrozenLinkList = Box<[Arc<str>]>;

/// Type alias for the small flat linear exact-path link rule slice.
pub(crate) type ExactLinkSmall = Box<[(Box<str>, CompiledLinkSet)]>;

/// Type alias for the hash-mapped exact-path link rule table.
pub(crate) type ExactLinkMap = HashMap<Box<str>, CompiledLinkSet>;

/// Type alias for the partitioned `(small, map)` exact-path link rule pair.
pub(crate) type ExactLinkPartition = (ExactLinkSmall, ExactLinkMap);

/// Type alias for `(second_byte_mask, min_prefix_len, has_root_prefix)` path prefilter metadata.
pub(crate) type SecondBytePrefixFilter = ([u64; 4], usize, bool);

/// Type alias for single-pass `(existing_link, content_type)` response header lookup.
pub(crate) type ResponseLinkCtPair<'a> = (Option<&'a str>, Option<&'a str>);
