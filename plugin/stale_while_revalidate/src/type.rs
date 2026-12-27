use super::*;

/// Result alias returned by `hyperlane-plugin-stale-while-revalidate` compilation and initialization APIs.
pub type SwrResult<T> = Result<T, SwrError>;

/// Internal prefilter metadata `(mask, min_prefix_len, has_root_prefix)` for 256-bit prefix skipping.
pub(crate) type PrefixFilterMeta = ([u64; 4], usize, bool);

/// Internal exact-path or extension partition `(small_slice, hash_map)`.
pub(crate) type RuleMapPartition = (Box<[(Box<str>, usize)]>, HashMapXxHash3_64<Box<str>, usize>);

/// Internal compiled response inspection result `(existing_cache_control, has_set_cookie)`.
pub(crate) type ResponseHeaderInspection<'a> = (Option<&'a str>, bool);
