use super::*;

/// Result alias returned by `hyperlane-plugin-mime-sniff-guard` compilation and initialization APIs.
pub type MimeSniffGuardResult<T> = Result<T, MimeSniffGuardError>;

/// Internal prefilter metadata `(mask, min_prefix_len, has_root_prefix)` for 256-bit prefix skipping.
pub(crate) type PrefixFilterMeta = ([u64; 4], usize, bool);

/// Internal exact-path partition `(small_slice, hash_map)`.
pub(crate) type ExactRulePartition = (Box<[(Box<str>, usize)]>, HashMapXxHash3_64<Box<str>, usize>);

/// Internal compiled frozen `415` wire frame pair `(full_frame, head_frame)`.
pub(crate) type FrozenWirePair = (Arc<[u8]>, Arc<[u8]>);

/// Internal policy resolution result `(policy_idx, matched_rule_name)`.
pub(crate) type ResolvedPolicy<'a> = (usize, &'a CompiledMimeSniffPolicy);
