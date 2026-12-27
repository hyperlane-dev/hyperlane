use super::*;

/// Result alias returned by `hyperlane-plugin-accept-patch` compilation and initialization APIs.
pub type AcceptPatchResult<T> = Result<T, AcceptPatchError>;

/// Internal prefilter metadata `(mask, min_prefix_len, has_root_prefix)` for 256-bit prefix skipping.
pub(crate) type PrefixFilterMeta = ([u64; 4], usize, bool);

/// Internal exact-path prefilter metadata `(mask, min_len, max_len, has_root)` for 256-bit exact skipping.
pub(crate) type ExactFilterMeta = ([u64; 4], usize, usize, bool);

/// Internal policy resolution result `(policy_idx, matched_override)`.
pub(crate) type PolicyLookupResult = (usize, bool);

/// Internal compiled wire frames tuple `(wire_415_full, wire_415_head, wire_204_options)`.
pub(crate) type CompiledWireFrames = (Arc<[u8]>, Arc<[u8]>, Arc<[u8]>);

/// Internal exact-path partition `(small_slice, hash_map)`.
pub(crate) type ExactPolicyPartition =
    (Box<[(Box<str>, usize)]>, HashMapXxHash3_64<Box<str>, usize>);

/// Internal compiled media-type list `(normalized_slice, frozen_header)`.
pub(crate) type CompiledMediaTypes = (Box<[Box<str>]>, Option<Box<str>>);
