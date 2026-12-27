use super::*;

/// Result alias for `hyperlane-plugin-x-robots-tag` compilation and initialization APIs.
pub(crate) type XRobotsTagResult<T> = Result<T, XRobotsTagError>;

/// Compiled exact string storage pair `(linear_small, hash_set_opt)`.
pub(crate) type CompiledStringSet = (Box<[Box<str>]>, Option<HashSetXxHash3_64<String>>);

/// Prebuilt prefix prefilter tuple `(first_byte_mask, has_root_entry, min_len)`.
pub(crate) type PrefixFilterMeta = ([u64; 4], bool, usize);

/// Prebuilt extension suffix prefilter tuple `(last_byte_mask, min_ext_len)`.
pub(crate) type ExtensionFilterMeta = ([u64; 4], usize);
