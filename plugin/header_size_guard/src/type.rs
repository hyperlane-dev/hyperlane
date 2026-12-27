use super::*;

/// Result alias for `hyperlane-plugin-header-size-guard` configuration and initialization APIs.
pub(crate) type HeaderSizeGuardResult<T> = Result<T, HeaderSizeGuardError>;

/// Compiled exact-exclusion storage pair `(linear_small, hash_set_opt)`.
pub(crate) type CompiledStringSet = (Box<[Box<str>]>, Option<HashSetXxHash3_64<String>>);

/// Prebuilt prefix prefilter pair `(first_byte_mask, has_root_entry)`.
pub(crate) type PrefixFilterMask = ([u64; 4], bool);

/// Structured HTTP error metadata `(status_code, reason_body)` for protocol fallback responses.
pub(crate) type RejectionMeta = (usize, &'static str);
