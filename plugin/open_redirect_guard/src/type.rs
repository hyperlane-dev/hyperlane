use super::*;

/// Result alias for `hyperlane-plugin-open-redirect-guard` compilation and initialization APIs.
pub(crate) type OpenRedirectGuardResult<T> = Result<T, OpenRedirectGuardError>;

/// Compiled exact string storage pair `(linear_small, hash_set_opt)`.
pub(crate) type CompiledStringSet = (Box<[Box<str>]>, Option<HashSetXxHash3_64<String>>);

/// Prebuilt prefix prefilter pair `(first_byte_mask, has_root_entry)`.
pub(crate) type PrefixFilterMask = ([u64; 4], bool);

/// Structured HTTP rejection metadata `(status_code, reason_body)` for H2/H3 fallback responses.
pub(crate) type RejectionMeta = (usize, &'static str);

/// Target validation result returning `Ok(())` or the specific [`OpenRedirectViolation`].
pub(crate) type TargetValidationResult = Result<(), OpenRedirectViolation>;

/// Normalized allowed-host pattern `(lowercase_host_or_dot_suffix, is_wildcard)`.
pub(crate) type NormalizedHostPattern = (String, bool);
