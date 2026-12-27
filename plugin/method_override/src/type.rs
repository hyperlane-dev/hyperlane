use super::*;

/// Result alias for `hyperlane-plugin-method-override` configuration and initialization APIs.
pub(crate) type MethodOverrideResult<T> = Result<T, MethodOverrideError>;

/// Extracted override candidate `(raw_value, source)` borrowed directly from the incoming request.
pub(crate) type ExtractedCandidate<'a> = (&'a str, MethodOverrideSource);

/// Compiled exact-exclusion storage pair `(linear_small, hash_set_opt)`.
pub(crate) type CompiledExclusions = (Box<[Box<str>]>, Option<HashSetXxHash3_64<String>>);

/// Compiled 256-bit second-byte prefix prefilter `(mask, min_len, has_root)`.
pub(crate) type SecondBytePrefixFilter = ([u64; 4], usize, bool);
