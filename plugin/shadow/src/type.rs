use super::*;

/// Compiled exact-path exclusion representation (linear small slice + optional `XxHash3_64` set).
pub(crate) type CompiledExcludePaths = (Box<[String]>, Option<HashSetXxHash3_64<String>>);

/// Compiled required header filter rule `(lowercase_name, optional_exact_value)`.
pub(crate) type CompiledHeaderFilter = (String, Option<String>);
