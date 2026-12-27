use super::*;

/// Lookup callback returning already-parsed `.env` values by key.
pub(crate) type EnvLookup<'a> = dyn Fn(&str) -> Option<&'a str> + 'a;

/// Parsed `.env` value result alias with zero-copy borrow support.
pub(crate) type EnvValueResult<'a> = Result<Cow<'a, str>, EnvError>;
