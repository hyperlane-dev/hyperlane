use super::*;

/// Lookup callback returning already-parsed `.env` values by key.
pub(crate) type EnvLookup<'a> = dyn Fn(&str) -> Option<&'a str> + 'a;

/// Parsed `.env` value result alias.
pub(crate) type EnvValueResult = Result<String, EnvError>;
