use super::*;

/// Borrowed GraphQL `query` string and optional flat scalar `variables` map from the fast POST extractor.
pub(crate) type FastGraphQlPostItem<'a> = (&'a str, Option<Map<String, Value>>);
