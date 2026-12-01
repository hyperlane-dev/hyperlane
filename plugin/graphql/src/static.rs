use super::*;

/// Global process-wide [`GraphqlPlugin`] singleton.
pub(crate) static GRAPHQL_PLUGIN: OnceLock<GraphqlPlugin> = OnceLock::new();
