use super::*;

/// Global process-wide [`GraphqlPlugin`] singleton.
pub(crate) static GRAPHQL_PLUGIN: OnceLock<GraphqlPlugin> = OnceLock::new();

/// Shared immutable empty GraphQL variables map eliminating per-request allocations.
pub(crate) static EMPTY_GRAPHQL_VARS: OnceLock<Arc<Map<String, Value>>> = OnceLock::new();

/// Shared immutable empty GraphQL arguments map eliminating per-field allocations.
pub(crate) static EMPTY_GRAPHQL_ARGS: OnceLock<Arc<BTreeMap<String, Value>>> = OnceLock::new();

thread_local! {
    /// Per-thread reusable HTTP/1.1 GraphQL wire buffer pool eliminating per-request allocations.
    pub(crate) static GRAPHQL_WIRE_BUF_POOL: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
}
