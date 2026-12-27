use super::*;

/// Global process-wide [`GraphqlPlugin`] singleton.
pub(crate) static GRAPHQL_PLUGIN: OnceLock<GraphqlPlugin> = OnceLock::new();

/// Shared immutable empty GraphQL variables map eliminating per-request allocations.
pub(crate) static EMPTY_GRAPHQL_VARS: OnceLock<Arc<Map<String, Value>>> = OnceLock::new();

/// Shared immutable empty GraphQL arguments map eliminating per-field allocations.
pub(crate) static EMPTY_GRAPHQL_ARGS: OnceLock<Arc<BTreeMap<String, Value>>> = OnceLock::new();

/// Monotonic identifier assigning each [`GraphqlAstCache`] instance a unique L1 TLS cache namespace.
pub(crate) static NEXT_GRAPHQL_CACHE_ID: AtomicU64 = AtomicU64::new(1);

thread_local! {
    /// Per-thread reusable HTTP/1.1 GraphQL wire buffer pool eliminating per-request allocations.
    pub(crate) static GRAPHQL_WIRE_BUF_POOL: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };

    /// Per-thread lock-free 2-slot L1 AST cache bypassing sharded `RwLock` acquisition on hot queries.
    pub(crate) static GRAPHQL_AST_L1_CACHE: RefCell<GraphqlAstL1Cache> =
        const { RefCell::new(GraphqlAstL1Cache { slots: [None, None], next_slot: 0 }) };
}
