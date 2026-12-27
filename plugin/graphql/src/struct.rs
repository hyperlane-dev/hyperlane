use super::*;

/// Parsed GraphQL field selection with optional alias, arguments, and nested sub-selections.
#[derive(Clone, Debug, Eq, Getter, PartialEq)]
pub struct FieldSelection {
    /// Optional response key alias (`alias: name`).
    pub(crate) alias: Option<String>,
    /// Canonical schema field name.
    pub(crate) name: String,
    /// Resolved argument values.
    pub(crate) arguments: BTreeMap<String, Value>,
    /// Nested sub-field selections.
    pub(crate) sub_fields: Vec<FieldSelection>,
}

/// Parsed GraphQL operation document.
#[derive(Clone, Debug, Eq, Getter, PartialEq)]
pub struct ParsedOperation {
    /// Operation kind (`Query` or `Mutation`).
    #[get(type(copy))]
    pub(crate) kind: OperationKind,
    /// Optional operation name.
    pub(crate) name: Option<String>,
    /// Root selection set fields.
    pub(crate) selections: Vec<FieldSelection>,
}

/// Arguments and variables passed to a [`GraphqlResolver`].
#[derive(Clone, Debug)]
pub struct GraphqlFieldArgs {
    /// Shared resolved field arguments from the selection.
    pub(crate) arguments: Arc<BTreeMap<String, Value>>,
    /// Shared top-level variables supplied by the HTTP request.
    pub(crate) variables: Arc<Map<String, Value>>,
}

/// Inbound GraphQL-over-HTTP JSON request envelope.
#[derive(Clone, Debug, Deserialize, Getter, Serialize)]
pub struct GraphqlRequest {
    /// GraphQL query document text.
    pub(crate) query: String,
    /// Optional operation name.
    #[serde(rename = "operationName", default)]
    pub(crate) operation_name: Option<String>,
    /// Optional variables JSON object.
    #[serde(default)]
    pub(crate) variables: Map<String, Value>,
}

/// One error entry in a GraphQL-spec response envelope.
#[derive(Clone, Debug, Deserialize, Eq, Getter, PartialEq, Serialize)]
pub struct GraphqlError {
    /// Human-readable error message.
    pub(crate) message: String,
}

/// Spec-compliant GraphQL HTTP response envelope (`{"data": ..., "errors": [...]}`).
#[derive(Clone, Debug, Deserialize, Eq, Getter, PartialEq, Serialize)]
pub struct GraphqlResponse {
    /// Resolved data object (present when execution completed).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) data: Option<Value>,
    /// Collected syntax or resolver errors.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) errors: Vec<GraphqlError>,
}

/// Configuration for [`GraphqlPlugin`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct GraphqlConfig {
    /// Exact HTTP endpoint path handled by [`GraphqlHook`] (default `"/graphql"`).
    pub(crate) endpoint: String,
    /// Maximum query nesting depth allowed (DoS cap).
    #[get(type(copy))]
    pub(crate) max_depth: usize,
    /// Maximum total selected fields allowed per operation (DoS cap).
    #[get(type(copy))]
    pub(crate) max_fields: usize,
    /// Maximum raw query text length in bytes.
    #[get(type(copy))]
    pub(crate) max_query_bytes: usize,
    /// Whether HTTP `GET /graphql?query=...` read-only queries are enabled.
    #[get(type(copy))]
    pub(crate) allow_get: bool,
}

/// Wrapper adapting any `Fn(&GraphqlFieldArgs) -> Result<Value, String>` closure into [`GraphqlResolver`].
pub struct FnGraphqlResolver<F> {
    /// Wrapped resolver closure.
    pub(crate) func: F,
}

/// Cached field selection template reused across repeated executions of the same GraphQL query.
#[derive(Clone, Debug)]
pub(crate) struct CachedFieldSelection {
    /// Canonical schema field name.
    pub(crate) name: String,
    /// Precomputed JSON response key (alias when present, otherwise field name).
    pub(crate) response_key: String,
    /// Preformatted JSON key prefix (`"\"<response_key>\":"`) avoiding per-field framing writes.
    pub(crate) key_json_prefix: Box<[u8]>,
    /// Prebuilt immutable argument map when `dynamic_arguments` is empty.
    pub(crate) static_arguments: Arc<BTreeMap<String, Value>>,
    /// Raw argument templates when at least one argument references a `$variable`.
    pub(crate) dynamic_arguments: Vec<(String, CachedArgValue)>,
    /// Nested sub-field selection templates.
    pub(crate) sub_fields: Vec<CachedFieldSelection>,
    /// `true` when two or more sibling sub-fields share the same schema field name.
    pub(crate) has_duplicate_sub_names: bool,
    /// `true` when all direct sub-field response keys are distinct and safe for direct JSON streaming.
    pub(crate) has_unique_sub_response_keys: bool,
}

/// Cached parsed GraphQL operation template shared via `Arc` across concurrent requests.
#[derive(Clone, Debug)]
pub(crate) struct CachedOperation {
    /// Operation kind (`Query` or `Mutation`).
    pub(crate) kind: OperationKind,
    /// Root field selection templates.
    pub(crate) selections: Vec<CachedFieldSelection>,
    /// `true` when all root field response keys are distinct and safe for direct JSON streaming.
    pub(crate) has_unique_response_keys: bool,
}

/// Interior map and FIFO eviction queue protected by one shard lock in [`GraphqlAstCache`].
pub(crate) struct AstCacheShardState {
    /// Cached query templates keyed by exact GraphQL query text.
    pub(crate) map: HashMapXxHash3_64<String, Arc<CachedOperation>>,
    /// Insertion order queue bounding memory usage in `O(1)`.
    pub(crate) order: VecDeque<String>,
}

/// Cache-line-padded shard storing bounded parsed GraphQL AST templates.
#[repr(align(128))]
pub(crate) struct AstCacheShard {
    /// Read-write lock guarding this shard's parsed query cache.
    pub(crate) state: RwLock<AstCacheShardState>,
}

/// One entry stored inside the lock-free per-thread L1 GraphQL AST cache.
pub(crate) struct GraphqlAstL1Entry {
    /// Unique identifier of the owning [`GraphqlAstCache`] instance.
    pub(crate) cache_id: u64,
    /// Maximum depth limit validated for this cached AST.
    pub(crate) max_depth: usize,
    /// Maximum field count limit validated for this cached AST.
    pub(crate) max_fields: usize,
    /// Raw GraphQL query document text.
    pub(crate) query: String,
    /// Shared parsed operation template.
    pub(crate) op: Arc<CachedOperation>,
}

/// Lock-free 2-slot per-thread L1 GraphQL AST cache.
pub(crate) struct GraphqlAstL1Cache {
    /// Fixed 2-slot ring of hot query AST entries.
    pub(crate) slots: [Option<GraphqlAstL1Entry>; GRAPHQL_AST_L1_SLOTS],
    /// Next slot index to overwrite on miss.
    pub(crate) next_slot: usize,
}

/// Thread-safe bounded sharded cache of parsed GraphQL AST templates.
pub(crate) struct GraphqlAstCache {
    /// Unique identifier isolating this cache in thread-local L1 slots.
    pub(crate) cache_id: u64,
    /// Fixed array of lock-striped shards.
    pub(crate) shards: Box<[AstCacheShard; GRAPHQL_AST_CACHE_SHARDS]>,
}

/// Compiled GraphQL schema and execution engine backing [`GraphqlHook`].
pub struct GraphqlPlugin {
    /// Retained configuration.
    pub(crate) config: GraphqlConfig,
    /// Small linear cache of root `Query` resolvers bypassing hashing when `queries.len() <= 16`.
    pub(crate) small_queries: Vec<(String, Arc<dyn GraphqlResolver>)>,
    /// Small linear cache of root `Mutation` resolvers bypassing hashing when `mutations.len() <= 16`.
    pub(crate) small_mutations: Vec<(String, Arc<dyn GraphqlResolver>)>,
    /// `XxHash3_64` map of root `Query` resolvers.
    pub(crate) queries: HashMapXxHash3_64<String, Arc<dyn GraphqlResolver>>,
    /// `XxHash3_64` map of root `Mutation` resolvers.
    pub(crate) mutations: HashMapXxHash3_64<String, Arc<dyn GraphqlResolver>>,
    /// Thread-safe sharded AST cache avoiding re-parsing repeated queries.
    pub(crate) ast_cache: GraphqlAstCache,
}

/// Opt-in request middleware handling GraphQL-over-HTTP `POST` and `GET` requests.
#[derive(Clone, Copy, Debug, Default)]
#[hyperlane::request_middleware(-62)]
pub struct GraphqlHook;

/// Zero-overhead AST builder constructing concrete [`FieldSelection`] nodes directly during parsing.
pub(crate) struct DirectGraphqlBuilder<'a> {
    /// Request variable bindings used to resolve `$variable` references inline.
    pub(crate) vars: &'a Map<String, Value>,
}

/// AST builder constructing reusable [`CachedFieldSelection`] templates with variable placeholders.
pub(crate) struct CachedGraphqlBuilder;

/// Accumulator for GraphQL list literals inside [`CachedGraphqlBuilder`].
pub(crate) struct CachedArrayAcc {
    /// Static values accumulated while no `$variable` element has appeared.
    pub(crate) static_items: Vec<Value>,
    /// Dynamic template values once any element references a `$variable`.
    pub(crate) dynamic_items: Option<Vec<CachedArgValue>>,
}

/// Accumulator for GraphQL input object literals inside [`CachedGraphqlBuilder`].
pub(crate) struct CachedObjectAcc {
    /// Static entries accumulated while no `$variable` value has appeared.
    pub(crate) static_obj: Map<String, Value>,
    /// Dynamic template entries once any field references a `$variable`.
    pub(crate) dynamic_entries: Option<Vec<(String, CachedArgValue)>>,
}

/// Accumulator for GraphQL field arguments inside [`CachedGraphqlBuilder`].
pub(crate) struct CachedArgsAcc {
    /// Static argument map used when no argument references a `$variable`.
    pub(crate) static_map: BTreeMap<String, Value>,
    /// Dynamic argument templates once any argument references a `$variable`.
    pub(crate) dynamic_opt: Option<Vec<(String, CachedArgValue)>>,
}
