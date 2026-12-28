use super::*;

/// Configuration for an MCP Streamable HTTP server endpoint.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct McpServerConfig {
    /// Server implementation name advertised in `initialize`.
    pub(crate) name: String,
    /// Server implementation version advertised in `initialize`.
    pub(crate) version: String,
    /// MCP protocol revision string (default `"2025-03-26"`).
    pub(crate) protocol_version: String,
    /// HTTP path matched by [`McpHook`] (default `"/mcp"`).
    pub(crate) endpoint: String,
    /// Explicit allowlist of `Origin` values (empty permits all origins; non-empty blocks DNS rebinding).
    pub(crate) allowed_origins: Vec<String>,
    /// Maximum concurrent active MCP sessions tracked in memory.
    #[get(type(copy))]
    pub(crate) max_sessions: usize,
    /// Maximum incoming request body size in bytes.
    #[get(type(copy))]
    pub(crate) max_body_size: usize,
    /// Session idle TTL in milliseconds (`0` disables expiration).
    #[get(type(copy))]
    pub(crate) session_ttl_ms: u64,
}

/// Metadata describing one registered MCP tool.
#[derive(Clone, Data, Debug, Deserialize, PartialEq, Serialize)]
pub struct McpTool {
    /// Unique tool name.
    pub(crate) name: String,
    /// Human-readable description of what the tool does.
    pub(crate) description: String,
    /// JSON Schema describing the tool's input arguments object.
    #[serde(rename = "inputSchema")]
    pub(crate) input_schema: Value,
}

/// Result returned by an MCP tool invocation.
#[derive(Clone, Data, Debug, Deserialize, PartialEq, Serialize)]
pub struct McpToolResult {
    /// MCP content blocks (such as `{"type":"text","text":"..."}`).
    pub(crate) content: Vec<Value>,
    /// Marks the tool call result as a tool-level error when `true`.
    #[serde(rename = "isError")]
    #[get(type(copy))]
    pub(crate) is_error: bool,
}

/// Metadata describing one readable MCP resource.
#[derive(Clone, Data, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct McpResource {
    /// Canonical resource URI.
    pub(crate) uri: String,
    /// Human-readable resource display name.
    pub(crate) name: String,
    /// Short resource description.
    pub(crate) description: String,
    /// MIME media type (for example `"text/plain"` or `"application/json"`).
    #[serde(rename = "mimeType")]
    pub(crate) mime_type: String,
}

/// Content returned by reading one MCP resource.
#[derive(Clone, Data, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct McpResourceContent {
    /// Resource URI that produced this content.
    pub(crate) uri: String,
    /// MIME media type of `text`.
    #[serde(rename = "mimeType")]
    pub(crate) mime_type: String,
    /// UTF-8 textual content.
    pub(crate) text: String,
}

/// Metadata describing one prompt argument.
#[derive(Clone, Data, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct McpPromptArgument {
    /// Argument name.
    pub(crate) name: String,
    /// Argument description.
    pub(crate) description: String,
    /// Whether callers must supply this argument.
    #[get(type(copy))]
    pub(crate) required: bool,
}

/// Metadata describing one registered MCP prompt template.
#[derive(Clone, Data, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct McpPrompt {
    /// Unique prompt name.
    pub(crate) name: String,
    /// Prompt description.
    pub(crate) description: String,
    /// Declared prompt arguments.
    pub(crate) arguments: Vec<McpPromptArgument>,
}

/// Zero-allocation borrowed-or-owned string helper for Serde `deserialize_str`.
pub(crate) struct McpBorrowStr<'a>(pub(crate) Cow<'a, str>);

/// Serde [`Visitor`] for [`McpBorrowStr`].
pub(crate) struct McpBorrowStrVisitor;

/// Permissive zero-allocation string helper returning `None` for non-string JSON values without failing deserialization.
pub(crate) struct McpOptBorrowStr<'a>(pub(crate) Option<Cow<'a, str>>);

/// Serde [`Visitor`] for [`McpOptBorrowStr`].
pub(crate) struct McpOptBorrowStrVisitor;

/// Serde [`Visitor`] for [`McpRpcField`].
pub(crate) struct McpRpcFieldVisitor;

/// Serde [`Visitor`] for [`McpRpcId`].
pub(crate) struct McpRpcIdVisitor;

/// Serde [`Visitor`] for [`McpRpcRequest`].
pub(crate) struct McpRpcRequestVisitor;

/// Serde [`Visitor`] for [`McpNamedParamsField`].
pub(crate) struct McpNamedParamsFieldVisitor;

/// Serde [`Visitor`] for [`McpUriParamsField`].
pub(crate) struct McpUriParamsFieldVisitor;

/// Wrapper deserializing `tools/call` and `prompts/get` params directly into [`McpParsedParams`].
pub(crate) struct McpNamedParamsSeed<'a>(pub(crate) McpParsedParams<'a>);

/// Serde [`Visitor`] for [`McpNamedParamsSeed`].
pub(crate) struct McpNamedParamsVisitor;

/// Wrapper deserializing `resources/read` params directly into [`McpParsedParams`].
pub(crate) struct McpUriParamsSeed<'a>(pub(crate) McpParsedParams<'a>);

/// Serde [`Visitor`] for [`McpUriParamsSeed`].
pub(crate) struct McpUriParamsVisitor;

/// Zero-copy typed JSON-RPC 2.0 request envelope decoded directly from raw request bytes.
pub(crate) struct McpRpcRequest<'a> {
    /// JSON-RPC version string (`"2.0"`).
    pub(crate) jsonrpc: Option<Cow<'a, str>>,
    /// MCP method name.
    pub(crate) method: Option<Cow<'a, str>>,
    /// Optional correlation id (`None` for notifications).
    pub(crate) id: Option<McpRpcId<'a>>,
    /// Method-aware parsed parameters.
    pub(crate) params: McpParsedParams<'a>,
}

/// Typed `tools/list` result wrapper.
#[derive(Serialize)]
pub(crate) struct McpToolsListResult<'a> {
    /// Registered tool descriptors.
    pub(crate) tools: &'a [&'a McpTool],
}

/// Typed `resources/list` result wrapper.
#[derive(Serialize)]
pub(crate) struct McpResourcesListResult<'a> {
    /// Registered resource descriptors.
    pub(crate) resources: &'a [&'a McpResource],
}

/// Typed `prompts/list` result wrapper.
#[derive(Serialize)]
pub(crate) struct McpPromptsListResult<'a> {
    /// Registered prompt descriptors.
    pub(crate) prompts: &'a [&'a McpPrompt],
}

/// Two-instruction Fibonacci hasher specialized for 128-bit MCP session keys.
#[derive(Clone, Copy, Default)]
pub(crate) struct McpU128Hasher {
    /// Finalized 64-bit hash accumulator.
    pub(crate) state: u64,
}

/// Cache-line padded session shard preventing false sharing across concurrent sessions.
#[repr(align(128))]
pub(crate) struct McpSessionShard {
    /// Read-write guarded per-shard map of active 128-bit session tokens to creation timestamps.
    pub(crate) map: RwLock<McpSessionMap>,
}

/// Registered tool descriptor paired with its async handler.
#[derive(Clone)]
pub(crate) struct RegisteredTool {
    /// Public metadata advertised by `tools/list`.
    pub(crate) meta: McpTool,
    /// Async invocation handler.
    pub(crate) handler: McpToolHandler,
}

/// Registered resource descriptor paired with its async reader.
#[derive(Clone)]
pub(crate) struct RegisteredResource {
    /// Public metadata advertised by `resources/list`.
    pub(crate) meta: McpResource,
    /// Async content reader.
    pub(crate) handler: McpResourceHandler,
}

/// Registered prompt descriptor paired with its async renderer.
#[derive(Clone)]
pub(crate) struct RegisteredPrompt {
    /// Public metadata advertised by `prompts/list`.
    pub(crate) meta: McpPrompt,
    /// Async prompt renderer.
    pub(crate) handler: McpPromptHandler,
}

/// Thread-safe registry of MCP tools, resources, prompts, and sharded active client sessions.
#[derive(Clone)]
pub struct McpRegistry {
    /// Small linear cache of tools used when `tools.len() <= MCP_SMALL_REGISTRY_LIMIT` to skip hashing.
    pub(crate) small_tools: Vec<(String, RegisteredTool)>,
    /// 64-bit length prefilter bitmask over `small_tools` keys.
    pub(crate) small_tools_len_mask: u64,
    /// Small linear cache of resources used when `resources.len() <= MCP_SMALL_REGISTRY_LIMIT` to skip hashing.
    pub(crate) small_resources: Vec<(String, RegisteredResource)>,
    /// 64-bit length prefilter bitmask over `small_resources` keys.
    pub(crate) small_resources_len_mask: u64,
    /// Small linear cache of prompts used when `prompts.len() <= MCP_SMALL_REGISTRY_LIMIT` to skip hashing.
    pub(crate) small_prompts: Vec<(String, RegisteredPrompt)>,
    /// 64-bit length prefilter bitmask over `small_prompts` keys.
    pub(crate) small_prompts_len_mask: u64,
    /// Registered tools keyed by tool name (`XxHash3_64`).
    pub(crate) tools: HashMapXxHash3_64<String, RegisteredTool>,
    /// Registered resources keyed by resource URI (`XxHash3_64`).
    pub(crate) resources: HashMapXxHash3_64<String, RegisteredResource>,
    /// Registered prompts keyed by prompt name (`XxHash3_64`).
    pub(crate) prompts: HashMapXxHash3_64<String, RegisteredPrompt>,
    /// Lazily cached pre-serialized `{"tools":[...]}` JSON bytes (invalidated on `register_tool`).
    pub(crate) tools_list_cache: Arc<OnceLock<Box<[u8]>>>,
    /// Lazily cached pre-serialized `{"resources":[...]}` JSON bytes (invalidated on `register_resource`).
    pub(crate) resources_list_cache: Arc<OnceLock<Box<[u8]>>>,
    /// Lazily cached pre-serialized `{"prompts":[...]}` JSON bytes (invalidated on `register_prompt`).
    pub(crate) prompts_list_cache: Arc<OnceLock<Box<[u8]>>>,
    /// Fixed-size 16-shard active session tables mapping session id to creation/activity timestamp.
    pub(crate) session_shards: Arc<[McpSessionShard; MCP_SESSION_SHARD_COUNT]>,
    /// Lock-free active session count maintained across all shards.
    pub(crate) session_count: Arc<AtomicUsize>,
    /// Monotonic counter mixed with entropy to mint unpredictable session ids.
    pub(crate) next_session_seq: Arc<AtomicU64>,
    /// Per-registry entropy seed used when minting session identifiers.
    pub(crate) session_seed: u64,
    /// Monotonic creation epoch used to mix session entropy without extra `SystemTime::now()` syscalls.
    pub(crate) epoch: Instant,
}

/// Process-wide [`McpPlugin`] registry holding [`McpServerConfig`] and [`McpRegistry`].
#[derive(Clone)]
pub struct McpPlugin {
    /// Active MCP server configuration.
    pub(crate) config: McpServerConfig,
    /// Shared MCP tool/resource/prompt/session registry.
    pub(crate) registry: McpRegistry,
}

/// Opt-in [`ServerHook`] serving MCP Streamable HTTP (`POST` / `DELETE`) on the configured endpoint.
#[derive(Clone, Copy, Debug, Default)]
#[hyperlane::request_middleware(-60)]
pub struct McpHook;
