use super::*;

/// JSON-RPC 2.0 error object returned inside [`RpcResponse`].
#[derive(Clone, Data, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct RpcError {
    /// Numeric JSON-RPC 2.0 error code.
    #[get(type(copy))]
    pub(crate) code: i64,
    /// Human-readable error summary.
    pub(crate) message: String,
    /// Optional structured error details.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[get(type(clone))]
    pub(crate) data: Option<Value>,
}

/// JSON-RPC 2.0 incoming request envelope.
#[derive(Clone, Data, Debug, Deserialize, PartialEq, Serialize)]
pub struct RpcRequest {
    /// Protocol version string (must equal `"2.0"`).
    pub(crate) jsonrpc: String,
    /// Target RPC method name.
    pub(crate) method: String,
    /// Optional positional array or named object parameters.
    #[serde(default)]
    #[get(type(clone))]
    pub(crate) params: Option<Value>,
    /// Correlation identifier (`None` marks a JSON-RPC notification expecting no reply).
    #[serde(default)]
    #[get(type(clone))]
    pub(crate) id: Option<RpcId>,
}

/// JSON-RPC 2.0 outgoing response envelope.
#[derive(Clone, Data, Debug, Deserialize, PartialEq, Serialize)]
pub struct RpcResponse {
    /// Protocol version string (`"2.0"`).
    pub(crate) jsonrpc: String,
    /// Success result value (`None` on error).
    #[serde(skip_serializing_if = "Option::is_none")]
    #[get(type(clone))]
    pub(crate) result: Option<Value>,
    /// Structured error object (`None` on success).
    #[serde(skip_serializing_if = "Option::is_none")]
    #[get(type(clone))]
    pub(crate) error: Option<RpcError>,
    /// Echoed correlation identifier (`RpcId::Null` for parse/invalid-request errors).
    pub(crate) id: RpcId,
}

/// Configuration for [`RpcRouter`] dispatch and [`RpcHook`] HTTP endpoint handling.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct RpcConfig {
    /// HTTP path matched by [`RpcHook`] (default `"/rpc"`).
    pub(crate) endpoint: String,
    /// Maximum incoming JSON body size in bytes.
    #[get(type(copy))]
    pub(crate) max_body_size: usize,
    /// Maximum batch array length allowed per HTTP request.
    #[get(type(copy))]
    pub(crate) max_batch_size: usize,
}

/// Zero-allocation multiplicative 64-bit hasher for JSON-RPC method table lookups.
#[derive(Clone, Copy, Default)]
pub(crate) struct FxHasher {
    /// Running 64-bit hash accumulator.
    pub(crate) state: u64,
}

/// Thread-safe registry mapping JSON-RPC method names to async handlers with zero-allocation lookup.
#[derive(Clone)]
pub struct RpcRouter {
    /// Small linear cache used when `methods.len() <= RPC_SMALL_METHODS_LIMIT` to skip hashing.
    pub(crate) small_methods: Vec<(String, RpcMethodHandler)>,
    /// Registered method handlers keyed by method name.
    pub(crate) methods: RpcMethodMap,
    /// Registered interceptors invoked before each method call.
    pub(crate) interceptors: Vec<Arc<dyn RpcInterceptor>>,
}

/// Process-wide [`RpcPlugin`] registry holding [`RpcConfig`] and an immutable [`RpcRouter`].
#[derive(Clone)]
pub struct RpcPlugin {
    /// Active JSON-RPC server configuration.
    pub(crate) config: RpcConfig,
    /// Registered JSON-RPC method router.
    pub(crate) router: RpcRouter,
}

/// Zero-copy visitor decoding [`RpcFieldKey`] without string allocations.
pub(crate) struct RpcFieldKeyVisitor;

/// Zero-copy visitor decoding [`LenientStr`] without `serde` content buffering.
pub(crate) struct LenientStrVisitor;

/// Zero-copy visitor decoding [`LenientId`] without `#[serde(untagged)]` buffering.
pub(crate) struct LenientIdVisitor;

/// Zero-copy streaming visitor decoding [`BorrowedBatchItem`] in a single pass.
pub(crate) struct BorrowedBatchItemVisitor;

/// Bounded `DeserializeSeed` aborting oversized JSON-RPC batch arrays before allocating beyond `max_batch_size`.
pub(crate) struct BoundedBatchSeed {
    /// Maximum allowed items in the JSON-RPC batch array.
    pub(crate) max_batch_size: usize,
}

/// Shared bitmask wakeup hub tracking which pending batch futures became ready since the last poll.
pub(crate) struct BatchWakeHub {
    /// One bit per pending future slot set atomically on wakeup.
    pub(crate) ready_bits: Box<[AtomicU64]>,
    /// Parent task waker notified whenever any slot transitions to ready.
    pub(crate) parent: Mutex<Option<Waker>>,
}

/// Per-slot [`Wake`] adapter marking only its own bit in [`BatchWakeHub`] before waking the parent task.
pub(crate) struct SlotWaker {
    /// Shared batch wakeup hub.
    pub(crate) hub: Arc<BatchWakeHub>,
    /// Dense index into the active pending-slot table.
    pub(crate) active_idx: usize,
}

/// Zero-copy borrowed JSON-RPC 2.0 request envelope avoiding intermediate `Value` and `String` allocations.
pub(crate) struct BorrowedRpcRequest<'a> {
    /// Borrowed protocol version string (must equal `"2.0"`).
    pub(crate) jsonrpc: Option<Cow<'a, str>>,
    /// Borrowed target RPC method name.
    pub(crate) method: Option<Cow<'a, str>>,
    /// Optional positional array or named object parameters.
    pub(crate) params: Option<Value>,
    /// Borrowed correlation identifier (`None` marks a notification).
    pub(crate) id: Option<BorrowedRpcId<'a>>,
}

/// Inline-or-boxed async JSON-RPC handler future eliminating `Box::pin` allocations for small futures.
pub(crate) struct InlineRpcFuture {
    /// Concrete inline or heap-boxed future storage.
    pub(crate) storage: InlineRpcFutureStorage,
    /// Prevents moving the future after pinning.
    pub(crate) _pinned: PhantomPinned,
}

/// Compact outgoing JSON-RPC 2.0 response serialized directly with static envelope framing.
pub(crate) struct CompactRpcResponse<'a> {
    /// Response body payload (`result`, dynamic `error`, or pre-serialized static `error`).
    pub(crate) body: CompactRpcBody,
    /// Echoed borrowed correlation identifier.
    pub(crate) id: BorrowedRpcId<'a>,
}

/// Opt-in [`ServerHook`] dispatching HTTP `POST` requests on the configured JSON-RPC endpoint.
#[derive(Clone, Copy, Debug, Default)]
#[hyperlane::request_middleware(-70)]
pub struct RpcHook;
