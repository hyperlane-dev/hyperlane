use super::*;

/// JSON-RPC 2.0 request/response correlation identifier.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(untagged)]
pub enum RpcId {
    /// Integer identifier.
    Number(i64),
    /// String identifier.
    Text(String),
    /// Explicit null identifier.
    #[default]
    Null,
}

/// Recognized JSON-RPC 2.0 request object keys parsed zero-copy without heap allocation.
pub(crate) enum RpcFieldKey {
    /// `"jsonrpc"` protocol version field.
    Jsonrpc,
    /// `"method"` handler name field.
    Method,
    /// `"params"` parameter payload field.
    Params,
    /// `"id"` correlation identifier field.
    Id,
    /// Any unrecognized field ignored cleanly.
    Other,
}

/// Zero-copy string field deserialization outcome tolerating wrong JSON types without buffering.
pub(crate) enum LenientStr<'a> {
    /// Valid JSON string borrowed directly when escape-free.
    Valid(Cow<'a, str>),
    /// Explicit JSON `null` leaving the optional field absent while preserving correlation `id`.
    Null,
    /// Non-string JSON value marking the enclosing request invalid.
    Invalid,
}

/// Zero-copy borrowed JSON-RPC correlation identifier avoiding `String` allocation for escape-free text IDs.
#[derive(Debug, Eq, PartialEq)]
pub(crate) enum BorrowedRpcId<'a> {
    /// Signed integer correlation identifier.
    Number(i64),
    /// Borrowed or owned text correlation identifier.
    Text(Cow<'a, str>),
    /// Explicit null correlation identifier.
    Null,
}

/// Zero-copy JSON-RPC `id` deserialization outcome avoiding `#[serde(untagged)]` buffering.
pub(crate) enum LenientId<'a> {
    /// Valid correlation id (`None` for explicit JSON `null`).
    Valid(Option<BorrowedRpcId<'a>>),
    /// Invalid JSON type for `id` (array/object/boolean/float).
    Invalid,
}

/// Zero-copy streaming batch/single JSON-RPC element parsed in one pass without `serde` content buffering.
pub(crate) enum BorrowedBatchItem<'a> {
    /// Syntactically valid JSON-RPC candidate object.
    Request(BorrowedRpcRequest<'a>),
    /// Non-object or type-mismatched JSON element producing `Invalid Request`.
    Invalid,
}

/// Compact JSON-RPC 2.0 response body variant avoiding heap allocations for standard errors.
pub(crate) enum CompactRpcBody {
    /// Successful JSON result payload.
    Result(Value),
    /// Dynamic error object returned by handler or interceptor.
    Error(RpcError),
    /// Pre-serialized static JSON error object (e.g. `Invalid Request` or `Method not found`).
    StaticError(&'static [u8]),
}

/// Storage backing [`crate::InlineRpcFuture`]: stack-inline for small futures, heap-boxed fallback otherwise.
pub(crate) enum InlineRpcFutureStorage {
    /// Future stored inline in 128-byte aligned storage with monomorphized poll/drop hooks.
    Inline {
        /// Aligned inline byte storage holding the concrete future.
        buf: InlineStorage<INLINE_FUT_WORDS>,
        /// Monomorphized `Future::poll` trampoline.
        poll_fn: unsafe fn(*mut u8, &mut task::Context<'_>) -> Poll<Result<Value, RpcError>>,
        /// Monomorphized `ptr::drop_in_place` trampoline.
        drop_fn: unsafe fn(*mut u8),
    },
    /// Heap-boxed fallback for futures larger or more aligned than inline storage.
    Heap(RpcFuture),
}

/// Internal per-item batch execution slot avoiding `tokio::spawn` and per-item `Box::pin` overhead.
pub(crate) enum BatchDispatchSlot<'a> {
    /// Immediately resolved static response (for example validation or method-not-found error).
    Ready(CompactRpcResponse<'a>),
    /// Async handler future executing concurrently inside `poll_fn`.
    Pending {
        /// Running inline-or-boxed handler future.
        future: InlineRpcFuture,
        /// Optional borrowed correlation id (`None` for notifications).
        id: Option<BorrowedRpcId<'a>>,
    },
}

/// Outcome of bounded streaming deserialization of a JSON-RPC batch array.
pub(crate) enum BatchParseOutcome<'a> {
    /// Parsed batch items within the configured `max_batch_size` limit.
    Items(Vec<BorrowedBatchItem<'a>>),
    /// Batch array exceeded `max_batch_size` and stopped parsing early.
    TooLarge,
}

/// Selector identifying a static prebuilt JSON-RPC error response.
#[derive(Clone, Copy)]
pub(crate) enum StaticRpcErrorKind {
    /// Malformed JSON (`-32700`).
    ParseError,
    /// Structurally invalid JSON-RPC request (`-32600`).
    InvalidRequest,
    /// Batch array exceeded configured `max_batch_size` (`-32600`).
    BatchTooLarge,
}
