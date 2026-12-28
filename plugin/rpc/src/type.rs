use super::*;

/// Boxed `Send` future returned by an async JSON-RPC 2.0 method handler.
pub type RpcFuture = Pin<Box<dyn Future<Output = Result<Value, RpcError>> + Send>>;

/// Thread-safe async JSON-RPC 2.0 method handler callback.
pub type RpcHandler = Arc<dyn Fn(Option<Value>) -> RpcFuture + Send + Sync>;

/// Internal zero-allocation handler callback returning an inline-or-boxed [`InlineRpcFuture`].
pub(crate) type RpcMethodHandler = Arc<dyn Fn(Option<Value>) -> InlineRpcFuture + Send + Sync>;

/// Zero-allocation hash map storing registered JSON-RPC method handlers.
pub(crate) type RpcMethodMap = HashMap<String, RpcMethodHandler, BuildHasherDefault<FxHasher>>;

/// Pre-validated JSON-RPC call ready for async execution or immediate short-circuit reply.
pub(crate) type PreparedRpcCall =
    Result<(RpcMethodHandler, Option<Value>, Option<RpcId>), Option<Box<RpcResponse>>>;

/// Pre-validated borrowed JSON-RPC call borrowing the registered handler and correlation ID without allocation.
pub(crate) type PreparedBorrowedCall<'a> = Result<
    (
        &'a RpcMethodHandler,
        Option<Value>,
        Option<BorrowedRpcId<'a>>,
    ),
    Option<CompactRpcResponse<'a>>,
>;
