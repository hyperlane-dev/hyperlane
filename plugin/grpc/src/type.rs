use super::*;

/// Boxed `Send` future returned by an async unary gRPC service handler.
pub type GrpcFuture = Pin<Box<dyn Future<Output = Result<Vec<u8>, GrpcError>> + Send>>;

/// Thread-safe async unary gRPC service handler receiving decoded request payload bytes.
pub type GrpcHandler = Arc<dyn Fn(Vec<u8>) -> GrpcFuture + Send + Sync>;

/// Internal zero-allocation handler callback returning an inline-or-boxed [`InlineGrpcFuture`].
pub(crate) type FastGrpcHandler = Arc<dyn Fn(Vec<u8>) -> InlineGrpcFuture + Send + Sync>;

/// Monomorphized `Future::poll` trampoline for inline gRPC futures.
pub(crate) type InlineGrpcPollFn =
    unsafe fn(*mut u8, &mut task::Context<'_>) -> Poll<Result<Vec<u8>, GrpcError>>;

/// Monomorphized `ptr::drop_in_place` trampoline for inline gRPC futures.
pub(crate) type InlineGrpcDropFn = unsafe fn(*mut u8);
