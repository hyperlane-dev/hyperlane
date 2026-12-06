use super::*;

pub(super) struct RejectMethodInterceptor {
    pub(super) blocked: String,
}

pub(super) struct YieldStepsFuture {
    pub(super) remaining_polls: usize,
    pub(super) wake_by_ref_once: bool,
    pub(super) result: Option<Result<Value, RpcError>>,
}

pub(super) struct SpuriousWakeFuture {
    pub(super) step: usize,
    pub(super) saved_waker: Option<Waker>,
    pub(super) result: Option<Result<Value, RpcError>>,
}

pub(super) struct CountingWake {
    pub(super) hits: AtomicUsize,
}

pub(super) struct ExpectingProbe<V> {
    pub(super) visitor: V,
}
