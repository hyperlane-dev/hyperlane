use super::*;

pub(crate) struct TestSendRoute;

pub(crate) struct TaskPanicHook {
    pub(super) response_body: String,
    pub(super) content_type: String,
}

pub(crate) struct RequestErrorHook {
    pub(super) response_status_code: usize,
    pub(super) response_body: String,
}

pub(crate) struct RequestMiddleware {
    pub(crate) socket_addr: String,
}

pub(crate) struct UpgradeMiddleware;

pub(crate) struct ResponseMiddleware;

pub(crate) struct RootRoute {
    pub(super) response_body: String,
    pub(super) cookie1: String,
    pub(super) cookie2: String,
}

pub(crate) struct SseRoute;

pub(crate) struct WebsocketRoute;

pub(crate) struct DynamicRoute {
    pub(super) params: HashMapXxHash3_64<String, String>,
}

pub(crate) struct GetAllRoutes;

pub(crate) struct ContinueOnlyHook;

pub(crate) struct RejectOnlyHook;

pub(crate) struct PanicNowHook;

pub(crate) struct SyncOnlyHook;

pub(crate) struct OversizedReadyHook;

pub(crate) struct OversizedPendingHook;

#[repr(align(32))]
pub(crate) struct AlignedPayload {
    pub(super) bytes: [u8; 32],
}

pub(crate) struct AlignedPendingHook;
