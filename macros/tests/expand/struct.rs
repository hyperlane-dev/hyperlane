use super::*;

#[route("/expand")]
pub(crate) struct ExpandRoute;

#[request_middleware(1)]
pub(crate) struct ExpandRequestMiddleware;

#[response_middleware(1)]
pub(crate) struct ExpandResponseMiddleware;

#[task_panic(1)]
pub(crate) struct ExpandTaskPanic;

#[request_error(1)]
pub(crate) struct ExpandRequestError;

#[derive(Deserialize)]
pub(crate) struct ExpandPayload {
    pub(crate) name: String,
}
