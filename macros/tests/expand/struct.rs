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

#[derive(Deserialize, OpenApiSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CreateOrderReq {
    pub(crate) item_name: String,
    pub(crate) quantity: u32,
    pub(crate) note: Option<String>,
}

#[derive(OpenApiSchema)]
pub(crate) struct OrderResp {
    pub(crate) order_id: u64,
    pub(crate) accepted: bool,
}

#[derive(Deserialize, OpenApiSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum OrderStatus {
    PendingReview,
    Confirmed,
}

#[route("/orders/{org_id:[0-9]+}")]
pub(crate) struct OrderRoute;
