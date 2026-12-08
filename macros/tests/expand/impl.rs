use super::*;

#[openapi(summary = "Expand", tag = "test")]
impl ServerHook for ExpandRoute {
    async fn new(_stream: &mut Stream, _ctx: &mut Context) -> Self {
        Self
    }

    #[prologue_macros(
        is_get_method,
        response_header("x-a" => "1"),
        response_header("x-b" => "2")
    )]
    #[epilogue_macros(
        response_header("x-c" => "3"),
        response_header("x-d" => "4"),
        flush
    )]
    async fn handle(self, _stream: &mut Stream, _ctx: &mut Context) -> Status {
        Status::Continue
    }
}

impl ServerHook for ExpandRequestMiddleware {
    async fn new(_stream: &mut Stream, _ctx: &mut Context) -> Self {
        Self
    }

    async fn handle(self, _stream: &mut Stream, _ctx: &mut Context) -> Status {
        Status::Continue
    }
}

impl ServerHook for ExpandResponseMiddleware {
    async fn new(_stream: &mut Stream, _ctx: &mut Context) -> Self {
        Self
    }

    async fn handle(self, _stream: &mut Stream, _ctx: &mut Context) -> Status {
        Status::Continue
    }
}

impl ServerHook for ExpandTaskPanic {
    async fn new(_stream: &mut Stream, _ctx: &mut Context) -> Self {
        Self
    }

    async fn handle(self, _stream: &mut Stream, _ctx: &mut Context) -> Status {
        Status::Continue
    }
}

impl ServerHook for ExpandRequestError {
    async fn new(_stream: &mut Stream, _ctx: &mut Context) -> Self {
        Self
    }

    async fn handle(self, _stream: &mut Stream, _ctx: &mut Context) -> Status {
        Status::Continue
    }
}

#[openapi(
    summary = "Create order",
    tag = "orders",
    request_schema = CreateOrderReq,
    response(status = 201, description = "Order created", schema = OrderResp)
)]
impl ServerHook for OrderRoute {
    async fn new(_stream: &mut Stream, _ctx: &mut Context) -> Self {
        Self
    }

    #[prologue_macros(
        is_post_method,
        route_param("org_id" => _org_id),
        try_get_request_query("dry_run" => _dry_run),
        try_get_request_header("X-Trace-Id" => _trace),
        request_body_json(_payload: CreateOrderReq),
        response_status_code(201),
        response_header("content-type" => "application/json"),
        response_body("{\"order_id\":1,\"accepted\":true}")
    )]
    async fn handle(self, _stream: &mut Stream, _ctx: &mut Context) -> Status {
        Status::Continue
    }
}
