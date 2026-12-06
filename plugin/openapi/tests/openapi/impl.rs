use super::*;

#[hyperlane::openapi(
    summary = "Fetch user profile by numeric ID",
    description = "Returns the serialized user record for the given identifier.",
    tag = "users",
    response(status = 404, description = "User not found"),
    response(
        status = 200,
        description = "User fetched",
        content_type = "application/json"
    )
)]
impl ServerHook for MacroUserRoute {
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    #[hyperlane::is_get_method]
    #[hyperlane::try_get_request_query("expand" => expand)]
    #[hyperlane::try_get_request_header("x-trace-id" => trace_id)]
    #[hyperlane::try_get_request_cookie("session" => session)]
    #[hyperlane::response_status_code(200)]
    async fn handle(self, _: &mut Stream, ctx: &mut Context) -> Status {
        let _: (
            Option<VecDeque<String>>,
            Option<String>,
            Option<String>,
            &mut Context,
        ) = (expand, trace_id, session, ctx);
        Status::Continue
    }
}

#[hyperlane::openapi(
    summary = "Create a new order",
    tags("orders", "write"),
    deprecated = true
)]
impl ServerHook for MacroCreateOrderRoute {
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    #[hyperlane::prologue_macros(
        is_post_method,
        request_body_json(payload: Value),
        response_status_code(201)
    )]
    async fn handle(self, _: &mut Stream, ctx: &mut Context) -> Status {
        let _: (Value, &mut Context) = (payload, ctx);
        Status::Continue
    }
}
