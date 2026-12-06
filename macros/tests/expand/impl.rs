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
