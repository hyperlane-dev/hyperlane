use super::*;

impl ServerHook for GatedH3Route {
    async fn new(_stream: &mut Stream, _ctx: &mut Context) -> Self {
        Self
    }

    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        H3_GATE_ARRIVED.fetch_add(1, sync::atomic::Ordering::SeqCst);
        H3_GATE_NOTIFY.notified().await;
        ctx.get_mut_response().set_body(b"gated-h3");
        let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
        Status::Continue
    }
}

impl ServerHook for FastH3Route {
    async fn new(_stream: &mut Stream, _ctx: &mut Context) -> Self {
        Self
    }

    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        ctx.get_mut_response().set_body(b"fast-h3");
        let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
        Status::Continue
    }
}
