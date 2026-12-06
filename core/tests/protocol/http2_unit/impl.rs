use super::*;

impl ServerHook for SlowH2Route {
    async fn new(_stream: &mut Stream, _ctx: &mut Context) -> Self {
        Self
    }

    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        sleep(Duration::from_millis(25)).await;
        ctx.get_mut_response().set_body(b"slow-ok");
        let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
        Status::Continue
    }
}

impl ServerHook for FastH2Route {
    async fn new(_stream: &mut Stream, _ctx: &mut Context) -> Self {
        Self
    }

    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        ctx.get_mut_response().set_body(b"ok");
        let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
        Status::Continue
    }
}

impl ServerHook for GatedH2Route {
    async fn new(_stream: &mut Stream, _ctx: &mut Context) -> Self {
        Self
    }

    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        GATE_ARRIVED.fetch_add(1, sync::atomic::Ordering::SeqCst);
        GATE_NOTIFY.notified().await;
        ctx.get_mut_response().set_body(b"gated-ok");
        let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
        Status::Continue
    }
}
