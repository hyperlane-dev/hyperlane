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

impl H3TestServerEndpoint {
    pub(super) fn close(&self, _code: VarInt, _reason: &[u8]) {
        let Self { stop_tx, .. } = self;
        let _: Result<(), watch::error::SendError<()>> = stop_tx.send(());
    }
}

impl Drop for H3TestServerEndpoint {
    fn drop(&mut self) {
        let Self { stop_tx, task } = self;
        let _: Result<(), watch::error::SendError<()>> = stop_tx.send(());
        task.abort();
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

impl ServerHook for BigSlabH3Route {
    async fn new(_stream: &mut Stream, _ctx: &mut Context) -> Self {
        Self
    }

    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let payload: Vec<u8> = vec![b'S'; 8192];
        ctx.get_mut_response().set_body(payload);
        let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
        Status::Continue
    }
}

impl ServerHook for UniDrainH3Route {
    async fn new(_stream: &mut Stream, _ctx: &mut Context) -> Self {
        Self
    }

    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        H3_UNI_DRAIN_ARRIVED.fetch_add(1, sync::atomic::Ordering::SeqCst);
        H3_UNI_DRAIN_NOTIFY.notified().await;
        ctx.get_mut_response().set_body(b"uni-drain");
        let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
        Status::Continue
    }
}

impl ServerHook for SyncPanicH3Route {
    async fn new(_stream: &mut Stream, _ctx: &mut Context) -> Self {
        Self
    }

    fn try_handle_sync(_stream: &mut Stream, _ctx: &mut Context) -> Option<Status> {
        panic!("sync-h3-direct-panic");
    }

    async fn handle(self, _stream: &mut Stream, _ctx: &mut Context) -> Status {
        Status::Continue
    }
}

impl ServerHook for AsyncPanicH3Route {
    async fn new(_stream: &mut Stream, _ctx: &mut Context) -> Self {
        Self
    }

    async fn handle(self, _stream: &mut Stream, _ctx: &mut Context) -> Status {
        sleep(Duration::from_millis(5)).await;
        panic!("async-h3-direct-panic");
    }
}

impl ServerHook for AsyncBackpressureH3Route {
    async fn new(_stream: &mut Stream, _ctx: &mut Context) -> Self {
        Self
    }

    async fn handle(self, stream: &mut Stream, _ctx: &mut Context) -> Status {
        sleep(Duration::from_millis(5)).await;
        let body: Vec<u8> = vec![b'B'; 4096];
        let mut wire: Vec<u8> = Vec::with_capacity(64 + body.len());
        wire.extend_from_slice(b"HTTP/1.1 200 OK\r\ncontent-length: 4096\r\n\r\n");
        wire.extend_from_slice(&body);
        let _: Result<(), ResponseError> = stream.try_send(&wire).await;
        Status::Continue
    }
}
