use super::*;

impl Transport for TestWsTransport {
    fn peer_addr(&self) -> io::Result<SocketAddr> {
        Err(io::ErrorKind::AddrNotAvailable.into())
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Err(io::ErrorKind::AddrNotAvailable.into())
    }
}

impl AsyncRead for TestWsTransport {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for TestWsTransport {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut task::Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut task::Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut task::Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl ServerHook for TestWsContinueHook {
    async fn new(_stream: &mut Stream, _ctx: &mut Context) -> Self {
        Self
    }

    async fn handle(self, _stream: &mut Stream, _ctx: &mut Context) -> Status {
        Status::Continue
    }
}

impl ServerHook for TestWsEchoHook {
    async fn new(_stream: &mut Stream, _ctx: &mut Context) -> Self {
        Self
    }

    async fn handle(self, _stream: &mut Stream, ctx: &mut Context) -> Status {
        let body: Vec<u8> = ctx.get_request().get_body().clone();
        ctx.get_mut_response().set_body(body);
        Status::Continue
    }
}

impl ServerHook for TestWsRejectHook {
    async fn new(_stream: &mut Stream, _ctx: &mut Context) -> Self {
        Self
    }

    async fn handle(self, _stream: &mut Stream, ctx: &mut Context) -> Status {
        let body: Vec<u8> = ctx.get_request().get_body().clone();
        ctx.get_mut_response().set_body(body);
        Status::Reject
    }
}

impl ServerHook for TestWsGoodbyeHook {
    async fn new(_stream: &mut Stream, _ctx: &mut Context) -> Self {
        Self
    }

    async fn handle(self, _stream: &mut Stream, ctx: &mut Context) -> Status {
        ctx.get_mut_response().set_body(b"bye");
        Status::Continue
    }
}

impl ServerHook for TestWsBreakLegacySendHook {
    async fn new(_stream: &mut Stream, _ctx: &mut Context) -> Self {
        Self
    }

    async fn handle(self, _stream: &mut Stream, ctx: &mut Context) -> Status {
        if let Some(ws) = ctx.try_get_attribute::<Arc<WebSocket>, _>("ws")
            && let Some(key) = ctx.try_get_attribute::<String, _>("key")
        {
            let _: Option<Broadcast<Vec<u8>>> = ws.get_broadcast_map().unsubscribe(&key);
            let dead_rx: BroadcastReceiver<Vec<u8>> =
                ws.get_broadcast_map().subscribe_or_insert(&key, 4);
            drop(dead_rx);
        }
        ctx.get_mut_response().set_body(b"boom");
        Status::Continue
    }
}

impl ServerHook for TestWsBreakSparseSendHook {
    async fn new(_stream: &mut Stream, _ctx: &mut Context) -> Self {
        Self
    }

    async fn handle(self, _stream: &mut Stream, ctx: &mut Context) -> Status {
        if let Some(ws) = ctx.try_get_attribute::<Arc<WebSocket>, _>("ws")
            && let Some(key) = ctx.try_get_attribute::<String, _>("key")
        {
            if let Some(hub) = ws.sparse_hub.inner.get() {
                let idx: usize = ws_shard_index(&key);
                if let Ok(map) = hub.shards[idx].map.read()
                    && let Some(room) = map.get(key.as_str())
                {
                    room.closed.store(true, Ordering::Release);
                    if let Ok(mut ring) = room.ring.lock() {
                        ring.closed = true;
                    }
                }
            }
            let dead_rx: BroadcastReceiver<Vec<u8>> =
                ws.get_broadcast_map().subscribe_or_insert(&key, 4);
            drop(dead_rx);
        }
        ctx.get_mut_response().set_body(b"boom");
        Status::Continue
    }
}
