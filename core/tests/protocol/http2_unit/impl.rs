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

impl ServerHook for DeferredPanicH2Route {
    async fn new(_stream: &mut Stream, _ctx: &mut Context) -> Self {
        Self
    }

    async fn handle(self, _stream: &mut Stream, _ctx: &mut Context) -> Status {
        sleep(Duration::from_millis(5)).await;
        panic!("deferred h2 panic");
    }
}

impl ServerHook for DeferredSilentH2Route {
    async fn new(_stream: &mut Stream, _ctx: &mut Context) -> Self {
        Self
    }

    async fn handle(self, _stream: &mut Stream, _ctx: &mut Context) -> Status {
        sleep(Duration::from_millis(5)).await;
        Status::Continue
    }
}

impl ServerHook for SilentH2Route {
    async fn new(_stream: &mut Stream, _ctx: &mut Context) -> Self {
        Self
    }

    async fn handle(self, _stream: &mut Stream, _ctx: &mut Context) -> Status {
        Status::Continue
    }
}

impl MockH2Io {
    pub(super) fn new(
        read_chunks: Vec<Poll<io::Result<Vec<u8>>>>,
        write_results: Vec<Poll<io::Result<usize>>>,
    ) -> Self {
        Self {
            read_chunks: VecDeque::from(read_chunks),
            write_results: VecDeque::from(write_results),
            written: Vec::new(),
        }
    }
}

impl AsyncRead for MockH2Io {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.read_chunks.pop_front() {
            Some(Poll::Ready(Ok(bytes))) => {
                let take: usize = bytes.len().min(buf.remaining());
                buf.put_slice(&bytes[..take]);
                if take < bytes.len() {
                    self.read_chunks
                        .push_front(Poll::Ready(Ok(bytes[take..].to_vec())));
                }
                Poll::Ready(Ok(()))
            }
            Some(Poll::Ready(Err(err))) => Poll::Ready(Err(err)),
            Some(Poll::Pending) => {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            None => Poll::Ready(Ok(())),
        }
    }
}

impl AsyncWrite for MockH2Io {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut task::Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.write_results.pop_front() {
            Some(Poll::Ready(Ok(limit))) => {
                let take: usize = limit.min(buf.len());
                self.written.extend_from_slice(&buf[..take]);
                Poll::Ready(Ok(take))
            }
            Some(Poll::Ready(Err(err))) => Poll::Ready(Err(err)),
            Some(Poll::Pending) => {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            None => {
                self.written.extend_from_slice(buf);
                Poll::Ready(Ok(buf.len()))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut task::Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut task::Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}
