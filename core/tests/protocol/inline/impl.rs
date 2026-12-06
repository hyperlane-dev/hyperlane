use super::*;

impl Future for SmallPendingStatus {
    type Output = Status;

    fn poll(mut self: Pin<&mut Self>, cx: &mut task::Context<'_>) -> Poll<Self::Output> {
        if self.remaining_pending > 0 {
            self.remaining_pending -= 1;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        if self.reject {
            Poll::Ready(Status::Reject)
        } else {
            Poll::Ready(Status::Continue)
        }
    }
}

impl Future for PendingThenStatus {
    type Output = Status;

    fn poll(mut self: Pin<&mut Self>, cx: &mut task::Context<'_>) -> Poll<Self::Output> {
        if !self.polled {
            self.polled = true;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        if self.reject {
            Poll::Ready(Status::Reject)
        } else {
            Poll::Ready(Status::Continue)
        }
    }
}

impl ServerHook for YieldOnceInlineHook {
    async fn new(_stream: &mut Stream, _ctx: &mut Context) -> Self {
        Self {
            reject: false,
            close_hdr: false,
        }
    }

    async fn handle(self, _stream: &mut Stream, ctx: &mut Context) -> Status {
        if self.close_hdr {
            ctx.get_mut_response().set_header(CONNECTION, CLOSE);
        }
        SmallPendingStatus {
            remaining_pending: 1,
            reject: self.reject,
        }
        .await
    }
}

impl ServerHook for BigYieldHook {
    async fn new(_stream: &mut Stream, _ctx: &mut Context) -> Self {
        Self {
            reject: true,
            _pad: [0; 128],
        }
    }

    async fn handle(self, _stream: &mut Stream, _ctx: &mut Context) -> Status {
        PendingThenStatus {
            polled: false,
            reject: self.reject,
            _pad: [0; 128],
        }
        .await
    }
}

impl ServerHook for SyncStatusHook {
    async fn new(_stream: &mut Stream, _ctx: &mut Context) -> Self {
        Self { reject: false }
    }

    async fn handle(self, _stream: &mut Stream, _ctx: &mut Context) -> Status {
        if self.reject {
            Status::Reject
        } else {
            Status::Continue
        }
    }
}

impl ServerHook for YieldOnceRejectHook {
    async fn new(_stream: &mut Stream, _ctx: &mut Context) -> Self {
        Self
    }

    async fn handle(self, _stream: &mut Stream, _ctx: &mut Context) -> Status {
        SmallPendingStatus {
            remaining_pending: 1,
            reject: true,
        }
        .await
    }
}

impl ServerHook for SyncRejectHook {
    async fn new(_stream: &mut Stream, _ctx: &mut Context) -> Self {
        Self
    }

    async fn handle(self, _stream: &mut Stream, _ctx: &mut Context) -> Status {
        Status::Reject
    }
}
