use super::*;

impl RpcInterceptor for RejectMethodInterceptor {
    fn before_call(&self, method: &str, _: &Option<Value>) -> Result<(), RpcError> {
        let Self { blocked } = self;
        if method == blocked.as_str() {
            return Err(RpcError::custom(
                403,
                "blocked",
                Some(json!({"why": "policy"})),
            ));
        }
        Ok(())
    }
}

impl Future for YieldStepsFuture {
    type Output = Result<Value, RpcError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut task::Context<'_>) -> Poll<Self::Output> {
        let this: &mut Self = self.as_mut().get_mut();
        if this.remaining_polls > 0 {
            this.remaining_polls -= 1;
            if this.wake_by_ref_once {
                this.wake_by_ref_once = false;
                cx.waker().wake_by_ref();
            } else {
                let owned: Waker = cx.waker().clone();
                owned.wake();
            }
            return Poll::Pending;
        }
        Poll::Ready(this.result.take().unwrap_or(Ok(json!(true))))
    }
}

impl Future for SpuriousWakeFuture {
    type Output = Result<Value, RpcError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut task::Context<'_>) -> Poll<Self::Output> {
        let this: &mut Self = self.as_mut().get_mut();
        match this.step {
            0 => {
                this.step = 1;
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            1 => {
                this.step = 2;
                this.saved_waker = Some(cx.waker().clone());
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            _ => {
                if let Some(w) = this.saved_waker.take() {
                    w.wake();
                }
                Poll::Ready(this.result.take().unwrap_or_else(|| Ok(json!("done"))))
            }
        }
    }
}

impl Wake for CountingWake {
    fn wake(self: Arc<Self>) {
        let Self { hits } = self.as_ref();
        hits.fetch_add(1, Ordering::Relaxed);
    }
}

impl<V> Display for ExpectingProbe<V>
where
    V: for<'de> Visitor<'de>,
{
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let Self { visitor } = self;
        visitor.expecting(f)
    }
}
