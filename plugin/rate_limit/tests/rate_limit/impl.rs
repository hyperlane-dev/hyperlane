use super::*;

impl AsyncRead for NoPeerTransport {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut task::Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> task::Poll<io::Result<()>> {
        task::Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for NoPeerTransport {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut task::Context<'_>,
        buf: &[u8],
    ) -> task::Poll<io::Result<usize>> {
        task::Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut task::Context<'_>) -> task::Poll<io::Result<()>> {
        task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        _: &mut task::Context<'_>,
    ) -> task::Poll<io::Result<()>> {
        task::Poll::Ready(Ok(()))
    }
}

impl Transport for NoPeerTransport {
    fn peer_addr(&self) -> Result<SocketAddr, io::Error> {
        Err(io::Error::new(ErrorKind::Unsupported, "no peer"))
    }

    fn local_addr(&self) -> Result<SocketAddr, io::Error> {
        Err(io::Error::new(ErrorKind::Unsupported, "no local"))
    }
}

impl RateLimitStore for StaticDecisionStore {
    fn check(&self, _: &str) -> RateLimitDecision {
        let Self { decision } = *self;
        decision
    }
}

impl KeyExtractor for ConstantKeyExtractor {
    fn extract(&self, _: &Stream, _: &Context) -> String {
        "static-key".to_owned()
    }
}
