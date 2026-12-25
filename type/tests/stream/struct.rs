use super::*;

pub(crate) struct TestTransport {
    stream: DuplexStream,
}

impl TestTransport {
    pub(crate) fn new(stream: DuplexStream) -> Self {
        Self { stream }
    }
}

impl Transport for TestTransport {
    fn peer_addr(&self) -> Result<SocketAddr, io::Error> {
        Err(ErrorKind::Unsupported.into())
    }

    fn local_addr(&self) -> Result<SocketAddr, io::Error> {
        Err(ErrorKind::Unsupported.into())
    }
}

impl AsyncRead for TestTransport {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for TestTransport {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().stream).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
    }
}

impl Debug for TestTransport {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("TestTransport")
    }
}

pub(crate) struct FailingTransport;

impl Transport for FailingTransport {
    fn peer_addr(&self) -> Result<SocketAddr, io::Error> {
        Err(ErrorKind::Unsupported.into())
    }

    fn local_addr(&self) -> Result<SocketAddr, io::Error> {
        Err(ErrorKind::Unsupported.into())
    }
}

impl AsyncRead for FailingTransport {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Err(io::Error::other("failing transport read")))
    }
}

impl AsyncWrite for FailingTransport {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Err(io::Error::other("failing transport write")))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl Debug for FailingTransport {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("FailingTransport")
    }
}

pub(crate) struct ScriptedReadTransport {
    reads: VecDeque<io::Result<Vec<u8>>>,
    written: Vec<u8>,
}

impl ScriptedReadTransport {
    pub(crate) fn new(reads: VecDeque<io::Result<Vec<u8>>>) -> Self {
        Self {
            reads,
            written: Vec::new(),
        }
    }
}

impl Transport for ScriptedReadTransport {
    fn peer_addr(&self) -> Result<SocketAddr, io::Error> {
        Err(ErrorKind::Unsupported.into())
    }

    fn local_addr(&self) -> Result<SocketAddr, io::Error> {
        Err(ErrorKind::Unsupported.into())
    }
}

impl AsyncRead for ScriptedReadTransport {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this: &mut Self = self.get_mut();
        match this.reads.pop_front() {
            Some(Ok(chunk)) => {
                let take_len: usize = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..take_len]);
                if take_len < chunk.len() {
                    this.reads.push_front(Ok(chunk[take_len..].to_vec()));
                }
                Poll::Ready(Ok(()))
            }
            Some(Err(err)) => Poll::Ready(Err(err)),
            None => Poll::Ready(Ok(())),
        }
    }
}

impl AsyncWrite for ScriptedReadTransport {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut().written.extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl Debug for ScriptedReadTransport {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("ScriptedReadTransport")
    }
}

pub(crate) struct DirectResponseTransport {
    stream: DuplexStream,
    fallback_none: bool,
    pending_once: bool,
}

impl DirectResponseTransport {
    pub(crate) fn new(stream: DuplexStream, fallback_none: bool, pending_once: bool) -> Self {
        Self {
            stream,
            fallback_none,
            pending_once,
        }
    }
}

impl Transport for DirectResponseTransport {
    fn peer_addr(&self) -> Result<SocketAddr, io::Error> {
        Err(ErrorKind::Unsupported.into())
    }

    fn local_addr(&self) -> Result<SocketAddr, io::Error> {
        Err(ErrorKind::Unsupported.into())
    }

    fn supports_direct_response(&self) -> bool {
        true
    }

    fn poll_write_response(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        _response: &mut Response,
        _is_head: bool,
    ) -> Option<Poll<io::Result<()>>> {
        let this: &mut Self = self.get_mut();
        if this.fallback_none {
            return None;
        }
        if this.pending_once {
            this.pending_once = false;
            cx.waker().wake_by_ref();
            return Some(Poll::Pending);
        }
        Some(Poll::Ready(Ok(())))
    }
}

impl AsyncRead for DirectResponseTransport {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for DirectResponseTransport {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().stream).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
    }
}

impl Debug for DirectResponseTransport {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("DirectResponseTransport")
    }
}

pub(crate) struct VectoredMockTransport {
    written: Vec<u8>,
    max_chunk: usize,
    pending_once: bool,
    write_zero: bool,
    fail_err: bool,
}

impl VectoredMockTransport {
    pub(crate) fn new(
        max_chunk: usize,
        pending_once: bool,
        write_zero: bool,
        fail_err: bool,
    ) -> Self {
        Self {
            written: Vec::new(),
            max_chunk,
            pending_once,
            write_zero,
            fail_err,
        }
    }
}

impl Transport for VectoredMockTransport {
    fn peer_addr(&self) -> Result<SocketAddr, io::Error> {
        Err(ErrorKind::Unsupported.into())
    }

    fn local_addr(&self) -> Result<SocketAddr, io::Error> {
        Err(ErrorKind::Unsupported.into())
    }
}

impl AsyncRead for VectoredMockTransport {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for VectoredMockTransport {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this: &mut Self = self.get_mut();
        if this.fail_err {
            return Poll::Ready(Err(io::Error::other("vectored fail")));
        }
        if this.write_zero {
            return Poll::Ready(Ok(0));
        }
        if this.pending_once {
            this.pending_once = false;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        let take: usize = buf.len().min(this.max_chunk);
        this.written.extend_from_slice(&buf[..take]);
        Poll::Ready(Ok(take))
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this: &mut Self = self.get_mut();
        if this.fail_err {
            return Poll::Ready(Err(io::Error::other("vectored fail")));
        }
        if this.write_zero {
            return Poll::Ready(Ok(0));
        }
        if this.pending_once {
            this.pending_once = false;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        let mut budget: usize = this.max_chunk;
        let mut total: usize = 0;
        for slice in bufs {
            if budget == 0 {
                break;
            }
            let take: usize = slice.len().min(budget);
            this.written.extend_from_slice(&slice[..take]);
            total += take;
            budget -= take;
        }
        Poll::Ready(Ok(total))
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl Debug for VectoredMockTransport {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("VectoredMockTransport")
    }
}
