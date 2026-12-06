use super::*;

impl MockIo {
    pub(super) fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(MockIoInner {
                reads: VecDeque::new(),
                writes: VecDeque::new(),
                written: Vec::new(),
                eof_when_empty: false,
            })),
            peer: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40001),
            local: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
        }
    }

    pub(super) fn set_eof_when_empty(&self, value: bool) {
        self.inner.lock().unwrap().eof_when_empty = value;
    }

    pub(super) fn push_read(&self, bytes: Vec<u8>) {
        self.inner
            .lock()
            .unwrap()
            .reads
            .push_back(ReadStep::Data(bytes));
    }

    pub(super) fn push_read_step(&self, step: ReadStep) {
        self.inner.lock().unwrap().reads.push_back(step);
    }

    pub(super) fn push_write_step(&self, step: WriteStep) {
        self.inner.lock().unwrap().writes.push_back(step);
    }

    pub(super) fn take_written(&self) -> Vec<u8> {
        mem::take(&mut self.inner.lock().unwrap().written)
    }
}

impl Transport for MockIo {
    fn peer_addr(&self) -> Result<SocketAddr, io::Error> {
        Ok(self.peer)
    }

    fn local_addr(&self) -> Result<SocketAddr, io::Error> {
        Ok(self.local)
    }
}

impl AsyncRead for MockIo {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut guard: MutexGuard<'_, MockIoInner> = self.inner.lock().unwrap();
        match guard.reads.pop_front() {
            Some(ReadStep::Data(mut data)) => {
                let take: usize = data.len().min(buf.remaining());
                buf.put_slice(&data[..take]);
                if take < data.len() {
                    let rem: Vec<u8> = data.split_off(take);
                    guard.reads.push_front(ReadStep::Data(rem));
                }
                Poll::Ready(Ok(()))
            }
            Some(ReadStep::Pending) => Poll::Pending,
            Some(ReadStep::Eof) => Poll::Ready(Ok(())),
            Some(ReadStep::Err(kind)) => Poll::Ready(Err(io::Error::new(kind, "mock read err"))),
            None if guard.eof_when_empty => Poll::Ready(Ok(())),
            None => Poll::Pending,
        }
    }
}

impl AsyncWrite for MockIo {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut task::Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut guard: MutexGuard<'_, MockIoInner> = self.inner.lock().unwrap();
        match guard.writes.pop_front() {
            Some(WriteStep::Allow(limit)) => {
                let take: usize = buf.len().min(limit);
                guard.written.extend_from_slice(&buf[..take]);
                Poll::Ready(Ok(take))
            }
            Some(WriteStep::Zero) => Poll::Ready(Ok(0)),
            Some(WriteStep::Pending) => Poll::Pending,
            Some(WriteStep::Err(kind)) => Poll::Ready(Err(io::Error::new(kind, "mock write err"))),
            None => {
                guard.written.extend_from_slice(buf);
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
