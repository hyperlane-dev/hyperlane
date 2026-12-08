use super::*;

impl SecureRandom for FailingSecureRandom {
    fn fill(&self, _buf: &mut [u8]) -> Result<(), GetRandomFailed> {
        Err(GetRandomFailed)
    }
}

impl Wake for DummyWake {
    fn wake(self: Arc<Self>) {
        self.wakes.fetch_add(1, sync::atomic::Ordering::Relaxed);
    }
}

impl fmt::Debug for DummyUdpPoller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DummyUdpPoller").finish()
    }
}

impl UdpPoller for DummyUdpPoller {
    fn poll_writable(self: Pin<&mut Self>, _cx: &mut task::Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl fmt::Debug for MockAsyncUdpSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MockAsyncUdpSocket").finish()
    }
}

impl MockAsyncUdpSocket {
    pub(super) fn new(steps: Vec<MockUdpStep>) -> Self {
        Self {
            state: Mutex::new(MockUdpState {
                steps: VecDeque::from(steps),
                waker: None,
            }),
            local: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4433),
        }
    }

    pub(super) fn push_step(&self, step: MockUdpStep) {
        let mut guard: MutexGuard<'_, MockUdpState> = self.state.lock().unwrap();
        guard.steps.push_back(step);
        if let Some(w) = guard.waker.take() {
            w.wake();
        }
    }

    pub(super) fn push_steps(&self, steps: Vec<MockUdpStep>) {
        let mut guard: MutexGuard<'_, MockUdpState> = self.state.lock().unwrap();
        guard.steps.extend(steps);
        if let Some(w) = guard.waker.take() {
            w.wake();
        }
    }
}

impl AsyncUdpSocket for MockAsyncUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(DummyUdpPoller)
    }

    fn try_send(&self, _transmit: &Transmit<'_>) -> io::Result<()> {
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut task::Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut guard: MutexGuard<'_, MockUdpState> = self.state.lock().unwrap();
        let Some(step) = guard.steps.pop_front() else {
            guard.waker = Some(cx.waker().clone());
            return Poll::Pending;
        };
        match step {
            MockUdpStep::Err(kind) => Poll::Ready(Err(io::Error::new(kind, "mock udp err"))),
            MockUdpStep::Packets(packets) => {
                let count: usize = packets.len().min(bufs.len()).min(meta.len());
                for (idx, (data, stride)) in packets.into_iter().take(count).enumerate() {
                    let len: usize = data.len().min(bufs[idx].len());
                    bufs[idx][..len].copy_from_slice(&data[..len]);
                    meta[idx] = RecvMeta {
                        addr: self.local,
                        len,
                        stride,
                        ecn: None,
                        dst_ip: None,
                    };
                }
                Poll::Ready(Ok(count))
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }

    fn max_transmit_segments(&self) -> usize {
        4
    }

    fn max_receive_segments(&self) -> usize {
        4
    }

    fn may_fragment(&self) -> bool {
        false
    }
}
