use super::*;

#[derive(Debug)]
pub(super) struct FailingSecureRandom;

pub(super) struct DummyWake {
    pub(super) wakes: AtomicUsize,
}

pub(super) struct DummyUdpPoller;

pub(super) struct MockUdpState {
    pub(super) steps: VecDeque<MockUdpStep>,
    pub(super) waker: Option<Waker>,
}

pub(super) struct MockAsyncUdpSocket {
    pub(super) state: Mutex<MockUdpState>,
    pub(super) local: SocketAddr,
}
