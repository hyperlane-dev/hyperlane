use super::*;

#[derive(Debug)]
pub(super) struct MockIoInner {
    pub(super) reads: VecDeque<ReadStep>,
    pub(super) writes: VecDeque<WriteStep>,
    pub(super) written: Vec<u8>,
    pub(super) eof_when_empty: bool,
}

#[derive(Clone, Debug)]
pub(super) struct MockIo {
    pub(super) inner: Arc<Mutex<MockIoInner>>,
    pub(super) peer: SocketAddr,
    pub(super) local: SocketAddr,
}
