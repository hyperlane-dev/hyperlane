use super::*;

#[derive(Debug)]
pub(super) struct TestSseTransport(pub(super) DuplexStream);

pub(super) struct ZeroHintSingleEvent {
    pub(super) item: Option<SseEvent>,
}
