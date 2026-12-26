use super::*;

/// Collection of one or more direct `quinn-proto` QUIC endpoints plus an optional dispatcher handle.
pub(crate) struct QuicEndpointSet {
    /// Bound direct `quinn-proto` QUIC endpoint(s) served concurrently.
    pub(crate) endpoints: Vec<H3QuicEndpoint>,
    /// Optional OS thread handle joined on shutdown.
    pub(crate) dispatcher: Option<thread::JoinHandle<()>>,
    /// Optional stop signal paired with `dispatcher`.
    pub(crate) dispatcher_stop: Option<Sender<()>>,
}
