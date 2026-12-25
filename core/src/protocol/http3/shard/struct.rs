use super::*;

/// Collection of one or more QUIC endpoints plus an optional exclusive-socket dispatcher thread.
pub(crate) struct QuicEndpointSet {
    /// Bound QUIC endpoint(s) served concurrently.
    pub(crate) endpoints: Vec<Endpoint>,
    /// Optional OS thread handle joined on shutdown.
    pub(crate) dispatcher: Option<thread::JoinHandle<()>>,
    /// Optional stop signal paired with `dispatcher`.
    pub(crate) dispatcher_stop: Option<Sender<()>>,
}
