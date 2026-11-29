use super::*;

/// The HTTP/2 connection half shared by every request stream of one connection.
pub(crate) type ConnectionH2<T> = h2::server::Connection<T, H2BodyBuf>;

/// Pooled `(Stream, Arc<Mutex<H2DirectState>>)` pair reused across HTTP/2 requests.
pub(crate) type PooledH2Stream = (Stream, Arc<Mutex<H2DirectState>>);
