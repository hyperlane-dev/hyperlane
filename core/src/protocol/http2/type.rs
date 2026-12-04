use super::*;

/// The HTTP/2 connection half shared by every request stream of one connection.
pub(crate) type ConnectionH2<T> = h2::server::Connection<T, H2BodyBuf>;

/// Pooled boxed HTTP/2 `Stream` reused across requests without `Arc` or `Mutex`.
pub(crate) type PooledH2Stream = Stream;
