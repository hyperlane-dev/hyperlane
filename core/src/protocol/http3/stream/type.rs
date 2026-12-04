use super::*;

/// Pooled boxed HTTP/3 `Stream` reused across requests without `Arc` or `Mutex`.
pub(crate) type PooledH3Stream = Stream;
