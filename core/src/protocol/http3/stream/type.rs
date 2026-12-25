use super::*;

/// Pooled boxed HTTP/3 `Stream` reused across requests without `Arc` or `Mutex`.
pub(crate) type PooledH3Stream = Stream;

/// Outcome of the zero-copy stack-buffered HTTP/3 request head fast path (`None` triggers fallback).
pub(super) type H3FastReadResult =
    Result<Option<Option<(H3DecodedRequestMeta, bool)>>, RequestError>;
