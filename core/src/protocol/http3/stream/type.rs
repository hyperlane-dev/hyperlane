use super::*;

/// Pooled `(Stream, Arc<Mutex<H3DirectState>>)` pair reused across HTTP/3 requests.
pub(crate) type PooledH3Stream = (Stream, Arc<Mutex<H3DirectState>>);
