/// Maximum HTTP/2 DATA frame payload stored inline without heap allocation (fits in one 64-byte cache line).
pub(crate) const H2_INLINE_BODY_CAP: usize = 54;

/// Capacity of the per-stream reusable `BytesMut` slab supplying zero-alloc `Bytes` DATA chunks on HTTP/2.
pub(crate) const H2_WIRE_SLAB_CAPACITY: usize = 16 * 1024;

/// Maximum single HTTP/2 DATA payload sliced from `wire_slab` before using the worker body pool.
pub(crate) const H2_SLAB_MAX_WRITE: usize = 4 * 1024;

/// Maximum number of pooled HTTP/2 DATA body buffers retained per worker thread.
pub(crate) const MAX_POOLED_H2_BODIES: usize = 64;

/// Maximum retained capacity of a recycled HTTP/2 `HeaderMap` kept across pooled streams.
pub(crate) const H2_RECYCLED_HEADER_CAP: usize = 64;

/// Maximum number of reusable HTTP/2 stream slots cached locally per connection.
pub(crate) const H2_CONN_CACHED_SLOTS: usize = 16;

/// Maximum HTTP/2 DATA frame payload size written directly in one final `send_data` call
/// without extra `reserve_capacity` / `poll_capacity` lock round-trips.
pub(crate) const H2_DIRECT_SEND_BODY_LIMIT: usize = 4096;

/// Failure reported if an HTTP/2 response head is emitted more than once on the same stream.
pub(crate) const RESPONSE_HEAD_ALREADY_SENT: &str = "response head already sent";
