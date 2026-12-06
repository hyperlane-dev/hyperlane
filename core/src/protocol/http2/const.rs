/// Maximum HTTP/2 DATA frame payload stored inline without heap allocation.
pub(crate) const H2_INLINE_BODY_CAP: usize = 128;

/// Maximum number of pooled HTTP/2 DATA body buffers retained per worker thread.
pub(crate) const MAX_POOLED_H2_BODIES: usize = 64;

/// Maximum retained capacity of a recycled HTTP/2 `HeaderMap` kept across pooled streams.
pub(crate) const H2_RECYCLED_HEADER_CAP: usize = 64;

/// Failure reported if an HTTP/2 response head is emitted more than once on the same stream.
pub(crate) const RESPONSE_HEAD_ALREADY_SENT: &str = "response head already sent";
