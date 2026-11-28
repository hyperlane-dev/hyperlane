/// Maximum HTTP/2 DATA frame payload stored inline without heap allocation.
pub(crate) const H2_INLINE_BODY_CAP: usize = 64;

/// Maximum number of pooled HTTP/2 DATA body buffers retained per worker thread.
pub(crate) const MAX_POOLED_H2_BODIES: usize = 64;
