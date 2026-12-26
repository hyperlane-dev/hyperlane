use super::*;

/// Zero-allocation HTTP/2 DATA payload buffer avoiding `Bytes` heap copies on the hot path.
pub(crate) enum H2BodyBuf {
    /// Empty DATA payload used for bare end-of-stream frames.
    Empty,
    /// Small response payload stored inline with zero heap allocation or zero-initialization.
    Inline {
        /// Uninitialized inline byte storage up to [`H2_INLINE_BODY_CAP`] bytes.
        data: [MaybeUninit<u8>; H2_INLINE_BODY_CAP],
        /// Number of initialized bytes in `data`.
        len: u8,
        /// Current unread cursor inside `data`.
        pos: u8,
    },
    /// Medium response payload sliced from a per-stream reusable `BytesMut` slab.
    Slab(Bytes),
    /// Larger response payload backed by a worker-local pooled `Vec<u8>`.
    Pooled {
        /// Pooled heap buffer returned to [`H2_BODY_POOL`] on drop.
        buf: Vec<u8>,
        /// Current unread cursor inside `buf`.
        pos: usize,
    },
}
