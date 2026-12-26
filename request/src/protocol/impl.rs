use super::*;

/// Inherent implementation of [`WireRequestBuf`].
impl WireRequestBuf {
    /// Returns the initialized serialized HTTP/1.1 wire bytes.
    ///
    /// # Returns
    ///
    /// - `&[u8]` - Complete wire request slice ready to transmit.
    #[inline(always)]
    pub(crate) fn as_slice(&self) -> &[u8] {
        let Self {
            stack,
            stack_len,
            heap,
        } = self;
        match heap {
            Some(vec) => vec.as_slice(),
            None => {
                // SAFETY: Every byte in `0..*stack_len` was written during serialization.
                unsafe { slice::from_raw_parts(stack.as_ptr().cast::<u8>(), *stack_len) }
            }
        }
    }

    /// Returns any heap-backed storage to the worker-local client buffer pool.
    #[inline(always)]
    pub(crate) fn recycle(self) {
        let Self { heap, .. } = self;
        if let Some(vec) = heap {
            return_client_buffer(vec);
        }
    }
}
