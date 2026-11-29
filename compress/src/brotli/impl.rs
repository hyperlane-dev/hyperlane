use super::*;

/// Implements [`Default`] for [`PooledSlice`].
impl<T> Default for PooledSlice<T> {
    /// Creates an empty [`PooledSlice`] without heap allocation.
    ///
    /// # Returns
    ///
    /// - `Self` - An empty pooled slice.
    #[inline(always)]
    fn default() -> Self {
        Self(Vec::new())
    }
}

/// Implements [`SliceWrapper`] for [`PooledSlice`].
impl<T> SliceWrapper<T> for PooledSlice<T> {
    /// Returns a shared view of the slice elements.
    ///
    /// # Returns
    ///
    /// - `&[T]` - Borrowed element slice.
    #[inline(always)]
    fn slice(&self) -> &[T] {
        let Self(inner) = self;
        inner.as_slice()
    }
}

/// Implements [`SliceWrapperMut`] for [`PooledSlice`].
impl<T> SliceWrapperMut<T> for PooledSlice<T> {
    /// Returns a mutable view of the slice elements.
    ///
    /// # Returns
    ///
    /// - `&mut [T]` - Mutably borrowed element slice.
    #[inline(always)]
    fn slice_mut(&mut self) -> &mut [T] {
        let Self(inner) = self;
        inner.as_mut_slice()
    }
}

/// Implements [`Drop`] for [`BrotliEncoderGuard`].
impl Drop for BrotliEncoderGuard {
    /// Destroys the Brotli encoder state so every internal allocation returns to the thread-local pool.
    #[inline(always)]
    fn drop(&mut self) {
        let Self(state) = self;
        BrotliEncoderDestroyInstance(state);
    }
}

/// Implements [`BrotliAlloc`] for [`BrotliTlAlloc`].
impl BrotliAlloc for BrotliTlAlloc {}

/// Implements [`Allocator<u8>`] for [`BrotliTlAlloc`].
impl Allocator<u8> for BrotliTlAlloc {
    type AllocatedMemory = PooledSlice<u8>;

    /// Allocates or reuses a zero-initialized `u8` buffer from the thread-local pool.
    ///
    /// # Arguments
    ///
    /// - `usize` - Number of elements required.
    ///
    /// # Returns
    ///
    /// - `Self::AllocatedMemory` - A pooled `u8` slice of length `len`.
    #[inline(always)]
    fn alloc_cell(&mut self, len: usize) -> Self::AllocatedMemory {
        alloc_from_pool(len, |pool: &mut BrotliBufferPool| &mut pool.buf_u8)
    }

    /// Returns a `u8` buffer to the thread-local pool when within size caps.
    ///
    /// # Arguments
    ///
    /// - `Self::AllocatedMemory` - The slice to recycle.
    #[inline(always)]
    fn free_cell(&mut self, data: Self::AllocatedMemory) {
        free_to_pool(data, |pool: &mut BrotliBufferPool| &mut pool.buf_u8);
    }
}

/// Implements [`Allocator<u16>`] for [`BrotliTlAlloc`].
impl Allocator<u16> for BrotliTlAlloc {
    type AllocatedMemory = PooledSlice<u16>;

    /// Allocates or reuses a zero-initialized `u16` buffer from the thread-local pool.
    ///
    /// # Arguments
    ///
    /// - `usize` - Number of elements required.
    ///
    /// # Returns
    ///
    /// - `Self::AllocatedMemory` - A pooled `u16` slice of length `len`.
    #[inline(always)]
    fn alloc_cell(&mut self, len: usize) -> Self::AllocatedMemory {
        alloc_from_pool(len, |pool: &mut BrotliBufferPool| &mut pool.buf_u16)
    }

    /// Returns a `u16` buffer to the thread-local pool when within size caps.
    ///
    /// # Arguments
    ///
    /// - `Self::AllocatedMemory` - The slice to recycle.
    #[inline(always)]
    fn free_cell(&mut self, data: Self::AllocatedMemory) {
        free_to_pool(data, |pool: &mut BrotliBufferPool| &mut pool.buf_u16);
    }
}

/// Implements [`Allocator<i32>`] for [`BrotliTlAlloc`].
impl Allocator<i32> for BrotliTlAlloc {
    type AllocatedMemory = PooledSlice<i32>;

    /// Allocates or reuses a zero-initialized `i32` buffer from the thread-local pool.
    ///
    /// # Arguments
    ///
    /// - `usize` - Number of elements required.
    ///
    /// # Returns
    ///
    /// - `Self::AllocatedMemory` - A pooled `i32` slice of length `len`.
    #[inline(always)]
    fn alloc_cell(&mut self, len: usize) -> Self::AllocatedMemory {
        alloc_from_pool(len, |pool: &mut BrotliBufferPool| &mut pool.buf_i32)
    }

    /// Returns an `i32` buffer to the thread-local pool when within size caps.
    ///
    /// # Arguments
    ///
    /// - `Self::AllocatedMemory` - The slice to recycle.
    #[inline(always)]
    fn free_cell(&mut self, data: Self::AllocatedMemory) {
        free_to_pool(data, |pool: &mut BrotliBufferPool| &mut pool.buf_i32);
    }
}

/// Implements [`Allocator<u32>`] for [`BrotliTlAlloc`].
impl Allocator<u32> for BrotliTlAlloc {
    type AllocatedMemory = PooledSlice<u32>;

    /// Allocates or reuses a zero-initialized `u32` buffer from the thread-local pool.
    ///
    /// # Arguments
    ///
    /// - `usize` - Number of elements required.
    ///
    /// # Returns
    ///
    /// - `Self::AllocatedMemory` - A pooled `u32` slice of length `len`.
    #[inline(always)]
    fn alloc_cell(&mut self, len: usize) -> Self::AllocatedMemory {
        alloc_from_pool(len, |pool: &mut BrotliBufferPool| &mut pool.buf_u32)
    }

    /// Returns a `u32` buffer to the thread-local pool when within size caps.
    ///
    /// # Arguments
    ///
    /// - `Self::AllocatedMemory` - The slice to recycle.
    #[inline(always)]
    fn free_cell(&mut self, data: Self::AllocatedMemory) {
        free_to_pool(data, |pool: &mut BrotliBufferPool| &mut pool.buf_u32);
    }
}

/// Implements [`Allocator<u64>`] for [`BrotliTlAlloc`].
impl Allocator<u64> for BrotliTlAlloc {
    type AllocatedMemory = PooledSlice<u64>;

    /// Allocates or reuses a zero-initialized `u64` buffer from the thread-local pool.
    ///
    /// # Arguments
    ///
    /// - `usize` - Number of elements required.
    ///
    /// # Returns
    ///
    /// - `Self::AllocatedMemory` - A pooled `u64` slice of length `len`.
    #[inline(always)]
    fn alloc_cell(&mut self, len: usize) -> Self::AllocatedMemory {
        alloc_from_pool(len, |pool: &mut BrotliBufferPool| &mut pool.buf_u64)
    }

    /// Returns a `u64` buffer to the thread-local pool when within size caps.
    ///
    /// # Arguments
    ///
    /// - `Self::AllocatedMemory` - The slice to recycle.
    #[inline(always)]
    fn free_cell(&mut self, data: Self::AllocatedMemory) {
        free_to_pool(data, |pool: &mut BrotliBufferPool| &mut pool.buf_u64);
    }
}

/// Implements [`Allocator<Command>`] for [`BrotliTlAlloc`].
impl Allocator<Command> for BrotliTlAlloc {
    type AllocatedMemory = PooledSlice<Command>;

    /// Allocates or reuses a `Command` buffer from the thread-local pool.
    ///
    /// # Arguments
    ///
    /// - `usize` - Number of elements required.
    ///
    /// # Returns
    ///
    /// - `Self::AllocatedMemory` - A pooled `Command` slice of length `len`.
    #[inline(always)]
    fn alloc_cell(&mut self, len: usize) -> Self::AllocatedMemory {
        alloc_from_pool(len, |pool: &mut BrotliBufferPool| &mut pool.buf_command)
    }

    /// Returns a `Command` buffer to the thread-local pool when within size caps.
    ///
    /// # Arguments
    ///
    /// - `Self::AllocatedMemory` - The slice to recycle.
    #[inline(always)]
    fn free_cell(&mut self, data: Self::AllocatedMemory) {
        free_to_pool(data, |pool: &mut BrotliBufferPool| &mut pool.buf_command);
    }
}

/// Implements [`Allocator<floatX>`] for [`BrotliTlAlloc`].
impl Allocator<floatX> for BrotliTlAlloc {
    type AllocatedMemory = PooledSlice<floatX>;

    /// Allocates or reuses a `floatX` buffer from the thread-local pool.
    ///
    /// # Arguments
    ///
    /// - `usize` - Number of elements required.
    ///
    /// # Returns
    ///
    /// - `Self::AllocatedMemory` - A pooled `floatX` slice of length `len`.
    #[inline(always)]
    fn alloc_cell(&mut self, len: usize) -> Self::AllocatedMemory {
        alloc_from_pool(len, |pool: &mut BrotliBufferPool| &mut pool.buf_float)
    }

    /// Returns a `floatX` buffer to the thread-local pool when within size caps.
    ///
    /// # Arguments
    ///
    /// - `Self::AllocatedMemory` - The slice to recycle.
    #[inline(always)]
    fn free_cell(&mut self, data: Self::AllocatedMemory) {
        free_to_pool(data, |pool: &mut BrotliBufferPool| &mut pool.buf_float);
    }
}

/// Implements [`Allocator<v8>`] for [`BrotliTlAlloc`].
impl Allocator<v8> for BrotliTlAlloc {
    type AllocatedMemory = PooledSlice<v8>;

    /// Allocates or reuses a `v8` buffer from the thread-local pool.
    ///
    /// # Arguments
    ///
    /// - `usize` - Number of elements required.
    ///
    /// # Returns
    ///
    /// - `Self::AllocatedMemory` - A pooled `v8` slice of length `len`.
    #[inline(always)]
    fn alloc_cell(&mut self, len: usize) -> Self::AllocatedMemory {
        alloc_from_pool(len, |pool: &mut BrotliBufferPool| &mut pool.buf_v8)
    }

    /// Returns a `v8` buffer to the thread-local pool when within size caps.
    ///
    /// # Arguments
    ///
    /// - `Self::AllocatedMemory` - The slice to recycle.
    #[inline(always)]
    fn free_cell(&mut self, data: Self::AllocatedMemory) {
        free_to_pool(data, |pool: &mut BrotliBufferPool| &mut pool.buf_v8);
    }
}

/// Implements [`Allocator<s16>`] for [`BrotliTlAlloc`].
impl Allocator<s16> for BrotliTlAlloc {
    type AllocatedMemory = PooledSlice<s16>;

    /// Allocates or reuses an `s16` buffer from the thread-local pool.
    ///
    /// # Arguments
    ///
    /// - `usize` - Number of elements required.
    ///
    /// # Returns
    ///
    /// - `Self::AllocatedMemory` - A pooled `s16` slice of length `len`.
    #[inline(always)]
    fn alloc_cell(&mut self, len: usize) -> Self::AllocatedMemory {
        alloc_from_pool(len, |pool: &mut BrotliBufferPool| &mut pool.buf_s16)
    }

    /// Returns an `s16` buffer to the thread-local pool when within size caps.
    ///
    /// # Arguments
    ///
    /// - `Self::AllocatedMemory` - The slice to recycle.
    #[inline(always)]
    fn free_cell(&mut self, data: Self::AllocatedMemory) {
        free_to_pool(data, |pool: &mut BrotliBufferPool| &mut pool.buf_s16);
    }
}

/// Implements [`Allocator<PDF>`] for [`BrotliTlAlloc`].
impl Allocator<PDF> for BrotliTlAlloc {
    type AllocatedMemory = PooledSlice<PDF>;

    /// Allocates or reuses a `PDF` buffer from the thread-local pool.
    ///
    /// # Arguments
    ///
    /// - `usize` - Number of elements required.
    ///
    /// # Returns
    ///
    /// - `Self::AllocatedMemory` - A pooled `PDF` slice of length `len`.
    #[inline(always)]
    fn alloc_cell(&mut self, len: usize) -> Self::AllocatedMemory {
        alloc_from_pool(len, |pool: &mut BrotliBufferPool| &mut pool.buf_pdf)
    }

    /// Returns a `PDF` buffer to the thread-local pool when within size caps.
    ///
    /// # Arguments
    ///
    /// - `Self::AllocatedMemory` - The slice to recycle.
    #[inline(always)]
    fn free_cell(&mut self, data: Self::AllocatedMemory) {
        free_to_pool(data, |pool: &mut BrotliBufferPool| &mut pool.buf_pdf);
    }
}

/// Implements [`Allocator<StaticCommand>`] for [`BrotliTlAlloc`].
impl Allocator<StaticCommand> for BrotliTlAlloc {
    type AllocatedMemory = PooledSlice<StaticCommand>;

    /// Allocates or reuses a `StaticCommand` buffer from the thread-local pool.
    ///
    /// # Arguments
    ///
    /// - `usize` - Number of elements required.
    ///
    /// # Returns
    ///
    /// - `Self::AllocatedMemory` - A pooled `StaticCommand` slice of length `len`.
    #[inline(always)]
    fn alloc_cell(&mut self, len: usize) -> Self::AllocatedMemory {
        alloc_from_pool(len, |pool: &mut BrotliBufferPool| {
            &mut pool.buf_static_command
        })
    }

    /// Returns a `StaticCommand` buffer to the thread-local pool when within size caps.
    ///
    /// # Arguments
    ///
    /// - `Self::AllocatedMemory` - The slice to recycle.
    #[inline(always)]
    fn free_cell(&mut self, data: Self::AllocatedMemory) {
        free_to_pool(data, |pool: &mut BrotliBufferPool| {
            &mut pool.buf_static_command
        });
    }
}

/// Implements [`Allocator<HistogramLiteral>`] for [`BrotliTlAlloc`].
impl Allocator<HistogramLiteral> for BrotliTlAlloc {
    type AllocatedMemory = PooledSlice<HistogramLiteral>;

    /// Allocates or reuses a `HistogramLiteral` buffer from the thread-local pool.
    ///
    /// # Arguments
    ///
    /// - `usize` - Number of elements required.
    ///
    /// # Returns
    ///
    /// - `Self::AllocatedMemory` - A pooled `HistogramLiteral` slice of length `len`.
    #[inline(always)]
    fn alloc_cell(&mut self, len: usize) -> Self::AllocatedMemory {
        alloc_from_pool(len, |pool: &mut BrotliBufferPool| {
            &mut pool.buf_hist_literal
        })
    }

    /// Returns a `HistogramLiteral` buffer to the thread-local pool when within size caps.
    ///
    /// # Arguments
    ///
    /// - `Self::AllocatedMemory` - The slice to recycle.
    #[inline(always)]
    fn free_cell(&mut self, data: Self::AllocatedMemory) {
        free_to_pool(data, |pool: &mut BrotliBufferPool| {
            &mut pool.buf_hist_literal
        });
    }
}

/// Implements [`Allocator<HistogramCommand>`] for [`BrotliTlAlloc`].
impl Allocator<HistogramCommand> for BrotliTlAlloc {
    type AllocatedMemory = PooledSlice<HistogramCommand>;

    /// Allocates or reuses a `HistogramCommand` buffer from the thread-local pool.
    ///
    /// # Arguments
    ///
    /// - `usize` - Number of elements required.
    ///
    /// # Returns
    ///
    /// - `Self::AllocatedMemory` - A pooled `HistogramCommand` slice of length `len`.
    #[inline(always)]
    fn alloc_cell(&mut self, len: usize) -> Self::AllocatedMemory {
        alloc_from_pool(len, |pool: &mut BrotliBufferPool| {
            &mut pool.buf_hist_command
        })
    }

    /// Returns a `HistogramCommand` buffer to the thread-local pool when within size caps.
    ///
    /// # Arguments
    ///
    /// - `Self::AllocatedMemory` - The slice to recycle.
    #[inline(always)]
    fn free_cell(&mut self, data: Self::AllocatedMemory) {
        free_to_pool(data, |pool: &mut BrotliBufferPool| {
            &mut pool.buf_hist_command
        });
    }
}

/// Implements [`Allocator<HistogramDistance>`] for [`BrotliTlAlloc`].
impl Allocator<HistogramDistance> for BrotliTlAlloc {
    type AllocatedMemory = PooledSlice<HistogramDistance>;

    /// Allocates or reuses a `HistogramDistance` buffer from the thread-local pool.
    ///
    /// # Arguments
    ///
    /// - `usize` - Number of elements required.
    ///
    /// # Returns
    ///
    /// - `Self::AllocatedMemory` - A pooled `HistogramDistance` slice of length `len`.
    #[inline(always)]
    fn alloc_cell(&mut self, len: usize) -> Self::AllocatedMemory {
        alloc_from_pool(len, |pool: &mut BrotliBufferPool| {
            &mut pool.buf_hist_distance
        })
    }

    /// Returns a `HistogramDistance` buffer to the thread-local pool when within size caps.
    ///
    /// # Arguments
    ///
    /// - `Self::AllocatedMemory` - The slice to recycle.
    #[inline(always)]
    fn free_cell(&mut self, data: Self::AllocatedMemory) {
        free_to_pool(data, |pool: &mut BrotliBufferPool| {
            &mut pool.buf_hist_distance
        });
    }
}

/// Implements [`Allocator<HistogramPair>`] for [`BrotliTlAlloc`].
impl Allocator<HistogramPair> for BrotliTlAlloc {
    type AllocatedMemory = PooledSlice<HistogramPair>;

    /// Allocates or reuses a `HistogramPair` buffer from the thread-local pool.
    ///
    /// # Arguments
    ///
    /// - `usize` - Number of elements required.
    ///
    /// # Returns
    ///
    /// - `Self::AllocatedMemory` - A pooled `HistogramPair` slice of length `len`.
    #[inline(always)]
    fn alloc_cell(&mut self, len: usize) -> Self::AllocatedMemory {
        alloc_from_pool(len, |pool: &mut BrotliBufferPool| &mut pool.buf_hist_pair)
    }

    /// Returns a `HistogramPair` buffer to the thread-local pool when within size caps.
    ///
    /// # Arguments
    ///
    /// - `Self::AllocatedMemory` - The slice to recycle.
    #[inline(always)]
    fn free_cell(&mut self, data: Self::AllocatedMemory) {
        free_to_pool(data, |pool: &mut BrotliBufferPool| &mut pool.buf_hist_pair);
    }
}

/// Implements [`Allocator<ContextType>`] for [`BrotliTlAlloc`].
impl Allocator<ContextType> for BrotliTlAlloc {
    type AllocatedMemory = PooledSlice<ContextType>;

    /// Allocates or reuses a `ContextType` buffer from the thread-local pool.
    ///
    /// # Arguments
    ///
    /// - `usize` - Number of elements required.
    ///
    /// # Returns
    ///
    /// - `Self::AllocatedMemory` - A pooled `ContextType` slice of length `len`.
    #[inline(always)]
    fn alloc_cell(&mut self, len: usize) -> Self::AllocatedMemory {
        alloc_from_pool(len, |pool: &mut BrotliBufferPool| {
            &mut pool.buf_context_type
        })
    }

    /// Returns a `ContextType` buffer to the thread-local pool when within size caps.
    ///
    /// # Arguments
    ///
    /// - `Self::AllocatedMemory` - The slice to recycle.
    #[inline(always)]
    fn free_cell(&mut self, data: Self::AllocatedMemory) {
        free_to_pool(data, |pool: &mut BrotliBufferPool| {
            &mut pool.buf_context_type
        });
    }
}

/// Implements [`Allocator<HuffmanTree>`] for [`BrotliTlAlloc`].
impl Allocator<HuffmanTree> for BrotliTlAlloc {
    type AllocatedMemory = PooledSlice<HuffmanTree>;

    /// Allocates or reuses a `HuffmanTree` buffer from the thread-local pool.
    ///
    /// # Arguments
    ///
    /// - `usize` - Number of elements required.
    ///
    /// # Returns
    ///
    /// - `Self::AllocatedMemory` - A pooled `HuffmanTree` slice of length `len`.
    #[inline(always)]
    fn alloc_cell(&mut self, len: usize) -> Self::AllocatedMemory {
        alloc_from_pool(len, |pool: &mut BrotliBufferPool| {
            &mut pool.buf_huffman_tree
        })
    }

    /// Returns a `HuffmanTree` buffer to the thread-local pool when within size caps.
    ///
    /// # Arguments
    ///
    /// - `Self::AllocatedMemory` - The slice to recycle.
    #[inline(always)]
    fn free_cell(&mut self, data: Self::AllocatedMemory) {
        free_to_pool(data, |pool: &mut BrotliBufferPool| {
            &mut pool.buf_huffman_tree
        });
    }
}

/// Implements [`Allocator<ZopfliNode>`] for [`BrotliTlAlloc`].
impl Allocator<ZopfliNode> for BrotliTlAlloc {
    type AllocatedMemory = PooledSlice<ZopfliNode>;

    /// Allocates or reuses a `ZopfliNode` buffer from the thread-local pool.
    ///
    /// # Arguments
    ///
    /// - `usize` - Number of elements required.
    ///
    /// # Returns
    ///
    /// - `Self::AllocatedMemory` - A pooled `ZopfliNode` slice of length `len`.
    #[inline(always)]
    fn alloc_cell(&mut self, len: usize) -> Self::AllocatedMemory {
        alloc_from_pool(len, |pool: &mut BrotliBufferPool| &mut pool.buf_zopfli_node)
    }

    /// Returns a `ZopfliNode` buffer to the thread-local pool when within size caps.
    ///
    /// # Arguments
    ///
    /// - `Self::AllocatedMemory` - The slice to recycle.
    #[inline(always)]
    fn free_cell(&mut self, data: Self::AllocatedMemory) {
        free_to_pool(data, |pool: &mut BrotliBufferPool| {
            &mut pool.buf_zopfli_node
        });
    }
}

/// Implements [`Allocator<HuffmanCode>`] for [`BrotliTlAlloc`].
impl Allocator<HuffmanCode> for BrotliTlAlloc {
    type AllocatedMemory = PooledSlice<HuffmanCode>;

    /// Allocates or reuses a `HuffmanCode` buffer from the thread-local pool.
    ///
    /// # Arguments
    ///
    /// - `usize` - Number of elements required.
    ///
    /// # Returns
    ///
    /// - `Self::AllocatedMemory` - A pooled `HuffmanCode` slice of length `len`.
    #[inline(always)]
    fn alloc_cell(&mut self, len: usize) -> Self::AllocatedMemory {
        alloc_from_pool(len, |pool: &mut BrotliBufferPool| {
            &mut pool.buf_huffman_code
        })
    }

    /// Returns a `HuffmanCode` buffer to the thread-local pool when within size caps.
    ///
    /// # Arguments
    ///
    /// - `Self::AllocatedMemory` - The slice to recycle.
    #[inline(always)]
    fn free_cell(&mut self, data: Self::AllocatedMemory) {
        free_to_pool(data, |pool: &mut BrotliBufferPool| {
            &mut pool.buf_huffman_code
        });
    }
}
