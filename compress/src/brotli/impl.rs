use super::*;

/// Implements [`Default`] for [`BrotliWorkspace`].
impl Default for BrotliWorkspace {
    /// Initializes empty typed buffer pools and reusable streaming scratch buffers.
    ///
    /// # Returns
    ///
    /// - `Self` - A freshly initialized thread-local Brotli workspace.
    fn default() -> Self {
        Self {
            pool: Box::default(),
            encode_scratch: vec![0u8; BROTLI_ENCODE_SCRATCH_LEN].into_boxed_slice(),
            decode_scratch: vec![0u8; BROTLI_DECODE_SCRATCH_LEN].into_boxed_slice(),
        }
    }
}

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

/// Implements [`Allocator<T>`] for [`TypedPoolAlloc`].
impl<T> Allocator<T> for TypedPoolAlloc<'_, T>
where
    T: Default + Clone,
{
    type AllocatedMemory = PooledSlice<T>;

    /// Allocates or reuses a default-initialized slice of length `len` from the borrowed free-list.
    ///
    /// # Arguments
    ///
    /// - `usize` - Number of elements required.
    ///
    /// # Returns
    ///
    /// - `Self::AllocatedMemory` - A pooled slice of length `len`.
    #[inline(always)]
    fn alloc_cell(&mut self, len: usize) -> Self::AllocatedMemory {
        let Self { list } = self;
        alloc_from_list(len, list)
    }

    /// Returns a buffer to the borrowed free-list when within size caps.
    ///
    /// # Arguments
    ///
    /// - `Self::AllocatedMemory` - The slice to recycle.
    #[inline(always)]
    fn free_cell(&mut self, data: Self::AllocatedMemory) {
        let Self { list } = self;
        free_to_list(data, list);
    }
}

/// Implements [`BrotliAlloc`] for [`BrotliPoolPtr`].
impl BrotliAlloc for BrotliPoolPtr {}

/// Implements [`Allocator<u8>`] for [`BrotliPoolPtr`].
impl Allocator<u8> for BrotliPoolPtr {
    type AllocatedMemory = PooledSlice<u8>;

    /// Allocates or reuses a zero-initialized `u8` buffer from the borrowed pool.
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
        let Self { pool } = self;
        // SAFETY: `pool` points to the exclusively borrowed thread-local `BrotliBufferPool` for this call.
        let pool_ref: &mut BrotliBufferPool = unsafe { pool.as_mut() };
        alloc_from_list_reuse(len, &mut pool_ref.buf_u8)
    }

    /// Returns a `u8` buffer to the borrowed pool when within size caps.
    ///
    /// # Arguments
    ///
    /// - `Self::AllocatedMemory` - The slice to recycle.
    #[inline(always)]
    fn free_cell(&mut self, data: Self::AllocatedMemory) {
        let Self { pool } = self;
        // SAFETY: `pool` points to the exclusively borrowed thread-local `BrotliBufferPool` for this call.
        let pool_ref: &mut BrotliBufferPool = unsafe { pool.as_mut() };
        free_to_list(data, &mut pool_ref.buf_u8);
    }
}

/// Implements [`Allocator<u16>`] for [`BrotliPoolPtr`].
impl Allocator<u16> for BrotliPoolPtr {
    type AllocatedMemory = PooledSlice<u16>;

    /// Allocates or reuses a zero-initialized `u16` buffer from the borrowed pool.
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
        let Self { pool } = self;
        // SAFETY: `pool` points to the exclusively borrowed thread-local `BrotliBufferPool` for this call.
        let pool_ref: &mut BrotliBufferPool = unsafe { pool.as_mut() };
        alloc_from_list(len, &mut pool_ref.buf_u16)
    }

    /// Returns a `u16` buffer to the borrowed pool when within size caps.
    ///
    /// # Arguments
    ///
    /// - `Self::AllocatedMemory` - The slice to recycle.
    #[inline(always)]
    fn free_cell(&mut self, data: Self::AllocatedMemory) {
        let Self { pool } = self;
        // SAFETY: `pool` points to the exclusively borrowed thread-local `BrotliBufferPool` for this call.
        let pool_ref: &mut BrotliBufferPool = unsafe { pool.as_mut() };
        free_to_list(data, &mut pool_ref.buf_u16);
    }
}

/// Implements [`Allocator<i32>`] for [`BrotliPoolPtr`].
impl Allocator<i32> for BrotliPoolPtr {
    type AllocatedMemory = PooledSlice<i32>;

    /// Allocates or reuses a zero-initialized `i32` buffer from the borrowed pool.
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
        let Self { pool } = self;
        // SAFETY: `pool` points to the exclusively borrowed thread-local `BrotliBufferPool` for this call.
        let pool_ref: &mut BrotliBufferPool = unsafe { pool.as_mut() };
        alloc_from_list_reuse(len, &mut pool_ref.buf_i32)
    }

    /// Returns an `i32` buffer to the borrowed pool when within size caps.
    ///
    /// # Arguments
    ///
    /// - `Self::AllocatedMemory` - The slice to recycle.
    #[inline(always)]
    fn free_cell(&mut self, data: Self::AllocatedMemory) {
        let Self { pool } = self;
        // SAFETY: `pool` points to the exclusively borrowed thread-local `BrotliBufferPool` for this call.
        let pool_ref: &mut BrotliBufferPool = unsafe { pool.as_mut() };
        free_to_list(data, &mut pool_ref.buf_i32);
    }
}

/// Implements [`Allocator<u32>`] for [`BrotliPoolPtr`].
impl Allocator<u32> for BrotliPoolPtr {
    type AllocatedMemory = PooledSlice<u32>;

    /// Allocates or reuses a zero-initialized `u32` buffer from the borrowed pool.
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
        let Self { pool } = self;
        // SAFETY: `pool` points to the exclusively borrowed thread-local `BrotliBufferPool` for this call.
        let pool_ref: &mut BrotliBufferPool = unsafe { pool.as_mut() };
        alloc_from_list_reuse(len, &mut pool_ref.buf_u32)
    }

    /// Returns a `u32` buffer to the borrowed pool when within size caps.
    ///
    /// # Arguments
    ///
    /// - `Self::AllocatedMemory` - The slice to recycle.
    #[inline(always)]
    fn free_cell(&mut self, data: Self::AllocatedMemory) {
        let Self { pool } = self;
        // SAFETY: `pool` points to the exclusively borrowed thread-local `BrotliBufferPool` for this call.
        let pool_ref: &mut BrotliBufferPool = unsafe { pool.as_mut() };
        free_to_list(data, &mut pool_ref.buf_u32);
    }
}

/// Implements [`Allocator<u64>`] for [`BrotliPoolPtr`].
impl Allocator<u64> for BrotliPoolPtr {
    type AllocatedMemory = PooledSlice<u64>;

    /// Allocates or reuses a zero-initialized `u64` buffer from the borrowed pool.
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
        let Self { pool } = self;
        // SAFETY: `pool` points to the exclusively borrowed thread-local `BrotliBufferPool` for this call.
        let pool_ref: &mut BrotliBufferPool = unsafe { pool.as_mut() };
        alloc_from_list(len, &mut pool_ref.buf_u64)
    }

    /// Returns a `u64` buffer to the borrowed pool when within size caps.
    ///
    /// # Arguments
    ///
    /// - `Self::AllocatedMemory` - The slice to recycle.
    #[inline(always)]
    fn free_cell(&mut self, data: Self::AllocatedMemory) {
        let Self { pool } = self;
        // SAFETY: `pool` points to the exclusively borrowed thread-local `BrotliBufferPool` for this call.
        let pool_ref: &mut BrotliBufferPool = unsafe { pool.as_mut() };
        free_to_list(data, &mut pool_ref.buf_u64);
    }
}

/// Implements [`Allocator<Command>`] for [`BrotliPoolPtr`].
impl Allocator<Command> for BrotliPoolPtr {
    type AllocatedMemory = PooledSlice<Command>;

    /// Allocates or reuses a `Command` buffer from the borrowed pool.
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
        let Self { pool } = self;
        // SAFETY: `pool` points to the exclusively borrowed thread-local `BrotliBufferPool` for this call.
        let pool_ref: &mut BrotliBufferPool = unsafe { pool.as_mut() };
        alloc_from_list(len, &mut pool_ref.buf_command)
    }

    /// Returns a `Command` buffer to the borrowed pool when within size caps.
    ///
    /// # Arguments
    ///
    /// - `Self::AllocatedMemory` - The slice to recycle.
    #[inline(always)]
    fn free_cell(&mut self, data: Self::AllocatedMemory) {
        let Self { pool } = self;
        // SAFETY: `pool` points to the exclusively borrowed thread-local `BrotliBufferPool` for this call.
        let pool_ref: &mut BrotliBufferPool = unsafe { pool.as_mut() };
        free_to_list(data, &mut pool_ref.buf_command);
    }
}

/// Implements [`Allocator<floatX>`] for [`BrotliPoolPtr`].
impl Allocator<floatX> for BrotliPoolPtr {
    type AllocatedMemory = PooledSlice<floatX>;

    /// Allocates or reuses a `floatX` buffer from the borrowed pool.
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
        let Self { pool } = self;
        // SAFETY: `pool` points to the exclusively borrowed thread-local `BrotliBufferPool` for this call.
        let pool_ref: &mut BrotliBufferPool = unsafe { pool.as_mut() };
        alloc_from_list(len, &mut pool_ref.buf_float)
    }

    /// Returns a `floatX` buffer to the borrowed pool when within size caps.
    ///
    /// # Arguments
    ///
    /// - `Self::AllocatedMemory` - The slice to recycle.
    #[inline(always)]
    fn free_cell(&mut self, data: Self::AllocatedMemory) {
        let Self { pool } = self;
        // SAFETY: `pool` points to the exclusively borrowed thread-local `BrotliBufferPool` for this call.
        let pool_ref: &mut BrotliBufferPool = unsafe { pool.as_mut() };
        free_to_list(data, &mut pool_ref.buf_float);
    }
}

/// Implements [`Allocator<v8>`] for [`BrotliPoolPtr`].
impl Allocator<v8> for BrotliPoolPtr {
    type AllocatedMemory = PooledSlice<v8>;

    /// Allocates or reuses a `v8` buffer from the borrowed pool.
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
        let Self { pool } = self;
        // SAFETY: `pool` points to the exclusively borrowed thread-local `BrotliBufferPool` for this call.
        let pool_ref: &mut BrotliBufferPool = unsafe { pool.as_mut() };
        alloc_from_list(len, &mut pool_ref.buf_v8)
    }

    /// Returns a `v8` buffer to the borrowed pool when within size caps.
    ///
    /// # Arguments
    ///
    /// - `Self::AllocatedMemory` - The slice to recycle.
    #[inline(always)]
    fn free_cell(&mut self, data: Self::AllocatedMemory) {
        let Self { pool } = self;
        // SAFETY: `pool` points to the exclusively borrowed thread-local `BrotliBufferPool` for this call.
        let pool_ref: &mut BrotliBufferPool = unsafe { pool.as_mut() };
        free_to_list(data, &mut pool_ref.buf_v8);
    }
}

/// Implements [`Allocator<s16>`] for [`BrotliPoolPtr`].
impl Allocator<s16> for BrotliPoolPtr {
    type AllocatedMemory = PooledSlice<s16>;

    /// Allocates or reuses an `s16` buffer from the borrowed pool.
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
        let Self { pool } = self;
        // SAFETY: `pool` points to the exclusively borrowed thread-local `BrotliBufferPool` for this call.
        let pool_ref: &mut BrotliBufferPool = unsafe { pool.as_mut() };
        alloc_from_list(len, &mut pool_ref.buf_s16)
    }

    /// Returns an `s16` buffer to the borrowed pool when within size caps.
    ///
    /// # Arguments
    ///
    /// - `Self::AllocatedMemory` - The slice to recycle.
    #[inline(always)]
    fn free_cell(&mut self, data: Self::AllocatedMemory) {
        let Self { pool } = self;
        // SAFETY: `pool` points to the exclusively borrowed thread-local `BrotliBufferPool` for this call.
        let pool_ref: &mut BrotliBufferPool = unsafe { pool.as_mut() };
        free_to_list(data, &mut pool_ref.buf_s16);
    }
}

/// Implements [`Allocator<PDF>`] for [`BrotliPoolPtr`].
impl Allocator<PDF> for BrotliPoolPtr {
    type AllocatedMemory = PooledSlice<PDF>;

    /// Allocates or reuses a `PDF` buffer from the borrowed pool.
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
        let Self { pool } = self;
        // SAFETY: `pool` points to the exclusively borrowed thread-local `BrotliBufferPool` for this call.
        let pool_ref: &mut BrotliBufferPool = unsafe { pool.as_mut() };
        alloc_from_list(len, &mut pool_ref.buf_pdf)
    }

    /// Returns a `PDF` buffer to the borrowed pool when within size caps.
    ///
    /// # Arguments
    ///
    /// - `Self::AllocatedMemory` - The slice to recycle.
    #[inline(always)]
    fn free_cell(&mut self, data: Self::AllocatedMemory) {
        let Self { pool } = self;
        // SAFETY: `pool` points to the exclusively borrowed thread-local `BrotliBufferPool` for this call.
        let pool_ref: &mut BrotliBufferPool = unsafe { pool.as_mut() };
        free_to_list(data, &mut pool_ref.buf_pdf);
    }
}

/// Implements [`Allocator<StaticCommand>`] for [`BrotliPoolPtr`].
impl Allocator<StaticCommand> for BrotliPoolPtr {
    type AllocatedMemory = PooledSlice<StaticCommand>;

    /// Allocates or reuses a `StaticCommand` buffer from the borrowed pool.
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
        let Self { pool } = self;
        // SAFETY: `pool` points to the exclusively borrowed thread-local `BrotliBufferPool` for this call.
        let pool_ref: &mut BrotliBufferPool = unsafe { pool.as_mut() };
        alloc_from_list(len, &mut pool_ref.buf_static_command)
    }

    /// Returns a `StaticCommand` buffer to the borrowed pool when within size caps.
    ///
    /// # Arguments
    ///
    /// - `Self::AllocatedMemory` - The slice to recycle.
    #[inline(always)]
    fn free_cell(&mut self, data: Self::AllocatedMemory) {
        let Self { pool } = self;
        // SAFETY: `pool` points to the exclusively borrowed thread-local `BrotliBufferPool` for this call.
        let pool_ref: &mut BrotliBufferPool = unsafe { pool.as_mut() };
        free_to_list(data, &mut pool_ref.buf_static_command);
    }
}

/// Implements [`Allocator<HistogramLiteral>`] for [`BrotliPoolPtr`].
impl Allocator<HistogramLiteral> for BrotliPoolPtr {
    type AllocatedMemory = PooledSlice<HistogramLiteral>;

    /// Allocates or reuses a `HistogramLiteral` buffer from the borrowed pool.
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
        let Self { pool } = self;
        // SAFETY: `pool` points to the exclusively borrowed thread-local `BrotliBufferPool` for this call.
        let pool_ref: &mut BrotliBufferPool = unsafe { pool.as_mut() };
        alloc_from_list(len, &mut pool_ref.buf_hist_literal)
    }

    /// Returns a `HistogramLiteral` buffer to the borrowed pool when within size caps.
    ///
    /// # Arguments
    ///
    /// - `Self::AllocatedMemory` - The slice to recycle.
    #[inline(always)]
    fn free_cell(&mut self, data: Self::AllocatedMemory) {
        let Self { pool } = self;
        // SAFETY: `pool` points to the exclusively borrowed thread-local `BrotliBufferPool` for this call.
        let pool_ref: &mut BrotliBufferPool = unsafe { pool.as_mut() };
        free_to_list(data, &mut pool_ref.buf_hist_literal);
    }
}

/// Implements [`Allocator<HistogramCommand>`] for [`BrotliPoolPtr`].
impl Allocator<HistogramCommand> for BrotliPoolPtr {
    type AllocatedMemory = PooledSlice<HistogramCommand>;

    /// Allocates or reuses a `HistogramCommand` buffer from the borrowed pool.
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
        let Self { pool } = self;
        // SAFETY: `pool` points to the exclusively borrowed thread-local `BrotliBufferPool` for this call.
        let pool_ref: &mut BrotliBufferPool = unsafe { pool.as_mut() };
        alloc_from_list(len, &mut pool_ref.buf_hist_command)
    }

    /// Returns a `HistogramCommand` buffer to the borrowed pool when within size caps.
    ///
    /// # Arguments
    ///
    /// - `Self::AllocatedMemory` - The slice to recycle.
    #[inline(always)]
    fn free_cell(&mut self, data: Self::AllocatedMemory) {
        let Self { pool } = self;
        // SAFETY: `pool` points to the exclusively borrowed thread-local `BrotliBufferPool` for this call.
        let pool_ref: &mut BrotliBufferPool = unsafe { pool.as_mut() };
        free_to_list(data, &mut pool_ref.buf_hist_command);
    }
}

/// Implements [`Allocator<HistogramDistance>`] for [`BrotliPoolPtr`].
impl Allocator<HistogramDistance> for BrotliPoolPtr {
    type AllocatedMemory = PooledSlice<HistogramDistance>;

    /// Allocates or reuses a `HistogramDistance` buffer from the borrowed pool.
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
        let Self { pool } = self;
        // SAFETY: `pool` points to the exclusively borrowed thread-local `BrotliBufferPool` for this call.
        let pool_ref: &mut BrotliBufferPool = unsafe { pool.as_mut() };
        alloc_from_list(len, &mut pool_ref.buf_hist_distance)
    }

    /// Returns a `HistogramDistance` buffer to the borrowed pool when within size caps.
    ///
    /// # Arguments
    ///
    /// - `Self::AllocatedMemory` - The slice to recycle.
    #[inline(always)]
    fn free_cell(&mut self, data: Self::AllocatedMemory) {
        let Self { pool } = self;
        // SAFETY: `pool` points to the exclusively borrowed thread-local `BrotliBufferPool` for this call.
        let pool_ref: &mut BrotliBufferPool = unsafe { pool.as_mut() };
        free_to_list(data, &mut pool_ref.buf_hist_distance);
    }
}

/// Implements [`Allocator<HistogramPair>`] for [`BrotliPoolPtr`].
impl Allocator<HistogramPair> for BrotliPoolPtr {
    type AllocatedMemory = PooledSlice<HistogramPair>;

    /// Allocates or reuses a `HistogramPair` buffer from the borrowed pool.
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
        let Self { pool } = self;
        // SAFETY: `pool` points to the exclusively borrowed thread-local `BrotliBufferPool` for this call.
        let pool_ref: &mut BrotliBufferPool = unsafe { pool.as_mut() };
        alloc_from_list(len, &mut pool_ref.buf_hist_pair)
    }

    /// Returns a `HistogramPair` buffer to the borrowed pool when within size caps.
    ///
    /// # Arguments
    ///
    /// - `Self::AllocatedMemory` - The slice to recycle.
    #[inline(always)]
    fn free_cell(&mut self, data: Self::AllocatedMemory) {
        let Self { pool } = self;
        // SAFETY: `pool` points to the exclusively borrowed thread-local `BrotliBufferPool` for this call.
        let pool_ref: &mut BrotliBufferPool = unsafe { pool.as_mut() };
        free_to_list(data, &mut pool_ref.buf_hist_pair);
    }
}

/// Implements [`Allocator<ContextType>`] for [`BrotliPoolPtr`].
impl Allocator<ContextType> for BrotliPoolPtr {
    type AllocatedMemory = PooledSlice<ContextType>;

    /// Allocates or reuses a `ContextType` buffer from the borrowed pool.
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
        let Self { pool } = self;
        // SAFETY: `pool` points to the exclusively borrowed thread-local `BrotliBufferPool` for this call.
        let pool_ref: &mut BrotliBufferPool = unsafe { pool.as_mut() };
        alloc_from_list(len, &mut pool_ref.buf_context_type)
    }

    /// Returns a `ContextType` buffer to the borrowed pool when within size caps.
    ///
    /// # Arguments
    ///
    /// - `Self::AllocatedMemory` - The slice to recycle.
    #[inline(always)]
    fn free_cell(&mut self, data: Self::AllocatedMemory) {
        let Self { pool } = self;
        // SAFETY: `pool` points to the exclusively borrowed thread-local `BrotliBufferPool` for this call.
        let pool_ref: &mut BrotliBufferPool = unsafe { pool.as_mut() };
        free_to_list(data, &mut pool_ref.buf_context_type);
    }
}

/// Implements [`Allocator<HuffmanTree>`] for [`BrotliPoolPtr`].
impl Allocator<HuffmanTree> for BrotliPoolPtr {
    type AllocatedMemory = PooledSlice<HuffmanTree>;

    /// Allocates or reuses a `HuffmanTree` buffer from the borrowed pool.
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
        let Self { pool } = self;
        // SAFETY: `pool` points to the exclusively borrowed thread-local `BrotliBufferPool` for this call.
        let pool_ref: &mut BrotliBufferPool = unsafe { pool.as_mut() };
        alloc_from_list(len, &mut pool_ref.buf_huffman_tree)
    }

    /// Returns a `HuffmanTree` buffer to the borrowed pool when within size caps.
    ///
    /// # Arguments
    ///
    /// - `Self::AllocatedMemory` - The slice to recycle.
    #[inline(always)]
    fn free_cell(&mut self, data: Self::AllocatedMemory) {
        let Self { pool } = self;
        // SAFETY: `pool` points to the exclusively borrowed thread-local `BrotliBufferPool` for this call.
        let pool_ref: &mut BrotliBufferPool = unsafe { pool.as_mut() };
        free_to_list(data, &mut pool_ref.buf_huffman_tree);
    }
}

/// Implements [`Allocator<ZopfliNode>`] for [`BrotliPoolPtr`].
impl Allocator<ZopfliNode> for BrotliPoolPtr {
    type AllocatedMemory = PooledSlice<ZopfliNode>;

    /// Allocates or reuses a `ZopfliNode` buffer from the borrowed pool.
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
        let Self { pool } = self;
        // SAFETY: `pool` points to the exclusively borrowed thread-local `BrotliBufferPool` for this call.
        let pool_ref: &mut BrotliBufferPool = unsafe { pool.as_mut() };
        alloc_from_list(len, &mut pool_ref.buf_zopfli_node)
    }

    /// Returns a `ZopfliNode` buffer to the borrowed pool when within size caps.
    ///
    /// # Arguments
    ///
    /// - `Self::AllocatedMemory` - The slice to recycle.
    #[inline(always)]
    fn free_cell(&mut self, data: Self::AllocatedMemory) {
        let Self { pool } = self;
        // SAFETY: `pool` points to the exclusively borrowed thread-local `BrotliBufferPool` for this call.
        let pool_ref: &mut BrotliBufferPool = unsafe { pool.as_mut() };
        free_to_list(data, &mut pool_ref.buf_zopfli_node);
    }
}
