use super::*;

/// Allocates or reuses a default-initialized buffer of length `len` from `list`.
///
/// # Arguments
///
/// - `usize` - Required number of default-initialized elements.
/// - `&mut Vec<Vec<T>>` - Typed free-list of reusable buffers.
///
/// # Returns
///
/// - `PooledSlice<T>` - A zero/default-initialized slice of length `len`.
#[inline]
pub(crate) fn alloc_from_list<T>(len: usize, list: &mut Vec<Vec<T>>) -> PooledSlice<T>
where
    T: Default + Clone,
{
    if len == 0 {
        return PooledSlice(Vec::new());
    }
    let max_cap: usize = len
        .saturating_mul(BROTLI_POOL_MAX_WASTE_RATIO)
        .max(BROTLI_POOL_SMALL_ELEM_THRESHOLD);
    let mut best_index: Option<usize> = None;
    let mut best_cap: usize = usize::MAX;
    for (idx, item) in list.iter().enumerate() {
        let cap: usize = item.capacity();
        if cap >= len && cap <= max_cap && cap < best_cap {
            best_cap = cap;
            best_index = Some(idx);
            if cap == len {
                break;
            }
        }
    }
    if let Some(idx) = best_index {
        let mut buf: Vec<T> = list.swap_remove(idx);
        buf.clear();
        buf.resize(len, T::default());
        return PooledSlice(buf);
    }
    PooledSlice(vec![T::default(); len])
}

/// Allocates or reuses a buffer of length `len` from `list` without re-zeroing already-initialized elements.
///
/// Used exclusively by the quality-1 Brotli encoder for scratch buffers that are fully overwritten
/// (`command_buf_`, `literal_buf_`, `storage_`) or explicitly zeroed by Brotli (`large_table_`).
///
/// # Arguments
///
/// - `usize` - Required number of elements.
/// - `&mut Vec<Vec<T>>` - Typed free-list of reusable buffers.
///
/// # Returns
///
/// - `PooledSlice<T>` - An initialized slice of length `len`.
#[inline]
pub(crate) fn alloc_from_list_reuse<T>(len: usize, list: &mut Vec<Vec<T>>) -> PooledSlice<T>
where
    T: Default + Clone,
{
    if len == 0 {
        return PooledSlice(Vec::new());
    }
    let max_cap: usize = len
        .saturating_mul(BROTLI_POOL_MAX_WASTE_RATIO)
        .max(BROTLI_POOL_SMALL_ELEM_THRESHOLD);
    let mut best_index: Option<usize> = None;
    let mut best_cap: usize = usize::MAX;
    for (idx, item) in list.iter().enumerate() {
        let cap: usize = item.capacity();
        if cap >= len && cap <= max_cap && cap < best_cap {
            best_cap = cap;
            best_index = Some(idx);
            if cap == len {
                break;
            }
        }
    }
    if let Some(idx) = best_index {
        let mut buf: Vec<T> = list.swap_remove(idx);
        if buf.len() >= len {
            buf.truncate(len);
        } else {
            buf.resize(len, T::default());
        }
        return PooledSlice(buf);
    }
    PooledSlice(vec![T::default(); len])
}

/// Returns a freed Brotli buffer to `list` when within capacity bounds.
///
/// # Arguments
///
/// - `PooledSlice<T>` - The buffer to recycle.
/// - `&mut Vec<Vec<T>>` - Typed free-list of reusable buffers.
#[inline]
pub(crate) fn free_to_list<T>(slice: PooledSlice<T>, list: &mut Vec<Vec<T>>) {
    let PooledSlice(buf) = slice;
    let cap: usize = buf.capacity();
    if cap == 0 || cap.saturating_mul(size_of::<T>()) > BROTLI_MAX_POOL_BYTES {
        return;
    }
    if list.len() < BROTLI_MAX_POOL_PER_TYPE {
        list.push(buf);
    }
}

/// No-op metablock observer passed to `BrotliEncoderStateStruct::compress_stream`.
///
/// # Arguments
///
/// - `&mut PredictionModeContextMap<InputReferenceMut<'_>>` - Unused prediction mode map.
/// - `&mut [StaticCommand]` - Unused emitted command slice.
/// - `InputPair<'_>` - Unused input ring slice pair.
/// - `&mut BrotliPoolPtr` - Unused encoder allocator.
#[inline(always)]
pub(crate) fn noop_metablock_cb(
    _: &mut PredictionModeContextMap<InputReferenceMut<'_>>,
    _: &mut [StaticCommand],
    _: InputPair<'_>,
    _: &mut BrotliPoolPtr,
) {
}

/// Appends a Brotli-compressed representation of `data` at explicit `quality` (`0..=11`) directly into `out`.
///
/// # Arguments
///
/// - `&[u8]` - Uncompressed input bytes.
/// - `u32` - Brotli quality level (`0..=11`).
/// - `&mut Vec<u8>` - Destination byte buffer.
///
/// # Returns
///
/// - `bool` - `true` when compression succeeded; `false` on error.
fn encode_into_with_quality(data: &[u8], quality: u32, out: &mut Vec<u8>) -> bool {
    let lgwin: u32 = data
        .len()
        .saturating_add(BROTLI_WINDOW_GAP)
        .next_power_of_two()
        .trailing_zeros()
        .clamp(BROTLI_MIN_WINDOW_BITS, BROTLI_DEFAULT_WINDOW_BITS);
    let size_hint: u32 = u32::try_from(data.len()).unwrap_or(u32::MAX);
    BROTLI_WORKSPACE.with(|cell: &RefCell<BrotliWorkspace>| {
        let mut ws: RefMut<'_, BrotliWorkspace> = cell.borrow_mut();
        let BrotliWorkspace {
            pool,
            encode_scratch,
            ..
        } = &mut *ws;
        let pool_ptr: RawPtr<BrotliBufferPool> = RawPtr::from_mut(pool.as_mut());
        let mut state: BrotliEncoderStateStruct<BrotliPoolPtr> =
            BrotliEncoderStateStruct::new(BrotliPoolPtr { pool: pool_ptr });
        state.set_parameter(BrotliEncoderParameter::BROTLI_PARAM_QUALITY, quality);
        state.set_parameter(BrotliEncoderParameter::BROTLI_PARAM_LGWIN, lgwin);
        state.set_parameter(BrotliEncoderParameter::BROTLI_PARAM_SIZE_HINT, size_hint);
        let mut available_in: usize = data.len();
        let mut input_offset: usize = 0;
        let mut total_out: Option<usize> = Some(0);
        let scratch: &mut [u8] = encode_scratch.as_mut();
        let mut ok: bool = true;
        while !state.is_finished() {
            let mut available_out: usize = scratch.len();
            let mut output_offset: usize = 0;
            ok = state.compress_stream(
                BrotliEncoderOperation::BROTLI_OPERATION_FINISH,
                &mut available_in,
                data,
                &mut input_offset,
                &mut available_out,
                scratch,
                &mut output_offset,
                &mut total_out,
                &mut noop_metablock_cb,
            );
            out.extend_from_slice(&scratch[..output_offset]);
        }
        BrotliEncoderDestroyInstance(&mut state);
        ok
    })
}

/// Appends a Brotli-compressed representation of `data` directly into `out`.
///
/// # Arguments
///
/// - `&[u8]` - Uncompressed input bytes.
/// - `&mut Vec<u8>` - Destination byte buffer.
///
/// # Returns
///
/// - `bool` - `true` when compression succeeded; `false` on error.
pub(crate) fn encode_into(data: &[u8], out: &mut Vec<u8>) -> bool {
    if data.is_empty() {
        out.extend_from_slice(BROTLI_EMPTY_STREAM);
        return true;
    }
    encode_into_with_quality(data, BROTLI_DEFAULT_QUALITY, out)
}

/// Compresses the given data using the Brotli compression algorithm.
///
/// The bytes are compressed through `BrotliEncoderStateStruct` backed by a thread-local buffer
/// pool and a payload-sized sliding window, producing a standard RFC 7932 Brotli stream that any
/// `Content-Encoding: br` consumer can decode. An empty owned `Vec<u8>` is returned on failure.
///
/// # Arguments
///
/// - `&'_ [u8]` - The bytes to compress.
/// - `usize` - The capacity hint for the output buffer.
///
/// # Returns
///
/// - `Cow<'_, [u8]>` - The compressed bytes, or an empty owned `Vec<u8>` on failure.
pub(crate) fn encode(data: &'_ [u8], buffer_size: usize) -> Cow<'_, [u8]> {
    if data.is_empty() {
        return Cow::Borrowed(BROTLI_EMPTY_STREAM);
    }
    let lgwin: u32 = data
        .len()
        .saturating_add(BROTLI_WINDOW_GAP)
        .next_power_of_two()
        .trailing_zeros()
        .clamp(BROTLI_MIN_WINDOW_BITS, BROTLI_DEFAULT_WINDOW_BITS);
    let size_hint: u32 = u32::try_from(data.len()).unwrap_or(u32::MAX);
    let encoded: Vec<u8> = BROTLI_WORKSPACE.with(|cell: &RefCell<BrotliWorkspace>| {
        let mut ws: RefMut<'_, BrotliWorkspace> = cell.borrow_mut();
        let BrotliWorkspace {
            pool,
            encode_scratch,
            ..
        } = &mut *ws;
        let pool_ptr: RawPtr<BrotliBufferPool> = RawPtr::from_mut(pool.as_mut());
        let mut state: BrotliEncoderStateStruct<BrotliPoolPtr> =
            BrotliEncoderStateStruct::new(BrotliPoolPtr { pool: pool_ptr });
        state.set_parameter(
            BrotliEncoderParameter::BROTLI_PARAM_QUALITY,
            BROTLI_DEFAULT_QUALITY,
        );
        state.set_parameter(BrotliEncoderParameter::BROTLI_PARAM_LGWIN, lgwin);
        state.set_parameter(BrotliEncoderParameter::BROTLI_PARAM_SIZE_HINT, size_hint);
        let mut available_in: usize = data.len();
        let mut input_offset: usize = 0;
        let mut total_out: Option<usize> = Some(0);
        let scratch: &mut [u8] = encode_scratch.as_mut();
        let mut available_out: usize = scratch.len();
        let mut output_offset: usize = 0;
        let _: bool = state.compress_stream(
            BrotliEncoderOperation::BROTLI_OPERATION_FINISH,
            &mut available_in,
            data,
            &mut input_offset,
            &mut available_out,
            scratch,
            &mut output_offset,
            &mut total_out,
            &mut noop_metablock_cb,
        );
        let out: Vec<u8> = if state.is_finished() {
            scratch[..output_offset].to_vec()
        } else {
            let initial_capacity: usize = output_offset
                .saturating_add((available_in >> 1).saturating_add(64))
                .max(buffer_size.min(data.len().saturating_add(64)));
            let mut buf: Vec<u8> = Vec::with_capacity(initial_capacity);
            buf.extend_from_slice(&scratch[..output_offset]);
            while !state.is_finished() {
                let mut next_avail_out: usize = scratch.len();
                let mut next_out_offset: usize = 0;
                let _: bool = state.compress_stream(
                    BrotliEncoderOperation::BROTLI_OPERATION_FINISH,
                    &mut available_in,
                    data,
                    &mut input_offset,
                    &mut next_avail_out,
                    scratch,
                    &mut next_out_offset,
                    &mut total_out,
                    &mut noop_metablock_cb,
                );
                buf.extend_from_slice(&scratch[..next_out_offset]);
            }
            buf
        };
        BrotliEncoderDestroyInstance(&mut state);
        out
    });
    Cow::Owned(encoded)
}

/// Decompresses Brotli-compressed data.
///
/// Decoding uses `BrotliDecompressStream` backed by the thread-local buffer pool while enforcing
/// `MAX_DECOMPRESSED_BYTES`. An empty owned `Vec<u8>` is returned when the input is invalid or
/// exceeds the decompression limit.
///
/// # Arguments
///
/// - `&'_ [u8]` - The Brotli-compressed bytes to decode.
/// - `usize` - The capacity hint for the output buffer.
///
/// # Returns
///
/// - `Cow<'_, [u8]>` - The decompressed bytes, or an empty owned `Vec<u8>` on failure.
pub(crate) fn decode(data: &'_ [u8], buffer_size: usize) -> Cow<'_, [u8]> {
    if data.is_empty() {
        return Cow::Owned(Vec::new());
    }
    let decoded: Option<Vec<u8>> = BROTLI_WORKSPACE.with(|cell: &RefCell<BrotliWorkspace>| {
        let mut ws: RefMut<'_, BrotliWorkspace> = cell.borrow_mut();
        let BrotliWorkspace {
            pool,
            decode_scratch,
            ..
        } = &mut *ws;
        let BrotliBufferPool {
            buf_u8,
            buf_u32,
            buf_huffman_code,
            ..
        } = pool.as_mut();
        let mut state: BrotliState<
            TypedPoolAlloc<'_, u8>,
            TypedPoolAlloc<'_, u32>,
            TypedPoolAlloc<'_, HuffmanCode>,
        > = BrotliState::new(
            TypedPoolAlloc { list: buf_u8 },
            TypedPoolAlloc { list: buf_u32 },
            TypedPoolAlloc {
                list: buf_huffman_code,
            },
        );
        let mut available_in: usize = data.len();
        let mut input_offset: usize = 0;
        let mut total_out: usize = 0;
        let scratch: &mut [u8] = decode_scratch.as_mut();
        let mut out: Option<Vec<u8>> = None;
        loop {
            let mut available_out: usize = scratch.len();
            let mut output_offset: usize = 0;
            let result: BrotliResult = BrotliDecompressStream(
                &mut available_in,
                &mut input_offset,
                data,
                &mut available_out,
                &mut output_offset,
                scratch,
                &mut total_out,
                &mut state,
            );
            let current_len: usize = out.as_ref().map_or(0, Vec::len);
            if current_len.saturating_add(output_offset) > MAX_DECOMPRESSED_BYTES {
                return None;
            }
            match result {
                BrotliResult::ResultSuccess => {
                    return match out {
                        Some(mut buf) => {
                            buf.extend_from_slice(&scratch[..output_offset]);
                            Some(buf)
                        }
                        None => Some(scratch[..output_offset].to_vec()),
                    };
                }
                BrotliResult::NeedsMoreOutput => {
                    let buf: &mut Vec<u8> = out.get_or_insert_with(|| {
                        let initial_capacity: usize = data
                            .len()
                            .saturating_mul(4)
                            .min(buffer_size.max(BROTLI_HINT_DIRECT_CAP))
                            .max(output_offset.saturating_mul(2))
                            .min(MAX_DECOMPRESSED_BYTES);
                        Vec::with_capacity(initial_capacity)
                    });
                    buf.extend_from_slice(&scratch[..output_offset]);
                }
                BrotliResult::NeedsMoreInput | BrotliResult::ResultFailure => {
                    return None;
                }
            }
        }
    });
    Cow::Owned(decoded.unwrap_or_default())
}
