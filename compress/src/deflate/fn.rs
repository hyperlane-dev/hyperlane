use super::*;

/// Compresses `data` into `out` using a reusable `flate2::Compress` state (raw DEFLATE or gzip).
///
/// # Arguments
///
/// - `&mut flate2::Compress` - The compressor state to reset and reuse.
/// - `&[u8]` - The uncompressed input bytes.
/// - `&mut Vec<u8>` - The destination buffer to append compressed bytes into.
pub(crate) fn compress_with_state(
    compressor: &mut flate2::Compress,
    data: &[u8],
    out: &mut Vec<u8>,
) {
    compressor.reset();
    loop {
        let consumed: usize = compressor.total_in() as usize;
        let input: &[u8] = &data[consumed..];
        if out.capacity() - out.len() < 64 {
            let grow: usize = (input.len() / 2).max(DEFLATE_MIN_RESERVE);
            out.reserve(grow);
        }
        if !matches!(
            compressor.compress_vec(input, out, FlushCompress::Finish),
            Ok(Status::Ok | Status::BufError)
        ) {
            return;
        }
    }
}

/// Compresses `data` into `out` as raw DEFLATE using a thread-local compressor state.
///
/// # Arguments
///
/// - `&[u8]` - The uncompressed input bytes.
/// - `&mut Vec<u8>` - The destination buffer to append compressed bytes into.
pub(crate) fn compress_raw_into(data: &[u8], out: &mut Vec<u8>) {
    if data.len() <= DEFLATE_FAST_MAX_BYTES {
        DEFLATE_FAST_COMPRESSOR.with(|cell: &RefCell<flate2::Compress>| {
            let mut compressor: RefMut<'_, flate2::Compress> = cell.borrow_mut();
            compress_with_state(&mut compressor, data, out);
        });
        return;
    }
    DEFLATE_COMPRESSOR.with(|cell: &RefCell<flate2::Compress>| {
        let mut compressor: RefMut<'_, flate2::Compress> = cell.borrow_mut();
        compress_with_state(&mut compressor, data, out);
    });
}

/// Decompresses one DEFLATE or gzip member from `data` into `out` up to `max_total_len` bytes.
///
/// # Arguments
///
/// - `&mut Decompress` - The decompressor state to reset and reuse.
/// - `bool` - Header flag passed to `Decompress::reset` (`false` for raw DEFLATE, `true` to retain gzip/zlib mode).
/// - `&[u8]` - The compressed input bytes.
/// - `&mut Vec<u8>` - The destination buffer to append decompressed bytes into.
/// - `usize` - Maximum total length allowed for `out`.
///
/// # Returns
///
/// - `Option<usize>` - Number of compressed input bytes consumed on `StreamEnd`, or `None` on
///   error or size-limit breach.
pub(crate) fn decompress_with_state(
    decompressor: &mut Decompress,
    keep_header_mode: bool,
    data: &[u8],
    out: &mut Vec<u8>,
    max_total_len: usize,
) -> Option<usize> {
    decompressor.reset(keep_header_mode);
    let limit: usize = max_total_len.saturating_add(1);
    let mut flush: FlushDecompress = FlushDecompress::Finish;
    loop {
        let max_room: usize = limit - out.len();
        if out.capacity() == out.len() {
            let grow: usize = out
                .capacity()
                .clamp(DEFLATE_MIN_RESERVE, DEFLATE_MAX_GROW_STEP)
                .min(max_room);
            out.reserve(grow);
        }
        let consumed: usize = decompressor.total_in() as usize;
        let input: &[u8] = &data[consumed..];
        let before_in: u64 = decompressor.total_in();
        let before_out: u64 = decompressor.total_out();
        let status: Status = decompressor.decompress_vec(input, out, flush).ok()?;
        if out.len() > max_total_len {
            return None;
        }
        if status == Status::StreamEnd {
            return Some(decompressor.total_in() as usize);
        }
        let progress: u64 =
            (decompressor.total_in() - before_in) | (decompressor.total_out() - before_out);
        if out.len() < out.capacity() && progress == 0 {
            return None;
        }
        flush = FlushDecompress::None;
    }
}

/// Decompresses one raw DEFLATE stream from `data` into `out` up to `max_total_len` bytes.
///
/// # Arguments
///
/// - `&[u8]` - The compressed input bytes.
/// - `&mut Vec<u8>` - The destination buffer to append decompressed bytes into.
/// - `usize` - Maximum total length allowed for `out`.
///
/// # Returns
///
/// - `Option<usize>` - Number of compressed input bytes consumed, or `None` on error.
pub(crate) fn decompress_raw_into_bounded(
    data: &[u8],
    out: &mut Vec<u8>,
    max_total_len: usize,
) -> Option<usize> {
    DEFLATE_DECOMPRESSOR.with(|cell: &RefCell<Decompress>| {
        let mut decompressor: RefMut<'_, Decompress> = cell.borrow_mut();
        decompress_with_state(&mut decompressor, false, data, out, max_total_len)
    })
}

/// Appends a raw Deflate-compressed representation of `data` directly into `out`.
///
/// # Arguments
///
/// - `&[u8]` - Uncompressed input bytes.
/// - `&mut Vec<u8>` - Destination byte buffer.
///
/// # Returns
///
/// - `bool` - `true` when compression succeeded; `false` on error.
#[inline]
pub(crate) fn encode_into(data: &[u8], out: &mut Vec<u8>) -> bool {
    if data.is_empty() {
        out.extend_from_slice(DEFLATE_EMPTY_STREAM);
        return true;
    }
    let reserve_hint: usize = if data.len() <= DEFLATE_DIRECT_RESERVE_MAX {
        data.len().saturating_add(64)
    } else {
        (data.len() >> 1).saturating_add(64)
    };
    if out.capacity() - out.len() < reserve_hint {
        out.reserve(reserve_hint);
    }
    compress_raw_into(data, out);
    true
}

/// Compresses the given data using the Deflate compression algorithm.
///
/// This function takes a byte slice of data and compresses it using the Deflate compression algorithm.
/// The data is compressed via a thread-local reusable compressor state to eliminate per-call state
/// allocations. If compression succeeds, the resulting compressed data is returned as an owned
/// `Vec<u8>`. If any error occurs during the compression process, an empty `Vec<u8>` is returned.
///
/// # Arguments
///
/// - `&'_ [u8]` - A reference to a byte slice containing the data to be compressed.
/// - `usize` - The capacity hint for the output buffer.
///
/// # Returns
///
/// - `Cow<'_, [u8]>` - The compressed data. If compression is successful, the
///   compressed data is returned as an owned `Vec<u8>`. If an error occurs, an empty owned `Vec<u8>`
///   is returned.
pub(crate) fn encode(data: &'_ [u8], buffer_size: usize) -> Cow<'_, [u8]> {
    if data.is_empty() {
        return Cow::Borrowed(DEFLATE_EMPTY_STREAM);
    }
    let hint: usize = if data.len() <= DEFLATE_DIRECT_RESERVE_MAX {
        data.len().saturating_add(64)
    } else {
        (data.len() >> 1).saturating_add(64)
    };
    let initial_capacity: usize = hint.min(buffer_size.max(hint)).max(32);
    let mut out: Vec<u8> = Vec::with_capacity(initial_capacity);
    compress_raw_into(data, &mut out);
    Cow::Owned(out)
}

/// Decompresses Deflate compressed data.
///
/// # Arguments
///
/// - `&'_ [u8]` - A reference to a byte slice containing the compressed data to decode.
/// - `usize` - The capacity hint for decompression.
///
/// # Returns
///
/// - `Cow<'_, [u8]>` - The decompressed data.
pub(crate) fn decode(data: &'_ [u8], buffer_size: usize) -> Cow<'_, [u8]> {
    if data.is_empty() {
        return Cow::Owned(Vec::new());
    }
    let initial_capacity: usize = data
        .len()
        .saturating_mul(8)
        .max(DEFLATE_MIN_RESERVE)
        .min(buffer_size.max(DEFLATE_HINT_DIRECT_CAP))
        .min(MAX_DECOMPRESSED_BYTES);
    let mut decompressed_data: Vec<u8> = Vec::with_capacity(initial_capacity);
    if decompress_raw_into_bounded(data, &mut decompressed_data, MAX_DECOMPRESSED_BYTES).is_none() {
        return Cow::Owned(Vec::new());
    }
    Cow::Owned(decompressed_data)
}
