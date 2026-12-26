use super::*;

/// Computes the exact initial reserve size for gzip encoding of `input_len` bytes.
///
/// # Arguments
///
/// - `usize` - Uncompressed payload length in bytes.
///
/// # Returns
///
/// - `usize` - Recommended spare capacity to avoid mid-stream reallocations.
#[inline(always)]
fn gzip_reserve_hint(input_len: usize) -> usize {
    let framing_overhead: usize = GZIP_HEADER_LEN + GZIP_TRAILER_LEN + 16;
    if input_len <= deflate::DEFLATE_DIRECT_RESERVE_MAX {
        input_len.saturating_add(framing_overhead + 64)
    } else {
        (input_len >> 1)
            .saturating_add(framing_overhead)
            .max(framing_overhead.saturating_add(64))
    }
}

/// Appends a Gzip-compressed representation of `data` directly into `out`.
///
/// Uses a thread-local `flate2::Compress::new_gzip` state for single-pass fused CRC32 + DEFLATE
/// encoding without re-reading the input buffer.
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
        out.extend_from_slice(GZIP_EMPTY_STREAM);
        return true;
    }
    let reserve_hint: usize = gzip_reserve_hint(data.len());
    if out.capacity() - out.len() < reserve_hint {
        out.reserve(reserve_hint);
    }
    if data.len() <= GZIP_FAST_MAX_BYTES {
        GZIP_FAST_COMPRESSOR.with(|cell: &RefCell<flate2::Compress>| {
            let mut compressor: RefMut<'_, flate2::Compress> = cell.borrow_mut();
            deflate::compress_with_state(&mut compressor, data, out);
        });
        return true;
    }
    GZIP_COMPRESSOR.with(|cell: &RefCell<flate2::Compress>| {
        let mut compressor: RefMut<'_, flate2::Compress> = cell.borrow_mut();
        deflate::compress_with_state(&mut compressor, data, out);
    });
    true
}

/// Compresses the given data using Gzip compression.
///
/// Compresses the payload in a single fused CRC32 + DEFLATE pass via a thread-local reusable gzip
/// compressor state.
///
/// # Arguments
///
/// - `&'_ [u8]` - A reference to a byte slice containing the data to be compressed.
/// - `usize` - The capacity hint for the output buffer.
///
/// # Returns
///
/// - `Cow<'_, [u8]>` - The compressed data as an owned `Vec<u8>`.
pub(crate) fn encode(data: &'_ [u8], buffer_size: usize) -> Cow<'_, [u8]> {
    if data.is_empty() {
        return Cow::Borrowed(GZIP_EMPTY_STREAM);
    }
    let hint: usize = gzip_reserve_hint(data.len());
    let initial_capacity: usize = if data.len() <= deflate::DEFLATE_DIRECT_RESERVE_MAX {
        hint
    } else {
        hint.min(buffer_size.max(hint))
    };
    let mut out: Vec<u8> = Vec::with_capacity(initial_capacity);
    let _: bool = encode_into(data, &mut out);
    Cow::Owned(out)
}

/// Decompresses the given Gzip-compressed data.
///
/// Supports both single-member and concatenated multi-member RFC 1952 gzip streams in a single
/// fused inflate + CRC32 pass via a thread-local `flate2::Decompress::new_gzip` state while
/// enforcing `MAX_DECOMPRESSED_BYTES`. If decompression fails or exceeds the limit, an empty
/// owned `Vec<u8>` is returned.
///
/// # Arguments
///
/// - `&'_ [u8]` - A reference to a byte slice containing the Gzip-compressed data.
/// - `usize` - A capacity hint for the output buffer.
///
/// # Returns
///
/// - `Cow<'_, [u8]>` - The decompressed data. If decompression is successful, the
///   decompressed data is returned as an owned `Vec<u8>`. If an error occurs, an empty owned `Vec<u8>`
///   is returned.
pub(crate) fn decode(data: &'_ [u8], buffer_size: usize) -> Cow<'_, [u8]> {
    let data_len: usize = data.len();
    if data_len < GZIP_HEADER_LEN + GZIP_TRAILER_LEN {
        return Cow::Owned(Vec::new());
    }
    let trailer_hint: usize = usize::try_from(u32::from_le_bytes([
        data[data_len - 4],
        data[data_len - 3],
        data[data_len - 2],
        data[data_len - 1],
    ]))
    .unwrap_or(0);
    let max_trusted_hint: usize = data_len
        .saturating_mul(GZIP_HINT_MAX_RATIO)
        .min(MAX_DECOMPRESSED_BYTES);
    let initial_capacity: usize = if trailer_hint > 0 && trailer_hint <= max_trusted_hint {
        trailer_hint
            .saturating_add(GZIP_HINT_HEADROOM)
            .min(buffer_size.max(GZIP_HINT_DIRECT_CAP))
            .min(MAX_DECOMPRESSED_BYTES.saturating_add(1))
    } else {
        data_len
            .saturating_mul(4)
            .min(buffer_size.max(GZIP_FALLBACK_RESERVE))
            .min(MAX_DECOMPRESSED_BYTES)
    };
    let mut decompressed_data: Vec<u8> = Vec::with_capacity(initial_capacity);
    let ok: bool = GZIP_DECOMPRESSOR.with(|cell: &RefCell<Decompress>| {
        let mut decompressor: RefMut<'_, Decompress> = cell.borrow_mut();
        let mut offset: usize = 0;
        while offset < data_len {
            let Some(consumed) = deflate::decompress_with_state(
                &mut decompressor,
                true,
                &data[offset..],
                &mut decompressed_data,
                MAX_DECOMPRESSED_BYTES,
            ) else {
                return false;
            };
            offset += consumed;
        }
        true
    });
    if !ok {
        return Cow::Owned(Vec::new());
    }
    Cow::Owned(decompressed_data)
}
