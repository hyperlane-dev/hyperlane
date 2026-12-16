use super::*;

/// Borrows the last value of a lowercased HTTP request header without heap allocation.
///
/// # Arguments
///
/// - `&'a Request` - Incoming HTTP request.
/// - `&str` - Lowercased header key name.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed last header value, if present.
#[inline(always)]
pub(crate) fn request_header_back<'a>(req: &'a Request, lower_key: &str) -> Option<&'a str> {
    if req.get_headers().is_empty() {
        return None;
    }
    req.get_headers()
        .get(lower_key)
        .and_then(|values: &VecDeque<String>| values.back())
        .map(String::as_str)
}

/// Finds the index of the first byte in `bytes` that requires gRPC percent-encoding using 8-byte SWAR.
///
/// # Arguments
///
/// - `&[u8]` - Raw UTF-8 message bytes.
///
/// # Returns
///
/// - `Option<usize>` - Byte offset of the first unsafe character, or `None` if all bytes are clean.
#[inline]
pub(crate) fn find_first_grpc_unsafe(bytes: &[u8]) -> Option<usize> {
    let (chunks, rem): (&[[u8; 8]], &[u8]) = bytes.as_chunks::<8>();
    for (idx, chunk) in chunks.iter().enumerate() {
        let word: u64 = u64::from_ne_bytes(*chunk);
        let non_ascii: u64 = word & SWAR_HIGH_BITS;
        let below_space: u64 = word.wrapping_sub(SWAR_SPACE_BROADCAST) & SWAR_HIGH_BITS;
        let is_del: u64 = word.wrapping_add(SWAR_ONES_BROADCAST) & SWAR_HIGH_BITS;
        let xor_pct: u64 = word ^ SWAR_PERCENT_BROADCAST;
        let is_pct: u64 = xor_pct.wrapping_sub(SWAR_ONES_BROADCAST) & !xor_pct & SWAR_HIGH_BITS;
        let mask: u64 = (non_ascii | below_space) | (is_del | is_pct);
        if mask != 0 {
            let base: usize = idx * 8;
            for (j, &b) in chunk.iter().enumerate() {
                if !((0x20..=0x7e).contains(&b) && b != ASCII_PERCENT) {
                    return Some(base + j);
                }
            }
        }
    }
    let base: usize = chunks.len() * 8;
    for (j, &b) in rem.iter().enumerate() {
        if !((0x20..=0x7e).contains(&b) && b != ASCII_PERCENT) {
            return Some(base + j);
        }
    }
    None
}

/// Parses a `grpc-encoding` header token into a [`Compress`] algorithm.
///
/// # Arguments
///
/// - `Option<&str>` - Raw `grpc-encoding` header value.
///
/// # Returns
///
/// - `Compress` - Parsed compression algorithm (`Compress::Unknown` for identity or absent).
#[inline]
pub(crate) fn parse_grpc_encoding(raw: Option<&str>) -> Compress {
    let Some(token) = raw.map(str::trim) else {
        return Compress::Unknown;
    };
    if token.is_empty() || token.eq_ignore_ascii_case(GRPC_IDENTITY_ENCODING) {
        return Compress::Unknown;
    }
    Compress::from_str(token).unwrap_or(Compress::Unknown)
}

/// Formats a `usize` decimal length into a 20-byte stack buffer with zero heap allocations.
///
/// # Arguments
///
/// - `usize` - Non-negative integer length.
/// - `&mut [u8; GRPC_LEN_STACK_BUF]` - Caller-provided stack byte buffer.
///
/// # Returns
///
/// - `&[u8]` - Borrowed ASCII decimal byte slice inside `buf`.
#[inline]
pub(crate) fn format_usize_stack(mut value: usize, buf: &mut [u8; GRPC_LEN_STACK_BUF]) -> &[u8] {
    let mut pos: usize = GRPC_LEN_STACK_BUF;
    if value == 0 {
        pos -= 1;
        buf[pos] = ASCII_ZERO;
    } else {
        while value > 0 {
            pos -= 1;
            buf[pos] = ASCII_ZERO + (value % 10) as u8;
            value /= 10;
        }
    }
    &buf[pos..]
}

/// Validates that a gRPC frame payload length fits in a 32-bit big-endian wire length field.
///
/// # Arguments
///
/// - `usize` - Frame payload length in bytes.
///
/// # Returns
///
/// - `Result<u32, GrpcError>` - Validated 32-bit length or [`GrpcStatus::ResourceExhausted`] on overflow.
#[inline(always)]
pub(crate) fn checked_frame_len(len: usize) -> Result<u32, GrpcError> {
    u32::try_from(len)
        .map_err(|_| GrpcError::new(GrpcStatus::ResourceExhausted, ERR_GRPC_MSG_TOO_LARGE))
}

/// Patches the 4-byte length field of a compressed gRPC frame or truncates `out` back to `header_pos` on overflow.
///
/// # Arguments
///
/// - `&mut Vec<u8>` - Destination wire buffer containing the reserved 5-byte frame header and compressed payload.
/// - `usize` - Starting byte offset of the reserved 5-byte frame header inside `out`.
/// - `usize` - Compressed payload length in bytes.
///
/// # Returns
///
/// - `Result<(), GrpcError>` - `Ok(())` when the header is patched, or [`GrpcStatus::ResourceExhausted`] on overflow.
#[inline]
pub(crate) fn finalize_compressed_frame(
    out: &mut Vec<u8>,
    header_pos: usize,
    compressed_len: usize,
) -> Result<(), GrpcError> {
    let len_u32: u32 = match checked_frame_len(compressed_len) {
        Ok(v) => v,
        Err(err) => {
            out.truncate(header_pos);
            return Err(err);
        }
    };
    let len_bytes: [u8; 4] = len_u32.to_be_bytes();
    out[header_pos + 1..header_pos + GRPC_FRAME_HEADER_LEN].copy_from_slice(&len_bytes);
    Ok(())
}

/// Encodes an uncompressed payload buffer into a 5-byte length-prefixed gRPC frame, reusing capacity in place when possible.
///
/// # Arguments
///
/// - `Vec<u8>` - Uncompressed payload bytes.
///
/// # Returns
///
/// - `Result<Vec<u8>, GrpcError>` - Framed wire bytes or [`GrpcStatus::ResourceExhausted`] on overflow.
#[inline]
pub(crate) fn encode_uncompressed_payload(mut payload: Vec<u8>) -> Result<Vec<u8>, GrpcError> {
    let payload_len: usize = payload.len();
    let len_u32: u32 = checked_frame_len(payload_len)?;
    let len_bytes: [u8; 4] = len_u32.to_be_bytes();
    let header: [u8; GRPC_FRAME_HEADER_LEN] =
        [0u8, len_bytes[0], len_bytes[1], len_bytes[2], len_bytes[3]];
    let total_len: usize = GRPC_FRAME_HEADER_LEN + payload_len;
    if payload.capacity() >= total_len {
        payload.resize(total_len, 0u8);
        payload.copy_within(..payload_len, GRPC_FRAME_HEADER_LEN);
        payload[..GRPC_FRAME_HEADER_LEN].copy_from_slice(&header);
        return Ok(payload);
    }
    let mut wire: Vec<u8> = Vec::with_capacity(total_len);
    wire.extend_from_slice(&header);
    wire.extend_from_slice(&payload);
    Ok(wire)
}

/// Formats an HTTP/1.1 uncompressed gRPC response into a compact stack buffer if it fits.
///
/// # Arguments
///
/// - `&str` - Preformatted numeric gRPC status string.
/// - `&[u8]` - Framed gRPC response payload bytes.
/// - `&mut [u8; GRPC_WIRE_STACK_CAP]` - Caller-supplied compact stack buffer.
///
/// # Returns
///
/// - `Option<usize>` - Written byte count when the wire response fits in `stack`.
#[inline]
pub(crate) fn format_http11_grpc_wire_stack(
    status_code_str: &str,
    wire_body: &[u8],
    stack: &mut [u8; GRPC_WIRE_STACK_CAP],
) -> Option<usize> {
    let status_bytes: &[u8] = status_code_str.as_bytes();
    let mut len_buf: [u8; GRPC_LEN_STACK_BUF] = [0u8; GRPC_LEN_STACK_BUF];
    let len_bytes: &[u8] = format_usize_stack(wire_body.len(), &mut len_buf);
    let total_len: usize = GRPC_WIRE_PREFIX.len()
        + status_bytes.len()
        + GRPC_WIRE_CL.len()
        + len_bytes.len()
        + GRPC_WIRE_END.len()
        + wire_body.len();
    if total_len > GRPC_WIRE_STACK_CAP {
        return None;
    }
    let mut off: usize = 0;
    stack[off..off + GRPC_WIRE_PREFIX.len()].copy_from_slice(GRPC_WIRE_PREFIX);
    off += GRPC_WIRE_PREFIX.len();
    stack[off..off + status_bytes.len()].copy_from_slice(status_bytes);
    off += status_bytes.len();
    stack[off..off + GRPC_WIRE_CL.len()].copy_from_slice(GRPC_WIRE_CL);
    off += GRPC_WIRE_CL.len();
    stack[off..off + len_bytes.len()].copy_from_slice(len_bytes);
    off += len_bytes.len();
    stack[off..off + GRPC_WIRE_END.len()].copy_from_slice(GRPC_WIRE_END);
    off += GRPC_WIRE_END.len();
    stack[off..off + wire_body.len()].copy_from_slice(wire_body);
    Some(total_len)
}

/// Builds an exact-sized HTTP/1.1 uncompressed gRPC response wire buffer on the heap.
///
/// # Arguments
///
/// - `&str` - Preformatted numeric gRPC status string.
/// - `&[u8]` - Framed gRPC response payload bytes.
///
/// # Returns
///
/// - `Vec<u8>` - Complete HTTP/1.1 wire bytes.
#[inline]
pub(crate) fn build_http11_grpc_wire(status_code_str: &str, wire_body: &[u8]) -> Vec<u8> {
    let status_bytes: &[u8] = status_code_str.as_bytes();
    let mut len_buf: [u8; GRPC_LEN_STACK_BUF] = [0u8; GRPC_LEN_STACK_BUF];
    let len_bytes: &[u8] = format_usize_stack(wire_body.len(), &mut len_buf);
    let total_len: usize = GRPC_WIRE_PREFIX.len()
        + status_bytes.len()
        + GRPC_WIRE_CL.len()
        + len_bytes.len()
        + GRPC_WIRE_END.len()
        + wire_body.len();
    let mut out: Vec<u8> = Vec::with_capacity(total_len);
    out.extend_from_slice(GRPC_WIRE_PREFIX);
    out.extend_from_slice(status_bytes);
    out.extend_from_slice(GRPC_WIRE_CL);
    out.extend_from_slice(len_bytes);
    out.extend_from_slice(GRPC_WIRE_END);
    out.extend_from_slice(wire_body);
    out
}
