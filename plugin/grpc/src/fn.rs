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
    let headers: &RequestHeaders = req.get_headers();
    if headers.is_empty() {
        return None;
    }
    if headers.capacity() <= GRPC_SMALL_HEADER_MAP_CAP {
        let klen: usize = lower_key.len();
        for (k, vals) in headers {
            if k.len() == klen && k.as_str() == lower_key {
                return vals.back().map(String::as_str);
            }
        }
        return None;
    }
    headers
        .get(lower_key)
        .and_then(|values: &VecDeque<String>| values.back())
        .map(String::as_str)
}

/// Extracts `content-type`, `grpc-encoding`, and `grpc-timeout` in one length-dispatched pass over request headers.
///
/// # Arguments
///
/// - `&'a Request` - Incoming HTTP request.
///
/// # Returns
///
/// - `GrpcRequestHeaders<'a>` - Extracted borrowed header slices.
#[inline]
pub(crate) fn extract_grpc_headers<'a>(req: &'a Request) -> GrpcRequestHeaders<'a> {
    let headers: &RequestHeaders = req.get_headers();
    let mut out: GrpcRequestHeaders<'a> = GrpcRequestHeaders::default();
    if headers.is_empty() {
        return out;
    }
    if headers.capacity() <= GRPC_SMALL_HEADER_MAP_CAP {
        for (k, vals) in headers {
            match k.len() {
                12 if k.as_str() == CONTENT_TYPE => {
                    out.content_type = vals.back().map(String::as_str);
                }
                12 if k.as_str() == GRPC_TIMEOUT_HEADER => {
                    out.grpc_timeout = vals.back().map(String::as_str);
                }
                13 if k.as_str() == GRPC_ENCODING_HEADER => {
                    out.grpc_encoding = vals.back().map(String::as_str);
                }
                _ => {}
            }
        }
        return out;
    }
    out.content_type = headers
        .get(CONTENT_TYPE)
        .and_then(|v: &VecDeque<String>| v.back())
        .map(String::as_str);
    if out.content_type.is_some() {
        out.grpc_encoding = headers
            .get(GRPC_ENCODING_HEADER)
            .and_then(|v: &VecDeque<String>| v.back())
            .map(String::as_str);
        out.grpc_timeout = headers
            .get(GRPC_TIMEOUT_HEADER)
            .and_then(|v: &VecDeque<String>| v.back())
            .map(String::as_str);
    }
    out
}

/// Finds the index of the first byte in `bytes` that requires gRPC percent-encoding using overlapping-tail 16-byte SIMD.
///
/// # Arguments
///
/// - `&[u8]` - Raw UTF-8 message bytes.
///
/// # Returns
///
/// - `Option<usize>` - Byte offset of the first unsafe character, or `None` if all bytes are clean.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_first_grpc_unsafe(bytes: &[u8]) -> Option<usize> {
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: NEON is mandatory on aarch64 and every 16-byte load stays within `0..len`.
            unsafe {
                let v_sp: uint8x16_t = vdupq_n_u8(0x20);
                let v_span: uint8x16_t = vdupq_n_u8(0x5E);
                let v_pct: uint8x16_t = vdupq_n_u8(ASCII_PERCENT);
                let mut i: usize = 0;
                while i + 16 < len {
                    let chunk: uint8x16_t = vld1q_u8(ptr.add(i));
                    let hit: uint8x16_t = vorrq_u8(
                        vcgtq_u8(vsubq_u8(chunk, v_sp), v_span),
                        vceqq_u8(chunk, v_pct),
                    );
                    if vmaxvq_u8(hit) != 0 {
                        let nibbles: u64 = vget_lane_u64(
                            vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(hit), 4)),
                            0,
                        );
                        return Some(i + ((nibbles.trailing_zeros() as usize) >> 2));
                    }
                    i += 16;
                }
                let tail_start: usize = len - 16;
                let tail: uint8x16_t = vld1q_u8(ptr.add(tail_start));
                let hit_tail: uint8x16_t = vorrq_u8(
                    vcgtq_u8(vsubq_u8(tail, v_sp), v_span),
                    vceqq_u8(tail, v_pct),
                );
                if vmaxvq_u8(hit_tail) != 0 {
                    let nibbles: u64 = vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(hit_tail), 4)),
                        0,
                    );
                    return Some(tail_start + ((nibbles.trailing_zeros() as usize) >> 2));
                }
                return None;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: SSE2 is mandatory on x86_64 and every unaligned 16-byte load stays within `0..len`.
            unsafe {
                let v_bias: __m128i = _mm_set1_epi8(i8::MIN);
                let v_lo: __m128i = _mm_set1_epi8(i8::MIN.wrapping_add(0x20));
                let v_hi: __m128i = _mm_set1_epi8(i8::MIN.wrapping_add(0x7E));
                let v_pct: __m128i = _mm_set1_epi8(ASCII_PERCENT as i8);
                let mut i: usize = 0;
                while i + 16 < len {
                    let chunk: __m128i = _mm_loadu_si128(ptr.add(i).cast::<__m128i>());
                    let biased: __m128i = _mm_add_epi8(chunk, v_bias);
                    let hit: __m128i = _mm_or_si128(
                        _mm_or_si128(_mm_cmplt_epi8(biased, v_lo), _mm_cmpgt_epi8(biased, v_hi)),
                        _mm_cmpeq_epi8(chunk, v_pct),
                    );
                    let mask: i32 = _mm_movemask_epi8(hit);
                    if mask != 0 {
                        return Some(i + (mask.trailing_zeros() as usize));
                    }
                    i += 16;
                }
                let tail_start: usize = len - 16;
                let tail: __m128i = _mm_loadu_si128(ptr.add(tail_start).cast::<__m128i>());
                let biased: __m128i = _mm_add_epi8(tail, v_bias);
                let hit_tail: __m128i = _mm_or_si128(
                    _mm_or_si128(_mm_cmplt_epi8(biased, v_lo), _mm_cmpgt_epi8(biased, v_hi)),
                    _mm_cmpeq_epi8(tail, v_pct),
                );
                let mask: i32 = _mm_movemask_epi8(hit_tail);
                if mask != 0 {
                    return Some(tail_start + (mask.trailing_zeros() as usize));
                }
                return None;
            }
        }
    }
    let mut i: usize = 0;
    if len >= 8 {
        let word: u64 = u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        let bad_hi: u64 = word & SWAR_HI_BITS;
        let bad_lo: u64 = word.wrapping_sub(SWAR_LO_ONES * 0x20u64) & SWAR_HI_BITS;
        let bad_del: u64 = word.wrapping_add(SWAR_LO_ONES) & SWAR_HI_BITS;
        let xpct: u64 = word ^ SWAR_PERCENT_BROADCAST;
        let bad_pct: u64 = xpct.wrapping_sub(SWAR_LO_ONES) & !xpct & SWAR_HI_BITS;
        let any_bad: u64 = (bad_hi | bad_lo) | (bad_del | bad_pct);
        if any_bad == 0 {
            i = 8;
        }
    }
    while i < len {
        let b: u8 = bytes[i];
        if !((0x20..=0x7e).contains(&b) && b != ASCII_PERCENT) {
            return Some(i);
        }
        i += 1;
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
    match token.len() {
        0 => Compress::Unknown,
        2 if token.eq_ignore_ascii_case(GRPC_ENC_BR) => Compress::Br,
        4 if token.eq_ignore_ascii_case(GRPC_ENC_GZIP) => Compress::Gzip,
        7 if token.eq_ignore_ascii_case(GRPC_ENC_DEFLATE) => Compress::Deflate,
        8 if token.eq_ignore_ascii_case(GRPC_IDENTITY_ENCODING) => Compress::Unknown,
        _ => Compress::from_str(token).unwrap_or(Compress::Unknown),
    }
}

/// Formats a `usize` decimal length into an uninitialized 20-byte stack buffer using a 2-digit LUT and reciprocal `/100`.
///
/// # Arguments
///
/// - `usize` - Non-negative integer length.
/// - `&mut [MaybeUninit<u8>; GRPC_LEN_STACK_BUF]` - Caller-provided uninitialized stack byte buffer.
///
/// # Returns
///
/// - `&[u8]` - Borrowed initialized ASCII decimal byte slice inside `buf`.
#[inline(always)]
pub(crate) fn format_usize_uninit(
    mut value: usize,
    buf: &mut [MaybeUninit<u8>; GRPC_LEN_STACK_BUF],
) -> &[u8] {
    let mut pos: usize = GRPC_LEN_STACK_BUF;
    while value > GRPC_FAST_DIV100_MAX {
        let pair: usize = (value % 100) * 2;
        value /= 100;
        pos -= 2;
        buf[pos].write(GRPC_DEC_DIGITS_LUT[pair]);
        buf[pos + 1].write(GRPC_DEC_DIGITS_LUT[pair + 1]);
    }
    let mut v32: u64 = value as u64;
    while v32 >= 100 {
        let q: u64 = (v32 * GRPC_RECIP_DIV100_MUL) >> GRPC_RECIP_DIV100_SHIFT;
        let pair: usize = ((v32 - q * 100) as usize) * 2;
        v32 = q;
        pos -= 2;
        buf[pos].write(GRPC_DEC_DIGITS_LUT[pair]);
        buf[pos + 1].write(GRPC_DEC_DIGITS_LUT[pair + 1]);
    }
    if v32 >= 10 {
        let pair: usize = (v32 as usize) * 2;
        pos -= 2;
        buf[pos].write(GRPC_DEC_DIGITS_LUT[pair]);
        buf[pos + 1].write(GRPC_DEC_DIGITS_LUT[pair + 1]);
    } else {
        pos -= 1;
        buf[pos].write(ASCII_ZERO + v32 as u8);
    }
    unsafe { from_raw_parts(buf.as_ptr().add(pos).cast::<u8>(), GRPC_LEN_STACK_BUF - pos) }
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
        // SAFETY: `payload.capacity() >= total_len`, so shifting `payload_len` bytes by 5 and writing the 5-byte header stays within allocation.
        unsafe {
            let base: *mut u8 = payload.as_mut_ptr();
            ptr::copy(base, base.add(GRPC_FRAME_HEADER_LEN), payload_len);
            ptr::copy_nonoverlapping(header.as_ptr(), base, GRPC_FRAME_HEADER_LEN);
            payload.set_len(total_len);
        }
        return Ok(payload);
    }
    let mut wire: Vec<u8> = Vec::with_capacity(total_len);
    unsafe {
        let dst: *mut u8 = wire.as_mut_ptr();
        ptr::copy_nonoverlapping(header.as_ptr(), dst, GRPC_FRAME_HEADER_LEN);
        ptr::copy_nonoverlapping(
            payload.as_ptr(),
            dst.add(GRPC_FRAME_HEADER_LEN),
            payload_len,
        );
        wire.set_len(total_len);
    }
    Ok(wire)
}

/// Formats an HTTP/1.1 uncompressed gRPC response into an uninitialized compact stack buffer if it fits.
///
/// # Arguments
///
/// - `&str` - Preformatted numeric gRPC status string.
/// - `&[u8]` - Framed gRPC response payload bytes.
/// - `&'a mut [MaybeUninit<u8>; GRPC_WIRE_STACK_CAP]` - Caller-supplied uninitialized stack buffer.
///
/// # Returns
///
/// - `Option<&'a [u8]>` - Initialized HTTP/1.1 wire byte slice inside `stack` when it fits.
#[inline]
pub(crate) fn format_http11_grpc_wire_stack<'a>(
    status_code_str: &str,
    wire_body: &[u8],
    stack: &'a mut [MaybeUninit<u8>; GRPC_WIRE_STACK_CAP],
) -> Option<&'a [u8]> {
    let mut len_buf: [MaybeUninit<u8>; GRPC_LEN_STACK_BUF] =
        [const { MaybeUninit::uninit() }; GRPC_LEN_STACK_BUF];
    let len_bytes: &[u8] = format_usize_uninit(wire_body.len(), &mut len_buf);
    let dst: *mut u8 = stack.as_mut_ptr().cast::<u8>();
    if status_code_str == "0" {
        let total_len: usize =
            GRPC_WIRE_OK_PREFIX.len() + len_bytes.len() + GRPC_WIRE_END.len() + wire_body.len();
        if total_len > GRPC_WIRE_STACK_CAP {
            return None;
        }
        unsafe {
            let mut off: usize = 0;
            ptr::copy_nonoverlapping(
                GRPC_WIRE_OK_PREFIX.as_ptr(),
                dst.add(off),
                GRPC_WIRE_OK_PREFIX.len(),
            );
            off += GRPC_WIRE_OK_PREFIX.len();
            ptr::copy_nonoverlapping(len_bytes.as_ptr(), dst.add(off), len_bytes.len());
            off += len_bytes.len();
            ptr::copy_nonoverlapping(GRPC_WIRE_END.as_ptr(), dst.add(off), GRPC_WIRE_END.len());
            off += GRPC_WIRE_END.len();
            ptr::copy_nonoverlapping(wire_body.as_ptr(), dst.add(off), wire_body.len());
            return Some(from_raw_parts(dst.cast_const(), total_len));
        }
    }
    let status_bytes: &[u8] = status_code_str.as_bytes();
    let total_len: usize = GRPC_WIRE_PREFIX.len()
        + status_bytes.len()
        + GRPC_WIRE_CL.len()
        + len_bytes.len()
        + GRPC_WIRE_END.len()
        + wire_body.len();
    if total_len > GRPC_WIRE_STACK_CAP {
        return None;
    }
    unsafe {
        let mut off: usize = 0;
        ptr::copy_nonoverlapping(
            GRPC_WIRE_PREFIX.as_ptr(),
            dst.add(off),
            GRPC_WIRE_PREFIX.len(),
        );
        off += GRPC_WIRE_PREFIX.len();
        ptr::copy_nonoverlapping(status_bytes.as_ptr(), dst.add(off), status_bytes.len());
        off += status_bytes.len();
        ptr::copy_nonoverlapping(GRPC_WIRE_CL.as_ptr(), dst.add(off), GRPC_WIRE_CL.len());
        off += GRPC_WIRE_CL.len();
        ptr::copy_nonoverlapping(len_bytes.as_ptr(), dst.add(off), len_bytes.len());
        off += len_bytes.len();
        ptr::copy_nonoverlapping(GRPC_WIRE_END.as_ptr(), dst.add(off), GRPC_WIRE_END.len());
        off += GRPC_WIRE_END.len();
        ptr::copy_nonoverlapping(wire_body.as_ptr(), dst.add(off), wire_body.len());
        Some(from_raw_parts(dst.cast_const(), total_len))
    }
}

/// Polls an inline gRPC future stored at `ptr` in place.
///
/// # Safety
///
/// `ptr` must point to an initialized pinned value of type `Fut`.
///
/// # Arguments
///
/// - `*mut u8` - Pointer to inline future storage.
/// - `&mut task::Context<'_>` - Async task wakeup context.
///
/// # Returns
///
/// - `Poll<Result<Vec<u8>, GrpcError>>` - Poll outcome.
#[inline]
pub(crate) unsafe fn poll_inline_grpc_future<Fut>(
    ptr: *mut u8,
    cx: &mut task::Context<'_>,
) -> Poll<Result<Vec<u8>, GrpcError>>
where
    Fut: Future<Output = Result<Vec<u8>, GrpcError>>,
{
    unsafe { Pin::new_unchecked(&mut *ptr.cast::<Fut>()).poll(cx) }
}

/// Drops an inline gRPC future stored at `ptr` in place.
///
/// # Safety
///
/// `ptr` must point to an initialized value of type `Fut` that will not be used again.
///
/// # Arguments
///
/// - `*mut u8` - Pointer to inline future storage.
#[inline]
pub(crate) unsafe fn drop_inline_grpc_future<Fut>(ptr: *mut u8) {
    unsafe {
        ptr::drop_in_place(ptr.cast::<Fut>());
    }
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
#[cold]
#[inline(never)]
pub(crate) fn build_http11_grpc_wire(status_code_str: &str, wire_body: &[u8]) -> Vec<u8> {
    let status_bytes: &[u8] = status_code_str.as_bytes();
    let mut len_buf: [MaybeUninit<u8>; GRPC_LEN_STACK_BUF] =
        [MaybeUninit::uninit(); GRPC_LEN_STACK_BUF];
    let len_bytes: &[u8] = format_usize_uninit(wire_body.len(), &mut len_buf);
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
