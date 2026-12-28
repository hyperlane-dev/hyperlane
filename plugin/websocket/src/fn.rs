use super::*;

/// Formats an unsigned `u64` in decimal directly into `buf` using a 2-digit lookup table.
///
/// # Arguments
///
/// - `u64` - Unsigned integer to format.
/// - `&mut [u8]` - Destination byte buffer.
///
/// # Returns
///
/// - `Option<usize>` - Number of ASCII decimal bytes written, or `None` if `buf` is too small.
#[inline(always)]
pub(crate) fn write_u64_decimal_bytes(mut value: u64, buf: &mut [u8]) -> Option<usize> {
    if value < 10 {
        if buf.is_empty() {
            return None;
        }
        buf[0] = BYTE_ZERO + value as u8;
        return Some(1);
    }
    let mut digits: [MaybeUninit<u8>; 20] = [MaybeUninit::uninit(); 20];
    let mut idx: usize = 20;
    while value > WS_FAST_DIV100_MAX {
        let pair: usize = ((value % 100) as usize) * 2;
        value /= 100;
        idx -= 2;
        digits[idx].write(DEC_DIGITS_LUT[pair]);
        digits[idx + 1].write(DEC_DIGITS_LUT[pair + 1]);
    }
    while value >= 100 {
        let q: u64 = (value * WS_RECIP_DIV100_MUL) >> WS_RECIP_DIV100_SHIFT;
        let pair: usize = ((value - q * 100) as usize) * 2;
        value = q;
        idx -= 2;
        digits[idx].write(DEC_DIGITS_LUT[pair]);
        digits[idx + 1].write(DEC_DIGITS_LUT[pair + 1]);
    }
    if value >= 10 {
        let pair: usize = (value as usize) * 2;
        idx -= 2;
        digits[idx].write(DEC_DIGITS_LUT[pair]);
        digits[idx + 1].write(DEC_DIGITS_LUT[pair + 1]);
    } else {
        idx -= 1;
        digits[idx].write(BYTE_ZERO + value as u8);
    }
    let len: usize = 20 - idx;
    if len > buf.len() {
        return None;
    }
    let slice: &[u8] = unsafe { from_raw_parts(digits.as_ptr().add(idx).cast::<u8>(), len) };
    buf[..len].copy_from_slice(slice);
    Some(len)
}

/// Formats a signed `i64` in decimal directly into `buf` using a 2-digit lookup table.
///
/// # Arguments
///
/// - `i64` - Signed integer to format.
/// - `&mut [u8]` - Destination byte buffer.
///
/// # Returns
///
/// - `Option<usize>` - Number of ASCII decimal bytes written, or `None` if `buf` is too small.
#[inline(always)]
pub(crate) fn write_i64_decimal_bytes(value: i64, buf: &mut [u8]) -> Option<usize> {
    if value < 0 {
        if buf.is_empty() {
            return None;
        }
        buf[0] = BYTE_DASH;
        let written: usize = write_u64_decimal_bytes(value.unsigned_abs(), &mut buf[1..])?;
        return Some(written + 1);
    }
    write_u64_decimal_bytes(value as u64, buf)
}

/// Formats an unsigned `u128` in decimal directly into `buf` using a 2-digit lookup table.
///
/// # Arguments
///
/// - `u128` - Unsigned 128-bit integer to format.
/// - `&mut [u8]` - Destination byte buffer.
///
/// # Returns
///
/// - `Option<usize>` - Number of ASCII decimal bytes written, or `None` if `buf` is too small.
#[inline]
pub(crate) fn write_u128_decimal_bytes(mut value: u128, buf: &mut [u8]) -> Option<usize> {
    if value <= u128::from(u64::MAX) {
        return write_u64_decimal_bytes(value as u64, buf);
    }
    let mut digits: [MaybeUninit<u8>; 39] = [MaybeUninit::uninit(); 39];
    let mut idx: usize = 39;
    while value >= 100 {
        let pair: usize = ((value % 100) as usize) * 2;
        value /= 100;
        idx -= 2;
        digits[idx].write(DEC_DIGITS_LUT[pair]);
        digits[idx + 1].write(DEC_DIGITS_LUT[pair + 1]);
    }
    if value >= 10 {
        let pair: usize = (value as usize) * 2;
        idx -= 2;
        digits[idx].write(DEC_DIGITS_LUT[pair]);
        digits[idx + 1].write(DEC_DIGITS_LUT[pair + 1]);
    } else {
        idx -= 1;
        digits[idx].write(BYTE_ZERO + value as u8);
    }
    let len: usize = 39 - idx;
    if len > buf.len() {
        return None;
    }
    let slice: &[u8] = unsafe { from_raw_parts(digits.as_ptr().add(idx).cast::<u8>(), len) };
    buf[..len].copy_from_slice(slice);
    Some(len)
}

/// Formats a signed `i128` in decimal directly into `buf` using a 2-digit lookup table.
///
/// # Arguments
///
/// - `i128` - Signed 128-bit integer to format.
/// - `&mut [u8]` - Destination byte buffer.
///
/// # Returns
///
/// - `Option<usize>` - Number of ASCII decimal bytes written, or `None` if `buf` is too small.
#[inline]
pub(crate) fn write_i128_decimal_bytes(value: i128, buf: &mut [u8]) -> Option<usize> {
    if value < 0 {
        if buf.is_empty() {
            return None;
        }
        buf[0] = BYTE_DASH;
        let written: usize = write_u128_decimal_bytes(value.unsigned_abs(), &mut buf[1..])?;
        return Some(written + 1);
    }
    write_u128_decimal_bytes(value as u128, buf)
}

/// Formats a `char` as UTF-8 bytes directly into `buf`.
///
/// # Arguments
///
/// - `char` - Character to encode.
/// - `&mut [u8]` - Destination byte buffer.
///
/// # Returns
///
/// - `Option<usize>` - Number of UTF-8 bytes written, or `None` if `buf` is too small.
#[inline(always)]
pub(crate) fn write_char_utf8_bytes(ch: char, buf: &mut [u8]) -> Option<usize> {
    let needed: usize = ch.len_utf8();
    if needed > buf.len() {
        return None;
    }
    let _: &mut str = ch.encode_utf8(&mut buf[..needed]);
    Some(needed)
}

/// Formats a `bool` as ASCII `"true"` or `"false"` directly into `buf`.
///
/// # Arguments
///
/// - `bool` - Boolean value to encode.
/// - `&mut [u8]` - Destination byte buffer.
///
/// # Returns
///
/// - `Option<usize>` - Number of ASCII bytes written, or `None` if `buf` is too small.
#[inline(always)]
pub(crate) fn write_bool_bytes(flag: bool, buf: &mut [u8]) -> Option<usize> {
    let src: &[u8] = if flag {
        BOOL_TRUE_BYTES
    } else {
        BOOL_FALSE_BYTES
    };
    if src.len() > buf.len() {
        return None;
    }
    buf[..src.len()].copy_from_slice(src);
    Some(src.len())
}

/// Reports whether every byte in `bytes` is pure 7-bit ASCII (`< 0x80`) using 32-byte NEON/SSE2.
///
/// # Arguments
///
/// - `&[u8]` - Input payload bytes.
///
/// # Returns
///
/// - `bool` - `true` when all bytes are ASCII (`< 0x80`).
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn is_ascii_simd(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: NEON is mandatory on aarch64 and every 16-byte load stays within `0..len`.
            unsafe {
                let mut acc0: uint8x16_t = vdupq_n_u8(0);
                let mut acc1: uint8x16_t = vdupq_n_u8(0);
                let mut i: usize = 0;
                if len >= 64 {
                    let mut acc2: uint8x16_t = vdupq_n_u8(0);
                    let mut acc3: uint8x16_t = vdupq_n_u8(0);
                    while i + 64 <= len {
                        acc0 = vorrq_u8(acc0, vld1q_u8(ptr.add(i)));
                        acc1 = vorrq_u8(acc1, vld1q_u8(ptr.add(i + 16)));
                        acc2 = vorrq_u8(acc2, vld1q_u8(ptr.add(i + 32)));
                        acc3 = vorrq_u8(acc3, vld1q_u8(ptr.add(i + 48)));
                        i += 64;
                    }
                    acc0 = vorrq_u8(acc0, acc2);
                    acc1 = vorrq_u8(acc1, acc3);
                }
                while i + 32 <= len {
                    acc0 = vorrq_u8(acc0, vld1q_u8(ptr.add(i)));
                    acc1 = vorrq_u8(acc1, vld1q_u8(ptr.add(i + 16)));
                    i += 32;
                }
                if i + 16 <= len {
                    acc0 = vorrq_u8(acc0, vld1q_u8(ptr.add(i)));
                }
                acc1 = vorrq_u8(acc1, vld1q_u8(ptr.add(len - 16)));
                return vmaxvq_u8(vorrq_u8(acc0, acc1)) < 0x80;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: SSE2 is mandatory on x86_64 and every 16-byte load stays within `0..len`.
            unsafe {
                let mut acc0: __m128i = _mm_set1_epi8(0);
                let mut acc1: __m128i = _mm_set1_epi8(0);
                let mut i: usize = 0;
                if len >= 64 {
                    let mut acc2: __m128i = _mm_set1_epi8(0);
                    let mut acc3: __m128i = _mm_set1_epi8(0);
                    while i + 64 <= len {
                        acc0 = _mm_or_si128(acc0, _mm_loadu_si128(ptr.add(i).cast::<__m128i>()));
                        acc1 =
                            _mm_or_si128(acc1, _mm_loadu_si128(ptr.add(i + 16).cast::<__m128i>()));
                        acc2 =
                            _mm_or_si128(acc2, _mm_loadu_si128(ptr.add(i + 32).cast::<__m128i>()));
                        acc3 =
                            _mm_or_si128(acc3, _mm_loadu_si128(ptr.add(i + 48).cast::<__m128i>()));
                        i += 64;
                    }
                    acc0 = _mm_or_si128(acc0, acc2);
                    acc1 = _mm_or_si128(acc1, acc3);
                }
                while i + 32 <= len {
                    acc0 = _mm_or_si128(acc0, _mm_loadu_si128(ptr.add(i).cast::<__m128i>()));
                    acc1 = _mm_or_si128(acc1, _mm_loadu_si128(ptr.add(i + 16).cast::<__m128i>()));
                    i += 32;
                }
                if i + 16 <= len {
                    acc0 = _mm_or_si128(acc0, _mm_loadu_si128(ptr.add(i).cast::<__m128i>()));
                }
                acc1 = _mm_or_si128(acc1, _mm_loadu_si128(ptr.add(len - 16).cast::<__m128i>()));
                return _mm_movemask_epi8(_mm_or_si128(acc0, acc1)) == 0;
            }
        }
    }
    if len >= 8 {
        let ptr: *const u8 = bytes.as_ptr();
        unsafe {
            let w0: u64 = ptr.cast::<u64>().read_unaligned();
            let w1: u64 = ptr.add(len - 8).cast::<u64>().read_unaligned();
            return ((w0 | w1) & WS_SWAR_ASCII_HI) == 0;
        }
    }
    bytes.is_ascii()
}

/// Appends RFC 6455 unmasked server WebSocket frames for `data` directly into reusable buffer `out`.
///
/// Produces byte-for-byte identical output to [`WebSocketFrame::create_frame_list`] while avoiding
/// intermediate `Vec<Vec<u8>>` and per-frame heap allocations.
///
/// # Arguments
///
/// - `&[u8]` - Raw broadcast payload bytes.
/// - `&mut Vec<u8>` - Reusable wire output buffer.
#[inline]
pub(crate) fn append_ws_server_frames(data: &[u8], out: &mut Vec<u8>) {
    let total_len: usize = data.len();
    if total_len == 0 {
        out.extend_from_slice(&WS_EMPTY_TEXT_FRAME);
        return;
    }
    let is_valid_utf8: bool = is_ascii_simd(data) || from_utf8(data).is_ok();
    let base_opcode: u8 = if is_valid_utf8 {
        WS_OPCODE_TEXT
    } else {
        WS_OPCODE_BINARY
    };
    if total_len <= MAX_FRAME_SIZE {
        let hdr_len: usize = if total_len < WS_LEN_SHORT_LIMIT { 2 } else { 4 };
        let frame_len: usize = hdr_len + total_len;
        out.reserve(frame_len);
        let start_len: usize = out.len();
        // SAFETY: `out.reserve(frame_len)` ensures `start_len + frame_len <= out.capacity()`.
        unsafe {
            let dst: *mut u8 = out.as_mut_ptr().add(start_len);
            dst.write(WS_FIN_BIT | base_opcode);
            if total_len < WS_LEN_SHORT_LIMIT {
                dst.add(1).write(total_len as u8);
            } else {
                let len_bytes: [u8; 2] = (total_len as u16).to_be_bytes();
                dst.add(1).write(WS_LEN_EXT16);
                dst.add(2).write(len_bytes[0]);
                dst.add(3).write(len_bytes[1]);
            }
            ptr::copy_nonoverlapping(data.as_ptr(), dst.add(hdr_len), total_len);
            out.set_len(start_len + frame_len);
        }
        return;
    }
    let frames_est: usize = (total_len / MAX_FRAME_SIZE) + 1;
    out.reserve(total_len + frames_est * 10);
    let mut offset: usize = 0;
    let mut is_first_frame: bool = true;
    while offset < total_len {
        let remaining: usize = total_len - offset;
        let mut frame_size: usize = remaining.min(MAX_FRAME_SIZE);
        if is_valid_utf8 && frame_size < remaining {
            while (data[offset + frame_size] & WS_UTF8_CONT_MASK) == WS_UTF8_CONT_PREFIX {
                frame_size -= 1;
            }
        }
        let opcode: u8 = if is_first_frame {
            base_opcode
        } else {
            WS_OPCODE_CONTINUATION
        };
        let fin: u8 = if remaining > frame_size {
            WS_NON_FIN_BIT
        } else {
            WS_FIN_BIT
        };
        out.push(fin | opcode);
        if frame_size < WS_LEN_SHORT_LIMIT {
            out.push(frame_size as u8);
        } else {
            out.push(WS_LEN_EXT16);
            out.extend_from_slice(&(frame_size as u16).to_be_bytes());
        }
        let end: usize = offset + frame_size;
        out.extend_from_slice(&data[offset..end]);
        offset = end;
        is_first_frame = false;
    }
}

/// Computes the shard index for a WebSocket room key with zero allocations.
///
/// # Arguments
///
/// - `&str` - Room key to hash.
///
/// # Returns
///
/// - `usize` - Shard index in `0..WS_SHARD_COUNT`.
#[inline(always)]
pub(crate) fn ws_shard_index(key: &str) -> usize {
    let mut hasher: WsKeyHasher = WsKeyHasher::default();
    hasher.write(key.as_bytes());
    let h: u64 = hasher.finish();
    (((h >> 32) ^ h) as usize) & (WS_SHARD_COUNT - 1)
}

/// Takes a pooled scratch byte buffer for multi-frame WebSocket coalescing or large frame encoding.
///
/// # Returns
///
/// - `WsScratchBuf` - Empty scratch buffer returned to the worker pool on drop.
#[inline]
pub(crate) fn take_ws_coalesce_buf() -> WsScratchBuf {
    let buf: Vec<u8> = WS_COALESCE_BUF_POOL.with(|pool: &RefCell<Vec<Vec<u8>>>| {
        let mut guard: RefMut<'_, Vec<Vec<u8>>> = pool.borrow_mut();
        match guard.pop() {
            Some(mut existing) => {
                existing.clear();
                existing
            }
            None => Vec::new(),
        }
    });
    WsScratchBuf { buf }
}

/// Returns a WebSocket scratch buffer to the worker pool when within retention bounds.
///
/// # Arguments
///
/// - `Vec<u8>` - Scratch buffer to recycle.
#[inline]
pub(crate) fn return_ws_coalesce_buf(mut buf: Vec<u8>) {
    if buf.capacity() == 0 || buf.capacity() > WS_FRAME_BUF_MAX_RETAIN {
        return;
    }
    buf.clear();
    let _: Option<()> = WS_COALESCE_BUF_POOL
        .try_with(|pool: &RefCell<Vec<Vec<u8>>>| {
            let mut guard: RefMut<'_, Vec<Vec<u8>>> = pool.borrow_mut();
            if guard.len() < WS_MAX_POOLED_COALESCE_BUFS {
                guard.push(buf);
            }
        })
        .ok();
}

/// Encodes `data` into pre-framed RFC 6455 server wire bytes inside a single shared [`Arc`].
///
/// Small payloads (`<= 508` bytes) encode directly on the stack into one single `Arc<[u8]>`
/// allocation without intermediate `Vec` allocations, while larger payloads reuse the worker pool.
///
/// # Arguments
///
/// - `&[u8]` - Raw broadcast payload bytes.
///
/// # Returns
///
/// - `Arc<[u8]>` - Shared pre-framed RFC 6455 server wire bytes.
#[inline]
pub(crate) fn build_ws_server_frames(data: &[u8]) -> Arc<[u8]> {
    let total_len: usize = data.len();
    if total_len == 0 {
        return Arc::clone(
            WS_EMPTY_TEXT_FRAME_ARC.get_or_init(|| Arc::from(WS_EMPTY_TEXT_FRAME.as_slice())),
        );
    }
    if total_len <= MAX_FRAME_SIZE {
        let hdr_len: usize = if total_len < WS_LEN_SHORT_LIMIT { 2 } else { 4 };
        let frame_len: usize = hdr_len + total_len;
        let opcode: u8 = if is_ascii_simd(data) || from_utf8(data).is_ok() {
            WS_OPCODE_TEXT
        } else {
            WS_OPCODE_BINARY
        };
        let mut arc: Arc<[MaybeUninit<u8>]> = Arc::new_uninit_slice(frame_len);
        // SAFETY: `arc` was just created with strong count 1; every byte in `0..frame_len` is initialized below.
        unsafe {
            let slice: &mut [MaybeUninit<u8>] = Arc::get_mut(&mut arc).unwrap_unchecked();
            let dst: *mut u8 = slice.as_mut_ptr().cast::<u8>();
            dst.write(WS_FIN_BIT | opcode);
            if total_len < WS_LEN_SHORT_LIMIT {
                dst.add(1).write(total_len as u8);
            } else {
                let len_bytes: [u8; 2] = (total_len as u16).to_be_bytes();
                dst.add(1).write(WS_LEN_EXT16);
                dst.add(2).write(len_bytes[0]);
                dst.add(3).write(len_bytes[1]);
            }
            ptr::copy_nonoverlapping(data.as_ptr(), dst.add(hdr_len), total_len);
            return arc.assume_init();
        }
    }
    let mut scratch: WsScratchBuf = take_ws_coalesce_buf();
    append_ws_server_frames(data, &mut scratch.buf);
    Arc::from(scratch.buf.as_slice())
}

/// Coalesces two or more ready pre-framed WebSocket messages into a pooled scratch buffer and writes them.
///
/// # Arguments
///
/// - `&mut Stream` - Active client WebSocket stream.
/// - `&mut SparseWsSubscription` - Sparse room subscription for single-lock burst draining.
/// - `Arc<[u8]>` - First pre-framed message.
/// - `Arc<[u8]>` - Second already-ready pre-framed message.
///
/// # Returns
///
/// - `bool` - `true` to keep serving the connection, `false` when the stream errored or room closed.
#[cold]
async fn send_sparse_ws_burst(
    stream: &mut Stream,
    sub: &mut SparseWsSubscription,
    first_frame: Arc<[u8]>,
    second_frame: Arc<[u8]>,
) -> bool {
    let mut scratch: WsScratchBuf = take_ws_coalesce_buf();
    scratch.buf.extend_from_slice(&first_frame);
    drop(first_frame);
    scratch.buf.extend_from_slice(&second_frame);
    drop(second_frame);
    let closed_after: bool = sub.drain_queued_into(&mut scratch.buf, WS_COALESCE_MAX_BYTES);
    let send_ok: bool = stream.try_send(&scratch.buf).await.is_ok();
    send_ok && !closed_after
}

/// Writes one pre-framed sparse WebSocket message plus any additional ready frames via a pooled buffer.
///
/// # Arguments
///
/// - `&mut Stream` - Active client WebSocket stream.
/// - `&mut SparseWsSubscription` - Sparse room subscription for single-lock burst draining.
/// - `Arc<[u8]>` - First received pre-framed RFC 6455 message.
///
/// # Returns
///
/// - `bool` - `true` to keep serving the connection, `false` when the stream errored or room closed.
pub(crate) async fn send_sparse_ws_frame(
    stream: &mut Stream,
    sub: &mut SparseWsSubscription,
    first_frame: Arc<[u8]>,
) -> bool {
    let mut closed_after: bool = false;
    let mut second_frame: Option<Arc<[u8]>> = None;
    if first_frame.len() < WS_COALESCE_MAX_BYTES {
        loop {
            match sub.try_recv() {
                Some(WsRoomRecv::Frame(frame)) => {
                    second_frame = Some(frame);
                    break;
                }
                Some(WsRoomRecv::Lagged) => continue,
                Some(WsRoomRecv::Closed) => {
                    closed_after = true;
                    break;
                }
                None => break,
            }
        }
    }
    let Some(second) = second_frame else {
        let send_ok: bool = stream.try_send(&*first_frame).await.is_ok();
        return send_ok && !closed_after;
    };
    Box::pin(send_sparse_ws_burst(stream, sub, first_frame, second)).await
}

/// Writes one raw legacy broadcast message plus queued messages coalesced via a pooled buffer.
///
/// # Arguments
///
/// - `&mut Stream` - Active client WebSocket stream.
/// - `&mut BroadcastReceiver<Vec<u8>>` - Legacy [`BroadcastMap`] receiver.
/// - `Vec<u8>` - First raw payload received.
///
/// # Returns
///
/// - `bool` - `true` to keep serving the connection, `false` when the stream errored or channel closed.
#[cold]
pub(crate) async fn send_legacy_ws_frames(
    stream: &mut Stream,
    legacy_rx: &mut BroadcastReceiver<Vec<u8>>,
    first_raw: Vec<u8>,
) -> bool {
    let mut scratch: WsScratchBuf = take_ws_coalesce_buf();
    append_ws_server_frames(&first_raw, &mut scratch.buf);
    drop(first_raw);
    let mut closed_after: bool = false;
    while scratch.buf.len() < WS_COALESCE_MAX_BYTES {
        match legacy_rx.try_recv() {
            Ok(next_raw) => append_ws_server_frames(&next_raw, &mut scratch.buf),
            Err(TryRecvError::Lagged(_)) => continue,
            Err(TryRecvError::Empty) => break,
            Err(TryRecvError::Closed) => {
                closed_after = true;
                break;
            }
        }
    }
    let send_ok: bool = stream.try_send(&scratch.buf).await.is_ok();
    send_ok && !closed_after
}
