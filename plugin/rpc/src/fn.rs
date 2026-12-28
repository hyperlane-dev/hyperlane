use super::*;

/// Formats an unsigned 64-bit integer into uninitialized `digits`, returning the start offset.
///
/// # Arguments
///
/// - `u64` - Unsigned integer value.
/// - `&mut [MaybeUninit<u8>; 20]` - Destination uninitialized digit array.
///
/// # Returns
///
/// - `usize` - Start index inside `digits` (`digits[idx..20]` are initialized ASCII digits).
#[inline(always)]
pub(crate) fn format_u64_digits(mut value: u64, digits: &mut [MaybeUninit<u8>; 20]) -> usize {
    if value < 10 {
        digits[19].write(BYTE_ZERO + value as u8);
        return 19;
    }
    let mut idx: usize = 20;
    while value > RPC_FAST_DIV100_MAX {
        let pair: usize = ((value % 100) as usize) * 2;
        value /= 100;
        idx -= 2;
        digits[idx].write(DEC_DIGITS_LUT[pair]);
        digits[idx + 1].write(DEC_DIGITS_LUT[pair + 1]);
    }
    while value >= 100 {
        let q: u64 = (value * RPC_RECIP_DIV100_MUL) >> RPC_RECIP_DIV100_SHIFT;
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
    idx
}

/// Appends decimal ASCII digits for `value` directly into `buf`.
///
/// # Arguments
///
/// - `u64` - Unsigned integer to format.
/// - `&mut Vec<u8>` - Destination byte buffer.
#[inline(always)]
pub(crate) fn write_u64_decimal(value: u64, buf: &mut Vec<u8>) {
    let mut digits: [MaybeUninit<u8>; 20] = [const { MaybeUninit::uninit() }; 20];
    let idx: usize = format_u64_digits(value, &mut digits);
    // SAFETY: `format_u64_digits` initialized every byte in `idx..20`.
    let slice: &[u8] = unsafe { from_raw_parts(digits.as_ptr().add(idx).cast::<u8>(), 20 - idx) };
    buf.extend_from_slice(slice);
}

/// Appends signed decimal ASCII digits for `value` directly into `buf`.
///
/// # Arguments
///
/// - `i64` - Signed integer to format.
/// - `&mut Vec<u8>` - Destination byte buffer.
#[inline(always)]
pub(crate) fn write_i64_decimal(value: i64, buf: &mut Vec<u8>) {
    if value < 0 {
        buf.push(BYTE_DASH);
        write_u64_decimal(value.unsigned_abs(), buf);
    } else {
        write_u64_decimal(value as u64, buf);
    }
}

/// Reports whether `bytes` contains characters requiring JSON string escaping (`< 0x20`, `"`, `\`) using overlapping-tail 16-byte SIMD and 8-byte SWAR.
///
/// # Arguments
///
/// - `&[u8]` - UTF-8 string bytes.
///
/// # Returns
///
/// - `bool` - `true` when JSON escaping is required.
#[inline(always)]
pub(crate) fn needs_json_escape(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64` and every 16-byte load stays within `0..len`.
        unsafe {
            let v_space: uint8x16_t = vdupq_n_u8(0x20);
            let v_quote: uint8x16_t = vdupq_n_u8(BYTE_QUOTE);
            let v_bs: uint8x16_t = vdupq_n_u8(BYTE_BACKSLASH);
            let mut i: usize = 0;
            while i + 16 < len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(i));
                let any: uint8x16_t = vorrq_u8(
                    vorrq_u8(vcltq_u8(chunk, v_space), vceqq_u8(chunk, v_quote)),
                    vceqq_u8(chunk, v_bs),
                );
                if vmaxvq_u8(any) != 0 {
                    return true;
                }
                i += 16;
            }
            let tail: uint8x16_t = vld1q_u8(ptr.add(len - 16));
            let any: uint8x16_t = vorrq_u8(
                vorrq_u8(vcltq_u8(tail, v_space), vceqq_u8(tail, v_quote)),
                vceqq_u8(tail, v_bs),
            );
            return vmaxvq_u8(any) != 0;
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64` and every 16-byte load stays within `0..len`.
        unsafe {
            let v_sign: __m128i = _mm_set1_epi8(i8::MIN);
            let v_space_xor: __m128i = _mm_set1_epi8((0x20u8 ^ 0x80u8) as i8);
            let v_quote: __m128i = _mm_set1_epi8(BYTE_QUOTE as i8);
            let v_bs: __m128i = _mm_set1_epi8(BYTE_BACKSLASH as i8);
            let mut i: usize = 0;
            while i + 16 < len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(i).cast::<__m128i>());
                let ctrl: __m128i = _mm_cmplt_epi8(_mm_xor_si128(chunk, v_sign), v_space_xor);
                let any: __m128i = _mm_or_si128(
                    _mm_or_si128(ctrl, _mm_cmpeq_epi8(chunk, v_quote)),
                    _mm_cmpeq_epi8(chunk, v_bs),
                );
                if _mm_movemask_epi8(any) != 0 {
                    return true;
                }
                i += 16;
            }
            let tail: __m128i = _mm_loadu_si128(ptr.add(len - 16).cast::<__m128i>());
            let ctrl: __m128i = _mm_cmplt_epi8(_mm_xor_si128(tail, v_sign), v_space_xor);
            let any: __m128i = _mm_or_si128(
                _mm_or_si128(ctrl, _mm_cmpeq_epi8(tail, v_quote)),
                _mm_cmpeq_epi8(tail, v_bs),
            );
            return _mm_movemask_epi8(any) != 0;
        }
    }
    let (chunks, rem): (&[[u8; 8]], &[u8]) = bytes.as_chunks::<8>();
    for chunk in chunks {
        let word: u64 = u64::from_ne_bytes(*chunk);
        let has_ctrl: u64 = word.wrapping_sub(SWAR_SPACES) & !word;
        let xq: u64 = word ^ SWAR_QUOTE_MASK;
        let has_q: u64 = xq.wrapping_sub(SWAR_LO_BITS) & !xq;
        let xb: u64 = word ^ SWAR_BSLASH_MASK;
        let has_b: u64 = xb.wrapping_sub(SWAR_LO_BITS) & !xb;
        let has_ctrl_or_q: u64 = has_ctrl | has_q;
        if ((has_ctrl_or_q | has_b) & SWAR_HI_BITS) != 0 {
            return true;
        }
    }
    rem.iter()
        .any(|b: &u8| *b < 0x20 || *b == BYTE_QUOTE || *b == BYTE_BACKSLASH)
}

/// Serializes a JSON string directly when escape-free, falling back to `serde_json::to_writer`.
///
/// # Arguments
///
/// - `&str` - String value to serialize.
/// - `&mut Vec<u8>` - Destination JSON byte buffer.
#[inline]
pub(crate) fn write_json_str_fast(s: &str, buf: &mut Vec<u8>) {
    let bytes: &[u8] = s.as_bytes();
    if !needs_json_escape(bytes) {
        buf.push(BYTE_QUOTE);
        buf.extend_from_slice(bytes);
        buf.push(BYTE_QUOTE);
    } else {
        let _: Result<(), serde_json::Error> = to_writer(&mut *buf, s);
    }
}

/// Serializes [`BorrowedRpcId`] directly into `buf` without `serde_json::Serializer` setup.
///
/// # Arguments
///
/// - `&BorrowedRpcId<'_>` - Borrowed correlation identifier.
/// - `&mut Vec<u8>` - Destination JSON byte buffer.
#[inline]
pub(crate) fn write_borrowed_rpc_id(id: &BorrowedRpcId<'_>, buf: &mut Vec<u8>) {
    match id {
        BorrowedRpcId::Number(n) => write_i64_decimal(*n, buf),
        BorrowedRpcId::Null => buf.extend_from_slice(JSON_NULL),
        BorrowedRpcId::Text(s) => write_json_str_fast(s.as_ref(), buf),
    }
}

/// Serializes [`Value`] directly for primitive variants, falling back to `serde_json::to_writer` for composites.
///
/// # Arguments
///
/// - `&Value` - JSON value to serialize.
/// - `&mut Vec<u8>` - Destination JSON byte buffer.
#[inline]
pub(crate) fn write_json_value_fast(value: &Value, buf: &mut Vec<u8>) {
    match value {
        Value::Null => buf.extend_from_slice(JSON_NULL),
        Value::Bool(true) => buf.extend_from_slice(JSON_TRUE),
        Value::Bool(false) => buf.extend_from_slice(JSON_FALSE),
        Value::Number(num) => {
            if let Some(i) = num.as_i64() {
                write_i64_decimal(i, buf);
            } else if let Some(u) = num.as_u64() {
                write_u64_decimal(u, buf);
            } else {
                let _: Result<(), serde_json::Error> = to_writer(&mut *buf, num);
            }
        }
        Value::String(s) => write_json_str_fast(s, buf),
        Value::Array(_) | Value::Object(_) => {
            let _: Result<(), serde_json::Error> = to_writer(&mut *buf, value);
        }
    }
}

/// Serializes a dynamic [`RpcError`] directly into `buf` without `serde_json::to_writer` map framing.
///
/// # Arguments
///
/// - `&RpcError` - Structured JSON-RPC error object.
/// - `&mut Vec<u8>` - Destination JSON byte buffer.
#[inline]
pub(crate) fn write_rpc_error_fast(err: &RpcError, buf: &mut Vec<u8>) {
    buf.extend_from_slice(RPC_ERR_CODE_PREFIX);
    write_i64_decimal(err.get_code(), buf);
    buf.extend_from_slice(RPC_ERR_MSG_KEY);
    write_json_str_fast(err.get_message(), buf);
    if let Some(data) = err.try_get_data() {
        buf.extend_from_slice(RPC_ERR_DATA_KEY);
        write_json_value_fast(&data, buf);
    }
    buf.push(BYTE_RBRACE);
}

/// Appends one serialized [`CompactRpcResponse`] directly into `buf` using static envelope literals.
///
/// # Arguments
///
/// - `&CompactRpcResponse` - Compact response envelope to serialize.
/// - `&mut Vec<u8>` - Destination JSON byte buffer.
#[inline]
pub(crate) fn write_compact_response(response: &CompactRpcResponse<'_>, buf: &mut Vec<u8>) {
    let CompactRpcResponse { body, id } = response;
    buf.extend_from_slice(RPC_JSON_PREFIX);
    write_borrowed_rpc_id(id, buf);
    match body {
        CompactRpcBody::Result(res) => {
            buf.extend_from_slice(RPC_JSON_RESULT_KEY);
            write_json_value_fast(res, buf);
        }
        CompactRpcBody::Error(err) => {
            buf.extend_from_slice(RPC_JSON_ERROR_KEY);
            write_rpc_error_fast(err, buf);
        }
        CompactRpcBody::StaticError(raw_err) => {
            buf.extend_from_slice(RPC_JSON_ERROR_KEY);
            buf.extend_from_slice(raw_err);
        }
    }
    buf.push(BYTE_RBRACE);
}

/// Acquires a reusable wire buffer from the per-thread pool with [`RPC_WIRE_HEADER_RESERVE`] leading headroom.
///
/// # Arguments
///
/// - `usize` - Estimated JSON payload size in bytes.
///
/// # Returns
///
/// - `Vec<u8>` - Cleared buffer positioned at [`RPC_WIRE_HEADER_RESERVE`] for in-place body writing.
#[inline]
pub(crate) fn take_wire_buf(est_payload: usize) -> Vec<u8> {
    let mut buf: Vec<u8> = RPC_WIRE_BUF_POOL
        .with(|pool: &RefCell<Vec<Vec<u8>>>| pool.borrow_mut().pop().unwrap_or_default());
    let needed: usize = RPC_WIRE_HEADER_RESERVE.saturating_add(est_payload);
    buf.clear();
    if buf.capacity() < needed {
        buf.reserve(needed);
    }
    buf.resize(RPC_WIRE_HEADER_RESERVE, 0);
    buf
}

/// Returns a wire buffer to the per-thread pool if within capacity and pool size bounds.
///
/// # Arguments
///
/// - `Vec<u8>` - Used wire buffer to recycle.
#[inline]
pub(crate) fn return_wire_buf(mut buf: Vec<u8>) {
    if buf.capacity() > RPC_WIRE_POOL_MAX_CAP {
        return;
    }
    buf.clear();
    RPC_WIRE_BUF_POOL.with(|pool: &RefCell<Vec<Vec<u8>>>| {
        let mut guard: RefMut<'_, Vec<Vec<u8>>> = pool.borrow_mut();
        if guard.len() < RPC_WIRE_POOL_MAX_BUFS {
            guard.push(buf);
        }
    });
}

/// Back-fills the HTTP/1.1 `200 OK` JSON response header directly in front of the payload written at [`RPC_WIRE_HEADER_RESERVE`].
///
/// # Arguments
///
/// - `&mut [u8]` - Wire buffer slice whose payload starts at [`RPC_WIRE_HEADER_RESERVE`].
///
/// # Returns
///
/// - `usize` - Start offset in `buf` of the complete HTTP/1.1 wire response.
#[inline]
pub(crate) fn finalize_http11_json_wire_in_place(buf: &mut [u8]) -> usize {
    let payload_len: usize = buf.len() - RPC_WIRE_HEADER_RESERVE;
    let mut digits: [MaybeUninit<u8>; 20] = [const { MaybeUninit::uninit() }; 20];
    let idx: usize = format_u64_digits(payload_len as u64, &mut digits);
    // SAFETY: `format_u64_digits` initialized every byte in `idx..20`.
    let len_bytes: &[u8] =
        unsafe { from_raw_parts(digits.as_ptr().add(idx).cast::<u8>(), 20 - idx) };
    let pfx: &[u8] = WIRE_HTTP11_200_JSON_PREFIX;
    let header_len: usize = pfx.len() + len_bytes.len() + WIRE_HEADER_END.len();
    let start: usize = RPC_WIRE_HEADER_RESERVE - header_len;
    buf[start..start + pfx.len()].copy_from_slice(pfx);
    let len_start: usize = start + pfx.len();
    buf[len_start..len_start + len_bytes.len()].copy_from_slice(len_bytes);
    let end_start: usize = len_start + len_bytes.len();
    buf[end_start..RPC_WIRE_HEADER_RESERVE].copy_from_slice(WIRE_HEADER_END);
    start
}

/// Formats an HTTP/1.1 `200 OK` JSON wire response into a single exact-sized `Vec<u8>`.
///
/// # Arguments
///
/// - `&[u8]` - Serialized JSON-RPC response payload.
///
/// # Returns
///
/// - `Vec<u8>` - Complete HTTP/1.1 wire bytes.
#[inline]
pub(crate) fn build_http11_json_wire_vec(payload: &[u8]) -> Vec<u8> {
    let pfx: &[u8] = WIRE_HTTP11_200_JSON_PREFIX;
    let mut digits: [MaybeUninit<u8>; 20] = [const { MaybeUninit::uninit() }; 20];
    let idx: usize = format_u64_digits(payload.len() as u64, &mut digits);
    // SAFETY: `format_u64_digits` initialized every byte in `idx..20`.
    let len_bytes: &[u8] =
        unsafe { from_raw_parts(digits.as_ptr().add(idx).cast::<u8>(), 20 - idx) };
    let mut out: Vec<u8> =
        Vec::with_capacity(pfx.len() + len_bytes.len() + WIRE_HEADER_END.len() + payload.len());
    out.extend_from_slice(pfx);
    out.extend_from_slice(len_bytes);
    out.extend_from_slice(WIRE_HEADER_END);
    out.extend_from_slice(payload);
    out
}

/// Returns lazily prebuilt HTTP/1.1 `200 OK` JSON wire bytes for a static error payload.
///
/// # Arguments
///
/// - `&'static OnceLock<Vec<u8>>` - Static cache slot.
/// - `&[u8]` - Prebuilt JSON-RPC error payload.
///
/// # Returns
///
/// - `&'static [u8]` - Pre-serialized HTTP/1.1 wire bytes.
#[inline(always)]
pub(crate) fn get_prebuilt_json_wire(
    cache: &'static OnceLock<Vec<u8>>,
    payload: &[u8],
) -> &'static [u8] {
    cache
        .get_or_init(|| build_http11_json_wire_vec(payload))
        .as_slice()
}

/// Returns lazily prebuilt HTTP/1.1 empty-body wire bytes for `status`.
///
/// # Arguments
///
/// - `&'static OnceLock<Vec<u8>>` - Static cache slot.
/// - `HttpStatus` - Target HTTP status code.
///
/// # Returns
///
/// - `&'static [u8]` - Pre-serialized HTTP/1.1 wire bytes.
#[inline]
pub(crate) fn get_prebuilt_empty_wire(
    cache: &'static OnceLock<Vec<u8>>,
    status: HttpStatus,
) -> &'static [u8] {
    cache
        .get_or_init(|| {
            let mut resp: Response = Response::default();
            resp.set_status_code(status.code()).set_body(Vec::new());
            resp.build()
        })
        .as_slice()
}

/// Encodes one [`CompactRpcResponse`] into a pre-sized JSON byte buffer.
///
/// # Arguments
///
/// - `&CompactRpcResponse` - Compact response envelope to serialize.
///
/// # Returns
///
/// - `Vec<u8>` - Serialized JSON payload bytes.
#[inline]
pub(crate) fn encode_compact_response(response: &CompactRpcResponse<'_>) -> Vec<u8> {
    let mut buf: Vec<u8> = Vec::with_capacity(RPC_SINGLE_RESPONSE_CAP);
    write_compact_response(response, &mut buf);
    buf
}

/// Appends all ready batch slots as a JSON array into `buf`, returning `true` when at least one response was written.
///
/// # Arguments
///
/// - `&[Option<BatchDispatchSlot<'_>>]` - Completed batch dispatch slots.
/// - `&mut Vec<u8>` - Destination JSON byte buffer.
///
/// # Returns
///
/// - `bool` - `true` when non-empty JSON array bytes were appended, `false` when all items were notifications.
#[inline]
pub(crate) fn write_ready_batch_slots_into(
    slots: &[Option<BatchDispatchSlot<'_>>],
    buf: &mut Vec<u8>,
) -> bool {
    let base: usize = buf.len();
    buf.push(BYTE_LBRACKET);
    let mut written: usize = 0;
    for slot in slots.iter().flatten() {
        if let BatchDispatchSlot::Ready(resp) = slot {
            if written > 0 {
                buf.push(BYTE_COMMA);
            }
            write_compact_response(resp, buf);
            written += 1;
        }
    }
    if written == 0 {
        buf.truncate(base);
        return false;
    }
    buf.push(BYTE_RBRACKET);
    true
}

/// Encodes all ready batch slots directly into a single JSON array buffer, returning `None` if all were notifications.
///
/// # Arguments
///
/// - `&[Option<BatchDispatchSlot<'_>>]` - Completed batch dispatch slots.
///
/// # Returns
///
/// - `Option<Vec<u8>>` - Serialized JSON array bytes, or `None` when empty.
#[inline]
pub(crate) fn encode_ready_batch_slots(slots: &[Option<BatchDispatchSlot<'_>>]) -> Option<Vec<u8>> {
    let mut buf: Vec<u8> = Vec::with_capacity(slots.len() * RPC_BATCH_ITEM_EST_CAP);
    if write_ready_batch_slots_into(slots, &mut buf) {
        Some(buf)
    } else {
        None
    }
}

/// Returns prebuilt static JSON error payload bytes for `kind`.
///
/// # Arguments
///
/// - `StaticRpcErrorKind` - Static error kind selector.
///
/// # Returns
///
/// - `&'static [u8]` - Static JSON-RPC error payload bytes.
#[inline(always)]
pub(crate) fn get_static_rpc_error_bytes(kind: StaticRpcErrorKind) -> &'static [u8] {
    match kind {
        StaticRpcErrorKind::ParseError => PREBUILT_PARSE_ERROR,
        StaticRpcErrorKind::InvalidRequest => PREBUILT_INVALID_REQUEST,
        StaticRpcErrorKind::BatchTooLarge => PREBUILT_BATCH_TOO_LARGE,
    }
}

/// Returns lazily prebuilt HTTP/1.1 `200 OK` JSON wire bytes for `kind`.
///
/// # Arguments
///
/// - `StaticRpcErrorKind` - Static error kind selector.
///
/// # Returns
///
/// - `&'static [u8]` - Pre-serialized HTTP/1.1 wire bytes.
#[inline(always)]
pub(crate) fn get_static_rpc_error_wire(kind: StaticRpcErrorKind) -> &'static [u8] {
    match kind {
        StaticRpcErrorKind::ParseError => {
            get_prebuilt_json_wire(&WIRE_PARSE_ERROR_CACHE, PREBUILT_PARSE_ERROR)
        }
        StaticRpcErrorKind::InvalidRequest => {
            get_prebuilt_json_wire(&WIRE_INVALID_REQUEST_CACHE, PREBUILT_INVALID_REQUEST)
        }
        StaticRpcErrorKind::BatchTooLarge => {
            get_prebuilt_json_wire(&WIRE_BATCH_TOO_LARGE_CACHE, PREBUILT_BATCH_TOO_LARGE)
        }
    }
}

/// Parses a JSON-RPC batch array with early abort when element count exceeds `max_batch_size`.
///
/// # Arguments
///
/// - `&'a [u8]` - Raw JSON batch payload bytes.
/// - `usize` - Maximum permitted items per batch.
///
/// # Returns
///
/// - `Result<BatchParseOutcome<'a>, serde_json::Error>` - Parsed items, `TooLarge`, or JSON parse error.
#[inline]
pub(crate) fn parse_bounded_batch<'a>(
    raw: &'a [u8],
    max_batch_size: usize,
) -> Result<BatchParseOutcome<'a>, serde_json::Error> {
    let mut de: serde_json::Deserializer<SliceRead<'a>> = serde_json::Deserializer::from_slice(raw);
    let outcome: BatchParseOutcome<'a> =
        BoundedBatchSeed { max_batch_size }.deserialize(&mut de)?;
    if matches!(outcome, BatchParseOutcome::Items(_)) {
        de.end()?;
    }
    Ok(outcome)
}

/// Completes a single pending batch slot and writes its compact response (if not a notification).
///
/// # Arguments
///
/// - `&mut Option<BatchDispatchSlot<'_>>` - Slot currently holding `BatchDispatchSlot::Pending`.
/// - `Result<Value, RpcError>` - Completed RPC handler outcome.
#[inline(always)]
pub(crate) fn complete_batch_slot(
    slot_opt: &mut Option<BatchDispatchSlot<'_>>,
    outcome: Result<Value, RpcError>,
) {
    let ready_slot: Option<BatchDispatchSlot<'_>> = match slot_opt.take() {
        Some(BatchDispatchSlot::Pending { id: Some(corr), .. }) => {
            let compact: CompactRpcResponse<'_> = match outcome {
                Ok(value) => CompactRpcResponse::success(corr, value),
                Err(err) => CompactRpcResponse::failure(corr, err),
            };
            Some(BatchDispatchSlot::Ready(compact))
        }
        _ => None,
    };
    *slot_opt = ready_slot;
}

/// Polls one pinned batch dispatch slot if it is still pending, completing it in place on readiness.
///
/// # Arguments
///
/// - `Pin<&mut Option<BatchDispatchSlot<'_>>>` - Candidate pinned batch dispatch slot.
/// - `&mut task::Context<'_>` - Task polling context.
///
/// # Returns
///
/// - `bool` - `true` when the slot transitioned from `Pending` to completed on this poll.
#[inline(always)]
pub(crate) fn poll_pending_slot(
    slot_opt: Pin<&mut Option<BatchDispatchSlot<'_>>>,
    cx: &mut task::Context<'_>,
) -> bool {
    // SAFETY: We never move `future` out of `slot_opt`; on `Poll::Ready`, `complete_batch_slot` drops `future` in place before overwriting.
    let slot_mut: &mut Option<BatchDispatchSlot<'_>> = unsafe { slot_opt.get_unchecked_mut() };
    let outcome: Result<Value, RpcError> = {
        let Some(BatchDispatchSlot::Pending { future, .. }) = slot_mut else {
            return false;
        };
        let pinned_fut: Pin<&mut InlineRpcFuture> = unsafe { Pin::new_unchecked(future) };
        match pinned_fut.poll(cx) {
            Poll::Ready(res) => res,
            Poll::Pending => return false,
        }
    };
    complete_batch_slot(slot_mut, outcome);
    true
}

/// Polls all pending batch dispatch slots concurrently in O(K) total polls using a lazy bitmask wake hub.
///
/// # Arguments
///
/// - `Pin<&mut [Option<BatchDispatchSlot<'_>>]>` - All pinned batch dispatch slots.
/// - `Vec<usize>` - Indices of slots initially in [`BatchDispatchSlot::Pending`] state.
pub(crate) async fn poll_batch_slots(
    mut slots: Pin<&mut [Option<BatchDispatchSlot<'_>>]>,
    mut active: Vec<usize>,
) {
    if active.is_empty() {
        return;
    }
    if active.len() == 1 {
        let slot_idx: usize = active[0];
        poll_fn(|cx: &mut task::Context<'_>| {
            let slot_pin: Pin<&mut Option<BatchDispatchSlot<'_>>> =
                unsafe { Pin::new_unchecked(&mut slots.as_mut().get_unchecked_mut()[slot_idx]) };
            let slot_mut: &mut Option<BatchDispatchSlot<'_>> =
                unsafe { slot_pin.get_unchecked_mut() };
            let outcome: Result<Value, RpcError> = {
                let Some(BatchDispatchSlot::Pending { future, .. }) = slot_mut else {
                    return Poll::Ready(());
                };
                let pinned_fut: Pin<&mut InlineRpcFuture> = unsafe { Pin::new_unchecked(future) };
                match pinned_fut.poll(cx) {
                    Poll::Ready(res) => res,
                    Poll::Pending => return Poll::Pending,
                }
            };
            complete_batch_slot(slot_mut, outcome);
            Poll::Ready(())
        })
        .await;
        return;
    }
    let mut hub_opt: Option<Arc<BatchWakeHub>> = None;
    let mut slot_wakers: Vec<Waker> = Vec::new();
    let mut remaining: usize = active.len();
    poll_fn(|cx: &mut task::Context<'_>| {
        if let Some(hub) = hub_opt.as_ref() {
            hub.set_parent_waker(cx.waker());
            for word_idx in 0..hub.ready_bits.len() {
                let mut mask: u64 = hub.ready_bits[word_idx].swap(0, Ordering::AcqRel);
                while mask != 0 {
                    let bit: u32 = mask.trailing_zeros();
                    mask &= mask - 1;
                    let active_idx: usize = (word_idx << 6) + (bit as usize);
                    let slot_idx: usize = active[active_idx];
                    let slot_pin: Pin<&mut Option<BatchDispatchSlot<'_>>> = unsafe {
                        Pin::new_unchecked(&mut slots.as_mut().get_unchecked_mut()[slot_idx])
                    };
                    let mut slot_cx: task::Context<'_> =
                        task::Context::from_waker(&slot_wakers[active_idx]);
                    if poll_pending_slot(slot_pin, &mut slot_cx) {
                        remaining -= 1;
                    }
                }
            }
            if remaining == 0 {
                return Poll::Ready(());
            }
            return Poll::Pending;
        }
        let mut i: usize = 0;
        while i < active.len() {
            let slot_idx: usize = active[i];
            let slot_pin: Pin<&mut Option<BatchDispatchSlot<'_>>> =
                unsafe { Pin::new_unchecked(&mut slots.as_mut().get_unchecked_mut()[slot_idx]) };
            if poll_pending_slot(slot_pin, cx) {
                let _: usize = active.swap_remove(i);
            } else {
                i += 1;
            }
        }
        remaining = active.len();
        if remaining == 0 {
            return Poll::Ready(());
        }
        if remaining == 1 {
            return Poll::Pending;
        }
        let hub: Arc<BatchWakeHub> = Arc::new(BatchWakeHub::new(remaining));
        hub.set_parent_waker(cx.waker());
        slot_wakers.reserve(remaining);
        for active_idx in 0..remaining {
            slot_wakers.push(Waker::from(Arc::new(SlotWaker {
                hub: Arc::clone(&hub),
                active_idx,
            })));
        }
        for (active_idx, &slot_idx) in active.iter().enumerate() {
            let slot_pin: Pin<&mut Option<BatchDispatchSlot<'_>>> =
                unsafe { Pin::new_unchecked(&mut slots.as_mut().get_unchecked_mut()[slot_idx]) };
            let mut slot_cx: task::Context<'_> =
                task::Context::from_waker(&slot_wakers[active_idx]);
            if poll_pending_slot(slot_pin, &mut slot_cx) {
                remaining -= 1;
            }
        }
        if remaining == 0 {
            return Poll::Ready(());
        }
        hub_opt = Some(hub);
        Poll::Pending
    })
    .await;
}

/// Finds the first non-ASCII-whitespace byte in `raw`, if any.
///
/// # Arguments
///
/// - `&[u8]` - Raw JSON payload bytes.
///
/// # Returns
///
/// - `Option<u8>` - First non-whitespace byte, or `None` when empty/blank.
#[inline(always)]
pub(crate) fn first_non_ws_byte(raw: &[u8]) -> Option<u8> {
    raw.iter()
        .copied()
        .find(|b: &u8| *b != BYTE_SPACE && *b != BYTE_TAB && *b != BYTE_CR && *b != BYTE_LF)
}

/// Advances `idx` past RFC 8259 ASCII JSON whitespace bytes in `bytes`.
///
/// # Arguments
///
/// - `&[u8]` - Raw JSON payload bytes.
/// - `usize` - Starting byte offset.
///
/// # Returns
///
/// - `usize` - First index at or after `idx` that is not JSON whitespace.
#[inline(always)]
pub(crate) fn skip_json_ws(bytes: &[u8], mut idx: usize) -> usize {
    let len: usize = bytes.len();
    while idx < len {
        let b: u8 = bytes[idx];
        if b == BYTE_SPACE || b == BYTE_TAB || b == BYTE_CR || b == BYTE_LF {
            idx += 1;
        } else {
            break;
        }
    }
    idx
}

/// Parses an escape-free ASCII JSON string literal starting at `*idx` using 16-byte SIMD, returning `None` on escapes or non-ASCII.
///
/// # Arguments
///
/// - `&'a [u8]` - Raw JSON payload bytes.
/// - `&mut usize` - Cursor positioned at opening `'"'`, updated past closing `'"'` on success.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed ASCII string contents, or `None` to trigger fallback parsing.
#[inline(always)]
pub(crate) fn parse_simple_json_str<'a>(bytes: &'a [u8], idx: &mut usize) -> Option<&'a str> {
    let len: usize = bytes.len();
    let pos: usize = *idx;
    if pos >= len || bytes[pos] != BYTE_QUOTE {
        return None;
    }
    let start: usize = pos + 1;
    let mut cur: usize = start;
    #[cfg(target_arch = "aarch64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        let v_space: uint8x16_t = unsafe { vdupq_n_u8(0x20) };
        let v_range: uint8x16_t = unsafe { vdupq_n_u8(0x60) };
        let v_quote: uint8x16_t = unsafe { vdupq_n_u8(BYTE_QUOTE) };
        let v_bs: uint8x16_t = unsafe { vdupq_n_u8(BYTE_BACKSLASH) };
        while cur + 16 <= len {
            let chunk: uint8x16_t = unsafe { vld1q_u8(ptr.add(cur)) };
            let out_of_range: uint8x16_t = unsafe { vcgeq_u8(vsubq_u8(chunk, v_space), v_range) };
            let quote: uint8x16_t = unsafe { vceqq_u8(chunk, v_quote) };
            let bs: uint8x16_t = unsafe { vceqq_u8(chunk, v_bs) };
            let stop: uint8x16_t = unsafe { vorrq_u8(vorrq_u8(out_of_range, quote), bs) };
            if unsafe { vmaxvq_u8(stop) } != 0 {
                let nibbles: u64 = unsafe {
                    vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(stop), 4)),
                        0,
                    )
                };
                cur += (nibbles.trailing_zeros() as usize) >> 2;
                if bytes[cur] == BYTE_QUOTE {
                    *idx = cur + 1;
                    return Some(unsafe { from_utf8_unchecked(&bytes[start..cur]) });
                }
                return None;
            }
            cur += 16;
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        let v_space: __m128i = unsafe { _mm_set1_epi8(0x20) };
        let v_quote: __m128i = unsafe { _mm_set1_epi8(BYTE_QUOTE as i8) };
        let v_bs: __m128i = unsafe { _mm_set1_epi8(BYTE_BACKSLASH as i8) };
        while cur + 16 <= len {
            let chunk: __m128i = unsafe { _mm_loadu_si128(ptr.add(cur).cast::<__m128i>()) };
            let out_of_range: __m128i = unsafe { _mm_cmplt_epi8(chunk, v_space) };
            let quote: __m128i = unsafe { _mm_cmpeq_epi8(chunk, v_quote) };
            let bs: __m128i = unsafe { _mm_cmpeq_epi8(chunk, v_bs) };
            let mask: i32 =
                unsafe { _mm_movemask_epi8(_mm_or_si128(_mm_or_si128(out_of_range, quote), bs)) };
            if mask != 0 {
                cur += mask.trailing_zeros() as usize;
                if bytes[cur] == BYTE_QUOTE {
                    *idx = cur + 1;
                    return Some(unsafe { from_utf8_unchecked(&bytes[start..cur]) });
                }
                return None;
            }
            cur += 16;
        }
    }
    while cur < len {
        let b: u8 = bytes[cur];
        if b == BYTE_QUOTE {
            *idx = cur + 1;
            return Some(unsafe { from_utf8_unchecked(&bytes[start..cur]) });
        }
        if b < 0x20 || b == BYTE_BACKSLASH || b >= 0x80 {
            return None;
        }
        cur += 1;
    }
    None
}

/// Parses a JSON integer fitting in `i64` at `*idx`, returning `None` on floats, overflow, or bad syntax.
///
/// # Arguments
///
/// - `&[u8]` - Raw JSON payload bytes.
/// - `&mut usize` - Cursor positioned at integer start, updated past digits on success.
///
/// # Returns
///
/// - `Option<i64>` - Parsed signed integer, or `None` to trigger fallback parsing.
#[inline(always)]
pub(crate) fn parse_simple_json_i64(bytes: &[u8], idx: &mut usize) -> Option<i64> {
    let len: usize = bytes.len();
    let mut cur: usize = *idx;
    if cur >= len {
        return None;
    }
    let neg: bool = bytes[cur] == BYTE_DASH;
    if neg {
        cur += 1;
        if cur >= len {
            return None;
        }
    }
    let first: u8 = bytes[cur].wrapping_sub(BYTE_ZERO);
    if first >= 10 {
        return None;
    }
    let mut acc: u64 = u64::from(first);
    cur += 1;
    if first == 0 {
        if cur < len && bytes[cur].wrapping_sub(BYTE_ZERO) < 10 {
            return None;
        }
    } else {
        while cur < len {
            let d: u8 = bytes[cur].wrapping_sub(BYTE_ZERO);
            if d < 10 {
                acc = acc.checked_mul(10)?.checked_add(u64::from(d))?;
                cur += 1;
            } else {
                break;
            }
        }
    }
    if cur < len
        && (bytes[cur] == BYTE_DOT || bytes[cur] == BYTE_LOWER_E || bytes[cur] == BYTE_UPPER_E)
    {
        return None;
    }
    let signed: i64 = if neg {
        if acc == (i64::MAX as u64) + 1 {
            i64::MIN
        } else {
            i64::try_from(acc).ok()?.wrapping_neg()
        }
    } else {
        i64::try_from(acc).ok()?
    };
    *idx = cur;
    Some(signed)
}

/// Parses a single primitive JSON scalar (`string`, `i64`, `true`, `false`, `null`) at `*idx`.
///
/// # Arguments
///
/// - `&[u8]` - Raw JSON payload bytes.
/// - `&mut usize` - Cursor positioned at scalar start, updated past it on success.
///
/// # Returns
///
/// - `Option<Value>` - Parsed primitive JSON value, or `None` on complex/malformed values.
#[inline(always)]
pub(crate) fn parse_simple_json_scalar(bytes: &[u8], idx: &mut usize) -> Option<Value> {
    let len: usize = bytes.len();
    let cur: usize = *idx;
    if cur >= len {
        return None;
    }
    let b: u8 = bytes[cur];
    if b == BYTE_QUOTE {
        let s: &str = parse_simple_json_str(bytes, idx)?;
        return Some(Value::String(s.to_owned()));
    }
    if b == BYTE_DASH || b.wrapping_sub(BYTE_ZERO) < 10 {
        let n: i64 = parse_simple_json_i64(bytes, idx)?;
        return Some(Value::Number(n.into()));
    }
    if cur + 4 <= len && bytes[cur..cur + 4] == *JSON_TRUE {
        *idx = cur + 4;
        return Some(Value::Bool(true));
    }
    if cur + 5 <= len && bytes[cur..cur + 5] == *JSON_FALSE {
        *idx = cur + 5;
        return Some(Value::Bool(false));
    }
    if cur + 4 <= len && bytes[cur..cur + 4] == *JSON_NULL {
        *idx = cur + 4;
        return Some(Value::Null);
    }
    None
}

/// Parses a simple JSON-RPC `"params"` value (`null`, flat primitive array, or flat primitive object), returning `None` on complex values.
///
/// # Arguments
///
/// - `&[u8]` - Raw JSON payload bytes.
/// - `&mut usize` - Cursor positioned at the `"params"` value, updated past it on success.
///
/// # Returns
///
/// - `Option<Option<Value>>` - `Some(params)` when fast-parsed, or `None` to fall back to `serde_json`.
#[inline]
pub(crate) fn parse_simple_rpc_params(bytes: &[u8], idx: &mut usize) -> Option<Option<Value>> {
    let len: usize = bytes.len();
    let mut cur: usize = *idx;
    if cur + 4 <= len && bytes[cur..cur + 4] == *JSON_NULL {
        *idx = cur + 4;
        return Some(None);
    }
    if cur >= len {
        return None;
    }
    if bytes[cur] == BYTE_LBRACKET {
        cur = skip_json_ws(bytes, cur + 1);
        let mut items: Vec<Value> = Vec::with_capacity(4);
        if cur < len && bytes[cur] == BYTE_RBRACKET {
            *idx = cur + 1;
            return Some(Some(Value::Array(items)));
        }
        loop {
            let val: Value = parse_simple_json_scalar(bytes, &mut cur)?;
            items.push(val);
            cur = skip_json_ws(bytes, cur);
            if cur >= len {
                return None;
            }
            if bytes[cur] == BYTE_COMMA {
                cur = skip_json_ws(bytes, cur + 1);
                continue;
            }
            if bytes[cur] == BYTE_RBRACKET {
                *idx = cur + 1;
                return Some(Some(Value::Array(items)));
            }
            return None;
        }
    }
    if bytes[cur] == BYTE_LBRACE {
        cur = skip_json_ws(bytes, cur + 1);
        let mut obj: Map<String, Value> = Map::new();
        if cur < len && bytes[cur] == BYTE_RBRACE {
            *idx = cur + 1;
            return Some(Some(Value::Object(obj)));
        }
        loop {
            let key: &str = parse_simple_json_str(bytes, &mut cur)?;
            cur = skip_json_ws(bytes, cur);
            if cur >= len || bytes[cur] != BYTE_COLON {
                return None;
            }
            cur = skip_json_ws(bytes, cur + 1);
            let val: Value = parse_simple_json_scalar(bytes, &mut cur)?;
            let _: Option<Value> = obj.insert(key.to_owned(), val);
            cur = skip_json_ws(bytes, cur);
            if cur >= len {
                return None;
            }
            if bytes[cur] == BYTE_COMMA {
                cur = skip_json_ws(bytes, cur + 1);
                continue;
            }
            if bytes[cur] == BYTE_RBRACE {
                *idx = cur + 1;
                return Some(Some(Value::Object(obj)));
            }
            return None;
        }
    }
    None
}

/// Fast zero-copy parser for one canonical JSON-RPC 2.0 object starting at `*pos`.
///
/// Advances `*pos` past the closing `'}'` and trailing JSON whitespace on success.
///
/// # Arguments
///
/// - `&'a [u8]` - Raw JSON payload bytes.
/// - `&mut usize` - Cursor positioned at or before `'{'`.
///
/// # Returns
///
/// - `Option<BorrowedRpcRequest<'a>>` - Borrowed request on clean fast-path match, or `None`.
#[inline]
pub(crate) fn try_parse_single_rpc_at<'a>(
    raw: &'a [u8],
    pos: &mut usize,
) -> Option<BorrowedRpcRequest<'a>> {
    let len: usize = raw.len();
    let mut cur: usize = skip_json_ws(raw, *pos);
    if cur >= len || raw[cur] != BYTE_LBRACE {
        return None;
    }
    cur = skip_json_ws(raw, cur + 1);
    let mut jsonrpc: Option<Cow<'a, str>> = None;
    let mut method: Option<Cow<'a, str>> = None;
    let mut params: Option<Value> = None;
    let mut id: Option<BorrowedRpcId<'a>> = None;
    let mut seen: u8 = 0;
    loop {
        let field: u8 = if cur + QUOTED_KEY_JSONRPC.len() <= len
            && raw[cur..cur + QUOTED_KEY_JSONRPC.len()] == *QUOTED_KEY_JSONRPC
        {
            cur += QUOTED_KEY_JSONRPC.len();
            0
        } else if cur + QUOTED_KEY_METHOD.len() <= len
            && raw[cur..cur + QUOTED_KEY_METHOD.len()] == *QUOTED_KEY_METHOD
        {
            cur += QUOTED_KEY_METHOD.len();
            1
        } else if cur + QUOTED_KEY_PARAMS.len() <= len
            && raw[cur..cur + QUOTED_KEY_PARAMS.len()] == *QUOTED_KEY_PARAMS
        {
            cur += QUOTED_KEY_PARAMS.len();
            2
        } else if cur + QUOTED_KEY_ID.len() <= len
            && raw[cur..cur + QUOTED_KEY_ID.len()] == *QUOTED_KEY_ID
        {
            cur += QUOTED_KEY_ID.len();
            3
        } else {
            return None;
        };
        cur = skip_json_ws(raw, cur);
        if cur >= len || raw[cur] != BYTE_COLON {
            return None;
        }
        cur = skip_json_ws(raw, cur + 1);
        match field {
            0 => {
                if (seen & 0x01) != 0 {
                    return None;
                }
                seen |= 0x01;
                if cur + QUOTED_JSONRPC_VERSION.len() <= len
                    && raw[cur..cur + QUOTED_JSONRPC_VERSION.len()] == *QUOTED_JSONRPC_VERSION
                {
                    cur += QUOTED_JSONRPC_VERSION.len();
                    jsonrpc = Some(Cow::Borrowed(JSONRPC_VERSION));
                } else {
                    let s: &'a str = parse_simple_json_str(raw, &mut cur)?;
                    jsonrpc = Some(Cow::Borrowed(s));
                }
            }
            1 => {
                if (seen & 0x02) != 0 {
                    return None;
                }
                seen |= 0x02;
                let s: &'a str = parse_simple_json_str(raw, &mut cur)?;
                method = Some(Cow::Borrowed(s));
            }
            2 => {
                if (seen & 0x04) != 0 {
                    return None;
                }
                seen |= 0x04;
                params = parse_simple_rpc_params(raw, &mut cur)?;
            }
            _ => {
                if (seen & 0x08) != 0 {
                    return None;
                }
                seen |= 0x08;
                if cur < len && raw[cur] == BYTE_QUOTE {
                    let s: &'a str = parse_simple_json_str(raw, &mut cur)?;
                    id = Some(BorrowedRpcId::Text(Cow::Borrowed(s)));
                } else if cur + 4 <= len && raw[cur..cur + 4] == *JSON_NULL {
                    cur += 4;
                    id = None;
                } else {
                    let n: i64 = parse_simple_json_i64(raw, &mut cur)?;
                    id = Some(BorrowedRpcId::Number(n));
                }
            }
        }
        cur = skip_json_ws(raw, cur);
        if cur >= len {
            return None;
        }
        if raw[cur] == BYTE_COMMA {
            cur = skip_json_ws(raw, cur + 1);
            continue;
        }
        if raw[cur] == BYTE_RBRACE {
            *pos = skip_json_ws(raw, cur + 1);
            return Some(BorrowedRpcRequest {
                jsonrpc,
                method,
                params,
                id,
            });
        }
        return None;
    }
}

/// Fast zero-copy parser for canonical single-object JSON-RPC 2.0 requests, returning `None` on complex/unusual inputs.
///
/// # Arguments
///
/// - `&'a [u8]` - Raw single-object JSON payload bytes.
///
/// # Returns
///
/// - `Option<BorrowedRpcRequest<'a>>` - Borrowed request on clean fast-path match, or `None` to delegate to `serde_json`.
#[inline]
pub(crate) fn try_parse_single_rpc_fast<'a>(raw: &'a [u8]) -> Option<BorrowedRpcRequest<'a>> {
    let mut pos: usize = 0;
    let parsed: BorrowedRpcRequest<'a> = try_parse_single_rpc_at(raw, &mut pos)?;
    if pos == raw.len() { Some(parsed) } else { None }
}

/// Fast zero-copy parser for canonical JSON-RPC 2.0 batch arrays of simple objects up to `max_batch_size`.
///
/// # Arguments
///
/// - `&'a [u8]` - Raw batch array JSON payload bytes.
/// - `usize` - Maximum permitted items per batch.
///
/// # Returns
///
/// - `Option<Vec<BorrowedRpcRequest<'a>>>` - Parsed borrowed requests on fast-path hit, or `None` to delegate to `serde_json`.
#[inline]
pub(crate) fn try_parse_batch_rpc_fast<'a>(
    raw: &'a [u8],
    max_batch_size: usize,
) -> Option<Vec<BorrowedRpcRequest<'a>>> {
    let len: usize = raw.len();
    let mut pos: usize = skip_json_ws(raw, 0);
    if pos >= len || raw[pos] != BYTE_LBRACKET {
        return None;
    }
    pos = skip_json_ws(raw, pos + 1);
    if pos >= len || raw[pos] == BYTE_RBRACKET {
        return None;
    }
    let mut items: Vec<BorrowedRpcRequest<'a>> = Vec::with_capacity(8.min(max_batch_size));
    loop {
        if items.len() >= max_batch_size {
            return None;
        }
        let req: BorrowedRpcRequest<'a> = try_parse_single_rpc_at(raw, &mut pos)?;
        items.push(req);
        if pos >= len {
            return None;
        }
        if raw[pos] == BYTE_COMMA {
            pos = skip_json_ws(raw, pos + 1);
            continue;
        }
        if raw[pos] == BYTE_RBRACKET {
            pos = skip_json_ws(raw, pos + 1);
            if pos == len {
                return Some(items);
            }
            return None;
        }
        return None;
    }
}
