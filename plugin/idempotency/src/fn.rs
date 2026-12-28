use super::*;

/// Returns the current Unix epoch timestamp in milliseconds via a monotonic clock anchor.
///
/// # Returns
///
/// - `u64` - Milliseconds since Unix epoch.
#[inline(always)]
pub(crate) fn idempotency_now_ms() -> u64 {
    let anchor: &IdempotencyClockAnchor = IDEMPOTENCY_CLOCK_ANCHOR.get_or_init(|| {
        let unix_ms: u64 = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|dur: Duration| {
                dur.as_secs()
                    .wrapping_mul(IDEMP_MILLIS_PER_SEC)
                    .wrapping_add(u64::from(dur.subsec_millis()))
            })
            .unwrap_or(0);
        IdempotencyClockAnchor {
            instant: Instant::now(),
            unix_ms,
        }
    });
    let elapsed: Duration = anchor.instant.elapsed();
    anchor
        .unix_ms
        .wrapping_add(elapsed.as_secs().wrapping_mul(IDEMP_MILLIS_PER_SEC))
        .wrapping_add(u64::from(elapsed.subsec_millis()))
}

/// Computes the 64-way shard index for `key` using fast inline 8-byte word mixing.
///
/// # Arguments
///
/// - `&str` - Scoped idempotency key.
///
/// # Returns
///
/// - `usize` - Shard index in `0..IDEMPOTENCY_SHARD_COUNT`.
#[inline(always)]
pub(crate) fn idempotency_shard_index(key: &str) -> usize {
    let bytes: &[u8] = key.as_bytes();
    let (chunks, rem): (&[[u8; 8]], &[u8]) = bytes.as_chunks::<8>();
    let mut hash: u64 = FP_SECRET0 ^ (bytes.len() as u64);
    for chunk in chunks {
        hash = (hash ^ u64::from_ne_bytes(*chunk)).wrapping_mul(IDEMP_SHARD_MUL1);
    }
    if !rem.is_empty() {
        let mut tail: u64 = 0;
        for &b in rem {
            tail = (tail << 8) | u64::from(b);
        }
        hash = (hash ^ tail).wrapping_mul(IDEMP_SHARD_MUL2);
    }
    ((hash ^ (hash >> 32)) as usize) & (IDEMPOTENCY_SHARD_COUNT - 1)
}

/// Applies one 128-bit multiply-fold avalanche step (`mum`) with zero heap allocation.
///
/// # Arguments
///
/// - `u64` - Left 64-bit word.
/// - `u64` - Right 64-bit word.
///
/// # Returns
///
/// - `u64` - High-entropy mixed 64-bit word.
#[inline(always)]
pub(crate) fn fp_mix(a: u64, b: u64) -> u64 {
    let prod: u128 = u128::from(a).wrapping_mul(u128::from(b));
    (prod as u64) ^ ((prod >> 64) as u64)
}

/// Folds a byte slice into a running 64-bit fingerprint state at 16 bytes per iteration without allocating.
///
/// # Arguments
///
/// - `u64` - Running 64-bit hash state.
/// - `&[u8]` - Input byte slice.
///
/// # Returns
///
/// - `u64` - Updated 64-bit hash state.
#[inline]
pub(crate) fn fp_hash_bytes(mut seed: u64, data: &[u8]) -> u64 {
    let len: usize = data.len();
    seed = fp_mix(seed ^ FP_SECRET0, (len as u64) ^ FP_SECRET1);
    let (blocks, rem): (&[[u8; 16]], &[u8]) = data.as_chunks::<16>();
    for chunk in blocks {
        let lo: u64 = u64::from_le_bytes([
            chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
        ]);
        let hi: u64 = u64::from_le_bytes([
            chunk[8], chunk[9], chunk[10], chunk[11], chunk[12], chunk[13], chunk[14], chunk[15],
        ]);
        seed = fp_mix(lo ^ FP_SECRET1, hi ^ seed);
    }
    let rem_len: usize = rem.len();
    if rem_len >= 8 {
        let lo: u64 = u64::from_le_bytes([
            rem[0], rem[1], rem[2], rem[3], rem[4], rem[5], rem[6], rem[7],
        ]);
        let tail: &[u8] = &rem[rem_len - 8..];
        let hi: u64 = u64::from_le_bytes([
            tail[0], tail[1], tail[2], tail[3], tail[4], tail[5], tail[6], tail[7],
        ]);
        seed = fp_mix(lo ^ FP_SECRET2, hi ^ seed);
    } else if rem_len >= 4 {
        let lo: u64 = u64::from(u32::from_le_bytes([rem[0], rem[1], rem[2], rem[3]]));
        let tail: &[u8] = &rem[rem_len - 4..];
        let hi: u64 = u64::from(u32::from_le_bytes([tail[0], tail[1], tail[2], tail[3]]));
        seed = fp_mix(lo ^ FP_SECRET2, hi ^ seed);
    } else if rem_len > 0 {
        let packed: u64 = (u64::from(rem[0]) << 16)
            | (u64::from(rem[rem_len >> 1]) << 8)
            | u64::from(rem[rem_len - 1]);
        seed = fp_mix(packed ^ FP_SECRET2, seed ^ FP_SECRET3);
    }
    fp_mix(seed ^ FP_SECRET3, (len as u64) ^ FP_SECRET0)
}

/// Maps an HTTP [`Method`] to a borrowed string slice without allocating.
///
/// # Arguments
///
/// - `&Method` - Incoming HTTP method.
///
/// # Returns
///
/// - `&str` - Canonical uppercase method slice.
#[inline(always)]
pub(crate) fn method_as_str(method: &Method) -> &str {
    match method {
        Method::Get => GET,
        Method::Post => POST,
        Method::Put => PUT,
        Method::Delete => DELETE,
        Method::Patch => PATCH,
        Method::Head => HEAD,
        Method::Options => OPTIONS,
        Method::Connect => CONNECT,
        Method::Trace => TRACE,
        Method::Unknown(raw) => raw.as_str(),
    }
}

/// Maps standard [`Method`] variants to a unique bit position for `O(1)` bitmask dispatch.
///
/// # Arguments
///
/// - `&Method` - Incoming HTTP method.
///
/// # Returns
///
/// - `u16` - Bit mask (`0` for `Method::Unknown`).
#[inline(always)]
pub(crate) fn method_bit(method: &Method) -> u16 {
    match method {
        Method::Get => 1 << 0,
        Method::Post => 1 << 1,
        Method::Put => 1 << 2,
        Method::Delete => 1 << 3,
        Method::Patch => 1 << 4,
        Method::Head => 1 << 5,
        Method::Options => 1 << 6,
        Method::Connect => 1 << 7,
        Method::Trace => 1 << 8,
        Method::Unknown(_) => 0,
    }
}

/// Builds a scoped storage key combining HTTP method, request path, and client `Idempotency-Key`.
///
/// # Arguments
///
/// - `&Method` - HTTP request method.
/// - `&str` - Request path.
/// - `&str` - Trimmed client `Idempotency-Key`.
///
/// # Returns
///
/// - `String` - Scoped storage key isolating identical client keys across distinct endpoints.
#[inline]
pub(crate) fn build_storage_key(method: &Method, path: &str, client_key: &str) -> String {
    let method_str: &str = method_as_str(method);
    let mut out: String =
        String::with_capacity(method_str.len() + path.len() + client_key.len() + 2);
    out.push_str(method_str);
    out.push('|');
    out.push_str(path);
    out.push('|');
    out.push_str(client_key);
    out
}

/// Formats a scoped storage key into a caller-supplied uninitialized stack buffer without heap allocation.
///
/// # Arguments
///
/// - `&Method` - HTTP request method.
/// - `&str` - Request path.
/// - `&str` - Trimmed client `Idempotency-Key`.
/// - `&'a mut [MaybeUninit<u8>; STACK_STORAGE_KEY_CAP]` - Uninitialized stack byte buffer.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed storage key when it fits inside the stack buffer.
#[inline]
pub(crate) fn build_storage_key_stack<'a>(
    method: &Method,
    path: &str,
    client_key: &str,
    buf: &'a mut [MaybeUninit<u8>; STACK_STORAGE_KEY_CAP],
) -> Option<&'a str> {
    let m: &[u8] = method_as_str(method).as_bytes();
    let p: &[u8] = path.as_bytes();
    let k: &[u8] = client_key.as_bytes();
    let total: usize = m.len() + 1 + p.len() + 1 + k.len();
    if total > STACK_STORAGE_KEY_CAP {
        return None;
    }
    let dst: *mut u8 = buf.as_mut_ptr().cast::<u8>();
    unsafe {
        let mut off: usize = 0;
        ptr::copy_nonoverlapping(m.as_ptr(), dst.add(off), m.len());
        off += m.len();
        dst.add(off).write(ASCII_PIPE);
        off += 1;
        ptr::copy_nonoverlapping(p.as_ptr(), dst.add(off), p.len());
        off += p.len();
        dst.add(off).write(ASCII_PIPE);
        off += 1;
        ptr::copy_nonoverlapping(k.as_ptr(), dst.add(off), k.len());
        Some(from_utf8_unchecked(from_raw_parts(dst.cast_const(), total)))
    }
}

/// Formats a `usize` decimal integer into an uninitialized 20-byte stack buffer with zero heap allocations.
///
/// # Arguments
///
/// - `usize` - Non-negative integer to format.
/// - `&mut [MaybeUninit<u8>; DEC_STACK_BUF_LEN]` - Uninitialized stack byte buffer.
///
/// # Returns
///
/// - `&[u8]` - Borrowed initialized ASCII decimal slice inside `buf`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn format_usize_stack(
    mut value: usize,
    buf: &mut [MaybeUninit<u8>; DEC_STACK_BUF_LEN],
) -> &[u8] {
    let mut pos: usize = DEC_STACK_BUF_LEN;
    while value >= 100 {
        let q: usize = if value <= FAST_DIV100_MAX {
            ((value as u64).wrapping_mul(RECIP_DIV100_MUL) >> RECIP_DIV100_SHIFT) as usize
        } else {
            value / 100
        };
        let pair: usize = (value - q * 100) * 2;
        value = q;
        pos -= 2;
        buf[pos].write(IDEMP_DIGITS_200[pair]);
        buf[pos + 1].write(IDEMP_DIGITS_200[pair + 1]);
    }
    if value < 10 {
        pos -= 1;
        buf[pos].write(ASCII_ZERO + (value as u8));
    } else {
        let pair: usize = value * 2;
        pos -= 2;
        buf[pos].write(IDEMP_DIGITS_200[pair]);
        buf[pos + 1].write(IDEMP_DIGITS_200[pair + 1]);
    }
    unsafe { from_raw_parts(buf.as_ptr().add(pos).cast::<u8>(), DEC_STACK_BUF_LEN - pos) }
}

/// Checks whether `bytes` contains only printable bytes (`>= 0x20`, `!= 0x7F`) or optional `'\t'` using overlapping-tail 16-byte SIMD.
///
/// # Arguments
///
/// - `&[u8]` - Input header value or key byte slice.
/// - `bool` - Whether horizontal tab (`'\t'`) is permitted.
///
/// # Returns
///
/// - `bool` - `true` when all bytes are wire-safe.
#[inline]
pub(crate) fn is_wire_safe_value_bytes(bytes: &[u8], allow_tab: bool) -> bool {
    let len: usize = bytes.len();
    let mut i: usize = 0;
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        let v_sp: uint8x16_t = unsafe { vdupq_n_u8(0x20) };
        let v_del: uint8x16_t = unsafe { vdupq_n_u8(0x7F) };
        let mut hit_bad: bool = false;
        while i + 16 <= len {
            let chunk: uint8x16_t = unsafe { vld1q_u8(ptr.add(i)) };
            let bad: uint8x16_t =
                unsafe { vorrq_u8(vcltq_u8(chunk, v_sp), vceqq_u8(chunk, v_del)) };
            if unsafe { vmaxvq_u8(bad) } != 0 {
                if !allow_tab {
                    return false;
                }
                hit_bad = true;
                break;
            }
            i += 16;
        }
        if !hit_bad {
            if i < len {
                let tail: uint8x16_t = unsafe { vld1q_u8(ptr.add(len - 16)) };
                let bad: uint8x16_t =
                    unsafe { vorrq_u8(vcltq_u8(tail, v_sp), vceqq_u8(tail, v_del)) };
                if unsafe { vmaxvq_u8(bad) } != 0 {
                    if !allow_tab {
                        return false;
                    }
                } else {
                    return true;
                }
            } else {
                return true;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        let v_bias: __m128i = unsafe { _mm_set1_epi8(i8::MIN) };
        let v_sp_biased: __m128i = unsafe { _mm_set1_epi8(i8::MIN.wrapping_add(0x20)) };
        let v_del: __m128i = unsafe { _mm_set1_epi8(0x7F) };
        let mut hit_bad: bool = false;
        while i + 16 <= len {
            let chunk: __m128i = unsafe { _mm_loadu_si128(ptr.add(i).cast::<__m128i>()) };
            let bad: __m128i = unsafe {
                _mm_or_si128(
                    _mm_cmplt_epi8(_mm_add_epi8(chunk, v_bias), v_sp_biased),
                    _mm_cmpeq_epi8(chunk, v_del),
                )
            };
            if unsafe { _mm_movemask_epi8(bad) } != 0 {
                if !allow_tab {
                    return false;
                }
                hit_bad = true;
                break;
            }
            i += 16;
        }
        if !hit_bad {
            if i < len {
                let tail: __m128i = unsafe { _mm_loadu_si128(ptr.add(len - 16).cast::<__m128i>()) };
                let bad: __m128i = unsafe {
                    _mm_or_si128(
                        _mm_cmplt_epi8(_mm_add_epi8(tail, v_bias), v_sp_biased),
                        _mm_cmpeq_epi8(tail, v_del),
                    )
                };
                if unsafe { _mm_movemask_epi8(bad) } != 0 {
                    if !allow_tab {
                        return false;
                    }
                } else {
                    return true;
                }
            } else {
                return true;
            }
        }
    }
    if (8..16).contains(&len) {
        let w0: u64 = u64::from_ne_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        let w1: u64 = u64::from_ne_bytes([
            bytes[len - 8],
            bytes[len - 7],
            bytes[len - 6],
            bytes[len - 5],
            bytes[len - 4],
            bytes[len - 3],
            bytes[len - 2],
            bytes[len - 1],
        ]);
        let del0: u64 = w0 ^ SWAR_DEL_BROADCAST;
        let bad0: u64 = ((w0.wrapping_sub(SWAR_SPACE_BROADCAST) & !w0 & SWAR_HI_BITS)
            | (del0.wrapping_sub(SWAR_LO_ONES) & !del0 & SWAR_HI_BITS))
            | (w0 & SWAR_HI_BITS);
        let del1: u64 = w1 ^ SWAR_DEL_BROADCAST;
        let bad1: u64 = ((w1.wrapping_sub(SWAR_SPACE_BROADCAST) & !w1 & SWAR_HI_BITS)
            | (del1.wrapping_sub(SWAR_LO_ONES) & !del1 & SWAR_HI_BITS))
            | (w1 & SWAR_HI_BITS);
        if (bad0 | bad1) == 0 {
            return true;
        }
    }
    while i < len {
        let b: u8 = bytes[i];
        if (b < 0x20 && !(allow_tab && b == b'\t')) || b == 0x7F {
            return false;
        }
        i += 1;
    }
    true
}

/// Checks whether an HTTP header name/value pair contains no CR, LF, or NUL bytes.
///
/// # Arguments
///
/// - `&str` - Header name.
/// - `&str` - Header value.
///
/// # Returns
///
/// - `bool` - `true` when safe to emit directly onto the HTTP/1.1 wire.
#[inline(always)]
pub(crate) fn is_wire_safe_header(name: &str, val: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b: u8| b > 0x20 && b < 0x7F && b != ASCII_COLON)
        && is_wire_safe_value_bytes(val.as_bytes(), true)
}

/// Cold fallback serializing replayed responses through [`Response::build`] when special framing headers are present.
///
/// # Arguments
///
/// - `usize` - HTTP status code.
/// - `&[(String, String)]` - Preserved response headers.
/// - `&[u8]` - Response body bytes.
///
/// # Returns
///
/// - `Vec<u8>` - Complete HTTP/1.1 wire buffer including `Idempotent-Replayed: true`.
#[cold]
#[inline(never)]
pub(crate) fn build_replayed_wire_fallback(
    status_code: usize,
    headers: &[(String, String)],
    body: &[u8],
) -> Vec<u8> {
    let mut replay_resp: Response = Response::default();
    replay_resp.set_status_code(status_code);
    for (name, val) in headers {
        if !(name.len() == HEADER_IDEMPOTENT_REPLAYED.len()
            && name.eq_ignore_ascii_case(HEADER_IDEMPOTENT_REPLAYED))
        {
            replay_resp.set_header(name, val);
        }
    }
    replay_resp
        .set_header(HEADER_IDEMPOTENT_REPLAYED, HEADER_VALUE_REPLAYED_TRUE)
        .set_body(body);
    replay_resp.build()
}

/// Pre-serializes a cached idempotent HTTP/1.1 response directly into one buffer without intermediate `Response` allocation.
///
/// Falls back to [`Response::build`] when special framing (`Content-Encoding`, `Transfer-Encoding`, `text/event-stream`,
/// or non-wire-safe header bytes) is present.
///
/// # Arguments
///
/// - `usize` - HTTP status code.
/// - `&[(String, String)]` - Preserved response headers.
/// - `&[u8]` - Response body bytes.
///
/// # Returns
///
/// - `Vec<u8>` - Complete HTTP/1.1 wire buffer including `Idempotent-Replayed: true`.
pub(crate) fn build_replayed_wire(
    status_code: usize,
    headers: &[(String, String)],
    body: &[u8],
) -> Vec<u8> {
    let mut has_connection: bool = false;
    let mut has_content_type: bool = false;
    let mut extra_headers_bytes: usize = 0;
    let mut can_fast_path: bool = true;
    for (name, val) in headers {
        let nlen: usize = name.len();
        if nlen == HEADER_IDEMPOTENT_REPLAYED.len()
            && name.eq_ignore_ascii_case(HEADER_IDEMPOTENT_REPLAYED)
        {
            continue;
        }
        if !is_wire_safe_header(name, val) {
            can_fast_path = false;
            break;
        }
        match nlen {
            10 if name.eq_ignore_ascii_case(CONNECTION) => {
                has_connection = true;
            }
            12 if name.eq_ignore_ascii_case(CONTENT_TYPE) => {
                has_content_type = true;
                let media: &str = val.split(';').next().unwrap_or("").trim();
                if media.eq_ignore_ascii_case(TEXT_EVENT_STREAM) {
                    can_fast_path = false;
                    break;
                }
            }
            14 if name.eq_ignore_ascii_case(CONTENT_LENGTH) => {
                can_fast_path = false;
                break;
            }
            16 if name.eq_ignore_ascii_case(CONTENT_ENCODING) => {
                can_fast_path = false;
                break;
            }
            17 if name.eq_ignore_ascii_case(TRANSFER_ENCODING) => {
                can_fast_path = false;
                break;
            }
            _ => {}
        }
        extra_headers_bytes += nlen + 1 + val.len() + WIRE_CRLF.len();
    }
    if !can_fast_path {
        return build_replayed_wire_fallback(status_code, headers, body);
    }
    let phrase: &str = HttpStatus::phrase_ref(status_code);
    let mut code_buf: [MaybeUninit<u8>; DEC_STACK_BUF_LEN] =
        [MaybeUninit::uninit(); DEC_STACK_BUF_LEN];
    let code_bytes: &[u8] = format_usize_stack(status_code, &mut code_buf);
    let is_bodyless: bool = (100..=199).contains(&status_code)
        || status_code == HttpStatus::NoContent.code()
        || status_code == HttpStatus::ResetContent.code()
        || status_code == HttpStatus::NotModified.code();
    let mut cl_buf: [MaybeUninit<u8>; DEC_STACK_BUF_LEN] =
        [MaybeUninit::uninit(); DEC_STACK_BUF_LEN];
    let cl_bytes: &[u8] = if is_bodyless {
        &[]
    } else {
        format_usize_stack(body.len(), &mut cl_buf)
    };
    let wire_body: &[u8] = if is_bodyless { &[] } else { body };
    let framing_len: usize = if !is_bodyless {
        WIRE_CL_PREFIX.len() + cl_bytes.len() + WIRE_CRLF.len()
    } else if status_code == HttpStatus::ResetContent.code() {
        WIRE_CL_ZERO.len()
    } else {
        0
    };
    let total_len: usize = WIRE_HTTP11_PREFIX.len()
        + code_bytes.len()
        + 1
        + phrase.len()
        + WIRE_CRLF.len()
        + extra_headers_bytes
        + WIRE_REPLAYED_LINE.len()
        + if has_connection {
            0
        } else {
            WIRE_CONN_KEEP_ALIVE.len()
        }
        + if is_bodyless || has_content_type {
            0
        } else {
            WIRE_DEFAULT_CONTENT_TYPE.len()
        }
        + framing_len
        + WIRE_CRLF.len()
        + wire_body.len();
    let mut out: Vec<u8> = Vec::with_capacity(total_len);
    // SAFETY: `total_len` is the exact sum of all written bytes below.
    unsafe {
        let base: *mut u8 = out.as_mut_ptr();
        let mut pos: usize = 0;
        ptr::copy_nonoverlapping(
            WIRE_HTTP11_PREFIX.as_ptr(),
            base.add(pos),
            WIRE_HTTP11_PREFIX.len(),
        );
        pos += WIRE_HTTP11_PREFIX.len();
        ptr::copy_nonoverlapping(code_bytes.as_ptr(), base.add(pos), code_bytes.len());
        pos += code_bytes.len();
        *base.add(pos) = b' ';
        pos += 1;
        ptr::copy_nonoverlapping(phrase.as_ptr(), base.add(pos), phrase.len());
        pos += phrase.len();
        ptr::copy_nonoverlapping(WIRE_CRLF.as_ptr(), base.add(pos), WIRE_CRLF.len());
        pos += WIRE_CRLF.len();
        for (name, val) in headers {
            if !(name.len() == HEADER_IDEMPOTENT_REPLAYED.len()
                && name.eq_ignore_ascii_case(HEADER_IDEMPOTENT_REPLAYED))
            {
                ptr::copy_nonoverlapping(name.as_ptr(), base.add(pos), name.len());
                pos += name.len();
                *base.add(pos) = ASCII_COLON;
                pos += 1;
                ptr::copy_nonoverlapping(val.as_ptr(), base.add(pos), val.len());
                pos += val.len();
                ptr::copy_nonoverlapping(WIRE_CRLF.as_ptr(), base.add(pos), WIRE_CRLF.len());
                pos += WIRE_CRLF.len();
            }
        }
        ptr::copy_nonoverlapping(
            WIRE_REPLAYED_LINE.as_ptr(),
            base.add(pos),
            WIRE_REPLAYED_LINE.len(),
        );
        pos += WIRE_REPLAYED_LINE.len();
        if !has_connection {
            ptr::copy_nonoverlapping(
                WIRE_CONN_KEEP_ALIVE.as_ptr(),
                base.add(pos),
                WIRE_CONN_KEEP_ALIVE.len(),
            );
            pos += WIRE_CONN_KEEP_ALIVE.len();
        }
        if !is_bodyless && !has_content_type {
            ptr::copy_nonoverlapping(
                WIRE_DEFAULT_CONTENT_TYPE.as_ptr(),
                base.add(pos),
                WIRE_DEFAULT_CONTENT_TYPE.len(),
            );
            pos += WIRE_DEFAULT_CONTENT_TYPE.len();
        }
        if !is_bodyless {
            ptr::copy_nonoverlapping(WIRE_CL_PREFIX.as_ptr(), base.add(pos), WIRE_CL_PREFIX.len());
            pos += WIRE_CL_PREFIX.len();
            ptr::copy_nonoverlapping(cl_bytes.as_ptr(), base.add(pos), cl_bytes.len());
            pos += cl_bytes.len();
            ptr::copy_nonoverlapping(WIRE_CRLF.as_ptr(), base.add(pos), WIRE_CRLF.len());
            pos += WIRE_CRLF.len();
        } else if status_code == HttpStatus::ResetContent.code() {
            ptr::copy_nonoverlapping(WIRE_CL_ZERO.as_ptr(), base.add(pos), WIRE_CL_ZERO.len());
            pos += WIRE_CL_ZERO.len();
        }
        ptr::copy_nonoverlapping(WIRE_CRLF.as_ptr(), base.add(pos), WIRE_CRLF.len());
        pos += WIRE_CRLF.len();
        if !wire_body.is_empty() {
            ptr::copy_nonoverlapping(wire_body.as_ptr(), base.add(pos), wire_body.len());
            pos += wire_body.len();
        }
        out.set_len(pos);
    }
    out
}

/// Sets `byte` inside a 256-bit four-word lookup mask.
///
/// # Arguments
///
/// - `&mut [u64; 4]` - Target 256-bit mask.
/// - `u8` - Byte value to mark.
#[inline(always)]
pub(crate) fn mask256_set(mask: &mut [u64; 4], byte: u8) {
    mask[(byte >> 6) as usize] |= 1u64 << (byte & 63);
}

/// Tests whether `byte` is present in a 256-bit four-word lookup mask.
///
/// # Arguments
///
/// - `&[u64; 4]` - Prebuilt 256-bit mask.
/// - `u8` - Candidate byte value.
///
/// # Returns
///
/// - `bool` - `true` when the bit for `byte` is set.
#[inline(always)]
pub(crate) fn mask256_contains(mask: &[u64; 4], byte: u8) -> bool {
    (mask[(byte >> 6) as usize] & (1u64 << (byte & 63))) != 0
}

/// Looks up a request header value without hashing on small header maps (`cap <= 16`).
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Request header map.
/// - `&str` - Canonical lowercase header name.
///
/// # Returns
///
/// - `Option<&'a str>` - Last header value slice if present.
#[inline(always)]
pub(crate) fn find_header_back_ref<'a>(
    headers: &'a RequestHeaders,
    lower_name: &str,
) -> Option<&'a str> {
    if headers.is_empty() {
        return None;
    }
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        let target: &[u8] = lower_name.as_bytes();
        let target_len: usize = target.len();
        for (k, vals) in headers.iter() {
            let kb: &[u8] = k.as_bytes();
            if kb.len() == target_len && kb == target {
                return vals.back().map(String::as_str);
            }
        }
        return None;
    }
    headers
        .get(lower_name)
        .and_then(|vals: &VecDeque<String>| vals.back().map(String::as_str))
}

/// Finds a mutable attribute slot by `map_key`, avoiding SipHash on small attribute maps.
///
/// # Arguments
///
/// - `&'a mut HashMap<String, ArcAnySendSync>` - Context attribute map.
/// - `&str` - Preformatted attribute map key.
///
/// # Returns
///
/// - `Option<&'a mut ArcAnySendSync>` - Mutable attribute slot, if present.
#[inline(always)]
pub(crate) fn find_attr_slot_mut<'a>(
    attrs: &'a mut HashMap<String, ArcAnySendSync>,
    map_key: &str,
) -> Option<&'a mut ArcAnySendSync> {
    if attrs.is_empty() {
        return None;
    }
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, slot) in attrs.iter_mut() {
            if k.as_str() == map_key {
                return Some(slot);
            }
        }
        return None;
    }
    attrs.get_mut(map_key)
}

/// Checks whether `attrs` contains `map_key`, avoiding SipHash on small attribute maps.
///
/// # Arguments
///
/// - `&HashMap<String, ArcAnySendSync>` - Context attribute map.
/// - `&str` - Preformatted attribute map key.
///
/// # Returns
///
/// - `bool` - `true` when `map_key` is present.
#[inline(always)]
pub(crate) fn contains_attr_key(attrs: &HashMap<String, ArcAnySendSync>, map_key: &str) -> bool {
    if attrs.is_empty() {
        return false;
    }
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        for k in attrs.keys() {
            if k.as_str() == map_key {
                return true;
            }
        }
        return false;
    }
    attrs.contains_key(map_key)
}

/// Validates a client `Idempotency-Key` header value for non-emptiness, length cap, and absence of control bytes.
///
/// # Arguments
///
/// - `&str` - Trimmed header value.
/// - `usize` - Maximum allowed byte length.
///
/// # Returns
///
/// - `bool` - `true` when valid.
#[inline]
pub(crate) fn is_valid_idempotency_key(key: &str, max_len: usize) -> bool {
    !key.is_empty() && key.len() <= max_len && is_wire_safe_value_bytes(key.as_bytes(), false)
}

/// Normalizes a path prefix by stripping trailing slashes while preserving `"/"`.
///
/// # Arguments
///
/// - `&str` - Raw prefix string.
///
/// # Returns
///
/// - `String` - Normalized prefix.
pub(crate) fn normalize_prefix(prefix: &str) -> String {
    let trimmed: &str = prefix.trim();
    if trimmed == "/" {
        return "/".to_owned();
    }
    let stripped: &str = trimmed.trim_end_matches('/');
    if stripped.is_empty() {
        "/".to_owned()
    } else {
        stripped.to_owned()
    }
}

/// Reports whether `path` matches normalized `prefix` on a segment boundary.
///
/// Checks length, boundary `'/'`, and last byte before full prefix slice comparison.
///
/// # Arguments
///
/// - `&str` - Incoming request path.
/// - `&str` - Normalized prefix.
///
/// # Returns
///
/// - `bool` - `true` when matched.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    let pb: &[u8] = prefix.as_bytes();
    let plen: usize = pb.len();
    if plen == 1 {
        return true;
    }
    let path_bytes: &[u8] = path.as_bytes();
    if path_bytes.len() < plen {
        return false;
    }
    if path_bytes.len() > plen && path_bytes[plen] != ASCII_SLASH {
        return false;
    }
    if path_bytes[plen - 1] != pb[plen - 1] {
        return false;
    }
    &path_bytes[..plen] == pb
}

/// Estimates heap byte usage of one completed [`StoredIdempotentResponse`] plus its storage key.
///
/// # Arguments
///
/// - `&str` - Scoped storage key.
/// - `&StoredIdempotentResponse` - Cached response payload and wire buffer.
///
/// # Returns
///
/// - `usize` - Estimated memory footprint in bytes.
pub(crate) fn estimate_response_bytes(key: &str, resp: &StoredIdempotentResponse) -> usize {
    let header_bytes: usize = resp
        .get_headers()
        .iter()
        .map(|(k, v): &(String, String)| k.len() + v.len())
        .sum();
    key.len()
        + header_bytes
        + resp.get_body().len()
        + resp.get_replayed_wire().len()
        + ENTRY_OVERHEAD_BYTES
}

/// Prebuilds an error HTTP wire response buffer (`400`/`409`/`422`).
///
/// # Arguments
///
/// - `HttpStatus` - HTTP error status.
/// - `&[u8]` - Static plain-text body bytes.
/// - `Option<&str>` - Optional `Retry-After` header value.
///
/// # Returns
///
/// - `Vec<u8>` - Pre-serialized HTTP wire bytes.
pub(crate) fn build_static_error_wire(
    status: HttpStatus,
    body: &[u8],
    retry_after: Option<&str>,
) -> Vec<u8> {
    let mut resp: Response = Response::default();
    resp.set_status_code(status.code())
        .set_header(CONTENT_TYPE, ERROR_CONTENT_TYPE)
        .set_body(body);
    if let Some(retry) = retry_after {
        resp.set_header(RETRY_AFTER, retry);
    }
    resp.build()
}
