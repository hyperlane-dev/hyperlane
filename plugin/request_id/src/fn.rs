use super::*;

/// Returns the calling thread's dedicated telemetry stripe index (`0..TELEMETRY_STRIPE_COUNT`).
///
/// # Returns
///
/// - `usize` - Cache-line-isolated stripe index.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn current_telemetry_stripe() -> usize {
    THREAD_STRIPE_INDEX.with(|idx: &usize| *idx)
}

/// Applies one SplitMix64 avalanche step to `x`.
///
/// # Arguments
///
/// - `u64` - Input state value.
///
/// # Returns
///
/// - `u64` - Mixed 64-bit output.
#[inline(always)]
pub(crate) fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(SPLITMIX_GAMMA);
    x = (x ^ (x >> 30)).wrapping_mul(SPLITMIX_MUL1);
    x = (x ^ (x >> 27)).wrapping_mul(SPLITMIX_MUL2);
    x ^ (x >> 31)
}

/// Returns current UNIX wall-clock milliseconds truncated to 48 bits.
///
/// # Returns
///
/// - `u64` - Milliseconds since `UNIX_EPOCH` masked to 48 bits.
#[inline(always)]
pub(crate) fn current_unix_millis() -> u64 {
    let millis: u128 = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    (millis as u64) & 0x0000_FFFF_FFFF_FFFF
}

/// Maps an HTTP [`Method`] to its single-bit exclusion mask.
///
/// # Arguments
///
/// - `&Method` - Incoming HTTP method.
///
/// # Returns
///
/// - `u16` - Bitmask flag representing the HTTP method.
#[inline(always)]
pub(crate) fn method_to_bit(method: &Method) -> u16 {
    if method.is_get() {
        METHOD_BIT_GET
    } else if method.is_head() {
        METHOD_BIT_HEAD
    } else if method.is_post() {
        METHOD_BIT_POST
    } else if method.is_put() {
        METHOD_BIT_PUT
    } else if method.is_patch() {
        METHOD_BIT_PATCH
    } else if method.is_delete() {
        METHOD_BIT_DELETE
    } else if method.is_options() {
        METHOD_BIT_OPTIONS
    } else {
        METHOD_BIT_OTHER
    }
}

/// Validates and normalizes an HTTP header field name to lowercase ASCII.
///
/// # Arguments
///
/// - `&str` - Raw configured header name.
///
/// # Returns
///
/// - `Result<String, RequestIdError>` - Normalized lowercase header name or validation error.
pub(crate) fn normalize_header_name(raw: &str) -> Result<String, RequestIdError> {
    if raw.is_empty()
        || !raw
            .as_bytes()
            .iter()
            .all(|b: &u8| VALID_HEADER_NAME_LUT[*b as usize])
    {
        return Err(RequestIdError::InvalidHeaderName(raw.to_owned()));
    }
    Ok(raw.to_ascii_lowercase())
}

/// Validates and normalizes a configured exclusion path or prefix.
///
/// # Arguments
///
/// - `&str` - Raw path or prefix string.
///
/// # Returns
///
/// - `Result<String, RequestIdError>` - Normalized path starting with `'/'`, or validation error.
pub(crate) fn normalize_path(raw: &str) -> Result<String, RequestIdError> {
    let trimmed: &str = raw.trim();
    if trimmed.is_empty()
        || !trimmed.starts_with(ROOT_PATH)
        || trimmed
            .as_bytes()
            .iter()
            .any(|b: &u8| *b < BYTE_SPACE || *b == BYTE_DEL)
    {
        return Err(RequestIdError::InvalidPath(raw.to_owned()));
    }
    if trimmed.len() > 1 && trimmed.ends_with(ROOT_PATH) {
        return Ok(trimmed.trim_end_matches(ROOT_PATH).to_owned());
    }
    Ok(trimmed.to_owned())
}

/// Builds the preformatted [`Context`] external attribute map key matching `ContextKey::External(key)`.
///
/// # Arguments
///
/// - `&str` - Validated external attribute key.
///
/// # Returns
///
/// - `String` - Preformatted map key (`External("<key>")`).
pub(crate) fn format_external_map_key(key: &str) -> String {
    let mut out: String =
        String::with_capacity(EXTERNAL_KEY_PREFIX.len() + key.len() + EXTERNAL_KEY_SUFFIX.len());
    out.push_str(EXTERNAL_KEY_PREFIX);
    out.push_str(key);
    out.push_str(EXTERNAL_KEY_SUFFIX);
    out
}

/// Reports whether `path` matches `prefix` on a clean `/` segment boundary.
///
/// # Arguments
///
/// - `&str` - Incoming request path.
/// - `&str` - Normalized path prefix.
///
/// # Returns
///
/// - `bool` - `true` when `path` equals or is nested beneath `prefix`.
#[inline(always)]
pub(crate) fn prefix_matches_segment(path: &str, prefix: &str) -> bool {
    if prefix == ROOT_PATH {
        return path.starts_with(ROOT_PATH);
    }
    let Some(rest) = path.strip_prefix(prefix) else {
        return false;
    };
    rest.is_empty() || rest.as_bytes()[0] == BYTE_SLASH
}

/// Validates that all bytes in `bytes` belong to strict safe ASCII `[A-Za-z0-9._-]` using 16-byte SIMD.
///
/// # Arguments
///
/// - `&[u8]` - Candidate incoming request ID bytes.
///
/// # Returns
///
/// - `bool` - `true` iff every byte is an ASCII alphanumeric, `.`, `_`, or `-`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn is_valid_request_id_bytes(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            let v_20: uint8x16_t = unsafe { vdupq_n_u8(0x20) };
            let v_a: uint8x16_t = unsafe { vdupq_n_u8(b'a') };
            let v_26: uint8x16_t = unsafe { vdupq_n_u8(26) };
            let v_0: uint8x16_t = unsafe { vdupq_n_u8(b'0') };
            let v_10: uint8x16_t = unsafe { vdupq_n_u8(10) };
            let v_dash: uint8x16_t = unsafe { vdupq_n_u8(BYTE_DASH) };
            let v_dot: uint8x16_t = unsafe { vdupq_n_u8(BYTE_DOT) };
            let v_under: uint8x16_t = unsafe { vdupq_n_u8(BYTE_UNDERSCORE) };
            let mut i: usize = 0;
            while i + 16 <= len {
                let chunk: uint8x16_t = unsafe { vld1q_u8(ptr.add(i)) };
                let folded: uint8x16_t = unsafe { vorrq_u8(chunk, v_20) };
                let is_alpha: uint8x16_t = unsafe { vcltq_u8(vsubq_u8(folded, v_a), v_26) };
                let is_digit: uint8x16_t = unsafe { vcltq_u8(vsubq_u8(chunk, v_0), v_10) };
                let is_p0: uint8x16_t =
                    unsafe { vorrq_u8(vceqq_u8(chunk, v_dash), vceqq_u8(chunk, v_dot)) };
                let is_punct: uint8x16_t = unsafe { vorrq_u8(is_p0, vceqq_u8(chunk, v_under)) };
                let valid: uint8x16_t = unsafe { vorrq_u8(vorrq_u8(is_alpha, is_digit), is_punct) };
                if unsafe { vminvq_u8(valid) } == 0 {
                    return false;
                }
                i += 16;
            }
            let tail: uint8x16_t = unsafe { vld1q_u8(ptr.add(len - 16)) };
            let folded: uint8x16_t = unsafe { vorrq_u8(tail, v_20) };
            let is_alpha: uint8x16_t = unsafe { vcltq_u8(vsubq_u8(folded, v_a), v_26) };
            let is_digit: uint8x16_t = unsafe { vcltq_u8(vsubq_u8(tail, v_0), v_10) };
            let is_p0: uint8x16_t =
                unsafe { vorrq_u8(vceqq_u8(tail, v_dash), vceqq_u8(tail, v_dot)) };
            let is_punct: uint8x16_t = unsafe { vorrq_u8(is_p0, vceqq_u8(tail, v_under)) };
            let valid: uint8x16_t = unsafe { vorrq_u8(vorrq_u8(is_alpha, is_digit), is_punct) };
            return unsafe { vminvq_u8(valid) } != 0;
        }
        bytes.iter().all(|&b: &u8| VALID_ID_BYTE_LUT[b as usize])
    }
    #[cfg(target_arch = "x86_64")]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            let v_20: __m128i = unsafe { _mm_set1_epi8(0x20) };
            let v_alpha_bias: __m128i = unsafe { _mm_set1_epi8(31) };
            let v_alpha_lim: __m128i = unsafe { _mm_set1_epi8(-102) };
            let v_digit_bias: __m128i = unsafe { _mm_set1_epi8(80) };
            let v_digit_lim: __m128i = unsafe { _mm_set1_epi8(-118) };
            let v_dash: __m128i = unsafe { _mm_set1_epi8(BYTE_DASH as i8) };
            let v_dot: __m128i = unsafe { _mm_set1_epi8(BYTE_DOT as i8) };
            let v_under: __m128i = unsafe { _mm_set1_epi8(BYTE_UNDERSCORE as i8) };
            let mut i: usize = 0;
            while i + 16 <= len {
                let chunk: __m128i = unsafe { _mm_loadu_si128(ptr.add(i).cast::<__m128i>()) };
                let folded: __m128i = unsafe { _mm_or_si128(chunk, v_20) };
                let is_alpha: __m128i =
                    unsafe { _mm_cmplt_epi8(_mm_add_epi8(folded, v_alpha_bias), v_alpha_lim) };
                let is_digit: __m128i =
                    unsafe { _mm_cmplt_epi8(_mm_add_epi8(chunk, v_digit_bias), v_digit_lim) };
                let is_p0: __m128i = unsafe {
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, v_dash), _mm_cmpeq_epi8(chunk, v_dot))
                };
                let is_punct: __m128i =
                    unsafe { _mm_or_si128(is_p0, _mm_cmpeq_epi8(chunk, v_under)) };
                let valid: __m128i =
                    unsafe { _mm_or_si128(_mm_or_si128(is_alpha, is_digit), is_punct) };
                if unsafe { _mm_movemask_epi8(valid) } != 0xFFFF {
                    return false;
                }
                i += 16;
            }
            let tail: __m128i = unsafe { _mm_loadu_si128(ptr.add(len - 16).cast::<__m128i>()) };
            let folded: __m128i = unsafe { _mm_or_si128(tail, v_20) };
            let is_alpha: __m128i =
                unsafe { _mm_cmplt_epi8(_mm_add_epi8(folded, v_alpha_bias), v_alpha_lim) };
            let is_digit: __m128i =
                unsafe { _mm_cmplt_epi8(_mm_add_epi8(tail, v_digit_bias), v_digit_lim) };
            let is_p0: __m128i =
                unsafe { _mm_or_si128(_mm_cmpeq_epi8(tail, v_dash), _mm_cmpeq_epi8(tail, v_dot)) };
            let is_punct: __m128i = unsafe { _mm_or_si128(is_p0, _mm_cmpeq_epi8(tail, v_under)) };
            let valid: __m128i =
                unsafe { _mm_or_si128(_mm_or_si128(is_alpha, is_digit), is_punct) };
            return unsafe { _mm_movemask_epi8(valid) } == 0xFFFF;
        }
        bytes.iter().all(|&b: &u8| VALID_ID_BYTE_LUT[b as usize])
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let mut i: usize = 0;
        while i + 8 <= len {
            let chunk: &[u8] = &bytes[i..i + 8];
            let mut ok: bool = true;
            for &b in chunk {
                ok &= VALID_ID_BYTE_LUT[b as usize];
            }
            if !ok {
                return false;
            }
            i += 8;
        }
        while i < len {
            if !VALID_ID_BYTE_LUT[bytes[i] as usize] {
                return false;
            }
            i += 1;
        }
        true
    }
}

/// Validates an incoming candidate request ID against length bounds and strict safe ASCII characters.
///
/// # Arguments
///
/// - `&str` - Candidate incoming request ID string.
/// - `usize` - Inclusive minimum allowed byte length.
/// - `usize` - Inclusive maximum allowed byte length.
///
/// # Returns
///
/// - `bool` - `true` when length is within bounds and every byte matches `[A-Za-z0-9._-]`.
#[inline(always)]
pub(crate) fn is_valid_request_id(candidate: &str, min_length: usize, max_length: usize) -> bool {
    let bytes: &[u8] = candidate.as_bytes();
    let len: usize = bytes.len();
    len >= min_length && len <= max_length && is_valid_request_id_bytes(bytes)
}

/// Writes two lowercase hexadecimal ASCII bytes for `byte` into `buf` at `offset`.
///
/// # Arguments
///
/// - `&mut [MaybeUninit<u8>; UUID_V7_STR_LEN]` - Uninitialized UUIDv7 stack buffer.
/// - `usize` - Destination byte offset.
/// - `u8` - Source byte value.
#[inline(always)]
pub(crate) fn write_hex_pair(
    buf: &mut [MaybeUninit<u8>; UUID_V7_STR_LEN],
    offset: usize,
    byte: u8,
) {
    let idx: usize = (byte as usize) * 2;
    buf[offset].write(HEX_PAIR_LUT[idx]);
    buf[offset + 1].write(HEX_PAIR_LUT[idx + 1]);
}

/// Formats a canonical 36-byte RFC 9562 UUIDv7 string on the stack from `ms`, `seq`, and `rand64`.
///
/// # Arguments
///
/// - `u64` - 48-bit UNIX millisecond timestamp.
/// - `u16` - 12-bit monotonic sub-millisecond counter (`0..=0x0FFF`).
/// - `u64` - 64-bit random bits (top 2 bits overwritten by RFC 9562 variant `10`).
///
/// # Returns
///
/// - `String` - Formatted 36-byte lowercase hyphenated UUIDv7 string.
#[inline]
pub(crate) fn format_uuid_v7(ms: u64, seq: u16, rand64: u64) -> String {
    let ms_bytes: [u8; 8] = ms.to_be_bytes();
    let ver_seq: [u8; 2] = (UUID_V7_VERSION_BITS | (seq & UUID_V7_SEQ_MASK)).to_be_bytes();
    let var_rand: [u8; 8] = (UUID_VARIANT_BITS | (rand64 & UUID_VARIANT_MASK)).to_be_bytes();
    let mut buf: [MaybeUninit<u8>; UUID_V7_STR_LEN] = [MaybeUninit::uninit(); UUID_V7_STR_LEN];
    write_hex_pair(&mut buf, 0, ms_bytes[2]);
    write_hex_pair(&mut buf, 2, ms_bytes[3]);
    write_hex_pair(&mut buf, 4, ms_bytes[4]);
    write_hex_pair(&mut buf, 6, ms_bytes[5]);
    buf[8].write(BYTE_DASH);
    write_hex_pair(&mut buf, 9, ms_bytes[6]);
    write_hex_pair(&mut buf, 11, ms_bytes[7]);
    buf[13].write(BYTE_DASH);
    write_hex_pair(&mut buf, 14, ver_seq[0]);
    write_hex_pair(&mut buf, 16, ver_seq[1]);
    buf[18].write(BYTE_DASH);
    write_hex_pair(&mut buf, 19, var_rand[0]);
    write_hex_pair(&mut buf, 21, var_rand[1]);
    buf[23].write(BYTE_DASH);
    write_hex_pair(&mut buf, 24, var_rand[2]);
    write_hex_pair(&mut buf, 26, var_rand[3]);
    write_hex_pair(&mut buf, 28, var_rand[4]);
    write_hex_pair(&mut buf, 30, var_rand[5]);
    write_hex_pair(&mut buf, 32, var_rand[6]);
    write_hex_pair(&mut buf, 34, var_rand[7]);
    let slice: &[u8] = unsafe { from_raw_parts(buf.as_ptr().cast::<u8>(), UUID_V7_STR_LEN) };
    unsafe { from_utf8_unchecked(slice) }.to_owned()
}

/// Formats a canonical 26-byte Crockford Base32 ULID string on the stack from `ms`, `rand_hi`, and `rand_lo`.
///
/// # Arguments
///
/// - `u64` - 48-bit UNIX millisecond timestamp.
/// - `u16` - High 16 bits of the 80-bit random payload.
/// - `u64` - Low 64 bits of the 80-bit random payload.
///
/// # Returns
///
/// - `String` - Formatted 26-byte uppercase Crockford Base32 ULID string.
#[inline]
pub(crate) fn format_ulid(ms: u64, rand_hi: u16, rand_lo: u64) -> String {
    let mut buf: [MaybeUninit<u8>; ULID_STR_LEN] = [MaybeUninit::uninit(); ULID_STR_LEN];
    buf[0].write(CROCKFORD_B32_LUT[((ms >> 45) & 0x1F) as usize]);
    buf[1].write(CROCKFORD_B32_LUT[((ms >> 40) & 0x1F) as usize]);
    buf[2].write(CROCKFORD_B32_LUT[((ms >> 35) & 0x1F) as usize]);
    buf[3].write(CROCKFORD_B32_LUT[((ms >> 30) & 0x1F) as usize]);
    buf[4].write(CROCKFORD_B32_LUT[((ms >> 25) & 0x1F) as usize]);
    buf[5].write(CROCKFORD_B32_LUT[((ms >> 20) & 0x1F) as usize]);
    buf[6].write(CROCKFORD_B32_LUT[((ms >> 15) & 0x1F) as usize]);
    buf[7].write(CROCKFORD_B32_LUT[((ms >> 10) & 0x1F) as usize]);
    buf[8].write(CROCKFORD_B32_LUT[((ms >> 5) & 0x1F) as usize]);
    buf[9].write(CROCKFORD_B32_LUT[(ms & 0x1F) as usize]);
    let rand80: u128 = (u128::from(rand_hi) << 64) | u128::from(rand_lo);
    for idx in 0..16usize {
        let shift: u32 = 75 - (idx as u32) * 5;
        buf[10 + idx].write(CROCKFORD_B32_LUT[((rand80 >> shift) & 0x1F) as usize]);
    }
    let slice: &[u8] = unsafe { from_raw_parts(buf.as_ptr().cast::<u8>(), ULID_STR_LEN) };
    unsafe { from_utf8_unchecked(slice) }.to_owned()
}

/// Generates a monotonic RFC 9562 UUIDv7 using caller-provided `now_ms` and `state`.
///
/// # Arguments
///
/// - `u64` - Current 48-bit UNIX millisecond timestamp.
/// - `&mut RequestIdRngState` - Per-thread PRNG and monotonicity state.
///
/// # Returns
///
/// - `String` - Monotonic 36-byte RFC 9562 UUIDv7 string.
#[inline]
pub(crate) fn next_uuid_v7_from_state(now_ms: u64, state: &mut RequestIdRngState) -> String {
    let rand64: u64 = state.next_u64();
    if now_ms > state.uuid_last_ms {
        state.uuid_last_ms = now_ms;
        state.uuid_seq = (state.next_u64() as u16) & (UUID_V7_SEQ_MASK >> 1);
    } else if state.uuid_seq < UUID_V7_SEQ_MASK {
        state.uuid_seq += 1;
    } else {
        state.uuid_last_ms = state.uuid_last_ms.wrapping_add(1) & 0x0000_FFFF_FFFF_FFFF;
        state.uuid_seq = 0;
    }
    format_uuid_v7(state.uuid_last_ms, state.uuid_seq, rand64)
}

/// Generates a monotonic Crockford Base32 ULID using caller-provided `now_ms` and `state`.
///
/// # Arguments
///
/// - `u64` - Current 48-bit UNIX millisecond timestamp.
/// - `&mut RequestIdRngState` - Per-thread PRNG and monotonicity state.
///
/// # Returns
///
/// - `String` - Monotonic 26-byte ULID string.
#[inline]
pub(crate) fn next_ulid_from_state(now_ms: u64, state: &mut RequestIdRngState) -> String {
    if now_ms > state.ulid_last_ms {
        state.ulid_last_ms = now_ms;
        state.ulid_rand_lo = state.next_u64();
        state.ulid_rand_hi = (state.next_u64() as u16) & ULID_RAND_HI_MASK;
    } else {
        let (next_lo, carry): (u64, bool) = state.ulid_rand_lo.overflowing_add(1);
        state.ulid_rand_lo = next_lo;
        if carry {
            if state.ulid_rand_hi < ULID_RAND_HI_MASK {
                state.ulid_rand_hi += 1;
            } else {
                state.ulid_last_ms = state.ulid_last_ms.wrapping_add(1) & 0x0000_FFFF_FFFF_FFFF;
                state.ulid_rand_hi = 0;
            }
        }
    }
    format_ulid(state.ulid_last_ms, state.ulid_rand_hi, state.ulid_rand_lo)
}

/// Fills `dst` with random Base62 characters (`[0-9A-Za-z]`) drawn from `state`.
///
/// # Arguments
///
/// - `&mut [MaybeUninit<u8>]` - Destination uninitialized byte slice.
/// - `&mut RequestIdRngState` - Per-thread PRNG state.
#[inline]
pub(crate) fn fill_random_base62(dst: &mut [MaybeUninit<u8>], state: &mut RequestIdRngState) {
    let mut pos: usize = 0;
    let total: usize = dst.len();
    while pos < total {
        let mut word: u64 = state.next_u64();
        let batch: usize = (total - pos).min(10);
        for _ in 0..batch {
            let idx: usize = (word % 62) as usize;
            word /= 62;
            dst[pos].write(BASE62_LUT[idx]);
            pos += 1;
        }
    }
}

/// Fills `dst` with random lowercase hexadecimal characters (`[0-9a-f]`) drawn from `state`.
///
/// # Arguments
///
/// - `&mut [MaybeUninit<u8>]` - Destination uninitialized byte slice.
/// - `&mut RequestIdRngState` - Per-thread PRNG state.
#[inline]
pub(crate) fn fill_random_hex(dst: &mut [MaybeUninit<u8>], state: &mut RequestIdRngState) {
    let mut pos: usize = 0;
    let total: usize = dst.len();
    while pos < total {
        let mut word: u64 = state.next_u64();
        let batch: usize = (total - pos).min(16);
        for _ in 0..batch {
            dst[pos].write(HEX_LOWER_LUT[(word & 0x0F) as usize]);
            word >>= 4;
            pos += 1;
        }
    }
}

/// Generates a prefixed Base62 or Hex ID using a stack `[MaybeUninit<u8>; STACK_ID_BUF_LEN]` fast path.
///
/// # Arguments
///
/// - `&str` - Validated static prefix.
/// - `usize` - Number of random trailing characters to append.
/// - `bool` - `true` for Base62 encoding, `false` for lowercase Hex encoding.
/// - `&mut RequestIdRngState` - Per-thread PRNG state.
///
/// # Returns
///
/// - `String` - Generated prefixed request ID string.
#[inline]
pub(crate) fn generate_prefixed_id(
    prefix: &str,
    random_len: usize,
    use_base62: bool,
    state: &mut RequestIdRngState,
) -> String {
    let pfx: &[u8] = prefix.as_bytes();
    let total: usize = pfx.len() + random_len;
    if total <= STACK_ID_BUF_LEN {
        let mut buf: [MaybeUninit<u8>; STACK_ID_BUF_LEN] =
            [MaybeUninit::uninit(); STACK_ID_BUF_LEN];
        for (dst, &src) in buf[..pfx.len()].iter_mut().zip(pfx.iter()) {
            dst.write(src);
        }
        if use_base62 {
            fill_random_base62(&mut buf[pfx.len()..total], state);
        } else {
            fill_random_hex(&mut buf[pfx.len()..total], state);
        }
        let slice: &[u8] = unsafe { from_raw_parts(buf.as_ptr().cast::<u8>(), total) };
        return unsafe { from_utf8_unchecked(slice) }.to_owned();
    }
    let mut out: Vec<u8> = Vec::with_capacity(total);
    out.extend_from_slice(pfx);
    let spare: &mut [MaybeUninit<u8>] = &mut out.spare_capacity_mut()[..random_len];
    if use_base62 {
        fill_random_base62(spare, state);
    } else {
        fill_random_hex(spare, state);
    }
    unsafe {
        out.set_len(total);
        String::from_utf8_unchecked(out)
    }
}

/// Generates one request ID according to `strategy` using the calling thread's PRNG state.
///
/// # Arguments
///
/// - `&RequestIdStrategy` - Active generation strategy.
///
/// # Returns
///
/// - `String` - Newly minted request ID string.
#[inline]
pub(crate) fn generate_request_id(strategy: &RequestIdStrategy) -> String {
    match strategy {
        RequestIdStrategy::UuidV7 => {
            let now_ms: u64 = current_unix_millis();
            THREAD_RNG_STATE.with(|cell: &RefCell<RequestIdRngState>| {
                let mut state: RefMut<'_, RequestIdRngState> = cell.borrow_mut();
                next_uuid_v7_from_state(now_ms, &mut state)
            })
        }
        RequestIdStrategy::Ulid => {
            let now_ms: u64 = current_unix_millis();
            THREAD_RNG_STATE.with(|cell: &RefCell<RequestIdRngState>| {
                let mut state: RefMut<'_, RequestIdRngState> = cell.borrow_mut();
                next_ulid_from_state(now_ms, &mut state)
            })
        }
        RequestIdStrategy::PrefixedBase62 { prefix, random_len } => {
            THREAD_RNG_STATE.with(|cell: &RefCell<RequestIdRngState>| {
                let mut state: RefMut<'_, RequestIdRngState> = cell.borrow_mut();
                generate_prefixed_id(prefix, *random_len, true, &mut state)
            })
        }
        RequestIdStrategy::PrefixedHex { prefix, random_len } => {
            THREAD_RNG_STATE.with(|cell: &RefCell<RequestIdRngState>| {
                let mut state: RefMut<'_, RequestIdRngState> = cell.borrow_mut();
                generate_prefixed_id(prefix, *random_len, false, &mut state)
            })
        }
        RequestIdStrategy::Custom(generator) => generator(),
    }
}

/// Returns the shared static [`ArcAnySendSync`] marker for `decision` with zero per-request allocation.
///
/// # Arguments
///
/// - `RequestIdDecision` - Decision variant to retrieve.
///
/// # Returns
///
/// - `ArcAnySendSync` - Cloned handle to the static decision marker.
#[inline(always)]
pub(crate) fn static_decision_marker(decision: RequestIdDecision) -> ArcAnySendSync {
    let slot: &'static OnceLock<ArcAnySendSync> = match decision {
        RequestIdDecision::Generated => &DECISION_GENERATED,
        RequestIdDecision::Propagated => &DECISION_PROPAGATED,
        RequestIdDecision::InvalidReplaced => &DECISION_INVALID_REPLACED,
        RequestIdDecision::InvalidRejected => &DECISION_INVALID_REJECTED,
        RequestIdDecision::Skipped => &DECISION_SKIPPED,
    };
    Arc::clone(slot.get_or_init(|| Arc::new(decision)))
}

/// Borrows a [`Context`] attribute by preformatted map key avoiding SipHash on small maps.
///
/// # Arguments
///
/// - `&'a HashMap<String, ArcAnySendSync>` - Context attribute map.
/// - `&str` - Preformatted external attribute map key.
///
/// # Returns
///
/// - `Option<&'a ArcAnySendSync>` - Matching attribute value, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_attr_ref<'a>(
    attrs: &'a HashMap<String, ArcAnySendSync>,
    map_key: &str,
) -> Option<&'a ArcAnySendSync> {
    if attrs.is_empty() {
        return None;
    }
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, v) in attrs.iter() {
            if k == map_key {
                return Some(v);
            }
        }
        return None;
    }
    attrs.get(map_key)
}

/// Inserts or updates a [`Context`] attribute slot in place, reusing the existing key on keep-alive connections.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `&str` - Preformatted external attribute map key.
/// - `ArcAnySendSync` - Attribute value to store.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_attr_reuse(ctx: &mut Context, map_key: &str, value: ArcAnySendSync) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, v) in attrs.iter_mut() {
            if k == map_key {
                *v = value;
                return;
            }
        }
    } else if let Some(slot) = attrs.get_mut(map_key) {
        *slot = value;
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(map_key.to_owned(), value);
}

/// Writes or updates a single-value request header in place, reusing existing key and `VecDeque` capacity.
///
/// # Arguments
///
/// - `&mut RequestHeaders` - Incoming request header map.
/// - `&str` - Lowercased header key name.
/// - `&str` - Header value to store.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_req_header_reuse(headers: &mut RequestHeaders, lower_key: &str, value: &str) {
    let existing: Option<&mut VecDeque<String>> = if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        headers
            .iter_mut()
            .find(|(k, _): &(&String, &mut VecDeque<String>)| k.as_str() == lower_key)
            .map(|(_, v): (&String, &mut VecDeque<String>)| v)
    } else {
        headers.get_mut(lower_key)
    };
    if let Some(vals) = existing {
        vals.clear();
        vals.push_back(value.to_owned());
        return;
    }
    let mut vals: VecDeque<String> = VecDeque::with_capacity(1);
    vals.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = headers.insert(lower_key.to_owned(), vals);
}

/// Records `decision` into `ctx` attributes using a static marker with keep-alive slot reuse.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `RequestIdDecision` - Outcome recorded for this request.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn store_decision(ctx: &mut Context, decision: RequestIdDecision) {
    set_attr_reuse(ctx, DECISION_ATTR_MAP_KEY, static_decision_marker(decision));
}

/// Stashes a pending `400 Bad Request` rejection marker in `ctx` across `try_handle_sync -> handle`.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn stash_pending_reject(ctx: &mut Context) {
    let marker: ArcAnySendSync = Arc::clone(PENDING_REJECT_MARKER.get_or_init(|| Arc::new(true)));
    set_attr_reuse(ctx, PENDING_REJECT_MAP_KEY, marker);
}

/// Consumes any staged `400 Bad Request` rejection marker from `ctx`.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
///
/// # Returns
///
/// - `bool` - `true` when `try_handle_sync` staged a `400 Bad Request` rejection.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn take_pending_reject(ctx: &mut Context) -> bool {
    if ctx.get_attributes().is_empty() {
        return false;
    }
    ctx.get_mut_attributes()
        .remove(PENDING_REJECT_MAP_KEY)
        .is_some()
}

/// Borrows the last value of lowercased header `key` from `headers` without heap allocation or small-map SipHash.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Incoming request header map.
/// - `&str` - Lowercased header name.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed last header value, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn request_header_back<'a>(headers: &'a RequestHeaders, key: &str) -> Option<&'a str> {
    if headers.is_empty() {
        return None;
    }
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, vals) in headers.iter() {
            if k == key {
                return vals.back().map(String::as_str);
            }
        }
        return None;
    }
    headers
        .get(key)
        .and_then(|values: &VecDeque<String>| values.back())
        .map(String::as_str)
}

/// Prebuilds frozen HTTP/1.1 `400 Bad Request` full and header-only (`HEAD`) wire buffers.
///
/// # Arguments
///
/// - `&[u8]` - Plain-text rejection body bytes.
///
/// # Returns
///
/// - `(Box<[u8]>, Box<[u8]>)` - Frozen `(full_wire, head_wire)` HTTP/1.1 responses.
pub(crate) fn build_400_wires(body: &[u8]) -> (Box<[u8]>, Box<[u8]>) {
    let mut resp: Response = Response::default();
    resp.set_status_code(HttpStatus::BadRequest.code())
        .set_header(CONTENT_TYPE, REJECTED_CONTENT_TYPE)
        .set_body(body);
    let full: Vec<u8> = resp.build();
    let head: Vec<u8> = full[..full.len() - body.len()].to_vec();
    (full.into_boxed_slice(), head.into_boxed_slice())
}
