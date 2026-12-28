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

/// Returns current UNIX wall-clock milliseconds truncated to 48 bits using a monotonic clock anchor.
///
/// # Returns
///
/// - `u64` - Milliseconds since `UNIX_EPOCH` masked to 48 bits.
#[inline(always)]
pub(crate) fn current_unix_millis() -> u64 {
    let (base_instant, base_ms): &(Instant, u64) = CLOCK_ANCHOR.get_or_init(|| {
        let now_ms: u64 = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        (Instant::now(), now_ms)
    });
    let elapsed: Duration = base_instant.elapsed();
    base_ms
        .wrapping_add(elapsed.as_secs().wrapping_mul(1_000))
        .wrapping_add(u64::from(elapsed.subsec_millis()))
        & 0x0000_FFFF_FFFF_FFFF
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

/// Builds a 256-bit first-segment byte prefilter mask over byte 1 of excluded paths and prefixes.
///
/// # Arguments
///
/// - `&[String]` - Normalized excluded exact paths.
/// - `&[String]` - Normalized excluded path prefixes.
///
/// # Returns
///
/// - `([u64; 4], bool)` - `(first_byte_mask, has_root_slash)`.
pub(crate) fn build_excluded_first_mask(exact: &[String], prefixes: &[String]) -> ([u64; 4], bool) {
    let mut mask: [u64; 4] = [0u64; 4];
    let mut has_root: bool = false;
    for entry in exact.iter().chain(prefixes.iter()) {
        let bytes: &[u8] = entry.as_bytes();
        if bytes.len() <= 1 {
            has_root = true;
        } else {
            let b: u8 = bytes[1];
            mask[(b >> 6) as usize] |= 1u64 << (b & 63);
        }
    }
    (mask, has_root)
}

/// Tests whether `path` can possibly match any excluded path/prefix represented by `(mask, has_root)`.
///
/// # Arguments
///
/// - `&str` - Incoming request path.
/// - `&[u64; 4]` - 256-bit prefilter mask over byte 1.
/// - `bool` - Whether a root `"/"` exclusion exists.
///
/// # Returns
///
/// - `bool` - `true` when `path` passes the 1-cycle prefilter check.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn excluded_mask_may_match(path: &str, mask: &[u64; 4], has_root: bool) -> bool {
    if has_root {
        return true;
    }
    let bytes: &[u8] = path.as_bytes();
    if bytes.len() <= 1 {
        return false;
    }
    let b: u8 = bytes[1];
    ((mask[(b >> 6) as usize] >> (b & 63)) & 1) != 0
}

/// Branchlessly validates short byte slices (`< 16` bytes) against `[A-Za-z0-9._-]` in 4-byte unrolled chunks.
///
/// # Arguments
///
/// - `&[u8]` - Candidate short byte slice.
///
/// # Returns
///
/// - `bool` - `true` iff every byte is valid.
#[inline(always)]
fn is_valid_request_id_short(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    let mut i: usize = 0;
    while i + 4 <= len {
        let ok0: bool =
            VALID_ID_BYTE_LUT[bytes[i] as usize] & VALID_ID_BYTE_LUT[bytes[i + 1] as usize];
        let ok1: bool =
            VALID_ID_BYTE_LUT[bytes[i + 2] as usize] & VALID_ID_BYTE_LUT[bytes[i + 3] as usize];
        if !(ok0 & ok1) {
            return false;
        }
        i += 4;
    }
    while i < len {
        if !VALID_ID_BYTE_LUT[bytes[i] as usize] {
            return false;
        }
        i += 1;
    }
    true
}

/// Validates that all bytes in `bytes` belong to strict safe ASCII `[A-Za-z0-9._-]` using 6-instruction NEON/SSSE3 nibble LUTs or SSE2 SIMD.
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
            // SAFETY: NEON is mandatory on `aarch64` and every 16-byte load stays within `0..len`.
            unsafe {
                let hi_lut: uint8x16_t = vld1q_u8(ID_HI_LUT_SIMD.as_ptr());
                let lo_lut: uint8x16_t = vld1q_u8(ID_LO_LUT_SIMD.as_ptr());
                let mask_lo: uint8x16_t = vdupq_n_u8(0x0F);
                let mut i: usize = 0;
                while i + 16 < len {
                    let c: uint8x16_t = vld1q_u8(ptr.add(i));
                    let ok: uint8x16_t = vandq_u8(
                        vqtbl1q_u8(hi_lut, vshrq_n_u8::<4>(c)),
                        vqtbl1q_u8(lo_lut, vandq_u8(c, mask_lo)),
                    );
                    if vminvq_u8(ok) == 0 {
                        return false;
                    }
                    i += 16;
                }
                let tail: uint8x16_t = vld1q_u8(ptr.add(len - 16));
                let ok: uint8x16_t = vandq_u8(
                    vqtbl1q_u8(hi_lut, vshrq_n_u8::<4>(tail)),
                    vqtbl1q_u8(lo_lut, vandq_u8(tail, mask_lo)),
                );
                return vminvq_u8(ok) != 0;
            }
        }
        is_valid_request_id_short(bytes)
    }
    #[cfg(all(target_arch = "x86_64", target_feature = "ssse3"))]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: SSSE3 is enabled at compile time and every 16-byte load stays within `0..len`.
            unsafe {
                let hi_lut: __m128i = _mm_loadu_si128(ID_HI_LUT_SIMD.as_ptr().cast::<__m128i>());
                let lo_lut: __m128i = _mm_loadu_si128(ID_LO_LUT_SIMD.as_ptr().cast::<__m128i>());
                let mask_lo: __m128i = _mm_set1_epi8(0x0F);
                let v_zero: __m128i = _mm_setzero_si128();
                let mut i: usize = 0;
                while i + 16 < len {
                    let c: __m128i = _mm_loadu_si128(ptr.add(i).cast::<__m128i>());
                    let hi: __m128i = _mm_and_si128(_mm_srli_epi16(c, 4), mask_lo);
                    let lo: __m128i = _mm_and_si128(c, mask_lo);
                    let ok: __m128i =
                        _mm_and_si128(_mm_shuffle_epi8(hi_lut, hi), _mm_shuffle_epi8(lo_lut, lo));
                    if _mm_movemask_epi8(_mm_cmpeq_epi8(ok, v_zero)) != 0 {
                        return false;
                    }
                    i += 16;
                }
                let tail: __m128i = _mm_loadu_si128(ptr.add(len - 16).cast::<__m128i>());
                let hi: __m128i = _mm_and_si128(_mm_srli_epi16(tail, 4), mask_lo);
                let lo: __m128i = _mm_and_si128(tail, mask_lo);
                let ok: __m128i =
                    _mm_and_si128(_mm_shuffle_epi8(hi_lut, hi), _mm_shuffle_epi8(lo_lut, lo));
                return _mm_movemask_epi8(_mm_cmpeq_epi8(ok, v_zero)) == 0;
            }
        }
        is_valid_request_id_short(bytes)
    }
    #[cfg(all(target_arch = "x86_64", not(target_feature = "ssse3")))]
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
            while i + 16 < len {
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
        is_valid_request_id_short(bytes)
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        is_valid_request_id_short(bytes)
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

/// Encodes 16 raw bytes into 32 lowercase hexadecimal ASCII bytes using NEON/SSSE3/SSE2 SIMD.
///
/// # Arguments
///
/// - `&[u8; 16]` - 16 raw binary bytes.
///
/// # Returns
///
/// - `[u8; 32]` - 32 lowercase ASCII hexadecimal bytes.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
fn encode_hex_16_simd(raw: &[u8; 16]) -> [u8; 32] {
    let mut out: MaybeUninit<[u8; 32]> = MaybeUninit::uninit();
    #[cfg(target_arch = "aarch64")]
    // SAFETY: NEON is mandatory on `aarch64`; `raw` is 16 bytes and `out` is 32 bytes.
    unsafe {
        let lut: uint8x16_t = vld1q_u8(HEX_LOWER_LUT.as_ptr());
        let mask_lo: uint8x16_t = vdupq_n_u8(0x0F);
        let v: uint8x16_t = vld1q_u8(raw.as_ptr());
        let hi: uint8x16_t = vqtbl1q_u8(lut, vshrq_n_u8::<4>(v));
        let lo: uint8x16_t = vqtbl1q_u8(lut, vandq_u8(v, mask_lo));
        let dst: *mut u8 = out.as_mut_ptr().cast::<u8>();
        vst1q_u8(dst, vzip1q_u8(hi, lo));
        vst1q_u8(dst.add(16), vzip2q_u8(hi, lo));
        out.assume_init()
    }
    #[cfg(all(target_arch = "x86_64", target_feature = "ssse3"))]
    // SAFETY: SSSE3 is enabled at compile time; `raw` is 16 bytes and `out` is 32 bytes.
    unsafe {
        let lut: __m128i = _mm_loadu_si128(HEX_LOWER_LUT.as_ptr().cast::<__m128i>());
        let mask_lo: __m128i = _mm_set1_epi8(0x0F);
        let v: __m128i = _mm_loadu_si128(raw.as_ptr().cast::<__m128i>());
        let hi: __m128i = _mm_shuffle_epi8(lut, _mm_and_si128(_mm_srli_epi16(v, 4), mask_lo));
        let lo: __m128i = _mm_shuffle_epi8(lut, _mm_and_si128(v, mask_lo));
        let dst: *mut u8 = out.as_mut_ptr().cast::<u8>();
        _mm_storeu_si128(dst.cast::<__m128i>(), _mm_unpacklo_epi8(hi, lo));
        _mm_storeu_si128(dst.add(16).cast::<__m128i>(), _mm_unpackhi_epi8(hi, lo));
        out.assume_init()
    }
    #[cfg(all(target_arch = "x86_64", not(target_feature = "ssse3")))]
    // SAFETY: SSE2 is mandatory on `x86_64`; `raw` is 16 bytes and `out` is 32 bytes.
    unsafe {
        let mask_lo: __m128i = _mm_set1_epi8(0x0F);
        let v_zero: __m128i = _mm_set1_epi8(b'0' as i8);
        let v_nine: __m128i = _mm_set1_epi8(9);
        let v_alpha: __m128i = _mm_set1_epi8((b'a' - b'0' - 10) as i8);
        let v: __m128i = _mm_loadu_si128(raw.as_ptr().cast::<__m128i>());
        let hi_n: __m128i = _mm_and_si128(_mm_srli_epi16(v, 4), mask_lo);
        let lo_n: __m128i = _mm_and_si128(v, mask_lo);
        let hi: __m128i = _mm_add_epi8(
            _mm_add_epi8(hi_n, v_zero),
            _mm_and_si128(_mm_cmpgt_epi8(hi_n, v_nine), v_alpha),
        );
        let lo: __m128i = _mm_add_epi8(
            _mm_add_epi8(lo_n, v_zero),
            _mm_and_si128(_mm_cmpgt_epi8(lo_n, v_nine), v_alpha),
        );
        let dst: *mut u8 = out.as_mut_ptr().cast::<u8>();
        _mm_storeu_si128(dst.cast::<__m128i>(), _mm_unpacklo_epi8(hi, lo));
        _mm_storeu_si128(dst.add(16).cast::<__m128i>(), _mm_unpackhi_epi8(hi, lo));
        out.assume_init()
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let dst: *mut u8 = out.as_mut_ptr().cast::<u8>();
        // SAFETY: `raw` is 16 bytes and `out` is 32 bytes.
        unsafe {
            for (i, &byte) in raw.iter().enumerate() {
                let idx: usize = (byte as usize) * 2;
                dst.add(i * 2).write(HEX_PAIR_LUT[idx]);
                dst.add(i * 2 + 1).write(HEX_PAIR_LUT[idx + 1]);
            }
            out.assume_init()
        }
    }
}

/// Formats a canonical 36-byte RFC 9562 UUIDv7 directly into an uninitialized stack buffer using 16-byte SIMD hex encoding.
///
/// # Arguments
///
/// - `u64` - 48-bit UNIX millisecond timestamp.
/// - `u16` - 12-bit monotonic sub-millisecond counter (`0..=0x0FFF`).
/// - `u64` - 64-bit random bits (top 2 bits overwritten by RFC 9562 variant `10`).
/// - `&mut [MaybeUninit<u8>]` - Destination buffer with at least [`UUID_V7_STR_LEN`] bytes.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn write_uuid_v7_into(ms: u64, seq: u16, rand64: u64, buf: &mut [MaybeUninit<u8>]) {
    let hi64: u64 = (ms << 16) | u64::from(UUID_V7_VERSION_BITS | (seq & UUID_V7_SEQ_MASK));
    let lo64: u64 = UUID_VARIANT_BITS | (rand64 & UUID_VARIANT_MASK);
    let mut raw: [u8; 16] = [0u8; 16];
    raw[0..8].copy_from_slice(&hi64.to_be_bytes());
    raw[8..16].copy_from_slice(&lo64.to_be_bytes());
    let hex: [u8; 32] = encode_hex_16_simd(&raw);
    let src: *const u8 = hex.as_ptr();
    let dst: *mut u8 = buf.as_mut_ptr().cast::<u8>();
    // SAFETY: Caller provides at least `UUID_V7_STR_LEN` (36) bytes; all offsets stay within `0..36`.
    unsafe {
        copy_nonoverlapping(src, dst, 8);
        dst.add(8).write(BYTE_DASH);
        copy_nonoverlapping(src.add(8), dst.add(9), 4);
        dst.add(13).write(BYTE_DASH);
        copy_nonoverlapping(src.add(12), dst.add(14), 4);
        dst.add(18).write(BYTE_DASH);
        copy_nonoverlapping(src.add(16), dst.add(19), 4);
        dst.add(23).write(BYTE_DASH);
        copy_nonoverlapping(src.add(20), dst.add(24), 12);
    }
}

/// Formats a canonical 26-byte Crockford Base32 ULID directly into an uninitialized stack buffer using pure 64-bit shifts.
///
/// # Arguments
///
/// - `u64` - 48-bit UNIX millisecond timestamp.
/// - `u16` - High 16 bits of the 80-bit random payload.
/// - `u64` - Low 64 bits of the 80-bit random payload.
/// - `&mut [MaybeUninit<u8>]` - Destination buffer with at least [`ULID_STR_LEN`] bytes.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn write_ulid_into(ms: u64, rand_hi: u16, rand_lo: u64, buf: &mut [MaybeUninit<u8>]) {
    let hi: u64 = u64::from(rand_hi);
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
    buf[10].write(CROCKFORD_B32_LUT[((hi >> 11) & 0x1F) as usize]);
    buf[11].write(CROCKFORD_B32_LUT[((hi >> 6) & 0x1F) as usize]);
    buf[12].write(CROCKFORD_B32_LUT[((hi >> 1) & 0x1F) as usize]);
    buf[13].write(CROCKFORD_B32_LUT[(((hi & 1) << 4) | (rand_lo >> 60)) as usize]);
    buf[14].write(CROCKFORD_B32_LUT[((rand_lo >> 55) & 0x1F) as usize]);
    buf[15].write(CROCKFORD_B32_LUT[((rand_lo >> 50) & 0x1F) as usize]);
    buf[16].write(CROCKFORD_B32_LUT[((rand_lo >> 45) & 0x1F) as usize]);
    buf[17].write(CROCKFORD_B32_LUT[((rand_lo >> 40) & 0x1F) as usize]);
    buf[18].write(CROCKFORD_B32_LUT[((rand_lo >> 35) & 0x1F) as usize]);
    buf[19].write(CROCKFORD_B32_LUT[((rand_lo >> 30) & 0x1F) as usize]);
    buf[20].write(CROCKFORD_B32_LUT[((rand_lo >> 25) & 0x1F) as usize]);
    buf[21].write(CROCKFORD_B32_LUT[((rand_lo >> 20) & 0x1F) as usize]);
    buf[22].write(CROCKFORD_B32_LUT[((rand_lo >> 15) & 0x1F) as usize]);
    buf[23].write(CROCKFORD_B32_LUT[((rand_lo >> 10) & 0x1F) as usize]);
    buf[24].write(CROCKFORD_B32_LUT[((rand_lo >> 5) & 0x1F) as usize]);
    buf[25].write(CROCKFORD_B32_LUT[(rand_lo & 0x1F) as usize]);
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
    write_ulid_into(ms, rand_hi, rand_lo, &mut buf);
    let slice: &[u8] = unsafe { from_raw_parts(buf.as_ptr().cast::<u8>(), ULID_STR_LEN) };
    unsafe { from_utf8_unchecked(slice) }.to_owned()
}

/// Advances monotonic UUIDv7 state and writes the 36-byte UUIDv7 directly into `dst`.
///
/// # Arguments
///
/// - `u64` - Current 48-bit UNIX millisecond timestamp.
/// - `&mut RequestIdRngState` - Per-thread PRNG and monotonicity state.
/// - `&mut [MaybeUninit<u8>]` - Destination buffer with at least [`UUID_V7_STR_LEN`] bytes.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn write_next_uuid_v7_from_state(
    now_ms: u64,
    state: &mut RequestIdRngState,
    dst: &mut [MaybeUninit<u8>],
) {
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
    write_uuid_v7_into(state.uuid_last_ms, state.uuid_seq, rand64, dst);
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
    let mut buf: [MaybeUninit<u8>; UUID_V7_STR_LEN] = [MaybeUninit::uninit(); UUID_V7_STR_LEN];
    write_next_uuid_v7_from_state(now_ms, state, &mut buf);
    let slice: &[u8] = unsafe { from_raw_parts(buf.as_ptr().cast::<u8>(), UUID_V7_STR_LEN) };
    unsafe { from_utf8_unchecked(slice) }.to_owned()
}

/// Advances monotonic ULID state and writes the 26-byte ULID directly into `dst`.
///
/// # Arguments
///
/// - `u64` - Current 48-bit UNIX millisecond timestamp.
/// - `&mut RequestIdRngState` - Per-thread PRNG and monotonicity state.
/// - `&mut [MaybeUninit<u8>]` - Destination buffer with at least [`ULID_STR_LEN`] bytes.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn write_next_ulid_from_state(
    now_ms: u64,
    state: &mut RequestIdRngState,
    dst: &mut [MaybeUninit<u8>],
) {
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
    write_ulid_into(
        state.ulid_last_ms,
        state.ulid_rand_hi,
        state.ulid_rand_lo,
        dst,
    );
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

/// Fills `dst` with random Base62 characters (`[0-9A-Za-z]`) drawn from `state` using division-free 2-char lookup pairs.
///
/// # Arguments
///
/// - `&mut [MaybeUninit<u8>]` - Destination uninitialized byte slice.
/// - `&mut RequestIdRngState` - Per-thread PRNG state.
#[inline]
pub(crate) fn fill_random_base62(dst: &mut [MaybeUninit<u8>], state: &mut RequestIdRngState) {
    let mut pos: usize = 0;
    let total: usize = dst.len();
    while pos + 2 <= total {
        let word: u64 = state.next_u64();
        let lo_idx: usize = (((word & 0xFFFF_FFFF) * 3844) >> 32) as usize;
        let pair0: [u8; 2] = BASE62_PAIR_LUT[lo_idx];
        dst[pos].write(pair0[0]);
        dst[pos + 1].write(pair0[1]);
        pos += 2;
        if pos + 2 <= total {
            let hi_idx: usize = (((word >> 32) * 3844) >> 32) as usize;
            let pair1: [u8; 2] = BASE62_PAIR_LUT[hi_idx];
            dst[pos].write(pair1[0]);
            dst[pos + 1].write(pair1[1]);
            pos += 2;
        }
    }
    if pos < total {
        let word: u64 = state.next_u64();
        let idx: usize = (((word & 0xFFFF_FFFF) * 62) >> 32) as usize;
        dst[pos].write(BASE62_LUT[idx]);
    }
}

/// Fills `dst` with random lowercase hexadecimal characters (`[0-9a-f]`) drawn from `state` using 2-char byte-pair lookups.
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
        let mut bytes_left: usize = 8;
        while bytes_left > 0 && pos + 2 <= total {
            let pair: usize = ((word & 0xFF) as usize) * 2;
            word >>= 8;
            dst[pos].write(HEX_PAIR_LUT[pair]);
            dst[pos + 1].write(HEX_PAIR_LUT[pair + 1]);
            pos += 2;
            bytes_left -= 1;
        }
        if bytes_left > 0 && pos < total {
            dst[pos].write(HEX_LOWER_LUT[(word & 0x0F) as usize]);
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

/// Generates one request ID into `stack_buf` without heap allocation when it fits, or returns an owned `String` fallback.
///
/// # Arguments
///
/// - `&RequestIdStrategy` - Active generation strategy.
/// - `&mut [MaybeUninit<u8>; STACK_ID_BUF_LEN]` - Uninitialized stack scratch buffer.
///
/// # Returns
///
/// - `(usize, Option<String>)` - `(stack_len, None)` when written into `stack_buf`, or `(0, Some(owned))` on heap fallback.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn generate_request_id_into(
    strategy: &RequestIdStrategy,
    stack_buf: &mut [MaybeUninit<u8>; STACK_ID_BUF_LEN],
) -> (usize, Option<String>) {
    match strategy {
        RequestIdStrategy::UuidV7 => {
            let now_ms: u64 = current_unix_millis();
            THREAD_RNG_STATE.with(|cell: &RefCell<RequestIdRngState>| {
                let mut state: RefMut<'_, RequestIdRngState> = cell.borrow_mut();
                write_next_uuid_v7_from_state(now_ms, &mut state, stack_buf);
            });
            (UUID_V7_STR_LEN, None)
        }
        RequestIdStrategy::Ulid => {
            let now_ms: u64 = current_unix_millis();
            THREAD_RNG_STATE.with(|cell: &RefCell<RequestIdRngState>| {
                let mut state: RefMut<'_, RequestIdRngState> = cell.borrow_mut();
                write_next_ulid_from_state(now_ms, &mut state, stack_buf);
            });
            (ULID_STR_LEN, None)
        }
        RequestIdStrategy::PrefixedBase62 { prefix, random_len } => {
            let total: usize = prefix.len() + *random_len;
            if total <= STACK_ID_BUF_LEN {
                let pfx: &[u8] = prefix.as_bytes();
                unsafe {
                    copy_nonoverlapping(
                        pfx.as_ptr(),
                        stack_buf.as_mut_ptr().cast::<u8>(),
                        pfx.len(),
                    );
                }
                THREAD_RNG_STATE.with(|cell: &RefCell<RequestIdRngState>| {
                    let mut state: RefMut<'_, RequestIdRngState> = cell.borrow_mut();
                    fill_random_base62(&mut stack_buf[pfx.len()..total], &mut state);
                });
                return (total, None);
            }
            (
                0,
                Some(THREAD_RNG_STATE.with(|cell: &RefCell<RequestIdRngState>| {
                    let mut state: RefMut<'_, RequestIdRngState> = cell.borrow_mut();
                    generate_prefixed_id(prefix, *random_len, true, &mut state)
                })),
            )
        }
        RequestIdStrategy::PrefixedHex { prefix, random_len } => {
            let total: usize = prefix.len() + *random_len;
            if total <= STACK_ID_BUF_LEN {
                let pfx: &[u8] = prefix.as_bytes();
                unsafe {
                    copy_nonoverlapping(
                        pfx.as_ptr(),
                        stack_buf.as_mut_ptr().cast::<u8>(),
                        pfx.len(),
                    );
                }
                THREAD_RNG_STATE.with(|cell: &RefCell<RequestIdRngState>| {
                    let mut state: RefMut<'_, RequestIdRngState> = cell.borrow_mut();
                    fill_random_hex(&mut stack_buf[pfx.len()..total], &mut state);
                });
                return (total, None);
            }
            (
                0,
                Some(THREAD_RNG_STATE.with(|cell: &RefCell<RequestIdRngState>| {
                    let mut state: RefMut<'_, RequestIdRngState> = cell.borrow_mut();
                    generate_prefixed_id(prefix, *random_len, false, &mut state)
                })),
            )
        }
        RequestIdStrategy::Custom(generator) => (0, Some(generator())),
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

/// Returns a reference to the shared static [`ArcAnySendSync`] marker for `decision` with zero atomic traffic.
///
/// # Arguments
///
/// - `RequestIdDecision` - Decision variant to retrieve.
///
/// # Returns
///
/// - `&'static ArcAnySendSync` - Borrowed reference to the static decision marker.
#[inline(always)]
pub(crate) fn static_decision_marker_ref(decision: RequestIdDecision) -> &'static ArcAnySendSync {
    let slot: &'static OnceLock<ArcAnySendSync> = match decision {
        RequestIdDecision::Generated => &DECISION_GENERATED,
        RequestIdDecision::Propagated => &DECISION_PROPAGATED,
        RequestIdDecision::InvalidReplaced => &DECISION_INVALID_REPLACED,
        RequestIdDecision::InvalidRejected => &DECISION_INVALID_REJECTED,
        RequestIdDecision::Skipped => &DECISION_SKIPPED,
    };
    slot.get_or_init(|| Arc::new(decision))
}

/// Updates both the request ID string attribute and decision marker in a single pass over `ctx` attributes,
/// reusing heap buffers and skipping atomic `Arc` refcount traffic when the decision marker is unchanged.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `&str` - Preformatted external attribute map key for the request ID string.
/// - `&str` - Active request ID slice.
/// - `RequestIdDecision` - Outcome recorded for this request.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn store_id_and_decision_reuse(
    ctx: &mut Context,
    id_map_key: &str,
    id_value: &str,
    decision: RequestIdDecision,
) {
    let marker_ref: &'static ArcAnySendSync = static_decision_marker_ref(decision);
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        let id_key_len: usize = id_map_key.len();
        let dec_key_len: usize = DECISION_ATTR_MAP_KEY.len();
        let mut found_id: bool = false;
        let mut found_dec: bool = false;
        for (k, slot) in attrs.iter_mut() {
            let klen: usize = k.len();
            if klen == id_key_len && k.as_str() == id_map_key {
                if let Some(any_mut) = Arc::get_mut(slot)
                    && let Some(buf) = any_mut.downcast_mut::<String>()
                {
                    if buf.as_str() != id_value {
                        buf.clear();
                        buf.push_str(id_value);
                    }
                } else {
                    *slot = Arc::new(id_value.to_owned());
                }
                found_id = true;
                if found_dec {
                    return;
                }
            } else if klen == dec_key_len && k.as_str() == DECISION_ATTR_MAP_KEY {
                if !Arc::ptr_eq(slot, marker_ref) {
                    *slot = Arc::clone(marker_ref);
                }
                found_dec = true;
                if found_id {
                    return;
                }
            }
        }
        if !found_id {
            let _: Option<ArcAnySendSync> =
                attrs.insert(id_map_key.to_owned(), Arc::new(id_value.to_owned()));
        }
        if !found_dec {
            let _: Option<ArcAnySendSync> =
                attrs.insert(DECISION_ATTR_MAP_KEY.to_owned(), Arc::clone(marker_ref));
        }
        return;
    }
    if let Some(slot) = attrs.get_mut(id_map_key) {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(buf) = any_mut.downcast_mut::<String>()
        {
            if buf.as_str() != id_value {
                buf.clear();
                buf.push_str(id_value);
            }
        } else {
            *slot = Arc::new(id_value.to_owned());
        }
    } else {
        let _: Option<ArcAnySendSync> =
            attrs.insert(id_map_key.to_owned(), Arc::new(id_value.to_owned()));
    }
    if let Some(slot) = attrs.get_mut(DECISION_ATTR_MAP_KEY) {
        if !Arc::ptr_eq(slot, marker_ref) {
            *slot = Arc::clone(marker_ref);
        }
    } else {
        let _: Option<ArcAnySendSync> =
            attrs.insert(DECISION_ATTR_MAP_KEY.to_owned(), Arc::clone(marker_ref));
    }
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
        let key_len: usize = map_key.len();
        for (k, v) in attrs.iter() {
            if k.len() == key_len && k.as_str() == map_key {
                return Some(v);
            }
        }
        return None;
    }
    attrs.get(map_key)
}

/// Inserts or updates a [`Context`] attribute slot in place, skipping atomic refcount traffic when unchanged.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `&str` - Preformatted external attribute map key.
/// - `&'static ArcAnySendSync` - Static attribute value handle to store.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_attr_reuse_ref(ctx: &mut Context, map_key: &str, value: &'static ArcAnySendSync) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        let key_len: usize = map_key.len();
        for (k, v) in attrs.iter_mut() {
            if k.len() == key_len && k.as_str() == map_key {
                if !Arc::ptr_eq(v, value) {
                    *v = Arc::clone(value);
                }
                return;
            }
        }
    } else if let Some(slot) = attrs.get_mut(map_key) {
        if !Arc::ptr_eq(slot, value) {
            *slot = Arc::clone(value);
        }
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(map_key.to_owned(), Arc::clone(value));
}

/// Writes or updates a single-value request header in place, reusing existing key, `VecDeque`, and `String` capacity.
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
        vals.truncate(1);
        if let Some(first) = vals.front_mut() {
            if first.as_str() != value {
                first.clear();
                first.push_str(value);
            }
            return;
        }
        vals.push_back(value.to_owned());
        return;
    }
    let mut vals: VecDeque<String> = VecDeque::with_capacity(1);
    vals.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = headers.insert(lower_key.to_owned(), vals);
}

/// Writes or updates a single-value response header in place, bypassing SipHash on small maps and reusing `String` capacity.
///
/// # Arguments
///
/// - `&mut ResponseHeaders` - Outgoing response header map.
/// - `&str` - Lowercased response header key name.
/// - `&str` - Pre-validated safe request ID value.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_resp_header_reuse(headers: &mut ResponseHeaders, lower_key: &str, value: &str) {
    if !headers.is_empty() {
        let existing: Option<&mut VecDeque<String>> = if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
            headers
                .iter_mut()
                .find(|(k, _): &(&String, &mut VecDeque<String>)| k.as_str() == lower_key)
                .map(|(_, v): (&String, &mut VecDeque<String>)| v)
        } else {
            headers.get_mut(lower_key)
        };
        if let Some(vals) = existing {
            vals.truncate(1);
            if let Some(first) = vals.front_mut() {
                if first.as_str() != value {
                    first.clear();
                    first.push_str(value);
                }
                return;
            }
            vals.push_back(value.to_owned());
            return;
        }
    }
    let mut vals: VecDeque<String> = VecDeque::with_capacity(1);
    vals.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = headers.insert(lower_key.to_owned(), vals);
}

/// Records `decision` into `ctx` attributes using a static marker with zero keep-alive atomic traffic.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `RequestIdDecision` - Outcome recorded for this request.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn store_decision(ctx: &mut Context, decision: RequestIdDecision) {
    set_attr_reuse_ref(
        ctx,
        DECISION_ATTR_MAP_KEY,
        static_decision_marker_ref(decision),
    );
}

/// Stashes a pending `400 Bad Request` rejection marker in `ctx` across `try_handle_sync -> handle`.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn stash_pending_reject(ctx: &mut Context) {
    let marker: &'static ArcAnySendSync = PENDING_REJECT_MARKER.get_or_init(|| Arc::new(true));
    set_attr_reuse_ref(ctx, PENDING_REJECT_MAP_KEY, marker);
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
