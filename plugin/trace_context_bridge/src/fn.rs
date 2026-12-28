use super::*;

/// Applies one SplitMix64 avalanche step to `x`.
///
/// # Arguments
///
/// - `u64` - Input state value.
///
/// # Returns
///
/// - `u64` - Avalanched 64-bit output.
#[inline(always)]
pub(crate) fn mix_splitmix64(mut x: u64) -> u64 {
    x = (x ^ (x >> 30)).wrapping_mul(SPLITMIX_MUL1);
    x = (x ^ (x >> 27)).wrapping_mul(SPLITMIX_MUL2);
    x ^ (x >> 31)
}

/// Initializes a per-thread SplitMix64 seed from wall-clock nanoseconds, PID, stack ASLR, and an atomic counter.
///
/// # Returns
///
/// - `u64` - Non-trivial thread-local RNG seed.
#[cold]
#[inline(never)]
pub(crate) fn init_thread_rng_seed() -> u64 {
    let nanos: u128 = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |dur: Duration| dur.as_nanos());
    let pid: u64 = u64::from(process::id());
    let seq: u64 = TRACE_BRIDGE_RNG_SEED_SEQ.fetch_add(1, Ordering::Relaxed);
    let stack_addr: u64 = (&nanos as *const u128) as usize as u64;
    let mixed: u64 = (nanos as u64)
        ^ ((nanos >> 64) as u64).rotate_left(17)
        ^ pid.rotate_left(33)
        ^ seq.wrapping_mul(SPLITMIX_GAMMA)
        ^ stack_addr;
    mix_splitmix64(mixed.wrapping_add(SPLITMIX_GAMMA))
}

/// Draws the next pseudo-random `u64` from the thread-local SplitMix64 generator.
///
/// # Returns
///
/// - `u64` - Next pseudo-random 64-bit value.
#[inline(always)]
fn next_thread_u64() -> u64 {
    TRACE_BRIDGE_THREAD_RNG.with(|cell: &Cell<u64>| {
        let next: u64 = cell.get().wrapping_add(SPLITMIX_GAMMA);
        cell.set(next);
        mix_splitmix64(next)
    })
}

/// Mints a guaranteed non-zero 128-bit distributed trace identifier without locks.
///
/// # Returns
///
/// - `TraceId` - Non-zero 128-bit trace identifier.
#[inline(always)]
pub(crate) fn generate_trace_id() -> TraceId {
    let hi: u64 = next_thread_u64();
    let lo: u64 = next_thread_u64();
    let id: u128 = (u128::from(hi) << 64) | u128::from(lo);
    id | u128::from(id == 0)
}

/// Mints a guaranteed non-zero 64-bit distributed span identifier without locks.
///
/// # Returns
///
/// - `SpanId` - Non-zero 64-bit span identifier.
#[inline(always)]
pub(crate) fn generate_span_id() -> SpanId {
    let id: u64 = next_thread_u64();
    id | u64::from(id == 0)
}

/// Returns this worker thread's stable telemetry stripe index in `0..TELEMETRY_STRIPES`.
///
/// # Returns
///
/// - `usize` - Thread-local stripe index.
#[inline(always)]
pub(crate) fn current_telemetry_stripe() -> usize {
    TRACE_BRIDGE_THREAD_STRIPE.with(|stripe: &usize| *stripe)
}

/// Sets `byte` inside a 256-bit four-word lookup mask.
///
/// # Arguments
///
/// - `&mut [u64; 4]` - Target 256-bit mask.
/// - `u8` - Byte value to set.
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
pub(crate) fn mask256_has(mask: &[u64; 4], byte: u8) -> bool {
    (mask[(byte >> 6) as usize] & (1u64 << (byte & 63))) != 0
}

/// Validates an exact configured excluded route path starting with `/`.
///
/// # Arguments
///
/// - `&str` - Raw path string.
///
/// # Returns
///
/// - `Result<String, TraceContextBridgeError>` - Validated path or [`TraceContextBridgeError::InvalidPath`].
pub(crate) fn validate_exact_path(raw: &str) -> Result<String, TraceContextBridgeError> {
    if !raw.starts_with('/') {
        return Err(TraceContextBridgeError::InvalidPath(raw.to_owned()));
    }
    Ok(raw.to_owned())
}

/// Normalizes a configured excluded path prefix, trimming redundant trailing slashes except `"/"`.
///
/// # Arguments
///
/// - `&str` - Raw prefix string.
///
/// # Returns
///
/// - `Result<String, TraceContextBridgeError>` - Normalized prefix or [`TraceContextBridgeError::InvalidPath`].
pub(crate) fn normalize_prefix(raw: &str) -> Result<String, TraceContextBridgeError> {
    if !raw.starts_with('/') {
        return Err(TraceContextBridgeError::InvalidPath(raw.to_owned()));
    }
    let trimmed: &str = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        Ok(ROOT_SLASH.to_owned())
    } else {
        Ok(trimmed.to_owned())
    }
}

/// Checks whether `path` matches a normalized segment-bounded prefix.
///
/// # Arguments
///
/// - `&str` - Incoming request path.
/// - `&str` - Normalized prefix starting with `/`.
///
/// # Returns
///
/// - `bool` - `true` when `path` equals `prefix` or starts with `prefix` followed by `/`.
#[inline(always)]
pub(crate) fn segment_prefix_matches(path: &str, prefix: &str) -> bool {
    let pb: &[u8] = path.as_bytes();
    let pr: &[u8] = prefix.as_bytes();
    let pr_len: usize = pr.len();
    if pb.len() < pr_len {
        return false;
    }
    if pb.len() > pr_len && pb[pr_len] != b'/' {
        return false;
    }
    pb[pr_len - 1] == pr[pr_len - 1] && &pb[..pr_len] == pr
}

/// Validates that `name` is a non-empty HTTP header token name.
///
/// # Arguments
///
/// - `&str` - Candidate HTTP header name.
///
/// # Returns
///
/// - `bool` - `true` when every byte is a valid RFC 9110 token byte.
pub(crate) fn is_valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Validates a configured W3C `tracestate` vendor `(key, value)` pair.
///
/// # Arguments
///
/// - `&str` - Vendor key (`a-z0-9_*/-@`).
/// - `&str` - Vendor value (printable ASCII excluding `,` and `=`).
///
/// # Returns
///
/// - `bool` - `true` when both key and value are non-empty and safe.
pub(crate) fn is_valid_tracestate_kv(key: &str, value: &str) -> bool {
    let key_ok: bool = !key.is_empty()
        && key.len() <= 256
        && key.bytes().all(|b: u8| {
            b.is_ascii_lowercase()
                || b.is_ascii_digit()
                || b == b'_'
                || b == b'-'
                || b == b'*'
                || b == b'/'
                || b == b'@'
        });
    let val_ok: bool = !value.is_empty()
        && value.len() <= 256
        && value
            .bytes()
            .all(|b: u8| (0x20..=0x7E).contains(&b) && b != b',' && b != b'=');
    key_ok && val_ok
}

/// Decodes 16 ASCII hex digits at `ptr` into a big-endian `u64` using 16-byte ARM64 NEON.
///
/// # Safety
///
/// `ptr` must be valid for 16 readable bytes.
///
/// # Arguments
///
/// - `*const u8` - Pointer to 16 ASCII hex bytes.
/// - `bool` - When `true`, rejects uppercase `A..=F` per W3C Trace Context strict lowercase rules.
///
/// # Returns
///
/// - `Option<u64>` - Decoded 64-bit big-endian integer, or `None` on invalid hex bytes.
#[cfg(target_arch = "aarch64")]
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
unsafe fn decode_hex16_be_u64(ptr: *const u8, strict_lower: bool) -> Option<u64> {
    unsafe {
        let raw_v: uint8x16_t = vld1q_u8(ptr);
        let v_0: uint8x16_t = vdupq_n_u8(b'0');
        let v_9: uint8x16_t = vdupq_n_u8(b'9');
        let v_a: uint8x16_t = vdupq_n_u8(b'a');
        let v_f: uint8x16_t = vdupq_n_u8(b'f');
        let is_dig: uint8x16_t = vandq_u8(vcgeq_u8(raw_v, v_0), vcleq_u8(raw_v, v_9));
        let v_alpha: uint8x16_t = if strict_lower {
            raw_v
        } else {
            vorrq_u8(raw_v, vdupq_n_u8(0x20))
        };
        let is_hex: uint8x16_t = vandq_u8(vcgeq_u8(v_alpha, v_a), vcleq_u8(v_alpha, v_f));
        if vminvq_u8(vorrq_u8(is_dig, is_hex)) == 0 {
            return None;
        }
        let v_a_m10: uint8x16_t = vdupq_n_u8(b'a' - 10);
        let nibs: uint8x16_t = vbslq_u8(is_dig, vsubq_u8(raw_v, v_0), vsubq_u8(v_alpha, v_a_m10));
        let hi_nibs: uint8x16_t = vuzp1q_u8(nibs, nibs);
        let lo_nibs: uint8x16_t = vuzp2q_u8(nibs, nibs);
        let packed: uint8x16_t = vorrq_u8(vshlq_n_u8::<4>(hi_nibs), lo_nibs);
        let raw_le: u64 = vgetq_lane_u64::<0>(vreinterpretq_u64_u8(packed));
        Some(raw_le.swap_bytes())
    }
}

/// Decodes 16 ASCII hex digits at `ptr` into a big-endian `u64` using pure x86_64 SSE2.
///
/// # Safety
///
/// `ptr` must be valid for 16 readable bytes.
///
/// # Arguments
///
/// - `*const u8` - Pointer to 16 ASCII hex bytes.
/// - `bool` - When `true`, rejects uppercase `A..=F` per W3C Trace Context strict lowercase rules.
///
/// # Returns
///
/// - `Option<u64>` - Decoded 64-bit big-endian integer, or `None` on invalid hex bytes.
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
unsafe fn decode_hex16_be_u64(ptr: *const u8, strict_lower: bool) -> Option<u64> {
    unsafe {
        let raw_v: __m128i = _mm_loadu_si128(ptr.cast::<__m128i>());
        let is_dig: __m128i = _mm_and_si128(
            _mm_cmpgt_epi8(raw_v, _mm_set1_epi8((b'0' - 1) as i8)),
            _mm_cmplt_epi8(raw_v, _mm_set1_epi8((b'9' + 1) as i8)),
        );
        let v_alpha: __m128i = if strict_lower {
            raw_v
        } else {
            _mm_or_si128(raw_v, _mm_set1_epi8(0x20))
        };
        let is_hex: __m128i = _mm_and_si128(
            _mm_cmpgt_epi8(v_alpha, _mm_set1_epi8((b'a' - 1) as i8)),
            _mm_cmplt_epi8(v_alpha, _mm_set1_epi8((b'f' + 1) as i8)),
        );
        if _mm_movemask_epi8(_mm_or_si128(is_dig, is_hex)) != 0xFFFF {
            return None;
        }
        let d_nibs: __m128i = _mm_and_si128(is_dig, _mm_sub_epi8(raw_v, _mm_set1_epi8(b'0' as i8)));
        let h_nibs: __m128i = _mm_andnot_si128(
            is_dig,
            _mm_sub_epi8(v_alpha, _mm_set1_epi8((b'a' - 10) as i8)),
        );
        let nibs: __m128i = _mm_or_si128(d_nibs, h_nibs);
        let lo_q: u64 = _mm_cvtsi128_si64(nibs) as u64;
        let hi_q: u64 = _mm_cvtsi128_si64(_mm_srli_si128::<8>(nibs)) as u64;
        let pack_pair: fn(u64) -> u32 = |q: u64| -> u32 {
            let merged: u64 =
                ((q & 0x00FF_00FF_00FF_00FF) << 4) | ((q >> 8) & 0x00FF_00FF_00FF_00FF);
            let p0: u32 = (merged & 0xFF) as u32;
            let p1: u32 = ((merged >> 16) & 0xFF) as u32;
            let p2: u32 = ((merged >> 32) & 0xFF) as u32;
            let p3: u32 = ((merged >> 48) & 0xFF) as u32;
            (p0 << 24) | (p1 << 16) | (p2 << 8) | p3
        };
        let top: u32 = pack_pair(lo_q);
        let bot: u32 = pack_pair(hi_q);
        Some((u64::from(top) << 32) | u64::from(bot))
    }
}

/// Decodes 16 ASCII hex digits at `ptr` into a big-endian `u64` using portable 64-bit SWAR fallback.
///
/// # Safety
///
/// `ptr` must be valid for 16 readable bytes.
///
/// # Arguments
///
/// - `*const u8` - Pointer to 16 ASCII hex bytes.
/// - `bool` - When `true`, rejects uppercase `A..=F`.
///
/// # Returns
///
/// - `Option<u64>` - Decoded 64-bit big-endian integer, or `None` on invalid hex bytes.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
#[inline]
unsafe fn decode_hex16_be_u64(ptr: *const u8, strict_lower: bool) -> Option<u64> {
    let slice: &[u8] = unsafe { from_raw_parts(ptr, 16) };
    let mut out: u64 = 0;
    let mut err: u8 = 0;
    for &byte in slice {
        if strict_lower && byte.is_ascii_uppercase() {
            return None;
        }
        let nib: u8 = HEX_DECODE_LUT[usize::from(byte)];
        err |= nib;
        out = (out << 4) | u64::from(nib & 0x0F);
    }
    if (err & 0xF0) != 0 {
        return None;
    }
    Some(out)
}

/// Decodes 8 ASCII hex digits into a big-endian `u32` via 64-bit SWAR unaligned word loading.
///
/// # Arguments
///
/// - `&[u8]` - Exact 8-byte ASCII hex slice.
///
/// # Returns
///
/// - `Option<u32>` - Decoded 32-bit big-endian integer, or `None` on invalid hex bytes.
#[inline(always)]
pub(crate) fn decode_hex8_be_u32(bytes: &[u8]) -> Option<u32> {
    let word: u64 = unsafe { read_unaligned(bytes.as_ptr().cast::<u64>()) };
    let raw: [u8; 8] = word.to_ne_bytes();
    let n0: u8 = HEX_DECODE_LUT[usize::from(raw[0])];
    let n1: u8 = HEX_DECODE_LUT[usize::from(raw[1])];
    let n2: u8 = HEX_DECODE_LUT[usize::from(raw[2])];
    let n3: u8 = HEX_DECODE_LUT[usize::from(raw[3])];
    let n4: u8 = HEX_DECODE_LUT[usize::from(raw[4])];
    let n5: u8 = HEX_DECODE_LUT[usize::from(raw[5])];
    let n6: u8 = HEX_DECODE_LUT[usize::from(raw[6])];
    let n7: u8 = HEX_DECODE_LUT[usize::from(raw[7])];
    if (((n0 | n1) | (n2 | n3)) | ((n4 | n5) | (n6 | n7))) & 0xF0 != 0 {
        return None;
    }
    Some(
        (u32::from(n0) << 28)
            | (u32::from(n1) << 24)
            | (u32::from(n2) << 20)
            | (u32::from(n3) << 16)
            | (u32::from(n4) << 12)
            | (u32::from(n5) << 8)
            | (u32::from(n6) << 4)
            | u32::from(n7),
    )
}

/// Decodes 2 lowercase ASCII hex digits into a single `u8`.
///
/// # Arguments
///
/// - `u8` - High nibble ASCII byte.
/// - `u8` - Low nibble ASCII byte.
///
/// # Returns
///
/// - `Option<u8>` - Decoded byte, or `None` if either byte is not lowercase hex.
#[inline(always)]
pub(crate) fn decode_hex2_lower_u8(hi_b: u8, lo_b: u8) -> Option<u8> {
    if hi_b.is_ascii_uppercase() || lo_b.is_ascii_uppercase() {
        return None;
    }
    let hi: u8 = HEX_DECODE_LUT[usize::from(hi_b)];
    let lo: u8 = HEX_DECODE_LUT[usize::from(lo_b)];
    if ((hi | lo) & 0xF0) != 0 {
        return None;
    }
    Some((hi << 4) | lo)
}

/// Decodes a 16-char or 32-char ASCII hex trace ID into a non-zero `u128`.
///
/// # Arguments
///
/// - `&[u8]` - Candidate hex bytes (`16` or `32` bytes).
/// - `bool` - When `true`, strictly requires lowercase hex digits.
/// - `bool` - When `true`, allows 16-byte (64-bit) trace IDs zero-padded on the left.
///
/// # Returns
///
/// - `Option<TraceId>` - Non-zero 128-bit trace ID, or `None` when malformed or all-zero.
#[inline(always)]
pub(crate) fn parse_hex_trace_id(
    bytes: &[u8],
    strict_lower: bool,
    allow_64bit: bool,
) -> Option<TraceId> {
    let val: u128 = if bytes.len() == 32 {
        let hi: u64 = unsafe { decode_hex16_be_u64(bytes.as_ptr(), strict_lower) }?;
        let lo: u64 = unsafe { decode_hex16_be_u64(bytes.as_ptr().add(16), strict_lower) }?;
        (u128::from(hi) << 64) | u128::from(lo)
    } else if allow_64bit && bytes.len() == 16 {
        let lo: u64 = unsafe { decode_hex16_be_u64(bytes.as_ptr(), strict_lower) }?;
        u128::from(lo)
    } else {
        return None;
    };
    (val != 0).then_some(val)
}

/// Decodes a 16-char ASCII hex span ID into a non-zero `u64`.
///
/// # Arguments
///
/// - `&[u8]` - Candidate 16-byte hex slice.
/// - `bool` - When `true`, strictly requires lowercase hex digits.
///
/// # Returns
///
/// - `Option<SpanId>` - Non-zero 64-bit span ID, or `None` when malformed or all-zero.
#[inline(always)]
pub(crate) fn parse_hex_span_id(bytes: &[u8], strict_lower: bool) -> Option<SpanId> {
    if bytes.len() != 16 {
        return None;
    }
    let val: u64 = unsafe { decode_hex16_be_u64(bytes.as_ptr(), strict_lower) }?;
    (val != 0).then_some(val)
}

/// Parses an unsigned 64-bit ASCII decimal integer without heap allocation.
///
/// # Arguments
///
/// - `&[u8]` - Non-empty ASCII digit slice.
///
/// # Returns
///
/// - `Option<u64>` - Parsed `u64`, or `None` on empty, non-digit, or overflow input.
#[inline(always)]
pub(crate) fn parse_u64_dec(bytes: &[u8]) -> Option<u64> {
    let len: usize = bytes.len();
    if len == 0 || len > 20 {
        return None;
    }
    let mut val: u64 = 0;
    let fast_len: usize = len.min(19);
    let mut i: usize = 0;
    while i < fast_len {
        let d: u8 = bytes[i].wrapping_sub(b'0');
        if d > 9 {
            return None;
        }
        val = val * 10 + u64::from(d);
        i += 1;
    }
    if len == 20 {
        let d: u8 = bytes[19].wrapping_sub(b'0');
        if d > 9 {
            return None;
        }
        val = val.checked_mul(10)?.checked_add(u64::from(d))?;
    }
    Some(val)
}

/// Parses a signed 64-bit ASCII decimal integer (supporting optional leading `-`/`+`).
///
/// # Arguments
///
/// - `&[u8]` - ASCII decimal slice.
///
/// # Returns
///
/// - `Option<i64>` - Parsed `i64`, or `None` when invalid.
#[inline(always)]
pub(crate) fn parse_i64_dec(bytes: &[u8]) -> Option<i64> {
    let (&first, rest): (&u8, &[u8]) = bytes.split_first()?;
    if first == b'-' {
        let mag: u64 = parse_u64_dec(rest)?;
        let signed: i64 = i64::try_from(mag).ok()?;
        return Some(-signed);
    }
    let digits: &[u8] = if first == b'+' { rest } else { bytes };
    let mag: u64 = parse_u64_dec(digits)?;
    i64::try_from(mag).ok()
}

/// Encodes a 128-bit trace ID as 32 lowercase ASCII hex bytes directly into `dst` using SIMD/LUT.
///
/// # Safety
///
/// `dst` must be valid for 32 writable bytes.
///
/// # Arguments
///
/// - `TraceId` - 128-bit trace identifier.
/// - `*mut u8` - Destination pointer with capacity for 32 bytes.
#[inline(always)]
pub(crate) unsafe fn write_hex32_u128(trace_id: TraceId, dst: *mut u8) {
    let raw: [u8; 16] = trace_id.to_be_bytes();
    unsafe {
        #[cfg(target_arch = "aarch64")]
        {
            let lut: uint8x16_t = vld1q_u8(HEX_DIGITS.as_ptr());
            let v: uint8x16_t = vld1q_u8(raw.as_ptr());
            let hi_nibs: uint8x16_t = vshrq_n_u8::<4>(v);
            let lo_nibs: uint8x16_t = vandq_u8(v, vdupq_n_u8(0x0F));
            let hi_ascii: uint8x16_t = vqtbl1q_u8(lut, hi_nibs);
            let lo_ascii: uint8x16_t = vqtbl1q_u8(lut, lo_nibs);
            vst1q_u8(dst, vzip1q_u8(hi_ascii, lo_ascii));
            vst1q_u8(dst.add(16), vzip2q_u8(hi_ascii, lo_ascii));
        }
        #[cfg(target_arch = "x86_64")]
        {
            let v: __m128i = _mm_loadu_si128(raw.as_ptr().cast::<__m128i>());
            let mask_0f: __m128i = _mm_set1_epi8(0x0F);
            let v_zero: __m128i = _mm_set1_epi8(b'0' as i8);
            let v_nine: __m128i = _mm_set1_epi8(9);
            let v_alpha_off: __m128i = _mm_set1_epi8((b'a' - b'0' - 10) as i8);
            let hi_nibs: __m128i = _mm_and_si128(_mm_srli_epi16::<4>(v), mask_0f);
            let lo_nibs: __m128i = _mm_and_si128(v, mask_0f);
            let hi_ascii: __m128i = _mm_add_epi8(
                _mm_add_epi8(hi_nibs, v_zero),
                _mm_and_si128(_mm_cmpgt_epi8(hi_nibs, v_nine), v_alpha_off),
            );
            let lo_ascii: __m128i = _mm_add_epi8(
                _mm_add_epi8(lo_nibs, v_zero),
                _mm_and_si128(_mm_cmpgt_epi8(lo_nibs, v_nine), v_alpha_off),
            );
            _mm_storeu_si128(dst.cast::<__m128i>(), _mm_unpacklo_epi8(hi_ascii, lo_ascii));
            _mm_storeu_si128(
                dst.add(16).cast::<__m128i>(),
                _mm_unpackhi_epi8(hi_ascii, lo_ascii),
            );
        }
        #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
        {
            let lut: *const u8 = HEX_PAIR_LUT.as_ptr();
            let mut idx: usize = 0;
            while idx < 16 {
                copy_nonoverlapping(lut.add(usize::from(raw[idx]) * 2), dst.add(idx * 2), 2);
                idx += 1;
            }
        }
    }
}

/// Encodes a 64-bit span ID as 16 lowercase ASCII hex bytes directly into `dst`.
///
/// # Safety
///
/// `dst` must be valid for 16 writable bytes.
///
/// # Arguments
///
/// - `SpanId` - 64-bit span identifier.
/// - `*mut u8` - Destination pointer with capacity for 16 bytes.
#[inline(always)]
pub(crate) unsafe fn write_hex16_u64(span_id: SpanId, dst: *mut u8) {
    let raw: [u8; 8] = span_id.to_be_bytes();
    let lut: *const u8 = HEX_PAIR_LUT.as_ptr();
    unsafe {
        copy_nonoverlapping(lut.add(usize::from(raw[0]) * 2), dst, 2);
        copy_nonoverlapping(lut.add(usize::from(raw[1]) * 2), dst.add(2), 2);
        copy_nonoverlapping(lut.add(usize::from(raw[2]) * 2), dst.add(4), 2);
        copy_nonoverlapping(lut.add(usize::from(raw[3]) * 2), dst.add(6), 2);
        copy_nonoverlapping(lut.add(usize::from(raw[4]) * 2), dst.add(8), 2);
        copy_nonoverlapping(lut.add(usize::from(raw[5]) * 2), dst.add(10), 2);
        copy_nonoverlapping(lut.add(usize::from(raw[6]) * 2), dst.add(12), 2);
        copy_nonoverlapping(lut.add(usize::from(raw[7]) * 2), dst.add(14), 2);
    }
}

/// Formats an unsigned 64-bit integer into the tail of `buf` without heap allocation.
///
/// # Arguments
///
/// - `u64` - Unsigned integer to format.
/// - `&mut [MaybeUninit<u8>; U64_DEC_STACK_CAP]` - Stack scratch buffer.
///
/// # Returns
///
/// - `usize` - Starting byte offset in `buf` (`start..U64_DEC_STACK_CAP` is initialized ASCII).
#[inline(always)]
pub(crate) fn format_u64_dec_into(
    mut value: u64,
    buf: &mut [MaybeUninit<u8>; U64_DEC_STACK_CAP],
) -> usize {
    let mut pos: usize = U64_DEC_STACK_CAP;
    while value >= 100 {
        let pair: usize = ((value % 100) as usize) * 2;
        value /= 100;
        pos -= 2;
        buf[pos].write(DEC_PAIR_LUT[pair]);
        buf[pos + 1].write(DEC_PAIR_LUT[pair + 1]);
    }
    if value < 10 {
        pos -= 1;
        buf[pos].write(b'0' + (value as u8));
    } else {
        let pair: usize = (value as usize) * 2;
        pos -= 2;
        buf[pos].write(DEC_PAIR_LUT[pair]);
        buf[pos + 1].write(DEC_PAIR_LUT[pair + 1]);
    }
    pos
}

/// Formats a canonical 55-byte W3C `traceparent` header directly onto the stack (`00-<32hex>-<16hex>-<2hex>`).
///
/// # Arguments
///
/// - `TraceId` - 128-bit trace identifier.
/// - `SpanId` - 64-bit span identifier.
/// - `u8` - W3C trace flags byte.
///
/// # Returns
///
/// - `[u8; W3C_TRACEPARENT_LEN]` - Stack-formatted ASCII `traceparent` bytes.
#[inline(always)]
pub(crate) fn format_w3c_traceparent_stack(
    trace_id: TraceId,
    span_id: SpanId,
    flags: u8,
) -> [u8; W3C_TRACEPARENT_LEN] {
    let mut buf: MaybeUninit<[u8; W3C_TRACEPARENT_LEN]> = MaybeUninit::uninit();
    let dst: *mut u8 = buf.as_mut_ptr().cast::<u8>();
    unsafe {
        copy_nonoverlapping(W3C_VERSION_PREFIX.as_ptr(), dst, 3);
        write_hex32_u128(trace_id, dst.add(3));
        dst.add(35).write(b'-');
        write_hex16_u64(span_id, dst.add(36));
        dst.add(52).write(b'-');
        copy_nonoverlapping(
            HEX_PAIR_LUT.as_ptr().add(usize::from(flags) * 2),
            dst.add(53),
            2,
        );
        buf.assume_init()
    }
}

/// Formats a canonical 51-byte Zipkin B3 single header into a 64-byte stack buffer (`<32hex>-<16hex>-<0|1>`).
///
/// # Arguments
///
/// - `TraceId` - 128-bit trace identifier.
/// - `SpanId` - 64-bit span identifier.
/// - `bool` - Sampling decision.
///
/// # Returns
///
/// - `([u8; GCP_STACK_CAP], usize)` - Stack buffer and initialized byte length (`51`).
#[inline(always)]
pub(crate) fn format_b3_single_stack(
    trace_id: TraceId,
    span_id: SpanId,
    sampled: bool,
) -> ([u8; GCP_STACK_CAP], usize) {
    let mut buf: [u8; GCP_STACK_CAP] = [0u8; GCP_STACK_CAP];
    let dst: *mut u8 = buf.as_mut_ptr();
    unsafe {
        write_hex32_u128(trace_id, dst);
        dst.add(32).write(b'-');
        write_hex16_u64(span_id, dst.add(33));
        dst.add(49).write(b'-');
        dst.add(50).write(if sampled { b'1' } else { b'0' });
    }
    (buf, B3_SINGLE_LEN)
}

/// Formats an AWS X-Ray `X-Amzn-Trace-Id` header into an 80-byte stack buffer (`Root=1-<8>-<24>;Parent=<16>;Sampled=<0|1>`).
///
/// # Arguments
///
/// - `TraceId` - 128-bit trace identifier.
/// - `SpanId` - 64-bit span identifier.
/// - `bool` - Sampling decision.
///
/// # Returns
///
/// - `([u8; AWS_XRAY_STACK_CAP], usize)` - Stack buffer and initialized byte length (`74`).
#[inline(always)]
pub(crate) fn format_aws_xray_stack(
    trace_id: TraceId,
    span_id: SpanId,
    sampled: bool,
) -> ([u8; AWS_XRAY_STACK_CAP], usize) {
    let mut hex32: MaybeUninit<[u8; 32]> = MaybeUninit::uninit();
    let mut buf: [u8; AWS_XRAY_STACK_CAP] = [0u8; AWS_XRAY_STACK_CAP];
    let dst: *mut u8 = buf.as_mut_ptr();
    unsafe {
        let hex_ptr: *mut u8 = hex32.as_mut_ptr().cast::<u8>();
        write_hex32_u128(trace_id, hex_ptr);
        copy_nonoverlapping(XRAY_ROOT_PREFIX.as_ptr(), dst, 7);
        copy_nonoverlapping(hex_ptr, dst.add(7), 8);
        dst.add(15).write(b'-');
        copy_nonoverlapping(hex_ptr.add(8), dst.add(16), 24);
        copy_nonoverlapping(XRAY_PARENT_SEP.as_ptr(), dst.add(40), 8);
        write_hex16_u64(span_id, dst.add(48));
        copy_nonoverlapping(XRAY_SAMPLED_SEP.as_ptr(), dst.add(64), 9);
        dst.add(73).write(if sampled { b'1' } else { b'0' });
    }
    (buf, AWS_XRAY_WIRE_LEN)
}

/// Formats a GCP `X-Cloud-Trace-Context` header into a 64-byte stack buffer (`<32hex>/<dec-span>;o=<0|1>`).
///
/// # Arguments
///
/// - `TraceId` - 128-bit trace identifier.
/// - `SpanId` - 64-bit span identifier.
/// - `bool` - Sampling decision.
///
/// # Returns
///
/// - `([u8; GCP_STACK_CAP], usize)` - Stack buffer and initialized byte length.
#[inline(always)]
pub(crate) fn format_gcp_stack(
    trace_id: TraceId,
    span_id: SpanId,
    sampled: bool,
) -> ([u8; GCP_STACK_CAP], usize) {
    let mut dec_buf: [MaybeUninit<u8>; U64_DEC_STACK_CAP] =
        [const { MaybeUninit::uninit() }; U64_DEC_STACK_CAP];
    let dec_start: usize = format_u64_dec_into(span_id, &mut dec_buf);
    let dec_len: usize = U64_DEC_STACK_CAP - dec_start;
    let mut buf: [u8; GCP_STACK_CAP] = [0u8; GCP_STACK_CAP];
    let dst: *mut u8 = buf.as_mut_ptr();
    let suffix: &[u8; 4] = if sampled {
        GCP_OPT_SAMPLED_IN
    } else {
        GCP_OPT_SAMPLED_OUT
    };
    unsafe {
        write_hex32_u128(trace_id, dst);
        dst.add(32).write(b'/');
        copy_nonoverlapping(
            dec_buf.as_ptr().add(dec_start).cast::<u8>(),
            dst.add(33),
            dec_len,
        );
        copy_nonoverlapping(suffix.as_ptr(), dst.add(33 + dec_len), 4);
    }
    (buf, 37 + dec_len)
}

/// Computes a deterministic probabilistic head-based sampling decision using `XxHash3_64` over the 128-bit `trace_id`.
///
/// # Arguments
///
/// - `TraceId` - Non-zero 128-bit trace identifier.
/// - `u16` - Sampling probability in basis points (`0..=10_000`).
///
/// # Returns
///
/// - `bool` - `true` when sampled in.
#[inline(always)]
pub(crate) fn sample_deterministic_bps(trace_id: TraceId, bps: u16) -> bool {
    if bps == 0 {
        return false;
    }
    if bps >= MAX_SAMPLE_RATE_BPS {
        return true;
    }
    let mut hasher: XxHash3_64 = XxHash3_64::default();
    hasher.write(&trace_id.to_be_bytes());
    (hasher.finish() % u64::from(MAX_SAMPLE_RATE_BPS)) < u64::from(bps)
}

/// Borrows the last value of a lowercased request header using compact-map linear scanning.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Request header map.
/// - `&str` - Lowercased header key.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed last header value, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_req_header_back<'a>(
    headers: &'a RequestHeaders,
    lower_key: &str,
) -> Option<&'a str> {
    if headers.is_empty() {
        return None;
    }
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        let kb: &[u8] = lower_key.as_bytes();
        let klen: usize = kb.len();
        for (k, vals) in headers.iter() {
            if k.len() == klen && k.as_bytes() == kb {
                return vals.back().map(String::as_str);
            }
        }
        return None;
    }
    headers
        .get(lower_key)
        .and_then(|vals: &VecDeque<String>| vals.back())
        .map(String::as_str)
}

/// Sets or replaces a single-value request header in place, reusing existing key/value buffers on keep-alive.
///
/// # Arguments
///
/// - `&mut RequestHeaders` - Mutable request header map.
/// - `&str` - Lowercased header name.
/// - `&str` - Header value.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_req_header_reuse(headers: &mut RequestHeaders, name: &str, value: &str) {
    let slot_opt: Option<&mut VecDeque<String>> = if headers.is_empty() {
        None
    } else if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        let nb: &[u8] = name.as_bytes();
        let nlen: usize = nb.len();
        let mut found: Option<&mut VecDeque<String>> = None;
        for (k, vals) in headers.iter_mut() {
            if k.len() == nlen && k.as_bytes() == nb {
                found = Some(vals);
                break;
            }
        }
        found
    } else {
        headers.get_mut(name)
    };
    if let Some(vals) = slot_opt {
        if let Some(first) = vals.front_mut() {
            first.clear();
            first.push_str(value);
            vals.truncate(1);
        } else {
            vals.push_back(value.to_owned());
        }
        return;
    }
    let _: Option<VecDeque<String>> =
        headers.insert(name.to_owned(), VecDeque::from([value.to_owned()]));
}

/// Sets or replaces a single-value response header in place, reusing existing key/value buffers on keep-alive.
///
/// # Arguments
///
/// - `&mut ResponseHeaders` - Mutable response header map.
/// - `&str` - Lowercased header name.
/// - `&str` - Header value.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_resp_header_reuse(headers: &mut ResponseHeaders, name: &str, value: &str) {
    let slot_opt: Option<&mut VecDeque<String>> = if headers.is_empty() {
        None
    } else if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        let nb: &[u8] = name.as_bytes();
        let nlen: usize = nb.len();
        let mut found: Option<&mut VecDeque<String>> = None;
        for (k, vals) in headers.iter_mut() {
            if k.len() == nlen && k.as_bytes() == nb {
                found = Some(vals);
                break;
            }
        }
        found
    } else {
        headers.get_mut(name)
    };
    if let Some(vals) = slot_opt {
        if let Some(first) = vals.front_mut() {
            first.clear();
            first.push_str(value);
            vals.truncate(1);
        } else {
            vals.push_back(value.to_owned());
        }
        return;
    }
    let _: Option<VecDeque<String>> =
        headers.insert(name.to_owned(), VecDeque::from([value.to_owned()]));
}

/// Parses a W3C `traceparent` header (`<2hex-ver>-<32hex-trace>-<16hex-span>-<2hex-flags>`).
///
/// # Arguments
///
/// - `&str` - Raw `traceparent` header value.
///
/// # Returns
///
/// - `Option<ParsedWireTrace>` - Parsed trace context, or `None` if malformed, version `ff`, or all-zero IDs.
#[inline]
pub(crate) fn parse_w3c_traceparent(raw: &str) -> Option<ParsedWireTrace> {
    let trimmed: &[u8] = raw.trim_ascii().as_bytes();
    if trimmed.len() < W3C_TRACEPARENT_LEN
        || trimmed[2] != b'-'
        || trimmed[35] != b'-'
        || trimmed[52] != b'-'
    {
        return None;
    }
    let version: u8 = decode_hex2_lower_u8(trimmed[0], trimmed[1])?;
    if version == 0xFF {
        return None;
    }
    if version == 0 && trimmed.len() != W3C_TRACEPARENT_LEN {
        return None;
    }
    if version > 0 && trimmed.len() > W3C_TRACEPARENT_LEN && trimmed[W3C_TRACEPARENT_LEN] != b'-' {
        return None;
    }
    let trace_id: TraceId = parse_hex_trace_id(&trimmed[3..35], true, false)?;
    let span_id: SpanId = parse_hex_span_id(&trimmed[36..52], true)?;
    let flags: u8 = decode_hex2_lower_u8(trimmed[53], trimmed[54])?;
    Some(ParsedWireTrace {
        trace_id,
        span_id,
        sampled: Some((flags & 0x01) != 0),
        flags,
    })
}

/// Parses a Zipkin B3 single-header (`b3: <trace>-<span_id>[-<sampled>[-<parent>]]`).
///
/// # Arguments
///
/// - `&str` - Raw `b3` header value.
///
/// # Returns
///
/// - `Option<ParsedWireTrace>` - Parsed trace context, or `None` if malformed or all-zero IDs.
#[inline]
pub(crate) fn parse_b3_single(raw: &str) -> Option<ParsedWireTrace> {
    let trimmed: &str = raw.trim_ascii();
    let mut parts: Split<'_, char> = trimmed.split('-');
    let trace_part: &str = parts.next()?;
    let span_part: &str = parts.next()?;
    let trace_id: TraceId = parse_hex_trace_id(trace_part.as_bytes(), false, true)?;
    let span_id: SpanId = parse_hex_span_id(span_part.as_bytes(), false)?;
    let sampled: Option<bool> = match parts.next() {
        None => None,
        Some(flag) => match flag {
            STR_ZERO => Some(false),
            STR_ONE | "d" => Some(true),
            _ => return None,
        },
    };
    if let Some(parent_part) = parts.next() {
        let _: SpanId = parse_hex_span_id(parent_part.as_bytes(), false)?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(ParsedWireTrace {
        trace_id,
        span_id,
        sampled,
        flags: 0,
    })
}

/// Parses Zipkin B3 multi-headers (`X-B3-TraceId`, `X-B3-SpanId`, `X-B3-Sampled`, `X-B3-Flags`).
///
/// # Arguments
///
/// - `&RequestHeaders` - Request headers.
///
/// # Returns
///
/// - `FormatParseResult` - `Absent`, `Parsed`, or `Malformed`.
#[inline]
pub(crate) fn parse_b3_multi(headers: &RequestHeaders) -> FormatParseResult {
    let trace_opt: Option<&str> = find_req_header_back(headers, HEADER_B3_TRACE_ID);
    let span_opt: Option<&str> = find_req_header_back(headers, HEADER_B3_SPAN_ID);
    if trace_opt.is_none() && span_opt.is_none() {
        return FormatParseResult::Absent;
    }
    let (Some(trace_raw), Some(span_raw)) = (trace_opt, span_opt) else {
        return FormatParseResult::Malformed;
    };
    let Some(trace_id) = parse_hex_trace_id(trace_raw.trim_ascii().as_bytes(), false, true) else {
        return FormatParseResult::Malformed;
    };
    let Some(span_id) = parse_hex_span_id(span_raw.trim_ascii().as_bytes(), false) else {
        return FormatParseResult::Malformed;
    };
    let debug_flag: bool = find_req_header_back(headers, HEADER_B3_FLAGS)
        .is_some_and(|v: &str| v.trim_ascii() == STR_ONE);
    let sampled: Option<bool> = if debug_flag {
        Some(true)
    } else if let Some(s_raw) = find_req_header_back(headers, HEADER_B3_SAMPLED) {
        let s: &str = s_raw.trim_ascii();
        if s == STR_ONE || s.eq_ignore_ascii_case(STR_TRUE) {
            Some(true)
        } else if s == STR_ZERO || s.eq_ignore_ascii_case(STR_FALSE) {
            Some(false)
        } else {
            return FormatParseResult::Malformed;
        }
    } else {
        None
    };
    FormatParseResult::Parsed(ParsedWireTrace {
        trace_id,
        span_id,
        sampled,
        flags: 0,
    })
}

/// Parses an AWS X-Ray `X-Amzn-Trace-Id` header (`Root=1-<8hex>-<24hex>[;Parent=<16hex>][;Sampled=<0|1>]`).
///
/// # Arguments
///
/// - `&str` - Raw `X-Amzn-Trace-Id` header value.
///
/// # Returns
///
/// - `Option<ParsedWireTrace>` - Parsed trace context, or `None` if malformed or all-zero IDs.
#[inline]
pub(crate) fn parse_aws_xray(raw: &str) -> Option<ParsedWireTrace> {
    let mut trace_id_opt: Option<TraceId> = None;
    let mut span_id: SpanId = 0;
    let mut sampled: Option<bool> = None;
    for part in raw.split(';') {
        let trimmed: &str = part.trim_ascii();
        if trimmed.is_empty() {
            continue;
        }
        let (key, val): (&str, &str) = trimmed.split_once('=')?;
        let k: &str = key.trim_ascii();
        let v: &str = val.trim_ascii();
        if k.eq_ignore_ascii_case(XRAY_KEY_ROOT) {
            let vb: &[u8] = v.as_bytes();
            if vb.len() != 35 || vb[0] != b'1' || vb[1] != b'-' || vb[10] != b'-' {
                return None;
            }
            let epoch: u32 = decode_hex8_be_u32(&vb[2..10])?;
            let hi_rand: u32 = decode_hex8_be_u32(&vb[11..19])?;
            let lo_rand: u64 = unsafe { decode_hex16_be_u64(vb.as_ptr().add(19), false) }?;
            let hi: u64 = (u64::from(epoch) << 32) | u64::from(hi_rand);
            let combined: u128 = (u128::from(hi) << 64) | u128::from(lo_rand);
            if combined == 0 {
                return None;
            }
            trace_id_opt = Some(combined);
        } else if k.eq_ignore_ascii_case(XRAY_KEY_PARENT) {
            span_id = parse_hex_span_id(v.as_bytes(), false)?;
        } else if k.eq_ignore_ascii_case(XRAY_KEY_SAMPLED) {
            sampled = match v {
                STR_ONE => Some(true),
                STR_ZERO => Some(false),
                _ => return None,
            };
        }
    }
    let trace_id: TraceId = trace_id_opt?;
    Some(ParsedWireTrace {
        trace_id,
        span_id,
        sampled,
        flags: 0,
    })
}

/// Parses a GCP `X-Cloud-Trace-Context` header (`<32hex>/<dec-span-id>[;o=<0|1>]`).
///
/// # Arguments
///
/// - `&str` - Raw `X-Cloud-Trace-Context` header value.
///
/// # Returns
///
/// - `Option<ParsedWireTrace>` - Parsed trace context, or `None` if malformed or all-zero IDs.
#[inline]
pub(crate) fn parse_gcp_cloud_trace(raw: &str) -> Option<ParsedWireTrace> {
    let trimmed: &str = raw.trim_ascii();
    let (trace_part, rest): (&str, &str) = trimmed.split_once('/')?;
    let trace_id: TraceId = parse_hex_trace_id(trace_part.as_bytes(), false, false)?;
    let (span_part, opt_part): (&str, Option<&str>) = match rest.split_once(';') {
        Some((s, o)) => (s, Some(o)),
        None => (rest, None),
    };
    let span_id: SpanId = parse_u64_dec(span_part.as_bytes())?;
    if span_id == 0 {
        return None;
    }
    let sampled: Option<bool> = match opt_part {
        None => None,
        Some(opts) => {
            let mut found: Option<bool> = None;
            for item in opts.split(';') {
                let t: &str = item.trim_ascii();
                if let Some((k, v)) = t.split_once('=')
                    && k.trim_ascii().eq_ignore_ascii_case("o")
                {
                    found = match v.trim_ascii() {
                        STR_ONE => Some(true),
                        STR_ZERO => Some(false),
                        _ => return None,
                    };
                }
            }
            found
        }
    };
    Some(ParsedWireTrace {
        trace_id,
        span_id,
        sampled,
        flags: 0,
    })
}

/// Parses Datadog tracing headers (`x-datadog-trace-id`, `x-datadog-parent-id`, `x-datadog-sampling-priority`).
///
/// # Arguments
///
/// - `&RequestHeaders` - Request headers.
///
/// # Returns
///
/// - `FormatParseResult` - `Absent`, `Parsed`, or `Malformed`.
#[inline]
pub(crate) fn parse_datadog(headers: &RequestHeaders) -> FormatParseResult {
    let trace_opt: Option<&str> = find_req_header_back(headers, HEADER_DATADOG_TRACE_ID);
    let parent_opt: Option<&str> = find_req_header_back(headers, HEADER_DATADOG_PARENT_ID);
    if trace_opt.is_none() && parent_opt.is_none() {
        return FormatParseResult::Absent;
    }
    let (Some(trace_raw), Some(parent_raw)) = (trace_opt, parent_opt) else {
        return FormatParseResult::Malformed;
    };
    let Some(trace_lo) = parse_u64_dec(trace_raw.trim_ascii().as_bytes()) else {
        return FormatParseResult::Malformed;
    };
    let Some(span_id) = parse_u64_dec(parent_raw.trim_ascii().as_bytes()) else {
        return FormatParseResult::Malformed;
    };
    if trace_lo == 0 || span_id == 0 {
        return FormatParseResult::Malformed;
    }
    let sampled: Option<bool> =
        if let Some(prio_raw) = find_req_header_back(headers, HEADER_DATADOG_SAMPLING_PRIORITY) {
            let Some(prio) = parse_i64_dec(prio_raw.trim_ascii().as_bytes()) else {
                return FormatParseResult::Malformed;
            };
            Some(prio > 0)
        } else {
            None
        };
    FormatParseResult::Parsed(ParsedWireTrace {
        trace_id: u128::from(trace_lo),
        span_id,
        sampled,
        flags: 0,
    })
}

/// Merges an optional vendor entry into an existing `tracestate` header, deduplicating keys and clamping members and total bytes.
///
/// # Arguments
///
/// - `Option<&str>` - Existing inbound `tracestate` header value.
/// - `Option<&(Box<str>, Box<str>)>` - Optional `(vendor_key, "vendor_key=vendor_val")` entry to prepend.
/// - `usize` - Maximum list members retained (`>= 1`).
/// - `usize` - Maximum total bytes retained (`>= 1`).
///
/// # Returns
///
/// - `Option<String>` - Merged and clamped `tracestate`, or `None` when empty.
#[inline]
pub(crate) fn merge_and_clamp_tracestate(
    existing: Option<&str>,
    vendor_entry: Option<&(Box<str>, Box<str>)>,
    max_members: usize,
    max_bytes: usize,
) -> Option<String> {
    if existing.is_none() && vendor_entry.is_none() {
        return None;
    }
    let mut out: String = String::with_capacity(max_bytes.min(256));
    let mut member_count: usize = 0;
    let vendor_key: Option<&str> = vendor_entry.map(|(k, _): &(Box<str>, Box<str>)| k.as_ref());
    if let Some((_, kv)) = vendor_entry
        && kv.len() <= max_bytes
    {
        out.push_str(kv);
        member_count = 1;
    }
    if let Some(raw) = existing {
        for member in raw.split(',') {
            if member_count >= max_members {
                break;
            }
            let trimmed: &str = member.trim_ascii();
            let Some((key, val)) = trimmed.split_once('=') else {
                continue;
            };
            let k: &str = key.trim_ascii();
            let v: &str = val.trim_ascii();
            if k.is_empty() || v.is_empty() || vendor_key == Some(k) {
                continue;
            }
            let sep_len: usize = usize::from(!out.is_empty());
            let entry_len: usize = k.len() + 1 + v.len();
            if out.len() + sep_len + entry_len > max_bytes {
                break;
            }
            if sep_len == 1 {
                out.push(',');
            }
            out.push_str(k);
            out.push('=');
            out.push_str(v);
            member_count += 1;
        }
    }
    (!out.is_empty()).then_some(out)
}

/// Inserts a fresh [`TraceContextSummary`] attribute slot on the first request of a connection.
///
/// # Arguments
///
/// - `&mut HashMap<String, ArcAnySendSync>` - Mutable context attribute map.
/// - `TraceContextSummary` - Resolved trace summary.
#[cold]
#[inline(never)]
fn insert_trace_summary(attrs: &mut HashMap<String, ArcAnySendSync>, summary: TraceContextSummary) {
    let _: Option<ArcAnySendSync> = attrs.insert(
        ATTR_TRACE_CONTEXT_BRIDGE_MAP_KEY.to_owned(),
        Arc::new(summary),
    );
}

/// Stores `summary` in `ctx`, reusing any existing unique `Arc` slot on keep-alive connections and bypassing SipHash on compact maps.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `TraceContextSummary` - Resolved trace summary.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn put_trace_summary(ctx: &mut Context, summary: TraceContextSummary) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if !attrs.is_empty() {
        let slot_opt: Option<&mut ArcAnySendSync> = if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
            let kb: &[u8] = ATTR_TRACE_CONTEXT_BRIDGE_MAP_KEY.as_bytes();
            let klen: usize = kb.len();
            let mut found: Option<&mut ArcAnySendSync> = None;
            for (k, v) in attrs.iter_mut() {
                if k.len() == klen && k.as_bytes() == kb {
                    found = Some(v);
                    break;
                }
            }
            found
        } else {
            attrs.get_mut(ATTR_TRACE_CONTEXT_BRIDGE_MAP_KEY)
        };
        if let Some(slot) = slot_opt {
            if let Some(any_mut) = Arc::get_mut(slot)
                && let Some(existing) = any_mut.downcast_mut::<TraceContextSummary>()
            {
                *existing = summary;
                return;
            }
            *slot = Arc::new(summary);
            return;
        }
    }
    insert_trace_summary(attrs, summary);
}

/// Borrows the resolved [`TraceContextSummary`] from `ctx` without cloning or SipHash on compact maps.
///
/// # Arguments
///
/// - `&Context` - Active Hyperlane request context.
///
/// # Returns
///
/// - `Option<&TraceContextSummary>` - Borrowed trace summary, if attached.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn get_trace_summary_ref(ctx: &Context) -> Option<&TraceContextSummary> {
    let attrs: &HashMap<String, ArcAnySendSync> = ctx.get_attributes();
    if attrs.is_empty() {
        return None;
    }
    let slot: &ArcAnySendSync = if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        let kb: &[u8] = ATTR_TRACE_CONTEXT_BRIDGE_MAP_KEY.as_bytes();
        let klen: usize = kb.len();
        let mut found: Option<&ArcAnySendSync> = None;
        for (k, v) in attrs.iter() {
            if k.len() == klen && k.as_bytes() == kb {
                found = Some(v);
                break;
            }
        }
        found?
    } else {
        attrs.get(ATTR_TRACE_CONTEXT_BRIDGE_MAP_KEY)?
    };
    slot.downcast_ref::<TraceContextSummary>()
}
