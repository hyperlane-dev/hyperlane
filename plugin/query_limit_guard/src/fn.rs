use super::*;

/// Returns the calling worker thread's cache-line-aligned telemetry stripe index in `0..TELEMETRY_STRIPE_COUNT`.
///
/// # Returns
///
/// - `usize` - Worker-local stripe slot index.
#[inline(always)]
pub(crate) fn current_stripe_idx() -> usize {
    THREAD_TELEMETRY_STRIPE.with(|idx: &usize| *idx)
}

/// Computes a fast 64-bit `XxHash3_64` hash over `bytes` with zero allocation.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
///
/// # Returns
///
/// - `u64` - 64-bit `XxHash3_64` digest.
#[inline(always)]
pub(crate) fn hash_key_xxh3(bytes: &[u8]) -> u64 {
    let mut hasher: XxHash3_64 = XxHash3_64::default();
    hasher.write(bytes);
    hasher.finish()
}

/// Marks `byte` in a 256-bit four-word lookup mask.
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
pub(crate) fn mask256_contains(mask: &[u64; 4], byte: u8) -> bool {
    (mask[(byte >> 6) as usize] & (1u64 << (byte & 63))) != 0
}

/// Maps a byte length into its saturating 64-bit length bitmask bit (`0..=63`).
///
/// # Arguments
///
/// - `usize` - Byte length.
///
/// # Returns
///
/// - `u64` - Single-bit length mask.
#[inline(always)]
pub(crate) fn len_bit(len: usize) -> u64 {
    1u64 << (len.min(63) as u32)
}

/// Checks whether `bytes` contains any forbidden ASCII control character (`< 0x20` or `0x7F`) using SIMD or SWAR.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
///
/// # Returns
///
/// - `bool` - `true` when any control byte is present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn has_ctl_simd(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: NEON is mandatory on `aarch64` and every 16-byte load stays within `0..len`.
            unsafe {
                let vspace: uint8x16_t = vdupq_n_u8(BYTE_SPACE);
                let vdel: uint8x16_t = vdupq_n_u8(BYTE_DEL);
                let mut idx: usize = 0;
                while idx + 16 < len {
                    let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                    let bad: uint8x16_t = vorrq_u8(vcltq_u8(chunk, vspace), vceqq_u8(chunk, vdel));
                    if vmaxvq_u8(bad) != 0 {
                        return true;
                    }
                    idx += 16;
                }
                let tail: uint8x16_t = vld1q_u8(ptr.add(len - 16));
                let bad: uint8x16_t = vorrq_u8(vcltq_u8(tail, vspace), vceqq_u8(tail, vdel));
                return vmaxvq_u8(bad) != 0;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: SSE2 is mandatory on `x86_64` and every 16-byte load stays within `0..len`.
            unsafe {
                let vzero: __m128i = _mm_set1_epi8(0);
                let vspace: __m128i = _mm_set1_epi8(BYTE_SPACE as i8);
                let vdel: __m128i = _mm_set1_epi8(BYTE_DEL as i8);
                let mut idx: usize = 0;
                while idx + 16 < len {
                    let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                    let lt_sp: __m128i = _mm_andnot_si128(
                        _mm_cmplt_epi8(chunk, vzero),
                        _mm_cmplt_epi8(chunk, vspace),
                    );
                    let bad: __m128i = _mm_or_si128(lt_sp, _mm_cmpeq_epi8(chunk, vdel));
                    if _mm_movemask_epi8(bad) != 0 {
                        return true;
                    }
                    idx += 16;
                }
                let tail: __m128i = _mm_loadu_si128(ptr.add(len - 16).cast::<__m128i>());
                let lt_sp: __m128i =
                    _mm_andnot_si128(_mm_cmplt_epi8(tail, vzero), _mm_cmplt_epi8(tail, vspace));
                let bad: __m128i = _mm_or_si128(lt_sp, _mm_cmpeq_epi8(tail, vdel));
                return _mm_movemask_epi8(bad) != 0;
            }
        }
    }
    has_ctl_swar(bytes)
}

/// Portable 8-byte SWAR fallback detecting any control byte (`< 0x20` or `0x7F`).
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
///
/// # Returns
///
/// - `bool` - `true` when any control byte is present.
#[inline]
pub(crate) fn has_ctl_swar(bytes: &[u8]) -> bool {
    let mut i: usize = 0;
    let len: usize = bytes.len();
    while i + 8 <= len {
        let word: u64 = u64::from_ne_bytes([
            bytes[i],
            bytes[i + 1],
            bytes[i + 2],
            bytes[i + 3],
            bytes[i + 4],
            bytes[i + 5],
            bytes[i + 6],
            bytes[i + 7],
        ]);
        let low_ctl: u64 = word.wrapping_sub(0x2020_2020_2020_2020) & !word & 0x8080_8080_8080_8080;
        let xdel: u64 = word ^ 0x7F7F_7F7F_7F7F_7F7F;
        let has_del: u64 = xdel.wrapping_sub(0x0101_0101_0101_0101) & !xdel & 0x8080_8080_8080_8080;
        if (low_ctl | has_del) != 0 {
            return true;
        }
        i += 8;
    }
    while i < len {
        let b: u8 = bytes[i];
        if b < BYTE_SPACE || b == BYTE_DEL {
            return true;
        }
        i += 1;
    }
    false
}

/// Scans `bytes` using 16-byte SIMD (NEON / SSE2 / SSSE3) or scalar LUT for the first query hazard (`< 0x20`, `0x7F`, `%`, `[`, `]`).
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
///
/// # Returns
///
/// - `usize` - Byte offset of the first hazard byte, or `bytes.len()` when clean.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_query_hazard_simd(bytes: &[u8]) -> usize {
    let len: usize = bytes.len();
    let mut idx: usize = 0;
    #[cfg(target_arch = "aarch64")]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: NEON is mandatory on `aarch64` and every load stays within `0..len`.
            unsafe {
                let vspace: uint8x16_t = vdupq_n_u8(BYTE_SPACE);
                let vdel: uint8x16_t = vdupq_n_u8(BYTE_DEL);
                let vpct: uint8x16_t = vdupq_n_u8(BYTE_PERCENT);
                let vlb: uint8x16_t = vdupq_n_u8(BYTE_LBRACKET);
                let vrb: uint8x16_t = vdupq_n_u8(BYTE_RBRACKET);
                while idx + 16 <= len {
                    let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                    let m1: uint8x16_t = vorrq_u8(vcltq_u8(chunk, vspace), vceqq_u8(chunk, vdel));
                    let m2: uint8x16_t = vorrq_u8(vceqq_u8(chunk, vpct), vceqq_u8(chunk, vlb));
                    let m: uint8x16_t = vorrq_u8(vorrq_u8(m1, m2), vceqq_u8(chunk, vrb));
                    let nib: u64 = vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(m), 4)),
                        0,
                    );
                    if nib != 0 {
                        return idx + ((nib.trailing_zeros() >> 2) as usize);
                    }
                    idx += 16;
                }
            }
        }
    }
    #[cfg(all(target_arch = "x86_64", target_feature = "ssse3"))]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: SSSE3 is enabled at compile time and every load stays within `0..len`.
            unsafe {
                let vzero: __m128i = _mm_set1_epi8(0);
                let vspace: __m128i = _mm_set1_epi8(BYTE_SPACE as i8);
                let v0f: __m128i = _mm_set1_epi8(0x0F);
                let lo_lut: __m128i = _mm_setr_epi8(0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 2, 0, 2, 0, 4);
                let hi_lut: __m128i = _mm_setr_epi8(0, 0, 1, 0, 0, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0);
                while idx + 16 <= len {
                    let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                    let lt_sp: __m128i = _mm_andnot_si128(
                        _mm_cmplt_epi8(chunk, vzero),
                        _mm_cmplt_epi8(chunk, vspace),
                    );
                    let lo: __m128i = _mm_and_si128(chunk, v0f);
                    let hi: __m128i = _mm_and_si128(_mm_srli_epi16(chunk, 4), v0f);
                    let spec_hit: __m128i =
                        _mm_and_si128(_mm_shuffle_epi8(lo_lut, lo), _mm_shuffle_epi8(hi_lut, hi));
                    let spec_mask: __m128i =
                        _mm_andnot_si128(_mm_cmpeq_epi8(spec_hit, vzero), _mm_set1_epi8(-1));
                    let mask: i32 = _mm_movemask_epi8(_mm_or_si128(lt_sp, spec_mask));
                    if mask != 0 {
                        return idx + (mask.trailing_zeros() as usize);
                    }
                    idx += 16;
                }
            }
        }
    }
    #[cfg(all(target_arch = "x86_64", not(target_feature = "ssse3")))]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: SSE2 is mandatory on `x86_64` and every load stays within `0..len`.
            unsafe {
                let vzero: __m128i = _mm_set1_epi8(0);
                let vspace: __m128i = _mm_set1_epi8(BYTE_SPACE as i8);
                let vdel: __m128i = _mm_set1_epi8(BYTE_DEL as i8);
                let vpct: __m128i = _mm_set1_epi8(BYTE_PERCENT as i8);
                let vlb: __m128i = _mm_set1_epi8(BYTE_LBRACKET as i8);
                let vrb: __m128i = _mm_set1_epi8(BYTE_RBRACKET as i8);
                while idx + 16 <= len {
                    let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                    let lt_sp: __m128i = _mm_andnot_si128(
                        _mm_cmplt_epi8(chunk, vzero),
                        _mm_cmplt_epi8(chunk, vspace),
                    );
                    let m1: __m128i = _mm_or_si128(lt_sp, _mm_cmpeq_epi8(chunk, vdel));
                    let m2: __m128i =
                        _mm_or_si128(_mm_cmpeq_epi8(chunk, vpct), _mm_cmpeq_epi8(chunk, vlb));
                    let m: __m128i = _mm_or_si128(_mm_or_si128(m1, m2), _mm_cmpeq_epi8(chunk, vrb));
                    let mask: i32 = _mm_movemask_epi8(m);
                    if mask != 0 {
                        return idx + (mask.trailing_zeros() as usize);
                    }
                    idx += 16;
                }
            }
        }
    }
    while idx < len {
        if QUERY_HAZARD_LUT[bytes[idx] as usize] != 0 {
            return idx;
        }
        idx += 1;
    }
    len
}

/// Scans `bytes` using 16-byte SIMD (NEON / SSE2 / SSSE3) or scalar LUT for the first raw query delimiter (`&`, `=`) or hazard (`< 0x20`, `0x7F`, `%`, `[`, `]`).
///
/// # Arguments
///
/// - `&[u8]` - Raw query string bytes.
///
/// # Returns
///
/// - `usize` - Byte offset of the first delimiter or hazard byte, or `bytes.len()` when clean.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_query_special_simd(bytes: &[u8]) -> usize {
    let len: usize = bytes.len();
    let mut idx: usize = 0;
    #[cfg(target_arch = "aarch64")]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: NEON is mandatory on `aarch64` and every load stays within `0..len`.
            unsafe {
                let vspace: uint8x16_t = vdupq_n_u8(BYTE_SPACE);
                let vdel: uint8x16_t = vdupq_n_u8(BYTE_DEL);
                let vamp: uint8x16_t = vdupq_n_u8(BYTE_AMP);
                let veq: uint8x16_t = vdupq_n_u8(BYTE_EQ);
                let vpct: uint8x16_t = vdupq_n_u8(BYTE_PERCENT);
                let vlb: uint8x16_t = vdupq_n_u8(BYTE_LBRACKET);
                let vrb: uint8x16_t = vdupq_n_u8(BYTE_RBRACKET);
                while idx + 16 <= len {
                    let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                    let m1: uint8x16_t = vorrq_u8(vcltq_u8(chunk, vspace), vceqq_u8(chunk, vdel));
                    let m2: uint8x16_t = vorrq_u8(vceqq_u8(chunk, vamp), vceqq_u8(chunk, veq));
                    let m3: uint8x16_t = vorrq_u8(vceqq_u8(chunk, vpct), vceqq_u8(chunk, vlb));
                    let m: uint8x16_t =
                        vorrq_u8(vorrq_u8(m1, m2), vorrq_u8(m3, vceqq_u8(chunk, vrb)));
                    let nib: u64 = vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(m), 4)),
                        0,
                    );
                    if nib != 0 {
                        return idx + ((nib.trailing_zeros() >> 2) as usize);
                    }
                    idx += 16;
                }
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: SSE2 is mandatory on `x86_64` and every load stays within `0..len`.
            unsafe {
                let vzero: __m128i = _mm_set1_epi8(0);
                let vspace: __m128i = _mm_set1_epi8(BYTE_SPACE as i8);
                let vdel: __m128i = _mm_set1_epi8(BYTE_DEL as i8);
                let vamp: __m128i = _mm_set1_epi8(BYTE_AMP as i8);
                let veq: __m128i = _mm_set1_epi8(BYTE_EQ as i8);
                let vpct: __m128i = _mm_set1_epi8(BYTE_PERCENT as i8);
                let vlb: __m128i = _mm_set1_epi8(BYTE_LBRACKET as i8);
                let vrb: __m128i = _mm_set1_epi8(BYTE_RBRACKET as i8);
                while idx + 16 <= len {
                    let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                    let lt_sp: __m128i = _mm_andnot_si128(
                        _mm_cmplt_epi8(chunk, vzero),
                        _mm_cmplt_epi8(chunk, vspace),
                    );
                    let m1: __m128i = _mm_or_si128(lt_sp, _mm_cmpeq_epi8(chunk, vdel));
                    let m2: __m128i =
                        _mm_or_si128(_mm_cmpeq_epi8(chunk, vamp), _mm_cmpeq_epi8(chunk, veq));
                    let m3: __m128i =
                        _mm_or_si128(_mm_cmpeq_epi8(chunk, vpct), _mm_cmpeq_epi8(chunk, vlb));
                    let m: __m128i = _mm_or_si128(
                        _mm_or_si128(m1, m2),
                        _mm_or_si128(m3, _mm_cmpeq_epi8(chunk, vrb)),
                    );
                    let mask: i32 = _mm_movemask_epi8(m);
                    if mask != 0 {
                        return idx + (mask.trailing_zeros() as usize);
                    }
                    idx += 16;
                }
            }
        }
    }
    while idx < len {
        if QUERY_SPECIAL_LUT[bytes[idx] as usize] != 0 {
            return idx;
        }
        idx += 1;
    }
    len
}

/// Validates a query parameter key for control characters, malformed `%XX` escapes, and bracket nesting depth (`a[b][c]`).
///
/// # Arguments
///
/// - `&[u8]` - Parameter key bytes.
/// - `bool` - Whether control characters (`< 0x20` or `0x7F`) are rejected.
/// - `bool` - Whether malformed `%XX` sequences are rejected.
/// - `usize` - Maximum allowed bracket nesting depth (`0` = unlimited).
///
/// # Returns
///
/// - `Result<usize, QueryLimitGuardViolation>` - Observed bracket nesting depth or violation.
#[inline]
pub(crate) fn inspect_key_hazards(
    bytes: &[u8],
    check_ctl: bool,
    check_pct: bool,
    max_depth: usize,
) -> Result<usize, QueryLimitGuardViolation> {
    let len: usize = bytes.len();
    let mut pos: usize = find_query_hazard_simd(bytes);
    if pos == len {
        return Ok(0);
    }
    let mut depth: usize = 0;
    while pos < len {
        let b: u8 = bytes[pos];
        if b < BYTE_SPACE || b == BYTE_DEL {
            if check_ctl {
                return Err(QueryLimitGuardViolation::ControlCharDetected);
            }
            pos += 1;
        } else if b == BYTE_PERCENT {
            if check_pct
                && (pos + 2 >= len
                    || HEX_DIGIT_LUT[bytes[pos + 1] as usize] == 0
                    || HEX_DIGIT_LUT[bytes[pos + 2] as usize] == 0)
            {
                return Err(QueryLimitGuardViolation::MalformedPercentEncoding);
            }
            pos += 1;
        } else if b == BYTE_LBRACKET {
            depth += 1;
            if max_depth > 0 && depth > max_depth {
                return Err(QueryLimitGuardViolation::NestingDepthExceeded);
            }
            pos += 1;
        } else {
            pos += 1;
        }
        if pos < len {
            let step: usize = find_query_hazard_simd(&bytes[pos..]);
            pos += step;
        }
    }
    Ok(depth)
}

/// Validates a query parameter value for control characters and malformed `%XX` escape sequences.
///
/// # Arguments
///
/// - `&[u8]` - Parameter value bytes.
/// - `bool` - Whether control characters (`< 0x20` or `0x7F`) are rejected.
/// - `bool` - Whether malformed `%XX` sequences are rejected.
///
/// # Returns
///
/// - `Result<(), QueryLimitGuardViolation>` - `Ok(())` when safe, or detected smuggling violation.
#[inline]
pub(crate) fn inspect_value_hazards(
    bytes: &[u8],
    check_ctl: bool,
    check_pct: bool,
) -> Result<(), QueryLimitGuardViolation> {
    if !check_ctl && !check_pct {
        return Ok(());
    }
    if !check_pct {
        if has_ctl_simd(bytes) {
            return Err(QueryLimitGuardViolation::ControlCharDetected);
        }
        return Ok(());
    }
    let len: usize = bytes.len();
    let mut pos: usize = find_query_hazard_simd(bytes);
    while pos < len {
        let b: u8 = bytes[pos];
        if b < BYTE_SPACE || b == BYTE_DEL {
            if check_ctl {
                return Err(QueryLimitGuardViolation::ControlCharDetected);
            }
        } else if b == BYTE_PERCENT
            && (pos + 2 >= len
                || HEX_DIGIT_LUT[bytes[pos + 1] as usize] == 0
                || HEX_DIGIT_LUT[bytes[pos + 2] as usize] == 0)
        {
            return Err(QueryLimitGuardViolation::MalformedPercentEncoding);
        }
        pos += 1;
        if pos < len {
            let step: usize = find_query_hazard_simd(&bytes[pos..]);
            pos += step;
        }
    }
    Ok(())
}

/// Validates and normalizes a `/`-anchored path pattern by trimming trailing slashes (preserving `"/"`).
///
/// # Arguments
///
/// - `&str` - Raw configured path or prefix.
///
/// # Returns
///
/// - `QueryLimitGuardResult<String>` - Normalized path or [`QueryLimitGuardError::InvalidPath`].
pub(crate) fn normalize_path(raw: &str) -> QueryLimitGuardResult<String> {
    let trimmed: &str = raw.trim();
    if trimmed.is_empty() || !trimmed.starts_with('/') || has_ctl_simd(trimmed.as_bytes()) {
        return Err(QueryLimitGuardError::InvalidPath(raw.to_owned()));
    }
    let stripped: &str = trimmed.trim_end_matches('/');
    if stripped.is_empty() {
        Ok(ROOT_SLASH.to_owned())
    } else {
        Ok(stripped.to_owned())
    }
}

/// Validates a configured query key name (non-empty and control-character-free).
///
/// # Arguments
///
/// - `&str` - Raw configured parameter key name.
///
/// # Returns
///
/// - `QueryLimitGuardResult<String>` - Validated key string or [`QueryLimitGuardError::InvalidKey`].
pub(crate) fn validate_key_name(raw: &str) -> QueryLimitGuardResult<String> {
    if raw.is_empty() || has_ctl_simd(raw.as_bytes()) {
        return Err(QueryLimitGuardError::InvalidKey(raw.to_owned()));
    }
    Ok(raw.to_owned())
}

/// Compiles a list of deduplicated strings into a compact linear slice or `HashSetXxHash3_64` lookup set.
///
/// # Arguments
///
/// - `Vec<String>` - Validated strings.
///
/// # Returns
///
/// - `CompiledStringSet` - `(linear_small, hash_set_opt)`.
pub(crate) fn compile_string_set(items: Vec<String>) -> CompiledStringSet {
    let mut dedup: Vec<String> = Vec::with_capacity(items.len());
    let mut seen: HashSetXxHash3_64<String> = HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
    for item in items {
        if seen.insert(item.clone()) {
            dedup.push(item);
        }
    }
    if dedup.len() <= LINEAR_SET_THRESHOLD {
        let small: Box<[Box<str>]> = dedup
            .into_iter()
            .map(String::into_boxed_str)
            .collect::<Vec<Box<str>>>()
            .into_boxed_slice();
        (small, None)
    } else {
        (Box::new([]), Some(seen))
    }
}

/// Checks whether `needle` exists in a compiled linear-or-hashed string set.
///
/// # Arguments
///
/// - `&[Box<str>]` - Small linear slice.
/// - `&Option<HashSetXxHash3_64<String>>` - Optional hash set when count exceeds [`LINEAR_SET_THRESHOLD`].
/// - `&str` - Candidate string to look up.
///
/// # Returns
///
/// - `bool` - `true` when present.
#[inline]
pub(crate) fn string_set_contains(
    small: &[Box<str>],
    set_opt: &Option<HashSetXxHash3_64<String>>,
    needle: &str,
) -> bool {
    if let Some(set) = set_opt {
        return set.contains(needle);
    }
    let nlen: usize = needle.len();
    for entry in small {
        if entry.len() == nlen && entry.as_ref() == needle {
            return true;
        }
    }
    false
}

/// Builds a 256-bit first-byte prefilter mask and root flag over normalized `/`-anchored prefixes.
///
/// # Arguments
///
/// - `&[Box<str>]` - Normalized path prefixes.
///
/// # Returns
///
/// - `PrefixFilterMask` - `(first_byte_mask, has_root_entry)`.
pub(crate) fn build_prefix_mask(prefixes: &[Box<str>]) -> PrefixFilterMask {
    let mut mask: [u64; 4] = [0u64; 4];
    let mut has_root: bool = false;
    for prefix in prefixes {
        let bytes: &[u8] = prefix.as_bytes();
        if bytes.len() == 1 {
            has_root = true;
        } else {
            mask256_set(&mut mask, bytes[1]);
        }
    }
    (mask, has_root)
}

/// Reports whether `path` matches a normalized `prefix` on a segment boundary (`/` or exact length).
///
/// # Arguments
///
/// - `&str` - Incoming request path.
/// - `&str` - Normalized path prefix.
///
/// # Returns
///
/// - `bool` - `true` when matched.
#[inline(always)]
pub(crate) fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    let p_bytes: &[u8] = prefix.as_bytes();
    let plen: usize = p_bytes.len();
    if plen == 1 {
        return true;
    }
    let path_bytes: &[u8] = path.as_bytes();
    if path_bytes.len() < plen {
        return false;
    }
    if path_bytes.len() > plen && path_bytes[plen] != BYTE_SLASH {
        return false;
    }
    if path_bytes[plen - 1] != p_bytes[plen - 1] {
        return false;
    }
    &path_bytes[..plen] == p_bytes
}

/// Maps a [`QueryLimitGuardViolation`] to its HTTP status code and structured JSON error body.
///
/// # Arguments
///
/// - `QueryLimitGuardViolation` - Detected violation.
///
/// # Returns
///
/// - `RejectionMeta` - `(status_code, json_body)`.
#[inline(always)]
pub(crate) fn violation_meta(violation: QueryLimitGuardViolation) -> RejectionMeta {
    match violation {
        QueryLimitGuardViolation::QueryTooLong => (HttpStatus::URITooLong.code(), BODY_414_JSON),
        QueryLimitGuardViolation::KeyTooLong
        | QueryLimitGuardViolation::ValueTooLong
        | QueryLimitGuardViolation::ControlCharDetected
        | QueryLimitGuardViolation::MalformedPercentEncoding => {
            (HttpStatus::BadRequest.code(), BODY_400_JSON)
        }
        QueryLimitGuardViolation::TooManyParams
        | QueryLimitGuardViolation::NestingDepthExceeded
        | QueryLimitGuardViolation::DuplicateKeyRejected
        | QueryLimitGuardViolation::ForbiddenKeyDetected
        | QueryLimitGuardViolation::MissingRequiredKey => {
            (HttpStatus::UnprocessableEntity.code(), BODY_422_JSON)
        }
    }
}

/// Maps a [`QueryLimitGuardAction`] to its canonical `X-Query-Guard-Status` header string.
///
/// # Arguments
///
/// - `QueryLimitGuardAction` - Guard verdict.
///
/// # Returns
///
/// - `&'static str` - Lowercased status token.
#[inline(always)]
pub(crate) fn action_status_str(action: QueryLimitGuardAction) -> &'static str {
    match action {
        QueryLimitGuardAction::Allowed => STATUS_HEADER_ALLOWED,
        QueryLimitGuardAction::Monitored => STATUS_HEADER_MONITORED,
        QueryLimitGuardAction::Rejected => STATUS_HEADER_REJECTED,
        QueryLimitGuardAction::Bypassed => STATUS_HEADER_BYPASSED,
    }
}

/// Pre-bakes a frozen HTTP/1.1 rejection wire frame (full or `HEAD`) with optional `X-Query-Guard-Status: rejected`.
///
/// # Arguments
///
/// - `&str` - HTTP/1.1 status line.
/// - `&str` - Structured JSON body string.
/// - `bool` - Whether to include `X-Query-Guard-Status: rejected`.
/// - `bool` - Whether to omit the body (`HEAD` response).
///
/// # Returns
///
/// - `Box<[u8]>` - Immutable pre-serialized wire frame.
pub(crate) fn bake_wire_frame(
    status_line: &str,
    body: &str,
    emit_status_header: bool,
    is_head: bool,
) -> Box<[u8]> {
    let body_len_str: String = body.len().to_string();
    let mut buf: Vec<u8> = Vec::with_capacity(192 + body.len());
    buf.extend_from_slice(status_line.as_bytes());
    buf.extend_from_slice(WIRE_HEADER_CONTENT_TYPE.as_bytes());
    buf.extend_from_slice(REJECT_CONTENT_TYPE.as_bytes());
    buf.extend_from_slice(WIRE_HEADER_CONTENT_LENGTH.as_bytes());
    buf.extend_from_slice(body_len_str.as_bytes());
    if emit_status_header {
        buf.extend_from_slice(WIRE_HEADER_GUARD_STATUS.as_bytes());
    }
    buf.extend_from_slice(WIRE_HEADER_KEEP_ALIVE.as_bytes());
    if !is_head {
        buf.extend_from_slice(body.as_bytes());
    }
    buf.into_boxed_slice()
}

/// Cold-path insertion of [`QueryLimitSummary`] into `attrs` when no keep-alive slot exists.
///
/// # Arguments
///
/// - `&mut HashMap<String, ArcAnySendSync>` - Mutable request attribute map.
/// - `QueryLimitSummary` - Summary value to insert.
#[cold]
#[inline(never)]
fn insert_summary_cold(attrs: &mut HashMap<String, ArcAnySendSync>, summary: QueryLimitSummary) {
    let _: Option<ArcAnySendSync> =
        attrs.insert(ATTR_MAP_KEY_SUMMARY.to_owned(), Arc::new(summary));
}

/// Stores [`QueryLimitSummary`] in `ctx`, mutating any unique existing keep-alive `Arc` slot in place.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `QueryLimitSummary` - Summary value to store.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn store_summary_reuse(ctx: &mut Context, summary: QueryLimitSummary) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let slot_opt: Option<&mut ArcAnySendSync> = if attrs.is_empty() {
        None
    } else if attrs.len() <= SMALL_MAP_LIMIT {
        let key_len: usize = ATTR_MAP_KEY_SUMMARY.len();
        let mut found: Option<&mut ArcAnySendSync> = None;
        for (k, v) in attrs.iter_mut() {
            if k.len() == key_len && k.as_str() == ATTR_MAP_KEY_SUMMARY {
                found = Some(v);
                break;
            }
        }
        found
    } else {
        attrs.get_mut(ATTR_MAP_KEY_SUMMARY)
    };
    if let Some(slot) = slot_opt {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<QueryLimitSummary>()
        {
            *existing = summary;
            return;
        }
        *slot = Arc::new(summary);
        return;
    }
    insert_summary_cold(attrs, summary);
}

/// Reads the [`QueryLimitSummary`] attached to `ctx`, avoiding hashing on compact attribute maps.
///
/// # Arguments
///
/// - `&Context` - Active request context.
///
/// # Returns
///
/// - `Option<QueryLimitSummary>` - Stored summary when present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn read_summary(ctx: &Context) -> Option<QueryLimitSummary> {
    let attrs: &HashMap<String, ArcAnySendSync> = ctx.get_attributes();
    if attrs.is_empty() {
        return None;
    }
    if attrs.len() <= SMALL_MAP_LIMIT {
        let key_len: usize = ATTR_MAP_KEY_SUMMARY.len();
        for (k, v) in attrs.iter() {
            if k.len() == key_len && k.as_str() == ATTR_MAP_KEY_SUMMARY {
                return v.downcast_ref::<QueryLimitSummary>().copied();
            }
        }
        return None;
    }
    attrs
        .get(ATTR_MAP_KEY_SUMMARY)
        .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<QueryLimitSummary>())
        .copied()
}

/// Stashes or updates a pending HTTP/1.1 rejection marker in `ctx` for async wire flushing.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `QueryLimitGuardViolation` - Detected violation selecting the frozen wire frame.
#[cold]
#[inline(never)]
pub(crate) fn stash_reject_pending(ctx: &mut Context, violation: QueryLimitGuardViolation) {
    let marker: QueryLimitRejectPending = QueryLimitRejectPending {
        pending: true,
        violation,
    };
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let slot_opt: Option<&mut ArcAnySendSync> = if attrs.len() <= SMALL_MAP_LIMIT {
        let key_len: usize = ATTR_MAP_KEY_REJECT_PENDING.len();
        let mut found: Option<&mut ArcAnySendSync> = None;
        for (k, v) in attrs.iter_mut() {
            if k.len() == key_len && k.as_str() == ATTR_MAP_KEY_REJECT_PENDING {
                found = Some(v);
                break;
            }
        }
        found
    } else {
        attrs.get_mut(ATTR_MAP_KEY_REJECT_PENDING)
    };
    if let Some(slot) = slot_opt {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<QueryLimitRejectPending>()
        {
            *existing = marker;
            return;
        }
        *slot = Arc::new(marker);
        return;
    }
    let _: Option<ArcAnySendSync> =
        attrs.insert(ATTR_MAP_KEY_REJECT_PENDING.to_owned(), Arc::new(marker));
}

/// Takes and clears any staged HTTP/1.1 rejection marker from `ctx`.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
///
/// # Returns
///
/// - `Option<QueryLimitGuardViolation>` - Pending rejection violation, if any.
#[inline]
pub(crate) fn take_reject_pending(ctx: &mut Context) -> Option<QueryLimitGuardViolation> {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if attrs.is_empty() {
        return None;
    }
    let slot_opt: Option<&mut ArcAnySendSync> = if attrs.len() <= SMALL_MAP_LIMIT {
        let key_len: usize = ATTR_MAP_KEY_REJECT_PENDING.len();
        let mut found: Option<&mut ArcAnySendSync> = None;
        for (k, v) in attrs.iter_mut() {
            if k.len() == key_len && k.as_str() == ATTR_MAP_KEY_REJECT_PENDING {
                found = Some(v);
                break;
            }
        }
        found
    } else {
        attrs.get_mut(ATTR_MAP_KEY_REJECT_PENDING)
    };
    if let Some(slot) = slot_opt
        && let Some(any_mut) = Arc::get_mut(slot)
        && let Some(existing) = any_mut.downcast_mut::<QueryLimitRejectPending>()
        && existing.pending
    {
        existing.pending = false;
        return Some(existing.violation);
    }
    None
}

/// Cold-path insertion of `X-Query-Guard-Status` into `headers` when not already present.
///
/// # Arguments
///
/// - `&mut ResponseHeaders` - Mutable HTTP response header map.
/// - `&str` - Lowercased status value slice.
#[cold]
#[inline(never)]
fn insert_status_header_cold(headers: &mut ResponseHeaders, value: &str) {
    let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
    deque.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = headers.insert(HEADER_X_QUERY_GUARD_STATUS.to_owned(), deque);
}

/// Sets `X-Query-Guard-Status` on `response`, reusing any existing keep-alive `String` buffer in place.
///
/// # Arguments
///
/// - `&mut Response` - Outgoing HTTP response.
/// - `&str` - Lowercased status token slice.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_status_header_reused(response: &mut Response, value: &str) {
    let headers: &mut ResponseHeaders = response.get_mut_headers();
    if !headers.is_empty() {
        let vals_opt: Option<&mut VecDeque<String>> = if headers.len() <= SMALL_MAP_LIMIT {
            let key_len: usize = HEADER_X_QUERY_GUARD_STATUS.len();
            let mut found: Option<&mut VecDeque<String>> = None;
            for (k, v) in headers.iter_mut() {
                if k.len() == key_len && k.as_str() == HEADER_X_QUERY_GUARD_STATUS {
                    found = Some(v);
                    break;
                }
            }
            found
        } else {
            headers.get_mut(HEADER_X_QUERY_GUARD_STATUS)
        };
        if let Some(existing) = vals_opt {
            if let Some(slot) = existing.back_mut() {
                if slot.as_str() != value {
                    slot.clear();
                    slot.push_str(value);
                }
                return;
            }
            existing.push_back(value.to_owned());
            return;
        }
    }
    insert_status_header_cold(headers, value);
}

/// Writes a frozen HTTP/1.1 rejection wire frame directly to `stream`.
///
/// # Arguments
///
/// - `&mut Stream` - Active client connection stream.
/// - `&[u8]` - Frozen HTTP/1.1 wire bytes.
///
/// # Returns
///
/// - `Result<(), ResponseError>` - Stream write outcome.
#[cold]
#[inline(never)]
pub(crate) async fn send_h1_wire_frame(
    stream: &mut Stream,
    wire: &[u8],
) -> Result<(), ResponseError> {
    stream.try_send(wire).await
}
