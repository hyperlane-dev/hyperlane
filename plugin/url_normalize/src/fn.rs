use super::*;

/// Returns the calling thread's stable telemetry stripe index in `0..TELEMETRY_STRIPES`.
///
/// # Returns
///
/// - `usize` - Thread-local stripe index.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn current_stripe_idx() -> usize {
    THREAD_STRIPE.with(|idx: &usize| *idx)
}

/// Inserts `byte` into a 256-bit [`ByteBitset256`] prefilter mask.
///
/// # Arguments
///
/// - `&mut ByteBitset256` - Destination 256-bit mask.
/// - `u8` - Byte value to set.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn bitset_set(mask: &mut ByteBitset256, byte: u8) {
    mask[(byte >> 6) as usize] |= 1u64 << (byte & 63);
}

/// Tests whether `byte` is present in a 256-bit [`ByteBitset256`] prefilter mask.
///
/// # Arguments
///
/// - `&ByteBitset256` - Prefilter mask to query.
/// - `u8` - Byte value to test.
///
/// # Returns
///
/// - `bool` - `true` when the byte's bit is set.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn bitset_contains(mask: &ByteBitset256, byte: u8) -> bool {
    (mask[(byte >> 6) as usize] & (1u64 << (byte & 63))) != 0
}

/// Maps an HTTP [`Method`] to its single-bit [`METHOD_BIT_*`] flag.
///
/// # Arguments
///
/// - `&Method` - Incoming HTTP request method.
///
/// # Returns
///
/// - `u16` - Single-bit method flag.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn method_to_bit(method: &Method) -> u16 {
    match method {
        Method::Get => METHOD_BIT_GET,
        Method::Head => METHOD_BIT_HEAD,
        Method::Post => METHOD_BIT_POST,
        Method::Put => METHOD_BIT_PUT,
        Method::Patch => METHOD_BIT_PATCH,
        Method::Delete => METHOD_BIT_DELETE,
        Method::Options => METHOD_BIT_OPTIONS,
        _ => METHOD_BIT_OTHER,
    }
}

/// Checks whether `bytes` contains forbidden URL control bytes (`< 0x20` or `0x7F`) or backslash (`\`) using SIMD/SWAR.
///
/// # Arguments
///
/// - `&[u8]` - Candidate URL path or query byte slice.
///
/// # Returns
///
/// - `bool` - `true` when any control byte or backslash is present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn has_unsafe_url_byte_simd(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on aarch64 and every 16-byte load stays within `0..len`.
        unsafe {
            let vspace: uint8x16_t = vdupq_n_u8(BYTE_SPACE);
            let vdel: uint8x16_t = vdupq_n_u8(BYTE_DEL);
            let vbs: uint8x16_t = vdupq_n_u8(BYTE_BACKSLASH);
            let mut idx: usize = 0;
            while idx + 16 < len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let bad: uint8x16_t = vorrq_u8(
                    vorrq_u8(vcltq_u8(chunk, vspace), vceqq_u8(chunk, vdel)),
                    vceqq_u8(chunk, vbs),
                );
                if vmaxvq_u8(bad) != 0 {
                    return true;
                }
                idx += 16;
            }
            let tail: uint8x16_t = vld1q_u8(ptr.add(len - 16));
            let bad_tail: uint8x16_t = vorrq_u8(
                vorrq_u8(vcltq_u8(tail, vspace), vceqq_u8(tail, vdel)),
                vceqq_u8(tail, vbs),
            );
            return vmaxvq_u8(bad_tail) != 0;
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on x86_64 and every 16-byte load stays within `0..len`.
        unsafe {
            let vneg1: __m128i = _mm_set1_epi8(-1);
            let vspace: __m128i = _mm_set1_epi8(BYTE_SPACE as i8);
            let vdel: __m128i = _mm_set1_epi8(BYTE_DEL as i8);
            let vbs: __m128i = _mm_set1_epi8(BYTE_BACKSLASH as i8);
            let mut idx: usize = 0;
            while idx + 16 < len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let lt_sp: __m128i =
                    _mm_and_si128(_mm_cmplt_epi8(vneg1, chunk), _mm_cmplt_epi8(chunk, vspace));
                let bad: __m128i = _mm_or_si128(
                    _mm_or_si128(lt_sp, _mm_cmpeq_epi8(chunk, vdel)),
                    _mm_cmpeq_epi8(chunk, vbs),
                );
                if _mm_movemask_epi8(bad) != 0 {
                    return true;
                }
                idx += 16;
            }
            let tail: __m128i = _mm_loadu_si128(ptr.add(len - 16).cast::<__m128i>());
            let lt_sp: __m128i =
                _mm_and_si128(_mm_cmplt_epi8(vneg1, tail), _mm_cmplt_epi8(tail, vspace));
            let bad_tail: __m128i = _mm_or_si128(
                _mm_or_si128(lt_sp, _mm_cmpeq_epi8(tail, vdel)),
                _mm_cmpeq_epi8(tail, vbs),
            );
            return _mm_movemask_epi8(bad_tail) != 0;
        }
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let (chunks, tail): (&[[u8; 8]], &[u8]) = bytes.as_chunks::<8>();
        for &block in chunks {
            let word: u64 = u64::from_le_bytes(block);
            let lt_sp: u64 = word.wrapping_sub(SWAR_SPACES) & !word & SWAR_HI_BITS;
            let x_del: u64 = word ^ SWAR_DEL;
            let eq_del: u64 = x_del.wrapping_sub(SWAR_LO_ONES) & !x_del & SWAR_HI_BITS;
            let x_bs: u64 = word ^ SWAR_BACKSLASH;
            let eq_bs: u64 = x_bs.wrapping_sub(SWAR_LO_ONES) & !x_bs & SWAR_HI_BITS;
            if ((lt_sp | eq_del) | eq_bs) != 0 {
                return true;
            }
        }
        return tail
            .iter()
            .any(|&b: &u8| b < BYTE_SPACE || b == BYTE_DEL || b == BYTE_BACKSLASH);
    }
    #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
    {
        let mut i: usize = 0;
        while i < len {
            let b: u8 = bytes[i];
            if b < BYTE_SPACE || b == BYTE_DEL || b == BYTE_BACKSLASH {
                return true;
            }
            i += 1;
        }
        false
    }
}

/// Checks whether `bytes` contains forbidden HTTP header control bytes (`< 0x20` except `HTAB`, or `0x7F`).
///
/// # Arguments
///
/// - `&[u8]` - Candidate HTTP header value bytes.
///
/// # Returns
///
/// - `bool` - `true` when any disallowed control byte is present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn has_invalid_header_byte(bytes: &[u8]) -> bool {
    let mut i: usize = 0;
    while i < bytes.len() {
        let b: u8 = bytes[i];
        if (b < BYTE_SPACE && b != BYTE_TAB) || b == BYTE_DEL {
            return true;
        }
        i += 1;
    }
    false
}

/// Single-pass 16-byte NEON/SSE2 and 8-byte SWAR canonical path detector with zero heap allocations.
///
/// Detects unsafe bytes (`< 0x20`, `0x7F`, `\`), duplicate slashes (`//`), dot-segment prefixes (`/.`),
/// percent-encoding (`%`), ASCII uppercase (`A..=Z` when `lowercase_path` is enabled), and
/// trailing-slash policy mismatches.
///
/// # Arguments
///
/// - `&[u8]` - Incoming request path bytes.
/// - `&UrlNormalizeEngineInner` - Compiled normalization policy.
///
/// # Returns
///
/// - `PathScanStatus` - `Canonical`, `NeedsNormalize`, or `Unsafe`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn scan_path_canonical_fast(
    bytes: &[u8],
    inner: &UrlNormalizeEngineInner,
) -> PathScanStatus {
    let len: usize = bytes.len();
    if len == 0 || bytes[0] != BYTE_SLASH {
        return PathScanStatus::Unsafe;
    }
    if len == 1 {
        return PathScanStatus::Canonical;
    }
    let check_pct: bool = inner.uppercase_percent_encoding
        || inner.decode_unreserved
        || inner.reject_malformed_percent;
    let check_upper: bool = inner.lowercase_path;
    let check_dup_slash: bool = inner.collapse_slashes;
    let check_dot_seg: bool = inner.remove_dot_segments;
    let mut needs_norm: bool = false;
    let mut scan_from: usize = 0;
    #[cfg(target_arch = "aarch64")]
    if len >= 17 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on aarch64; `idx + 17 <= len` ensures both `idx..idx+16` and `idx+1..idx+17` stay in bounds.
        unsafe {
            let vspace: uint8x16_t = vdupq_n_u8(BYTE_SPACE);
            let vdel: uint8x16_t = vdupq_n_u8(BYTE_DEL);
            let vbs: uint8x16_t = vdupq_n_u8(BYTE_BACKSLASH);
            let vslash: uint8x16_t = vdupq_n_u8(BYTE_SLASH);
            let vdot: uint8x16_t = vdupq_n_u8(BYTE_DOT);
            let vpct: uint8x16_t = vdupq_n_u8(BYTE_PERCENT);
            let va: uint8x16_t = vdupq_n_u8(BYTE_UPPER_A);
            let vz: uint8x16_t = vdupq_n_u8(BYTE_UPPER_Z);
            let mut idx: usize = 0;
            while idx + 16 < len {
                let curr: uint8x16_t = vld1q_u8(ptr.add(idx));
                let bad: uint8x16_t = vorrq_u8(
                    vorrq_u8(vcltq_u8(curr, vspace), vceqq_u8(curr, vdel)),
                    vceqq_u8(curr, vbs),
                );
                if vmaxvq_u8(bad) != 0 {
                    return PathScanStatus::Unsafe;
                }
                let next: uint8x16_t = vld1q_u8(ptr.add(idx + 1));
                let is_slash: uint8x16_t = vceqq_u8(curr, vslash);
                let mut trigger: uint8x16_t = vdupq_n_u8(0);
                if check_dup_slash {
                    trigger = vorrq_u8(trigger, vandq_u8(is_slash, vceqq_u8(next, vslash)));
                }
                if check_dot_seg {
                    trigger = vorrq_u8(trigger, vandq_u8(is_slash, vceqq_u8(next, vdot)));
                }
                if check_pct {
                    trigger = vorrq_u8(trigger, vceqq_u8(curr, vpct));
                }
                if check_upper {
                    trigger = vorrq_u8(trigger, vandq_u8(vcgeq_u8(curr, va), vcleq_u8(curr, vz)));
                }
                if vmaxvq_u8(trigger) != 0 {
                    needs_norm = true;
                }
                idx += 16;
            }
            let tail_start: usize = len - 17;
            let curr: uint8x16_t = vld1q_u8(ptr.add(tail_start));
            let next: uint8x16_t = vld1q_u8(ptr.add(tail_start + 1));
            let bad_curr: uint8x16_t = vorrq_u8(
                vorrq_u8(vcltq_u8(curr, vspace), vceqq_u8(curr, vdel)),
                vceqq_u8(curr, vbs),
            );
            let bad_next: uint8x16_t = vorrq_u8(
                vorrq_u8(vcltq_u8(next, vspace), vceqq_u8(next, vdel)),
                vceqq_u8(next, vbs),
            );
            if vmaxvq_u8(vorrq_u8(bad_curr, bad_next)) != 0 {
                return PathScanStatus::Unsafe;
            }
            let is_slash: uint8x16_t = vceqq_u8(curr, vslash);
            let mut trigger: uint8x16_t = vdupq_n_u8(0);
            if check_dup_slash {
                trigger = vorrq_u8(trigger, vandq_u8(is_slash, vceqq_u8(next, vslash)));
            }
            if check_dot_seg {
                trigger = vorrq_u8(trigger, vandq_u8(is_slash, vceqq_u8(next, vdot)));
            }
            if check_pct {
                trigger = vorrq_u8(trigger, vceqq_u8(next, vpct));
            }
            if check_upper {
                trigger = vorrq_u8(trigger, vandq_u8(vcgeq_u8(next, va), vcleq_u8(next, vz)));
            }
            if vmaxvq_u8(trigger) != 0 {
                needs_norm = true;
            }
        }
        scan_from = len;
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 17 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on x86_64; `idx + 17 <= len` keeps all loads in bounds.
        unsafe {
            let vneg1: __m128i = _mm_set1_epi8(-1);
            let vspace: __m128i = _mm_set1_epi8(BYTE_SPACE as i8);
            let vdel: __m128i = _mm_set1_epi8(BYTE_DEL as i8);
            let vbs: __m128i = _mm_set1_epi8(BYTE_BACKSLASH as i8);
            let vslash: __m128i = _mm_set1_epi8(BYTE_SLASH as i8);
            let vdot: __m128i = _mm_set1_epi8(BYTE_DOT as i8);
            let vpct: __m128i = _mm_set1_epi8(BYTE_PERCENT as i8);
            let va_m1: __m128i = _mm_set1_epi8(ASCII_BEFORE_UPPER_A);
            let vz_p1: __m128i = _mm_set1_epi8(ASCII_AFTER_UPPER_Z);
            let mut idx: usize = 0;
            while idx + 16 < len {
                let curr: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let lt_sp: __m128i =
                    _mm_and_si128(_mm_cmplt_epi8(vneg1, curr), _mm_cmplt_epi8(curr, vspace));
                let bad: __m128i = _mm_or_si128(
                    _mm_or_si128(lt_sp, _mm_cmpeq_epi8(curr, vdel)),
                    _mm_cmpeq_epi8(curr, vbs),
                );
                if _mm_movemask_epi8(bad) != 0 {
                    return PathScanStatus::Unsafe;
                }
                let next: __m128i = _mm_loadu_si128(ptr.add(idx + 1).cast::<__m128i>());
                let is_slash: __m128i = _mm_cmpeq_epi8(curr, vslash);
                let mut trigger: __m128i = _mm_set1_epi8(0);
                if check_dup_slash {
                    trigger = _mm_or_si128(
                        trigger,
                        _mm_and_si128(is_slash, _mm_cmpeq_epi8(next, vslash)),
                    );
                }
                if check_dot_seg {
                    trigger =
                        _mm_or_si128(trigger, _mm_and_si128(is_slash, _mm_cmpeq_epi8(next, vdot)));
                }
                if check_pct {
                    trigger = _mm_or_si128(trigger, _mm_cmpeq_epi8(curr, vpct));
                }
                if check_upper {
                    trigger = _mm_or_si128(
                        trigger,
                        _mm_and_si128(_mm_cmpgt_epi8(curr, va_m1), _mm_cmplt_epi8(curr, vz_p1)),
                    );
                }
                if _mm_movemask_epi8(trigger) != 0 {
                    needs_norm = true;
                }
                idx += 16;
            }
            let tail_start: usize = len - 17;
            let curr: __m128i = _mm_loadu_si128(ptr.add(tail_start).cast::<__m128i>());
            let next: __m128i = _mm_loadu_si128(ptr.add(tail_start + 1).cast::<__m128i>());
            let lt_curr: __m128i =
                _mm_and_si128(_mm_cmplt_epi8(vneg1, curr), _mm_cmplt_epi8(curr, vspace));
            let bad_curr: __m128i = _mm_or_si128(
                _mm_or_si128(lt_curr, _mm_cmpeq_epi8(curr, vdel)),
                _mm_cmpeq_epi8(curr, vbs),
            );
            let lt_next: __m128i =
                _mm_and_si128(_mm_cmplt_epi8(vneg1, next), _mm_cmplt_epi8(next, vspace));
            let bad_next: __m128i = _mm_or_si128(
                _mm_or_si128(lt_next, _mm_cmpeq_epi8(next, vdel)),
                _mm_cmpeq_epi8(next, vbs),
            );
            if _mm_movemask_epi8(_mm_or_si128(bad_curr, bad_next)) != 0 {
                return PathScanStatus::Unsafe;
            }
            let is_slash: __m128i = _mm_cmpeq_epi8(curr, vslash);
            let mut trigger: __m128i = _mm_set1_epi8(0);
            if check_dup_slash {
                trigger = _mm_or_si128(
                    trigger,
                    _mm_and_si128(is_slash, _mm_cmpeq_epi8(next, vslash)),
                );
            }
            if check_dot_seg {
                trigger =
                    _mm_or_si128(trigger, _mm_and_si128(is_slash, _mm_cmpeq_epi8(next, vdot)));
            }
            if check_pct {
                trigger = _mm_or_si128(trigger, _mm_cmpeq_epi8(next, vpct));
            }
            if check_upper {
                trigger = _mm_or_si128(
                    trigger,
                    _mm_and_si128(_mm_cmpgt_epi8(next, va_m1), _mm_cmplt_epi8(next, vz_p1)),
                );
            }
            if _mm_movemask_epi8(trigger) != 0 {
                needs_norm = true;
            }
        }
        scan_from = len;
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        if has_unsafe_url_byte_simd(bytes) {
            return PathScanStatus::Unsafe;
        }
        let (chunks, _): (&[[u8; 8]], &[u8]) = bytes.as_chunks::<8>();
        if !chunks.is_empty() && !check_upper {
            let mut any_special: bool = false;
            for &block in chunks {
                let word: u64 = u64::from_le_bytes(block);
                let x_pct: u64 = word ^ SWAR_PERCENT;
                let h_pct: u64 = x_pct.wrapping_sub(SWAR_LO_ONES) & !x_pct & SWAR_HI_BITS;
                let x_dot: u64 = word ^ SWAR_DOT;
                let h_dot: u64 = x_dot.wrapping_sub(SWAR_LO_ONES) & !x_dot & SWAR_HI_BITS;
                let x_sl: u64 = word ^ SWAR_SLASH;
                let h_sl: u64 = x_sl.wrapping_sub(SWAR_LO_ONES) & !x_sl & SWAR_HI_BITS;
                if ((h_pct | h_dot) | h_sl) != 0 {
                    any_special = true;
                    break;
                }
            }
            if !any_special {
                scan_from = chunks.len() * 8;
            }
        }
    }
    let mut i: usize = scan_from;
    let mut prev: u8 = if i > 0 { bytes[i - 1] } else { 0 };
    while i < len {
        let b: u8 = bytes[i];
        if b < BYTE_SPACE || b == BYTE_DEL || b == BYTE_BACKSLASH {
            return PathScanStatus::Unsafe;
        }
        if (check_dup_slash && prev == BYTE_SLASH && b == BYTE_SLASH)
            || (check_dot_seg && prev == BYTE_SLASH && b == BYTE_DOT)
            || (check_pct && b == BYTE_PERCENT)
            || (check_upper && b.is_ascii_uppercase())
        {
            needs_norm = true;
        }
        prev = b;
        i += 1;
    }
    if needs_norm {
        return PathScanStatus::NeedsNormalize;
    }
    match inner.trailing_slash {
        UrlTrailingSlashPolicy::Preserve => PathScanStatus::Canonical,
        UrlTrailingSlashPolicy::Strip => {
            if bytes[len - 1] == BYTE_SLASH {
                PathScanStatus::NeedsNormalize
            } else {
                PathScanStatus::Canonical
            }
        }
        UrlTrailingSlashPolicy::Add => {
            if bytes[len - 1] != BYTE_SLASH {
                PathScanStatus::NeedsNormalize
            } else {
                PathScanStatus::Canonical
            }
        }
    }
}

/// Performs full RFC 3986 path normalization (`%XX`, unreserved decode, lowercase, `//`, `.`/`..`, trailing slash).
///
/// # Arguments
///
/// - `&str` - Incoming raw request path.
/// - `&UrlNormalizeEngineInner` - Compiled normalization rules.
///
/// # Returns
///
/// - `Option<String>` - Normalized canonical path, or `None` when unsafe bytes or malformed `%XX` are rejected.
#[cold]
#[inline(never)]
pub(crate) fn normalize_path_full(path: &str, inner: &UrlNormalizeEngineInner) -> Option<String> {
    let bytes: &[u8] = path.as_bytes();
    if bytes.is_empty() || bytes[0] != BYTE_SLASH || has_unsafe_url_byte_simd(bytes) {
        return None;
    }
    let mut pass1: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut idx: usize = 0;
    while idx < bytes.len() {
        let b: u8 = bytes[idx];
        if b == BYTE_PERCENT {
            if idx + 2 < bytes.len() {
                let hi: u8 = HEX_DECODE_LUT[usize::from(bytes[idx + 1])];
                let lo: u8 = HEX_DECODE_LUT[usize::from(bytes[idx + 2])];
                if hi < 16 && lo < 16 {
                    let decoded: u8 = (hi << 4) | lo;
                    if inner.decode_unreserved && RFC3986_UNRESERVED_LUT[usize::from(decoded)] {
                        let out_byte: u8 = if inner.lowercase_path {
                            decoded.to_ascii_lowercase()
                        } else {
                            decoded
                        };
                        pass1.push(out_byte);
                    } else if inner.uppercase_percent_encoding {
                        pass1.push(BYTE_PERCENT);
                        pass1.push(HEX_UPPER[usize::from(hi)]);
                        pass1.push(HEX_UPPER[usize::from(lo)]);
                    } else {
                        pass1.push(BYTE_PERCENT);
                        pass1.push(bytes[idx + 1]);
                        pass1.push(bytes[idx + 2]);
                    }
                    idx += 3;
                    continue;
                }
            }
            if inner.reject_malformed_percent {
                return None;
            }
            pass1.push(BYTE_PERCENT);
            idx += 1;
            continue;
        }
        let out_byte: u8 = if inner.lowercase_path {
            b.to_ascii_lowercase()
        } else {
            b
        };
        pass1.push(out_byte);
        idx += 1;
    }
    let mut out: Vec<u8> = Vec::with_capacity(pass1.len() + 1);
    if inner.remove_dot_segments {
        let mut segments: Vec<(usize, usize)> = Vec::new();
        let mut trailing_slash: bool = false;
        let mut seg_start: usize = 1;
        let total: usize = pass1.len();
        let mut pos: usize = 1;
        while pos <= total {
            if pos == total || pass1[pos] == BYTE_SLASH {
                let seg: &[u8] = &pass1[seg_start..pos];
                let at_end: bool = pos == total;
                if seg.is_empty() {
                    if at_end {
                        trailing_slash = true;
                    } else if !inner.collapse_slashes {
                        segments.push((seg_start, pos));
                    }
                } else if seg == b"." {
                    if at_end {
                        trailing_slash = true;
                    }
                } else if seg == b".." {
                    let _: Option<(usize, usize)> = segments.pop();
                    if at_end {
                        trailing_slash = true;
                    }
                } else {
                    segments.push((seg_start, pos));
                    trailing_slash = false;
                }
                seg_start = pos + 1;
            }
            pos += 1;
        }
        if segments.is_empty() {
            out.push(BYTE_SLASH);
        } else {
            for (s, e) in segments {
                out.push(BYTE_SLASH);
                out.extend_from_slice(&pass1[s..e]);
            }
            if trailing_slash {
                out.push(BYTE_SLASH);
            }
        }
    } else if inner.collapse_slashes {
        let mut prev_slash: bool = false;
        for &b in pass1.iter() {
            if b == BYTE_SLASH {
                if !prev_slash {
                    out.push(BYTE_SLASH);
                    prev_slash = true;
                }
            } else {
                out.push(b);
                prev_slash = false;
            }
        }
    } else {
        out = pass1;
    }
    if out.len() > 1 {
        match inner.trailing_slash {
            UrlTrailingSlashPolicy::Preserve => {}
            UrlTrailingSlashPolicy::Strip => {
                while out.len() > 1 && out[out.len() - 1] == BYTE_SLASH {
                    let _: Option<u8> = out.pop();
                }
            }
            UrlTrailingSlashPolicy::Add => {
                if out[out.len() - 1] != BYTE_SLASH {
                    out.push(BYTE_SLASH);
                }
            }
        }
    }
    // SAFETY: `path` was valid UTF-8 and every transformation operated exclusively on ASCII bytes.
    Some(unsafe { String::from_utf8_unchecked(out) })
}

/// Checks whether a parsed [`RequestQuerys`] map requires normalization under `inner`.
///
/// # Arguments
///
/// - `&RequestQuerys` - Incoming parsed query parameter map.
/// - `&UrlNormalizeEngineInner` - Compiled normalization configuration.
///
/// # Returns
///
/// - `QueryInspectFlags` - `(has_unsafe_byte, needs_query_normalize)`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn inspect_request_querys(
    querys: &RequestQuerys,
    inner: &UrlNormalizeEngineInner,
) -> QueryInspectFlags {
    if querys.is_empty() {
        return (false, false);
    }
    let mut needs_change: bool = false;
    for (k, vals) in querys {
        if has_unsafe_url_byte_simd(k.as_bytes()) {
            return (true, false);
        }
        let mut prev_val: Option<&str> = None;
        for v in vals {
            if has_unsafe_url_byte_simd(v.as_bytes()) {
                return (true, false);
            }
            if inner.strip_empty_query_params && v.is_empty() {
                needs_change = true;
            }
            if inner.sort_query_params {
                if let Some(prev) = prev_val
                    && prev > v.as_str()
                {
                    needs_change = true;
                }
                prev_val = Some(v.as_str());
            }
        }
    }
    (false, needs_change)
}

/// Normalizes a [`RequestQuerys`] map in place (stripping empty values and sorting multi-values).
///
/// # Arguments
///
/// - `&mut RequestQuerys` - Mutable request query map.
/// - `&UrlNormalizeEngineInner` - Compiled normalization configuration.
#[cold]
#[inline(never)]
pub(crate) fn normalize_request_querys_in_place(
    querys: &mut RequestQuerys,
    inner: &UrlNormalizeEngineInner,
) {
    if inner.strip_empty_query_params {
        querys.retain(|_: &String, vals: &mut VecDeque<String>| {
            vals.retain(|v: &String| !v.is_empty());
            !vals.is_empty()
        });
    }
    if inner.sort_query_params {
        for vals in querys.values_mut() {
            if vals.len() > 1 {
                let slice: &mut [String] = vals.make_contiguous();
                slice.sort_unstable();
            }
        }
    }
}

/// Formats a canonical redirect `Location` combining `normalized_path` with normalized query parameters.
///
/// Uses a 16-entry stack array for sorting query pairs before overflowing to a heap `Vec`.
///
/// # Arguments
///
/// - `&str` - Canonical normalized path (starts with `/`).
/// - `&RequestQuerys` - Incoming parsed request query map.
/// - `&UrlNormalizeEngineInner` - Compiled normalization configuration.
///
/// # Returns
///
/// - `String` - Canonical `Location` target ready for HTTP headers or wire emission.
#[cold]
#[inline(never)]
pub(crate) fn build_canonical_location(
    normalized_path: &str,
    querys: &RequestQuerys,
    inner: &UrlNormalizeEngineInner,
) -> String {
    if querys.is_empty() {
        return normalized_path.to_owned();
    }
    let mut stack: [(&str, &str); STACK_QUERY_SORT_CAP] = [("", ""); STACK_QUERY_SORT_CAP];
    let mut stack_len: usize = 0;
    let mut overflow: Option<Vec<(&str, &str)>> = None;
    let mut extra_len: usize = 0;
    for (k, vals) in querys {
        for v in vals {
            if inner.strip_empty_query_params && v.is_empty() {
                continue;
            }
            extra_len += 1 + k.len() + if v.is_empty() { 0 } else { 1 + v.len() };
            let pair: (&str, &str) = (k.as_str(), v.as_str());
            if let Some(ref mut vec) = overflow {
                vec.push(pair);
            } else if stack_len < STACK_QUERY_SORT_CAP {
                stack[stack_len] = pair;
                stack_len += 1;
            } else {
                let mut vec: Vec<(&str, &str)> = Vec::with_capacity(STACK_QUERY_SORT_CAP * 2);
                vec.extend_from_slice(&stack[..stack_len]);
                vec.push(pair);
                overflow = Some(vec);
            }
        }
    }
    if stack_len == 0 {
        return normalized_path.to_owned();
    }
    let pairs: &mut [(&str, &str)] = match overflow {
        Some(ref mut vec) => vec.as_mut_slice(),
        None => &mut stack[..stack_len],
    };
    if inner.sort_query_params {
        pairs.sort_unstable();
    }
    let mut out: String = String::with_capacity(normalized_path.len() + extra_len);
    out.push_str(normalized_path);
    let mut first: bool = true;
    for &(k, v) in pairs.iter() {
        out.push(if first {
            BYTE_QUESTION as char
        } else {
            BYTE_AMPERSAND as char
        });
        first = false;
        out.push_str(k);
        if !v.is_empty() {
            out.push(BYTE_EQUALS as char);
            out.push_str(v);
        }
    }
    out
}

/// Normalizes a raw query string (`"b=2&a=1&empty="`) with optional sorting and empty-value stripping.
///
/// # Arguments
///
/// - `&str` - Raw query string without leading `'?'`.
/// - `&UrlNormalizeEngineInner` - Compiled normalization configuration.
///
/// # Returns
///
/// - `Option<NormalizedRawQuery>` - `(normalized_query, changed)`, or `None` when unsafe bytes are present.
pub(crate) fn normalize_raw_query(
    raw_query: &str,
    inner: &UrlNormalizeEngineInner,
) -> Option<NormalizedRawQuery> {
    if has_unsafe_url_byte_simd(raw_query.as_bytes()) {
        return None;
    }
    if raw_query.is_empty() {
        return Some((String::new(), false));
    }
    let mut pairs: Vec<(&str, &str)> = Vec::new();
    let mut had_empty_stripped: bool = false;
    for item in raw_query.split('&') {
        if item.is_empty() {
            if inner.strip_empty_query_params {
                had_empty_stripped = true;
            }
            continue;
        }
        let (k, v): (&str, &str) = match item.split_once('=') {
            Some(pair) => pair,
            None => (item, ""),
        };
        if inner.strip_empty_query_params && v.is_empty() {
            had_empty_stripped = true;
            continue;
        }
        pairs.push((k, v));
    }
    if inner.sort_query_params {
        pairs.sort_unstable();
    }
    let mut out: String = String::with_capacity(raw_query.len());
    let mut first: bool = true;
    for (k, v) in pairs {
        if !first {
            out.push(BYTE_AMPERSAND as char);
        }
        first = false;
        out.push_str(k);
        if !v.is_empty() {
            out.push(BYTE_EQUALS as char);
            out.push_str(v);
        }
    }
    let changed: bool = had_empty_stripped || out != raw_query;
    Some((out, changed))
}

/// Validates and normalizes a configured excluded path or prefix (must start with `/`, no unsafe bytes).
///
/// # Arguments
///
/// - `&str` - Raw configured path or prefix.
///
/// # Returns
///
/// - `UrlNormalizeResult<Box<str>>` - Normalized path without trailing `/` (except `"/"`), or error.
pub(crate) fn normalize_rule_path(raw: &str) -> UrlNormalizeResult<Box<str>> {
    let bytes: &[u8] = raw.as_bytes();
    if bytes.is_empty()
        || bytes[0] != BYTE_SLASH
        || has_unsafe_url_byte_simd(bytes)
        || bytes.contains(&BYTE_SPACE)
    {
        return Err(UrlNormalizeError::InvalidPath(raw.to_owned()));
    }
    let trimmed: &str = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        Ok(Box::from(ROOT_PATH))
    } else {
        Ok(Box::from(trimmed))
    }
}

/// Reports whether `path` matches normalized `prefix` on a `/` segment boundary.
///
/// # Arguments
///
/// - `&str` - Incoming request path.
/// - `&str` - Normalized prefix (no trailing slash except `"/"`).
///
/// # Returns
///
/// - `bool` - `true` when `path` equals `prefix` or starts with `prefix/`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn matches_segment_prefix(path: &str, prefix: &str) -> bool {
    let pb: &[u8] = path.as_bytes();
    let pre: &[u8] = prefix.as_bytes();
    pb.len() >= pre.len()
        && pb[..pre.len()] == *pre
        && (pb.len() == pre.len() || pb[pre.len()] == BYTE_SLASH)
}

/// Validates a configured `Cache-Control` redirect header value.
///
/// # Arguments
///
/// - `&str` - Candidate `Cache-Control` value.
///
/// # Returns
///
/// - `UrlNormalizeResult<Box<str>>` - Validated trimmed value or error.
pub(crate) fn validate_cache_control(raw: &str) -> UrlNormalizeResult<Box<str>> {
    let trimmed: &str = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_CACHE_CONTROL_LEN
        || has_invalid_header_byte(trimmed.as_bytes())
    {
        return Err(UrlNormalizeError::InvalidCacheControl(raw.to_owned()));
    }
    Ok(Box::from(trimmed))
}

/// Pre-serializes a frozen HTTP/1.1 `400 Bad Request` wire frame for unsafe or malformed URLs.
///
/// # Arguments
///
/// - `bool` - `true` for `HEAD` (headers only), `false` for full JSON response.
///
/// # Returns
///
/// - `Arc<[u8]>` - Frozen HTTP/1.1 wire bytes.
pub(crate) fn build_400_wire(is_head: bool) -> Arc<[u8]> {
    if is_head {
        return Arc::from(WIRE_400_HEAD);
    }
    let mut out: Vec<u8> = Vec::with_capacity(WIRE_400_HEAD.len() + REJECT_400_BODY.len());
    out.extend_from_slice(WIRE_400_HEAD);
    out.extend_from_slice(REJECT_400_BODY);
    Arc::from(out)
}

/// Copies `src` into wire buffer `base` at `*pos` and advances `*pos`.
///
/// # Safety
///
/// Caller must ensure `*pos + src.len()` stays within the allocated buffer at `base`.
///
/// # Arguments
///
/// - `*mut u8` - Base pointer to destination buffer.
/// - `&mut usize` - Mutable write cursor.
/// - `&[u8]` - Source bytes to copy.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
unsafe fn push_wire_slice(base: *mut u8, pos: &mut usize, src: &[u8]) {
    unsafe {
        copy_nonoverlapping(src.as_ptr(), base.add(*pos), src.len());
    }
    *pos += src.len();
}

/// Serializes an HTTP/1.1 `301`/`302`/`307`/`308` redirect wire frame using a 1024-byte stack buffer fast path.
///
/// # Arguments
///
/// - `&UrlNormalizeEngineInner` - Compiled engine state.
/// - `&str` - Canonical safe `Location` header value.
///
/// # Returns
///
/// - `Arc<[u8]>` - Complete HTTP/1.1 redirect wire response ready for one stream write.
#[cold]
#[inline(never)]
pub(crate) fn build_redirect_wire_h1(inner: &UrlNormalizeEngineInner, location: &str) -> Arc<[u8]> {
    let status_line: &[u8] = inner.redirect_status.status_line().as_bytes();
    let loc_bytes: &[u8] = location.as_bytes();
    let cc_bytes: Option<&[u8]> = inner.redirect_cache_control.as_deref().map(str::as_bytes);
    let mut total: usize =
        status_line.len() + WIRE_LOCATION_PREFIX.len() + loc_bytes.len() + WIRE_CRLF.len();
    if let Some(cc) = cc_bytes {
        total += WIRE_CACHE_CONTROL_PREFIX.len() + cc.len() + WIRE_CRLF.len();
    }
    if inner.emit_diagnostic_header {
        total += WIRE_DIAG_HEADER_LINE.len();
    }
    total += WIRE_REDIRECT_TAIL.len();
    if total <= REDIRECT_WIRE_STACK_CAP {
        let mut stack: [MaybeUninit<u8>; REDIRECT_WIRE_STACK_CAP] =
            [MaybeUninit::uninit(); REDIRECT_WIRE_STACK_CAP];
        let base: *mut u8 = stack.as_mut_ptr().cast::<u8>();
        let mut pos: usize = 0;
        // SAFETY: `total <= REDIRECT_WIRE_STACK_CAP` guarantees every write stays within `stack`.
        unsafe {
            push_wire_slice(base, &mut pos, status_line);
            push_wire_slice(base, &mut pos, WIRE_LOCATION_PREFIX.as_bytes());
            push_wire_slice(base, &mut pos, loc_bytes);
            push_wire_slice(base, &mut pos, WIRE_CRLF.as_bytes());
            if let Some(cc) = cc_bytes {
                push_wire_slice(base, &mut pos, WIRE_CACHE_CONTROL_PREFIX.as_bytes());
                push_wire_slice(base, &mut pos, cc);
                push_wire_slice(base, &mut pos, WIRE_CRLF.as_bytes());
            }
            if inner.emit_diagnostic_header {
                push_wire_slice(base, &mut pos, WIRE_DIAG_HEADER_LINE.as_bytes());
            }
            push_wire_slice(base, &mut pos, WIRE_REDIRECT_TAIL.as_bytes());
            return Arc::from(from_raw_parts(base.cast_const(), pos));
        }
    }
    let mut out: Vec<u8> = Vec::with_capacity(total);
    out.extend_from_slice(status_line);
    out.extend_from_slice(WIRE_LOCATION_PREFIX.as_bytes());
    out.extend_from_slice(loc_bytes);
    out.extend_from_slice(WIRE_CRLF.as_bytes());
    if let Some(cc) = cc_bytes {
        out.extend_from_slice(WIRE_CACHE_CONTROL_PREFIX.as_bytes());
        out.extend_from_slice(cc);
        out.extend_from_slice(WIRE_CRLF.as_bytes());
    }
    if inner.emit_diagnostic_header {
        out.extend_from_slice(WIRE_DIAG_HEADER_LINE.as_bytes());
    }
    out.extend_from_slice(WIRE_REDIRECT_TAIL.as_bytes());
    Arc::from(out)
}

/// Borrows an immutable attribute entry from `attrs`, bypassing SipHash on compact attribute maps.
///
/// # Arguments
///
/// - `&'a HashMap<String, ArcAnySendSync>` - Request context attributes.
/// - `&str` - Preformatted internal attribute map key.
///
/// # Returns
///
/// - `Option<&'a ArcAnySendSync>` - Matching attribute slot, if present.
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
        let kb: &[u8] = map_key.as_bytes();
        let klen: usize = kb.len();
        for (k, v) in attrs.iter() {
            if k.len() == klen && k.as_bytes() == kb {
                return Some(v);
            }
        }
        return None;
    }
    attrs.get(map_key)
}

/// Stores an [`ArcAnySendSync`] attribute inside `ctx`, reusing the existing keep-alive key slot when present.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `&str` - Preformatted `Context` attributes map key.
/// - `ArcAnySendSync` - Attribute value handle.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_context_attr_reuse(ctx: &mut Context, map_key: &str, value: ArcAnySendSync) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        let kb: &[u8] = map_key.as_bytes();
        let klen: usize = kb.len();
        for (k, slot) in attrs.iter_mut() {
            if k.len() == klen && k.as_bytes() == kb {
                if !Arc::ptr_eq(slot, &value) {
                    *slot = value;
                }
                return;
            }
        }
    } else if let Some(slot) = attrs.get_mut(map_key) {
        if !Arc::ptr_eq(slot, &value) {
            *slot = value;
        }
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(map_key.to_owned(), value);
}

/// Stashes a deferred HTTP/1.1 redirect or `400` wire frame inside `ctx` for async [`UrlNormalizeRequestHook::handle`].
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `Arc<[u8]>` - Serialized HTTP/1.1 wire bytes.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn stash_pending_wire(ctx: &mut Context, wire: Arc<[u8]>) {
    set_context_attr_reuse(ctx, ATTR_MAP_KEY_PENDING_WIRE, Arc::new(wire));
}

/// Consumes any pending HTTP/1.1 wire frame staged by [`UrlNormalizeRequestHook::try_handle_sync`].
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
///
/// # Returns
///
/// - `Option<Arc<[u8]>>` - Staged wire bytes when present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn take_pending_wire(ctx: &mut Context) -> Option<Arc<[u8]>> {
    if ctx.get_attributes().is_empty() {
        return None;
    }
    let raw: ArcAnySendSync = ctx.get_mut_attributes().remove(ATTR_MAP_KEY_PENDING_WIRE)?;
    raw.downcast_ref::<Arc<[u8]>>().cloned()
}

/// Writes or updates a single response header value while reusing existing keep-alive slot capacity.
///
/// # Arguments
///
/// - `&mut ResponseHeaders` - Target response header map.
/// - `&str` - Lowercase static header name.
/// - `&str` - Header value to write.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn write_response_header_reuse(headers: &mut ResponseHeaders, name: &str, value: &str) {
    let slot_opt: Option<&mut VecDeque<String>> = if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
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
    if let Some(existing) = slot_opt {
        if let Some(first) = existing.front_mut() {
            if first.as_str() != value {
                first.clear();
                first.push_str(value);
            }
            existing.truncate(1);
        } else {
            existing.push_back(value.to_owned());
        }
        return;
    }
    let mut values: VecDeque<String> = VecDeque::with_capacity(1);
    values.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = headers.insert(name.to_owned(), values);
}
