use super::*;

/// Returns the calling thread's stable telemetry stripe index in `0..TELEMETRY_STRIPES`.
///
/// # Returns
///
/// - `usize` - Calling thread's telemetry stripe index.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn current_stripe_idx() -> usize {
    TELEMETRY_STRIPE_INDEX.with(|idx: &usize| *idx)
}

/// Maps an HTTP [`Method`] to its single-bit [`METHOD_BIT_*`] mask.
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

/// Single-pass 16-byte NEON/SSE2 (+ 8-byte SWAR) clean-path prefilter returning exact segment depth.
///
/// Returns `Some(segment_depth)` in `O(N/16)` with zero allocations whenever `bytes` contains no
/// suspect bytes (`.`, `%`, `\`, `;`, `< 0x20`, `0x7F`) and no adjacent `//` slashes. Returns `None`
/// on the first suspect byte or `//` to trigger the deep OWASP slow-path detector.
///
/// # Arguments
///
/// - `&[u8]` - Raw incoming HTTP request path bytes.
///
/// # Returns
///
/// - `Option<usize>` - Exact non-empty segment depth when completely clean, or `None` if deep inspection is required.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn prefilter_clean_path_simd(bytes: &[u8]) -> Option<usize> {
    let len: usize = bytes.len();
    if len == 0 {
        return Some(0);
    }
    let mut slash_count: usize = 0;
    let mut prev_slash: bool = false;
    let mut idx: usize = 0;
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64` and every 16-byte load stays within `0..len`.
        unsafe {
            let vspace: uint8x16_t = vdupq_n_u8(BYTE_SPACE);
            let vdel: uint8x16_t = vdupq_n_u8(BYTE_DEL);
            let vdot: uint8x16_t = vdupq_n_u8(BYTE_DOT);
            let vpct: uint8x16_t = vdupq_n_u8(BYTE_PERCENT);
            let vbs: uint8x16_t = vdupq_n_u8(BYTE_BACKSLASH);
            let vsemi: uint8x16_t = vdupq_n_u8(BYTE_SEMICOLON);
            let vslash: uint8x16_t = vdupq_n_u8(BYTE_SLASH);
            let vone: uint8x16_t = vdupq_n_u8(1);
            let mut prev_slash_vec: uint8x16_t = vdupq_n_u8(0);
            while idx + 16 <= len {
                let c: uint8x16_t = vld1q_u8(ptr.add(idx));
                let ctl: uint8x16_t = vorrq_u8(vcltq_u8(c, vspace), vceqq_u8(c, vdel));
                let sym1: uint8x16_t = vorrq_u8(vceqq_u8(c, vdot), vceqq_u8(c, vpct));
                let sym2: uint8x16_t = vorrq_u8(vceqq_u8(c, vbs), vceqq_u8(c, vsemi));
                let is_slash: uint8x16_t = vceqq_u8(c, vslash);
                let shifted_slash: uint8x16_t = vextq_u8(prev_slash_vec, is_slash, 15);
                let adj_slash: uint8x16_t = vandq_u8(is_slash, shifted_slash);
                let suspect: uint8x16_t = vorrq_u8(vorrq_u8(ctl, adj_slash), vorrq_u8(sym1, sym2));
                if vmaxvq_u8(suspect) != 0 {
                    return None;
                }
                slash_count += usize::from(vaddvq_u8(vandq_u8(is_slash, vone)));
                prev_slash_vec = is_slash;
                idx += 16;
            }
            prev_slash = bytes[idx - 1] == BYTE_SLASH;
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64` and every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let vneg1: __m128i = _mm_set1_epi8(-1);
            let vspace: __m128i = _mm_set1_epi8(BYTE_SPACE as i8);
            let vdel: __m128i = _mm_set1_epi8(BYTE_DEL as i8);
            let vdot: __m128i = _mm_set1_epi8(BYTE_DOT as i8);
            let vpct: __m128i = _mm_set1_epi8(BYTE_PERCENT as i8);
            let vbs: __m128i = _mm_set1_epi8(BYTE_BACKSLASH as i8);
            let vsemi: __m128i = _mm_set1_epi8(BYTE_SEMICOLON as i8);
            let vslash: __m128i = _mm_set1_epi8(BYTE_SLASH as i8);
            let mut prev_bit: u32 = 0;
            while idx + 16 <= len {
                let c: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let lt_sp: __m128i =
                    _mm_and_si128(_mm_cmplt_epi8(vneg1, c), _mm_cmplt_epi8(c, vspace));
                let ctl: __m128i = _mm_or_si128(lt_sp, _mm_cmpeq_epi8(c, vdel));
                let sym1: __m128i = _mm_or_si128(_mm_cmpeq_epi8(c, vdot), _mm_cmpeq_epi8(c, vpct));
                let sym2: __m128i = _mm_or_si128(_mm_cmpeq_epi8(c, vbs), _mm_cmpeq_epi8(c, vsemi));
                let suspect: __m128i = _mm_or_si128(ctl, _mm_or_si128(sym1, sym2));
                if _mm_movemask_epi8(suspect) != 0 {
                    return None;
                }
                let sm: u32 = _mm_movemask_epi8(_mm_cmpeq_epi8(c, vslash)) as u32;
                if (sm & ((sm << 1) | prev_bit)) != 0 {
                    return None;
                }
                slash_count += sm.count_ones() as usize;
                prev_bit = (sm >> 15) & 1;
                idx += 16;
            }
            prev_slash = prev_bit != 0;
        }
    }
    while idx + 8 <= len {
        let word: u64 = u64::from_le_bytes([
            bytes[idx],
            bytes[idx + 1],
            bytes[idx + 2],
            bytes[idx + 3],
            bytes[idx + 4],
            bytes[idx + 5],
            bytes[idx + 6],
            bytes[idx + 7],
        ]);
        let lt_sp: u64 = word.wrapping_sub(SWAR_SPACES) & !word & SWAR_HI_BITS;
        let x_del: u64 = word ^ SWAR_DEL;
        let eq_del: u64 = x_del.wrapping_sub(SWAR_LO_ONES) & !x_del & SWAR_HI_BITS;
        let x_dot: u64 = word ^ SWAR_DOT;
        let eq_dot: u64 = x_dot.wrapping_sub(SWAR_LO_ONES) & !x_dot & SWAR_HI_BITS;
        let x_pct: u64 = word ^ SWAR_PERCENT;
        let eq_pct: u64 = x_pct.wrapping_sub(SWAR_LO_ONES) & !x_pct & SWAR_HI_BITS;
        let x_bs: u64 = word ^ SWAR_BACKSLASH;
        let eq_bs: u64 = x_bs.wrapping_sub(SWAR_LO_ONES) & !x_bs & SWAR_HI_BITS;
        let x_semi: u64 = word ^ SWAR_SEMICOLON;
        let eq_semi: u64 = x_semi.wrapping_sub(SWAR_LO_ONES) & !x_semi & SWAR_HI_BITS;
        if (((lt_sp | eq_del) | (eq_dot | eq_pct)) | (eq_bs | eq_semi)) != 0 {
            return None;
        }
        let x_sl: u64 = word ^ SWAR_SLASH;
        let eq_sl: u64 = x_sl.wrapping_sub(SWAR_LO_ONES) & !x_sl & SWAR_HI_BITS;
        if eq_sl != 0 {
            let shifted: u64 = (eq_sl << 8) | if prev_slash { 0x80 } else { 0 };
            if (eq_sl & shifted) != 0 {
                return None;
            }
            slash_count += eq_sl.count_ones() as usize;
        }
        prev_slash = bytes[idx + 7] == BYTE_SLASH;
        idx += 8;
    }
    while idx < len {
        let b: u8 = bytes[idx];
        if b < BYTE_SPACE
            || b == BYTE_DEL
            || b == BYTE_DOT
            || b == BYTE_PERCENT
            || b == BYTE_BACKSLASH
            || b == BYTE_SEMICOLON
        {
            return None;
        }
        if b == BYTE_SLASH {
            if prev_slash {
                return None;
            }
            slash_count += 1;
            prev_slash = true;
        } else {
            prev_slash = false;
        }
        idx += 1;
    }
    let depth: usize = slash_count + usize::from(bytes[0] != BYTE_SLASH)
        - usize::from(bytes[len - 1] == BYTE_SLASH);
    Some(depth)
}

/// Decodes two ASCII hexadecimal digits at `bytes[start..start + 2]` into one byte.
///
/// # Arguments
///
/// - `&[u8]` - Raw request path byte slice.
/// - `usize` - Offset of the first hexadecimal digit.
///
/// # Returns
///
/// - `Option<u8>` - Decoded byte value when `start + 1 < bytes.len()` and both digits are valid hex.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn decode_hex_pair(bytes: &[u8], start: usize) -> Option<u8> {
    if start + 1 >= bytes.len() {
        return None;
    }
    let hi: u8 = HEX_NIBBLE_LUT[usize::from(bytes[start])];
    let lo: u8 = HEX_NIBBLE_LUT[usize::from(bytes[start + 1])];
    if hi == HEX_INVALID || lo == HEX_INVALID {
        return None;
    }
    Some((hi << 4) | lo)
}

/// Decodes two ASCII hexadecimal digits following `%` at `bytes[idx]` into one byte.
///
/// # Arguments
///
/// - `&[u8]` - Raw request path byte slice.
/// - `usize` - Offset of the `%` byte.
///
/// # Returns
///
/// - `Option<u8>` - Decoded byte value when `idx + 2 < bytes.len()` and both digits are valid hex.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn decode_percent_byte(bytes: &[u8], idx: usize) -> Option<u8> {
    decode_hex_pair(bytes, idx + 1)
}

/// Decodes a `%XX` byte starting at `pos` when `bytes[pos] == b'%'` and both hex digits are valid.
///
/// # Arguments
///
/// - `&[u8]` - Raw request path byte slice.
/// - `usize` - Expected offset of `%`.
///
/// # Returns
///
/// - `Option<u8>` - Decoded byte value when present and valid.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
fn decode_percent_at(bytes: &[u8], pos: usize) -> Option<u8> {
    if pos < bytes.len() && bytes[pos] == BYTE_PERCENT {
        return decode_percent_byte(bytes, pos);
    }
    None
}

/// Checks whether a percent-encoded lead byte `d0` at `bytes[idx..]` begins an overlong UTF-8 sequence.
///
/// Detects 2-byte (`%c0%XX` / `%c1%XX`), 3-byte (`%e0%80..9f%80..bf`), and 4-byte
/// (`%f0%80%80%80..bf`) overlong encodings used to smuggle `/`, `.`, `\`, or NUL bytes.
///
/// # Arguments
///
/// - `&[u8]` - Raw request path byte slice.
/// - `usize` - Offset of the leading `%` byte.
/// - `u8` - Decoded first byte `d0`.
///
/// # Returns
///
/// - `bool` - `true` when an overlong UTF-8 encoding sequence starts at `idx`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
fn is_overlong_utf8_sequence(bytes: &[u8], idx: usize, d0: u8) -> bool {
    if d0 == 0xC0 || d0 == 0xC1 {
        return decode_percent_at(bytes, idx + 3).is_some();
    }
    if d0 == 0xE0
        && let Some(d1) = decode_percent_at(bytes, idx + 3)
        && let Some(d2) = decode_percent_at(bytes, idx + 6)
    {
        return (((d1 & 0xE0) ^ 0x80) | ((d2 & 0xC0) ^ 0x80)) == 0;
    }
    if d0 == 0xF0
        && let Some(d1) = decode_percent_at(bytes, idx + 3)
        && let Some(d2) = decode_percent_at(bytes, idx + 6)
        && let Some(d3) = decode_percent_at(bytes, idx + 9)
    {
        return ((d1 ^ 0x80) | (d2 ^ 0x80) | ((d3 & 0xC0) ^ 0x80)) == 0;
    }
    false
}

/// Finalizes the active path segment, checking for `..` traversal and `max_segment_depth`.
///
/// # Arguments
///
/// - `&mut usize` - Segment length (before any `;` matrix param).
/// - `&mut usize` - Dot count inside the segment stem.
/// - `&mut bool` - Whether any byte or bounding separator of this segment was percent-encoded.
/// - `&mut bool` - Whether a `;` matrix parameter was seen in this segment.
/// - `&mut usize` - Running non-empty segment depth counter.
/// - `&CompiledPolicy` - Active guard policy.
///
/// # Returns
///
/// - `Option<PathTraversalThreat>` - Threat detected on segment completion, if any.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
fn finalize_segment(
    seg_len: &mut usize,
    seg_dots: &mut usize,
    seg_had_encoded: &mut bool,
    in_semi_param: &mut bool,
    segment_depth: &mut usize,
    policy: &CompiledPolicy,
) -> Option<PathTraversalThreat> {
    if *seg_len == 2 && *seg_dots == 2 {
        if *seg_had_encoded {
            if policy.block_encoded_traversal {
                return Some(PathTraversalThreat::EncodedDotDot);
            }
        } else {
            return Some(PathTraversalThreat::DotDotSegment);
        }
    }
    if *seg_len > 0 || *in_semi_param {
        *segment_depth += 1;
        if *segment_depth > policy.max_segment_depth {
            return Some(PathTraversalThreat::ExcessiveDepth);
        }
    }
    *seg_len = 0;
    *seg_dots = 0;
    *seg_had_encoded = false;
    *in_semi_param = false;
    None
}

/// Deep zero-allocation OWASP slow-path detector invoked only when [`prefilter_clean_path_simd`] sees a suspect byte or `//`.
///
/// # Arguments
///
/// - `&[u8]` - Raw incoming request path bytes.
/// - `&CompiledPolicy` - Active compiled path traversal guard policy.
///
/// # Returns
///
/// - `(Option<PathTraversalThreat>, usize)` - Detected threat (if any) and observed segment depth.
#[cold]
#[inline(never)]
pub(crate) fn inspect_path_slow(
    bytes: &[u8],
    policy: &CompiledPolicy,
) -> (Option<PathTraversalThreat>, usize) {
    let len: usize = bytes.len();
    let mut i: usize = 0;
    let mut segment_depth: usize = 0;
    let mut seg_len: usize = 0;
    let mut seg_dots: usize = 0;
    let mut seg_had_encoded: bool = false;
    let mut in_semi_param: bool = false;
    let mut prev_raw_slash: bool = false;
    while i < len {
        let b: u8 = bytes[i];
        if b < BYTE_SPACE || b == BYTE_DEL {
            if policy.block_null_and_control {
                return (Some(PathTraversalThreat::NullOrControlByte), segment_depth);
            }
            prev_raw_slash = false;
            if !in_semi_param {
                seg_len += 1;
            }
            i += 1;
            continue;
        }
        if b == BYTE_BACKSLASH {
            if policy.block_backslash {
                return (Some(PathTraversalThreat::BackslashTraversal), segment_depth);
            }
            prev_raw_slash = false;
            if let Some(threat) = finalize_segment(
                &mut seg_len,
                &mut seg_dots,
                &mut seg_had_encoded,
                &mut in_semi_param,
                &mut segment_depth,
                policy,
            ) {
                return (Some(threat), segment_depth);
            }
            i += 1;
            continue;
        }
        if b == BYTE_SLASH {
            if prev_raw_slash && policy.block_double_slashes {
                return (Some(PathTraversalThreat::DoubleSlash), segment_depth);
            }
            if let Some(threat) = finalize_segment(
                &mut seg_len,
                &mut seg_dots,
                &mut seg_had_encoded,
                &mut in_semi_param,
                &mut segment_depth,
                policy,
            ) {
                return (Some(threat), segment_depth);
            }
            prev_raw_slash = true;
            i += 1;
            continue;
        }
        prev_raw_slash = false;
        if b == BYTE_SEMICOLON {
            if policy.block_semicolon_segments {
                return (
                    Some(PathTraversalThreat::SemicolonPathParameter),
                    segment_depth,
                );
            }
            in_semi_param = true;
            i += 1;
            continue;
        }
        if b == BYTE_PERCENT {
            if let Some(d0) = decode_percent_byte(bytes, i) {
                if policy.block_overlong_utf8 && is_overlong_utf8_sequence(bytes, i, d0) {
                    return (
                        Some(PathTraversalThreat::OverlongUtf8Encoding),
                        segment_depth,
                    );
                }
                let eff: u8 = if d0 == BYTE_PERCENT
                    && let Some(d1) = decode_hex_pair(bytes, i + 3)
                {
                    i += 5;
                    d1
                } else {
                    i += 3;
                    d0
                };
                if (eff < BYTE_SPACE || eff == BYTE_DEL) && policy.block_null_and_control {
                    return (Some(PathTraversalThreat::NullOrControlByte), segment_depth);
                }
                if eff == BYTE_BACKSLASH && policy.block_backslash {
                    return (Some(PathTraversalThreat::BackslashTraversal), segment_depth);
                }
                if eff == BYTE_SEMICOLON {
                    if policy.block_semicolon_segments {
                        return (
                            Some(PathTraversalThreat::SemicolonPathParameter),
                            segment_depth,
                        );
                    }
                    in_semi_param = true;
                    continue;
                }
                if eff == BYTE_SLASH {
                    seg_had_encoded = true;
                    if let Some(threat) = finalize_segment(
                        &mut seg_len,
                        &mut seg_dots,
                        &mut seg_had_encoded,
                        &mut in_semi_param,
                        &mut segment_depth,
                        policy,
                    ) {
                        return (Some(threat), segment_depth);
                    }
                    seg_had_encoded = true;
                    continue;
                }
                if !in_semi_param {
                    seg_len += 1;
                    seg_had_encoded = true;
                    if eff == BYTE_DOT {
                        seg_dots += 1;
                    }
                }
                continue;
            }
            if !in_semi_param {
                seg_len += 1;
            }
            i += 1;
            continue;
        }
        if !in_semi_param {
            seg_len += 1;
            if b == BYTE_DOT {
                seg_dots += 1;
            }
        }
        i += 1;
    }
    let tail_threat: Option<PathTraversalThreat> = finalize_segment(
        &mut seg_len,
        &mut seg_dots,
        &mut seg_had_encoded,
        &mut in_semi_param,
        &mut segment_depth,
        policy,
    );
    (tail_threat, segment_depth)
}

/// Evaluates `path` against `policy` using the O(N/16) SIMD fast prefilter with deep slow-path fallback.
///
/// # Arguments
///
/// - `&str` - Incoming HTTP request path.
/// - `&CompiledPolicy` - Active compiled policy.
///
/// # Returns
///
/// - `(Option<PathTraversalThreat>, usize)` - Detected threat (if any) and observed segment depth.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn evaluate_path(
    path: &str,
    policy: &CompiledPolicy,
) -> (Option<PathTraversalThreat>, usize) {
    let bytes: &[u8] = path.as_bytes();
    if let Some(depth) = prefilter_clean_path_simd(bytes) {
        if depth > policy.max_segment_depth {
            return (Some(PathTraversalThreat::ExcessiveDepth), depth);
        }
        return (None, depth);
    }
    inspect_path_slow(bytes, policy)
}

/// Validates and normalizes an exact or prefix rule path (`/`-prefixed, no trailing `/` except root).
///
/// # Arguments
///
/// - `&str` - Raw configured rule path.
///
/// # Returns
///
/// - `PathTraversalGuardResult<Box<str>>` - Normalized path or [`PathTraversalGuardError::InvalidPath`].
pub(crate) fn normalize_rule_path(raw: &str) -> PathTraversalGuardResult<Box<str>> {
    let bytes: &[u8] = raw.as_bytes();
    if bytes.is_empty()
        || bytes[0] != BYTE_SLASH
        || bytes
            .iter()
            .any(|&b: &u8| b <= BYTE_SPACE || b == BYTE_DEL || b == BYTE_BACKSLASH)
    {
        return Err(PathTraversalGuardError::InvalidPath(raw.to_owned()));
    }
    let trimmed: &str = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        Ok(Box::from(ROOT_PATH))
    } else {
        Ok(Box::from(trimmed))
    }
}

/// Normalizes an incoming request path for rule lookup without allocating.
///
/// # Arguments
///
/// - `&str` - Raw incoming HTTP request path.
///
/// # Returns
///
/// - `&str` - Borrowed path stripped of trailing `/` (preserving `"/"`).
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn normalize_lookup_path(path: &str) -> &str {
    let bytes: &[u8] = path.as_bytes();
    if bytes.len() <= 1 || bytes[bytes.len() - 1] != BYTE_SLASH {
        return path;
    }
    let trimmed: &str = path.trim_end_matches('/');
    if trimmed.is_empty() {
        ROOT_PATH
    } else {
        trimmed
    }
}

/// Reports whether normalized `path` matches normalized `prefix` on a `/` segment boundary.
///
/// # Arguments
///
/// - `&str` - Normalized incoming request path.
/// - `&str` - Normalized rule prefix (no trailing `/` except `"/"`).
///
/// # Returns
///
/// - `bool` - `true` when `path` equals `prefix` or begins with `prefix/` (or `prefix == "/"`).
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn matches_segment_prefix(path: &str, prefix: &str) -> bool {
    if prefix == ROOT_PATH {
        return true;
    }
    let path_bytes: &[u8] = path.as_bytes();
    let prefix_bytes: &[u8] = prefix.as_bytes();
    path_bytes.len() >= prefix_bytes.len()
        && path_bytes[..prefix_bytes.len()] == *prefix_bytes
        && (path_bytes.len() == prefix_bytes.len() || path_bytes[prefix_bytes.len()] == BYTE_SLASH)
}

/// Builds frozen HTTP/1.1 full and `HEAD` rejection wire frames for `status` and `emit_guard_header`.
///
/// # Arguments
///
/// - `PathTraversalRejectStatus` - Configured HTTP rejection status (`400` or `403`).
/// - `bool` - Whether `x-path-guard: block` should be included in the wire frame.
///
/// # Returns
///
/// - `(Arc<[u8]>, Arc<[u8]>)` - `(full_wire, head_wire)`.
pub(crate) fn build_reject_wire_frames(
    status: PathTraversalRejectStatus,
    emit_guard_header: bool,
) -> (Arc<[u8]>, Arc<[u8]>) {
    let (head, body): (&[u8], &[u8]) = match (status, emit_guard_header) {
        (PathTraversalRejectStatus::BadRequest400, false) => (WIRE_400_HEAD_PLAIN, REJECT_400_BODY),
        (PathTraversalRejectStatus::BadRequest400, true) => (WIRE_400_HEAD_GUARD, REJECT_400_BODY),
        (PathTraversalRejectStatus::Forbidden403, false) => (WIRE_403_HEAD_PLAIN, REJECT_403_BODY),
        (PathTraversalRejectStatus::Forbidden403, true) => (WIRE_403_HEAD_GUARD, REJECT_403_BODY),
    };
    let mut full: Vec<u8> = Vec::with_capacity(head.len() + body.len());
    full.extend_from_slice(head);
    full.extend_from_slice(body);
    (Arc::from(full), Arc::from(head))
}

/// Compiles a declarative [`PathTraversalGuardPolicy`] into an immutable [`CompiledPolicy`].
///
/// # Arguments
///
/// - `&PathTraversalGuardPolicy` - Source declarative policy.
/// - `usize` - Policy slot index (`0` = default, `1..` = override).
/// - `bool` - Whether this policy originates from a path override rule.
///
/// # Returns
///
/// - `PathTraversalGuardResult<CompiledPolicy>` - Compiled policy or validation error.
pub(crate) fn compile_policy(
    policy: &PathTraversalGuardPolicy,
    policy_idx: usize,
    matched_override: bool,
) -> PathTraversalGuardResult<CompiledPolicy> {
    let max_segment_depth: usize = policy.get_max_segment_depth();
    if max_segment_depth == 0 || max_segment_depth > MAX_CONFIGURABLE_SEGMENT_DEPTH {
        return Err(PathTraversalGuardError::InvalidMaxSegmentDepth(
            max_segment_depth,
        ));
    }
    let reject_status: PathTraversalRejectStatus = policy.get_reject_status();
    let emit_guard_header: bool = policy.get_emit_guard_header();
    let (wire_reject_full, wire_reject_head): (Arc<[u8]>, Arc<[u8]>) =
        build_reject_wire_frames(reject_status, emit_guard_header);
    let bypass_slot_attr: ArcAnySendSync = Arc::new(PathTraversalContextSlot {
        policy_idx,
        decision: PathTraversalDecision {
            outcome: PathTraversalOutcome::Bypassed,
            threat: None,
            segment_depth: 0,
            reject_status: None,
            matched_override,
        },
    });
    let allow_depth_slots: [ArcAnySendSync; 9] = from_fn(|depth: usize| -> ArcAnySendSync {
        Arc::new(PathTraversalContextSlot {
            policy_idx,
            decision: PathTraversalDecision {
                outcome: PathTraversalOutcome::Allowed,
                threat: None,
                segment_depth: depth,
                reject_status: None,
                matched_override,
            },
        })
    });
    Ok(CompiledPolicy {
        enabled: policy.get_enabled(),
        monitor_only: policy.get_monitor_only(),
        reject_status,
        enforced_methods: policy.get_enforced_methods(),
        block_encoded_traversal: policy.get_block_encoded_traversal(),
        block_backslash: policy.get_block_backslash(),
        block_overlong_utf8: policy.get_block_overlong_utf8(),
        block_null_and_control: policy.get_block_null_and_control(),
        block_semicolon_segments: policy.get_block_semicolon_segments(),
        block_double_slashes: policy.get_block_double_slashes(),
        max_segment_depth,
        emit_guard_header,
        wire_reject_full,
        wire_reject_head,
        bypass_slot_attr,
        allow_depth_slots,
    })
}

/// Records the detected [`PathTraversalThreat`] on the calling thread's telemetry stripe.
///
/// # Arguments
///
/// - `&PathTraversalTelemetryStripe` - Calling thread's telemetry stripe.
/// - `PathTraversalThreat` - Detected threat classification.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn record_threat_metric(
    stripe: &PathTraversalTelemetryStripe,
    threat: PathTraversalThreat,
) {
    match threat {
        PathTraversalThreat::DotDotSegment => {
            stripe.threat_dot_dot.fetch_add(1, Ordering::Relaxed);
        }
        PathTraversalThreat::EncodedDotDot => {
            stripe
                .threat_encoded_dot_dot
                .fetch_add(1, Ordering::Relaxed);
        }
        PathTraversalThreat::BackslashTraversal => {
            stripe.threat_backslash.fetch_add(1, Ordering::Relaxed);
        }
        PathTraversalThreat::OverlongUtf8Encoding => {
            stripe.threat_overlong_utf8.fetch_add(1, Ordering::Relaxed);
        }
        PathTraversalThreat::NullOrControlByte => {
            stripe
                .threat_null_or_control
                .fetch_add(1, Ordering::Relaxed);
        }
        PathTraversalThreat::SemicolonPathParameter => {
            stripe.threat_semicolon.fetch_add(1, Ordering::Relaxed);
        }
        PathTraversalThreat::DoubleSlash => {
            stripe.threat_double_slash.fetch_add(1, Ordering::Relaxed);
        }
        PathTraversalThreat::ExcessiveDepth => {
            stripe
                .threat_excessive_depth
                .fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Finds an immutable attribute reference in `attrs` without SipHash on compact maps.
///
/// # Arguments
///
/// - `&'a HashMap<String, ArcAnySendSync>` - Request context attributes map.
/// - `&str` - Preformatted internal attribute map key.
///
/// # Returns
///
/// - `Option<&'a ArcAnySendSync>` - Attribute reference when present.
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
            if k.as_str() == map_key {
                return Some(v);
            }
        }
        return None;
    }
    attrs.get(map_key)
}

/// Inserts or updates a shared [`ArcAnySendSync`] attribute slot while skipping atomic refcount churn on keep-alive pointer hits.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `&str` - Preformatted `Context` attributes map key.
/// - `&ArcAnySendSync` - Shared attribute payload handle.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_context_attr_shared(ctx: &mut Context, map_key: &str, value: &ArcAnySendSync) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let existing: Option<&mut ArcAnySendSync> = if attrs.is_empty() {
        None
    } else if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| k.as_str() == map_key)
            .map(|(_, v): (&String, &mut ArcAnySendSync)| v)
    } else {
        attrs.get_mut(map_key)
    };
    if let Some(slot) = existing {
        if !Arc::ptr_eq(slot, value) {
            *slot = Arc::clone(value);
        }
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(map_key.to_owned(), Arc::clone(value));
}

/// Inserts or updates a [`Context`] attribute slot while reusing the existing key on keep-alive connections.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `&str` - Preformatted `Context` attributes map key.
/// - `ArcAnySendSync` - Attribute payload handle.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_context_attr_reusing_slot(
    ctx: &mut Context,
    map_key: &str,
    value: ArcAnySendSync,
) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let existing: Option<&mut ArcAnySendSync> = if attrs.is_empty() {
        None
    } else if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| k.as_str() == map_key)
            .map(|(_, v): (&String, &mut ArcAnySendSync)| v)
    } else {
        attrs.get_mut(map_key)
    };
    if let Some(slot) = existing {
        *slot = value;
    } else {
        let _: Option<ArcAnySendSync> = attrs.insert(map_key.to_owned(), value);
    }
}

/// Stages a deferred HTTP/1.1 rejection wire frame inside `ctx` for async flushing.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `Arc<[u8]>` - Frozen HTTP/1.1 wire bytes.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn stash_pending_wire(ctx: &mut Context, wire: Arc<[u8]>) {
    set_context_attr_reusing_slot(ctx, ATTR_MAP_KEY_PENDING_WIRE, Arc::new(wire));
}

/// Consumes any staged HTTP/1.1 rejection wire frame from `ctx`.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
///
/// # Returns
///
/// - `Option<Arc<[u8]>>` - Staged wire bytes, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn take_pending_wire(ctx: &mut Context) -> Option<Arc<[u8]>> {
    ctx.get_mut_attributes()
        .remove(ATTR_MAP_KEY_PENDING_WIRE)
        .and_then(|arc: ArcAnySendSync| arc.downcast_ref::<Arc<[u8]>>().cloned())
}

/// Inserts or updates a single response header while respecting `skip_if_present` and reusing `VecDeque` capacity.
///
/// # Arguments
///
/// - `&mut ResponseHeaders` - Target response header map.
/// - `&str` - Lowercase static header name.
/// - `&str` - Frozen static header value.
/// - `bool` - When `true`, preserves an already present non-empty header.
///
/// # Returns
///
/// - `bool` - `true` when the header was written.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn write_response_header(
    headers: &mut ResponseHeaders,
    name: &str,
    value: &str,
    skip_if_present: bool,
) -> bool {
    let existing_opt: Option<&mut VecDeque<String>> = if headers.is_empty() {
        None
    } else if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        let target_len: usize = name.len();
        headers
            .iter_mut()
            .find(|(k, _): &(&String, &mut VecDeque<String>)| {
                k.len() == target_len && k.as_str() == name
            })
            .map(|(_, v): (&String, &mut VecDeque<String>)| v)
    } else {
        headers.get_mut(name)
    };
    if let Some(existing) = existing_opt {
        if skip_if_present && !existing.is_empty() {
            return false;
        }
        if let Some(slot) = existing.front_mut() {
            if slot.as_str() != value {
                slot.clear();
                slot.push_str(value);
            }
            existing.truncate(1);
        } else {
            existing.push_back(value.to_owned());
        }
        return true;
    }
    let mut values: VecDeque<String> = VecDeque::with_capacity(1);
    values.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = headers.insert(name.to_owned(), values);
    true
}
