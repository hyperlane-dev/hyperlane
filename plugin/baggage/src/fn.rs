use super::*;

/// Returns the calling thread's cached telemetry stripe index in `0..TELEMETRY_STRIPE_COUNT`.
///
/// # Returns
///
/// - `usize` - Stripe index for lock-free atomic telemetry updates.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn current_telemetry_stripe_index() -> usize {
    THREAD_TELEMETRY_STRIPE.with(|stripe: &usize| *stripe)
}

/// Trims leading and trailing HTTP optional whitespace (`SP` and `HTAB`) from `bytes`.
///
/// # Arguments
///
/// - `&[u8]` - Raw header segment byte slice.
///
/// # Returns
///
/// - `&[u8]` - Trimmed byte slice without leading or trailing OWS.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn trim_ows(bytes: &[u8]) -> &[u8] {
    let mut start: usize = 0;
    let mut end: usize = bytes.len();
    while start < end && (bytes[start] == ASCII_SPACE_BYTE || bytes[start] == ASCII_TAB_BYTE) {
        start += 1;
    }
    while end > start && (bytes[end - 1] == ASCII_SPACE_BYTE || bytes[end - 1] == ASCII_TAB_BYTE) {
        end -= 1;
    }
    &bytes[start..end]
}

/// Reports whether `bytes` contains any control, whitespace, or non-ASCII byte (`<= 0x20` or `>= 0x7F`)
/// using 16-byte SSE2 SIMD or 8-byte SWAR fallback.
///
/// # Arguments
///
/// - `&[u8]` - Candidate ASCII token byte slice.
///
/// # Returns
///
/// - `bool` - `true` when any byte outside `0x21..=0x7E` is present.
#[cfg(not(target_arch = "aarch64"))]
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn has_non_vchar_bytes(bytes: &[u8]) -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        let mut idx: usize = 0;
        let len: usize = bytes.len();
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let vspace: __m128i = _mm_set1_epi8(ASCII_SPACE_BYTE as i8);
            let vdel: __m128i = _mm_set1_epi8(ASCII_DEL_BYTE as i8);
            let vzero: __m128i = _mm_setzero_si128();
            if len >= 16 {
                while idx + 16 < len {
                    let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                    let le_space: __m128i = _mm_cmpeq_epi8(_mm_subs_epu8(chunk, vspace), vzero);
                    let is_del: __m128i = _mm_cmpeq_epi8(chunk, vdel);
                    if _mm_movemask_epi8(chunk) != 0
                        || _mm_movemask_epi8(_mm_or_si128(le_space, is_del)) != 0
                    {
                        return true;
                    }
                    idx += 16;
                }
                let chunk: __m128i = _mm_loadu_si128(ptr.add(len - 16).cast::<__m128i>());
                let le_space: __m128i = _mm_cmpeq_epi8(_mm_subs_epu8(chunk, vspace), vzero);
                let is_del: __m128i = _mm_cmpeq_epi8(chunk, vdel);
                return _mm_movemask_epi8(chunk) != 0
                    || _mm_movemask_epi8(_mm_or_si128(le_space, is_del)) != 0;
            }
        }
        bytes
            .iter()
            .any(|&b: &u8| b <= ASCII_SPACE_BYTE || b >= ASCII_DEL_BYTE)
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let (chunks, tail): (&[[u8; 8]], &[u8]) = bytes.as_chunks::<8>();
        for &block in chunks {
            let word: u64 = u64::from_le_bytes(block);
            let hi: u64 = word & SWAR_HI_BITS;
            let low: u64 = word.wrapping_sub(SWAR_LOW_BOUND) & !word & SWAR_HI_BITS;
            let del_xored: u64 = word ^ SWAR_DEL_MASK;
            let del: u64 = del_xored.wrapping_sub(SWAR_LO_ONES) & !del_xored & SWAR_HI_BITS;
            let mask: u64 = hi | low;
            if (mask | del) != 0 {
                return true;
            }
        }
        tail.iter()
            .any(|&b: &u8| b <= ASCII_SPACE_BYTE || b >= ASCII_DEL_BYTE)
    }
}

/// Validates a non-empty RFC 7230 HTTP token (`1*tchar`) with 6-instruction NEON nibble LUT or SIMD + table lookup.
///
/// # Arguments
///
/// - `&[u8]` - Candidate baggage key, property key, or header name bytes.
///
/// # Returns
///
/// - `bool` - `true` when `bytes` is non-empty and every byte is a valid `tchar`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn is_valid_baggage_token(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    if len == 0 {
        return false;
    }
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let hi_lut: uint8x16_t = vld1q_u8(TCHAR_HI_LUT_NEON.as_ptr());
            let lo_lut: uint8x16_t = vld1q_u8(TCHAR_LO_LUT_NEON.as_ptr());
            let mask_lo: uint8x16_t = vdupq_n_u8(0x0F);
            let mut idx: usize = 0;
            while idx + 16 < len {
                let c: uint8x16_t = vld1q_u8(ptr.add(idx));
                let ok: uint8x16_t = vandq_u8(
                    vqtbl1q_u8(hi_lut, vshrq_n_u8::<4>(c)),
                    vqtbl1q_u8(lo_lut, vandq_u8(c, mask_lo)),
                );
                if vminvq_u8(ok) == 0 {
                    return false;
                }
                idx += 16;
            }
            let c: uint8x16_t = vld1q_u8(ptr.add(len - 16));
            let ok: uint8x16_t = vandq_u8(
                vqtbl1q_u8(hi_lut, vshrq_n_u8::<4>(c)),
                vqtbl1q_u8(lo_lut, vandq_u8(c, mask_lo)),
            );
            return vminvq_u8(ok) != 0;
        }
    }
    #[cfg(not(target_arch = "aarch64"))]
    if has_non_vchar_bytes(bytes) {
        return false;
    }
    bytes.iter().all(|&b: &u8| TCHAR_TABLE[usize::from(b)])
}

/// Scans `bytes` with 16-byte NEON nibble LUT / SSE2 SIMD (or 8-byte SWAR) for forbidden `baggage-octet` bytes
/// (`<= 0x20`, `>= 0x7F`, `"`, `,`, `;`, `\`) and tracks whether any `%` byte requires hex validation.
///
/// # Arguments
///
/// - `&[u8]` - Candidate baggage value or property value bytes.
///
/// # Returns
///
/// - `Option<bool>` - `None` if an invalid octet was found; `Some(has_percent)` if every octet is legal.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn scan_baggage_octets(bytes: &[u8]) -> Option<bool> {
    let mut has_percent: bool = false;
    #[cfg(target_arch = "aarch64")]
    {
        let len: usize = bytes.len();
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
            unsafe {
                let hi_lut: uint8x16_t = vld1q_u8(BAGGAGE_OCTET_HI_LUT_NEON.as_ptr());
                let lo_lut: uint8x16_t = vld1q_u8(BAGGAGE_OCTET_LO_LUT_NEON.as_ptr());
                let mask_lo: uint8x16_t = vdupq_n_u8(0x0F);
                let vpct: uint8x16_t = vdupq_n_u8(ASCII_PERCENT_BYTE);
                let mut idx: usize = 0;
                while idx + 16 < len {
                    let c: uint8x16_t = vld1q_u8(ptr.add(idx));
                    let ok: uint8x16_t = vandq_u8(
                        vqtbl1q_u8(hi_lut, vshrq_n_u8::<4>(c)),
                        vqtbl1q_u8(lo_lut, vandq_u8(c, mask_lo)),
                    );
                    if vminvq_u8(ok) == 0 {
                        return None;
                    }
                    if vmaxvq_u8(vceqq_u8(c, vpct)) != 0 {
                        has_percent = true;
                    }
                    idx += 16;
                }
                let c: uint8x16_t = vld1q_u8(ptr.add(len - 16));
                let ok: uint8x16_t = vandq_u8(
                    vqtbl1q_u8(hi_lut, vshrq_n_u8::<4>(c)),
                    vqtbl1q_u8(lo_lut, vandq_u8(c, mask_lo)),
                );
                if vminvq_u8(ok) == 0 {
                    return None;
                }
                if vmaxvq_u8(vceqq_u8(c, vpct)) != 0 {
                    has_percent = true;
                }
                return Some(has_percent);
            }
        }
        for &b in bytes {
            if !BAGGAGE_OCTET_TABLE[usize::from(b)] {
                return None;
            }
            if b == ASCII_PERCENT_BYTE {
                has_percent = true;
            }
        }
        Some(has_percent)
    }
    #[cfg(target_arch = "x86_64")]
    {
        let len: usize = bytes.len();
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
            unsafe {
                let vspace: __m128i = _mm_set1_epi8(ASCII_SPACE_BYTE as i8);
                let vdel: __m128i = _mm_set1_epi8(ASCII_DEL_BYTE as i8);
                let vquote: __m128i = _mm_set1_epi8(ASCII_QUOTE_BYTE as i8);
                let vcomma: __m128i = _mm_set1_epi8(ASCII_COMMA_BYTE as i8);
                let vsemi: __m128i = _mm_set1_epi8(ASCII_SEMI_BYTE as i8);
                let vslash: __m128i = _mm_set1_epi8(ASCII_BACKSLASH_BYTE as i8);
                let vpct: __m128i = _mm_set1_epi8(ASCII_PERCENT_BYTE as i8);
                let vzero: __m128i = _mm_setzero_si128();
                let mut idx: usize = 0;
                while idx + 16 < len {
                    let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                    let le_space: __m128i = _mm_cmpeq_epi8(_mm_subs_epu8(chunk, vspace), vzero);
                    let is_del: __m128i = _mm_cmpeq_epi8(chunk, vdel);
                    let bad_punct: __m128i = _mm_or_si128(
                        _mm_or_si128(_mm_cmpeq_epi8(chunk, vquote), _mm_cmpeq_epi8(chunk, vcomma)),
                        _mm_or_si128(_mm_cmpeq_epi8(chunk, vsemi), _mm_cmpeq_epi8(chunk, vslash)),
                    );
                    let bad: __m128i = _mm_or_si128(_mm_or_si128(le_space, is_del), bad_punct);
                    if _mm_movemask_epi8(chunk) != 0 || _mm_movemask_epi8(bad) != 0 {
                        return None;
                    }
                    if _mm_movemask_epi8(_mm_cmpeq_epi8(chunk, vpct)) != 0 {
                        has_percent = true;
                    }
                    idx += 16;
                }
                let chunk: __m128i = _mm_loadu_si128(ptr.add(len - 16).cast::<__m128i>());
                let le_space: __m128i = _mm_cmpeq_epi8(_mm_subs_epu8(chunk, vspace), vzero);
                let is_del: __m128i = _mm_cmpeq_epi8(chunk, vdel);
                let bad_punct: __m128i = _mm_or_si128(
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, vquote), _mm_cmpeq_epi8(chunk, vcomma)),
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, vsemi), _mm_cmpeq_epi8(chunk, vslash)),
                );
                let bad: __m128i = _mm_or_si128(_mm_or_si128(le_space, is_del), bad_punct);
                if _mm_movemask_epi8(chunk) != 0 || _mm_movemask_epi8(bad) != 0 {
                    return None;
                }
                if _mm_movemask_epi8(_mm_cmpeq_epi8(chunk, vpct)) != 0 {
                    has_percent = true;
                }
                return Some(has_percent);
            }
        }
        for &b in bytes {
            if !BAGGAGE_OCTET_TABLE[usize::from(b)] {
                return None;
            }
            if b == ASCII_PERCENT_BYTE {
                has_percent = true;
            }
        }
        Some(has_percent)
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let (chunks, tail): (&[[u8; 8]], &[u8]) = bytes.as_chunks::<8>();
        for &block in chunks {
            let word: u64 = u64::from_le_bytes(block);
            let hi: u64 = word & SWAR_HI_BITS;
            let low: u64 = word.wrapping_sub(SWAR_LOW_BOUND) & !word & SWAR_HI_BITS;
            let del_x: u64 = word ^ SWAR_DEL_MASK;
            let del: u64 = del_x.wrapping_sub(SWAR_LO_ONES) & !del_x & SWAR_HI_BITS;
            let q_x: u64 = word ^ SWAR_QUOTE_MASK;
            let q: u64 = q_x.wrapping_sub(SWAR_LO_ONES) & !q_x & SWAR_HI_BITS;
            let c_x: u64 = word ^ SWAR_COMMA_MASK;
            let c: u64 = c_x.wrapping_sub(SWAR_LO_ONES) & !c_x & SWAR_HI_BITS;
            let s_x: u64 = word ^ SWAR_SEMI_MASK;
            let s: u64 = s_x.wrapping_sub(SWAR_LO_ONES) & !s_x & SWAR_HI_BITS;
            let b_x: u64 = word ^ SWAR_BACKSLASH_MASK;
            let b: u64 = b_x.wrapping_sub(SWAR_LO_ONES) & !b_x & SWAR_HI_BITS;
            let m0: u64 = hi | low;
            let m1: u64 = del | q;
            let m2: u64 = c | s;
            let m3: u64 = m0 | m1;
            let m4: u64 = m2 | b;
            if (m3 | m4) != 0 {
                return None;
            }
            let p_x: u64 = word ^ SWAR_PERCENT_MASK;
            let p: u64 = p_x.wrapping_sub(SWAR_LO_ONES) & !p_x & SWAR_HI_BITS;
            if p != 0 {
                has_percent = true;
            }
        }
        for &b in tail {
            if !BAGGAGE_OCTET_TABLE[usize::from(b)] {
                return None;
            }
            if b == ASCII_PERCENT_BYTE {
                has_percent = true;
            }
        }
        Some(has_percent)
    }
}

/// Outlined cold path validating `%HH` percent-encoded hex escapes inside a baggage value.
///
/// # Arguments
///
/// - `&[u8]` - Candidate baggage value bytes known to contain at least one `%`.
///
/// # Returns
///
/// - `bool` - `true` when every `%` is followed by two ASCII hex digits.
#[cold]
#[inline(never)]
pub(crate) fn validate_baggage_percent_escapes(bytes: &[u8]) -> bool {
    let mut idx: usize = 0;
    let len: usize = bytes.len();
    while idx < len {
        if bytes[idx] == ASCII_PERCENT_BYTE {
            if idx + 2 >= len
                || !bytes[idx + 1].is_ascii_hexdigit()
                || !bytes[idx + 2].is_ascii_hexdigit()
            {
                return false;
            }
            idx += 3;
        } else {
            idx += 1;
        }
    }
    true
}

/// Validates a W3C Baggage value (`*baggage-octet`) including strict `%HH` percent-encoding validation.
///
/// # Arguments
///
/// - `&[u8]` - Candidate baggage value or property value bytes.
///
/// # Returns
///
/// - `bool` - `true` when all octets are valid and every `%` precedes two ASCII hex digits.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn is_valid_baggage_value(bytes: &[u8]) -> bool {
    let Some(has_percent) = scan_baggage_octets(bytes) else {
        return false;
    };
    if !has_percent {
        return true;
    }
    validate_baggage_percent_escapes(bytes)
}

/// Builds pre-baked frozen HTTP/1.1 `400 Bad Request` full and `HEAD` wire bytes.
///
/// # Arguments
///
/// - `&str` - Plain-text rejection body.
///
/// # Returns
///
/// - `(Box<[u8]>, Box<[u8]>)` - `(full_wire, head_wire)` pre-serialized HTTP/1.1 response buffers.
pub(crate) fn build_reject_wires(body: &str) -> (Box<[u8]>, Box<[u8]>) {
    let len_str: String = body.len().to_string();
    let head_len: usize = REJECT_H1_PREFIX.len() + len_str.len() + REJECT_H1_HEAD_END.len();
    let total: usize = head_len + body.len();
    let mut wire: Vec<u8> = Vec::with_capacity(total);
    wire.extend_from_slice(REJECT_H1_PREFIX.as_bytes());
    wire.extend_from_slice(len_str.as_bytes());
    wire.extend_from_slice(REJECT_H1_HEAD_END.as_bytes());
    wire.extend_from_slice(body.as_bytes());
    let head: Box<[u8]> = wire[..head_len].to_vec().into_boxed_slice();
    (wire.into_boxed_slice(), head)
}

/// Serializes `entries` directly into a caller-owned [`StackBaggageBuf`] without moving the 512-byte buffer by value.
///
/// # Arguments
///
/// - `&[BaggageEntry]` - Ordered baggage entries to serialize.
/// - `&mut StackBaggageBuf` - Destination stack-backed buffer.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn serialize_baggage_entries_into(
    entries: &[BaggageEntry],
    stack: &mut StackBaggageBuf,
) {
    for (idx, entry) in entries.iter().enumerate() {
        if idx > 0 {
            stack.push_byte(ASCII_COMMA_BYTE);
        }
        stack.push_str(entry.get_key().as_str());
        stack.push_byte(ASCII_EQUALS_BYTE);
        stack.push_str(entry.get_value().as_str());
        for prop in entry.get_properties() {
            stack.push_byte(ASCII_SEMI_BYTE);
            stack.push_str(prop.get_key().as_str());
            if let Some(val) = prop.try_get_value() {
                stack.push_byte(ASCII_EQUALS_BYTE);
                stack.push_str(val.as_str());
            }
        }
    }
}

/// Serializes `entries` into a W3C Baggage header string via a 512-byte stack `MaybeUninit` buffer.
///
/// # Arguments
///
/// - `&[BaggageEntry]` - Ordered baggage entries to serialize.
///
/// # Returns
///
/// - `String` - Canonical comma-separated W3C Baggage header value.
pub(crate) fn serialize_baggage_entries(entries: &[BaggageEntry]) -> String {
    let mut stack: StackBaggageBuf = StackBaggageBuf::new();
    serialize_baggage_entries_into(entries, &mut stack);
    stack.into_string()
}

/// Validates a single [`BaggageEntry`] against configured key/value length and W3C syntax constraints.
///
/// # Arguments
///
/// - `&BaggageEntry` - Candidate entry to validate.
/// - `usize` - Maximum permitted key length in bytes.
/// - `usize` - Maximum permitted value length in bytes.
///
/// # Returns
///
/// - `Result<(), BaggageError>` - `Ok(())` when valid, or the specific validation error.
pub(crate) fn validate_baggage_entry(
    entry: &BaggageEntry,
    max_key_len: usize,
    max_value_len: usize,
) -> Result<(), BaggageError> {
    let key: &[u8] = entry.get_key().as_bytes();
    if key.len() > max_key_len || !is_valid_baggage_token(key) {
        return Err(BaggageError::InvalidKey);
    }
    let val: &[u8] = entry.get_value().as_bytes();
    if val.len() > max_value_len || !is_valid_baggage_value(val) {
        return Err(BaggageError::InvalidValue);
    }
    for prop in entry.get_properties() {
        if !is_valid_baggage_token(prop.get_key().as_bytes()) {
            return Err(BaggageError::InvalidPropertyKey);
        }
        if let Some(pval) = prop.try_get_value()
            && !is_valid_baggage_value(pval.as_bytes())
        {
            return Err(BaggageError::InvalidPropertyValue);
        }
    }
    Ok(())
}

/// Inserts or updates a [`BaggageEntry`] inside `entries` with last-write-wins key deduplication.
///
/// # Arguments
///
/// - `&mut Vec<BaggageEntry>` - Destination entry list.
/// - `BaggageEntry` - Entry to insert or update in place.
///
/// # Returns
///
/// - `bool` - `true` when an existing entry with the same key was updated in place.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn upsert_baggage_entry(entries: &mut Vec<BaggageEntry>, entry: BaggageEntry) -> bool {
    let key: &str = entry.get_key().as_str();
    if let Some(existing) = entries
        .iter_mut()
        .find(|item: &&mut BaggageEntry| item.get_key().as_str() == key)
    {
        *existing = entry;
        true
    } else {
        entries.push(entry);
        false
    }
}

/// Builds a 64-bit length bitmask and long-key flag for fast `O(1)` allowlist/denylist prefiltering.
///
/// # Arguments
///
/// - `&[String]` - Pre-validated baggage key list.
///
/// # Returns
///
/// - `(u64, bool)` - `(length_bitmask, has_key_len_ge_64)`.
pub(crate) fn build_key_len_mask(keys: &[String]) -> (u64, bool) {
    let mut mask: u64 = 0;
    let mut has_long: bool = false;
    for key in keys {
        let len: usize = key.len();
        if len < 64 {
            mask |= 1u64 << len;
        } else {
            has_long = true;
        }
    }
    (mask, has_long)
}

/// Finds the first occurrence of `needle` inside `bytes` using overlapping-tail 16-byte SIMD.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
/// - `u8` - Target delimiter byte.
///
/// # Returns
///
/// - `Option<usize>` - First matching byte index, or `None`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_byte_simd(bytes: &[u8], needle: u8) -> Option<usize> {
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        unsafe {
            let vneedle: uint8x16_t = vdupq_n_u8(needle);
            let mut idx: usize = 0;
            while idx + 16 < len {
                let eq: uint8x16_t = vceqq_u8(vld1q_u8(ptr.add(idx)), vneedle);
                if vmaxvq_u8(eq) != 0 {
                    let nibbles: u64 = vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(eq), 4)),
                        0,
                    );
                    return Some(idx + ((nibbles.trailing_zeros() as usize) >> 2));
                }
                idx += 16;
            }
            let tail_start: usize = len - 16;
            let eq: uint8x16_t = vceqq_u8(vld1q_u8(ptr.add(tail_start)), vneedle);
            if vmaxvq_u8(eq) != 0 {
                let nibbles: u64 = vget_lane_u64(
                    vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(eq), 4)),
                    0,
                );
                return Some(tail_start + ((nibbles.trailing_zeros() as usize) >> 2));
            }
            return None;
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        unsafe {
            let vneedle: __m128i = _mm_set1_epi8(needle as i8);
            let mut idx: usize = 0;
            while idx + 16 < len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let mask: i32 = _mm_movemask_epi8(_mm_cmpeq_epi8(chunk, vneedle));
                if mask != 0 {
                    return Some(idx + (mask.trailing_zeros() as usize));
                }
                idx += 16;
            }
            let tail_start: usize = len - 16;
            let chunk: __m128i = _mm_loadu_si128(ptr.add(tail_start).cast::<__m128i>());
            let mask: i32 = _mm_movemask_epi8(_mm_cmpeq_epi8(chunk, vneedle));
            if mask != 0 {
                return Some(tail_start + (mask.trailing_zeros() as usize));
            }
            return None;
        }
    }
    bytes.iter().position(|&b: &u8| b == needle)
}

/// Copies `src` into `dst` reusing `dst`'s existing heap buffer in place.
///
/// # Arguments
///
/// - `&mut String` - Destination string buffer.
/// - `&str` - Source slice.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn reuse_string_in_place(dst: &mut String, src: &str) {
    if dst.as_str() != src {
        dst.clear();
        dst.push_str(src);
    }
}

/// Reports whether `key` is permitted by the compiled `allowlist` and `denylist` filters using 64-bit length prefilters.
///
/// `denylist` takes precedence over `allowlist`. An empty `allowlist` permits all non-denied keys.
///
/// # Arguments
///
/// - `&str` - Candidate baggage key.
/// - `&BaggageEngineInner` - Compiled engine holding allowlist, denylist, and length bitmasks.
///
/// # Returns
///
/// - `bool` - `true` when the key passes policy filtering.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn is_key_allowed_fast(key: &str, inner: &BaggageEngineInner) -> bool {
    let klen: usize = key.len();
    if !inner.denylist.is_empty() {
        let may_deny: bool = if klen < 64 {
            ((inner.deny_len_mask >> klen) & 1) != 0
        } else {
            inner.deny_has_long
        };
        if may_deny
            && inner
                .denylist
                .iter()
                .any(|item: &String| item.as_str() == key)
        {
            return false;
        }
    }
    if inner.allowlist.is_empty() {
        return true;
    }
    let may_allow: bool = if klen < 64 {
        ((inner.allow_len_mask >> klen) & 1) != 0
    } else {
        inner.allow_has_long
    };
    may_allow
        && inner
            .allowlist
            .iter()
            .any(|item: &String| item.as_str() == key)
}

/// Validates one comma-separated W3C Baggage list-member slice without heap allocation, returning borrowed slices.
///
/// # Arguments
///
/// - `&'a [u8]` - Raw member byte slice (`key=value[;prop[=pval]]*`).
/// - `&BaggageEngineInner` - Compiled validation and property-stripping rules.
///
/// # Returns
///
/// - `Result<(&'a str, &'a str, Option<&'a [u8]>), BaggageError>` - Validated `(key, value, optional_raw_properties)`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn parse_single_member_borrowed<'a>(
    raw_member: &'a [u8],
    inner: &BaggageEngineInner,
) -> Result<(&'a str, &'a str, Option<&'a [u8]>), BaggageError> {
    let member: &'a [u8] = trim_ows(raw_member);
    if member.is_empty() {
        return Err(BaggageError::MalformedHeader);
    }
    let (head, rest_props): (&'a [u8], Option<&'a [u8]>) =
        match find_byte_simd(member, ASCII_SEMI_BYTE) {
            Some(semi_pos) => (&member[..semi_pos], Some(&member[semi_pos + 1..])),
            None => (member, None),
        };
    let Some(eq_pos) = find_byte_simd(head, ASCII_EQUALS_BYTE) else {
        return Err(BaggageError::MalformedHeader);
    };
    let key_bytes: &'a [u8] = trim_ows(&head[..eq_pos]);
    let val_bytes: &'a [u8] = trim_ows(&head[eq_pos + 1..]);
    if !is_valid_baggage_token(key_bytes) {
        return Err(BaggageError::MalformedHeader);
    }
    if key_bytes.len() > inner.max_key_len {
        return Err(BaggageError::LimitsExceeded);
    }
    if !is_valid_baggage_value(val_bytes) {
        return Err(BaggageError::MalformedHeader);
    }
    if val_bytes.len() > inner.max_value_len {
        return Err(BaggageError::LimitsExceeded);
    }
    if let Some(prop_slice) = rest_props {
        for raw_prop in prop_slice.split(|b: &u8| *b == ASCII_SEMI_BYTE) {
            let prop: &[u8] = trim_ows(raw_prop);
            if prop.is_empty() {
                return Err(BaggageError::MalformedHeader);
            }
            if let Some(prop_eq) = find_byte_simd(prop, ASCII_EQUALS_BYTE) {
                let pkey_bytes: &[u8] = trim_ows(&prop[..prop_eq]);
                let pval_bytes: &[u8] = trim_ows(&prop[prop_eq + 1..]);
                if !is_valid_baggage_token(pkey_bytes) || !is_valid_baggage_value(pval_bytes) {
                    return Err(BaggageError::MalformedHeader);
                }
            } else if !is_valid_baggage_token(prop) {
                return Err(BaggageError::MalformedHeader);
            }
        }
    }
    // SAFETY: `key_bytes` and `val_bytes` were validated as strict ASCII.
    let key_str: &'a str = unsafe { from_utf8_unchecked(key_bytes) };
    let val_str: &'a str = unsafe { from_utf8_unchecked(val_bytes) };
    let keep_props: Option<&'a [u8]> = if inner.strip_properties {
        None
    } else {
        rest_props
    };
    Ok((key_str, val_str, keep_props))
}

/// Populates a [`BaggageProperty`] slice in place from a pre-validated semicolon-delimited raw property slice.
///
/// # Arguments
///
/// - `&mut Vec<BaggageProperty>` - Destination property list (cleared/reused in place).
/// - `Option<&[u8]>` - Optional pre-validated raw property slice.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn write_validated_properties(
    dst: &mut Vec<BaggageProperty>,
    prop_slice_opt: Option<&[u8]>,
) {
    let Some(prop_slice) = prop_slice_opt else {
        dst.clear();
        return;
    };
    let mut used: usize = 0;
    for raw_prop in prop_slice.split(|b: &u8| *b == ASCII_SEMI_BYTE) {
        let prop: &[u8] = trim_ows(raw_prop);
        let (pkey_str, pval_opt): (&str, Option<&str>) =
            if let Some(prop_eq) = find_byte_simd(prop, ASCII_EQUALS_BYTE) {
                let pkey_bytes: &[u8] = trim_ows(&prop[..prop_eq]);
                let pval_bytes: &[u8] = trim_ows(&prop[prop_eq + 1..]);
                (
                    unsafe { from_utf8_unchecked(pkey_bytes) },
                    Some(unsafe { from_utf8_unchecked(pval_bytes) }),
                )
            } else {
                (unsafe { from_utf8_unchecked(prop) }, None)
            };
        if used < dst.len() {
            let slot: &mut BaggageProperty = &mut dst[used];
            reuse_string_in_place(&mut slot.key, pkey_str);
            match (slot.value.as_mut(), pval_opt) {
                (Some(existing), Some(val)) => reuse_string_in_place(existing, val),
                (None, Some(val)) => slot.value = Some(val.to_owned()),
                (_, None) => slot.value = None,
            }
        } else {
            dst.push(BaggageProperty {
                key: pkey_str.to_owned(),
                value: pval_opt.map(str::to_owned),
            });
        }
        used += 1;
    }
    dst.truncate(used);
}

/// Outlined cold path joining multiple incoming `baggage` header values with `,` delimiters.
///
/// # Arguments
///
/// - `&VecDeque<String>` - Multi-value `baggage` request header queue.
///
/// # Returns
///
/// - `StackBaggageBuf` - Joined header bytes.
#[cold]
#[inline(never)]
pub(crate) fn join_multi_baggage_headers(values: &VecDeque<String>) -> StackBaggageBuf {
    let mut stack_buf: StackBaggageBuf = StackBaggageBuf::new();
    for (idx, val) in values.iter().enumerate() {
        if idx > 0 {
            stack_buf.push_byte(ASCII_COMMA_BYTE);
        }
        stack_buf.push_str(val.as_str());
    }
    stack_buf
}

/// Borrows the value queue for `lower_name` from `headers`, avoiding SipHash on compact maps.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Incoming request header map.
/// - `&str` - Canonical lowercase header name.
///
/// # Returns
///
/// - `Option<&'a VecDeque<String>>` - Borrowed header values when present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_request_header_values<'a>(
    headers: &'a RequestHeaders,
    lower_name: &str,
) -> Option<&'a VecDeque<String>> {
    if headers.is_empty() {
        return None;
    }
    if headers.capacity() <= SMALL_MAP_SCAN_LIMIT {
        let target_len: usize = lower_name.len();
        for (key, vals) in headers.iter() {
            if key.len() == target_len && key.as_str() == lower_name {
                return Some(vals);
            }
        }
        return None;
    }
    headers.get(lower_name)
}

/// Finds an immutable [`BaggageContext`] reference on `attrs`, avoiding SipHash on compact maps.
///
/// # Arguments
///
/// - `&'a HashMap<String, ArcAnySendSync>` - Context attribute map.
///
/// # Returns
///
/// - `Option<&'a BaggageContext>` - Borrowed baggage context, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_baggage_ref(attrs: &HashMap<String, ArcAnySendSync>) -> Option<&BaggageContext> {
    if attrs.is_empty() {
        return None;
    }
    let slot: &ArcAnySendSync = if attrs.capacity() <= SMALL_MAP_SCAN_LIMIT {
        attrs
            .iter()
            .find(|(k, _): &(&String, &ArcAnySendSync)| k.as_str() == BAGGAGE_ATTR_MAP_KEY)
            .map(|(_, v): (&String, &ArcAnySendSync)| v)?
    } else {
        attrs.get(BAGGAGE_ATTR_MAP_KEY)?
    };
    slot.downcast_ref::<BaggageContext>()
}

/// Mutates or initializes the per-request [`BaggageContext`] slot on `ctx` in place, reusing keep-alive `Arc` storage.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `&mut dyn FnMut(&mut BaggageContext)` - Mutator updating the reused or newly allocated [`BaggageContext`].
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn mutate_baggage_slot(ctx: &mut Context, f: &mut dyn FnMut(&mut BaggageContext)) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let existing_slot: Option<&mut ArcAnySendSync> = if attrs.is_empty() {
        None
    } else if attrs.capacity() <= SMALL_MAP_SCAN_LIMIT {
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| k.as_str() == BAGGAGE_ATTR_MAP_KEY)
            .map(|(_, slot): (&String, &mut ArcAnySendSync)| slot)
    } else {
        attrs.get_mut(BAGGAGE_ATTR_MAP_KEY)
    };
    if let Some(slot) = existing_slot {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<BaggageContext>()
        {
            f(existing);
            return;
        }
        let mut next: BaggageContext = slot
            .downcast_ref::<BaggageContext>()
            .cloned()
            .unwrap_or_default();
        f(&mut next);
        *slot = Arc::new(next);
        return;
    }
    let mut fresh: BaggageContext = BaggageContext::default();
    f(&mut fresh);
    let _: Option<ArcAnySendSync> = attrs.insert(BAGGAGE_ATTR_MAP_KEY.to_owned(), Arc::new(fresh));
}

/// Sets a single-value response header on `response`, fast-pathing empty/small header maps and reusing existing slots.
///
/// # Arguments
///
/// - `&mut Response` - Outgoing HTTP response.
/// - `&str` - Lowercase response header name.
/// - `&str` - Serialized header value.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_response_header_in_place(response: &mut Response, name: &str, value: &str) {
    let headers: &mut ResponseHeaders = response.get_mut_headers();
    if headers.is_empty() {
        let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
        deque.push_back(value.to_owned());
        let _: Option<VecDeque<String>> = headers.insert(name.to_owned(), deque);
        return;
    }
    let existing: Option<&mut VecDeque<String>> = if headers.capacity() <= SMALL_MAP_SCAN_LIMIT {
        headers
            .iter_mut()
            .find(|(k, _): &(&String, &mut VecDeque<String>)| k.as_str() == name)
            .map(|(_, v): (&String, &mut VecDeque<String>)| v)
    } else {
        headers.get_mut(name)
    };
    if let Some(vals) = existing
        && let Some(first) = vals.front_mut()
    {
        if first.as_str() != value {
            first.clear();
            first.push_str(value);
        }
        vals.truncate(1);
        return;
    }
    let _: &mut Response = response.set_header(name, value);
}

/// Checks whether a response already carries `header_name` (case-insensitive).
///
/// # Arguments
///
/// - `&ResponseHeaders` - Response header map.
/// - `&str` - Lowercase target header name.
///
/// # Returns
///
/// - `bool` - `true` when at least one non-empty value exists for `header_name`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn response_has_header(headers: &ResponseHeaders, header_name: &str) -> bool {
    if headers.is_empty() {
        return false;
    }
    let target_len: usize = header_name.len();
    headers
        .iter()
        .any(|(name, values): (&String, &VecDeque<String>)| {
            name.len() == target_len && name.eq_ignore_ascii_case(header_name) && !values.is_empty()
        })
}

/// Marks `ctx` with a keep-alive reusable rejection flag staged by [`BaggageRequestHook::try_handle_sync`].
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn stage_reject_marker(ctx: &mut Context) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let slot_opt: Option<&ArcAnySendSync> = if attrs.is_empty() {
        None
    } else if attrs.capacity() <= SMALL_MAP_SCAN_LIMIT {
        attrs
            .iter()
            .find(|(k, _): &(&String, &ArcAnySendSync)| k.as_str() == ATTR_BAGGAGE_REJECT_MAP_KEY)
            .map(|(_, v): (&String, &ArcAnySendSync)| v)
    } else {
        attrs.get(ATTR_BAGGAGE_REJECT_MAP_KEY)
    };
    if let Some(existing) = slot_opt
        && let Some(flag) = existing.downcast_ref::<PendingBaggageReject>()
    {
        flag.pending.store(true, Ordering::Release);
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(
        ATTR_BAGGAGE_REJECT_MAP_KEY.to_owned(),
        Arc::new(PendingBaggageReject {
            pending: AtomicBool::new(true),
        }),
    );
}

/// Consumes and reports whether [`BaggageRequestHook::try_handle_sync`] staged a rejection on `ctx`, retaining the slot for keep-alive reuse.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
///
/// # Returns
///
/// - `bool` - `true` when a staged rejection flag was active.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn take_reject_marker(ctx: &mut Context) -> bool {
    let attrs: &HashMap<String, ArcAnySendSync> = ctx.get_attributes();
    if attrs.is_empty() {
        return false;
    }
    let slot_opt: Option<&ArcAnySendSync> = if attrs.capacity() <= SMALL_MAP_SCAN_LIMIT {
        attrs
            .iter()
            .find(|(k, _): &(&String, &ArcAnySendSync)| k.as_str() == ATTR_BAGGAGE_REJECT_MAP_KEY)
            .map(|(_, v): (&String, &ArcAnySendSync)| v)
    } else {
        attrs.get(ATTR_BAGGAGE_REJECT_MAP_KEY)
    };
    slot_opt
        .and_then(|v: &ArcAnySendSync| v.downcast_ref::<PendingBaggageReject>())
        .is_some_and(|flag: &PendingBaggageReject| flag.pending.swap(false, Ordering::AcqRel))
}
