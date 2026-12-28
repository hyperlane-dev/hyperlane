use super::*;

/// Computes the 32-bit network mask for an IPv4 CIDR prefix length.
///
/// # Arguments
///
/// - `u8` - Prefix length in `0..=32`.
///
/// # Returns
///
/// - `u32` - High-bit prefix mask.
#[inline]
pub(crate) fn ipv4_prefix_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= IPV4_MAX_PREFIX {
        u32::MAX
    } else {
        u32::MAX << (IPV4_MAX_PREFIX - prefix_len)
    }
}

/// Computes the 128-bit network mask for an IPv6 CIDR prefix length.
///
/// # Arguments
///
/// - `u8` - Prefix length in `0..=128`.
///
/// # Returns
///
/// - `u128` - High-bit prefix mask.
#[inline]
pub(crate) fn ipv6_prefix_mask(prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= IPV6_MAX_PREFIX {
        u128::MAX
    } else {
        u128::MAX << (IPV6_MAX_PREFIX - prefix_len)
    }
}

/// Trims leading and trailing ASCII whitespace (`' '`, `'\t'`, `'\r'`, `'\n'`) from `bytes`.
///
/// # Arguments
///
/// - `&[u8]` - Raw ASCII byte slice.
///
/// # Returns
///
/// - `&[u8]` - Trimmed slice.
#[inline(always)]
pub(crate) fn trim_ascii_bytes(bytes: &[u8]) -> &[u8] {
    let mut start: usize = 0;
    let mut end: usize = bytes.len();
    while start < end && bytes[start].is_ascii_whitespace() {
        start += 1;
    }
    while end > start && bytes[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    &bytes[start..end]
}

/// Parses one decimal IPv4 octet starting at `idx`, rejecting leading zeros and values above `255`.
///
/// # Arguments
///
/// - `&[u8]` - Full ASCII token bytes.
/// - `&mut usize` - Running byte cursor advanced past the parsed octet.
///
/// # Returns
///
/// - `Option<u8>` - Parsed octet (`0..=255`), or `None` if malformed.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn parse_ipv4_octet_fast(bytes: &[u8], idx: &mut usize) -> Option<u8> {
    let len: usize = bytes.len();
    let i: usize = *idx;
    if i >= len {
        return None;
    }
    let d0: u8 = bytes[i].wrapping_sub(ASCII_ZERO);
    if d0 >= 10 {
        return None;
    }
    if d0 == 0 {
        if i + 1 < len && bytes[i + 1].wrapping_sub(ASCII_ZERO) < 10 {
            return None;
        }
        *idx = i + 1;
        return Some(0);
    }
    if i + 1 >= len {
        *idx = i + 1;
        return Some(d0);
    }
    let d1: u8 = bytes[i + 1].wrapping_sub(ASCII_ZERO);
    if d1 >= 10 {
        *idx = i + 1;
        return Some(d0);
    }
    let val2: u32 = u32::from(d0) * 10 + u32::from(d1);
    if i + 2 >= len {
        *idx = i + 2;
        return Some(val2 as u8);
    }
    let d2: u8 = bytes[i + 2].wrapping_sub(ASCII_ZERO);
    if d2 >= 10 {
        *idx = i + 2;
        return Some(val2 as u8);
    }
    let val3: u32 = val2 * 10 + u32::from(d2);
    if val3 > 255 || (i + 3 < len && bytes[i + 3].wrapping_sub(ASCII_ZERO) < 10) {
        return None;
    }
    *idx = i + 3;
    Some(val3 as u8)
}

/// Fast zero-allocation parser for decimal IPv4 addresses with optional `:port` suffix.
///
/// Rejects leading zeros (`"01"`) to match [`Ipv4Addr::from_str`] semantics strictly.
///
/// # Arguments
///
/// - `&[u8]` - Trimmed ASCII token bytes.
///
/// # Returns
///
/// - `Option<Ipv4Addr>` - Parsed IPv4 address when input is a valid `a.b.c.d` or `a.b.c.d:port`.
#[inline]
pub(crate) fn parse_ipv4_or_port_fast(bytes: &[u8]) -> Option<Ipv4Addr> {
    let len: usize = bytes.len();
    if !(7..=21).contains(&len) {
        return None;
    }
    let mut idx: usize = 0;
    let o0: u8 = parse_ipv4_octet_fast(bytes, &mut idx)?;
    if bytes[idx] != ASCII_DOT {
        return None;
    }
    idx += 1;
    let o1: u8 = parse_ipv4_octet_fast(bytes, &mut idx)?;
    if idx >= len || bytes[idx] != ASCII_DOT {
        return None;
    }
    idx += 1;
    let o2: u8 = parse_ipv4_octet_fast(bytes, &mut idx)?;
    if idx >= len || bytes[idx] != ASCII_DOT {
        return None;
    }
    idx += 1;
    let o3: u8 = parse_ipv4_octet_fast(bytes, &mut idx)?;
    if idx == len {
        return Some(Ipv4Addr::new(o0, o1, o2, o3));
    }
    if bytes[idx] != ASCII_COLON {
        return None;
    }
    idx += 1;
    if idx >= len {
        return None;
    }
    let mut port: u32 = 0;
    while idx < len {
        let d: u8 = bytes[idx].wrapping_sub(ASCII_ZERO);
        if d >= 10 {
            return None;
        }
        port = port * 10 + u32::from(d);
        if port > u32::from(u16::MAX) {
            return None;
        }
        idx += 1;
    }
    Some(Ipv4Addr::new(o0, o1, o2, o3))
}

/// Parses an already-trimmed address token byte slice from `X-Forwarded-For`, `X-Real-IP`, or RFC 7239 `Forwarded`.
///
/// Strips optional surrounding quotes, IPv6 brackets, and trailing `:port`, then canonicalizes IPv4-mapped IPv6.
///
/// # Arguments
///
/// - `&[u8]` - Trimmed header address token bytes.
///
/// # Returns
///
/// - `Option<IpAddr>` - Parsed and canonicalized IP address, or `None` when invalid/obfuscated.
#[inline]
pub(crate) fn parse_forwarded_ip_bytes(mut bytes: &[u8]) -> Option<IpAddr> {
    if !bytes.is_empty() && (bytes[0] == ASCII_QUOTE || bytes[bytes.len() - 1] == ASCII_QUOTE) {
        while !bytes.is_empty() && bytes[0] == ASCII_QUOTE {
            bytes = &bytes[1..];
        }
        while !bytes.is_empty() && bytes[bytes.len() - 1] == ASCII_QUOTE {
            bytes = &bytes[..bytes.len() - 1];
        }
        bytes = trim_ascii_bytes(bytes);
    }
    if bytes.is_empty() {
        return None;
    }
    let first: u8 = bytes[0];
    if first.is_ascii_digit()
        && let Some(v4) = parse_ipv4_or_port_fast(bytes)
    {
        return Some(IpAddr::V4(v4));
    }
    if first == ASCII_UNDERSCORE
        || (bytes.len() == FORWARDED_UNKNOWN.len()
            && bytes.eq_ignore_ascii_case(FORWARDED_UNKNOWN.as_bytes()))
    {
        return None;
    }
    let trimmed: &str = from_utf8(bytes).ok()?;
    if first == ASCII_LBRACKET {
        let after_open: &str = &trimmed[1..];
        let end_bracket: usize = after_open.find(']')?;
        let host: &str = &after_open[..end_bracket];
        return IpAddr::from_str(host).ok().map(ClientIp::canonicalize_ip);
    }
    if let Ok(ip) = IpAddr::from_str(trimmed) {
        return Some(ClientIp::canonicalize_ip(ip));
    }
    if let Ok(sock) = SocketAddr::from_str(trimmed) {
        return Some(ClientIp::canonicalize_ip(sock.ip()));
    }
    None
}

/// Parses an individual address token from `X-Forwarded-For`, `X-Real-IP`, or RFC 7239 `Forwarded`.
///
/// Strips optional surrounding quotes, IPv6 brackets, and trailing `:port`, then canonicalizes IPv4-mapped IPv6.
///
/// # Arguments
///
/// - `&str` - Raw header address token.
///
/// # Returns
///
/// - `Option<IpAddr>` - Parsed and canonicalized IP address, or `None` when invalid/obfuscated.
#[inline]
pub(crate) fn parse_forwarded_ip_token(raw: &str) -> Option<IpAddr> {
    parse_forwarded_ip_bytes(trim_ascii_bytes(raw.as_bytes()))
}

/// Finds the first occurrence of `needle` inside `bytes` using overlapping-tail 16-byte SIMD or SWAR scanning.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
/// - `u8` - Target delimiter byte.
///
/// # Returns
///
/// - `Option<usize>` - Byte offset of the first match, or `None`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_byte_simd(bytes: &[u8], needle: u8) -> Option<usize> {
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    {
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
                let eq_tail: uint8x16_t = vceqq_u8(vld1q_u8(ptr.add(tail_start)), vneedle);
                if vmaxvq_u8(eq_tail) != 0 {
                    let nibbles: u64 = vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(eq_tail), 4)),
                        0,
                    );
                    return Some(tail_start + ((nibbles.trailing_zeros() as usize) >> 2));
                }
                return None;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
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
                let tail: __m128i = _mm_loadu_si128(ptr.add(tail_start).cast::<__m128i>());
                let mask: i32 = _mm_movemask_epi8(_mm_cmpeq_epi8(tail, vneedle));
                if mask != 0 {
                    return Some(tail_start + (mask.trailing_zeros() as usize));
                }
                return None;
            }
        }
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let spread: u64 = SWAR_LO_ONES * u64::from(needle);
        let (chunks, tail): (&[[u8; 8]], &[u8]) = bytes.as_chunks::<8>();
        let mut idx: usize = 0;
        for &block in chunks {
            let word: u64 = u64::from_le_bytes(block);
            let xored: u64 = word ^ spread;
            let has_match: u64 = xored.wrapping_sub(SWAR_LO_ONES) & !xored & SWAR_HI_BITS;
            if has_match != 0 {
                return Some(idx + ((has_match.trailing_zeros() as usize) >> 3));
            }
            idx += 8;
        }
        let mut i: usize = 0;
        while i < tail.len() {
            if tail[i] == needle {
                return Some(idx + i);
            }
            i += 1;
        }
        return None;
    }
    #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
    {
        let mut i: usize = 0;
        while i < len {
            if bytes[i] == needle {
                return Some(i);
            }
            i += 1;
        }
        None
    }
}

/// Finds the last occurrence of `needle` inside `bytes` using overlapping-head 16-byte SIMD or SWAR scanning.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
/// - `u8` - Target delimiter byte.
///
/// # Returns
///
/// - `Option<usize>` - Byte offset of the last match, or `None`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn rfind_byte_simd(bytes: &[u8], needle: u8) -> Option<usize> {
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            unsafe {
                let vneedle: uint8x16_t = vdupq_n_u8(needle);
                let mut end: usize = len;
                while end > 16 {
                    let start: usize = end - 16;
                    let eq: uint8x16_t = vceqq_u8(vld1q_u8(ptr.add(start)), vneedle);
                    if vmaxvq_u8(eq) != 0 {
                        let nibbles: u64 = vget_lane_u64(
                            vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(eq), 4)),
                            0,
                        );
                        let lane: usize = 15 - ((nibbles.leading_zeros() as usize) >> 2);
                        return Some(start + lane);
                    }
                    end = start;
                }
                let eq_head: uint8x16_t = vceqq_u8(vld1q_u8(ptr), vneedle);
                if vmaxvq_u8(eq_head) != 0 {
                    let nibbles: u64 = vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(eq_head), 4)),
                        0,
                    );
                    let lane: usize = 15 - ((nibbles.leading_zeros() as usize) >> 2);
                    return Some(lane);
                }
                return None;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            unsafe {
                let vneedle: __m128i = _mm_set1_epi8(needle as i8);
                let mut end: usize = len;
                while end > 16 {
                    let start: usize = end - 16;
                    let chunk: __m128i = _mm_loadu_si128(ptr.add(start).cast::<__m128i>());
                    let mask: i32 = _mm_movemask_epi8(_mm_cmpeq_epi8(chunk, vneedle));
                    if mask != 0 {
                        let lane: usize = 31 - ((mask as u32).leading_zeros() as usize);
                        return Some(start + lane);
                    }
                    end = start;
                }
                let head: __m128i = _mm_loadu_si128(ptr.cast::<__m128i>());
                let mask: i32 = _mm_movemask_epi8(_mm_cmpeq_epi8(head, vneedle));
                if mask != 0 {
                    let lane: usize = 31 - ((mask as u32).leading_zeros() as usize);
                    return Some(lane);
                }
                return None;
            }
        }
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let spread: u64 = SWAR_LO_ONES * u64::from(needle);
        let mut end: usize = len;
        while end >= 8 {
            let start: usize = end - 8;
            let block: [u8; 8] = [
                bytes[start],
                bytes[start + 1],
                bytes[start + 2],
                bytes[start + 3],
                bytes[start + 4],
                bytes[start + 5],
                bytes[start + 6],
                bytes[start + 7],
            ];
            let word: u64 = u64::from_le_bytes(block);
            let xored: u64 = word ^ spread;
            let has_match: u64 = xored.wrapping_sub(SWAR_LO_ONES) & !xored & SWAR_HI_BITS;
            if has_match != 0 {
                let lane: usize = 7 - ((has_match.leading_zeros() as usize) >> 3);
                return Some(start + lane);
            }
            end = start;
        }
        let mut i: usize = end;
        while i > 0 {
            i -= 1;
            if bytes[i] == needle {
                return Some(i);
            }
        }
        return None;
    }
    #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
    {
        let mut i: usize = len;
        while i > 0 {
            i -= 1;
            if bytes[i] == needle {
                return Some(i);
            }
        }
        None
    }
}

/// Tests whether `bits` lies inside any of up to 8 SoA `(los, his)` IPv4 intervals using 4-wide SIMD.
///
/// Unused lanes must be padded with `(u32::MAX, 0)`.
///
/// # Arguments
///
/// - `&[u32; CIDR_V4_INLINE_LIMIT]` - Inclusive lower bounds.
/// - `&[u32; CIDR_V4_INLINE_LIMIT]` - Inclusive upper bounds.
/// - `u32` - Candidate IPv4 address bits.
///
/// # Returns
///
/// - `bool` - `true` when `bits` matches at least one interval.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn inline_v4_contains_simd(
    los: &[u32; CIDR_V4_INLINE_LIMIT],
    his: &[u32; CIDR_V4_INLINE_LIMIT],
    bits: u32,
) -> bool {
    #[cfg(target_arch = "aarch64")]
    unsafe {
        let vbits: uint32x4_t = vdupq_n_u32(bits);
        let lo0: uint32x4_t = vld1q_u32(los.as_ptr());
        let hi0: uint32x4_t = vld1q_u32(his.as_ptr());
        let hit0: uint32x4_t = vandq_u32(vcleq_u32(lo0, vbits), vcgeq_u32(hi0, vbits));
        let lo1: uint32x4_t = vld1q_u32(los.as_ptr().add(4));
        let hi1: uint32x4_t = vld1q_u32(his.as_ptr().add(4));
        let hit1: uint32x4_t = vandq_u32(vcleq_u32(lo1, vbits), vcgeq_u32(hi1, vbits));
        vmaxvq_u32(vorrq_u32(hit0, hit1)) != 0
    }
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let bias: __m128i = _mm_set1_epi32(SSE2_U32_SIGN_BIAS);
        let vbits: __m128i = _mm_xor_si128(_mm_set1_epi32(bits as i32), bias);
        let lo0: __m128i = _mm_xor_si128(_mm_loadu_si128(los.as_ptr().cast::<__m128i>()), bias);
        let hi0: __m128i = _mm_xor_si128(_mm_loadu_si128(his.as_ptr().cast::<__m128i>()), bias);
        let not_below0: __m128i = _mm_andnot_si128(_mm_cmpgt_epi32(lo0, vbits), _mm_set1_epi32(-1));
        let not_above0: __m128i = _mm_andnot_si128(_mm_cmpgt_epi32(vbits, hi0), _mm_set1_epi32(-1));
        let hit0: __m128i = _mm_and_si128(not_below0, not_above0);
        let lo1: __m128i =
            _mm_xor_si128(_mm_loadu_si128(los.as_ptr().add(4).cast::<__m128i>()), bias);
        let hi1: __m128i =
            _mm_xor_si128(_mm_loadu_si128(his.as_ptr().add(4).cast::<__m128i>()), bias);
        let not_below1: __m128i = _mm_andnot_si128(_mm_cmpgt_epi32(lo1, vbits), _mm_set1_epi32(-1));
        let not_above1: __m128i = _mm_andnot_si128(_mm_cmpgt_epi32(vbits, hi1), _mm_set1_epi32(-1));
        let hit1: __m128i = _mm_and_si128(not_below1, not_above1);
        _mm_movemask_epi8(_mm_or_si128(hit0, hit1)) != 0
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let mut i: usize = 0;
        while i < CIDR_V4_INLINE_LIMIT {
            if bits >= los[i] && bits <= his[i] {
                return true;
            }
            i += 1;
        }
        false
    }
}

/// Computes a 256-bit mixed prefilter bit index for a non-root `/`-anchored path (`len >= min_len`).
///
/// # Arguments
///
/// - `&[u8]` - Path bytes starting with `'/'`.
/// - `usize` - Minimum normalized length across non-root entries (`>= 2`).
///
/// # Returns
///
/// - `usize` - Bit index in `0..256`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn path_mix_bit(bytes: &[u8], min_len: usize) -> usize {
    if min_len >= 3 {
        (usize::from(bytes[1])
            .wrapping_mul(31)
            .wrapping_add(usize::from(bytes[2])))
            & 0xFF
    } else {
        usize::from(bytes[1])
    }
}

/// Extracts the `for=` value from a single RFC 7239 `Forwarded` element (semicolon-delimited parameters).
///
/// # Arguments
///
/// - `&str` - One comma-separated element of a `Forwarded` header.
///
/// # Returns
///
/// - `Option<IpAddr>` - Parsed canonicalized IP address from the `for=` directive.
#[inline]
pub(crate) fn parse_rfc7239_element_for(element: &str) -> Option<IpAddr> {
    let mut rest: &[u8] = element.as_bytes();
    loop {
        let (param, next): (&[u8], &[u8]) = match find_byte_simd(rest, ASCII_SEMICOLON) {
            Some(pos) => (&rest[..pos], &rest[pos + 1..]),
            None => (rest, &[]),
        };
        let trimmed: &[u8] = trim_ascii_bytes(param);
        if trimmed.len() > FORWARDED_FOR_PREFIX.len()
            && (trimmed[0] | 0x20) == ASCII_LOWER_F
            && (trimmed[1] | 0x20) == ASCII_LOWER_O
            && (trimmed[2] | 0x20) == ASCII_LOWER_R
            && trimmed[3] == ASCII_EQUALS
        {
            return parse_forwarded_ip_bytes(trim_ascii_bytes(
                &trimmed[FORWARDED_FOR_PREFIX.len()..],
            ));
        }
        if next.is_empty() {
            break;
        }
        rest = next;
    }
    None
}

/// Looks up a request header's values slice using linear scan on small maps to avoid SipHash.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Request header map.
/// - `&str` - Canonical lowercase header name.
///
/// # Returns
///
/// - `Option<&'a VecDeque<String>>` - Borrowed header value queue if present.
#[cfg(test)]
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_header_values<'a>(
    headers: &'a RequestHeaders,
    lower_name: &str,
) -> Option<&'a VecDeque<String>> {
    if headers.is_empty() {
        return None;
    }
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (key, vals) in headers.iter() {
            if key.as_str() == lower_name {
                return Some(vals);
            }
        }
        return None;
    }
    headers.get(lower_name)
}

/// Maps a byte length into its saturating 64-bit length mask bit (`0..=63`).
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

/// Scans `X-Forwarded-For`, optional `Forwarded`, and optional `X-Real-IP` headers in a single pass on compact maps.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Request header map.
/// - `bool` - Whether `Forwarded` is trusted.
/// - `bool` - Whether `X-Real-IP` is trusted.
///
/// # Returns
///
/// - `ScannedProxyHeaders<'a>` - Borrowed header queues for `X-Forwarded-For`, `Forwarded`, and `X-Real-IP`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn scan_proxy_headers<'a>(
    headers: &'a RequestHeaders,
    trust_forwarded: bool,
    trust_x_real_ip: bool,
) -> ScannedProxyHeaders<'a> {
    if headers.is_empty() {
        return ScannedProxyHeaders {
            xff: None,
            fwd: None,
            xri: None,
        };
    }
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        let mut xff: Option<&'a VecDeque<String>> = None;
        let mut fwd: Option<&'a VecDeque<String>> = None;
        let mut xri: Option<&'a VecDeque<String>> = None;
        for (key, vals) in headers.iter() {
            if key.as_str() == X_FORWARDED_FOR {
                xff = Some(vals);
            } else if trust_forwarded && key.as_str() == FORWARDED {
                fwd = Some(vals);
            } else if trust_x_real_ip && key.as_str() == X_REAL_IP {
                xri = Some(vals);
            }
        }
        return ScannedProxyHeaders { xff, fwd, xri };
    }
    let xff: Option<&'a VecDeque<String>> = headers.get(X_FORWARDED_FOR);
    let fwd: Option<&'a VecDeque<String>> = if trust_forwarded {
        headers.get(FORWARDED)
    } else {
        None
    };
    let xri: Option<&'a VecDeque<String>> = if trust_x_real_ip {
        headers.get(X_REAL_IP)
    } else {
        None
    };
    ScannedProxyHeaders { xff, fwd, xri }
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
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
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

/// Finds an immutable attribute reference by `map_key`, avoiding SipHash on small attribute maps.
///
/// # Arguments
///
/// - `&'a HashMap<String, ArcAnySendSync>` - Context attribute map.
/// - `&str` - Preformatted attribute map key.
///
/// # Returns
///
/// - `Option<&'a ArcAnySendSync>` - Attribute reference, if present.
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
        for (k, slot) in attrs.iter() {
            if k.as_str() == map_key {
                return Some(slot);
            }
        }
        return None;
    }
    attrs.get(map_key)
}

/// Peels trusted proxy hops right-to-left from `X-Forwarded-For` header values without allocating.
///
/// # Arguments
///
/// - `&VecDeque<String>` - All `X-Forwarded-For` header lines in wire order.
/// - `&CidrTable` - Trusted proxy CIDR table.
/// - `usize` - Maximum number of trusted hops to peel.
///
/// # Returns
///
/// - `Option<IpAddr>` - First untrusted IP encountered right-to-left, or the leftmost valid trusted IP.
pub(crate) fn peel_xff_right_to_left(
    values: &VecDeque<String>,
    trusted_proxies: &CidrTable,
    max_hops: usize,
) -> Option<IpAddr> {
    if values.len() == 1 {
        let raw: &[u8] = values[0].as_bytes();
        if (7..=15).contains(&raw.len())
            && raw[0].is_ascii_digit()
            && let Some(v4) = parse_ipv4_or_port_fast(raw)
        {
            return Some(IpAddr::V4(v4));
        }
    }
    let mut last_valid: Option<IpAddr> = None;
    let mut peeled: usize = 0;
    for header_val in values.iter().rev() {
        let mut rest: &[u8] = header_val.as_bytes();
        while !rest.is_empty() {
            let (token, next_rest): (&[u8], &[u8]) = match rfind_byte_simd(rest, ASCII_COMMA) {
                Some(pos) => (&rest[pos + 1..], &rest[..pos]),
                None => (rest, &[]),
            };
            let trimmed: &[u8] = trim_ascii_bytes(token);
            if !trimmed.is_empty() {
                let Some(ip) = parse_forwarded_ip_bytes(trimmed) else {
                    return last_valid;
                };
                last_valid = Some(ip);
                if trusted_proxies.contains_canonical(ip) && peeled < max_hops {
                    peeled += 1;
                } else {
                    return Some(ip);
                }
            }
            rest = next_rest;
        }
    }
    last_valid
}

/// Peels trusted proxy hops right-to-left from RFC 7239 `Forwarded` header values without allocating.
///
/// # Arguments
///
/// - `&VecDeque<String>` - All `Forwarded` header lines in wire order.
/// - `&CidrTable` - Trusted proxy CIDR table.
/// - `usize` - Maximum number of trusted hops to peel.
///
/// # Returns
///
/// - `Option<IpAddr>` - First untrusted IP encountered right-to-left, or the leftmost valid trusted IP.
pub(crate) fn peel_forwarded_right_to_left(
    values: &VecDeque<String>,
    trusted_proxies: &CidrTable,
    max_hops: usize,
) -> Option<IpAddr> {
    let mut last_valid: Option<IpAddr> = None;
    let mut peeled: usize = 0;
    for header_val in values.iter().rev() {
        let mut rest: &[u8] = header_val.as_bytes();
        while !rest.is_empty() {
            let (elem_bytes, next_rest): (&[u8], &[u8]) = match rfind_byte_simd(rest, ASCII_COMMA) {
                Some(pos) => (&rest[pos + 1..], &rest[..pos]),
                None => (rest, &[]),
            };
            let trimmed_bytes: &[u8] = trim_ascii_bytes(elem_bytes);
            if !trimmed_bytes.is_empty() {
                // SAFETY: `header_val` is valid UTF-8 split only on ASCII comma and ASCII whitespace.
                let trimmed: &str = unsafe { from_utf8_unchecked(trimmed_bytes) };
                let Some(ip) = parse_rfc7239_element_for(trimmed) else {
                    return last_valid;
                };
                last_valid = Some(ip);
                if trusted_proxies.contains_canonical(ip) && peeled < max_hops {
                    peeled += 1;
                } else {
                    return Some(ip);
                }
            }
            rest = next_rest;
        }
    }
    last_valid
}

/// Normalizes a path prefix by stripping trailing slashes while keeping `"/"` intact.
///
/// # Arguments
///
/// - `&str` - Raw path prefix.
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

/// Checks whether `path` matches normalized `prefix` on a URL segment boundary.
///
/// # Arguments
///
/// - `&str` - Request path.
/// - `&str` - Normalized path prefix.
///
/// # Returns
///
/// - `bool` - `true` when `path` equals `prefix` or starts with `prefix` followed by `'/'`.
#[inline(always)]
pub(crate) fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    let p_bytes: &[u8] = prefix.as_bytes();
    let plen: usize = p_bytes.len();
    if plen == 1 && p_bytes[0] == ASCII_SLASH {
        return true;
    }
    let path_bytes: &[u8] = path.as_bytes();
    if path_bytes.len() < plen {
        return false;
    }
    if path_bytes.len() > plen && path_bytes[plen] != ASCII_SLASH {
        return false;
    }
    if path_bytes[plen - 1] != p_bytes[plen - 1] {
        return false;
    }
    &path_bytes[..plen] == p_bytes
}

/// Searches a sorted disjoint IPv4 `(start, end)` interval slice for `bits`.
///
/// # Arguments
///
/// - `&[(u32, u32)]` - Sorted disjoint `(start, end)` intervals.
/// - `u32` - Candidate IPv4 address bits.
///
/// # Returns
///
/// - `bool` - `true` when `bits` lies inside one interval.
#[inline(always)]
pub(crate) fn intervals_contain_v4(slice: &[(u32, u32)], bits: u32) -> bool {
    if slice.len() <= CIDR_BUCKET_LINEAR_LIMIT {
        for &(lo, hi) in slice {
            if bits < lo {
                return false;
            }
            if bits <= hi {
                return true;
            }
        }
        return false;
    }
    let idx: usize = slice.partition_point(|&(lo, _): &(u32, u32)| lo <= bits);
    idx > 0 && bits <= slice[idx - 1].1
}

/// Searches a sorted disjoint IPv6 `(start, end)` interval slice for `bits`.
///
/// # Arguments
///
/// - `&[(u128, u128)]` - Sorted disjoint `(start, end)` intervals.
/// - `u128` - Candidate IPv6 address bits.
///
/// # Returns
///
/// - `bool` - `true` when `bits` lies inside one interval.
#[inline(always)]
pub(crate) fn intervals_contain_v6(slice: &[(u128, u128)], bits: u128) -> bool {
    if slice.len() <= CIDR_BUCKET_LINEAR_LIMIT {
        for &(lo, hi) in slice {
            if bits < lo {
                return false;
            }
            if bits <= hi {
                return true;
            }
        }
        return false;
    }
    let idx: usize = slice.partition_point(|&(lo, _): &(u128, u128)| lo <= bits);
    idx > 0 && bits <= slice[idx - 1].1
}

/// Sorts and merges overlapping or adjacent IPv4 `(start, end)` intervals in place.
///
/// # Arguments
///
/// - `&mut Vec<(u32, u32)>` - Raw IPv4 CIDR intervals.
pub(crate) fn merge_v4_intervals(intervals: &mut Vec<(u32, u32)>) {
    if intervals.len() <= 1 {
        return;
    }
    intervals.sort_unstable();
    let mut write: usize = 0;
    for read in 1..intervals.len() {
        let (lo, hi): (u32, u32) = intervals[read];
        let cur_hi: u32 = intervals[write].1;
        if lo <= cur_hi.saturating_add(1) {
            if hi > cur_hi {
                intervals[write].1 = hi;
            }
        } else {
            write += 1;
            intervals[write] = (lo, hi);
        }
    }
    intervals.truncate(write + 1);
}

/// Sorts and merges overlapping or adjacent IPv6 `(start, end)` intervals in place.
///
/// # Arguments
///
/// - `&mut Vec<(u128, u128)>` - Raw IPv6 CIDR intervals.
pub(crate) fn merge_v6_intervals(intervals: &mut Vec<(u128, u128)>) {
    if intervals.len() <= 1 {
        return;
    }
    intervals.sort_unstable();
    let mut write: usize = 0;
    for read in 1..intervals.len() {
        let (lo, hi): (u128, u128) = intervals[read];
        let cur_hi: u128 = intervals[write].1;
        if lo <= cur_hi.saturating_add(1) {
            if hi > cur_hi {
                intervals[write].1 = hi;
            }
        } else {
            write += 1;
            intervals[write] = (lo, hi);
        }
    }
    intervals.truncate(write + 1);
}
