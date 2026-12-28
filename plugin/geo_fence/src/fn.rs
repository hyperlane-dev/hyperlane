use super::*;

/// Returns the calling thread's dedicated cache-line-isolated telemetry stripe index (`0..32`).
///
/// # Returns
///
/// - `usize` - Thread-local stripe index.
#[inline(always)]
pub(crate) fn current_geo_fence_stripe() -> usize {
    GEO_FENCE_THREAD_STRIPE.with(|idx: &usize| *idx)
}

/// Sets the bit corresponding to `byte` inside a 256-bit prefilter bitset.
///
/// # Arguments
///
/// - `&mut ByteBitset256` - Target 256-bit prefilter mask.
/// - `u8` - Byte value to insert.
#[inline(always)]
pub(crate) fn bitset_set(mask: &mut ByteBitset256, byte: u8) {
    let word: usize = usize::from(byte >> 6);
    let bit: u32 = u32::from(byte & 63);
    mask[word] |= 1u64 << bit;
}

/// Tests whether `byte` is set inside a 256-bit prefilter bitset.
///
/// # Arguments
///
/// - `&ByteBitset256` - Prefilter mask to query.
/// - `u8` - Byte value to test.
///
/// # Returns
///
/// - `bool` - `true` when the bit is set.
#[inline(always)]
pub(crate) fn bitset_contains(mask: &ByteBitset256, byte: u8) -> bool {
    let word: usize = usize::from(byte >> 6);
    let bit: u32 = u32::from(byte & 63);
    ((mask[word] >> bit) & 1) != 0
}

/// Trims leading and trailing HTTP optional whitespace (`' '` and `'\t'`) from `bytes`.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
///
/// # Returns
///
/// - `&[u8]` - Trimmed byte slice.
#[inline(always)]
pub(crate) fn trim_ows(bytes: &[u8]) -> &[u8] {
    let mut start: usize = 0;
    let mut end: usize = bytes.len();
    while start < end && (bytes[start] == BYTE_SPACE || bytes[start] == BYTE_TAB) {
        start += 1;
    }
    while end > start && (bytes[end - 1] == BYTE_SPACE || bytes[end - 1] == BYTE_TAB) {
        end -= 1;
    }
    &bytes[start..end]
}

/// Maps a header name length to its 64-bit folded bitmask bit (`1 << (len & 63)`).
///
/// # Arguments
///
/// - `usize` - Header name byte length.
///
/// # Returns
///
/// - `u64` - Single-bit length mask.
#[inline(always)]
pub(crate) fn header_len_bit(len: usize) -> u64 {
    1u64 << ((len & 63) as u32)
}

/// Validates that `bytes` consists exclusively of printable ASCII (`0x20..=0x7E`) using 16-byte SIMD, 8-byte SWAR, and scalar tail.
///
/// # Arguments
///
/// - `&[u8]` - Candidate ASCII byte slice.
///
/// # Returns
///
/// - `bool` - `true` when every byte is printable ASCII.
#[inline]
pub(crate) fn is_printable_ascii_simd(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64` and every 16-byte load stays within `0..len`.
        unsafe {
            let v_sp: uint8x16_t = vdupq_n_u8(BYTE_SPACE);
            let v_del: uint8x16_t = vdupq_n_u8(BYTE_DEL);
            let mut i: usize = 0;
            while i + 16 < len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(i));
                let bad: uint8x16_t = vorrq_u8(vcltq_u8(chunk, v_sp), vcgeq_u8(chunk, v_del));
                if vmaxvq_u8(bad) != 0 {
                    return false;
                }
                i += 16;
            }
            let tail: uint8x16_t = vld1q_u8(ptr.add(len - 16));
            let bad: uint8x16_t = vorrq_u8(vcltq_u8(tail, v_sp), vcgeq_u8(tail, v_del));
            return vmaxvq_u8(bad) == 0;
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64` and every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let v_bias: __m128i = _mm_set1_epi8(i8::MIN);
            let v_lo: __m128i = _mm_set1_epi8(i8::MIN.wrapping_add(BYTE_SPACE as i8));
            let v_hi: __m128i = _mm_set1_epi8(i8::MIN.wrapping_add(0x7E));
            let mut i: usize = 0;
            while i + 16 < len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(i).cast::<__m128i>());
                let biased: __m128i = _mm_add_epi8(chunk, v_bias);
                let bad: __m128i =
                    _mm_or_si128(_mm_cmplt_epi8(biased, v_lo), _mm_cmpgt_epi8(biased, v_hi));
                if _mm_movemask_epi8(bad) != 0 {
                    return false;
                }
                i += 16;
            }
            let tail: __m128i = _mm_loadu_si128(ptr.add(len - 16).cast::<__m128i>());
            let biased: __m128i = _mm_add_epi8(tail, v_bias);
            let bad: __m128i =
                _mm_or_si128(_mm_cmplt_epi8(biased, v_lo), _mm_cmpgt_epi8(biased, v_hi));
            return _mm_movemask_epi8(bad) == 0;
        }
    }
    let mut i: usize = 0;
    if len >= 8 {
        let word: u64 = u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        let bad_hi: u64 = word & SWAR_HI_BITS;
        let bad_lo: u64 = word.wrapping_sub(SWAR_LO_ONES * u64::from(BYTE_SPACE)) & SWAR_HI_BITS;
        let bad_del: u64 = word.wrapping_add(SWAR_LO_ONES) & SWAR_HI_BITS;
        if ((bad_hi | bad_lo) | bad_del) != 0 {
            return false;
        }
        i = 8;
    }
    while i < len {
        if !(BYTE_SPACE..BYTE_DEL).contains(&bytes[i]) {
            return false;
        }
        i += 1;
    }
    true
}

/// Validates that `bytes` consists exclusively of visible non-space ASCII (`0x21..=0x7E`) using 16-byte SIMD, 8-byte SWAR, and scalar tail.
///
/// # Arguments
///
/// - `&[u8]` - Candidate URL or path bytes.
///
/// # Returns
///
/// - `bool` - `true` when every byte is in `0x21..=0x7E`.
#[inline]
pub(crate) fn is_vchar_ascii_simd(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64` and every 16-byte load stays within `0..len`.
        unsafe {
            let v_lo: uint8x16_t = vdupq_n_u8(0x21);
            let v_del: uint8x16_t = vdupq_n_u8(BYTE_DEL);
            let mut i: usize = 0;
            while i + 16 < len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(i));
                let bad: uint8x16_t = vorrq_u8(vcltq_u8(chunk, v_lo), vcgeq_u8(chunk, v_del));
                if vmaxvq_u8(bad) != 0 {
                    return false;
                }
                i += 16;
            }
            let tail: uint8x16_t = vld1q_u8(ptr.add(len - 16));
            let bad: uint8x16_t = vorrq_u8(vcltq_u8(tail, v_lo), vcgeq_u8(tail, v_del));
            return vmaxvq_u8(bad) == 0;
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64` and every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let v_bias: __m128i = _mm_set1_epi8(i8::MIN);
            let v_lo: __m128i = _mm_set1_epi8(i8::MIN.wrapping_add(0x21));
            let v_hi: __m128i = _mm_set1_epi8(i8::MIN.wrapping_add(0x7E));
            let mut i: usize = 0;
            while i + 16 < len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(i).cast::<__m128i>());
                let biased: __m128i = _mm_add_epi8(chunk, v_bias);
                let bad: __m128i =
                    _mm_or_si128(_mm_cmplt_epi8(biased, v_lo), _mm_cmpgt_epi8(biased, v_hi));
                if _mm_movemask_epi8(bad) != 0 {
                    return false;
                }
                i += 16;
            }
            let tail: __m128i = _mm_loadu_si128(ptr.add(len - 16).cast::<__m128i>());
            let biased: __m128i = _mm_add_epi8(tail, v_bias);
            let bad: __m128i =
                _mm_or_si128(_mm_cmplt_epi8(biased, v_lo), _mm_cmpgt_epi8(biased, v_hi));
            return _mm_movemask_epi8(bad) == 0;
        }
    }
    let mut i: usize = 0;
    if len >= 8 {
        let word: u64 = u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        let bad_hi: u64 = word & SWAR_HI_BITS;
        let bad_lo: u64 = word.wrapping_sub(SWAR_LO_ONES * 0x21u64) & SWAR_HI_BITS;
        let bad_del: u64 = word.wrapping_add(SWAR_LO_ONES) & SWAR_HI_BITS;
        if ((bad_hi | bad_lo) | bad_del) != 0 {
            return false;
        }
        i = 8;
    }
    while i < len {
        let b: u8 = bytes[i];
        if b <= BYTE_SPACE || b >= BYTE_DEL {
            return false;
        }
        i += 1;
    }
    true
}

/// Validates that `name` is a non-empty RFC 9110 HTTP header token within `MAX_CONFIG_STR_LEN`.
///
/// # Arguments
///
/// - `&str` - Candidate HTTP header name.
///
/// # Returns
///
/// - `bool` - `true` when valid.
#[inline]
pub(crate) fn is_valid_header_name(name: &str) -> bool {
    let bytes: &[u8] = name.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_CONFIG_STR_LEN {
        return false;
    }
    for &b in bytes {
        if HTTP_TOKEN_LUT[usize::from(b)] == 0 {
            return false;
        }
    }
    true
}

/// Parses a 2-letter ASCII ISO-3166-1 alpha-2 country code into uppercase `[u8; 2]`.
///
/// Rejects invalid lengths, non-ASCII letters, and the Cloudflare unknown sentinel `"XX"`.
///
/// # Arguments
///
/// - `&str` - Raw country code string (with optional surrounding OWS).
///
/// # Returns
///
/// - `Option<[u8; 2]>` - Uppercase 2-byte country code, or `None` when unknown/invalid.
#[inline(always)]
pub(crate) fn parse_country_code_header(raw: &str) -> Option<[u8; 2]> {
    let bytes: &[u8] = trim_ows(raw.as_bytes());
    if bytes.len() != 2 {
        return None;
    }
    let c0: u8 = bytes[0] & !0x20;
    let c1: u8 = bytes[1] & !0x20;
    if !c0.is_ascii_uppercase() || !c1.is_ascii_uppercase() {
        return None;
    }
    if c0 == b'X' && c1 == b'X' {
        return None;
    }
    Some([c0, c1])
}

/// Parses a strict 2-letter ISO-3166-1 alpha-2 country code for policy configuration (`AA..=ZZ`).
///
/// # Arguments
///
/// - `&str` - Configured country code string.
///
/// # Returns
///
/// - `Result<[u8; 2], GeoFenceError>` - Uppercase 2-byte country code or validation error.
#[inline]
pub(crate) fn parse_country_code_config(raw: &str) -> Result<[u8; 2], GeoFenceError> {
    let bytes: &[u8] = raw.trim().as_bytes();
    if bytes.len() != 2 || !bytes[0].is_ascii_alphabetic() || !bytes[1].is_ascii_alphabetic() {
        return Err(GeoFenceError::InvalidCountryCode(raw.to_owned()));
    }
    Ok([bytes[0].to_ascii_uppercase(), bytes[1].to_ascii_uppercase()])
}

/// Parses an ASN header value (`"13335"`, `"AS13335"`, or `"as13335"`) into a non-zero `u32`.
///
/// # Arguments
///
/// - `&str` - Raw ASN header value.
///
/// # Returns
///
/// - `Option<u32>` - Parsed non-zero ASN, or `None` when invalid or zero.
#[inline]
pub(crate) fn parse_asn_value(raw: &str) -> Option<u32> {
    let mut bytes: &[u8] = trim_ows(raw.as_bytes());
    if bytes.len() >= 2 && (bytes[0] | 0x20) == b'a' && (bytes[1] | 0x20) == b's' {
        bytes = &bytes[2..];
    }
    if bytes.is_empty() {
        return None;
    }
    let mut acc: u32 = 0;
    for &b in bytes {
        let d: u8 = b.wrapping_sub(BYTE_ZERO);
        if d >= 10 {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add(u32::from(d))?;
    }
    if acc == 0 {
        return None;
    }
    Some(acc)
}

/// Sanitizes an incoming `X-Geo-Region` header value (`1..=MAX_REGION_LEN` printable ASCII) without allocating.
///
/// # Arguments
///
/// - `&str` - Raw region header value.
///
/// # Returns
///
/// - `Option<&str>` - Trimmed validated region slice, or `None` when empty, oversized, or unsafe.
#[inline]
pub(crate) fn parse_region_ref(raw: &str) -> Option<&str> {
    let bytes: &[u8] = trim_ows(raw.as_bytes());
    if bytes.is_empty() || bytes.len() > MAX_REGION_LEN || !is_printable_ascii_simd(bytes) {
        return None;
    }
    // SAFETY: `bytes` passed `is_printable_ascii_simd` and is therefore strictly valid ASCII/UTF-8.
    Some(unsafe { from_utf8_unchecked(bytes) })
}

/// Sanitizes an incoming `X-Geo-Region` header value (`1..=MAX_REGION_LEN` printable ASCII).
///
/// # Arguments
///
/// - `&str` - Raw region header value.
///
/// # Returns
///
/// - `Option<String>` - Trimmed validated region string, or `None` when empty, oversized, or unsafe.
#[cfg(test)]
#[inline]
pub(crate) fn parse_region_value(raw: &str) -> Option<String> {
    parse_region_ref(raw).map(str::to_owned)
}

/// Looks up `asn` in a sorted deduplicated `u32` slice using 4-wide NEON/SSE2 SIMD for small sets
/// and binary search for larger sets.
///
/// # Arguments
///
/// - `&[u32]` - Sorted deduplicated ASN slice.
/// - `u32` - Candidate ASN.
///
/// # Returns
///
/// - `bool` - `true` when `asn` is present.
#[inline]
pub(crate) fn asn_slice_contains(asns: &[u32], asn: u32) -> bool {
    let len: usize = asns.len();
    if len == 0 {
        return false;
    }
    if len > ASN_SIMD_LINEAR_LIMIT {
        return asns.binary_search(&asn).is_ok();
    }
    let mut i: usize = 0;
    #[cfg(target_arch = "aarch64")]
    if len >= 4 {
        let ptr: *const u32 = asns.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64` and every 4-lane `u32` load stays within `0..len`.
        unsafe {
            let needle: uint32x4_t = vdupq_n_u32(asn);
            while i + 4 <= len {
                let chunk: uint32x4_t = vld1q_u32(ptr.add(i));
                if vmaxvq_u32(vceqq_u32(chunk, needle)) != 0 {
                    return true;
                }
                i += 4;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 4 {
        let ptr: *const u32 = asns.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64` and every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let needle: __m128i = _mm_set1_epi32(asn as i32);
            while i + 4 <= len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(i).cast::<__m128i>());
                if _mm_movemask_epi8(_mm_cmpeq_epi32(chunk, needle)) != 0 {
                    return true;
                }
                i += 4;
            }
        }
    }
    while i < len {
        if asns[i] == asn {
            return true;
        }
        i += 1;
    }
    false
}

/// Validates and normalizes an exact path or segment-bounded prefix (starts with `'/'`, no trailing `'/'` except root).
///
/// # Arguments
///
/// - `&str` - Raw configured path string.
///
/// # Returns
///
/// - `Result<Box<str>, GeoFenceError>` - Normalized path or [`GeoFenceError::InvalidPath`].
pub(crate) fn normalize_config_path(raw: &str) -> Result<Box<str>, GeoFenceError> {
    let bytes: &[u8] = raw.as_bytes();
    if bytes.is_empty()
        || bytes.len() > MAX_CONFIG_STR_LEN
        || bytes[0] != BYTE_SLASH
        || !is_vchar_ascii_simd(bytes)
    {
        return Err(GeoFenceError::InvalidPath(raw.to_owned()));
    }
    let trimmed: &str = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        Ok(Box::from(ROOT_PATH))
    } else {
        Ok(Box::from(trimmed))
    }
}

/// Normalizes an incoming request path without allocation (trims trailing `'/'`, preserving `"/"`).
///
/// # Arguments
///
/// - `&str` - Incoming HTTP request path.
///
/// # Returns
///
/// - `&str` - Normalized path slice.
#[inline(always)]
pub(crate) fn normalize_request_path(path: &str) -> &str {
    if path.len() <= 1 {
        return path;
    }
    let trimmed: &str = path.trim_end_matches('/');
    if trimmed.is_empty() {
        ROOT_PATH
    } else {
        trimmed
    }
}

/// Reports whether normalized `path` matches normalized `prefix` on a `'/'` segment boundary.
///
/// # Arguments
///
/// - `&str` - Normalized incoming request path.
/// - `&str` - Normalized rule prefix (`"/"` or `"/a/b"`).
///
/// # Returns
///
/// - `bool` - `true` when `path` equals `prefix` or starts with `prefix/` (or `prefix == "/"`).
#[inline(always)]
pub(crate) fn matches_segment_prefix(path: &str, prefix: &str) -> bool {
    if prefix == ROOT_PATH {
        return true;
    }
    let pb: &[u8] = path.as_bytes();
    let rb: &[u8] = prefix.as_bytes();
    if pb.len() < rb.len() {
        return false;
    }
    if pb.len() > rb.len() && pb[rb.len()] != BYTE_SLASH {
        return false;
    }
    &pb[..rb.len()] == rb
}

/// Canonicalizes an [`IpAddr`] by unwrapping IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to IPv4.
///
/// # Arguments
///
/// - `IpAddr` - Raw peer IP address.
///
/// # Returns
///
/// - `IpAddr` - Canonicalized IP address.
#[inline(always)]
pub(crate) fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

/// Computes the inclusive IPv4 `(start, end)` range for an IPv4 CIDR prefix.
///
/// # Arguments
///
/// - `Ipv4Addr` - Network IPv4 address.
/// - `u8` - Prefix length (`0..=32`).
///
/// # Returns
///
/// - `(u32, u32)` - Inclusive `(start, end)` host-order range.
#[inline]
pub(crate) fn ipv4_cidr_range(addr: Ipv4Addr, prefix: u8) -> (u32, u32) {
    let raw: u32 = u32::from(addr);
    let mask: u32 = if prefix == 0 {
        0
    } else {
        u32::MAX << (IPV4_MAX_PREFIX - prefix)
    };
    let start: u32 = raw & mask;
    let end: u32 = start | !mask;
    (start, end)
}

/// Computes the inclusive IPv6 `(start, end)` range for an IPv6 CIDR prefix.
///
/// # Arguments
///
/// - `Ipv6Addr` - Network IPv6 address.
/// - `u8` - Prefix length (`0..=128`).
///
/// # Returns
///
/// - `(u128, u128)` - Inclusive `(start, end)` range.
#[inline]
pub(crate) fn ipv6_cidr_range(addr: Ipv6Addr, prefix: u8) -> (u128, u128) {
    let raw: u128 = u128::from(addr);
    let mask: u128 = if prefix == 0 {
        0
    } else {
        u128::MAX << (IPV6_MAX_PREFIX - prefix)
    };
    let start: u128 = raw & mask;
    let end: u128 = start | !mask;
    (start, end)
}

/// Parses an IPv4 or IPv6 CIDR string (or bare host IP) into inclusive ranges.
///
/// # Arguments
///
/// - `&str` - Raw CIDR string (e.g. `"10.0.0.0/8"`, `"127.0.0.1"`, `"fc00::/7"`).
///
/// # Returns
///
/// - `Result<ParsedCidrRange, GeoFenceError>` - `Ok(Ok(v4))`, `Ok(Err(v6))`, or error.
pub(crate) fn parse_cidr_range(raw: &str) -> Result<ParsedCidrRange, GeoFenceError> {
    let trimmed: &str = raw.trim();
    let (ip_str, prefix_opt): (&str, Option<&str>) = match trimmed.find('/') {
        Some(pos) => (&trimmed[..pos], Some(&trimmed[pos + 1..])),
        None => (trimmed, None),
    };
    let ip: IpAddr =
        IpAddr::from_str(ip_str).map_err(|_| GeoFenceError::InvalidCidr(raw.to_owned()))?;
    match ip {
        IpAddr::V4(v4) => {
            let prefix: u8 = match prefix_opt {
                Some(p) => p
                    .parse::<u8>()
                    .map_err(|_| GeoFenceError::InvalidCidr(raw.to_owned()))?,
                None => IPV4_MAX_PREFIX,
            };
            if prefix > IPV4_MAX_PREFIX {
                return Err(GeoFenceError::InvalidCidr(raw.to_owned()));
            }
            Ok(Ok(ipv4_cidr_range(v4, prefix)))
        }
        IpAddr::V6(v6) => {
            let prefix: u8 = match prefix_opt {
                Some(p) => p
                    .parse::<u8>()
                    .map_err(|_| GeoFenceError::InvalidCidr(raw.to_owned()))?,
                None => IPV6_MAX_PREFIX,
            };
            if prefix > IPV6_MAX_PREFIX {
                return Err(GeoFenceError::InvalidCidr(raw.to_owned()));
            }
            Ok(Err(ipv6_cidr_range(v6, prefix)))
        }
    }
}

/// Sorts and merges overlapping or adjacent inclusive IPv4 `(start, end)` ranges.
///
/// # Arguments
///
/// - `&mut Vec<(u32, u32)>` - Raw IPv4 ranges to normalize in place.
pub(crate) fn merge_u32_ranges(ranges: &mut Vec<(u32, u32)>) {
    if ranges.len() <= 1 {
        return;
    }
    ranges.sort_unstable();
    let mut write: usize = 0;
    let mut read: usize = 1;
    while read < ranges.len() {
        let (next_s, next_e): (u32, u32) = ranges[read];
        let (_, cur_e): (u32, u32) = ranges[write];
        if next_s <= cur_e.saturating_add(1) {
            if next_e > cur_e {
                ranges[write].1 = next_e;
            }
        } else {
            write += 1;
            ranges[write] = (next_s, next_e);
        }
        read += 1;
    }
    ranges.truncate(write + 1);
}

/// Sorts and merges overlapping or adjacent inclusive IPv6 `(start, end)` ranges.
///
/// # Arguments
///
/// - `&mut Vec<(u128, u128)>` - Raw IPv6 ranges to normalize in place.
pub(crate) fn merge_u128_ranges(ranges: &mut Vec<(u128, u128)>) {
    if ranges.len() <= 1 {
        return;
    }
    ranges.sort_unstable();
    let mut write: usize = 0;
    let mut read: usize = 1;
    while read < ranges.len() {
        let (next_s, next_e): (u128, u128) = ranges[read];
        let (_, cur_e): (u128, u128) = ranges[write];
        if next_s <= cur_e.saturating_add(1) {
            if next_e > cur_e {
                ranges[write].1 = next_e;
            }
        } else {
            write += 1;
            ranges[write] = (next_s, next_e);
        }
        read += 1;
    }
    ranges.truncate(write + 1);
}

/// Formats a decimal `usize` into an uninitialized 20-byte stack buffer.
///
/// # Arguments
///
/// - `usize` - Non-negative integer length.
/// - `&mut UsizeStackBuf` - Uninitialized stack output buffer.
///
/// # Returns
///
/// - `&[u8]` - Borrowed ASCII decimal bytes backed by `buf`.
#[inline]
pub(crate) fn format_usize_stack(mut value: usize, buf: &mut UsizeStackBuf) -> &[u8] {
    let mut pos: usize = USIZE_STACK_CAP;
    while value >= 100 {
        let pair: usize = (value % 100) * 2;
        value /= 100;
        pos -= 2;
        buf[pos].write(DEC_PAIR_LUT[pair]);
        buf[pos + 1].write(DEC_PAIR_LUT[pair + 1]);
    }
    if value >= 10 {
        let pair: usize = value * 2;
        pos -= 2;
        buf[pos].write(DEC_PAIR_LUT[pair]);
        buf[pos + 1].write(DEC_PAIR_LUT[pair + 1]);
    } else {
        pos -= 1;
        buf[pos].write(BYTE_ZERO + (value as u8));
    }
    // SAFETY: Every byte in `pos..USIZE_STACK_CAP` was initialized above.
    unsafe { from_raw_parts(buf.as_ptr().add(pos).cast::<u8>(), USIZE_STACK_CAP - pos) }
}

/// Pre-serializes a frozen HTTP/1.1 rejection or redirect wire frame (`full` or `HEAD`).
///
/// # Arguments
///
/// - `&str` - Prebuilt HTTP/1.1 status line ending with `\r\n`.
/// - `&str` - Status label emitted in `X-Geo-Fence-Status`.
/// - `&str` - Policy identifier emitted in `X-Geo-Policy`.
/// - `Option<(&str, &str)>` - Optional extra header `(lower_name, value)` (such as `location` or challenge header).
/// - `Option<&[u8]>` - Optional JSON response body (`None` for redirect responses).
/// - `bool` - Whether to append the body bytes (`false` for `HEAD` wire frames).
///
/// # Returns
///
/// - `Arc<[u8]>` - Frozen HTTP/1.1 wire frame ready for zero-copy `stream.try_send`.
pub(crate) fn build_frozen_h1_wire(
    status_line: &str,
    geo_status: &str,
    policy_name: &str,
    extra_header: Option<(&str, &str)>,
    body_opt: Option<&[u8]>,
    include_body: bool,
) -> Arc<[u8]> {
    let body_bytes: &[u8] = body_opt.unwrap_or(&[]);
    let mut cl_buf: UsizeStackBuf = [const { MaybeUninit::uninit() }; USIZE_STACK_CAP];
    let cl_slice: &[u8] = format_usize_stack(body_bytes.len(), &mut cl_buf);
    let mut out: Vec<u8> = Vec::with_capacity(256 + body_bytes.len());
    out.extend_from_slice(status_line.as_bytes());
    if body_opt.is_some() {
        out.extend_from_slice(WIRE_HDR_CONTENT_TYPE.as_bytes());
        out.extend_from_slice(JSON_CONTENT_TYPE.as_bytes());
        out.extend_from_slice(WIRE_CRLF.as_bytes());
    }
    out.extend_from_slice(WIRE_HDR_CONTENT_LENGTH.as_bytes());
    out.extend_from_slice(cl_slice);
    out.extend_from_slice(WIRE_CRLF.as_bytes());
    out.extend_from_slice(WIRE_HDR_KEEP_ALIVE.as_bytes());
    out.extend_from_slice(WIRE_HDR_GEO_STATUS.as_bytes());
    out.extend_from_slice(geo_status.as_bytes());
    out.extend_from_slice(WIRE_CRLF.as_bytes());
    out.extend_from_slice(WIRE_HDR_GEO_POLICY.as_bytes());
    out.extend_from_slice(policy_name.as_bytes());
    out.extend_from_slice(WIRE_CRLF.as_bytes());
    if let Some((hdr_name, hdr_val)) = extra_header {
        out.extend_from_slice(hdr_name.as_bytes());
        out.extend_from_slice(WIRE_COLON_SPACE.as_bytes());
        out.extend_from_slice(hdr_val.as_bytes());
        out.extend_from_slice(WIRE_CRLF.as_bytes());
    }
    out.extend_from_slice(WIRE_CRLF.as_bytes());
    if include_body && !body_bytes.is_empty() {
        out.extend_from_slice(body_bytes);
    }
    Arc::from(out)
}

/// Upserts a lowercase header in a `RequestHeaders` map, avoiding SipHash on compact maps.
///
/// # Arguments
///
/// - `&mut RequestHeaders` - Target request header map.
/// - `&str` - Lowercase header name.
/// - `&str` - Header value to set.
#[inline]
pub(crate) fn upsert_request_header(headers: &mut RequestHeaders, name: &str, value: &str) {
    let existing: Option<&mut VecDeque<String>> = if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        headers
            .iter_mut()
            .find(|(k, _): &(&String, &mut VecDeque<String>)| k.as_str() == name)
            .map(|(_, v): (&String, &mut VecDeque<String>)| v)
    } else {
        headers.get_mut(name)
    };
    if let Some(vals) = existing {
        if let Some(first) = vals.front_mut() {
            if first.as_str() != value {
                first.clear();
                first.push_str(value);
            }
            vals.truncate(1);
            return;
        }
        vals.push_back(value.to_owned());
        return;
    }
    let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
    dq.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = headers.insert(name.to_owned(), dq);
}

/// Writes the four geo-fence identity/status headers onto a `ResponseHeaders` map in a single compact pass.
///
/// # Arguments
///
/// - `&mut ResponseHeaders` - Target response header map.
/// - `&str` - Status label for `X-Geo-Fence-Status`.
/// - `&str` - Country token for `X-Geo-Country`.
/// - `&str` - Continent token for `X-Geo-Continent`.
/// - `&str` - Policy identifier for `X-Geo-Policy`.
#[inline]
pub(crate) fn write_geo_response_headers(
    headers: &mut ResponseHeaders,
    status: &str,
    country: &str,
    continent: &str,
    policy: &str,
) {
    let mut found_mask: u8 = 0;
    if !headers.is_empty() {
        if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
            for (k, vals) in headers.iter_mut() {
                let ks: &str = k.as_str();
                let target_opt: Option<(u8, &str)> = if ks == HEADER_X_GEO_FENCE_STATUS {
                    Some((1u8 << 0, status))
                } else if ks == HEADER_X_GEO_COUNTRY {
                    Some((1u8 << 1, country))
                } else if ks == HEADER_X_GEO_CONTINENT {
                    Some((1u8 << 2, continent))
                } else if ks == HEADER_X_GEO_POLICY {
                    Some((1u8 << 3, policy))
                } else {
                    None
                };
                if let Some((bit, val)) = target_opt {
                    found_mask |= bit;
                    if let Some(first) = vals.front_mut() {
                        if first.as_str() != val {
                            first.clear();
                            first.push_str(val);
                        }
                        vals.truncate(1);
                    } else {
                        vals.push_back(val.to_owned());
                    }
                }
            }
        } else {
            let pairs: [(u8, &str, &str); 4] = [
                (1u8 << 0, HEADER_X_GEO_FENCE_STATUS, status),
                (1u8 << 1, HEADER_X_GEO_COUNTRY, country),
                (1u8 << 2, HEADER_X_GEO_CONTINENT, continent),
                (1u8 << 3, HEADER_X_GEO_POLICY, policy),
            ];
            for (bit, name, val) in pairs {
                if let Some(vals) = headers.get_mut(name) {
                    found_mask |= bit;
                    if let Some(first) = vals.front_mut() {
                        if first.as_str() != val {
                            first.clear();
                            first.push_str(val);
                        }
                        vals.truncate(1);
                    } else {
                        vals.push_back(val.to_owned());
                    }
                }
            }
        }
    }
    let missing: [(u8, &str, &str); 4] = [
        (1u8 << 0, HEADER_X_GEO_FENCE_STATUS, status),
        (1u8 << 1, HEADER_X_GEO_COUNTRY, country),
        (1u8 << 2, HEADER_X_GEO_CONTINENT, continent),
        (1u8 << 3, HEADER_X_GEO_POLICY, policy),
    ];
    for (bit, name, val) in missing {
        if (found_mask & bit) == 0 {
            let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
            dq.push_back(val.to_owned());
            let _: Option<VecDeque<String>> = headers.insert(name.to_owned(), dq);
        }
    }
}

/// Updates [`GeoFenceSummary`] fields in `ctx` attributes, reusing both the `Arc` slot and owned `String` buffers in place.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane context.
/// - `GeoSummaryDraft<'_>` - Borrowed summary fields to store.
#[inline]
pub(crate) fn stash_summary_fields_in_place(ctx: &mut Context, draft: GeoSummaryDraft<'_>) {
    let GeoSummaryDraft {
        country,
        continent,
        asn,
        region,
        trusted_proxy,
        outcome,
        policy_name,
        matched_route_rule,
    } = draft;
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let existing: Option<&mut ArcAnySendSync> = if attrs.is_empty() {
        None
    } else if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| k.as_str() == ATTR_MAP_KEY_SUMMARY)
            .map(|(_, v): (&String, &mut ArcAnySendSync)| v)
    } else {
        attrs.get_mut(ATTR_MAP_KEY_SUMMARY)
    };
    if let Some(slot) = existing {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(dst) = any_mut.downcast_mut::<GeoFenceSummary>()
        {
            dst.country = country;
            dst.continent = continent;
            dst.asn = asn;
            match (dst.region.as_mut(), region) {
                (Some(buf), Some(src)) => {
                    if buf.as_str() != src {
                        buf.clear();
                        buf.push_str(src);
                    }
                }
                (None, Some(src)) => {
                    dst.region = Some(src.to_owned());
                }
                (Some(_), None) => {
                    dst.region = None;
                }
                (None, None) => {}
            }
            dst.trusted_proxy = trusted_proxy;
            dst.outcome = outcome;
            if dst.policy_name.as_str() != policy_name {
                dst.policy_name.clear();
                dst.policy_name.push_str(policy_name);
            }
            dst.matched_route_rule = matched_route_rule;
            return;
        }
        *slot = Arc::new(GeoFenceSummary {
            country,
            continent,
            asn,
            region: region.map(str::to_owned),
            trusted_proxy,
            outcome,
            policy_name: policy_name.to_owned(),
            matched_route_rule,
        });
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(
        ATTR_MAP_KEY_SUMMARY.to_owned(),
        Arc::new(GeoFenceSummary {
            country,
            continent,
            asn,
            region: region.map(str::to_owned),
            trusted_proxy,
            outcome,
            policy_name: policy_name.to_owned(),
            matched_route_rule,
        }),
    );
}

/// Stores or updates [`GeoFenceSummary`] in `ctx` attributes, reusing an existing unique `Arc` slot in place.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane context.
/// - `GeoFenceSummary` - Resolved summary to store.
#[cfg(test)]
#[inline]
pub(crate) fn stash_summary_in_place(ctx: &mut Context, summary: GeoFenceSummary) {
    stash_summary_fields_in_place(
        ctx,
        GeoSummaryDraft {
            country: summary.country,
            continent: summary.continent,
            asn: summary.asn,
            region: summary.region.as_deref(),
            trusted_proxy: summary.trusted_proxy,
            outcome: summary.outcome,
            policy_name: summary.policy_name.as_str(),
            matched_route_rule: summary.matched_route_rule,
        },
    );
}

/// Borrows the stored [`GeoFenceSummary`] reference from `ctx` attributes without SipHash on compact maps.
///
/// # Arguments
///
/// - `&'a Context` - Active Hyperlane context.
///
/// # Returns
///
/// - `Option<&'a GeoFenceSummary>` - Borrowed summary reference, if stored.
#[inline]
pub(crate) fn find_summary_ref<'a>(ctx: &'a Context) -> Option<&'a GeoFenceSummary> {
    let attrs: &'a HashMap<String, ArcAnySendSync> = ctx.get_attributes();
    if attrs.is_empty() {
        return None;
    }
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, v) in attrs.iter() {
            if k.as_str() == ATTR_MAP_KEY_SUMMARY {
                return v.downcast_ref::<GeoFenceSummary>();
            }
        }
        return None;
    }
    attrs
        .get(ATTR_MAP_KEY_SUMMARY)
        .and_then(|v: &ArcAnySendSync| v.downcast_ref::<GeoFenceSummary>())
}

/// Stages a frozen HTTP/1.1 wire payload in `ctx` attributes for deferred async flush.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane context.
/// - `Arc<[u8]>` - Frozen HTTP/1.1 wire frame.
#[inline]
pub(crate) fn stash_pending_wire(ctx: &mut Context, wire: Arc<[u8]>) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let existing: Option<&mut ArcAnySendSync> = if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| k.as_str() == ATTR_MAP_KEY_PENDING_WIRE)
            .map(|(_, v): (&String, &mut ArcAnySendSync)| v)
    } else {
        attrs.get_mut(ATTR_MAP_KEY_PENDING_WIRE)
    };
    if let Some(slot) = existing {
        *slot = Arc::new(wire);
        return;
    }
    let _: Option<ArcAnySendSync> =
        attrs.insert(ATTR_MAP_KEY_PENDING_WIRE.to_owned(), Arc::new(wire));
}

/// Consumes any staged HTTP/1.1 wire payload from `ctx` attributes.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane context.
///
/// # Returns
///
/// - `Option<Arc<[u8]>>` - Staged frozen HTTP/1.1 wire frame, if any.
#[inline]
pub(crate) fn take_pending_wire(ctx: &mut Context) -> Option<Arc<[u8]>> {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if attrs.is_empty() {
        return None;
    }
    attrs
        .remove(ATTR_MAP_KEY_PENDING_WIRE)
        .and_then(|v: ArcAnySendSync| v.downcast_ref::<Arc<[u8]>>().cloned())
}

/// Extracts client geographic identity from request headers without allocating using a 64-bit length prefilter on compact maps.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Incoming HTTP request headers.
/// - `&[Box<str>]` - Lowercased ordered country header chain.
/// - `&str` - Lowercased region header name.
/// - `&str` - Lowercased continent header name.
/// - `&str` - Lowercased ASN header name.
/// - `u64` - Precomputed 64-bit folded length mask over configured geo header names.
///
/// # Returns
///
/// - `ExtractedGeoIdentityRef<'a>` - `(country, continent, asn, region_ref)`.
pub(crate) fn extract_geo_identity_ref<'a>(
    headers: &'a RequestHeaders,
    country_headers: &[Box<str>],
    region_header: &str,
    continent_header: &str,
    asn_header: &str,
    header_len_mask: u64,
) -> ExtractedGeoIdentityRef<'a> {
    if headers.is_empty() {
        return (None, None, None, None);
    }
    let mut best_country_rank: usize = usize::MAX;
    let mut country: Option<[u8; 2]> = None;
    let mut continent: Option<GeoContinent> = None;
    let mut asn: Option<u32> = None;
    let mut region: Option<&'a str> = None;
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, vals) in headers.iter() {
            if (header_len_mask & header_len_bit(k.len())) == 0 {
                continue;
            }
            let Some(val) = vals.back().map(String::as_str) else {
                continue;
            };
            let ks: &str = k.as_str();
            if ks == continent_header {
                continent = GeoContinent::parse(val);
                continue;
            }
            if ks == asn_header {
                asn = parse_asn_value(val);
                continue;
            }
            if ks == region_header {
                region = parse_region_ref(val);
                continue;
            }
            for (rank, ch_name) in country_headers.iter().enumerate() {
                if rank >= best_country_rank {
                    break;
                }
                if ks == ch_name.as_ref()
                    && let Some(parsed) = parse_country_code_header(val)
                {
                    country = Some(parsed);
                    best_country_rank = rank;
                    break;
                }
            }
        }
        return (country, continent, asn, region);
    }
    for ch_name in country_headers.iter() {
        if let Some(vals) = headers.get(ch_name.as_ref())
            && let Some(val) = vals.back().map(String::as_str)
            && let Some(parsed) = parse_country_code_header(val)
        {
            country = Some(parsed);
            break;
        }
    }
    if let Some(vals) = headers.get(continent_header)
        && let Some(val) = vals.back().map(String::as_str)
    {
        continent = GeoContinent::parse(val);
    }
    if let Some(vals) = headers.get(asn_header)
        && let Some(val) = vals.back().map(String::as_str)
    {
        asn = parse_asn_value(val);
    }
    if let Some(vals) = headers.get(region_header)
        && let Some(val) = vals.back().map(String::as_str)
    {
        region = parse_region_ref(val);
    }
    (country, continent, asn, region)
}

/// Extracts client geographic identity from request headers in a single pass on compact maps.
///
/// # Arguments
///
/// - `&RequestHeaders` - Incoming HTTP request headers.
/// - `&[Box<str>]` - Lowercased ordered country header chain.
/// - `&str` - Lowercased region header name.
/// - `&str` - Lowercased continent header name.
/// - `&str` - Lowercased ASN header name.
///
/// # Returns
///
/// - `ExtractedGeoIdentity` - `(country, continent, asn, region)`.
#[cfg(test)]
pub(crate) fn extract_geo_identity(
    headers: &RequestHeaders,
    country_headers: &[Box<str>],
    region_header: &str,
    continent_header: &str,
    asn_header: &str,
) -> ExtractedGeoIdentity {
    let mut mask: u64 = header_len_bit(region_header.len())
        | header_len_bit(continent_header.len())
        | header_len_bit(asn_header.len());
    for ch in country_headers.iter() {
        mask |= header_len_bit(ch.len());
    }
    let (c, cont, asn, reg): ExtractedGeoIdentityRef<'_> = extract_geo_identity_ref(
        headers,
        country_headers,
        region_header,
        continent_header,
        asn_header,
        mask,
    );
    (c, cont, asn, reg.map(str::to_owned))
}
