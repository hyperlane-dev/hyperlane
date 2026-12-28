use super::*;

/// Canonicalizes an [`IpAddr`], converting IPv4-mapped IPv6 (`::ffff:a.b.c.d`) into IPv4.
///
/// # Arguments
///
/// - `IpAddr` - Raw client or proxy IP address.
///
/// # Returns
///
/// - `IpAddr` - Canonicalized IPv4 or IPv6 address.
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

/// Computes the bit index (`0..676`) for an uppercase ISO-3166-1 alpha-2 country code.
///
/// # Arguments
///
/// - `[u8; 2]` - Two-byte uppercase country code.
///
/// # Returns
///
/// - `Option<usize>` - Bit index in `0..676`, or `None` if either byte is not `A..=Z`.
#[inline(always)]
pub(crate) fn country_bit_index(code: [u8; 2]) -> Option<usize> {
    if !code[0].is_ascii_uppercase() || !code[1].is_ascii_uppercase() {
        return None;
    }
    let hi: usize = (code[0] - BYTE_UPPER_A) as usize;
    let lo: usize = (code[1] - BYTE_UPPER_A) as usize;
    Some(hi * COUNTRY_ALPHABET_LEN + lo)
}

/// Validates and uppercases a 2-letter ISO-3166-1 alpha-2 country code.
///
/// # Arguments
///
/// - `&str` - Candidate country code (e.g. `"us"` or `"DE"`).
///
/// # Returns
///
/// - `Result<[u8; 2], GeoIpError>` - Uppercase two-byte code or validation error.
pub(crate) fn parse_country_code(raw: &str) -> Result<[u8; 2], GeoIpError> {
    let bytes: &[u8] = raw.as_bytes();
    if bytes.len() != 2 || !bytes[0].is_ascii_alphabetic() || !bytes[1].is_ascii_alphabetic() {
        return Err(GeoIpError::InvalidCountryCode(raw.to_owned()));
    }
    Ok([bytes[0].to_ascii_uppercase(), bytes[1].to_ascii_uppercase()])
}

/// Maps an uppercase two-byte continent code to its [`CONTINENT_MASK_*`](crate) bit.
///
/// # Arguments
///
/// - `[u8; 2]` - Two-byte uppercase continent code (`[0, 0]` for unknown).
///
/// # Returns
///
/// - `u8` - Single continent mask bit, or `0` when unrecognized.
#[inline(always)]
pub(crate) fn continent_mask_for_code(code: [u8; 2]) -> u8 {
    match code {
        CONTINENT_CODE_AF => CONTINENT_MASK_AF,
        CONTINENT_CODE_AN => CONTINENT_MASK_AN,
        CONTINENT_CODE_AS => CONTINENT_MASK_AS,
        CONTINENT_CODE_EU => CONTINENT_MASK_EU,
        CONTINENT_CODE_NA => CONTINENT_MASK_NA,
        CONTINENT_CODE_OC => CONTINENT_MASK_OC,
        CONTINENT_CODE_SA => CONTINENT_MASK_SA,
        [0, 0] => CONTINENT_MASK_UNKNOWN,
        _ => CONTINENT_MASK_NONE,
    }
}

/// Validates and uppercases a two-letter continent code (`AF`, `AN`, `AS`, `EU`, `NA`, `OC`, `SA`).
///
/// # Arguments
///
/// - `&str` - Candidate continent code.
///
/// # Returns
///
/// - `Result<[u8; 2], GeoIpError>` - Uppercase two-byte continent code or error.
pub(crate) fn parse_continent_code(raw: &str) -> Result<[u8; 2], GeoIpError> {
    let bytes: &[u8] = raw.as_bytes();
    if bytes.len() != 2 {
        return Err(GeoIpError::InvalidContinentCode(raw.to_owned()));
    }
    let upper: [u8; 2] = [bytes[0].to_ascii_uppercase(), bytes[1].to_ascii_uppercase()];
    let mask: u8 = continent_mask_for_code(upper);
    if mask == CONTINENT_MASK_NONE || mask == CONTINENT_MASK_UNKNOWN {
        return Err(GeoIpError::InvalidContinentCode(raw.to_owned()));
    }
    Ok(upper)
}

/// Maps an HTTP [`Method`] to its single-bit [`METHOD_MASK_*`](crate) flag.
///
/// # Arguments
///
/// - `&Method` - Incoming HTTP request method.
///
/// # Returns
///
/// - `u16` - Single-bit method flag.
#[inline(always)]
pub(crate) fn method_bit(method: &Method) -> u16 {
    match method {
        Method::Get => METHOD_MASK_GET,
        Method::Post => METHOD_MASK_POST,
        Method::Put => METHOD_MASK_PUT,
        Method::Delete => METHOD_MASK_DELETE,
        Method::Patch => METHOD_MASK_PATCH,
        Method::Head => METHOD_MASK_HEAD,
        Method::Options => METHOD_MASK_OPTIONS,
        Method::Connect => METHOD_MASK_CONNECT,
        Method::Trace => METHOD_MASK_TRACE,
        Method::Unknown(_) => METHOD_MASK_OTHER,
    }
}

/// Checks whether a single byte is a valid RFC 9110 HTTP token byte.
///
/// # Arguments
///
/// - `u8` - Byte to inspect.
///
/// # Returns
///
/// - `bool` - `true` when permitted inside an HTTP header name.
#[inline(always)]
pub(crate) fn is_http_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || HTTP_TOKEN_EXTRA_BYTES.contains(&byte)
}

/// Validates an HTTP header name against RFC 9110 token syntax.
///
/// # Arguments
///
/// - `&str` - Candidate header name.
///
/// # Returns
///
/// - `bool` - `true` when non-empty and all bytes are valid HTTP token characters.
pub(crate) fn is_valid_header_name(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(is_http_token_byte)
}

/// Validates that all bytes are printable ASCII (`0x20..=0x7E`) or HTAB (`0x09`) using overlapping-tail 16-byte SIMD.
///
/// # Arguments
///
/// - `&[u8]` - Candidate HTTP header value bytes.
///
/// # Returns
///
/// - `bool` - `true` when free of control bytes, CR/LF, DEL, and non-ASCII octets.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn is_valid_header_value_bytes(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    let mut idx: usize = 0;
    #[cfg(target_arch = "aarch64")]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: NEON is always available on aarch64 and every 16-byte load stays within `0..len`.
            unsafe {
                let lo: uint8x16_t = vdupq_n_u8(0x20);
                let hi: uint8x16_t = vdupq_n_u8(0x7E);
                let tab: uint8x16_t = vdupq_n_u8(BYTE_TAB);
                while idx + 16 < len {
                    let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                    let in_range: uint8x16_t = vorrq_u8(
                        vandq_u8(vcgeq_u8(chunk, lo), vcleq_u8(chunk, hi)),
                        vceqq_u8(chunk, tab),
                    );
                    if vminvq_u8(in_range) == 0 {
                        return false;
                    }
                    idx += 16;
                }
                let tail: uint8x16_t = vld1q_u8(ptr.add(len - 16));
                let in_range: uint8x16_t = vorrq_u8(
                    vandq_u8(vcgeq_u8(tail, lo), vcleq_u8(tail, hi)),
                    vceqq_u8(tail, tab),
                );
                return vminvq_u8(in_range) != 0;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: SSE2 is baseline on x86_64 and every 16-byte load stays within `0..len`.
            unsafe {
                let lo_minus: __m128i = _mm_set1_epi8(0x1F);
                let hi_plus: __m128i = _mm_set1_epi8(0x7F);
                let tab: __m128i = _mm_set1_epi8(BYTE_TAB as i8);
                while idx + 16 < len {
                    let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                    let valid: __m128i = _mm_or_si128(
                        _mm_and_si128(
                            _mm_cmpgt_epi8(chunk, lo_minus),
                            _mm_cmplt_epi8(chunk, hi_plus),
                        ),
                        _mm_cmpeq_epi8(chunk, tab),
                    );
                    if _mm_movemask_epi8(valid) != 0xFFFF {
                        return false;
                    }
                    idx += 16;
                }
                let tail: __m128i = _mm_loadu_si128(ptr.add(len - 16).cast::<__m128i>());
                let valid: __m128i = _mm_or_si128(
                    _mm_and_si128(
                        _mm_cmpgt_epi8(tail, lo_minus),
                        _mm_cmplt_epi8(tail, hi_plus),
                    ),
                    _mm_cmpeq_epi8(tail, tab),
                );
                return _mm_movemask_epi8(valid) == 0xFFFF;
            }
        }
    }
    if len >= 8 {
        let word: u64 = u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        let bad_hi: u64 = word & SWAR_HI_BITS;
        let bad_lo: u64 = word.wrapping_sub(SWAR_LO_ONES * 0x20u64) & SWAR_HI_BITS;
        let bad_del: u64 = word.wrapping_add(SWAR_LO_ONES) & SWAR_HI_BITS;
        if ((bad_hi | bad_lo) | bad_del) == 0 {
            idx = 8;
        }
    }
    while idx < len {
        let byte: u8 = bytes[idx];
        if !((0x20..=0x7E).contains(&byte) || byte == BYTE_TAB) {
            return false;
        }
        idx += 1;
    }
    true
}

/// Validates and normalizes a configured route path or prefix.
///
/// # Arguments
///
/// - `&str` - Candidate route path (must start with `/`).
///
/// # Returns
///
/// - `Result<String, GeoIpError>` - Normalized path with trailing slashes stripped (except `/`).
pub(crate) fn normalize_route_path(raw: &str) -> Result<String, GeoIpError> {
    if !raw.starts_with('/') || raw.bytes().any(|b: u8| b <= 0x20 || b >= 0x7F) {
        return Err(GeoIpError::InvalidPath(raw.to_owned()));
    }
    let trimmed: &str = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        Ok(ROOT_PATH.to_owned())
    } else {
        Ok(trimmed.to_owned())
    }
}

/// Tests whether `path` matches a normalized segment-bounded `prefix`.
///
/// # Arguments
///
/// - `&str` - Normalized prefix (e.g. `"/api"` or `"/"`).
/// - `&str` - Incoming request path.
///
/// # Returns
///
/// - `bool` - `true` when `path` equals `prefix` or starts with `prefix` followed by `/`.
#[inline(always)]
pub(crate) fn prefix_matches_path(prefix: &str, path: &str) -> bool {
    if prefix == ROOT_PATH {
        return true;
    }
    if path.len() < prefix.len() || !path.as_bytes().starts_with(prefix.as_bytes()) {
        return false;
    }
    path.len() == prefix.len() || path.as_bytes()[prefix.len()] == BYTE_SLASH
}

/// Computes the canonical IPv4 network mask for `prefix_len` (`0..=32`).
///
/// # Arguments
///
/// - `u8` - Prefix length in bits.
///
/// # Returns
///
/// - `u32` - Big-endian bitmask.
#[inline(always)]
pub(crate) fn ipv4_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else {
        u32::MAX << (IPV4_MAX_PREFIX - prefix_len)
    }
}

/// Computes the canonical IPv6 network mask for `prefix_len` (`0..=128`).
///
/// # Arguments
///
/// - `u8` - Prefix length in bits.
///
/// # Returns
///
/// - `u128` - Big-endian bitmask.
#[inline(always)]
pub(crate) fn ipv6_mask(prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else {
        u128::MAX << (IPV6_MAX_PREFIX - prefix_len)
    }
}

/// Parses one dotted-quad IPv4 octet starting at `idx`, updating `idx` past the digits.
///
/// # Arguments
///
/// - `&[u8]` - Full IPv4 candidate bytes.
/// - `&mut usize` - Current byte cursor.
///
/// # Returns
///
/// - `Option<u8>` - Parsed octet (`0..=255`), or `None` if malformed or has leading zeros.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
fn parse_ipv4_octet(bytes: &[u8], idx: &mut usize) -> Option<u8> {
    let len: usize = bytes.len();
    let i: usize = *idx;
    if i >= len {
        return None;
    }
    let d0: u8 = bytes[i].wrapping_sub(BYTE_ZERO);
    if d0 > 9 {
        return None;
    }
    let mut pos: usize = i + 1;
    if d0 == 0 {
        *idx = pos;
        return Some(0);
    }
    let mut val: u16 = u16::from(d0);
    if pos < len {
        let d1: u8 = bytes[pos].wrapping_sub(BYTE_ZERO);
        if d1 <= 9 {
            val = val * 10 + u16::from(d1);
            pos += 1;
            if pos < len {
                let d2: u8 = bytes[pos].wrapping_sub(BYTE_ZERO);
                if d2 <= 9 {
                    val = val * 10 + u16::from(d2);
                    if val > 255 {
                        return None;
                    }
                    pos += 1;
                }
            }
        }
    }
    *idx = pos;
    Some(val as u8)
}

/// Fast zero-allocation unrolled dotted-quad IPv4 parser (`a.b.c.d`, rejecting leading zeros and malformed octets).
///
/// # Arguments
///
/// - `&[u8]` - Candidate ASCII IPv4 bytes.
///
/// # Returns
///
/// - `Option<Ipv4Addr>` - Parsed IPv4 address, or `None`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn fast_parse_ipv4(bytes: &[u8]) -> Option<Ipv4Addr> {
    let len: usize = bytes.len();
    if !(7..=15).contains(&len) {
        return None;
    }
    let mut idx: usize = 0;
    let o0: u8 = parse_ipv4_octet(bytes, &mut idx)?;
    if bytes[idx] != BYTE_DOT {
        return None;
    }
    idx += 1;
    let o1: u8 = parse_ipv4_octet(bytes, &mut idx)?;
    if idx >= len || bytes[idx] != BYTE_DOT {
        return None;
    }
    idx += 1;
    let o2: u8 = parse_ipv4_octet(bytes, &mut idx)?;
    if idx >= len || bytes[idx] != BYTE_DOT {
        return None;
    }
    idx += 1;
    let o3: u8 = parse_ipv4_octet(bytes, &mut idx)?;
    if idx != len {
        return None;
    }
    Some(Ipv4Addr::new(o0, o1, o2, o3))
}

/// Parses a single client IP token from forwarding headers (handling quotes, brackets, and optional `:port`).
///
/// # Arguments
///
/// - `&str` - Raw header element token.
///
/// # Returns
///
/// - `Option<IpAddr>` - Canonicalized IP address, or `None` when invalid or obfuscated.
#[inline(always)]
pub(crate) fn parse_forwarded_ip_token(raw: &str) -> Option<IpAddr> {
    let trimmed: &str = raw.trim_ascii();
    let bytes: &[u8] = trimmed.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    if bytes[0].is_ascii_digit()
        && let Some(v4) = fast_parse_ipv4(bytes)
    {
        return Some(IpAddr::V4(v4));
    }
    let trimmed: &str = trimmed.trim_matches('"').trim_ascii();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case(FORWARDED_UNKNOWN)
        || trimmed.starts_with('_')
    {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let end: usize = rest.find(']')?;
        let host: &str = &rest[..end];
        let v6: Ipv6Addr = Ipv6Addr::from_str(host).ok()?;
        return Some(canonicalize_ip(IpAddr::V6(v6)));
    }
    if let Some(v4) = fast_parse_ipv4(trimmed.as_bytes()) {
        return Some(IpAddr::V4(v4));
    }
    if let Some((left, right)) = trimmed.rsplit_once(':')
        && !left.contains(':')
        && !right.is_empty()
        && right.bytes().all(|b: u8| b.is_ascii_digit())
        && let Some(v4) = fast_parse_ipv4(left.as_bytes())
    {
        return Some(IpAddr::V4(v4));
    }
    Ipv6Addr::from_str(trimmed)
        .ok()
        .map(|v6: Ipv6Addr| canonicalize_ip(IpAddr::V6(v6)))
}

/// Parses a strict IPv4 or IPv6 CIDR string (`1.2.3.0/24`, `2001:db8::/32`, or bare IP).
///
/// # Arguments
///
/// - `&str` - CIDR string to parse.
///
/// # Returns
///
/// - `Result<GeoCidr, GeoIpError>` - Canonicalized CIDR prefix or error.
pub(crate) fn parse_cidr_str(raw: &str) -> Result<GeoCidr, GeoIpError> {
    let trimmed: &str = raw.trim();
    if let Some((ip_part, prefix_part)) = trimmed.split_once('/') {
        let prefix: u8 = prefix_part
            .parse::<u8>()
            .map_err(|_| GeoIpError::InvalidCidr(raw.to_owned()))?;
        if let Some(v4) = fast_parse_ipv4(ip_part.as_bytes()) {
            if prefix > IPV4_MAX_PREFIX {
                return Err(GeoIpError::InvalidCidr(raw.to_owned()));
            }
            let addr: u32 = u32::from(v4) & ipv4_mask(prefix);
            return Ok(GeoCidr::V4 {
                addr,
                prefix_len: prefix,
            });
        }
        let v6: Ipv6Addr =
            Ipv6Addr::from_str(ip_part).map_err(|_| GeoIpError::InvalidCidr(raw.to_owned()))?;
        if prefix > IPV6_MAX_PREFIX {
            return Err(GeoIpError::InvalidCidr(raw.to_owned()));
        }
        if prefix >= 96
            && let Some(v4) = v6.to_ipv4_mapped()
        {
            let v4_prefix: u8 = prefix - 96;
            let addr: u32 = u32::from(v4) & ipv4_mask(v4_prefix);
            return Ok(GeoCidr::V4 {
                addr,
                prefix_len: v4_prefix,
            });
        }
        let addr: u128 = u128::from(v6) & ipv6_mask(prefix);
        return Ok(GeoCidr::V6 {
            addr,
            prefix_len: prefix,
        });
    }
    if let Some(v4) = fast_parse_ipv4(trimmed.as_bytes()) {
        return Ok(GeoCidr::V4 {
            addr: u32::from(v4),
            prefix_len: IPV4_MAX_PREFIX,
        });
    }
    let v6: Ipv6Addr =
        Ipv6Addr::from_str(trimmed).map_err(|_| GeoIpError::InvalidCidr(raw.to_owned()))?;
    match v6.to_ipv4_mapped() {
        Some(v4) => Ok(GeoCidr::V4 {
            addr: u32::from(v4),
            prefix_len: IPV4_MAX_PREFIX,
        }),
        None => Ok(GeoCidr::V6 {
            addr: u128::from(v6),
            prefix_len: IPV6_MAX_PREFIX,
        }),
    }
}

/// Converts a [`GeoCidr`] into an inclusive IPv4 `(start, end)` range when IPv4.
///
/// # Arguments
///
/// - `u32` - Masked IPv4 network address.
/// - `u8` - Prefix length (`0..=32`).
///
/// # Returns
///
/// - `(u32, u32)` - Inclusive `(start, end)` IPv4 range.
#[inline(always)]
pub(crate) fn ipv4_cidr_bounds(addr: u32, prefix_len: u8) -> (u32, u32) {
    let mask: u32 = ipv4_mask(prefix_len);
    let start: u32 = addr & mask;
    let end: u32 = start | !mask;
    (start, end)
}

/// Converts an IPv6 CIDR into an inclusive `(start, end)` 128-bit range.
///
/// # Arguments
///
/// - `u128` - Masked IPv6 network address.
/// - `u8` - Prefix length (`0..=128`).
///
/// # Returns
///
/// - `(u128, u128)` - Inclusive `(start, end)` IPv6 range.
#[inline(always)]
pub(crate) fn ipv6_cidr_bounds(addr: u128, prefix_len: u8) -> (u128, u128) {
    let mask: u128 = ipv6_mask(prefix_len);
    let start: u128 = addr & mask;
    let end: u128 = start | !mask;
    (start, end)
}

/// Merges overlapping or contiguous IPv4 `(start, end)` intervals into sorted disjoint ranges.
///
/// # Arguments
///
/// - `Vec<(u32, u32)>` - Unsorted IPv4 intervals.
///
/// # Returns
///
/// - `Box<[(u32, u32)]>` - Sorted disjoint merged intervals.
pub(crate) fn merge_v4_intervals(mut intervals: Vec<(u32, u32)>) -> Box<[(u32, u32)]> {
    if intervals.is_empty() {
        return Box::new([]);
    }
    intervals.sort_unstable();
    let mut merged: Vec<(u32, u32)> = Vec::with_capacity(intervals.len());
    for (start, end) in intervals {
        if let Some(last) = merged.last_mut()
            && start <= last.1.saturating_add(1)
        {
            if end > last.1 {
                last.1 = end;
            }
            continue;
        }
        merged.push((start, end));
    }
    merged.into_boxed_slice()
}

/// Merges overlapping or contiguous IPv6 `(start, end)` intervals into sorted disjoint ranges.
///
/// # Arguments
///
/// - `Vec<(u128, u128)>` - Unsorted IPv6 intervals.
///
/// # Returns
///
/// - `Box<[(u128, u128)]>` - Sorted disjoint merged intervals.
pub(crate) fn merge_v6_intervals(mut intervals: Vec<(u128, u128)>) -> Box<[(u128, u128)]> {
    if intervals.is_empty() {
        return Box::new([]);
    }
    intervals.sort_unstable();
    let mut merged: Vec<(u128, u128)> = Vec::with_capacity(intervals.len());
    for (start, end) in intervals {
        if let Some(last) = merged.last_mut()
            && start <= last.1.saturating_add(1)
        {
            if end > last.1 {
                last.1 = end;
            }
            continue;
        }
        merged.push((start, end));
    }
    merged.into_boxed_slice()
}

/// Compiles trusted proxy CIDRs into sorted disjoint IPv4/IPv6 interval tables.
///
/// # Arguments
///
/// - `&[GeoCidr]` - Trusted proxy CIDR prefixes.
///
/// # Returns
///
/// - `TrustedProxyTable` - Zero-allocation binary-search lookup table.
pub(crate) fn compile_trusted_proxies(cidrs: &[GeoCidr]) -> TrustedProxyTable {
    let mut v4: Vec<(u32, u32)> = Vec::new();
    let mut v6: Vec<(u128, u128)> = Vec::new();
    for &cidr in cidrs {
        match cidr {
            GeoCidr::V4 { addr, prefix_len } => v4.push(ipv4_cidr_bounds(addr, prefix_len)),
            GeoCidr::V6 { addr, prefix_len } => v6.push(ipv6_cidr_bounds(addr, prefix_len)),
        }
    }
    TrustedProxyTable {
        v4: merge_v4_intervals(v4),
        v6: merge_v6_intervals(v6),
    }
}

/// Flattens overlapping 16-bit sub-prefix intervals `(start, end, prefix_len, order, record_idx)`
/// into sorted disjoint [`V4SubSpan`] segments preserving longest-prefix-match priority.
///
/// # Arguments
///
/// - `&mut [V4RawInterval]` - Raw sub-`/16` prefix intervals in one `/16` bucket.
///
/// # Returns
///
/// - `Vec<V4SubSpan>` - Sorted disjoint LPM intervals ready for binary search.
pub(crate) fn flatten_v4_bucket_lpm(raw: &mut [V4RawInterval]) -> Vec<V4SubSpan> {
    raw.sort_unstable_by(|a: &V4RawInterval, b: &V4RawInterval| {
        b.2.cmp(&a.2).then_with(|| b.3.cmp(&a.3))
    });
    let mut cuts: Vec<u32> = Vec::with_capacity(raw.len() * 2);
    for &(start, end, _, _, _) in raw.iter() {
        cuts.push(u32::from(start));
        cuts.push(u32::from(end) + 1);
    }
    cuts.sort_unstable();
    cuts.dedup();
    let mut out: Vec<V4SubSpan> = Vec::new();
    for pair in cuts.windows(2) {
        let seg_start: u16 = pair[0] as u16;
        let seg_end: u16 = (pair[1] - 1) as u16;
        let winner: Option<u16> = raw
            .iter()
            .find(|&&(s, e, _, _, _): &&V4RawInterval| s <= seg_start && seg_end <= e)
            .map(|&(_, _, _, _, rec): &V4RawInterval| rec);
        if let Some(record_idx) = winner {
            if let Some(last) = out.last_mut()
                && last.record_idx == record_idx
                && u32::from(last.end_lo) + 1 == u32::from(seg_start)
            {
                last.end_lo = seg_end;
                continue;
            }
            out.push(V4SubSpan {
                start_lo: seg_start,
                end_lo: seg_end,
                record_idx,
            });
        }
    }
    out
}

/// Flattens overlapping 128-bit IPv6 intervals `(start, end, prefix_len, order, record_idx)`
/// inside one `/8` bucket into sorted disjoint [`V6Span`] segments preserving LPM priority.
///
/// # Arguments
///
/// - `&mut [V6RawInterval]` - Clamped IPv6 prefix intervals inside one `/8` bucket.
///
/// # Returns
///
/// - `Vec<V6Span>` - Sorted disjoint LPM intervals ready for binary search.
pub(crate) fn flatten_v6_bucket_lpm(raw: &mut [V6RawInterval]) -> Vec<V6Span> {
    raw.sort_unstable_by(|a: &V6RawInterval, b: &V6RawInterval| {
        b.2.cmp(&a.2).then_with(|| b.3.cmp(&a.3))
    });
    let mut cuts: Vec<(u128, bool)> = Vec::with_capacity(raw.len() * 2);
    for &(start, end, _, _, _) in raw.iter() {
        cuts.push((start, false));
        if end == u128::MAX {
            cuts.push((u128::MAX, true));
        } else {
            cuts.push((end + 1, false));
        }
    }
    cuts.sort_unstable();
    cuts.dedup();
    let mut out: Vec<V6Span> = Vec::new();
    for pair in cuts.windows(2) {
        let seg_start: u128 = pair[0].0;
        let seg_end: u128 = if pair[1].1 { u128::MAX } else { pair[1].0 - 1 };
        let winner: Option<u16> = raw
            .iter()
            .find(|&&(s, e, _, _, _): &&V6RawInterval| s <= seg_start && seg_end <= e)
            .map(|&(_, _, _, _, rec): &V6RawInterval| rec);
        if let Some(record_idx) = winner {
            if let Some(last) = out.last_mut()
                && last.record_idx == record_idx
                && last.end + 1 == seg_start
            {
                last.end = seg_end;
                continue;
            }
            out.push(V6Span {
                start: seg_start,
                end: seg_end,
                record_idx,
            });
        }
    }
    out
}

/// Compiles source [`GeoCidrEntry`] rows into the zero-allocation DIR-16 IPv4 + `/8` CSR IPv6 database.
///
/// # Arguments
///
/// - `&[GeoCidrEntry]` - Source CIDR entries.
///
/// # Returns
///
/// - `Result<GeoCidrDb, GeoIpError>` - Compiled GeoIP lookup database or capacity error.
pub(crate) fn compile_geo_db(entries: &[GeoCidrEntry]) -> Result<GeoCidrDb, GeoIpError> {
    let mut record_map: HashMapXxHash3_64<GeoRecord, u16> =
        HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
    let mut records: Vec<GeoRecord> = Vec::new();
    let mut v4_shallow: Vec<V4RawInterval> = Vec::new();
    let mut v4_deep: HashMapXxHash3_64<u16, Vec<V4RawInterval>> =
        HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
    let mut v6_by_bucket: Vec<Vec<V6RawInterval>> = vec![Vec::new(); V6_RADIX_BUCKETS];
    for (order, entry) in entries.iter().enumerate() {
        let rec: GeoRecord = entry.get_record();
        let rec_idx: u16 = if let Some(&idx) = record_map.get(&rec) {
            idx
        } else {
            if records.len() >= MAX_GEO_RECORDS {
                return Err(GeoIpError::TooManyRecords(records.len() + 1));
            }
            records.push(rec);
            let idx: u16 = records.len() as u16;
            record_map.insert(rec, idx);
            idx
        };
        match entry.get_cidr() {
            GeoCidr::V4 { addr, prefix_len } => {
                let (start, end): (u32, u32) = ipv4_cidr_bounds(addr, prefix_len);
                let hi_start: u16 = (start >> 16) as u16;
                let hi_end: u16 = (end >> 16) as u16;
                if prefix_len <= 16 {
                    v4_shallow.push((hi_start, hi_end, prefix_len, order, rec_idx));
                } else {
                    v4_deep.entry(hi_start).or_default().push((
                        start as u16,
                        end as u16,
                        prefix_len,
                        order,
                        rec_idx,
                    ));
                }
            }
            GeoCidr::V6 { addr, prefix_len } => {
                let (start, end): (u128, u128) = ipv6_cidr_bounds(addr, prefix_len);
                let b_start: usize = (start >> 120) as usize;
                let b_end: usize = (end >> 120) as usize;
                for (bucket_idx, bucket) in v6_by_bucket
                    .iter_mut()
                    .enumerate()
                    .take(b_end + 1)
                    .skip(b_start)
                {
                    let bucket_lo: u128 = (bucket_idx as u128) << 120;
                    let bucket_hi: u128 = bucket_lo | ((1u128 << 120) - 1);
                    let clamped_start: u128 = start.max(bucket_lo);
                    let clamped_end: u128 = end.min(bucket_hi);
                    bucket.push((clamped_start, clamped_end, prefix_len, order, rec_idx));
                }
            }
        }
    }
    let mut dir16: Box<[u32]> = vec![0u32; DIR16_TABLE_LEN].into_boxed_slice();
    v4_shallow.sort_unstable_by(|a: &V4RawInterval, b: &V4RawInterval| {
        a.2.cmp(&b.2).then_with(|| a.3.cmp(&b.3))
    });
    for (hi_start, hi_end, _, _, rec_idx) in v4_shallow {
        for slot in &mut dir16[usize::from(hi_start)..=usize::from(hi_end)] {
            *slot = u32::from(rec_idx);
        }
    }
    let mut deep_buckets: Vec<(u16, Vec<V4RawInterval>)> = v4_deep.into_iter().collect();
    deep_buckets.sort_unstable_by_key(|(hi, _): &(u16, Vec<V4RawInterval>)| *hi);
    let mut v4_buckets: Vec<V4BucketMeta> = Vec::with_capacity(deep_buckets.len());
    let mut v4_sub: Vec<V4SubSpan> = Vec::new();
    for (hi, mut bucket_entries) in deep_buckets {
        let fallback_record: u16 = dir16[usize::from(hi)] as u16;
        let spans: Vec<V4SubSpan> = flatten_v4_bucket_lpm(&mut bucket_entries);
        let start: u32 = v4_sub.len() as u32;
        let len: u32 = spans.len() as u32;
        v4_sub.extend(spans);
        let bucket_idx: u32 = v4_buckets.len() as u32;
        v4_buckets.push(V4BucketMeta {
            start,
            len,
            fallback_record,
        });
        dir16[usize::from(hi)] = DIR16_BUCKET_FLAG | bucket_idx;
    }
    let mut v6_offsets: Box<[u32; V6_OFFSET_LEN]> = Box::new([0u32; V6_OFFSET_LEN]);
    let mut v6_spans: Vec<V6Span> = Vec::new();
    for (bucket_idx, bucket_entries) in v6_by_bucket.iter_mut().enumerate() {
        v6_offsets[bucket_idx] = v6_spans.len() as u32;
        if !bucket_entries.is_empty() {
            let flattened: Vec<V6Span> = flatten_v6_bucket_lpm(bucket_entries);
            v6_spans.extend(flattened);
        }
    }
    v6_offsets[V6_RADIX_BUCKETS] = v6_spans.len() as u32;
    Ok(GeoCidrDb {
        dir16,
        v4_buckets: v4_buckets.into_boxed_slice(),
        v4_sub: v4_sub.into_boxed_slice(),
        v6_offsets,
        v6_spans: v6_spans.into_boxed_slice(),
        records: records.into_boxed_slice(),
    })
}

/// Computes the single-bit 64-bit folded mask for `byte` (`1 << (byte & 63)`).
///
/// # Arguments
///
/// - `u8` - Byte value to map.
///
/// # Returns
///
/// - `u64` - Single-bit 64-bit mask.
#[inline(always)]
pub(crate) fn mask64_bit(byte: u8) -> u64 {
    1u64 << (byte & 63)
}

/// Finds the first header value matching `target_name` ignoring ASCII letter case.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Request header map.
/// - `&str` - Lowercase ASCII header name to search for.
///
/// # Returns
///
/// - `Option<&'a VecDeque<String>>` - Matched header value list, if present.
#[cfg(test)]
pub(crate) fn find_header_values<'a>(
    headers: &'a RequestHeaders,
    target_name: &str,
) -> Option<&'a VecDeque<String>> {
    if headers.is_empty() {
        return None;
    }
    if let Some(exact) = headers.get(target_name) {
        return Some(exact);
    }
    let target_len: usize = target_name.len();
    for (name, values) in headers {
        if name.len() == target_len && name.eq_ignore_ascii_case(target_name) {
            return Some(values);
        }
    }
    None
}

/// Case-insensitive fallback scan collecting any mixed-case GeoIP forwarding headers in one pass.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Incoming request headers.
/// - `&GeoIpEngineInner` - Compiled GeoIP engine holding proxy trust flags.
///
/// # Returns
///
/// - `ScannedGeoProxyHeaders<'a>` - Borrowed forwarding header value queues.
#[cold]
pub(crate) fn scan_geo_proxy_headers_ci<'a>(
    headers: &'a RequestHeaders,
    inner: &GeoIpEngineInner,
) -> ScannedGeoProxyHeaders<'a> {
    let mut out: ScannedGeoProxyHeaders<'a> = ScannedGeoProxyHeaders::default();
    for (name, values) in headers.iter() {
        match name.len() {
            9 => {
                if inner.trust_forwarded && name.eq_ignore_ascii_case(FORWARDED) {
                    out.forwarded = Some(values);
                } else if inner.trust_x_real_ip && name.eq_ignore_ascii_case(X_REAL_IP) {
                    out.x_real_ip = Some(values);
                }
            }
            15 if inner.trust_x_forwarded_for && name.eq_ignore_ascii_case(X_FORWARDED_FOR) => {
                out.x_forwarded_for = Some(values);
            }
            16 if inner.trust_cf_connecting_ip && name.eq_ignore_ascii_case(CF_CONNECTING_IP) => {
                out.cf_connecting_ip = Some(values);
            }
            _ => {}
        }
    }
    out
}

/// Extracts a single valid IP address from a pre-located single-value forwarding header queue.
///
/// # Arguments
///
/// - `&VecDeque<String>` - Header values queue.
///
/// # Returns
///
/// - `Option<IpAddr>` - Canonicalized client IP, if valid.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn extract_single_header_ip_values(values: &VecDeque<String>) -> Option<IpAddr> {
    let last: &String = values.back()?;
    if last.len() > MAX_IP_HEADER_BYTES || !is_valid_header_value_bytes(last.as_bytes()) {
        return None;
    }
    parse_forwarded_ip_token(last)
}

/// Peels `X-Forwarded-For` values right-to-left skipping trusted proxies up to `max_trusted_hops`.
///
/// # Arguments
///
/// - `&VecDeque<String>` - `X-Forwarded-For` header values queue.
/// - `&TrustedProxyTable` - Compiled trusted proxy CIDRs.
/// - `usize` - Maximum trusted hops to peel.
///
/// # Returns
///
/// - `Option<IpAddr>` - Resolved client IP from `X-Forwarded-For`, if present and valid.
pub(crate) fn peel_x_forwarded_for_values(
    values: &VecDeque<String>,
    trusted: &TrustedProxyTable,
    max_trusted_hops: usize,
) -> Option<IpAddr> {
    let mut hops_peeled: usize = 0;
    let mut last_valid: Option<IpAddr> = None;
    for header_val in values.iter().rev() {
        let hb: &[u8] = header_val.as_bytes();
        if hb.len() > MAX_IP_HEADER_BYTES || !is_valid_header_value_bytes(hb) {
            return None;
        }
        let mut end: usize = hb.len();
        loop {
            let mut start: usize = end;
            while start > 0 && hb[start - 1] != b',' {
                start -= 1;
            }
            let part: &str = &header_val[start..end];
            let ip: IpAddr = parse_forwarded_ip_token(part)?;
            last_valid = Some(ip);
            if hops_peeled >= max_trusted_hops || !trusted.contains(ip) {
                return Some(ip);
            }
            hops_peeled += 1;
            if start == 0 {
                break;
            }
            end = start - 1;
        }
    }
    last_valid
}

/// Extracts the `for=` IP token from one RFC 7239 `Forwarded` element.
///
/// # Arguments
///
/// - `&str` - Single comma-delimited `Forwarded` element.
///
/// # Returns
///
/// - `Option<IpAddr>` - Parsed client IP, or `None`.
pub(crate) fn parse_forwarded_element_for(element: &str) -> Option<IpAddr> {
    for param in element.split(';') {
        let trimmed: &str = param.trim();
        if trimmed.len() >= FORWARDED_FOR_PREFIX.len()
            && trimmed[..FORWARDED_FOR_PREFIX.len()].eq_ignore_ascii_case(FORWARDED_FOR_PREFIX)
        {
            return parse_forwarded_ip_token(&trimmed[FORWARDED_FOR_PREFIX.len()..]);
        }
    }
    None
}

/// Peels RFC 7239 `Forwarded` (`for=...`) values right-to-left skipping trusted proxies up to `max_trusted_hops`.
///
/// # Arguments
///
/// - `&VecDeque<String>` - `Forwarded` header values queue.
/// - `&TrustedProxyTable` - Compiled trusted proxy CIDRs.
/// - `usize` - Maximum trusted hops to peel.
///
/// # Returns
///
/// - `Option<IpAddr>` - Resolved client IP, if present and valid.
pub(crate) fn peel_forwarded_header_values(
    values: &VecDeque<String>,
    trusted: &TrustedProxyTable,
    max_trusted_hops: usize,
) -> Option<IpAddr> {
    let mut hops_peeled: usize = 0;
    let mut last_valid: Option<IpAddr> = None;
    for header_val in values.iter().rev() {
        if header_val.len() > MAX_IP_HEADER_BYTES
            || !is_valid_header_value_bytes(header_val.as_bytes())
        {
            return None;
        }
        for element in header_val.rsplit(',') {
            let ip: IpAddr = parse_forwarded_element_for(element)?;
            last_valid = Some(ip);
            if hops_peeled >= max_trusted_hops || !trusted.contains(ip) {
                return Some(ip);
            }
            hops_peeled += 1;
        }
    }
    last_valid
}

/// Extracts the canonicalized client IP from peer socket address and configured trusted-proxy headers.
///
/// Checks exact lowercase `XxHash3_64` header keys first in priority order to avoid full-map scans on
/// standard HTTP requests, falling back to a single case-insensitive scan only when exact keys are absent.
///
/// # Arguments
///
/// - `Option<SocketAddr>` - Direct TCP/QUIC peer socket address, when available.
/// - `&RequestHeaders` - Incoming request headers.
/// - `&GeoIpEngineInner` - Compiled GeoIP engine holding trusted-proxy policy.
///
/// # Returns
///
/// - `Option<(IpAddr, bool)>` - `(canonical_client_ip, extracted_via_trusted_proxy)`.
pub(crate) fn resolve_client_ip(
    peer_addr: Option<SocketAddr>,
    headers: &RequestHeaders,
    inner: &GeoIpEngineInner,
) -> Option<(IpAddr, bool)> {
    let peer_ip: IpAddr = canonicalize_ip(peer_addr?.ip());
    if inner.max_trusted_hops == 0 || headers.is_empty() || !inner.trusted_proxies.contains(peer_ip)
    {
        return Some((peer_ip, false));
    }
    if inner.trust_cf_connecting_ip
        && let Some(cf_vals) = headers.get(CF_CONNECTING_IP)
        && let Some(ip) = extract_single_header_ip_values(cf_vals)
    {
        return Some((ip, true));
    }
    if inner.trust_x_forwarded_for
        && let Some(xff_vals) = headers.get(X_FORWARDED_FOR)
        && let Some(ip) =
            peel_x_forwarded_for_values(xff_vals, &inner.trusted_proxies, inner.max_trusted_hops)
    {
        return Some((ip, true));
    }
    if inner.trust_forwarded
        && let Some(fwd_vals) = headers.get(FORWARDED)
        && let Some(ip) =
            peel_forwarded_header_values(fwd_vals, &inner.trusted_proxies, inner.max_trusted_hops)
    {
        return Some((ip, true));
    }
    if inner.trust_x_real_ip
        && let Some(real_vals) = headers.get(X_REAL_IP)
        && let Some(ip) = extract_single_header_ip_values(real_vals)
    {
        return Some((ip, true));
    }
    let scanned: ScannedGeoProxyHeaders<'_> = scan_geo_proxy_headers_ci(headers, inner);
    if let Some(cf_vals) = scanned.cf_connecting_ip
        && let Some(ip) = extract_single_header_ip_values(cf_vals)
    {
        return Some((ip, true));
    }
    if let Some(xff_vals) = scanned.x_forwarded_for
        && let Some(ip) =
            peel_x_forwarded_for_values(xff_vals, &inner.trusted_proxies, inner.max_trusted_hops)
    {
        return Some((ip, true));
    }
    if let Some(fwd_vals) = scanned.forwarded
        && let Some(ip) =
            peel_forwarded_header_values(fwd_vals, &inner.trusted_proxies, inner.max_trusted_hops)
    {
        return Some((ip, true));
    }
    if let Some(real_vals) = scanned.x_real_ip
        && let Some(ip) = extract_single_header_ip_values(real_vals)
    {
        return Some((ip, true));
    }
    Some((peer_ip, false))
}

/// Formats a `u32` ASN into a caller-owned stack buffer without heap allocation using a two-digit LUT.
///
/// # Arguments
///
/// - `u32` - Non-zero ASN number.
/// - `&mut [u8; 16]` - Destination stack buffer.
///
/// # Returns
///
/// - `&str` - Decimal ASCII slice inside `buf`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn format_asn_stack(mut asn: u32, buf: &mut [u8; 16]) -> &str {
    let mut cursor: usize = buf.len();
    while asn >= 100 {
        let pair: usize = ((asn % 100) as usize) * 2;
        asn /= 100;
        cursor -= 2;
        buf[cursor] = DEC_DIGITS_LUT[pair];
        buf[cursor + 1] = DEC_DIGITS_LUT[pair + 1];
    }
    if asn < 10 {
        cursor -= 1;
        buf[cursor] = BYTE_ZERO + (asn as u8);
    } else {
        let pair: usize = (asn as usize) * 2;
        cursor -= 2;
        buf[cursor] = DEC_DIGITS_LUT[pair];
        buf[cursor + 1] = DEC_DIGITS_LUT[pair + 1];
    }
    // SAFETY: Every byte written into `buf[cursor..]` is an ASCII digit (`'0'..='9'`).
    unsafe { from_utf8_unchecked(&buf[cursor..]) }
}

/// Returns the precomputed comma-separated ASCII risk-flag label for `flags` in one table lookup.
///
/// # Arguments
///
/// - `u8` - Masked risk-flag bitmask (`0..16`).
///
/// # Returns
///
/// - `&'static str` - Precomputed ASCII flag list.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn flags_label(flags: u8) -> &'static str {
    GEO_FLAGS_LABELS[(flags & GEO_FLAG_KNOWN_MASK) as usize]
}

/// Formats active [`GEO_FLAG_*`](crate) bits as a comma-separated ASCII list into a stack buffer.
///
/// # Arguments
///
/// - `u8` - Risk-flag bitmask.
/// - `&mut [u8; 32]` - Destination stack buffer.
///
/// # Returns
///
/// - `&str` - Comma-separated ASCII label slice inside `buf`.
#[cfg(test)]
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn format_flags_stack(flags: u8, buf: &mut [u8; 32]) -> &str {
    let mut len: usize = 0;
    let items: [(u8, &str); 4] = [
        (GEO_FLAG_PROXY, LABEL_FLAG_PROXY),
        (GEO_FLAG_TOR, LABEL_FLAG_TOR),
        (GEO_FLAG_DATACENTER, LABEL_FLAG_DATACENTER),
        (GEO_FLAG_BOT, LABEL_FLAG_BOT),
    ];
    for (bit, label) in items {
        if (flags & bit) != 0 {
            if len > 0 {
                buf[len] = BYTE_COMMA;
                len += 1;
            }
            let label_bytes: &[u8] = label.as_bytes();
            buf[len..len + label_bytes.len()].copy_from_slice(label_bytes);
            len += label_bytes.len();
        }
    }
    from_utf8(&buf[..len]).unwrap_or_default()
}

/// Prebuilds frozen HTTP/1.1 full and `HEAD`-only rejection responses for zero-alloc enforcement.
///
/// # Arguments
///
/// - `HttpStatus` - Rejection status code (e.g. `451` or `403`).
/// - `&str` - Rejection `Content-Type` header value.
/// - `&[u8]` - Rejection body bytes.
///
/// # Returns
///
/// - `(Vec<u8>, Vec<u8>)` - `(full_http11_wire, head_only_http11_wire)`.
pub(crate) fn build_frozen_reject_wires(
    status: HttpStatus,
    content_type: &str,
    body: &[u8],
) -> (Vec<u8>, Vec<u8>) {
    let mut full_resp: Response = Response::default();
    full_resp
        .set_status_code(status.code())
        .set_header(CONTENT_TYPE, content_type)
        .set_body(body);
    let full_wire: Vec<u8> = full_resp.build();
    let mut head_resp: Response = Response::default();
    head_resp
        .set_status_code(status.code())
        .set_header(CONTENT_TYPE, content_type)
        .set_body(body);
    let head_wire: Vec<u8> = head_resp.build_head();
    (full_wire, head_wire)
}

/// Sets a single compile-time-validated header value on a mutable [`Response`], reusing slot capacity.
///
/// # Arguments
///
/// - `&mut Response` - Active HTTP response.
/// - `&str` - Compile-time-validated response header name.
/// - `&str` - Prevalidated ASCII header value.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_response_header_reused(resp: &mut Response, key: &str, value: &str) {
    if key.len() == CONTENT_LENGTH.len() && key.eq_ignore_ascii_case(CONTENT_LENGTH) {
        return;
    }
    let headers: &mut ResponseHeaders = resp.get_mut_headers();
    if let Some(existing) = headers.get_mut(key) {
        if existing.len() == 1 {
            let slot: &mut String = &mut existing[0];
            if slot.as_str() != value {
                slot.clear();
                slot.push_str(value);
            }
            return;
        }
        existing.clear();
        existing.push_back(value.to_owned());
        return;
    }
    let mut vals: VecDeque<String> = VecDeque::with_capacity(1);
    vals.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = headers.insert(key.to_owned(), vals);
}

/// Sets a single header value on a mutable Hyperlane [`Request`] under pre-lowercased `lower_key`, reusing slot capacity.
///
/// # Arguments
///
/// - `&mut Request` - Active HTTP request.
/// - `&str` - Pre-lowercased header name.
/// - `&str` - Header value.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_request_header_lower_reused(req: &mut Request, lower_key: &str, value: &str) {
    let headers: &mut RequestHeaders = req.get_mut_headers();
    if let Some(existing) = headers.get_mut(lower_key) {
        if existing.len() == 1 {
            let slot: &mut String = &mut existing[0];
            if slot.as_str() != value {
                slot.clear();
                slot.push_str(value);
            }
            return;
        }
        existing.clear();
        existing.push_back(value.to_owned());
        return;
    }
    let mut vals: VecDeque<String> = VecDeque::with_capacity(1);
    vals.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = headers.insert(lower_key.to_owned(), vals);
}

/// Sets a single header value on a mutable Hyperlane [`Request`].
///
/// # Arguments
///
/// - `&mut Request` - Active HTTP request.
/// - `&str` - Header name.
/// - `&str` - Header value.
#[cfg(test)]
pub(crate) fn set_request_header(req: &mut Request, key: &str, value: &str) {
    set_request_header_lower_reused(req, &key.to_ascii_lowercase(), value);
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

/// Stores `lookup` in `ctx`, reusing the keep-alive attribute slot in place when uniquely owned.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane context.
/// - `GeoLookup` - Resolved GeoIP lookup result.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn store_geo_lookup(ctx: &mut Context, lookup: GeoLookup) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let slot_opt: Option<&mut ArcAnySendSync> = if attrs.is_empty() {
        None
    } else if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        let mut found: Option<&mut ArcAnySendSync> = None;
        for (k, slot) in attrs.iter_mut() {
            if k.as_str() == ATTR_GEO_INFO_MAP_KEY {
                found = Some(slot);
                break;
            }
        }
        found
    } else {
        attrs.get_mut(ATTR_GEO_INFO_MAP_KEY)
    };
    if let Some(slot) = slot_opt {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<GeoLookup>()
        {
            *existing = lookup;
            return;
        }
        *slot = Arc::new(lookup);
        return;
    }
    let _: Option<ArcAnySendSync> =
        attrs.insert(ATTR_GEO_INFO_MAP_KEY.to_owned(), Arc::new(lookup));
}

/// Returns the current worker thread's telemetry stripe inside `telemetry`.
///
/// # Arguments
///
/// - `&[GeoTelemetryStripe; TELEMETRY_STRIPE_COUNT]` - 32-stripe atomic telemetry array.
///
/// # Returns
///
/// - `&GeoTelemetryStripe` - Cache-line-aligned stripe owned by this worker.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn current_telemetry_stripe(
    telemetry: &[GeoTelemetryStripe; TELEMETRY_STRIPE_COUNT],
) -> &GeoTelemetryStripe {
    let idx: usize = WORKER_STRIPE_IDX.with(|slot: &usize| *slot);
    &telemetry[idx]
}
