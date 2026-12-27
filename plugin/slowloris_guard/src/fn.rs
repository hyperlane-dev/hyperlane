use super::*;

/// Returns the calling worker thread's fixed telemetry stripe index in `0..TELEMETRY_STRIPE_COUNT`.
///
/// # Returns
///
/// - `usize` - Thread-local telemetry stripe index.
#[inline]
pub(crate) fn current_telemetry_stripe() -> usize {
    THREAD_TELEMETRY_STRIPE.with(|idx: &usize| *idx)
}

/// Canonicalizes IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) into native `IpAddr::V4`.
///
/// # Arguments
///
/// - `IpAddr` - Raw parsed or socket IP address.
///
/// # Returns
///
/// - `IpAddr` - Canonical IPv4 or IPv6 address.
#[inline]
pub(crate) fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

/// Hashes a canonical [`IpAddr`] into a non-zero 64-bit fingerprint using fast SplitMix64 mixing.
///
/// # Arguments
///
/// - `IpAddr` - Canonicalized client IP address.
///
/// # Returns
///
/// - `u64` - Non-zero 64-bit fingerprint (`| 1` guarantees `0` remains reserved for empty slots).
#[inline]
pub(crate) fn hash_ip_key(ip: IpAddr) -> u64 {
    let mut x: u64 = match ip {
        IpAddr::V4(v4) => u64::from(u32::from(v4)) ^ 0x4000_0000_0000_0000u64,
        IpAddr::V6(v6) => {
            let bits: u128 = u128::from(v6);
            let lo: u64 = bits as u64;
            let hi: u64 = (bits >> 64) as u64;
            lo ^ hi.rotate_left(29) ^ 0x6000_0000_0000_0000u64
        }
    };
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9u64);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EBu64);
    (x ^ (x >> 31)) | 1
}

/// Computes the 64-bit length mask bit for `len` (bit 0 marks lengths `>= 64`).
///
/// # Arguments
///
/// - `usize` - Normalized path byte length.
///
/// # Returns
///
/// - `u64` - Single-bit length mask.
#[inline]
pub(crate) fn length_mask_bit(len: usize) -> u64 {
    if len < 64 { 1u64 << len } else { 1u64 }
}

/// Computes an IPv4 network bitmask for `prefix_len` (`0..=32`).
///
/// # Arguments
///
/// - `u8` - Prefix length in `0..=32`.
///
/// # Returns
///
/// - `u32` - High-bit network mask.
#[inline]
pub(crate) const fn ipv4_prefix_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= IPV4_MAX_PREFIX {
        u32::MAX
    } else {
        u32::MAX << (IPV4_MAX_PREFIX - prefix_len)
    }
}

/// Computes an IPv6 network bitmask for `prefix_len` (`0..=128`).
///
/// # Arguments
///
/// - `u8` - Prefix length in `0..=128`.
///
/// # Returns
///
/// - `u128` - High-bit network mask.
#[inline]
pub(crate) const fn ipv6_prefix_mask(prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= IPV6_MAX_PREFIX {
        u128::MAX
    } else {
        u128::MAX << (IPV6_MAX_PREFIX - prefix_len)
    }
}

/// Parses a list of trusted proxy IP or CIDR strings into compiled IPv4 and IPv6 CIDR tables.
///
/// # Arguments
///
/// - `&[String]` - Raw trusted proxy IP/CIDR strings (for example `"10.0.0.0/8"`, `"127.0.0.1"`, `"::1"`).
///
/// # Returns
///
/// - `Result<CompiledTrustedCidrs, SlowlorisGuardError>` - Compiled CIDR tables or [`SlowlorisGuardError::InvalidCidr`].
pub(crate) fn parse_trusted_cidrs(
    raw_list: &[String],
) -> Result<CompiledTrustedCidrs, SlowlorisGuardError> {
    let mut v4_list: Vec<Ipv4Cidr> = Vec::new();
    let mut v6_list: Vec<Ipv6Cidr> = Vec::new();
    for raw in raw_list {
        let trimmed: &str = raw.trim();
        if trimmed.is_empty() {
            return Err(SlowlorisGuardError::InvalidCidr(raw.clone()));
        }
        if let Some((addr_part, prefix_part)) = trimmed.split_once('/') {
            let ip: IpAddr = IpAddr::from_str(addr_part.trim())
                .map_err(|_: AddrParseError| SlowlorisGuardError::InvalidCidr(raw.clone()))?;
            let prefix: u8 = prefix_part
                .trim()
                .parse::<u8>()
                .map_err(|_: ParseIntError| SlowlorisGuardError::InvalidCidr(raw.clone()))?;
            match ip {
                IpAddr::V4(v4) => {
                    if prefix > IPV4_MAX_PREFIX {
                        return Err(SlowlorisGuardError::InvalidCidr(raw.clone()));
                    }
                    let mask: u32 = ipv4_prefix_mask(prefix);
                    let net: u32 = u32::from(v4) & mask;
                    v4_list.push((net, mask));
                }
                IpAddr::V6(v6) => {
                    if prefix > IPV6_MAX_PREFIX {
                        return Err(SlowlorisGuardError::InvalidCidr(raw.clone()));
                    }
                    let mask: u128 = ipv6_prefix_mask(prefix);
                    let net: u128 = u128::from(v6) & mask;
                    v6_list.push((net, mask));
                }
            }
        } else {
            let ip: IpAddr = IpAddr::from_str(trimmed)
                .map_err(|_: AddrParseError| SlowlorisGuardError::InvalidCidr(raw.clone()))?;
            match canonicalize_ip(ip) {
                IpAddr::V4(v4) => v4_list.push((u32::from(v4), u32::MAX)),
                IpAddr::V6(v6) => v6_list.push((u128::from(v6), u128::MAX)),
            }
        }
    }
    Ok((v4_list.into_boxed_slice(), v6_list.into_boxed_slice()))
}

/// Checks whether a canonical [`IpAddr`] matches any compiled trusted proxy CIDR.
///
/// # Arguments
///
/// - `IpAddr` - Canonicalized candidate IP address.
/// - `&[Ipv4Cidr]` - Compiled trusted IPv4 CIDR rules.
/// - `&[Ipv6Cidr]` - Compiled trusted IPv6 CIDR rules.
///
/// # Returns
///
/// - `bool` - `true` when `ip` belongs to at least one trusted proxy CIDR.
#[inline]
pub(crate) fn ip_in_trusted_cidrs(
    ip: IpAddr,
    trusted_v4: &[Ipv4Cidr],
    trusted_v6: &[Ipv6Cidr],
) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let bits: u32 = u32::from(v4);
            trusted_v4
                .iter()
                .any(|&(net, mask): &Ipv4Cidr| (bits & mask) == net)
        }
        IpAddr::V6(v6) => {
            let bits: u128 = u128::from(v6);
            trusted_v6
                .iter()
                .any(|&(net, mask): &Ipv6Cidr| (bits & mask) == net)
        }
    }
}

/// Trims leading and trailing ASCII whitespace from `bytes`.
///
/// # Arguments
///
/// - `&[u8]` - Raw ASCII slice.
///
/// # Returns
///
/// - `&[u8]` - Trimmed slice.
#[inline]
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

/// Finds the last ASCII comma byte (`','`) inside `bytes` using reverse 16-byte SIMD (or 8-byte SWAR fallback).
///
/// # Arguments
///
/// - `&[u8]` - Header value byte slice.
///
/// # Returns
///
/// - `Option<usize>` - Byte offset of the rightmost comma, or `None`.
#[inline]
pub(crate) fn rfind_comma_simd(bytes: &[u8]) -> Option<usize> {
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        unsafe {
            let vcomma: uint8x16_t = vdupq_n_u8(BYTE_COMMA);
            let mut end: usize = len;
            while end >= 16 {
                let start: usize = end - 16;
                let eq: uint8x16_t = vceqq_u8(vld1q_u8(ptr.add(start)), vcomma);
                if vmaxvq_u8(eq) != 0 {
                    let nibbles: u64 = vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(eq), 4)),
                        0,
                    );
                    let top_nibble: usize = 15 - ((nibbles.leading_zeros() as usize) >> 2);
                    return Some(start + top_nibble);
                }
                end = start;
            }
            let mut i: usize = end;
            while i > 0 {
                i -= 1;
                if bytes[i] == BYTE_COMMA {
                    return Some(i);
                }
            }
            return None;
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        unsafe {
            let vcomma: __m128i = _mm_set1_epi8(BYTE_COMMA as i8);
            let mut end: usize = len;
            while end >= 16 {
                let start: usize = end - 16;
                let chunk: __m128i = _mm_loadu_si128(ptr.add(start).cast::<__m128i>());
                let mask: i32 = _mm_movemask_epi8(_mm_cmpeq_epi8(chunk, vcomma));
                if mask != 0 {
                    let top_bit: usize = 31 - ((mask as u32).leading_zeros() as usize);
                    return Some(start + top_bit);
                }
                end = start;
            }
            let mut i: usize = end;
            while i > 0 {
                i -= 1;
                if bytes[i] == BYTE_COMMA {
                    return Some(i);
                }
            }
            return None;
        }
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    if len >= 8 {
        let mut end: usize = len;
        while end >= 8 {
            let start: usize = end - 8;
            let w: u64 = u64::from_le_bytes([
                bytes[start],
                bytes[start + 1],
                bytes[start + 2],
                bytes[start + 3],
                bytes[start + 4],
                bytes[start + 5],
                bytes[start + 6],
                bytes[start + 7],
            ]);
            let x: u64 = w ^ SWAR_COMMA;
            let hit: u64 = x.wrapping_sub(SWAR_ONES) & !x & SWAR_HIGH_BITS;
            if hit != 0 {
                let lane: usize = 7 - ((hit.leading_zeros() as usize) >> 3);
                return Some(start + lane);
            }
            end = start;
        }
    }
    let mut i: usize = len;
    while i > 0 {
        i -= 1;
        if bytes[i] == BYTE_COMMA {
            return Some(i);
        }
    }
    None
}

/// Parses one decimal IPv4 octet starting at `*idx`, rejecting leading zeros and values above `255`.
///
/// # Arguments
///
/// - `&[u8]` - Full ASCII token slice.
/// - `&mut usize` - Running byte cursor advanced past the parsed octet.
///
/// # Returns
///
/// - `Option<u8>` - Parsed octet (`0..=255`), or `None` if malformed.
#[inline]
pub(crate) fn parse_ipv4_octet_fast(bytes: &[u8], idx: &mut usize) -> Option<u8> {
    let len: usize = bytes.len();
    let i: usize = *idx;
    if i >= len {
        return None;
    }
    let d0: u8 = bytes[i].wrapping_sub(BYTE_ZERO);
    if d0 >= 10 {
        return None;
    }
    if d0 == 0 {
        if i + 1 < len && bytes[i + 1].wrapping_sub(BYTE_ZERO) < 10 {
            return None;
        }
        *idx = i + 1;
        return Some(0);
    }
    if i + 1 >= len {
        *idx = i + 1;
        return Some(d0);
    }
    let d1: u8 = bytes[i + 1].wrapping_sub(BYTE_ZERO);
    if d1 >= 10 {
        *idx = i + 1;
        return Some(d0);
    }
    let val2: u32 = u32::from(d0) * 10 + u32::from(d1);
    if i + 2 >= len {
        *idx = i + 2;
        return Some(val2 as u8);
    }
    let d2: u8 = bytes[i + 2].wrapping_sub(BYTE_ZERO);
    if d2 >= 10 {
        *idx = i + 2;
        return Some(val2 as u8);
    }
    let val3: u32 = val2 * 10 + u32::from(d2);
    if val3 > 255 || (i + 3 < len && bytes[i + 3].wrapping_sub(BYTE_ZERO) < 10) {
        return None;
    }
    *idx = i + 3;
    Some(val3 as u8)
}

/// Parses an IPv4 address with optional `:port` suffix without heap allocation.
///
/// # Arguments
///
/// - `&[u8]` - Trimmed ASCII token slice.
///
/// # Returns
///
/// - `Option<Ipv4Addr>` - Parsed IPv4 address when valid.
#[inline]
pub(crate) fn parse_ipv4_or_port_fast(bytes: &[u8]) -> Option<Ipv4Addr> {
    let len: usize = bytes.len();
    if !(7..=21).contains(&len) {
        return None;
    }
    let mut idx: usize = 0;
    let o0: u8 = parse_ipv4_octet_fast(bytes, &mut idx)?;
    if bytes[idx] != BYTE_DOT {
        return None;
    }
    idx += 1;
    let o1: u8 = parse_ipv4_octet_fast(bytes, &mut idx)?;
    if idx >= len || bytes[idx] != BYTE_DOT {
        return None;
    }
    idx += 1;
    let o2: u8 = parse_ipv4_octet_fast(bytes, &mut idx)?;
    if idx >= len || bytes[idx] != BYTE_DOT {
        return None;
    }
    idx += 1;
    let o3: u8 = parse_ipv4_octet_fast(bytes, &mut idx)?;
    if idx == len {
        return Some(Ipv4Addr::new(o0, o1, o2, o3));
    }
    if bytes[idx] != BYTE_COLON {
        return None;
    }
    idx += 1;
    if idx >= len {
        return None;
    }
    let mut port: u32 = 0;
    while idx < len {
        let d: u8 = bytes[idx].wrapping_sub(BYTE_ZERO);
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

/// Parses an address token from `X-Forwarded-For`, RFC 7239 `Forwarded`, or `X-Real-IP`.
///
/// # Arguments
///
/// - `&[u8]` - Raw or trimmed ASCII token bytes.
///
/// # Returns
///
/// - `Option<IpAddr>` - Parsed canonicalized IP address, or `None` when invalid/obfuscated.
#[inline]
pub(crate) fn parse_forwarded_ip_bytes(raw: &[u8]) -> Option<IpAddr> {
    let mut bytes: &[u8] = trim_ascii_bytes(raw);
    if !bytes.is_empty() && (bytes[0] == BYTE_QUOTE || bytes[bytes.len() - 1] == BYTE_QUOTE) {
        while !bytes.is_empty() && bytes[0] == BYTE_QUOTE {
            bytes = &bytes[1..];
        }
        while !bytes.is_empty() && bytes[bytes.len() - 1] == BYTE_QUOTE {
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
    if first == BYTE_UNDERSCORE
        || (bytes.len() == FORWARDED_UNKNOWN.len()
            && bytes.eq_ignore_ascii_case(FORWARDED_UNKNOWN.as_bytes()))
    {
        return None;
    }
    let text: &str = from_utf8(bytes).ok()?;
    if first == BYTE_LBRACKET {
        let after: &str = &text[1..];
        let close: usize = after.find(']')?;
        return IpAddr::from_str(&after[..close]).ok().map(canonicalize_ip);
    }
    if let Ok(ip) = IpAddr::from_str(text) {
        return Some(canonicalize_ip(ip));
    }
    None
}

/// Extracts the `for=` client IP from a single RFC 7239 `Forwarded` element.
///
/// # Arguments
///
/// - `&[u8]` - Single comma-separated `Forwarded` element bytes.
///
/// # Returns
///
/// - `Option<IpAddr>` - Parsed canonicalized client IP, if present.
#[inline]
pub(crate) fn parse_rfc7239_for_param(element: &[u8]) -> Option<IpAddr> {
    let len: usize = element.len();
    let mut start: usize = 0;
    loop {
        let mut end: usize = start;
        while end < len && element[end] != BYTE_SEMICOLON {
            end += 1;
        }
        let param: &[u8] = trim_ascii_bytes(&element[start..end]);
        if param.len() > FORWARDED_FOR_LEN
            && (param[0] | 0x20) == BYTE_LOWER_F
            && (param[1] | 0x20) == BYTE_LOWER_O
            && (param[2] | 0x20) == BYTE_LOWER_R
            && param[3] == BYTE_EQUALS
        {
            return parse_forwarded_ip_bytes(&param[FORWARDED_FOR_LEN..]);
        }
        if end == len {
            break;
        }
        start = end + 1;
    }
    None
}

/// Peels a comma-delimited `X-Forwarded-For` header queue right-to-left skipping trusted proxy CIDRs using SIMD comma scanning.
///
/// # Arguments
///
/// - `&VecDeque<String>` - All `x-forwarded-for` header values on the request.
/// - `&[Ipv4Cidr]` - Compiled trusted IPv4 proxy CIDRs.
/// - `&[Ipv6Cidr]` - Compiled trusted IPv6 proxy CIDRs.
///
/// # Returns
///
/// - `Option<IpAddr>` - First untrusted client IP from the right, or the leftmost valid IP if every hop is trusted.
pub(crate) fn peel_xff_right_to_left(
    values: &VecDeque<String>,
    trusted_v4: &[Ipv4Cidr],
    trusted_v6: &[Ipv6Cidr],
) -> Option<IpAddr> {
    let mut last_valid: Option<IpAddr> = None;
    for header in values.iter().rev() {
        let mut slice: &[u8] = header.as_bytes();
        loop {
            let (token, next_opt): (&[u8], Option<&[u8]>) = match rfind_comma_simd(slice) {
                Some(pos) => (&slice[pos + 1..], Some(&slice[..pos])),
                None => (slice, None),
            };
            if let Some(ip) = parse_forwarded_ip_bytes(token) {
                last_valid = Some(ip);
                if !ip_in_trusted_cidrs(ip, trusted_v4, trusted_v6) {
                    return Some(ip);
                }
            }
            match next_opt {
                Some(rem) => slice = rem,
                None => break,
            }
        }
    }
    last_valid
}

/// Peels an RFC 7239 `Forwarded` header queue right-to-left skipping trusted proxy CIDRs using SIMD comma scanning.
///
/// # Arguments
///
/// - `&VecDeque<String>` - All `forwarded` header values on the request.
/// - `&[Ipv4Cidr]` - Compiled trusted IPv4 proxy CIDRs.
/// - `&[Ipv6Cidr]` - Compiled trusted IPv6 proxy CIDRs.
///
/// # Returns
///
/// - `Option<IpAddr>` - First untrusted client IP from the right, or the leftmost valid IP if every hop is trusted.
pub(crate) fn peel_forwarded_right_to_left(
    values: &VecDeque<String>,
    trusted_v4: &[Ipv4Cidr],
    trusted_v6: &[Ipv6Cidr],
) -> Option<IpAddr> {
    let mut last_valid: Option<IpAddr> = None;
    for header in values.iter().rev() {
        let mut slice: &[u8] = header.as_bytes();
        loop {
            let (element, next_opt): (&[u8], Option<&[u8]>) = match rfind_comma_simd(slice) {
                Some(pos) => (&slice[pos + 1..], Some(&slice[..pos])),
                None => (slice, None),
            };
            if let Some(ip) = parse_rfc7239_for_param(element) {
                last_valid = Some(ip);
                if !ip_in_trusted_cidrs(ip, trusted_v4, trusted_v6) {
                    return Some(ip);
                }
            }
            match next_opt {
                Some(rem) => slice = rem,
                None => break,
            }
        }
    }
    last_valid
}

/// Borrows the value queue of a lowercased request header avoiding SipHash on small header maps.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Incoming HTTP request headers.
/// - `&str` - Lowercased header key name.
///
/// # Returns
///
/// - `Option<&'a VecDeque<String>>` - Borrowed header values when present.
#[inline]
pub(crate) fn find_req_header_values<'a>(
    headers: &'a RequestHeaders,
    lower_key: &str,
) -> Option<&'a VecDeque<String>> {
    if headers.is_empty() {
        return None;
    }
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        let target_len: usize = lower_key.len();
        for (k, vals) in headers.iter() {
            if k.len() == target_len && k.eq_ignore_ascii_case(lower_key) {
                return Some(vals);
            }
        }
        return None;
    }
    headers.get(lower_key)
}

/// Parses an unsigned decimal `Content-Length` byte slice without heap allocation.
///
/// # Arguments
///
/// - `&[u8]` - Raw `Content-Length` header value bytes.
///
/// # Returns
///
/// - `Option<u64>` - Parsed decimal byte length, or `None` when empty/non-numeric/overflowing.
#[inline]
pub(crate) fn parse_content_length_bytes(raw: &[u8]) -> Option<u64> {
    let trimmed: &[u8] = trim_ascii_bytes(raw);
    if trimmed.is_empty() {
        return None;
    }
    let mut acc: u64 = 0;
    for &b in trimmed {
        let digit: u8 = b.wrapping_sub(BYTE_ZERO);
        if digit >= 10 {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add(u64::from(digit))?;
    }
    Some(acc)
}

/// Measures header field count, cumulative header bytes, `Content-Length`, and optional proxy headers in a single pass.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Incoming HTTP request headers map.
/// - `bool` - When `true`, also captures `X-Forwarded-For`, `Forwarded`, and `X-Real-IP` references.
///
/// # Returns
///
/// - `CombinedHeaderScan<'a>` - `(header_count, total_header_bytes, content_length, xff, forwarded, x_real_ip)`.
#[inline]
pub(crate) fn inspect_headers_and_proxy_single_pass<'a>(
    headers: &'a RequestHeaders,
    extract_proxy: bool,
) -> CombinedHeaderScan<'a> {
    let mut count: usize = 0;
    let mut total_bytes: usize = 0;
    let mut content_length: Option<u64> = None;
    let mut xff: Option<&'a VecDeque<String>> = None;
    let mut fwd: Option<&'a VecDeque<String>> = None;
    let mut real_ip: Option<&'a VecDeque<String>> = None;
    if !extract_proxy {
        for (name, values) in headers.iter() {
            let name_len: usize = name.len();
            let is_cl: bool =
                name_len == CONTENT_LENGTH.len() && name.eq_ignore_ascii_case(CONTENT_LENGTH);
            for val in values.iter() {
                count += 1;
                total_bytes = total_bytes.saturating_add(name_len + val.len() + 4);
                if is_cl {
                    content_length = parse_content_length_bytes(val.as_bytes());
                }
            }
        }
        return (count, total_bytes, content_length, xff, fwd, real_ip);
    }
    for (name, values) in headers.iter() {
        let name_len: usize = name.len();
        let mut is_cl: bool = false;
        match name_len {
            9 => {
                if name.eq_ignore_ascii_case(HEADER_FORWARDED) {
                    fwd = Some(values);
                } else if name.eq_ignore_ascii_case(HEADER_X_REAL_IP) {
                    real_ip = Some(values);
                }
            }
            14 if name.eq_ignore_ascii_case(CONTENT_LENGTH) => {
                is_cl = true;
            }
            15 if name.eq_ignore_ascii_case(HEADER_X_FORWARDED_FOR) => {
                xff = Some(values);
            }
            _ => {}
        }
        for val in values.iter() {
            count += 1;
            total_bytes = total_bytes.saturating_add(name_len + val.len() + 4);
            if is_cl {
                content_length = parse_content_length_bytes(val.as_bytes());
            }
        }
    }
    (count, total_bytes, content_length, xff, fwd, real_ip)
}

/// Validates a configured header value against control bytes and length bounds.
///
/// # Arguments
///
/// - `&str` - Candidate header value string.
///
/// # Returns
///
/// - `bool` - `true` when non-empty, within [`MAX_HEADER_VALUE_LEN`], and free of control bytes.
#[inline]
pub(crate) fn is_valid_header_value(value: &str) -> bool {
    let bytes: &[u8] = value.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_HEADER_VALUE_LEN {
        return false;
    }
    bytes
        .iter()
        .all(|&b: &u8| b == BYTE_TAB || (b >= BYTE_SPACE && b != BYTE_DEL))
}

/// Validates and normalizes an excluded path or prefix starting with `'/'`.
///
/// # Arguments
///
/// - `&str` - Raw configured path pattern.
///
/// # Returns
///
/// - `Result<Box<str>, SlowlorisGuardError>` - Normalized path without trailing slash (except `"/"`).
pub(crate) fn normalize_and_validate_path(raw: &str) -> Result<Box<str>, SlowlorisGuardError> {
    let bytes: &[u8] = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_PATH_LEN || bytes[0] != BYTE_SLASH {
        return Err(SlowlorisGuardError::InvalidPath(raw.to_owned()));
    }
    for &b in bytes {
        if b <= BYTE_SPACE || b == BYTE_DEL {
            return Err(SlowlorisGuardError::InvalidPath(raw.to_owned()));
        }
    }
    let trimmed: &str = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        Ok(ROOT_SLASH.into())
    } else {
        Ok(trimmed.into())
    }
}

/// Normalizes an incoming request path without allocating while preserving `"/"`.
///
/// # Arguments
///
/// - `&str` - Incoming HTTP request path.
///
/// # Returns
///
/// - `&str` - Normalized path slice.
#[inline]
pub(crate) fn normalize_request_path(path: &str) -> &str {
    let trimmed: &str = path.trim_end_matches('/');
    if trimmed.is_empty() {
        ROOT_SLASH
    } else {
        trimmed
    }
}

/// Builds a 256-bit first-segment byte prefilter mask over byte 1 of normalized paths.
///
/// # Arguments
///
/// - `&[Box<str>]` - Normalized path entries.
///
/// # Returns
///
/// - `PathMaskAndRoot` - `(first_byte_mask, has_root_slash)`.
pub(crate) fn build_path_mask(items: &[Box<str>]) -> PathMaskAndRoot {
    let mut mask: [u64; 4] = [0u64; 4];
    let mut has_root: bool = false;
    for item in items.iter() {
        let bytes: &[u8] = item.as_bytes();
        if bytes.len() <= 1 {
            has_root = true;
        } else {
            let b: u8 = bytes[1];
            mask[(b >> 6) as usize] |= 1u64 << (b & 63);
        }
    }
    (mask, has_root)
}

/// Tests whether a normalized request `path` can possibly match any configured excluded path or prefix.
///
/// # Arguments
///
/// - `&str` - Normalized incoming request path.
/// - `&[u64; 4]` - 256-bit prefilter mask over byte 1.
/// - `bool` - Whether a root `"/"` exclusion exists.
///
/// # Returns
///
/// - `bool` - `true` when `path` passes the prefilter.
#[cfg(test)]
#[inline]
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

/// Reports whether a normalized request `path` matches a segment-bounded normalized `prefix`.
///
/// # Arguments
///
/// - `&str` - Normalized request path.
/// - `&str` - Normalized excluded prefix.
///
/// # Returns
///
/// - `bool` - `true` when `prefix == "/"`, `path == prefix`, or `path` starts with `prefix/`.
#[inline]
pub(crate) fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    if prefix == ROOT_SLASH {
        return true;
    }
    let p_bytes: &[u8] = path.as_bytes();
    let pref_bytes: &[u8] = prefix.as_bytes();
    if p_bytes.len() < pref_bytes.len() {
        return false;
    }
    if &p_bytes[..pref_bytes.len()] != pref_bytes {
        return false;
    }
    p_bytes.len() == pref_bytes.len() || p_bytes[pref_bytes.len()] == BYTE_SLASH
}

/// Compiles deduplicated exact excluded paths into either a flat linear slice or an `XxHash3_64` set.
///
/// # Arguments
///
/// - `Vec<Box<str>>` - Deduplicated normalized exact excluded paths.
///
/// # Returns
///
/// - `CompiledExactExclusions` - Linear small slice or hashed lookup set.
pub(crate) fn compile_exact_exclusions(exact: Vec<Box<str>>) -> CompiledExactExclusions {
    if exact.len() <= LINEAR_SET_THRESHOLD {
        return (exact.into_boxed_slice(), None);
    }
    let mut set: HashSetXxHash3_64<String> = HashSetXxHash3_64::default();
    set.reserve(exact.len());
    for item in exact {
        let _: bool = set.insert(item.into_string());
    }
    (Box::default(), Some(set))
}

/// Finds a mutable attribute slot by key using linear scan on small maps to avoid SipHash overhead.
///
/// # Arguments
///
/// - `&'a mut HashMap<String, ArcAnySendSync>` - Context attributes map.
/// - `&str` - Exact map key to locate.
///
/// # Returns
///
/// - `Option<&'a mut ArcAnySendSync>` - Matching attribute slot when present.
#[inline]
pub(crate) fn find_attr_slot_mut<'a>(
    attrs: &'a mut HashMap<String, ArcAnySendSync>,
    key: &str,
) -> Option<&'a mut ArcAnySendSync> {
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, v) in attrs.iter_mut() {
            if k.as_str() == key {
                return Some(v);
            }
        }
        return None;
    }
    attrs.get_mut(key)
}

/// Writes or reuses the per-request [`SlowlorisGuardSummary`] in `ctx` with zero keep-alive allocation.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane context.
/// - `SlowlorisGuardSummary` - Evaluation summary to record.
#[inline]
pub(crate) fn write_summary_reusing_slot(ctx: &mut Context, summary: SlowlorisGuardSummary) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if let Some(slot) = find_attr_slot_mut(attrs, ATTR_SUMMARY_MAP_KEY) {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<SlowlorisGuardSummary>()
        {
            *existing = summary;
            return;
        }
        *slot = Arc::new(summary);
        return;
    }
    let _: Option<ArcAnySendSync> =
        attrs.insert(ATTR_SUMMARY_MAP_KEY.to_owned(), Arc::new(summary));
}

/// Reads the current [`SlowlorisGuardSummary`] from `ctx` without allocating.
///
/// # Arguments
///
/// - `&Context` - Active Hyperlane context.
///
/// # Returns
///
/// - `Option<SlowlorisGuardSummary>` - Recorded summary when present.
#[inline]
pub(crate) fn read_summary_fast(ctx: &Context) -> Option<SlowlorisGuardSummary> {
    let attrs: &HashMap<String, ArcAnySendSync> = ctx.get_attributes();
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, v) in attrs.iter() {
            if k.as_str() == ATTR_SUMMARY_MAP_KEY {
                return v.downcast_ref::<SlowlorisGuardSummary>().copied();
            }
        }
        return None;
    }
    attrs
        .get(ATTR_SUMMARY_MAP_KEY)
        .and_then(|v: &ArcAnySendSync| v.downcast_ref::<SlowlorisGuardSummary>().copied())
}

/// Writes both [`SlowlorisGuardSummary`] and [`SlowlorisGuardSlot`] into `ctx` in a single compact-map pass.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane context.
/// - `SlowlorisGuardSummary` - Evaluation summary to record.
/// - `SlowlorisGuardSlot` - Slot state to record.
#[inline]
pub(crate) fn write_summary_and_slot_reusing(
    ctx: &mut Context,
    summary: SlowlorisGuardSummary,
    next_slot: SlowlorisGuardSlot,
) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        let mut updated_summary: bool = false;
        let mut updated_slot: bool = false;
        for (k, v) in attrs.iter_mut() {
            let ks: &str = k.as_str();
            if ks == ATTR_SUMMARY_MAP_KEY {
                if let Some(any_mut) = Arc::get_mut(v)
                    && let Some(existing) = any_mut.downcast_mut::<SlowlorisGuardSummary>()
                {
                    *existing = summary;
                } else {
                    *v = Arc::new(summary);
                }
                updated_summary = true;
            } else if ks == ATTR_SLOT_MAP_KEY {
                if let Some(any_mut) = Arc::get_mut(v)
                    && let Some(existing) = any_mut.downcast_mut::<SlowlorisGuardSlot>()
                {
                    *existing = next_slot;
                } else {
                    *v = Arc::new(next_slot);
                }
                updated_slot = true;
            }
            if updated_summary && updated_slot {
                return;
            }
        }
        if !updated_summary {
            let _: Option<ArcAnySendSync> =
                attrs.insert(ATTR_SUMMARY_MAP_KEY.to_owned(), Arc::new(summary));
        }
        if !updated_slot {
            let _: Option<ArcAnySendSync> =
                attrs.insert(ATTR_SLOT_MAP_KEY.to_owned(), Arc::new(next_slot));
        }
        return;
    }
    write_summary_reusing_slot(ctx, summary);
    write_guard_slot(ctx, next_slot);
}

/// Writes or updates the reusable keep-alive [`SlowlorisGuardSlot`] in `ctx`.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane context.
/// - `SlowlorisGuardSlot` - Slot state to record.
#[inline]
pub(crate) fn write_guard_slot(ctx: &mut Context, next_slot: SlowlorisGuardSlot) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if let Some(slot) = find_attr_slot_mut(attrs, ATTR_SLOT_MAP_KEY) {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<SlowlorisGuardSlot>()
        {
            *existing = next_slot;
            return;
        }
        *slot = Arc::new(next_slot);
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(ATTR_SLOT_MAP_KEY.to_owned(), Arc::new(next_slot));
}

/// Consumes any staged rejection from [`SlowlorisGuardSlot`] in `ctx`, preserving the slot for keep-alive reuse.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane context.
///
/// # Returns
///
/// - `StagedRejectKind` - Staged rejection kind, or [`StagedRejectKind::None`].
#[inline]
pub(crate) fn take_staged_reject(ctx: &mut Context) -> StagedRejectKind {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let Some(slot) = find_attr_slot_mut(attrs, ATTR_SLOT_MAP_KEY) else {
        return StagedRejectKind::None;
    };
    if let Some(any_mut) = Arc::get_mut(slot)
        && let Some(existing) = any_mut.downcast_mut::<SlowlorisGuardSlot>()
    {
        let kind: StagedRejectKind = existing.reject_kind;
        existing.reject_kind = StagedRejectKind::None;
        return kind;
    }
    let Some(copied) = slot.downcast_ref::<SlowlorisGuardSlot>().copied() else {
        return StagedRejectKind::None;
    };
    if copied.reject_kind == StagedRejectKind::None {
        return StagedRejectKind::None;
    }
    let mut updated: SlowlorisGuardSlot = copied;
    updated.reject_kind = StagedRejectKind::None;
    *slot = Arc::new(updated);
    copied.reject_kind
}

/// Consumes the in-flight permit tracking state from [`SlowlorisGuardSlot`] during response processing.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane context.
///
/// # Returns
///
/// - `Option<SlowlorisGuardSlot>` - Snapshot of the slot before clearing `permit_held`.
#[inline]
pub(crate) fn take_response_guard_slot(ctx: &mut Context) -> Option<SlowlorisGuardSlot> {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let slot: &mut ArcAnySendSync = find_attr_slot_mut(attrs, ATTR_SLOT_MAP_KEY)?;
    if let Some(any_mut) = Arc::get_mut(slot)
        && let Some(existing) = any_mut.downcast_mut::<SlowlorisGuardSlot>()
    {
        let snap: SlowlorisGuardSlot = *existing;
        existing.permit_held = false;
        return Some(snap);
    }
    let snap: SlowlorisGuardSlot = *slot.downcast_ref::<SlowlorisGuardSlot>()?;
    if snap.permit_held {
        let mut updated: SlowlorisGuardSlot = snap;
        updated.permit_held = false;
        *slot = Arc::new(updated);
    }
    Some(snap)
}

/// Inserts or updates a response header value in place avoiding SipHash on small response header maps.
///
/// # Arguments
///
/// - `&mut ResponseHeaders` - Destination response headers map.
/// - `&str` - Canonical lowercase header name.
/// - `&str` - Pre-frozen header value string.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_resp_header_in_place(headers: &mut ResponseHeaders, name: &str, value: &str) {
    let nlen: usize = name.len();
    let existing: Option<&mut VecDeque<String>> = if headers.is_empty() {
        None
    } else if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        headers
            .iter_mut()
            .find(|(k, _): &(&String, &mut VecDeque<String>)| k.len() == nlen && k.as_str() == name)
            .map(|(_, v): (&String, &mut VecDeque<String>)| v)
    } else {
        headers.get_mut(name)
    };
    if let Some(values) = existing {
        values.truncate(1);
        if let Some(first) = values.front_mut() {
            if first.as_str() != value {
                first.clear();
                first.push_str(value);
            }
            return;
        }
        values.push_back(value.to_owned());
        return;
    }
    let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
    deque.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = headers.insert(name.to_owned(), deque);
}

/// Prebuilds frozen HTTP/1.1 rejection wire frames (full body and `HEAD`) stamped with `Connection: close`.
///
/// # Arguments
///
/// - `usize` - HTTP status code (`408` or `429`).
/// - `&str` - Rejection `Content-Type` header value.
/// - `&[u8]` - Rejection response body bytes.
/// - `Option<&str>` - Optional `Retry-After` header value (`Some` for `429`).
/// - `Option<&str>` - Optional `X-Slowloris-Action` diagnostic header value.
///
/// # Returns
///
/// - `FrozenWirePair` - `(full_body_wire, head_empty_body_wire)`.
pub(crate) fn build_frozen_reject_wire(
    status: usize,
    content_type: &str,
    body: &[u8],
    retry_after: Option<&str>,
    diagnostic_action: Option<&str>,
) -> FrozenWirePair {
    let mut resp: Response = Response::default();
    let _: &mut Response = resp
        .set_status_code(status)
        .set_header(CONTENT_TYPE, content_type)
        .set_header(CONNECTION, VALUE_CONNECTION_CLOSE)
        .set_body(body);
    if let Some(retry) = retry_after {
        let _: &mut Response = resp.set_header(RETRY_AFTER, retry);
    }
    if let Some(action) = diagnostic_action {
        let _: &mut Response = resp.set_header(HEADER_X_SLOWLORIS_ACTION, action);
    }
    let full_bytes: Vec<u8> = resp.build();
    let head_len: usize = full_bytes.len().saturating_sub(body.len());
    let head_bytes: Box<[u8]> = full_bytes[..head_len].into();
    (full_bytes.into_boxed_slice(), head_bytes)
}
