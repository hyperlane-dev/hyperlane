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

/// Scans `bytes` in `O(N/16)` with overlapping-tail 16-byte NEON/SSE2 (+ 8-byte SWAR) for unsafe URL bytes (`<= 0x20`, `0x7F`, or `'\\'`).
///
/// # Arguments
///
/// - `&[u8]` - Raw target URL byte slice.
///
/// # Returns
///
/// - `bool` - `true` when any control, whitespace, NUL, DEL, or backslash byte is present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn has_unsafe_url_bytes_simd(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64` and every 16-byte load stays within `0..len`.
        unsafe {
            let vspace: uint8x16_t = vdupq_n_u8(BYTE_SPACE);
            let vdel: uint8x16_t = vdupq_n_u8(BYTE_DEL);
            let vbs: uint8x16_t = vdupq_n_u8(BYTE_BACKSLASH);
            let mut idx: usize = 0;
            while idx + 16 < len {
                let c: uint8x16_t = vld1q_u8(ptr.add(idx));
                let bad: uint8x16_t = vorrq_u8(
                    vcleq_u8(c, vspace),
                    vorrq_u8(vceqq_u8(c, vdel), vceqq_u8(c, vbs)),
                );
                if vmaxvq_u8(bad) != 0 {
                    return true;
                }
                idx += 16;
            }
            let c: uint8x16_t = vld1q_u8(ptr.add(len - 16));
            let bad: uint8x16_t = vorrq_u8(
                vcleq_u8(c, vspace),
                vorrq_u8(vceqq_u8(c, vdel), vceqq_u8(c, vbs)),
            );
            return vmaxvq_u8(bad) != 0;
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64` and every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let vneg1: __m128i = _mm_set1_epi8(-1);
            let vsp_plus: __m128i = _mm_set1_epi8((BYTE_SPACE + 1) as i8);
            let vdel: __m128i = _mm_set1_epi8(BYTE_DEL as i8);
            let vbs: __m128i = _mm_set1_epi8(BYTE_BACKSLASH as i8);
            let mut idx: usize = 0;
            while idx + 16 < len {
                let c: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let le_sp: __m128i =
                    _mm_and_si128(_mm_cmplt_epi8(vneg1, c), _mm_cmplt_epi8(c, vsp_plus));
                let bad: __m128i = _mm_or_si128(
                    le_sp,
                    _mm_or_si128(_mm_cmpeq_epi8(c, vdel), _mm_cmpeq_epi8(c, vbs)),
                );
                if _mm_movemask_epi8(bad) != 0 {
                    return true;
                }
                idx += 16;
            }
            let c: __m128i = _mm_loadu_si128(ptr.add(len - 16).cast::<__m128i>());
            let le_sp: __m128i =
                _mm_and_si128(_mm_cmplt_epi8(vneg1, c), _mm_cmplt_epi8(c, vsp_plus));
            let bad: __m128i = _mm_or_si128(
                le_sp,
                _mm_or_si128(_mm_cmpeq_epi8(c, vdel), _mm_cmpeq_epi8(c, vbs)),
            );
            return _mm_movemask_epi8(bad) != 0;
        }
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let mut idx: usize = 0;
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
            let le_sp: u64 = word.wrapping_sub(SWAR_LE_SPACE) & !word & SWAR_HI_BITS;
            let x_del: u64 = word ^ SWAR_DEL;
            let eq_del: u64 = x_del.wrapping_sub(SWAR_LO_ONES) & !x_del & SWAR_HI_BITS;
            let x_bs: u64 = word ^ SWAR_BACKSLASH;
            let eq_bs: u64 = x_bs.wrapping_sub(SWAR_LO_ONES) & !x_bs & SWAR_HI_BITS;
            if ((le_sp | eq_del) | eq_bs) != 0 {
                return true;
            }
            idx += 8;
        }
        for &b in &bytes[idx..] {
            if b <= BYTE_SPACE || b == BYTE_DEL || b == BYTE_BACKSLASH {
                return true;
            }
        }
        return false;
    }
    for &b in bytes {
        if b <= BYTE_SPACE || b == BYTE_DEL || b == BYTE_BACKSLASH {
            return true;
        }
    }
    false
}

/// Parses a strictly positive ASCII decimal TCP port (`1..=65535`).
///
/// # Arguments
///
/// - `&[u8]` - Port digit slice.
///
/// # Returns
///
/// - `Option<u16>` - Parsed non-zero port number, or `None` if invalid/zero/overflow.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn parse_port_u16(bytes: &[u8]) -> Option<u16> {
    if bytes.is_empty() || bytes.len() > 5 {
        return None;
    }
    let mut acc: u32 = 0;
    for &b in bytes {
        let d: u8 = b.wrapping_sub(BYTE_ZERO);
        if d > 9 {
            return None;
        }
        acc = acc * 10 + u32::from(d);
    }
    if acc == 0 || acc > u32::from(u16::MAX) {
        return None;
    }
    Some(acc as u16)
}

/// Parses an HTTP/HTTPS URL into `(is_https, host_slice, effective_port)` without allocating.
///
/// # Arguments
///
/// - `&str` - Raw target URL string (already checked against `max_url_length` and unsafe bytes).
/// - `bool` - Whether plaintext `http:` is permitted.
/// - `bool` - Whether `@` userinfo authority spoofing must be blocked.
///
/// # Returns
///
/// - `Result<ParsedUrlParts<'_>, SsrfGuardThreat>` - Parsed `(is_https, host, port)` or detected threat.
pub(crate) fn parse_http_url_parts(
    raw_url: &str,
    allow_http: bool,
    block_userinfo: bool,
) -> Result<ParsedUrlParts<'_>, SsrfGuardThreat> {
    let bytes: &[u8] = raw_url.as_bytes();
    if bytes.len() < 7 {
        return Err(SsrfGuardThreat::DisallowedScheme);
    }
    let head4: u32 = u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) | 0x2020_2020;
    if head4 != SCHEME_HTTP_U32 {
        return Err(SsrfGuardThreat::DisallowedScheme);
    }
    let (is_https, auth_start): (bool, usize) = if bytes[4..7] == SCHEME_DELIM_BYTES {
        if !allow_http {
            return Err(SsrfGuardThreat::DisallowedScheme);
        }
        (false, 7)
    } else if bytes.len() >= 8 && (bytes[4] | 0x20) == b's' && bytes[5..8] == SCHEME_DELIM_BYTES {
        (true, 8)
    } else {
        return Err(SsrfGuardThreat::DisallowedScheme);
    };
    let rest: &[u8] = &bytes[auth_start..];
    let mut auth_end: usize = rest.len();
    for (idx, &b) in rest.iter().enumerate() {
        if b == BYTE_SLASH || b == BYTE_QUESTION || b == BYTE_HASH {
            auth_end = idx;
            break;
        }
    }
    let authority: &str = &raw_url[auth_start..auth_start + auth_end];
    if authority.is_empty() {
        return Err(SsrfGuardThreat::MalformedUrl);
    }
    let host_port: &str = match authority
        .as_bytes()
        .iter()
        .rposition(|b: &u8| *b == BYTE_AT)
    {
        Some(at_pos) => {
            if block_userinfo {
                return Err(SsrfGuardThreat::UserinfoSpoofing);
            }
            &authority[at_pos + 1..]
        }
        None => authority,
    };
    if host_port.is_empty() {
        return Err(SsrfGuardThreat::MalformedUrl);
    }
    let default_port: u16 = if is_https {
        DEFAULT_HTTPS_PORT
    } else {
        DEFAULT_HTTP_PORT
    };
    let hp_bytes: &[u8] = host_port.as_bytes();
    if hp_bytes[0] == BYTE_LBRACKET {
        let Some(close_idx) = hp_bytes.iter().position(|b: &u8| *b == BYTE_RBRACKET) else {
            return Err(SsrfGuardThreat::MalformedUrl);
        };
        let host: &str = &host_port[..=close_idx];
        let after: &[u8] = &hp_bytes[close_idx + 1..];
        let port: u16 = if after.is_empty() {
            default_port
        } else if after[0] == BYTE_COLON {
            parse_port_u16(&after[1..]).ok_or(SsrfGuardThreat::MalformedUrl)?
        } else {
            return Err(SsrfGuardThreat::MalformedUrl);
        };
        return Ok((is_https, host, port));
    }
    let (host, port): (&str, u16) = match hp_bytes.iter().position(|b: &u8| *b == BYTE_COLON) {
        Some(colon_idx) => {
            let port_val: u16 =
                parse_port_u16(&hp_bytes[colon_idx + 1..]).ok_or(SsrfGuardThreat::MalformedUrl)?;
            (&host_port[..colon_idx], port_val)
        }
        None => (host_port, default_port),
    };
    if host.is_empty() {
        return Err(SsrfGuardThreat::MalformedUrl);
    }
    Ok((is_https, host, port))
}

/// Parses one IPv4 `inet_aton` component supporting hexadecimal (`0x`), octal (`0...`), and decimal radices.
///
/// # Arguments
///
/// - `&[u8]` - Dot-separated IPv4 numeric component bytes.
///
/// # Returns
///
/// - `Option<u32>` - Parsed 32-bit unsigned component value, or `None` if non-numeric or overflowing.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
fn parse_ipv4_part(part: &[u8]) -> Option<u32> {
    if part.is_empty() {
        return None;
    }
    if part.len() >= 2 && part[0] == BYTE_ZERO && (part[1] | 0x20) == b'x' {
        let digits: &[u8] = &part[2..];
        if digits.is_empty() {
            return None;
        }
        let mut acc: u64 = 0;
        for &b in digits {
            let v: u8 = if b.is_ascii_digit() {
                b - b'0'
            } else if (b'a'..=b'f').contains(&b) {
                b - b'a' + 10
            } else if (b'A'..=b'F').contains(&b) {
                b - b'A' + 10
            } else {
                return None;
            };
            acc = (acc << 4) | u64::from(v);
            if acc > u64::from(u32::MAX) {
                return None;
            }
        }
        return Some(acc as u32);
    }
    if part.len() > 1 && part[0] == BYTE_ZERO {
        let mut acc: u64 = 0;
        for &b in &part[1..] {
            if !(b'0'..=b'7').contains(&b) {
                return None;
            }
            acc = (acc << 3) | u64::from(b - b'0');
            if acc > u64::from(u32::MAX) {
                return None;
            }
        }
        return Some(acc as u32);
    }
    let mut acc: u64 = 0;
    for &b in part {
        let d: u8 = b.wrapping_sub(BYTE_ZERO);
        if d > 9 {
            return None;
        }
        acc = acc * 10 + u64::from(d);
        if acc > u64::from(u32::MAX) {
            return None;
        }
    }
    Some(acc as u32)
}

/// Parses standard dotted-quad AND obfuscated IPv4 encodings (decimal integer, hex, octal, 2/3-part shorthand).
///
/// # Arguments
///
/// - `&str` - Trimmed lowercase hostname without trailing root dot.
///
/// # Returns
///
/// - `Option<u32>` - Big-endian 32-bit IPv4 address if `host` is any numeric IPv4 representation.
pub(crate) fn parse_obfuscated_ipv4(host: &str) -> Option<u32> {
    let bytes: &[u8] = host.as_bytes();
    if bytes.is_empty() || !bytes[0].is_ascii_digit() {
        return None;
    }
    let mut parts: [u32; 4] = [0u32; 4];
    let mut count: usize = 0;
    let mut start: usize = 0;
    let len: usize = bytes.len();
    loop {
        if count == 4 {
            return None;
        }
        let mut end: usize = start;
        while end < len && bytes[end] != BYTE_DOT {
            end += 1;
        }
        parts[count] = parse_ipv4_part(&bytes[start..end])?;
        count += 1;
        if end == len {
            break;
        }
        start = end + 1;
    }
    match count {
        1 => Some(parts[0]),
        2 => {
            if parts[0] > 0xFF || parts[1] > 0x00FF_FFFF {
                return None;
            }
            Some((parts[0] << 24) | parts[1])
        }
        3 => {
            if parts[0] > 0xFF || parts[1] > 0xFF {
                return None;
            }
            if parts[2] > 0xFFFF {
                return None;
            }
            let mut ip: u32 = parts[0] << 24;
            ip |= parts[1] << 16;
            ip |= parts[2];
            Some(ip)
        }
        _ => {
            if parts[0] > 0xFF || parts[1] > 0xFF {
                return None;
            }
            if parts[2] > 0xFF || parts[3] > 0xFF {
                return None;
            }
            let mut ip: u32 = parts[0] << 24;
            ip |= parts[1] << 16;
            ip |= parts[2] << 8;
            ip |= parts[3];
            Some(ip)
        }
    }
}

/// Classifies a 32-bit big-endian IPv4 address against OWASP SSRF cloud metadata, loopback, link-local, private, and reserved ranges.
///
/// # Arguments
///
/// - `u32` - Big-endian IPv4 address.
/// - `bool` - Whether cloud metadata endpoints are blocked.
/// - `bool` - Whether loopback addresses are permitted.
/// - `bool` - Whether RFC 1918 / CGNAT private networks are permitted.
///
/// # Returns
///
/// - `Option<SsrfGuardThreat>` - Detected threat, or `None` if permitted.
pub(crate) fn classify_ipv4(
    ip: u32,
    block_cloud_metadata: bool,
    allow_loopback: bool,
    allow_private_ips: bool,
) -> Option<SsrfGuardThreat> {
    if block_cloud_metadata && CLOUD_METADATA_IPV4.contains(&ip) {
        return Some(SsrfGuardThreat::CloudMetadataHost);
    }
    let octets: [u8; 4] = ip.to_be_bytes();
    let a: u8 = octets[0];
    let b: u8 = octets[1];
    let c: u8 = octets[2];
    if a == 127 {
        return if allow_loopback {
            None
        } else {
            Some(SsrfGuardThreat::LoopbackAddress)
        };
    }
    if a == 169 && b == 254 {
        return Some(SsrfGuardThreat::LinkLocalAddress);
    }
    if a == 0 {
        return Some(SsrfGuardThreat::UnspecifiedOrReservedAddress);
    }
    let is_rfc1918: bool =
        a == 10 || (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168);
    let is_cgnat: bool = a == 100 && (64..=127).contains(&b);
    if is_rfc1918 || is_cgnat {
        return if allow_private_ips {
            None
        } else {
            Some(SsrfGuardThreat::PrivateNetworkAddress)
        };
    }
    let is_doc_or_bench: bool = (a == 192 && b == 0 && (c == 0 || c == 2))
        || (a == 198 && (b == 18 || b == 19))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113);
    if a >= 224 || is_doc_or_bench {
        return Some(SsrfGuardThreat::UnspecifiedOrReservedAddress);
    }
    None
}

/// Classifies a parsed IPv6 address (including IPv4-mapped, IPv4-compatible, NAT64, 6to4, AWS IMDSv2, loopback, link-local, ULA, and reserved ranges).
///
/// # Arguments
///
/// - `Ipv6Addr` - Parsed IPv6 address.
/// - `bool` - Whether cloud metadata endpoints are blocked.
/// - `bool` - Whether loopback addresses are permitted.
/// - `bool` - Whether private/ULA networks are permitted.
///
/// # Returns
///
/// - `Option<SsrfGuardThreat>` - Detected threat, or `None` if permitted.
pub(crate) fn classify_ipv6(
    addr: Ipv6Addr,
    block_cloud_metadata: bool,
    allow_loopback: bool,
    allow_private_ips: bool,
) -> Option<SsrfGuardThreat> {
    let octets: [u8; 16] = addr.octets();
    if block_cloud_metadata && octets == AWS_IMDS_IPV6_BYTES {
        return Some(SsrfGuardThreat::CloudMetadataHost);
    }
    if addr.is_loopback() {
        return if allow_loopback {
            None
        } else {
            Some(SsrfGuardThreat::LoopbackAddress)
        };
    }
    if addr.is_unspecified() {
        return Some(SsrfGuardThreat::UnspecifiedOrReservedAddress);
    }
    let is_v4_mapped: bool = octets[0..10] == [0; 10] && octets[10] == 0xFF && octets[11] == 0xFF;
    let is_v4_compat: bool = octets[0..12] == [0; 12];
    let is_nat64_well_known: bool = octets[0] == 0x00
        && octets[1] == 0x64
        && octets[2] == 0xFF
        && octets[3] == 0x9B
        && octets[4..12] == [0; 8];
    let mut is_embedded_v4: bool = is_v4_mapped || is_v4_compat;
    is_embedded_v4 |= is_nat64_well_known;
    if is_embedded_v4 {
        let v4: u32 = u32::from_be_bytes([octets[12], octets[13], octets[14], octets[15]]);
        return classify_ipv4(v4, block_cloud_metadata, allow_loopback, allow_private_ips);
    }
    if octets[0] == 0x20 && octets[1] == 0x02 {
        let v4: u32 = u32::from_be_bytes([octets[2], octets[3], octets[4], octets[5]]);
        return classify_ipv4(v4, block_cloud_metadata, allow_loopback, allow_private_ips);
    }
    if octets[0] == 0xFE && (octets[1] & 0xC0) == 0x80 {
        return Some(SsrfGuardThreat::LinkLocalAddress);
    }
    if (octets[0] & 0xFE) == 0xFC {
        return if allow_private_ips {
            None
        } else {
            Some(SsrfGuardThreat::PrivateNetworkAddress)
        };
    }
    let is_doc_v6: bool =
        octets[0] == 0x20 && octets[1] == 0x01 && octets[2] == 0x0D && octets[3] == 0xB8;
    if octets[0] == 0xFF || is_doc_v6 {
        return Some(SsrfGuardThreat::UnspecifiedOrReservedAddress);
    }
    None
}

/// Computes the 64-bit length mask bit for `len` (bit 0 marks lengths `>= 64`).
///
/// # Arguments
///
/// - `usize` - String byte length.
///
/// # Returns
///
/// - `u64` - Single-bit length mask.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn length_mask_bit(len: usize) -> u64 {
    if len < 64 { 1u64 << len } else { 1u64 }
}

/// Records `byte` into a 256-bit prefilter mask.
///
/// # Arguments
///
/// - `&mut [u64; 4]` - Target 256-bit bitset.
/// - `u8` - Byte value to mark.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn mask256_set(mask: &mut [u64; 4], byte: u8) {
    let idx: usize = usize::from(byte);
    mask[idx >> 6] |= 1u64 << (idx & 63);
}

/// Checks whether `byte` is present in a 256-bit prefilter mask.
///
/// # Arguments
///
/// - `&[u64; 4]` - 256-bit bitset.
/// - `u8` - Byte value to test.
///
/// # Returns
///
/// - `bool` - `true` when bit is set.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn mask256_contains(mask: &[u64; 4], byte: u8) -> bool {
    let idx: usize = usize::from(byte);
    (mask[idx >> 6] & (1u64 << (idx & 63))) != 0
}

/// Checks whether lowercase `host` matches any exact host or leading-dot wildcard suffix list.
///
/// # Arguments
///
/// - `&str` - Lowercase normalized hostname (without trailing dot).
/// - `&[Box<str>]` - Exact lowercase hostnames.
/// - `u64` - 64-bit length prefilter mask for `exact_hosts`.
/// - `&[Box<str>]` - Leading-dot lowercase suffixes (e.g., `".example.com"`).
///
/// # Returns
///
/// - `bool` - `true` when matched.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn matches_host_lists(
    host: &str,
    exact_hosts: &[Box<str>],
    exact_len_mask: u64,
    suffix_hosts: &[Box<str>],
) -> bool {
    if (exact_len_mask & length_mask_bit(host.len())) != 0 {
        for h in exact_hosts.iter() {
            if h.as_ref() == host {
                return true;
            }
        }
    }
    for suf in suffix_hosts.iter() {
        if host.ends_with(suf.as_ref()) {
            return true;
        }
    }
    false
}

/// Classifies a lowercase normalized hostname against cloud metadata, loopback, local/internal, and IP rules.
///
/// # Arguments
///
/// - `&str` - Lowercase host slice (may be `[ipv6]` bracketed or bare hostname/IPv4).
/// - `&CompiledPolicy` - Active compiled SSRF guard policy.
///
/// # Returns
///
/// - `Option<SsrfGuardThreat>` - Detected threat, or `None` when permitted.
pub(crate) fn evaluate_normalized_host(
    lower_host: &str,
    policy: &CompiledPolicy,
) -> Option<SsrfGuardThreat> {
    let bytes: &[u8] = lower_host.as_bytes();
    if bytes[0] == BYTE_LBRACKET {
        let inner: &str = &lower_host[1..lower_host.len() - 1];
        let bare_v6: &str = match inner
            .as_bytes()
            .iter()
            .position(|b: &u8| *b == BYTE_PERCENT)
        {
            Some(pct) => &inner[..pct],
            None => inner,
        };
        let Ok(v6) = Ipv6Addr::from_str(bare_v6) else {
            return Some(SsrfGuardThreat::MalformedUrl);
        };
        if let Some(threat) = classify_ipv6(
            v6,
            policy.block_cloud_metadata,
            policy.allow_loopback,
            policy.allow_private_ips,
        ) {
            return Some(threat);
        }
        if matches_host_lists(
            bare_v6,
            &policy.blocked_exact_hosts,
            policy.blocked_exact_len_mask,
            &policy.blocked_suffix_hosts,
        ) {
            return Some(SsrfGuardThreat::BlockedHost);
        }
        if (!policy.allowed_exact_hosts.is_empty() || !policy.allowed_suffix_hosts.is_empty())
            && !matches_host_lists(
                bare_v6,
                &policy.allowed_exact_hosts,
                policy.allowed_exact_len_mask,
                &policy.allowed_suffix_hosts,
            )
        {
            return Some(SsrfGuardThreat::BlockedHost);
        }
        return None;
    }
    let host: &str = lower_host.trim_end_matches('.');
    if host.is_empty() {
        return Some(SsrfGuardThreat::MalformedUrl);
    }
    let hb: &[u8] = host.as_bytes();
    if policy.block_cloud_metadata
        && (hb[0] == b'm' || hb[0] == b'i')
        && (13..=25).contains(&hb.len())
        && CLOUD_METADATA_HOSTS.contains(&host)
    {
        return Some(SsrfGuardThreat::CloudMetadataHost);
    }
    if host == HOST_LOCALHOST || host.ends_with(SUFFIX_LOCALHOST) {
        if !policy.allow_loopback {
            return Some(SsrfGuardThreat::LoopbackAddress);
        }
    } else if host.ends_with(SUFFIX_LOCAL) {
        return Some(SsrfGuardThreat::LinkLocalAddress);
    } else if host.ends_with(SUFFIX_INTERNAL) && !policy.allow_private_ips {
        return Some(SsrfGuardThreat::PrivateNetworkAddress);
    }
    if let Some(v4) = parse_obfuscated_ipv4(host)
        && let Some(threat) = classify_ipv4(
            v4,
            policy.block_cloud_metadata,
            policy.allow_loopback,
            policy.allow_private_ips,
        )
    {
        return Some(threat);
    }
    if matches_host_lists(
        host,
        &policy.blocked_exact_hosts,
        policy.blocked_exact_len_mask,
        &policy.blocked_suffix_hosts,
    ) {
        return Some(SsrfGuardThreat::BlockedHost);
    }
    if (!policy.allowed_exact_hosts.is_empty() || !policy.allowed_suffix_hosts.is_empty())
        && !matches_host_lists(
            host,
            &policy.allowed_exact_hosts,
            policy.allowed_exact_len_mask,
            &policy.allowed_suffix_hosts,
        )
    {
        return Some(SsrfGuardThreat::BlockedHost);
    }
    None
}

/// Evaluates a raw target URL string against a compiled [`CompiledPolicy`] with zero heap allocations on normal hostnames.
///
/// # Arguments
///
/// - `&str` - Raw target URL string.
/// - `&CompiledPolicy` - Active compiled SSRF policy.
///
/// # Returns
///
/// - `SsrfGuardInspection` - Pure inspection outcome describing allow/block, threat, port, and scheme.
pub(crate) fn inspect_url_compiled(raw_url: &str, policy: &CompiledPolicy) -> SsrfGuardInspection {
    let bytes: &[u8] = raw_url.as_bytes();
    if bytes.len() > policy.max_url_length {
        return SsrfGuardInspection {
            allowed: false,
            threat: Some(SsrfGuardThreat::UrlTooLong),
            port: None,
            is_https: false,
        };
    }
    if has_unsafe_url_bytes_simd(bytes) {
        return SsrfGuardInspection {
            allowed: false,
            threat: Some(SsrfGuardThreat::ControlOrInjection),
            port: None,
            is_https: false,
        };
    }
    let (is_https, raw_host, port): ParsedUrlParts<'_> =
        match parse_http_url_parts(raw_url, policy.allow_http, policy.block_userinfo) {
            Ok(parts) => parts,
            Err(threat) => {
                return SsrfGuardInspection {
                    allowed: false,
                    threat: Some(threat),
                    port: None,
                    is_https: false,
                };
            }
        };
    if !policy.allowed_ports.is_empty() && !policy.allowed_ports.contains(&port) {
        return SsrfGuardInspection {
            allowed: false,
            threat: Some(SsrfGuardThreat::DisallowedPort),
            port: Some(port),
            is_https,
        };
    }
    let host_bytes: &[u8] = raw_host.as_bytes();
    let threat_opt: Option<SsrfGuardThreat> =
        if !host_bytes.iter().any(|b: &u8| b.is_ascii_uppercase()) {
            evaluate_normalized_host(raw_host, policy)
        } else if host_bytes.len() <= HOST_LOWER_STACK_CAP {
            let mut stack: [MaybeUninit<u8>; HOST_LOWER_STACK_CAP] =
                [const { MaybeUninit::uninit() }; HOST_LOWER_STACK_CAP];
            for (dst, &src) in stack.iter_mut().zip(host_bytes.iter()) {
                dst.write(src.to_ascii_lowercase());
            }
            // SAFETY: Every byte in `0..host_bytes.len()` was initialized from ASCII-lowercased valid UTF-8.
            let lowered: &str = unsafe {
                from_utf8_unchecked(from_raw_parts(
                    stack.as_ptr().cast::<u8>(),
                    host_bytes.len(),
                ))
            };
            evaluate_normalized_host(lowered, policy)
        } else {
            let owned: String = raw_host.to_ascii_lowercase();
            evaluate_normalized_host(owned.as_str(), policy)
        };
    SsrfGuardInspection {
        allowed: threat_opt.is_none(),
        threat: threat_opt,
        port: Some(port),
        is_https,
    }
}

/// Validates and normalizes a configured rule or exclusion path (`/`-prefixed, no trailing `/` except root).
///
/// # Arguments
///
/// - `&str` - Raw configured path string.
///
/// # Returns
///
/// - `SsrfGuardResult<Box<str>>` - Normalized path or [`SsrfGuardError::InvalidPath`].
pub(crate) fn normalize_rule_path(raw: &str) -> SsrfGuardResult<Box<str>> {
    let bytes: &[u8] = raw.as_bytes();
    if bytes.is_empty() || bytes[0] != BYTE_SLASH || has_unsafe_url_bytes_simd(bytes) {
        return Err(SsrfGuardError::InvalidPath(raw.to_owned()));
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

/// Validates and splits configured host allow/block patterns into exact and `*.suffix` lists.
///
/// # Arguments
///
/// - `&[String]` - Configured host patterns (`"api.example.com"` or `"*.example.com"`).
///
/// # Returns
///
/// - `SsrfGuardResult<CompiledHostPatterns>` - `(exact_hosts, suffix_hosts)` or validation error.
pub(crate) fn compile_host_patterns(raw_hosts: &[String]) -> SsrfGuardResult<CompiledHostPatterns> {
    let mut exact: Vec<Box<str>> = Vec::new();
    let mut suffix: Vec<Box<str>> = Vec::new();
    for raw in raw_hosts {
        let trimmed: &str = raw.trim();
        if trimmed.is_empty() || has_unsafe_url_bytes_simd(trimmed.as_bytes()) {
            return Err(SsrfGuardError::InvalidHostPattern(raw.clone()));
        }
        let lowered: String = trimmed.to_ascii_lowercase();
        if let Some(rest) = lowered.strip_prefix(WILDCARD_HOST_PREFIX) {
            let clean: &str = rest.trim_end_matches('.');
            if clean.is_empty() || clean.contains('*') || clean.contains('/') {
                return Err(SsrfGuardError::InvalidHostPattern(raw.clone()));
            }
            let mut dot_suffix: String = String::with_capacity(clean.len() + 1);
            dot_suffix.push('.');
            dot_suffix.push_str(clean);
            suffix.push(dot_suffix.into_boxed_str());
        } else {
            let clean: &str = lowered.trim_end_matches('.');
            if clean.is_empty() || clean.contains('*') || clean.contains('/') {
                return Err(SsrfGuardError::InvalidHostPattern(raw.clone()));
            }
            exact.push(Box::from(clean));
        }
    }
    Ok((exact.into_boxed_slice(), suffix.into_boxed_slice()))
}

/// Builds frozen HTTP/1.1 full and `HEAD` rejection wire frames for `status` and `emit_guard_header`.
///
/// # Arguments
///
/// - `SsrfGuardRejectStatus` - Configured HTTP rejection status (`400` or `403`).
/// - `bool` - Whether `x-ssrf-guard: block` should be included in the wire frame.
///
/// # Returns
///
/// - `FrozenWirePair` - `(full_wire, head_wire)`.
pub(crate) fn build_reject_wire_frames(
    status: SsrfGuardRejectStatus,
    emit_guard_header: bool,
) -> FrozenWirePair {
    let (head, body): (&[u8], &[u8]) = match (status, emit_guard_header) {
        (SsrfGuardRejectStatus::BadRequest400, false) => (WIRE_400_HEAD_PLAIN, REJECT_400_BODY),
        (SsrfGuardRejectStatus::BadRequest400, true) => (WIRE_400_HEAD_GUARD, REJECT_400_BODY),
        (SsrfGuardRejectStatus::Forbidden403, false) => (WIRE_403_HEAD_PLAIN, REJECT_403_BODY),
        (SsrfGuardRejectStatus::Forbidden403, true) => (WIRE_403_HEAD_GUARD, REJECT_403_BODY),
    };
    let mut full: Vec<u8> = Vec::with_capacity(head.len() + body.len());
    full.extend_from_slice(head);
    full.extend_from_slice(body);
    (Arc::from(full), Arc::from(head))
}

/// Compiles a declarative [`SsrfGuardPolicy`] into an immutable [`CompiledPolicy`].
///
/// # Arguments
///
/// - `&SsrfGuardPolicy` - Source declarative policy.
/// - `usize` - Policy slot index (`0` = default, `1..` = override).
/// - `bool` - Whether this policy originates from a path override rule.
///
/// # Returns
///
/// - `SsrfGuardResult<CompiledPolicy>` - Compiled policy or validation error.
pub(crate) fn compile_policy(
    policy: &SsrfGuardPolicy,
    policy_idx: usize,
    matched_override: bool,
) -> SsrfGuardResult<CompiledPolicy> {
    let max_url_length: usize = policy.get_max_url_length();
    if max_url_length == 0 || max_url_length > MAX_CONFIGURABLE_URL_LENGTH {
        return Err(SsrfGuardError::InvalidMaxUrlLength(max_url_length));
    }
    let (allowed_exact_hosts, allowed_suffix_hosts): CompiledHostPatterns =
        compile_host_patterns(policy.get_allowed_hosts())?;
    let (blocked_exact_hosts, blocked_suffix_hosts): CompiledHostPatterns =
        compile_host_patterns(policy.get_blocked_hosts())?;
    let mut allowed_exact_len_mask: u64 = 0;
    for h in allowed_exact_hosts.iter() {
        allowed_exact_len_mask |= length_mask_bit(h.len());
    }
    let mut blocked_exact_len_mask: u64 = 0;
    for h in blocked_exact_hosts.iter() {
        blocked_exact_len_mask |= length_mask_bit(h.len());
    }
    let mut query_params: Vec<Box<str>> = Vec::with_capacity(policy.get_query_params().len());
    let mut query_param_first_mask: [u64; 4] = [0u64; 4];
    let mut query_param_len_mask: u64 = 0;
    for raw_param in policy.get_query_params() {
        let trimmed: &str = raw_param.trim();
        if trimmed.is_empty() || has_unsafe_url_bytes_simd(trimmed.as_bytes()) {
            return Err(SsrfGuardError::InvalidParamName(raw_param.clone()));
        }
        let tb: &[u8] = trimmed.as_bytes();
        mask256_set(&mut query_param_first_mask, tb[0]);
        query_param_len_mask |= length_mask_bit(tb.len());
        query_params.push(Box::from(trimmed));
    }
    let mut header_names: Vec<Box<str>> = Vec::with_capacity(policy.get_header_names().len());
    let mut header_name_first_mask: [u64; 4] = [0u64; 4];
    let mut header_name_len_mask: u64 = 0;
    for raw_header in policy.get_header_names() {
        let trimmed: &str = raw_header.trim();
        if trimmed.is_empty() || has_unsafe_url_bytes_simd(trimmed.as_bytes()) {
            return Err(SsrfGuardError::InvalidHeaderName(raw_header.clone()));
        }
        let lowered: String = trimmed.to_ascii_lowercase();
        let lb: &[u8] = lowered.as_bytes();
        mask256_set(&mut header_name_first_mask, lb[0]);
        header_name_len_mask |= length_mask_bit(lb.len());
        header_names.push(lowered.into_boxed_str());
    }
    let reject_status: SsrfGuardRejectStatus = policy.get_reject_status();
    let emit_guard_header: bool = policy.get_emit_guard_header();
    let (wire_reject_full, wire_reject_head): FrozenWirePair =
        build_reject_wire_frames(reject_status, emit_guard_header);
    let bypass_slot_attr: ArcAnySendSync = Arc::new(SsrfGuardContextSlot {
        policy_idx,
        summary: SsrfGuardSummary {
            outcome: SsrfGuardOutcome::Bypassed,
            threat: None,
            inspected_targets: 0,
            reject_status: None,
            matched_override,
        },
    });
    let allow_target_slots: [ArcAnySendSync; 5] = from_fn(|count: usize| -> ArcAnySendSync {
        Arc::new(SsrfGuardContextSlot {
            policy_idx,
            summary: SsrfGuardSummary {
                outcome: SsrfGuardOutcome::Allowed,
                threat: None,
                inspected_targets: count,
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
        allow_http: policy.get_allow_http(),
        allow_private_ips: policy.get_allow_private_ips(),
        allow_loopback: policy.get_allow_loopback(),
        block_cloud_metadata: policy.get_block_cloud_metadata(),
        block_userinfo: policy.get_block_userinfo(),
        max_url_length,
        allowed_ports: policy.get_allowed_ports().clone().into_boxed_slice(),
        allowed_exact_hosts,
        allowed_exact_len_mask,
        allowed_suffix_hosts,
        blocked_exact_hosts,
        blocked_exact_len_mask,
        blocked_suffix_hosts,
        query_params: query_params.into_boxed_slice(),
        query_param_first_mask,
        query_param_len_mask,
        header_names: header_names.into_boxed_slice(),
        header_name_first_mask,
        header_name_len_mask,
        emit_guard_header,
        wire_reject_full,
        wire_reject_head,
        bypass_slot_attr,
        allow_target_slots,
    })
}

/// Trims leading and trailing ASCII space (`0x20`) only, preserving control bytes such as `\r`/`\n` for injection detection.
///
/// # Arguments
///
/// - `&str` - Raw parameter or header value.
///
/// # Returns
///
/// - `&str` - Space-trimmed value slice.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
fn trim_spaces_only(raw: &str) -> &str {
    raw.trim_matches(' ')
}

/// Inspects configured URL-bearing query parameters and request headers on `request` in a single pass.
///
/// # Arguments
///
/// - `&Request` - Incoming Hyperlane HTTP request.
/// - `&CompiledPolicy` - Active compiled SSRF policy.
///
/// # Returns
///
/// - `RequestInspectResult` - `(first_threat, inspected_target_count)`.
pub(crate) fn inspect_request_targets(
    request: &Request,
    policy: &CompiledPolicy,
) -> RequestInspectResult {
    let mut inspected: usize = 0;
    let querys: &RequestQuerys = request.get_querys();
    if !querys.is_empty() && !policy.query_params.is_empty() {
        if querys.capacity() <= SMALL_MAP_CAPACITY_LIMIT {
            for (k, vals) in querys.iter() {
                let kb: &[u8] = k.as_bytes();
                if kb.is_empty()
                    || (policy.query_param_len_mask & length_mask_bit(kb.len())) == 0
                    || !mask256_contains(&policy.query_param_first_mask, kb[0])
                {
                    continue;
                }
                let mut matched: bool = false;
                for p in policy.query_params.iter() {
                    if p.as_ref() == k.as_str() {
                        matched = true;
                        break;
                    }
                }
                if matched {
                    for val in vals.iter() {
                        let trimmed: &str = trim_spaces_only(val.as_str());
                        if !trimmed.is_empty() {
                            inspected += 1;
                            let check: SsrfGuardInspection = inspect_url_compiled(trimmed, policy);
                            if let Some(threat) = check.get_threat() {
                                return (Some(threat), inspected);
                            }
                        }
                    }
                }
            }
        } else {
            for param in policy.query_params.iter() {
                if let Some(vals) = querys.get(param.as_ref()) {
                    for val in vals.iter() {
                        let trimmed: &str = trim_spaces_only(val.as_str());
                        if !trimmed.is_empty() {
                            inspected += 1;
                            let check: SsrfGuardInspection = inspect_url_compiled(trimmed, policy);
                            if let Some(threat) = check.get_threat() {
                                return (Some(threat), inspected);
                            }
                        }
                    }
                }
            }
        }
    }
    let headers: &RequestHeaders = request.get_headers();
    if !headers.is_empty() && !policy.header_names.is_empty() {
        if headers.capacity() <= SMALL_MAP_CAPACITY_LIMIT {
            for (k, vals) in headers.iter() {
                let kb: &[u8] = k.as_bytes();
                if kb.is_empty()
                    || (policy.header_name_len_mask & length_mask_bit(kb.len())) == 0
                    || !mask256_contains(&policy.header_name_first_mask, kb[0])
                {
                    continue;
                }
                let mut matched: bool = false;
                for h in policy.header_names.iter() {
                    if h.as_ref() == k.as_str() {
                        matched = true;
                        break;
                    }
                }
                if matched {
                    for val in vals.iter() {
                        let trimmed: &str = trim_spaces_only(val.as_str());
                        if !trimmed.is_empty() {
                            inspected += 1;
                            let check: SsrfGuardInspection = inspect_url_compiled(trimmed, policy);
                            if let Some(threat) = check.get_threat() {
                                return (Some(threat), inspected);
                            }
                        }
                    }
                }
            }
        } else {
            for hdr in policy.header_names.iter() {
                if let Some(vals) = headers.get(hdr.as_ref()) {
                    for val in vals.iter() {
                        let trimmed: &str = trim_spaces_only(val.as_str());
                        if !trimmed.is_empty() {
                            inspected += 1;
                            let check: SsrfGuardInspection = inspect_url_compiled(trimmed, policy);
                            if let Some(threat) = check.get_threat() {
                                return (Some(threat), inspected);
                            }
                        }
                    }
                }
            }
        }
    }
    (None, inspected)
}

/// Records the detected [`SsrfGuardThreat`] on the calling thread's telemetry stripe.
///
/// # Arguments
///
/// - `&SsrfGuardTelemetryStripe` - Calling thread's telemetry stripe.
/// - `SsrfGuardThreat` - Detected threat classification.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn record_threat_metric(stripe: &SsrfGuardTelemetryStripe, threat: SsrfGuardThreat) {
    match threat {
        SsrfGuardThreat::DisallowedScheme => {
            stripe.threat_scheme.fetch_add(1, Ordering::Relaxed);
        }
        SsrfGuardThreat::UserinfoSpoofing => {
            stripe.threat_userinfo.fetch_add(1, Ordering::Relaxed);
        }
        SsrfGuardThreat::ControlOrInjection => {
            stripe.threat_injection.fetch_add(1, Ordering::Relaxed);
        }
        SsrfGuardThreat::CloudMetadataHost => {
            stripe.threat_cloud_metadata.fetch_add(1, Ordering::Relaxed);
        }
        SsrfGuardThreat::LoopbackAddress => {
            stripe.threat_loopback.fetch_add(1, Ordering::Relaxed);
        }
        SsrfGuardThreat::LinkLocalAddress => {
            stripe.threat_link_local.fetch_add(1, Ordering::Relaxed);
        }
        SsrfGuardThreat::PrivateNetworkAddress => {
            stripe.threat_private_ip.fetch_add(1, Ordering::Relaxed);
        }
        SsrfGuardThreat::UnspecifiedOrReservedAddress => {
            stripe.threat_reserved_ip.fetch_add(1, Ordering::Relaxed);
        }
        SsrfGuardThreat::BlockedHost | SsrfGuardThreat::DisallowedPort => {
            stripe.threat_host_or_port.fetch_add(1, Ordering::Relaxed);
        }
        SsrfGuardThreat::UrlTooLong | SsrfGuardThreat::MalformedUrl => {
            stripe
                .threat_malformed_or_long
                .fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Looks up an attribute slot in `ctx` avoiding SipHash on compact attribute maps.
///
/// # Arguments
///
/// - `&'a Context` - Active Hyperlane request context.
/// - `&str` - Preformatted `Context` attributes map key.
///
/// # Returns
///
/// - `Option<&'a ArcAnySendSync>` - Borrowed attribute handle when present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_context_attr_ref<'a>(
    ctx: &'a Context,
    map_key: &str,
) -> Option<&'a ArcAnySendSync> {
    let attrs: &'a HashMap<String, ArcAnySendSync> = ctx.get_attributes();
    if attrs.is_empty() {
        return None;
    }
    if attrs.capacity() <= SMALL_MAP_CAPACITY_LIMIT {
        for (k, v) in attrs.iter() {
            if k.as_str() == map_key {
                return Some(v);
            }
        }
        return None;
    }
    attrs.get(map_key)
}

/// Inserts or updates a [`Context`] attribute slot from a shared handle, skipping atomic refcount traffic when unchanged.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `&str` - Preformatted `Context` attributes map key.
/// - `&ArcAnySendSync` - Shared attribute payload handle.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_context_attr_reusing_slot_ref(
    ctx: &mut Context,
    map_key: &str,
    value: &ArcAnySendSync,
) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let existing_slot: Option<&mut ArcAnySendSync> = if attrs.is_empty() {
        None
    } else if attrs.capacity() <= SMALL_MAP_CAPACITY_LIMIT {
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| k.as_str() == map_key)
            .map(|(_, v): (&String, &mut ArcAnySendSync)| v)
    } else {
        attrs.get_mut(map_key)
    };
    if let Some(slot) = existing_slot {
        if !Arc::ptr_eq(slot, value) {
            *slot = Arc::clone(value);
        }
    } else {
        let _: Option<ArcAnySendSync> = attrs.insert(map_key.to_owned(), Arc::clone(value));
    }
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
    let existing_slot: Option<&mut ArcAnySendSync> = if attrs.is_empty() {
        None
    } else if attrs.capacity() <= SMALL_MAP_CAPACITY_LIMIT {
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| k.as_str() == map_key)
            .map(|(_, v): (&String, &mut ArcAnySendSync)| v)
    } else {
        attrs.get_mut(map_key)
    };
    if let Some(slot) = existing_slot {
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
    } else if headers.capacity() <= SMALL_MAP_CAPACITY_LIMIT {
        headers
            .iter_mut()
            .find(|(k, _): &(&String, &mut VecDeque<String>)| k.as_str() == name)
            .map(|(_, v): (&String, &mut VecDeque<String>)| v)
    } else {
        headers.get_mut(name)
    };
    if let Some(existing) = existing_opt {
        if skip_if_present && !existing.is_empty() {
            return false;
        }
        if let Some(first) = existing.front_mut() {
            if first.as_str() != value {
                first.clear();
                first.push_str(value);
            }
            existing.truncate(1);
        } else {
            existing.push_back(value.to_owned());
        }
        return true;
    }
    let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
    deque.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = headers.insert(name.to_owned(), deque);
    true
}
