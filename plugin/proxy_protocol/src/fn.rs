use super::*;

/// Returns the calling thread's dedicated telemetry stripe index (`0..PROXY_PROTOCOL_METRIC_STRIPES`).
///
/// # Returns
///
/// - `usize` - Cache-line-isolated metric stripe index.
#[inline(always)]
pub(crate) fn current_proxy_protocol_stripe() -> usize {
    PROXY_PROTOCOL_THREAD_STRIPE.with(|idx: &usize| *idx)
}

/// Updates a running Castagnoli CRC32C state with `data` using portable slice-by-8 LUT pipelining.
///
/// # Arguments
///
/// - `u32` - Running CRC state (starts at `!0u32`).
/// - `&[u8]` - Byte slice to absorb.
///
/// # Returns
///
/// - `u32` - Updated CRC state.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn crc32c_update_sw(mut state: u32, data: &[u8]) -> u32 {
    let (chunks, rem): (&[[u8; 8]], &[u8]) = data.as_chunks::<8>();
    for chunk in chunks {
        let lo: u32 = state ^ u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        let hi: u32 = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
        state = CRC32C_TABLES[7][(lo & 0xFF) as usize]
            ^ CRC32C_TABLES[6][((lo >> 8) & 0xFF) as usize]
            ^ CRC32C_TABLES[5][((lo >> 16) & 0xFF) as usize]
            ^ CRC32C_TABLES[4][((lo >> 24) & 0xFF) as usize]
            ^ CRC32C_TABLES[3][(hi & 0xFF) as usize]
            ^ CRC32C_TABLES[2][((hi >> 8) & 0xFF) as usize]
            ^ CRC32C_TABLES[1][((hi >> 16) & 0xFF) as usize]
            ^ CRC32C_TABLES[0][((hi >> 24) & 0xFF) as usize];
    }
    for &byte in rem {
        let idx: usize = ((state ^ u32::from(byte)) & 0xFF) as usize;
        state = (state >> 8) ^ CRC32C_TABLE[idx];
    }
    state
}

/// Updates a running Castagnoli CRC32C state using ARMv8 hardware `__crc32c*` instructions.
///
/// # Arguments
///
/// - `u32` - Running CRC state.
/// - `&[u8]` - Byte slice to absorb.
///
/// # Returns
///
/// - `u32` - Updated CRC state.
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "crc")]
pub(crate) unsafe fn crc32c_update_aarch64_hw(mut state: u32, data: &[u8]) -> u32 {
    let (chunks, rem): (&[[u8; 8]], &[u8]) = data.as_chunks::<8>();
    for chunk in chunks {
        state = __crc32cd(state, u64::from_le_bytes(*chunk));
    }
    let mut idx: usize = 0;
    if rem.len() - idx >= 4 {
        let w: u32 = u32::from_le_bytes([rem[idx], rem[idx + 1], rem[idx + 2], rem[idx + 3]]);
        state = __crc32cw(state, w);
        idx += 4;
    }
    if rem.len() - idx >= 2 {
        let h: u16 = u16::from_le_bytes([rem[idx], rem[idx + 1]]);
        state = __crc32ch(state, h);
        idx += 2;
    }
    if idx < rem.len() {
        state = __crc32cb(state, rem[idx]);
    }
    state
}

/// Reports whether the running `x86_64` CPU supports SSE4.2 hardware CRC32C via `CPUID`.
///
/// # Returns
///
/// - `bool` - `true` when SSE4.2 (`ECX` bit 20) is available at runtime.
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn has_x86_sse42() -> bool {
    // SAFETY: `CPUID` leaf 1 is universally available on `x86_64`.
    let ecx: u32 = __cpuid(1).ecx;
    (ecx & (1u32 << 20)) != 0
}

/// Updates a running Castagnoli CRC32C state using `x86_64` SSE4.2 hardware CRC32C instructions.
///
/// # Arguments
///
/// - `u32` - Running CRC state.
/// - `&[u8]` - Byte slice to absorb.
///
/// # Returns
///
/// - `u32` - Updated CRC state.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse4.2")]
pub(crate) unsafe fn crc32c_update_x86_hw(mut state: u32, data: &[u8]) -> u32 {
    let mut acc: u64 = u64::from(state);
    let (chunks, rem): (&[[u8; 8]], &[u8]) = data.as_chunks::<8>();
    for chunk in chunks {
        acc = _mm_crc32_u64(acc, u64::from_le_bytes(*chunk));
    }
    state = acc as u32;
    let mut idx: usize = 0;
    if rem.len() - idx >= 4 {
        let w: u32 = u32::from_le_bytes([rem[idx], rem[idx + 1], rem[idx + 2], rem[idx + 3]]);
        state = _mm_crc32_u32(state, w);
        idx += 4;
    }
    while idx < rem.len() {
        state = _mm_crc32_u8(state, rem[idx]);
        idx += 1;
    }
    state
}

/// Dispatches CRC32C updates between hardware acceleration and the portable slice-by-8 fallback.
///
/// # Arguments
///
/// - `u32` - Running CRC state.
/// - `&[u8]` - Byte slice to absorb.
/// - `bool` - Whether hardware CRC32C acceleration should be used.
///
/// # Returns
///
/// - `u32` - Updated CRC state.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn crc32c_update_dispatch(state: u32, data: &[u8], use_hw: bool) -> u32 {
    #[cfg(target_arch = "aarch64")]
    if use_hw {
        // SAFETY: Caller verified ARMv8 CRC extension availability.
        return unsafe { crc32c_update_aarch64_hw(state, data) };
    }
    #[cfg(target_arch = "x86_64")]
    if use_hw {
        // SAFETY: Caller verified SSE4.2 availability.
        return unsafe { crc32c_update_x86_hw(state, data) };
    }
    let _: bool = use_hw;
    crc32c_update_sw(state, data)
}

/// Updates a running Castagnoli CRC32C state with `data` using hardware CRC32C when available.
///
/// # Arguments
///
/// - `u32` - Running CRC state (starts at `!0u32`).
/// - `&[u8]` - Byte slice to absorb.
///
/// # Returns
///
/// - `u32` - Updated CRC state.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn crc32c_update(state: u32, data: &[u8]) -> u32 {
    #[cfg(target_arch = "aarch64")]
    {
        crc32c_update_dispatch(state, data, is_aarch64_feature_detected!("crc"))
    }
    #[cfg(target_arch = "x86_64")]
    {
        crc32c_update_dispatch(state, data, has_x86_sse42())
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        crc32c_update_sw(state, data)
    }
}

/// Finds the first occurrence of `needle` inside `bytes` using 16-byte NEON/SSE2 scanning.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
/// - `u8` - Target byte value.
///
/// # Returns
///
/// - `Option<usize>` - Byte index of the first occurrence, or `None`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_byte_simd(bytes: &[u8], needle: u8) -> Option<usize> {
    let len: usize = bytes.len();
    let mut pos: usize = 0;
    #[cfg(target_arch = "aarch64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let vneedle: uint8x16_t = vdupq_n_u8(needle);
            while pos + 16 <= len {
                let eq: uint8x16_t = vceqq_u8(vld1q_u8(ptr.add(pos)), vneedle);
                if vmaxvq_u8(eq) != 0 {
                    let nibbles: u64 = vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(eq), 4)),
                        0,
                    );
                    return Some(pos + (nibbles.trailing_zeros() as usize >> 2));
                }
                pos += 16;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let vneedle: __m128i = _mm_set1_epi8(needle as i8);
            while pos + 16 <= len {
                let eq: __m128i =
                    _mm_cmpeq_epi8(_mm_loadu_si128(ptr.add(pos).cast::<__m128i>()), vneedle);
                let mask: i32 = _mm_movemask_epi8(eq);
                if mask != 0 {
                    return Some(pos + (mask.trailing_zeros() as usize));
                }
                pos += 16;
            }
        }
    }
    while pos < len {
        if bytes[pos] == needle {
            return Some(pos);
        }
        pos += 1;
    }
    None
}

/// Parses one strict decimal IPv4 octet starting at `idx`, advancing `idx` past the digits.
///
/// # Arguments
///
/// - `&[u8]` - Input ASCII slice.
/// - `&mut usize` - Cursor position.
///
/// # Returns
///
/// - `Option<u8>` - Parsed octet (`0..=255`), or `None` if invalid.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
fn parse_ipv4_octet(bytes: &[u8], idx: &mut usize) -> Option<u8> {
    let len: usize = bytes.len();
    let i: usize = *idx;
    if i >= len {
        return None;
    }
    let d0: u8 = bytes[i].wrapping_sub(b'0');
    if d0 > 9 {
        return None;
    }
    let mut pos: usize = i + 1;
    if d0 == 0 {
        if pos < len && bytes[pos].wrapping_sub(b'0') <= 9 {
            return None;
        }
        *idx = pos;
        return Some(0);
    }
    let mut val: u16 = u16::from(d0);
    if pos < len {
        let d1: u8 = bytes[pos].wrapping_sub(b'0');
        if d1 <= 9 {
            val = val * 10 + u16::from(d1);
            pos += 1;
            if pos < len {
                let d2: u8 = bytes[pos].wrapping_sub(b'0');
                if d2 <= 9 {
                    val = val * 10 + u16::from(d2);
                    if val > 255 {
                        return None;
                    }
                    pos += 1;
                    if pos < len && bytes[pos].wrapping_sub(b'0') <= 9 {
                        return None;
                    }
                }
            }
        }
    }
    *idx = pos;
    Some(val as u8)
}

/// Parses a strict IPv4 address starting at `idx`, advancing `idx` to the delimiter following the 4th octet.
///
/// # Arguments
///
/// - `&[u8]` - Input ASCII slice.
/// - `&mut usize` - Cursor position.
///
/// # Returns
///
/// - `Option<Ipv4Addr>` - Parsed IPv4 address, or `None` if malformed.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn parse_ipv4_at(bytes: &[u8], idx: &mut usize) -> Option<Ipv4Addr> {
    let len: usize = bytes.len();
    let o0: u8 = parse_ipv4_octet(bytes, idx)?;
    if *idx >= len || bytes[*idx] != b'.' {
        return None;
    }
    *idx += 1;
    let o1: u8 = parse_ipv4_octet(bytes, idx)?;
    if *idx >= len || bytes[*idx] != b'.' {
        return None;
    }
    *idx += 1;
    let o2: u8 = parse_ipv4_octet(bytes, idx)?;
    if *idx >= len || bytes[*idx] != b'.' {
        return None;
    }
    *idx += 1;
    let o3: u8 = parse_ipv4_octet(bytes, idx)?;
    Some(Ipv4Addr::new(o0, o1, o2, o3))
}

/// Fast zero-allocation parser for strict decimal IPv4 addresses (`a.b.c.d`, rejecting leading zeros).
///
/// # Arguments
///
/// - `&[u8]` - Candidate IPv4 ASCII bytes.
///
/// # Returns
///
/// - `Option<Ipv4Addr>` - Parsed IPv4 address when syntactically valid.
#[cfg(test)]
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn parse_ipv4_strict_bytes(bytes: &[u8]) -> Option<Ipv4Addr> {
    let len: usize = bytes.len();
    if !(7..=15).contains(&len) {
        return None;
    }
    let mut idx: usize = 0;
    let ip: Ipv4Addr = parse_ipv4_at(bytes, &mut idx)?;
    if idx == len { Some(ip) } else { None }
}

/// Single-pass zero-allocation parser for decimal IPv4 addresses with an optional strict `:port` suffix.
///
/// Rejects leading zeros in octets and multi-digit ports to match `Ipv4Addr::from_str` and [`parse_strict_port`].
///
/// # Arguments
///
/// - `&[u8]` - Candidate IPv4 or `IPv4:port` ASCII bytes.
///
/// # Returns
///
/// - `Option<(Ipv4Addr, Option<u16>)>` - Parsed IPv4 address and optional port.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn parse_ipv4_opt_port_bytes(bytes: &[u8]) -> Option<(Ipv4Addr, Option<u16>)> {
    let len: usize = bytes.len();
    if !(7..=21).contains(&len) {
        return None;
    }
    let mut idx: usize = 0;
    let ip: Ipv4Addr = parse_ipv4_at(bytes, &mut idx)?;
    if idx == len {
        return Some((ip, None));
    }
    if bytes[idx] != b':' {
        return None;
    }
    let port: u16 = parse_strict_port(&bytes[idx + 1..]).ok()?;
    Some((ip, Some(port)))
}

/// Computes the Castagnoli CRC32C checksum over `data`.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
///
/// # Returns
///
/// - `u32` - Finalized Castagnoli CRC32C checksum.
#[inline]
pub(crate) fn compute_crc32c(data: &[u8]) -> u32 {
    !crc32c_update(!0u32, data)
}

/// Computes the Castagnoli CRC32C checksum over a PROXY v2 frame with its 4-byte CRC slot zeroed.
///
/// # Arguments
///
/// - `&[u8]` - Complete PROXY v2 header frame bytes.
/// - `usize` - Byte offset of the 4-byte `PP2_TYPE_CRC32C` value inside `frame`.
///
/// # Returns
///
/// - `u32` - Computed Castagnoli CRC32C checksum.
#[inline]
pub(crate) fn compute_v2_frame_crc32c(frame: &[u8], crc_value_offset: usize) -> u32 {
    let mut state: u32 = crc32c_update(!0u32, &frame[..crc_value_offset]);
    state = crc32c_update(state, &[0u8; 4]);
    !crc32c_update(state, &frame[crc_value_offset + 4..])
}

/// Parses a strict HAProxy v1 TCP port (`0..=65535`, rejecting leading zeros on multi-digit ports).
///
/// # Arguments
///
/// - `&[u8]` - ASCII decimal port bytes.
///
/// # Returns
///
/// - `Result<u16, ProxyProtocolError>` - Decoded port or [`ProxyProtocolError::InvalidPort`].
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn parse_strict_port(bytes: &[u8]) -> Result<u16, ProxyProtocolError> {
    let len: usize = bytes.len();
    if len == 0 || len > 5 {
        return Err(ProxyProtocolError::InvalidPort);
    }
    if len > 1 && bytes[0] == b'0' {
        return Err(ProxyProtocolError::InvalidPort);
    }
    let mut acc: u32 = 0;
    for &b in bytes {
        let d: u8 = b.wrapping_sub(b'0');
        if d > 9 {
            return Err(ProxyProtocolError::InvalidPort);
        }
        acc = acc * 10 + u32::from(d);
    }
    u16::try_from(acc).map_err(|_| ProxyProtocolError::InvalidPort)
}

/// Parses a strict HAProxy v1 TCP port starting at `*idx` up to a space delimiter, advancing `*idx`.
///
/// # Arguments
///
/// - `&[u8]` - Input ASCII slice.
/// - `&mut usize` - Cursor position advanced to the space following the port.
///
/// # Returns
///
/// - `Result<u16, ProxyProtocolError>` - Decoded port or error.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn parse_strict_port_at(
    bytes: &[u8],
    idx: &mut usize,
) -> Result<u16, ProxyProtocolError> {
    let len: usize = bytes.len();
    let start: usize = *idx;
    if start >= len {
        return Err(ProxyProtocolError::InvalidPort);
    }
    let d0: u8 = bytes[start].wrapping_sub(b'0');
    if d0 > 9 {
        return Err(ProxyProtocolError::InvalidPort);
    }
    let mut pos: usize = start + 1;
    let mut acc: u32 = u32::from(d0);
    if d0 == 0 {
        if pos < len && bytes[pos] != b' ' {
            return Err(ProxyProtocolError::InvalidPort);
        }
        *idx = pos;
        return Ok(0);
    }
    while pos < len {
        let b: u8 = bytes[pos];
        if b == b' ' {
            break;
        }
        let d: u8 = b.wrapping_sub(b'0');
        if d > 9 || pos - start >= 5 {
            return Err(ProxyProtocolError::InvalidPort);
        }
        acc = acc * 10 + u32::from(d);
        pos += 1;
    }
    *idx = pos;
    u16::try_from(acc).map_err(|_| ProxyProtocolError::InvalidPort)
}

/// Parses a NUL-terminated UTF-8 UNIX socket path from a 108-byte PROXY v2 slot.
///
/// # Arguments
///
/// - `&[u8]` - 108-byte raw UNIX address slot.
///
/// # Returns
///
/// - `Option<String>` - Non-empty UTF-8 socket path when present.
#[inline]
pub(crate) fn parse_unix_path_slot(slot: &[u8]) -> Option<String> {
    let end: usize = find_byte_simd(slot, 0).unwrap_or(slot.len());
    if end == 0 {
        return None;
    }
    from_utf8(&slot[..end]).ok().map(str::to_owned)
}

/// Decodes a PROXY v2 `PP2_TYPE_SSL` TLV payload including its nested sub-TLVs.
///
/// # Arguments
///
/// - `&[u8]` - Raw `PP2_TYPE_SSL` TLV value bytes.
///
/// # Returns
///
/// - `Result<ProxySslInfo, ProxyProtocolError>` - Decoded SSL metadata or [`ProxyProtocolError::InvalidTlv`].
pub(crate) fn parse_ssl_tlv(bytes: &[u8]) -> Result<ProxySslInfo, ProxyProtocolError> {
    if bytes.len() < 5 {
        return Err(ProxyProtocolError::InvalidTlv);
    }
    let client_flags: u8 = bytes[0];
    let verify: u32 = u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
    let mut version: Option<String> = None;
    let mut common_name: Option<String> = None;
    let mut cipher: Option<String> = None;
    let mut pos: usize = 5;
    while pos < bytes.len() {
        if bytes.len() - pos < 3 {
            return Err(ProxyProtocolError::InvalidTlv);
        }
        let sub_kind: u8 = bytes[pos];
        let sub_len: usize = usize::from(u16::from_be_bytes([bytes[pos + 1], bytes[pos + 2]]));
        pos += 3;
        if bytes.len() - pos < sub_len {
            return Err(ProxyProtocolError::InvalidTlv);
        }
        let sub_val: &[u8] = &bytes[pos..pos + sub_len];
        pos += sub_len;
        match sub_kind {
            PP2_SUBTYPE_SSL_VERSION => {
                version = from_utf8(sub_val).ok().map(str::to_owned);
            }
            PP2_SUBTYPE_SSL_CN => {
                common_name = from_utf8(sub_val).ok().map(str::to_owned);
            }
            PP2_SUBTYPE_SSL_CIPHER => {
                cipher = from_utf8(sub_val).ok().map(str::to_owned);
            }
            _ => {}
        }
    }
    Ok(ProxySslInfo {
        client_flags,
        verify,
        version,
        common_name,
        cipher,
    })
}

/// Decodes an ASCII hexadecimal string into a fixed stack byte buffer without heap allocation.
///
/// # Arguments
///
/// - `&str` - Trimmed hexadecimal string.
/// - `&mut [u8; MAX_HEX_PROXY_HEADER_BYTES]` - Destination stack buffer.
///
/// # Returns
///
/// - `Option<usize>` - Number of decoded bytes, or `None` if malformed or oversized.
#[inline]
pub(crate) fn decode_hex_stack(
    hex: &str,
    out: &mut [u8; MAX_HEX_PROXY_HEADER_BYTES],
) -> Option<usize> {
    let bytes: &[u8] = hex.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(2) {
        return None;
    }
    let decoded_len: usize = bytes.len() / 2;
    if decoded_len > MAX_HEX_PROXY_HEADER_BYTES {
        return None;
    }
    let mut idx: usize = 0;
    while idx < decoded_len {
        let hi: u8 = HEX_DECODE_LUT[usize::from(bytes[idx * 2])];
        let lo: u8 = HEX_DECODE_LUT[usize::from(bytes[idx * 2 + 1])];
        if (hi | lo) >= 16 {
            return None;
        }
        out[idx] = (hi << 4) | lo;
        idx += 1;
    }
    Some(decoded_len)
}

/// Borrows the last value of lowercased request header `lower_key` without allocating.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Request header map.
/// - `&str` - Lowercased header key.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed last value, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn get_header_back_ref<'a>(
    headers: &'a RequestHeaders,
    lower_key: &str,
) -> Option<&'a str> {
    if headers.is_empty() {
        return None;
    }
    if headers.len() == 1 {
        let (key, vals): (&String, &VecDeque<String>) = headers.iter().next()?;
        if key.as_str() == lower_key {
            return vals.back().map(String::as_str);
        }
        return None;
    }
    headers
        .get(lower_key)
        .and_then(|values: &VecDeque<String>| values.back())
        .map(String::as_str)
}

/// Extracts all relevant proxy and forwarding headers in a single pass over compact header maps.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Incoming HTTP request header map.
/// - `Option<&str>` - Optional lowercased custom PROXY header name.
/// - `bool` - Whether RFC 7239 `Forwarded` headers are trusted.
/// - `bool` - Whether `X-Forwarded-For` headers are trusted.
/// - `bool` - Whether `X-Real-IP` headers are trusted.
/// - `bool` - Whether `X-Forwarded-Proto` and `X-Forwarded-Host` should also be captured.
///
/// # Returns
///
/// - `ScannedProxyHeaders<'a>` - Borrowed matching header values.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn scan_proxy_headers<'a>(
    headers: &'a RequestHeaders,
    proxy_header_lower: Option<&str>,
    trust_forwarded: bool,
    trust_xff: bool,
    trust_x_real_ip: bool,
    capture_meta: bool,
) -> ScannedProxyHeaders<'a> {
    let mut out: ScannedProxyHeaders<'a> = ScannedProxyHeaders::default();
    if headers.is_empty() {
        return out;
    }
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, vals) in headers.iter() {
            let ks: &str = k.as_str();
            if let Some(pname) = proxy_header_lower
                && ks.len() == pname.len()
                && ks == pname
            {
                out.raw_proxy = vals.back().map(String::as_str);
                continue;
            }
            match ks.len() {
                9 => {
                    if trust_forwarded && ks == FORWARDED {
                        out.forwarded = Some(vals);
                    } else if trust_x_real_ip && ks == X_REAL_IP {
                        out.x_real_ip = vals.back().map(String::as_str);
                    }
                }
                15 if trust_xff && ks == X_FORWARDED_FOR => {
                    out.xff = Some(vals);
                }
                16 if capture_meta && ks == HEADER_X_FORWARDED_HOST => {
                    out.x_forwarded_host = vals.back().map(String::as_str);
                }
                17 if capture_meta && ks == HEADER_X_FORWARDED_PROTO => {
                    out.x_forwarded_proto = vals.back().map(String::as_str);
                }
                _ => {}
            }
        }
        return out;
    }
    if let Some(pname) = proxy_header_lower {
        out.raw_proxy = get_header_back_ref(headers, pname);
    }
    if trust_forwarded {
        out.forwarded = headers.get(FORWARDED);
    }
    if trust_xff {
        out.xff = headers.get(X_FORWARDED_FOR);
    }
    if trust_x_real_ip {
        out.x_real_ip = get_header_back_ref(headers, X_REAL_IP);
    }
    if capture_meta {
        out.x_forwarded_proto = get_header_back_ref(headers, HEADER_X_FORWARDED_PROTO);
        out.x_forwarded_host = get_header_back_ref(headers, HEADER_X_FORWARDED_HOST);
    }
    out
}

/// Parses an IP address with optional port from a forwarding token (`1.2.3.4`, `1.2.3.4:8080`, `[::1]:8080`).
///
/// # Arguments
///
/// - `&str` - Trimmed forwarding token (optionally double-quoted).
///
/// # Returns
///
/// - `Option<(IpAddr, Option<u16>)>` - Canonical IP address and optional port.
#[inline]
pub(crate) fn parse_forwarded_ip_port(raw: &str) -> Option<(IpAddr, Option<u16>)> {
    let unquoted: &str = raw.trim().trim_matches('"').trim();
    if unquoted.is_empty() {
        return None;
    }
    let bytes: &[u8] = unquoted.as_bytes();
    if bytes[0].is_ascii_digit()
        && let Some((v4, port)) = parse_ipv4_opt_port_bytes(bytes)
    {
        return Some((IpAddr::V4(v4), port));
    }
    if let Some(after_open) = unquoted.strip_prefix('[') {
        let (addr_str, rest): (&str, &str) = after_open.split_once(']')?;
        let ip: IpAddr = addr_str.parse::<IpAddr>().ok()?;
        let port: Option<u16> = if let Some(port_str) = rest.strip_prefix(':') {
            Some(parse_strict_port(port_str.as_bytes()).ok()?)
        } else if rest.is_empty() {
            None
        } else {
            return None;
        };
        return Some((ProxyCidrNet::canonicalize_ip(ip), port));
    }
    if let Ok(ip) = unquoted.parse::<IpAddr>() {
        return Some((ProxyCidrNet::canonicalize_ip(ip), None));
    }
    None
}

/// Extracts `(for_ip_port, proto, host)` from one RFC 7239 `Forwarded` element.
///
/// # Arguments
///
/// - `&'a str` - Single comma-delimited element of a `Forwarded` header.
///
/// # Returns
///
/// - `Option<ForwardedElement<'a>>` - Parsed element fields.
#[inline]
pub(crate) fn parse_forwarded_element<'a>(element: &'a str) -> Option<ForwardedElement<'a>> {
    let mut ip_port: Option<(IpAddr, Option<u16>)> = None;
    let mut proto: Option<&'a str> = None;
    let mut host: Option<&'a str> = None;
    for pair in element.split(';') {
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        let key: &str = k.trim();
        let val: &'a str = v.trim().trim_matches('"').trim();
        match key.len() {
            3 if key.eq_ignore_ascii_case(FORWARDED_PARAM_FOR) => {
                ip_port = parse_forwarded_ip_port(val);
            }
            4 if !val.is_empty() && key.eq_ignore_ascii_case(FORWARDED_PARAM_HOST) => {
                host = Some(val);
            }
            5 if !val.is_empty() && key.eq_ignore_ascii_case(FORWARDED_PARAM_PROTO) => {
                proto = Some(val);
            }
            _ => {}
        }
    }
    let (ip, port): (IpAddr, Option<u16>) = ip_port?;
    Some((ip, port, proto, host))
}

/// Prebuilds a canonical HTTP/1.1 wire response buffer for strict rejection replies.
///
/// # Arguments
///
/// - `HttpStatus` - HTTP status code.
/// - `&str` - `Content-Type` header value.
/// - `&[u8]` - Rejection body payload.
///
/// # Returns
///
/// - `Arc<[u8]>` - Pre-serialized HTTP/1.1 wire bytes.
pub(crate) fn build_reject_wire(status: HttpStatus, content_type: &str, body: &[u8]) -> Arc<[u8]> {
    let mut resp: Response = Response::default();
    resp.set_status_code(status.code())
        .set_header(CONTENT_TYPE, content_type)
        .set_body(body);
    Arc::from(resp.build())
}

/// Finds a mutable attribute slot by `key`, avoiding SipHash on small attribute maps.
///
/// # Arguments
///
/// - `&'a mut HashMap<String, ArcAnySendSync>` - Context attribute map.
/// - `&str` - Attribute map key.
///
/// # Returns
///
/// - `Option<&'a mut ArcAnySendSync>` - Existing mutable slot, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_attr_slot_mut<'a>(
    attrs: &'a mut HashMap<String, ArcAnySendSync>,
    key: &str,
) -> Option<&'a mut ArcAnySendSync> {
    if attrs.is_empty() {
        return None;
    }
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, slot) in attrs.iter_mut() {
            if k.as_str() == key {
                return Some(slot);
            }
        }
        return None;
    }
    attrs.get_mut(key)
}

/// Finds an immutable attribute reference by `key`, avoiding SipHash on small attribute maps.
///
/// # Arguments
///
/// - `&'a HashMap<String, ArcAnySendSync>` - Context attribute map.
/// - `&str` - Attribute map key.
///
/// # Returns
///
/// - `Option<&'a ArcAnySendSync>` - Existing attribute reference, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_attr_ref<'a>(
    attrs: &'a HashMap<String, ArcAnySendSync>,
    key: &str,
) -> Option<&'a ArcAnySendSync> {
    if attrs.is_empty() {
        return None;
    }
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, slot) in attrs.iter() {
            if k.as_str() == key {
                return Some(slot);
            }
        }
        return None;
    }
    attrs.get(key)
}

/// Stages a synchronous strict rejection marker in `ctx` reusing a keep-alive atomic slot.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `PendingRejectKind` - Rejection reason to flush.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn stage_reject(ctx: &mut Context, kind: PendingRejectKind) {
    let code: u8 = match kind {
        PendingRejectKind::Malformed => PENDING_REJECT_MALFORMED,
        PendingRejectKind::Untrusted => PENDING_REJECT_UNTRUSTED,
    };
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if let Some(slot) = find_attr_ref(attrs, ATTR_PROXY_REJECT_PENDING)
        && let Some(pending) = slot.downcast_ref::<PendingProxyRejectSlot>()
    {
        pending.kind.store(code, Ordering::Relaxed);
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(
        ATTR_PROXY_REJECT_PENDING.to_owned(),
        Arc::new(PendingProxyRejectSlot {
            kind: AtomicU8::new(code),
        }),
    );
}

/// Consumes any previously staged synchronous strict rejection marker from `ctx`, retaining the slot.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
///
/// # Returns
///
/// - `Option<PendingRejectKind>` - Staged rejection kind, if any.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn take_staged_reject(ctx: &mut Context) -> Option<PendingRejectKind> {
    let slot: &PendingProxyRejectSlot =
        find_attr_ref(ctx.get_attributes(), ATTR_PROXY_REJECT_PENDING)
            .and_then(|raw: &ArcAnySendSync| raw.downcast_ref::<PendingProxyRejectSlot>())?;
    match slot.kind.swap(PENDING_REJECT_NONE, Ordering::Relaxed) {
        PENDING_REJECT_MALFORMED => Some(PendingRejectKind::Malformed),
        PENDING_REJECT_UNTRUSTED => Some(PendingRejectKind::Untrusted),
        _ => None,
    }
}

/// Stores `info` in `ctx` under [`ATTR_PROXY_CLIENT_INFO`], reusing any unique existing `Arc` slot.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `ProxyClientInfo` - Resolved client attribution metadata.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn store_client_info(ctx: &mut Context, info: ProxyClientInfo) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if let Some(slot) = find_attr_slot_mut(attrs, ATTR_PROXY_CLIENT_INFO) {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<ProxyClientInfo>()
        {
            *existing = info;
            return;
        }
        *slot = Arc::new(info);
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(ATTR_PROXY_CLIENT_INFO.to_owned(), Arc::new(info));
}
