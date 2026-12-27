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

/// Updates a running Castagnoli CRC32C state with `data` using slice-by-8 pipelining.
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
pub(crate) fn crc32c_update(mut state: u32, data: &[u8]) -> u32 {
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

/// Fast zero-allocation parser for strict decimal IPv4 addresses (`a.b.c.d`, rejecting leading zeros).
///
/// # Arguments
///
/// - `&[u8]` - Candidate IPv4 ASCII bytes.
///
/// # Returns
///
/// - `Option<Ipv4Addr>` - Parsed IPv4 address when syntactically valid.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn parse_ipv4_strict_bytes(bytes: &[u8]) -> Option<Ipv4Addr> {
    let (ip, port): (Ipv4Addr, Option<u16>) = parse_ipv4_opt_port_bytes(bytes)?;
    if port.is_none() { Some(ip) } else { None }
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
    let mut octets: [u8; 4] = [0u8; 4];
    let mut part: usize = 0;
    while part < 4 {
        if idx >= len {
            return None;
        }
        let first: u8 = bytes[idx];
        if !first.is_ascii_digit() {
            return None;
        }
        let mut val: u32 = u32::from(first - b'0');
        idx += 1;
        if first == b'0' {
            if idx < len && bytes[idx].is_ascii_digit() {
                return None;
            }
        } else {
            let mut digits: usize = 1;
            while idx < len && bytes[idx].is_ascii_digit() {
                digits += 1;
                if digits > 3 {
                    return None;
                }
                val = val * 10 + u32::from(bytes[idx] - b'0');
                idx += 1;
            }
            if val > 255 {
                return None;
            }
        }
        octets[part] = val as u8;
        if part < 3 {
            if idx >= len || bytes[idx] != b'.' {
                return None;
            }
            idx += 1;
        }
        part += 1;
    }
    let ip: Ipv4Addr = Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3]);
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
#[inline]
pub(crate) fn parse_strict_port(bytes: &[u8]) -> Result<u16, ProxyProtocolError> {
    if bytes.is_empty() || bytes.len() > 5 || (bytes.len() > 1 && bytes[0] == b'0') {
        return Err(ProxyProtocolError::InvalidPort);
    }
    let mut acc: u32 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return Err(ProxyProtocolError::InvalidPort);
        }
        acc = acc * 10 + u32::from(b - b'0');
    }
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
        if hi == HEX_INVALID || lo == HEX_INVALID {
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
        if key.eq_ignore_ascii_case(FORWARDED_PARAM_FOR) {
            ip_port = parse_forwarded_ip_port(val);
        } else if key.eq_ignore_ascii_case(FORWARDED_PARAM_PROTO) && !val.is_empty() {
            proto = Some(val);
        } else if key.eq_ignore_ascii_case(FORWARDED_PARAM_HOST) && !val.is_empty() {
            host = Some(val);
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
    if attrs.len() <= 2 {
        return attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| k.as_str() == key)
            .map(|(_, slot): (&String, &mut ArcAnySendSync)| slot);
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
    if attrs.len() <= 2 {
        return attrs
            .iter()
            .find(|(k, _): &(&String, &ArcAnySendSync)| k.as_str() == key)
            .map(|(_, slot): (&String, &ArcAnySendSync)| slot);
    }
    attrs.get(key)
}

/// Stages a synchronous strict rejection marker in `ctx` for asynchronous wire flushing.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `PendingRejectKind` - Rejection reason to flush.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn stage_reject(ctx: &mut Context, kind: PendingRejectKind) {
    let marker: ArcAnySendSync = match kind {
        PendingRejectKind::Malformed => Arc::clone(
            REJECT_MALFORMED_MARKER.get_or_init(|| Arc::new(PendingRejectKind::Malformed)),
        ),
        PendingRejectKind::Untrusted => Arc::clone(
            REJECT_UNTRUSTED_MARKER.get_or_init(|| Arc::new(PendingRejectKind::Untrusted)),
        ),
    };
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if let Some(slot) = find_attr_slot_mut(attrs, ATTR_PROXY_REJECT_PENDING) {
        *slot = marker;
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(ATTR_PROXY_REJECT_PENDING.to_owned(), marker);
}

/// Consumes any previously staged synchronous strict rejection marker from `ctx`.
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
    if ctx.get_attributes().is_empty() {
        return None;
    }
    ctx.get_mut_attributes()
        .remove(ATTR_PROXY_REJECT_PENDING)
        .and_then(|raw: ArcAnySendSync| raw.downcast_ref::<PendingRejectKind>().copied())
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
