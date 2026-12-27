use super::*;

/// Returns the calling thread's cache-line-isolated telemetry stripe index (`0..32`).
///
/// # Returns
///
/// - `usize` - Thread-local telemetry stripe index.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn current_telemetry_stripe_index() -> usize {
    THREAD_TELEMETRY_STRIPE.with(|idx: &usize| *idx)
}

/// Returns elapsed monotonic nanoseconds since the process-wide epoch anchor (`>= 1`).
///
/// # Returns
///
/// - `u64` - Monotonic timestamp in nanoseconds.
#[inline]
pub(crate) fn monotonic_now_ns() -> u64 {
    let epoch: &Instant = MONOTONIC_EPOCH.get_or_init(Instant::now);
    let elapsed: u128 = epoch.elapsed().as_nanos();
    let clamped: u64 = u64::try_from(elapsed).unwrap_or(u64::MAX);
    clamped.max(1)
}

/// Sets the bit for `byte` inside a 256-bit prefix prefilter bitset.
///
/// # Arguments
///
/// - `&mut ByteBitset256` - Target 256-bit bitset.
/// - `u8` - Byte value to insert.
#[inline(always)]
pub(crate) fn bitset_set(mask: &mut ByteBitset256, byte: u8) {
    mask[usize::from(byte >> 6)] |= 1u64 << u32::from(byte & 63);
}

/// Tests whether `byte` is present in a 256-bit prefix prefilter bitset.
///
/// # Arguments
///
/// - `&ByteBitset256` - Prefilter bitset.
/// - `u8` - Candidate byte.
///
/// # Returns
///
/// - `bool` - `true` when the bit for `byte` is set.
#[inline(always)]
pub(crate) fn bitset_contains(mask: &ByteBitset256, byte: u8) -> bool {
    ((mask[usize::from(byte >> 6)] >> u32::from(byte & 63)) & 1) != 0
}

/// Trims leading and trailing HTTP optional whitespace (`' '` and `'\t'`) from `bytes`.
///
/// # Arguments
///
/// - `&[u8]` - Raw ASCII byte slice.
///
/// # Returns
///
/// - `&[u8]` - Trimmed byte slice.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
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

/// Validates that `bytes` contains only printable ASCII (`0x20..=0x7E`) using 16-byte SIMD or SWAR.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
///
/// # Returns
///
/// - `bool` - `true` when every byte is in `0x20..=0x7E`.
#[inline]
pub(crate) fn is_printable_ascii_simd(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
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
    for &b in bytes {
        if !(BYTE_SPACE..BYTE_DEL).contains(&b) {
            return false;
        }
    }
    true
}

/// Compares `input` against lowercase ASCII `target` ignoring ASCII case using 16-byte SIMD or SWAR.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
/// - `&[u8]` - Pre-lowercased ASCII target bytes.
///
/// # Returns
///
/// - `bool` - `true` when lengths match and bytes are ASCII case-insensitively equal.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn eq_ignore_ascii_case_lower(input: &[u8], target: &[u8]) -> bool {
    let len: usize = input.len();
    if len != target.len() {
        return false;
    }
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let a_ptr: *const u8 = input.as_ptr();
        let b_ptr: *const u8 = target.as_ptr();
        unsafe {
            let v_zero: uint8x16_t = vdupq_n_u8(0);
            let v_20: uint8x16_t = vdupq_n_u8(0x20);
            let mut i: usize = 0;
            while i + 16 < len {
                let va: uint8x16_t = vld1q_u8(a_ptr.add(i));
                let vb: uint8x16_t = vld1q_u8(b_ptr.add(i));
                let diff_raw: uint8x16_t = vceqq_u8(va, vb);
                if vmaxvq_u8(vceqq_u8(diff_raw, v_zero)) != 0 {
                    let va_low: uint8x16_t = vorrq_u8(va, v_20);
                    let eq_ci: uint8x16_t = vceqq_u8(va_low, vb);
                    if vmaxvq_u8(vceqq_u8(eq_ci, v_zero)) != 0 {
                        return false;
                    }
                    let mut j: usize = i;
                    while j < i + 16 {
                        if input[j].to_ascii_lowercase() != target[j] {
                            return false;
                        }
                        j += 1;
                    }
                }
                i += 16;
            }
            let tail_start: usize = len - 16;
            let mut j: usize = tail_start;
            while j < len {
                if input[j].to_ascii_lowercase() != target[j] {
                    return false;
                }
                j += 1;
            }
            return true;
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let a_ptr: *const u8 = input.as_ptr();
        let b_ptr: *const u8 = target.as_ptr();
        unsafe {
            let mut i: usize = 0;
            while i + 16 < len {
                let va: __m128i = _mm_loadu_si128(a_ptr.add(i).cast::<__m128i>());
                let vb: __m128i = _mm_loadu_si128(b_ptr.add(i).cast::<__m128i>());
                if _mm_movemask_epi8(_mm_cmpeq_epi8(va, vb)) != 0xFFFF {
                    let mut j: usize = i;
                    while j < i + 16 {
                        if input[j].to_ascii_lowercase() != target[j] {
                            return false;
                        }
                        j += 1;
                    }
                }
                i += 16;
            }
            let tail_start: usize = len - 16;
            let mut j: usize = tail_start;
            while j < len {
                if input[j].to_ascii_lowercase() != target[j] {
                    return false;
                }
                j += 1;
            }
            return true;
        }
    }
    let mut idx: usize = 0;
    while idx + 8 <= len {
        let a: u64 = u64::from_ne_bytes([
            input[idx],
            input[idx + 1],
            input[idx + 2],
            input[idx + 3],
            input[idx + 4],
            input[idx + 5],
            input[idx + 6],
            input[idx + 7],
        ]);
        let b: u64 = u64::from_ne_bytes([
            target[idx],
            target[idx + 1],
            target[idx + 2],
            target[idx + 3],
            target[idx + 4],
            target[idx + 5],
            target[idx + 6],
            target[idx + 7],
        ]);
        if a != b {
            let mut j: usize = idx;
            while j < idx + 8 {
                if input[j].to_ascii_lowercase() != target[j] {
                    return false;
                }
                j += 1;
            }
        }
        idx += 8;
    }
    while idx < len {
        if input[idx].to_ascii_lowercase() != target[idx] {
            return false;
        }
        idx += 1;
    }
    true
}

/// Checks whether a comma-separated HTTP header value contains ASCII token `lower_needle`.
///
/// # Arguments
///
/// - `&[u8]` - Raw comma-delimited header value bytes.
/// - `&[u8]` - Pre-lowercased target token bytes.
///
/// # Returns
///
/// - `bool` - `true` when any trimmed comma-delimited token matches `lower_needle`.
#[inline]
pub(crate) fn csv_contains_token_ci(raw: &[u8], lower_needle: &[u8]) -> bool {
    for part in raw.split(|b: &u8| *b == BYTE_COMMA) {
        let tok: &[u8] = trim_ows(part);
        if eq_ignore_ascii_case_lower(tok, lower_needle) {
            return true;
        }
    }
    false
}

/// Validates an RFC 6455 `Sec-WebSocket-Key` header value (`24`-char Base64 encoding of 16 bytes).
///
/// # Arguments
///
/// - `&str` - Raw `Sec-WebSocket-Key` header value.
///
/// # Returns
///
/// - `bool` - `true` when syntactically valid (`[A-Za-z0-9+/]{22}==`).
#[inline]
pub(crate) fn is_valid_ws_key(raw: &str) -> bool {
    let bytes: &[u8] = trim_ows(raw.as_bytes());
    if bytes.len() != WS_KEY_B64_LEN {
        return false;
    }
    if bytes[22] != BYTE_EQUALS || bytes[23] != BYTE_EQUALS {
        return false;
    }
    let mut i: usize = 0;
    while i < 22 {
        if B64_CHAR_LUT[usize::from(bytes[i])] == 0 {
            return false;
        }
        i += 1;
    }
    true
}

/// Validates `Sec-WebSocket-Extensions` against compression-bomb length, count, and window-bits rules.
///
/// # Arguments
///
/// - `&str` - Raw `Sec-WebSocket-Extensions` header value.
/// - `bool` - Whether `permessage-deflate` compression is blocked outright.
/// - `usize` - Maximum header byte length (`0` = unlimited).
/// - `usize` - Maximum comma-separated extension entries (`0` = unlimited).
/// - `u8` - Minimum permitted `server_max_window_bits` / `client_max_window_bits` (`8..=15`).
///
/// # Returns
///
/// - `bool` - `true` when safe; `false` when flagged as a compression bomb or disallowed extension.
#[inline]
pub(crate) fn is_safe_ws_extensions(
    raw: &str,
    block_compression: bool,
    max_len: usize,
    max_count: usize,
    min_window_bits: u8,
) -> bool {
    let bytes: &[u8] = trim_ows(raw.as_bytes());
    if max_len > 0 && bytes.len() > max_len {
        return false;
    }
    if !is_printable_ascii_simd(bytes) {
        return false;
    }
    let mut ext_count: usize = 0;
    let mut deflate_count: usize = 0;
    for ext in bytes.split(|b: &u8| *b == BYTE_COMMA) {
        let trimmed: &[u8] = trim_ows(ext);
        if trimmed.is_empty() {
            continue;
        }
        ext_count += 1;
        if max_count > 0 && ext_count > max_count {
            return false;
        }
        let (name_raw, params_opt): (&[u8], Option<&[u8]>) =
            match trimmed.iter().position(|b: &u8| *b == BYTE_SEMI) {
                Some(semi) => (&trimmed[..semi], Some(&trimmed[semi + 1..])),
                None => (trimmed, None),
            };
        let name: &[u8] = trim_ows(name_raw);
        if eq_ignore_ascii_case_lower(name, TOKEN_PERMESSAGE_DEFLATE) {
            if block_compression {
                return false;
            }
            deflate_count += 1;
            if deflate_count > 1 {
                return false;
            }
            if let Some(params_slice) = params_opt {
                for param in params_slice.split(|b: &u8| *b == BYTE_SEMI) {
                    let p: &[u8] = trim_ows(param);
                    if let Some(eq_pos) = p.iter().position(|b: &u8| *b == BYTE_EQUALS) {
                        let pname: &[u8] = trim_ows(&p[..eq_pos]);
                        if eq_ignore_ascii_case_lower(pname, PARAM_SERVER_MAX_WINDOW)
                            || eq_ignore_ascii_case_lower(pname, PARAM_CLIENT_MAX_WINDOW)
                        {
                            let pval: &[u8] = trim_ows(&p[eq_pos + 1..]);
                            let unquoted: &[u8] = if pval.len() >= 2
                                && pval[0] == BYTE_QUOTE
                                && pval[pval.len() - 1] == BYTE_QUOTE
                            {
                                &pval[1..pval.len() - 1]
                            } else {
                                pval
                            };
                            let Some(bits) = parse_ascii_u64(unquoted) else {
                                return false;
                            };
                            if !(u64::from(min_window_bits)..=15).contains(&bits) {
                                return false;
                            }
                        }
                    }
                }
            }
        }
    }
    true
}

/// Validates and classifies WebSocket upgrade headers scanned from an incoming request.
///
/// # Arguments
///
/// - `&ScannedWsHeaders<'_>` - Single-pass borrowed WebSocket headers.
/// - `&WsRateLimitEngineInner` - Compiled engine policy.
///
/// # Returns
///
/// - `UpgradeScanKind` - Classification (`NotWebSocket`, `Malformed`, `CompressionBomb`, or `Valid`).
#[inline]
pub(crate) fn classify_ws_upgrade(
    scanned: &ScannedWsHeaders<'_>,
    inner: &WsRateLimitEngineInner,
) -> UpgradeScanKind {
    let Some(upgrade_val) = scanned.upgrade else {
        return UpgradeScanKind::NotWebSocket;
    };
    if !csv_contains_token_ci(upgrade_val.as_bytes(), TOKEN_WEBSOCKET) {
        return UpgradeScanKind::NotWebSocket;
    }
    let has_conn_upgrade: bool = scanned
        .connection
        .is_some_and(|c: &str| csv_contains_token_ci(c.as_bytes(), TOKEN_UPGRADE));
    if !has_conn_upgrade {
        return UpgradeScanKind::Malformed;
    }
    if inner.strict_upgrade_validation {
        let valid_key: bool = scanned.ws_key.is_some_and(is_valid_ws_key);
        let valid_ver: bool = scanned
            .ws_version
            .is_some_and(|v: &str| trim_ows(v.as_bytes()) == WS_VERSION_13);
        if !valid_key || !valid_ver {
            return UpgradeScanKind::Malformed;
        }
    }
    if let Some(ext) = scanned.ws_extensions
        && !is_safe_ws_extensions(
            ext,
            inner.block_compression_extensions,
            inner.max_extensions_len,
            inner.max_extension_count,
            inner.min_deflate_window_bits,
        )
    {
        return UpgradeScanKind::CompressionBomb;
    }
    UpgradeScanKind::Valid
}

/// Scans all WebSocket upgrade, origin, tenant, and trusted-proxy headers in a single pass on small maps.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Incoming request headers map.
/// - `&str` - Lowercased tenant header name (empty when not needed).
/// - `bool` - Whether trusted-proxy headers (`XFF`/`Forwarded`/`X-Real-IP`) should be captured.
///
/// # Returns
///
/// - `ScannedWsHeaders<'a>` - Borrowed header references.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn scan_ws_headers<'a>(
    headers: &'a RequestHeaders,
    tenant_header_lower: &str,
    read_proxy: bool,
) -> ScannedWsHeaders<'a> {
    let mut out: ScannedWsHeaders<'a> = ScannedWsHeaders::default();
    if headers.is_empty() {
        return out;
    }
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        let tenant_len: usize = tenant_header_lower.len();
        for (k, vals) in headers.iter() {
            let ks: &str = k.as_str();
            let klen: usize = ks.len();
            let val: Option<&'a str> = vals.front().map(String::as_str);
            if klen == 7 && eq_ignore_ascii_case_lower(ks.as_bytes(), UPGRADE.as_bytes()) {
                out.upgrade = val;
            } else if klen == 10 && eq_ignore_ascii_case_lower(ks.as_bytes(), CONNECTION.as_bytes())
            {
                out.connection = val;
            } else if klen == 6 && eq_ignore_ascii_case_lower(ks.as_bytes(), ORIGIN.as_bytes()) {
                out.origin = val;
            } else if klen == 17
                && eq_ignore_ascii_case_lower(ks.as_bytes(), SEC_WEBSOCKET_KEY.as_bytes())
            {
                out.ws_key = val;
            } else if klen == 21
                && eq_ignore_ascii_case_lower(ks.as_bytes(), SEC_WEBSOCKET_VERSION.as_bytes())
            {
                out.ws_version = val;
            } else if klen == 22
                && eq_ignore_ascii_case_lower(ks.as_bytes(), SEC_WEBSOCKET_PROTOCOL.as_bytes())
            {
                out.ws_protocol = val;
            } else if klen == 24
                && eq_ignore_ascii_case_lower(ks.as_bytes(), SEC_WEBSOCKET_EXTENSIONS.as_bytes())
            {
                out.ws_extensions = val;
            } else if read_proxy
                && klen == 15
                && eq_ignore_ascii_case_lower(ks.as_bytes(), HDR_XFF_LOWER.as_bytes())
            {
                out.xff = val;
            } else if read_proxy
                && klen == 9
                && eq_ignore_ascii_case_lower(ks.as_bytes(), HDR_FORWARDED_LOWER.as_bytes())
            {
                out.forwarded = val;
            } else if read_proxy
                && klen == 9
                && eq_ignore_ascii_case_lower(ks.as_bytes(), HDR_X_REAL_IP_LOWER.as_bytes())
            {
                out.x_real_ip = val;
            }
            if tenant_len > 0
                && klen == tenant_len
                && eq_ignore_ascii_case_lower(ks.as_bytes(), tenant_header_lower.as_bytes())
            {
                out.tenant = val;
            }
        }
        return out;
    }
    out.upgrade = find_request_header_large(headers, UPGRADE);
    if out.upgrade.is_none() {
        return out;
    }
    out.connection = find_request_header_large(headers, CONNECTION);
    out.ws_key = find_request_header_large(headers, SEC_WEBSOCKET_KEY);
    out.ws_version = find_request_header_large(headers, SEC_WEBSOCKET_VERSION);
    out.ws_protocol = find_request_header_large(headers, SEC_WEBSOCKET_PROTOCOL);
    out.ws_extensions = find_request_header_large(headers, SEC_WEBSOCKET_EXTENSIONS);
    out.origin = find_request_header_large(headers, ORIGIN);
    if !tenant_header_lower.is_empty() {
        out.tenant = find_request_header_large(headers, tenant_header_lower);
    }
    if read_proxy {
        out.xff = find_request_header_large(headers, HDR_XFF_LOWER);
        out.forwarded = find_request_header_large(headers, HDR_FORWARDED_LOWER);
        out.x_real_ip = find_request_header_large(headers, HDR_X_REAL_IP_LOWER);
    }
    out
}

/// Looks up lowercase header `needle` in a large `RequestHeaders` map, falling back to ASCII case-insensitive scan.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Request headers map.
/// - `&str` - Lowercase ASCII header name.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed first header value, if present.
#[inline]
pub(crate) fn find_request_header_large<'a>(
    headers: &'a RequestHeaders,
    needle: &str,
) -> Option<&'a str> {
    if let Some(vals) = headers.get(needle) {
        return vals.front().map(String::as_str);
    }
    let nb: &[u8] = needle.as_bytes();
    for (k, vals) in headers.iter() {
        if eq_ignore_ascii_case_lower(k.as_bytes(), nb) {
            return vals.front().map(String::as_str);
        }
    }
    None
}

/// Parses an unsigned base-10 integer from ASCII bytes without allocating.
///
/// # Arguments
///
/// - `&[u8]` - ASCII digit bytes.
///
/// # Returns
///
/// - `Option<u64>` - Parsed `u64`, or `None` when empty, non-digit, or overflow.
#[inline]
pub(crate) fn parse_ascii_u64(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() {
        return None;
    }
    let mut acc: u64 = 0;
    for &b in bytes {
        let d: u8 = b.wrapping_sub(BYTE_ZERO);
        if d > 9 {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add(u64::from(d))?;
    }
    Some(acc)
}

/// Formats `value` as ASCII decimal digits into an uninitialized stack buffer without allocating.
///
/// # Arguments
///
/// - `u64` - Unsigned integer to format.
/// - `&'a mut DecimalStackBuf` - Uninitialized stack scratch buffer.
///
/// # Returns
///
/// - `&'a str` - Borrowed decimal ASCII string slice.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn format_u64_stack<'a>(mut value: u64, buf: &'a mut DecimalStackBuf) -> &'a str {
    let mut pos: usize = DECIMAL_STACK_CAP;
    while value >= 100 {
        let pair: usize = ((value % 100) as usize) * 2;
        value /= 100;
        pos -= 2;
        buf[pos].write(DEC_DIGITS_LUT[pair]);
        buf[pos + 1].write(DEC_DIGITS_LUT[pair + 1]);
    }
    if value < 10 {
        pos -= 1;
        buf[pos].write(BYTE_ZERO + (value as u8));
    } else {
        let pair: usize = (value as usize) * 2;
        pos -= 2;
        buf[pos].write(DEC_DIGITS_LUT[pair]);
        buf[pos + 1].write(DEC_DIGITS_LUT[pair + 1]);
    }
    unsafe {
        let slice: &'a [u8] =
            from_raw_parts(buf.as_ptr().add(pos).cast::<u8>(), DECIMAL_STACK_CAP - pos);
        from_utf8_unchecked(slice)
    }
}

/// Formats an [`IpAddr`] into a stack buffer with zero heap allocation.
///
/// # Arguments
///
/// - `IpAddr` - IPv4 or IPv6 address.
/// - `&mut KeyStackBuf` - Uninitialized stack scratch buffer.
///
/// # Returns
///
/// - `&str` - Borrowed IP address string slice.
#[inline]
pub(crate) fn format_ip_stack(ip: IpAddr, buf: &mut KeyStackBuf) -> &str {
    match ip {
        IpAddr::V4(v4) => {
            let octets: [u8; 4] = v4.octets();
            let mut pos: usize = 0;
            let mut idx: usize = 0;
            while idx < 4 {
                if idx > 0 {
                    buf[pos].write(BYTE_DOT);
                    pos += 1;
                }
                let val: u8 = octets[idx];
                if val >= 100 {
                    buf[pos].write(BYTE_ZERO + (val / 100));
                    let rem: usize = usize::from(val % 100) * 2;
                    buf[pos + 1].write(DEC_DIGITS_LUT[rem]);
                    buf[pos + 2].write(DEC_DIGITS_LUT[rem + 1]);
                    pos += 3;
                } else if val >= 10 {
                    let pair: usize = usize::from(val) * 2;
                    buf[pos].write(DEC_DIGITS_LUT[pair]);
                    buf[pos + 1].write(DEC_DIGITS_LUT[pair + 1]);
                    pos += 2;
                } else {
                    buf[pos].write(BYTE_ZERO + val);
                    pos += 1;
                }
                idx += 1;
            }
            unsafe { from_utf8_unchecked(from_raw_parts(buf.as_ptr().cast::<u8>(), pos)) }
        }
        IpAddr::V6(v6) => {
            let mut cursor: KeyStackCursor<'_> = KeyStackCursor { dst: buf, len: 0 };
            let _: fmt::Result = write!(cursor, "{v6}");
            let written: usize = cursor.len;
            unsafe { from_utf8_unchecked(from_raw_parts(buf.as_ptr().cast::<u8>(), written)) }
        }
    }
}

/// Parses an IPv4 or IPv6 CIDR string into a compiled trusted-proxy CIDR entry.
///
/// # Arguments
///
/// - `&str` - Raw CIDR string (for example `"10.0.0.0/8"`, `"127.0.0.1"`, or `"fc00::/7"`).
///
/// # Returns
///
/// - `Result<(Option<CompiledIpv4Cidr>, Option<CompiledIpv6Cidr>), WsRateLimitError>` - Compiled CIDR or error.
pub(crate) fn parse_trusted_cidr(
    raw: &str,
) -> Result<(Option<CompiledIpv4Cidr>, Option<CompiledIpv6Cidr>), WsRateLimitError> {
    let trimmed: &str = raw.trim();
    let (addr_part, prefix_opt): (&str, Option<&str>) = match trimmed.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (trimmed, None),
    };
    let ip: IpAddr = IpAddr::from_str(addr_part)
        .map_err(|_: AddrParseError| WsRateLimitError::InvalidTrustedProxyCidr(raw.to_owned()))?;
    match ip {
        IpAddr::V4(v4) => {
            let bits: u32 = match prefix_opt {
                Some(p) => {
                    let parsed: u32 = p.parse::<u32>().map_err(|_: ParseIntError| {
                        WsRateLimitError::InvalidTrustedProxyCidr(raw.to_owned())
                    })?;
                    if parsed > 32 {
                        return Err(WsRateLimitError::InvalidTrustedProxyCidr(raw.to_owned()));
                    }
                    parsed
                }
                None => 32,
            };
            let mask: u32 = if bits == 0 {
                0
            } else {
                u32::MAX << (32 - bits)
            };
            Ok((
                Some(CompiledIpv4Cidr {
                    network: u32::from(v4) & mask,
                    mask,
                }),
                None,
            ))
        }
        IpAddr::V6(v6) => {
            let bits: u32 = match prefix_opt {
                Some(p) => {
                    let parsed: u32 = p.parse::<u32>().map_err(|_: ParseIntError| {
                        WsRateLimitError::InvalidTrustedProxyCidr(raw.to_owned())
                    })?;
                    if parsed > 128 {
                        return Err(WsRateLimitError::InvalidTrustedProxyCidr(raw.to_owned()));
                    }
                    parsed
                }
                None => 128,
            };
            let mask: u128 = if bits == 0 {
                0
            } else {
                u128::MAX << (128 - bits)
            };
            Ok((
                None,
                Some(CompiledIpv6Cidr {
                    network: u128::from(v6) & mask,
                    mask,
                }),
            ))
        }
    }
}

/// Checks whether `ip` falls inside any compiled trusted-proxy IPv4 or IPv6 CIDR.
///
/// # Arguments
///
/// - `IpAddr` - Candidate hop IP address.
/// - `&[CompiledIpv4Cidr]` - Trusted IPv4 CIDRs.
/// - `&[CompiledIpv6Cidr]` - Trusted IPv6 CIDRs.
///
/// # Returns
///
/// - `bool` - `true` when `ip` is a trusted proxy.
#[inline]
pub(crate) fn is_trusted_proxy_ip(
    ip: IpAddr,
    v4_cidrs: &[CompiledIpv4Cidr],
    v6_cidrs: &[CompiledIpv6Cidr],
) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let raw: u32 = u32::from(v4);
            v4_cidrs
                .iter()
                .any(|c: &CompiledIpv4Cidr| (raw & c.mask) == c.network)
        }
        IpAddr::V6(v6) => {
            let raw: u128 = u128::from(v6);
            v6_cidrs
                .iter()
                .any(|c: &CompiledIpv6Cidr| (raw & c.mask) == c.network)
        }
    }
}

/// Parses an IP address token from `X-Forwarded-For`, `Forwarded`, or `X-Real-IP` (stripping quotes, brackets, and port).
///
/// # Arguments
///
/// - `&str` - Raw proxy hop token.
///
/// # Returns
///
/// - `Option<IpAddr>` - Parsed IP address, or `None` when invalid.
#[inline]
pub(crate) fn parse_proxy_ip_token(raw: &str) -> Option<IpAddr> {
    let mut s: &str = raw.trim();
    if s.len() >= 2 && s.as_bytes()[0] == BYTE_QUOTE && s.as_bytes()[s.len() - 1] == BYTE_QUOTE {
        s = &s[1..s.len() - 1];
    }
    if s.starts_with('[') {
        let close: usize = s.find(']')?;
        return Ipv6Addr::from_str(&s[1..close]).ok().map(IpAddr::V6);
    }
    if let Ok(ip) = IpAddr::from_str(s) {
        return Some(ip);
    }
    if let Some((host, _port)) = s.rsplit_once(':')
        && let Ok(v4) = Ipv4Addr::from_str(host)
    {
        return Some(IpAddr::V4(v4));
    }
    None
}

/// Peels a comma-separated `X-Forwarded-For` header right-to-left using DIR-16 trusted-proxy logic.
///
/// # Arguments
///
/// - `&str` - Raw `X-Forwarded-For` header value.
/// - `&[CompiledIpv4Cidr]` - Trusted IPv4 CIDRs.
/// - `&[CompiledIpv6Cidr]` - Trusted IPv6 CIDRs.
///
/// # Returns
///
/// - `Option<IpAddr>` - Rightmost untrusted client IP (or leftmost valid IP if all hops are trusted).
#[inline]
pub(crate) fn peel_xff_right_to_left(
    raw: &str,
    v4_cidrs: &[CompiledIpv4Cidr],
    v6_cidrs: &[CompiledIpv6Cidr],
) -> Option<IpAddr> {
    let mut last_valid: Option<IpAddr> = None;
    for part in raw.rsplit(',') {
        let Some(ip) = parse_proxy_ip_token(part) else {
            continue;
        };
        last_valid = Some(ip);
        if !is_trusted_proxy_ip(ip, v4_cidrs, v6_cidrs) {
            return Some(ip);
        }
    }
    last_valid
}

/// Peels an RFC 7239 `Forwarded` header right-to-left using DIR-16 trusted-proxy logic.
///
/// # Arguments
///
/// - `&str` - Raw `Forwarded` header value.
/// - `&[CompiledIpv4Cidr]` - Trusted IPv4 CIDRs.
/// - `&[CompiledIpv6Cidr]` - Trusted IPv6 CIDRs.
///
/// # Returns
///
/// - `Option<IpAddr>` - Rightmost untrusted `for=` IP, or leftmost valid IP if all hops are trusted.
#[inline]
pub(crate) fn peel_forwarded_right_to_left(
    raw: &str,
    v4_cidrs: &[CompiledIpv4Cidr],
    v6_cidrs: &[CompiledIpv6Cidr],
) -> Option<IpAddr> {
    let mut last_valid: Option<IpAddr> = None;
    for elem in raw.rsplit(',') {
        for param in elem.split(';') {
            let trimmed: &str = param.trim();
            let tb: &[u8] = trimmed.as_bytes();
            if tb.len() > FORWARDED_FOR_PREFIX.len()
                && eq_ignore_ascii_case_lower(
                    &tb[..FORWARDED_FOR_PREFIX.len()],
                    FORWARDED_FOR_PREFIX,
                )
                && let Some(ip) = parse_proxy_ip_token(&trimmed[FORWARDED_FOR_PREFIX.len()..])
            {
                last_valid = Some(ip);
                if !is_trusted_proxy_ip(ip, v4_cidrs, v6_cidrs) {
                    return Some(ip);
                }
            }
        }
    }
    last_valid
}

/// Resolves the effective client IP using DIR-16 trusted-proxy peeling when peer address is trusted.
///
/// # Arguments
///
/// - `Option<SocketAddr>` - Direct TCP/QUIC peer socket address.
/// - `&ScannedWsHeaders<'_>` - Scanned request headers.
/// - `&WsRateLimitEngineInner` - Compiled trusted-proxy CIDRs.
///
/// # Returns
///
/// - `Option<IpAddr>` - Effective client IP address.
#[inline]
pub(crate) fn resolve_client_ip(
    peer_addr: Option<SocketAddr>,
    scanned: &ScannedWsHeaders<'_>,
    inner: &WsRateLimitEngineInner,
) -> Option<IpAddr> {
    let peer_ip: IpAddr = peer_addr?.ip();
    if !inner.has_trusted_proxies
        || !is_trusted_proxy_ip(peer_ip, &inner.trusted_v4, &inner.trusted_v6)
    {
        return Some(peer_ip);
    }
    if let Some(xff) = scanned.xff
        && let Some(ip) = peel_xff_right_to_left(xff, &inner.trusted_v4, &inner.trusted_v6)
    {
        return Some(ip);
    }
    if let Some(fwd) = scanned.forwarded
        && let Some(ip) = peel_forwarded_right_to_left(fwd, &inner.trusted_v4, &inner.trusted_v6)
    {
        return Some(ip);
    }
    if let Some(real_ip) = scanned.x_real_ip
        && let Some(ip) = parse_proxy_ip_token(real_ip)
    {
        return Some(ip);
    }
    Some(peer_ip)
}

/// Extracts the first non-empty subprotocol token from `Sec-WebSocket-Protocol`.
///
/// # Arguments
///
/// - `Option<&str>` - Raw `Sec-WebSocket-Protocol` header value.
///
/// # Returns
///
/// - `&str` - Trimmed first subprotocol token, or `"unknown"` when absent.
#[inline]
pub(crate) fn first_subprotocol_token(raw: Option<&str>) -> &str {
    let Some(hdr) = raw else {
        return UNKNOWN_KEY_STR;
    };
    let first: &str = match hdr.find(',') {
        Some(idx) => &hdr[..idx],
        None => hdr,
    };
    let trimmed: &str = first.trim();
    if trimmed.is_empty() {
        UNKNOWN_KEY_STR
    } else {
        trimmed
    }
}

/// Resolves the rate-limit client key slice and computes its non-zero 64-bit `XxHash3_64` bucket digest.
///
/// # Arguments
///
/// - `&WsRateLimitEngineInner` - Compiled engine configuration.
/// - `usize` - Active rule scope index (`0` default, `1..` path rule).
/// - `Option<SocketAddr>` - Peer socket address.
/// - `&ScannedWsHeaders<'a>` - Borrowed request headers.
/// - `&'a mut KeyStackBuf` - Uninitialized stack buffer for formatted IP or composite keys.
///
/// # Returns
///
/// - `(&'a str, u64)` - Resolved client key slice and non-zero `XxHash3_64` digest.
#[inline]
pub(crate) fn resolve_ws_bucket_key<'a>(
    inner: &WsRateLimitEngineInner,
    rule_idx: usize,
    peer_addr: Option<SocketAddr>,
    scanned: &ScannedWsHeaders<'a>,
    stack_buf: &'a mut KeyStackBuf,
) -> (&'a str, u64) {
    let key_str: &'a str = match inner.key_source {
        WsKeySource::Global => GLOBAL_KEY_STR,
        WsKeySource::ClientIp => match resolve_client_ip(peer_addr, scanned, inner) {
            Some(ip) => format_ip_stack(ip, stack_buf),
            None => UNKNOWN_KEY_STR,
        },
        WsKeySource::TenantHeader => match scanned.tenant {
            Some(val) => {
                let trimmed: &'a str = val.trim();
                if trimmed.is_empty() {
                    UNKNOWN_KEY_STR
                } else {
                    trimmed
                }
            }
            None => UNKNOWN_KEY_STR,
        },
        WsKeySource::Subprotocol => first_subprotocol_token(scanned.ws_protocol),
        WsKeySource::IpAndSubprotocol => {
            let mut ip_buf: KeyStackBuf = [const { MaybeUninit::uninit() }; KEY_STACK_CAP];
            let ip_part: &str = match resolve_client_ip(peer_addr, scanned, inner) {
                Some(ip) => format_ip_stack(ip, &mut ip_buf),
                None => UNKNOWN_KEY_STR,
            };
            let proto_part: &str = first_subprotocol_token(scanned.ws_protocol);
            let mut pos: usize = 0;
            let ip_bytes: &[u8] = ip_part.as_bytes();
            let copy_ip: usize = ip_bytes.len().min(KEY_STACK_CAP.saturating_sub(2));
            let mut i: usize = 0;
            while i < copy_ip {
                stack_buf[pos].write(ip_bytes[i]);
                pos += 1;
                i += 1;
            }
            stack_buf[pos].write(BYTE_COLON);
            pos += 1;
            let proto_bytes: &[u8] = proto_part.as_bytes();
            let copy_proto: usize = proto_bytes.len().min(KEY_STACK_CAP.saturating_sub(pos));
            let mut j: usize = 0;
            while j < copy_proto {
                stack_buf[pos].write(proto_bytes[j]);
                pos += 1;
                j += 1;
            }
            unsafe { from_utf8_unchecked(from_raw_parts(stack_buf.as_ptr().cast::<u8>(), pos)) }
        }
    };
    let mut hasher: XxHash3_64 = XxHash3_64::with_seed(rule_idx as u64);
    hasher.write(key_str.as_bytes());
    let digest: u64 = hasher.finish().max(1);
    (key_str, digest)
}

/// Computes burst tolerance duration in nanoseconds for `burst` units at `per_sec` rate.
///
/// # Arguments
///
/// - `u64` - Burst unit capacity (`>= 1`).
/// - `u64` - Sustained refill rate per second (`>= 1`).
///
/// # Returns
///
/// - `u64` - Burst window in nanoseconds (`>= 1`).
#[inline]
pub(crate) fn compute_burst_ns(burst: u64, per_sec: u64) -> u64 {
    let scaled: u128 = u128::from(burst).saturating_mul(NANOS_PER_SEC);
    let nanos: u128 = scaled / u128::from(per_sec);
    u64::try_from(nanos).unwrap_or(u64::MAX).max(1)
}

/// Computes pure-integer nanosecond cost for `units` at `per_sec` using hardware 64-bit math when safe.
///
/// # Arguments
///
/// - `u64` - Units to charge (`0` costs `0` ns).
/// - `u64` - Sustained refill rate per second (`>= 1`).
///
/// # Returns
///
/// - `u64` - Cost duration in nanoseconds.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn compute_cost_ns(units: u64, per_sec: u64) -> u64 {
    if units == 0 {
        return 0;
    }
    if units <= U64_MAX_DIV_NANOS {
        return (units * NANOS_PER_SEC_U64).div_ceil(per_sec).max(1);
    }
    let numerator: u128 = u128::from(units).saturating_mul(NANOS_PER_SEC);
    let ceil_ns: u128 = numerator.div_ceil(u128::from(per_sec));
    u64::try_from(ceil_ns).unwrap_or(u64::MAX).max(1)
}

/// Converts remaining GCRA nanosecond credit back to remaining burst units using fast 64-bit math when safe.
///
/// # Arguments
///
/// - `u64` - Remaining nanosecond burst credit.
/// - `u64` - Sustained refill rate per second.
///
/// # Returns
///
/// - `u64` - Remaining burst units.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn remaining_units_from_ns(credit_ns: u64, per_sec: u64) -> u64 {
    if let Some(prod) = credit_ns.checked_mul(per_sec) {
        return prod / NANOS_PER_SEC_U64;
    }
    let prod: u128 = u128::from(credit_ns).saturating_mul(u128::from(per_sec));
    u64::try_from(prod / NANOS_PER_SEC).unwrap_or(u64::MAX)
}

/// Computes `Retry-After` whole seconds (`>= 1`) from a nanosecond wait duration.
///
/// # Arguments
///
/// - `u64` - Wait duration in nanoseconds.
///
/// # Returns
///
/// - `u64` - Rounded-up retry interval in seconds (`>= 1`).
#[inline(always)]
pub(crate) fn retry_after_secs_from_ns(wait_ns: u64) -> u64 {
    wait_ns.div_ceil(NANOS_PER_SEC_U64).max(1)
}

/// Evaluates and atomically updates one lock-free GCRA token bucket cell.
///
/// # Arguments
///
/// - `&AtomicU64` - Target atomic `tat_ns` cell.
/// - `u64` - Monotonic timestamp in nanoseconds.
/// - `u64` - Units to charge (`1` for handshake/message, payload length for bytes).
/// - `u64` - Sustained rate per second.
/// - `u64` - Precomputed burst window in nanoseconds.
/// - `bool` - When `true`, evaluates without mutating the atomic cell (`monitor_only`).
///
/// # Returns
///
/// - `GcraOutcome` - Allow/deny decision, remaining burst units, and wait duration.
#[inline]
pub(crate) fn consume_gcra_atomic(
    tat_cell: &AtomicU64,
    now_ns: u64,
    units: u64,
    per_sec: u64,
    burst_ns: u64,
    dry_run: bool,
) -> GcraOutcome {
    let cost_ns: u64 = compute_cost_ns(units, per_sec);
    if dry_run {
        let current_tat: u64 = tat_cell.load(Ordering::Acquire);
        let next_tat: u64 = current_tat.max(now_ns).saturating_add(cost_ns);
        let allow_at: u64 = next_tat.saturating_sub(burst_ns);
        if allow_at <= now_ns {
            let credit_ns: u64 = now_ns.saturating_add(burst_ns).saturating_sub(next_tat);
            let remaining: u64 = remaining_units_from_ns(credit_ns, per_sec);
            return GcraOutcome {
                allowed: true,
                remaining,
                wait_ns: 0,
            };
        }
        return GcraOutcome {
            allowed: false,
            remaining: 0,
            wait_ns: allow_at.saturating_sub(now_ns),
        };
    }
    let mut final_next_tat: u64 = 0;
    let mut final_wait_ns: u64 = 0;
    match tat_cell.try_update(Ordering::AcqRel, Ordering::Acquire, |current_tat: u64| {
        let next_tat: u64 = current_tat.max(now_ns).saturating_add(cost_ns);
        let allow_at: u64 = next_tat.saturating_sub(burst_ns);
        if allow_at <= now_ns {
            final_next_tat = next_tat;
            Some(next_tat)
        } else {
            final_wait_ns = allow_at.saturating_sub(now_ns);
            None
        }
    }) {
        Ok(_) => {
            let credit_ns: u64 = now_ns
                .saturating_add(burst_ns)
                .saturating_sub(final_next_tat);
            let remaining: u64 = remaining_units_from_ns(credit_ns, per_sec);
            GcraOutcome {
                allowed: true,
                remaining,
                wait_ns: 0,
            }
        }
        Err(_) => GcraOutcome {
            allowed: false,
            remaining: 0,
            wait_ns: final_wait_ns,
        },
    }
}

/// Atomically increments `counter` via wait-free CAS while below `limit`.
///
/// # Arguments
///
/// - `&AtomicUsize` - Target atomic concurrency counter.
/// - `usize` - Exclusive upper bound (`limit == 0` disables capping).
///
/// # Returns
///
/// - `Option<usize>` - New observed count on success, or `None` when already at or above `limit`.
#[inline]
pub(crate) fn try_cas_inc_bounded(counter: &AtomicUsize, limit: usize) -> Option<usize> {
    if limit == 0 {
        return Some(counter.fetch_add(1, Ordering::AcqRel) + 1);
    }
    counter
        .try_update(Ordering::AcqRel, Ordering::Acquire, |cur: usize| {
            (cur < limit).then_some(cur + 1)
        })
        .ok()
        .map(|prev: usize| prev + 1)
}

/// Resolves the `(shard_idx, slot_idx)` and resets GCRA/conn state if a different key claims an idle slot.
///
/// # Arguments
///
/// - `&WsShardArray` - 64 cache-line-aligned shards.
/// - `u64` - Non-zero 64-bit `XxHash3_64` bucket key digest.
///
/// # Returns
///
/// - `(usize, usize, &WsKeySlot)` - Shard index, slot index, and reference to the assigned slot.
#[inline]
pub(crate) fn resolve_ws_key_slot(
    shards: &WsShardArray,
    key_hash: u64,
) -> (usize, usize, &WsKeySlot) {
    let shard_idx: usize = (key_hash as usize) & WS_SHARD_MASK;
    let slot_idx: usize = ((key_hash >> 6) as usize) & WS_SLOT_MASK;
    let slot: &WsKeySlot = &shards[shard_idx].slots[slot_idx];
    let existing: u64 = slot.key_hash.load(Ordering::Acquire);
    if existing != key_hash {
        slot.key_hash.store(key_hash, Ordering::Release);
        slot.handshake_tat_ns.store(0, Ordering::Release);
        slot.message_tat_ns.store(0, Ordering::Release);
        slot.byte_tat_ns.store(0, Ordering::Release);
    }
    (shard_idx, slot_idx, slot)
}

/// Validates and normalizes a configured path or path prefix (leading `/`, trimmed trailing `/`).
///
/// # Arguments
///
/// - `&str` - Raw configured path string.
///
/// # Returns
///
/// - `Result<String, WsRateLimitError>` - Normalized path string or validation error.
pub(crate) fn normalize_config_path(raw: &str) -> Result<String, WsRateLimitError> {
    let trimmed: &str = raw.trim();
    if trimmed.is_empty() || !trimmed.starts_with(ROOT_PATH) {
        return Err(WsRateLimitError::InvalidPathRule(raw.to_owned()));
    }
    for &b in trimmed.as_bytes() {
        if b <= BYTE_SPACE || b == BYTE_DEL {
            return Err(WsRateLimitError::InvalidPathRule(raw.to_owned()));
        }
    }
    if trimmed.len() == 1 {
        return Ok(ROOT_PATH.to_owned());
    }
    let clean: &str = trimmed.trim_end_matches('/');
    if clean.is_empty() {
        Ok(ROOT_PATH.to_owned())
    } else {
        Ok(clean.to_owned())
    }
}

/// Normalizes an incoming request path (stripping query string and trailing `/` except `"/"`).
///
/// # Arguments
///
/// - `&str` - Incoming request path.
///
/// # Returns
///
/// - `&str` - Normalized path slice.
#[inline(always)]
pub(crate) fn normalize_request_path(path: &str) -> &str {
    let without_query: &str = match path.find('?') {
        Some(q) => &path[..q],
        None => path,
    };
    if without_query.len() > 1 && without_query.as_bytes()[without_query.len() - 1] == BYTE_SLASH {
        let trimmed: &str = without_query.trim_end_matches('/');
        if trimmed.is_empty() {
            ROOT_PATH
        } else {
            trimmed
        }
    } else if without_query.is_empty() {
        ROOT_PATH
    } else {
        without_query
    }
}

/// Tests segment-bounded prefix match between normalized `path` and `prefix`.
///
/// # Arguments
///
/// - `&str` - Normalized incoming request path.
/// - `&str` - Normalized prefix rule.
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
    let pb: &[u8] = path.as_bytes();
    let pre: &[u8] = prefix.as_bytes();
    let plen: usize = pre.len();
    if pb.len() < plen {
        return false;
    }
    if pb.len() > plen && pb[plen] != BYTE_SLASH {
        return false;
    }
    pb[plen - 1] == pre[plen - 1] && &pb[..plen] == pre
}

/// Validates an RFC 9110 HTTP header token name.
///
/// # Arguments
///
/// - `&str` - Candidate header name.
///
/// # Returns
///
/// - `Result<String, WsRateLimitError>` - Lowercased valid header name or error.
pub(crate) fn validate_header_name(raw: &str) -> Result<String, WsRateLimitError> {
    let trimmed: &str = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_CONFIG_STR_LEN {
        return Err(WsRateLimitError::InvalidHeaderName(raw.to_owned()));
    }
    for &b in trimmed.as_bytes() {
        if HTTP_TOKEN_LUT[usize::from(b)] == 0 {
            return Err(WsRateLimitError::InvalidHeaderName(raw.to_owned()));
        }
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Validates a non-empty printable ASCII header value.
///
/// # Arguments
///
/// - `&str` - Candidate header value.
///
/// # Returns
///
/// - `Result<String, WsRateLimitError>` - Trimmed valid header value or error.
pub(crate) fn validate_header_value(raw: &str) -> Result<String, WsRateLimitError> {
    if !is_printable_ascii_simd(raw.as_bytes()) {
        return Err(WsRateLimitError::InvalidHeaderValue(raw.to_owned()));
    }
    let trimmed: &str = raw.trim();
    if trimmed.is_empty() {
        return Err(WsRateLimitError::InvalidHeaderValue(raw.to_owned()));
    }
    Ok(trimmed.to_owned())
}

/// Compiles an allowed origin pattern (exact origin or `*.example.com` wildcard host suffix).
///
/// # Arguments
///
/// - `&str` - Raw configured origin entry.
///
/// # Returns
///
/// - `Result<CompiledOriginRule, WsRateLimitError>` - Compiled origin rule or error.
pub(crate) fn compile_origin_rule(raw: &str) -> Result<CompiledOriginRule, WsRateLimitError> {
    let trimmed: &str = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_CONFIG_STR_LEN {
        return Err(WsRateLimitError::InvalidOrigin(raw.to_owned()));
    }
    for &b in trimmed.as_bytes() {
        if b <= BYTE_SPACE || b == BYTE_DEL {
            return Err(WsRateLimitError::InvalidOrigin(raw.to_owned()));
        }
    }
    let lower: String = trimmed.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix(WILDCARD_ORIGIN_PREFIX) {
        if rest.is_empty() {
            return Err(WsRateLimitError::InvalidOrigin(raw.to_owned()));
        }
        let suffix: String = format!(".{rest}");
        return Ok(CompiledOriginRule {
            pattern: suffix.into_boxed_str(),
            is_wildcard: true,
        });
    }
    Ok(CompiledOriginRule {
        pattern: lower.into_boxed_str(),
        is_wildcard: false,
    })
}

/// Extracts the lowercased host portion (without scheme or port) from an HTTP `Origin` header.
///
/// # Arguments
///
/// - `&str` - Trimmed `Origin` header value.
///
/// # Returns
///
/// - `&str` - Host slice without scheme or port.
#[inline]
pub(crate) fn extract_origin_host(origin: &str) -> &str {
    let without_scheme: &str = if origin.len() >= SCHEME_HTTPS.len()
        && eq_ignore_ascii_case_lower(
            &origin.as_bytes()[..SCHEME_HTTPS.len()],
            SCHEME_HTTPS.as_bytes(),
        ) {
        &origin[SCHEME_HTTPS.len()..]
    } else if origin.len() >= SCHEME_HTTP.len()
        && eq_ignore_ascii_case_lower(
            &origin.as_bytes()[..SCHEME_HTTP.len()],
            SCHEME_HTTP.as_bytes(),
        )
    {
        &origin[SCHEME_HTTP.len()..]
    } else {
        origin
    };
    let authority: &str = match without_scheme.find('/') {
        Some(idx) => &without_scheme[..idx],
        None => without_scheme,
    };
    if authority.starts_with('[') {
        match authority.find(']') {
            Some(end) => &authority[1..end],
            None => authority,
        }
    } else {
        match authority.rfind(':') {
            Some(colon) => &authority[..colon],
            None => authority,
        }
    }
}

/// Evaluates whether `origin_opt` satisfies the compiled origin allowlist.
///
/// # Arguments
///
/// - `Option<&str>` - Incoming `Origin` header value.
/// - `&[CompiledOriginRule]` - Compiled allowed origins.
/// - `bool` - Whether a missing `Origin` header is rejected when allowlist is non-empty.
///
/// # Returns
///
/// - `bool` - `true` when permitted.
#[inline]
pub(crate) fn is_origin_allowed(
    origin_opt: Option<&str>,
    allowed_origins: &[CompiledOriginRule],
    require_origin_header: bool,
) -> bool {
    if allowed_origins.is_empty() {
        return true;
    }
    let Some(raw) = origin_opt else {
        return !require_origin_header;
    };
    let trimmed: &str = raw.trim();
    if trimmed.is_empty() {
        return !require_origin_header;
    }
    let host: &str = extract_origin_host(trimmed);
    for rule in allowed_origins {
        if rule.is_wildcard {
            let pat: &[u8] = rule.pattern.as_bytes();
            let hb: &[u8] = host.as_bytes();
            if hb.len() > pat.len() && eq_ignore_ascii_case_lower(&hb[hb.len() - pat.len()..], pat)
            {
                return true;
            }
        } else if eq_ignore_ascii_case_lower(trimmed.as_bytes(), rule.pattern.as_bytes()) {
            return true;
        }
    }
    false
}

/// Atomically decrements `counter` by `1` saturating at `0` using a lock-free CAS loop.
///
/// # Arguments
///
/// - `&AtomicUsize` - Target active connection counter.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn cas_dec_saturating(counter: &AtomicUsize) {
    let _: Result<usize, usize> =
        counter.try_update(Ordering::AcqRel, Ordering::Acquire, |cur: usize| {
            cur.checked_sub(1)
        });
}

/// Returns the canonical HTTP/1.1 reason phrase for `code`.
///
/// # Arguments
///
/// - `usize` - HTTP status code.
///
/// # Returns
///
/// - `&'static str` - Canonical ASCII reason phrase.
#[inline(always)]
pub(crate) fn reason_phrase_for_status(code: usize) -> &'static str {
    match code {
        400 => "Bad Request",
        403 => "Forbidden",
        429 => "Too Many Requests",
        503 => "Service Unavailable",
        _ => "Error",
    }
}

/// Builds a frozen HTTP/1.1 rejection wire frame (full or `HEAD`) for zero-copy transmission.
///
/// # Arguments
///
/// - `HttpStatus` - Rejection HTTP status (`429`, `503`, `403`, `400`).
/// - `(&str, &str)` - Tuple `(content_type, body)`.
/// - `(Option<u64>, Option<u64>, Option<&str>)` - Tuple `(retry_after_secs, handshake_limit, action_label)`.
/// - `bool` - When `true`, omits the response body (`HEAD` response).
///
/// # Returns
///
/// - `Box<[u8]>` - Serialized HTTP/1.1 wire bytes.
pub(crate) fn build_reject_wire_frame(
    status: HttpStatus,
    payload: (&str, &str),
    meta: (Option<u64>, Option<u64>, Option<&str>),
    is_head: bool,
) -> Box<[u8]> {
    let (content_type, body): (&str, &str) = payload;
    let (retry_after_opt, limit_opt, action_opt): (Option<u64>, Option<u64>, Option<&str>) = meta;
    let mut status_buf: DecimalStackBuf = [const { MaybeUninit::uninit() }; DECIMAL_STACK_CAP];
    let status_str: &str = format_u64_stack(status.code() as u64, &mut status_buf);
    let mut cl_buf: DecimalStackBuf = [const { MaybeUninit::uninit() }; DECIMAL_STACK_CAP];
    let cl_str: &str = format_u64_stack(body.len() as u64, &mut cl_buf);
    let mut wire: Vec<u8> = Vec::with_capacity(256 + body.len());
    wire.extend_from_slice(WIRE_HTTP11_PREFIX.as_bytes());
    wire.extend_from_slice(status_str.as_bytes());
    wire.push(BYTE_SPACE);
    wire.extend_from_slice(reason_phrase_for_status(status.code()).as_bytes());
    wire.extend_from_slice(WIRE_CRLF.as_bytes());
    wire.extend_from_slice(WIRE_CONTENT_TYPE_PREFIX.as_bytes());
    wire.extend_from_slice(content_type.as_bytes());
    wire.extend_from_slice(WIRE_CRLF.as_bytes());
    wire.extend_from_slice(WIRE_CONTENT_LENGTH_PREFIX.as_bytes());
    wire.extend_from_slice(cl_str.as_bytes());
    wire.extend_from_slice(WIRE_CRLF.as_bytes());
    if let Some(retry) = retry_after_opt {
        let mut rbuf: DecimalStackBuf = [const { MaybeUninit::uninit() }; DECIMAL_STACK_CAP];
        let rstr: &str = format_u64_stack(retry.max(1), &mut rbuf);
        wire.extend_from_slice(WIRE_RETRY_AFTER_PREFIX.as_bytes());
        wire.extend_from_slice(rstr.as_bytes());
        wire.extend_from_slice(WIRE_CRLF.as_bytes());
    }
    if let Some(limit) = limit_opt {
        let mut lbuf: DecimalStackBuf = [const { MaybeUninit::uninit() }; DECIMAL_STACK_CAP];
        let lstr: &str = format_u64_stack(limit, &mut lbuf);
        wire.extend_from_slice(WIRE_WS_LIMIT_PREFIX.as_bytes());
        wire.extend_from_slice(lstr.as_bytes());
        wire.extend_from_slice(WIRE_CRLF.as_bytes());
        wire.extend_from_slice(WIRE_WS_REMAINING_ZERO.as_bytes());
    }
    if let Some(action) = action_opt {
        wire.extend_from_slice(WIRE_WS_ACTION_PREFIX.as_bytes());
        wire.extend_from_slice(action.as_bytes());
        wire.extend_from_slice(WIRE_CRLF.as_bytes());
    }
    wire.extend_from_slice(WIRE_CONNECTION_KEEP_ALIVE.as_bytes());
    wire.extend_from_slice(WIRE_CRLF.as_bytes());
    if !is_head {
        wire.extend_from_slice(body.as_bytes());
    }
    wire.into_boxed_slice()
}

/// Finds an immutable attribute reference on `attrs`, bypassing SipHash on small attribute maps.
///
/// # Arguments
///
/// - `&'a HashMap<String, ArcAnySendSync>` - Context attributes map.
/// - `&str` - Preformatted attribute map key.
///
/// # Returns
///
/// - `Option<&'a ArcAnySendSync>` - Borrowed attribute slot, if present.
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
        for (k, v) in attrs.iter() {
            if k.as_str() == key {
                return Some(v);
            }
        }
        return None;
    }
    attrs.get(key)
}

/// Finds a mutable attribute slot on `attrs`, bypassing SipHash on small attribute maps.
///
/// # Arguments
///
/// - `&'a mut HashMap<String, ArcAnySendSync>` - Context attributes map.
/// - `&str` - Preformatted attribute map key.
///
/// # Returns
///
/// - `Option<&'a mut ArcAnySendSync>` - Mutable attribute slot, if present.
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
        for (k, v) in attrs.iter_mut() {
            if k.as_str() == key {
                return Some(v);
            }
        }
        return None;
    }
    attrs.get_mut(key)
}

/// Borrows the per-request [`WsRateLimitSummary`] stored on `ctx`, if present.
///
/// # Arguments
///
/// - `&Context` - Active Hyperlane request context.
///
/// # Returns
///
/// - `Option<&WsRateLimitSummary>` - Borrowed summary reference, if stored.
#[inline(always)]
pub(crate) fn find_summary_ref(ctx: &Context) -> Option<&WsRateLimitSummary> {
    find_attr_ref(ctx.get_attributes(), WS_SUMMARY_MAP_KEY)
        .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<WsRateLimitSummary>())
}

/// Updates or inserts the [`WsRateLimitSummary`] slot in place, reusing `Arc` and `client_key` capacity on keep-alive.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `WsRateLimitDecision` - Evaluation decision.
/// - `(u64, usize, u64, u64)` - Tuple `(key_hash, rule_index, handshake_limit, handshake_remaining)`.
/// - `(usize, usize, u64)` - Tuple `(active_connections, max_connections, retry_after_secs)`.
/// - `(bool, bool, &str)` - Tuple `(monitor_only, blocked, client_key)`.
#[inline]
pub(crate) fn put_summary_in_place(
    ctx: &mut Context,
    decision: WsRateLimitDecision,
    quota: (u64, usize, u64, u64),
    conns: (usize, usize, u64),
    flags: (bool, bool, &str),
) {
    let (key_hash, rule_index, handshake_limit, handshake_remaining): (u64, usize, u64, u64) =
        quota;
    let (active_connections, max_connections, retry_after_secs): (usize, usize, u64) = conns;
    let (monitor_only, blocked, client_key): (bool, bool, &str) = flags;
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if let Some(slot) = find_attr_slot_mut(attrs, WS_SUMMARY_MAP_KEY) {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<WsRateLimitSummary>()
        {
            existing.decision = decision;
            existing.key_hash = key_hash;
            existing.rule_index = rule_index;
            existing.handshake_limit = handshake_limit;
            existing.handshake_remaining = handshake_remaining;
            existing.active_connections = active_connections;
            existing.max_connections = max_connections;
            existing.retry_after_secs = retry_after_secs;
            existing.monitor_only = monitor_only;
            existing.blocked = blocked;
            if existing.client_key.as_str() != client_key {
                existing.client_key.clear();
                existing.client_key.push_str(client_key);
            }
            return;
        }
        *slot = Arc::new(WsRateLimitSummary {
            decision,
            key_hash,
            rule_index,
            handshake_limit,
            handshake_remaining,
            active_connections,
            max_connections,
            retry_after_secs,
            monitor_only,
            blocked,
            client_key: client_key.to_owned(),
        });
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(
        WS_SUMMARY_MAP_KEY.to_owned(),
        Arc::new(WsRateLimitSummary {
            decision,
            key_hash,
            rule_index,
            handshake_limit,
            handshake_remaining,
            active_connections,
            max_connections,
            retry_after_secs,
            monitor_only,
            blocked,
            client_key: client_key.to_owned(),
        }),
    );
}

/// Stashes a synchronous rejection on `ctx` reusing any existing keep-alive [`PendingWsReject`] slot.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `u8` - Pending rejection kind (`PENDING_REJECT_*`).
/// - `u64` - `Retry-After` seconds (`0` for 400/403).
/// - `u64` - Effective handshake limit per second.
#[inline]
pub(crate) fn stash_pending_reject(
    ctx: &mut Context,
    kind: u8,
    retry_after_secs: u64,
    handshake_limit: u64,
) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if let Some(slot) = find_attr_ref(attrs, WS_PENDING_REJECT_MAP_KEY)
        && let Some(pending) = slot.downcast_ref::<PendingWsReject>()
    {
        pending
            .retry_after_secs
            .store(retry_after_secs, Ordering::Relaxed);
        pending
            .handshake_limit
            .store(handshake_limit, Ordering::Relaxed);
        pending.kind.store(kind, Ordering::Release);
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(
        WS_PENDING_REJECT_MAP_KEY.to_owned(),
        Arc::new(PendingWsReject {
            kind: AtomicU8::new(kind),
            retry_after_secs: AtomicU64::new(retry_after_secs),
            handshake_limit: AtomicU64::new(handshake_limit),
        }),
    );
}

/// Consumes any staged synchronous rejection from `ctx`, retaining the slot for keep-alive reuse.
///
/// # Arguments
///
/// - `&Context` - Active request context.
///
/// # Returns
///
/// - `Option<(u8, u64, u64)>` - Tuple `(kind, retry_after_secs, handshake_limit)` when a rejection was staged.
#[inline]
pub(crate) fn take_pending_reject(ctx: &Context) -> Option<(u8, u64, u64)> {
    let slot: &ArcAnySendSync = find_attr_ref(ctx.get_attributes(), WS_PENDING_REJECT_MAP_KEY)?;
    let pending: &PendingWsReject = slot.downcast_ref::<PendingWsReject>()?;
    let kind: u8 = pending.kind.swap(PENDING_REJECT_NONE, Ordering::AcqRel);
    if kind == PENDING_REJECT_NONE {
        return None;
    }
    Some((
        kind,
        pending.retry_after_secs.load(Ordering::Relaxed),
        pending.handshake_limit.load(Ordering::Relaxed),
    ))
}

/// Checks and resets any manual bypass marker stashed on `ctx`.
///
/// # Arguments
///
/// - `&Context` - Active request context.
///
/// # Returns
///
/// - `bool` - `true` when the request was manually bypassed.
#[inline]
pub(crate) fn is_request_bypassed(ctx: &Context) -> bool {
    find_attr_ref(ctx.get_attributes(), WS_BYPASS_MAP_KEY)
        .and_then(|slot: &ArcAnySendSync| slot.downcast_ref::<PendingWsBypass>())
        .is_some_and(|flag: &PendingWsBypass| flag.bypassed.load(Ordering::Acquire))
}

/// Sets or updates a response header in place, bypassing SipHash on small response header maps.
///
/// # Arguments
///
/// - `&mut ResponseHeaders` - Destination response headers map.
/// - `&str` - Lowercase canonical header key.
/// - `&str` - Header value to write.
#[inline]
pub(crate) fn set_response_header_fast(
    headers: &mut ResponseHeaders,
    lower_key: &str,
    value: &str,
) {
    if !headers.is_empty() {
        let existing: Option<&mut VecDeque<String>> = if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
            let key_bytes: &[u8] = lower_key.as_bytes();
            let mut found: Option<&mut VecDeque<String>> = None;
            for (name, vals) in headers.iter_mut() {
                if eq_ignore_ascii_case_lower(name.as_bytes(), key_bytes) {
                    found = Some(vals);
                    break;
                }
            }
            found
        } else {
            headers.get_mut(lower_key)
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
    }
    let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
    deque.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = headers.insert(lower_key.to_owned(), deque);
}
