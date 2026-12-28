use super::*;

/// Computes a fast 64-bit hash for `key` using zero-allocation 8-byte word hashing.
///
/// # Arguments
///
/// - `&str` - Bucket key.
///
/// # Returns
///
/// - `u64` - Mixed 64-bit key hash.
#[inline(always)]
pub(crate) fn rate_limit_key_hash(key: &str) -> u64 {
    let bytes: &[u8] = key.as_bytes();
    let len: usize = bytes.len();
    let mut h: u64 = (len as u64).wrapping_mul(FX_HASH_K);
    if len >= 8 {
        let ptr: *const u8 = bytes.as_ptr();
        let mut idx: usize = 0;
        unsafe {
            while idx + 8 < len {
                let w: u64 = ptr.add(idx).cast::<u64>().read_unaligned();
                h = (h.rotate_left(5) ^ w).wrapping_mul(FX_HASH_K);
                idx += 8;
            }
            let tail: u64 = ptr.add(len - 8).cast::<u64>().read_unaligned();
            h = (h.rotate_left(5) ^ tail).wrapping_mul(FX_HASH_K);
        }
    } else if len >= 4 {
        let lo: u32 = u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let hi: u32 = u32::from_ne_bytes([
            bytes[len - 4],
            bytes[len - 3],
            bytes[len - 2],
            bytes[len - 1],
        ]);
        h = (h.rotate_left(5) ^ u64::from(lo) ^ (u64::from(hi) << 32)).wrapping_mul(FX_HASH_K);
    } else if len > 0 {
        let mut w: u64 = 0;
        for &b in bytes {
            w = (w << 8) | u64::from(b);
        }
        h = (h.rotate_left(5) ^ w).wrapping_mul(FX_HASH_K);
    }
    (h >> 32) ^ h
}

/// Computes the shard index for `key` using zero-allocation 8-byte word hashing.
///
/// # Arguments
///
/// - `&str` - Bucket key.
///
/// # Returns
///
/// - `usize` - Shard index in `0..RATE_LIMIT_SHARD_COUNT`.
#[cfg(test)]
#[inline(always)]
pub(crate) fn rate_limit_shard_index(key: &str) -> usize {
    (rate_limit_key_hash(key) as usize) & (RATE_LIMIT_SHARD_COUNT - 1)
}

/// Converts nanoseconds upward to whole seconds (minimum `1` when `nanos > 0`) without hardware division.
///
/// # Arguments
///
/// - `u64` - Duration in nanoseconds.
///
/// # Returns
///
/// - `u64` - Ceiling whole seconds.
#[inline(always)]
pub(crate) fn ceil_nanos_to_secs(nanos: u64) -> u64 {
    if nanos == 0 {
        return 0;
    }
    if nanos <= NANOS_PER_SEC {
        return 1;
    }
    let n: u64 = nanos - 1;
    let t: u64 = ((u128::from(n) * u128::from(NANOS_PER_SEC_MULT)) >> 64) as u64;
    ((((n - t) >> 1) + t) >> NANOS_PER_SEC_SHIFT) + 1
}

/// Builds a 256-bit first-segment byte prefilter mask covering configured exact exempt paths.
///
/// # Arguments
///
/// - `&[String]` - Configured exact exempt paths.
///
/// # Returns
///
/// - `([u64; 4], bool)` - `(first_byte_mask, has_short_or_root_entry)`.
pub(crate) fn build_exempt_mask(paths: &[String]) -> ([u64; 4], bool) {
    let mut mask: [u64; 4] = [0u64; 4];
    let mut has_root: bool = false;
    for path in paths {
        let bytes: &[u8] = path.as_bytes();
        if bytes.len() <= 1 {
            has_root = true;
        } else {
            let b: u8 = bytes[1];
            mask[(b >> 6) as usize] |= 1u64 << (b & 63);
        }
    }
    (mask, has_root)
}

/// Formats an unsigned 64-bit integer into `buf` without heap allocation or prior zero-initialization using a 2-digit LUT.
///
/// # Arguments
///
/// - `u64` - Value to format in decimal.
/// - `&mut [MaybeUninit<u8>; U64_STACK_BUF_LEN]` - Uninitialized stack byte buffer.
///
/// # Returns
///
/// - `&str` - Borrowed decimal string slice inside `buf`.
#[inline]
pub(crate) fn format_u64_stack(
    mut value: u64,
    buf: &mut [MaybeUninit<u8>; U64_STACK_BUF_LEN],
) -> &str {
    if value < 100 {
        return DEC_0_99[value as usize];
    }
    let mut pos: usize = U64_STACK_BUF_LEN;
    while value >= 100 {
        let pair: usize = ((value % 100) as usize) * 2;
        value /= 100;
        pos -= 2;
        buf[pos].write(DEC_DIGITS_LUT[pair]);
        buf[pos + 1].write(DEC_DIGITS_LUT[pair + 1]);
    }
    if value >= 10 {
        let pair: usize = (value as usize) * 2;
        pos -= 2;
        buf[pos].write(DEC_DIGITS_LUT[pair]);
        buf[pos + 1].write(DEC_DIGITS_LUT[pair + 1]);
    } else {
        pos -= 1;
        buf[pos].write(BYTE_ZERO + value as u8);
    }
    let slice: &[u8] =
        unsafe { from_raw_parts(buf.as_ptr().add(pos).cast::<u8>(), U64_STACK_BUF_LEN - pos) };
    unsafe { from_utf8_unchecked(slice) }
}

/// Finds the first comma byte inside `bytes` using 16-byte NEON/SSE2 scanning.
///
/// # Arguments
///
/// - `&[u8]` - Header value byte slice.
///
/// # Returns
///
/// - `Option<usize>` - Byte offset of the first `,`, or `None`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_comma_simd(bytes: &[u8]) -> Option<usize> {
    let len: usize = bytes.len();
    let mut idx: usize = 0;
    #[cfg(target_arch = "aarch64")]
    unsafe {
        let ptr: *const u8 = bytes.as_ptr();
        let vcomma: uint8x16_t = vdupq_n_u8(BYTE_COMMA);
        while idx + 16 <= len {
            let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
            let eq: uint8x16_t = vceqq_u8(chunk, vcomma);
            if vmaxvq_u8(eq) != 0 {
                let nibbles: u64 = vget_lane_u64(
                    vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(eq), 4)),
                    0,
                );
                return Some(idx + ((nibbles.trailing_zeros() as usize) >> 2));
            }
            idx += 16;
        }
    }
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let ptr: *const u8 = bytes.as_ptr();
        let vcomma: __m128i = _mm_set1_epi8(BYTE_COMMA as i8);
        while idx + 16 <= len {
            let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
            let mask: i32 = _mm_movemask_epi8(_mm_cmpeq_epi8(chunk, vcomma));
            if mask != 0 {
                return Some(idx + (mask.trailing_zeros() as usize));
            }
            idx += 16;
        }
    }
    while idx < len {
        if bytes[idx] == BYTE_COMMA {
            return Some(idx);
        }
        idx += 1;
    }
    None
}

/// Reports whether `bytes` contains any ASCII uppercase byte (`A..=Z`) using 16-byte NEON/SSE2 scanning.
///
/// # Arguments
///
/// - `&[u8]` - Candidate header name byte slice.
///
/// # Returns
///
/// - `bool` - `true` when any byte is in `b'A'..=b'Z'`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn has_ascii_uppercase_simd(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    let mut idx: usize = 0;
    #[cfg(target_arch = "aarch64")]
    unsafe {
        let ptr: *const u8 = bytes.as_ptr();
        let va: uint8x16_t = vdupq_n_u8(ASCII_UPPER_A);
        let vz: uint8x16_t = vdupq_n_u8(ASCII_UPPER_Z);
        while idx + 16 <= len {
            let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
            let is_upper: uint8x16_t = vandq_u8(vcgeq_u8(chunk, va), vcleq_u8(chunk, vz));
            if vmaxvq_u8(is_upper) != 0 {
                return true;
            }
            idx += 16;
        }
    }
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let ptr: *const u8 = bytes.as_ptr();
        let va_m1: __m128i = _mm_set1_epi8(ASCII_BEFORE_UPPER_A);
        let vz_p1: __m128i = _mm_set1_epi8(ASCII_AFTER_UPPER_Z);
        while idx + 16 <= len {
            let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
            let is_upper: __m128i =
                _mm_and_si128(_mm_cmpgt_epi8(chunk, va_m1), _mm_cmplt_epi8(chunk, vz_p1));
            if _mm_movemask_epi8(is_upper) != 0 {
                return true;
            }
            idx += 16;
        }
    }
    while idx < len {
        if bytes[idx].is_ascii_uppercase() {
            return true;
        }
        idx += 1;
    }
    false
}

/// Borrows the last value of a lowercased request header key, avoiding SipHash on small header maps.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Incoming HTTP request headers.
/// - `&str` - Already lowercased header key name.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed last header value, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_req_header_back_lower<'a>(
    headers: &'a RequestHeaders,
    lower_key: &str,
) -> Option<&'a str> {
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, values) in headers {
            if k.as_str() == lower_key {
                return values.back().map(String::as_str);
            }
        }
        return None;
    }
    headers
        .get(lower_key)
        .and_then(|values: &VecDeque<String>| values.back())
        .map(String::as_str)
}

/// Borrows the last value of request header `name` case-insensitively without heap allocation.
///
/// # Arguments
///
/// - `&'a Request` - Incoming HTTP request.
/// - `&str` - Header name to inspect.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed last header value, if present.
#[inline]
pub(crate) fn get_request_header_back_ref<'a>(request: &'a Request, name: &str) -> Option<&'a str> {
    let headers: &'a RequestHeaders = request.get_headers();
    if headers.is_empty() {
        return None;
    }
    let bytes: &[u8] = name.as_bytes();
    if !has_ascii_uppercase_simd(bytes) {
        return find_req_header_back_lower(headers, name);
    }
    if bytes.len() <= STACK_HEADER_NAME_LEN {
        let mut stack_key: [MaybeUninit<u8>; STACK_HEADER_NAME_LEN] =
            [MaybeUninit::uninit(); STACK_HEADER_NAME_LEN];
        for (dst, &src) in stack_key.iter_mut().zip(bytes.iter()) {
            dst.write(src.to_ascii_lowercase());
        }
        let lowered_bytes: &[u8] =
            unsafe { from_raw_parts(stack_key.as_ptr().cast::<u8>(), bytes.len()) };
        let lower: &str = from_utf8(lowered_bytes).unwrap_or_default();
        return find_req_header_back_lower(headers, lower);
    }
    let lowered: String = name.to_ascii_lowercase();
    find_req_header_back_lower(headers, lowered.as_str())
}

/// Appends one decimal octet (`0..=255`) into `buf` at `pos` using the 2-digit lookup table.
///
/// # Arguments
///
/// - `u8` - Octet value.
/// - `&mut [u8]` - Destination byte slice.
/// - `usize` - Starting write offset.
///
/// # Returns
///
/// - `usize` - Updated write offset.
#[inline(always)]
pub(crate) fn write_octet(octet: u8, buf: &mut [u8], pos: usize) -> usize {
    if octet >= 100 {
        let hundreds: u8 = octet / 100;
        let rem: usize = ((octet - hundreds * 100) as usize) * 2;
        buf[pos] = BYTE_ZERO + hundreds;
        buf[pos + 1] = DEC_DIGITS_LUT[rem];
        buf[pos + 2] = DEC_DIGITS_LUT[rem + 1];
        return pos + 3;
    }
    if octet >= 10 {
        let pair: usize = (octet as usize) * 2;
        buf[pos] = DEC_DIGITS_LUT[pair];
        buf[pos + 1] = DEC_DIGITS_LUT[pair + 1];
        return pos + 2;
    }
    buf[pos] = BYTE_ZERO + octet;
    pos + 1
}

/// Appends one decimal octet (`0..=255`) into an uninitialized stack buffer at `pos`.
///
/// # Arguments
///
/// - `u8` - Octet value.
/// - `*mut u8` - Destination byte buffer pointer.
/// - `usize` - Starting write offset.
///
/// # Returns
///
/// - `usize` - Updated write offset.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) unsafe fn write_octet_ptr(octet: u8, dst: *mut u8, pos: usize) -> usize {
    unsafe {
        if octet >= 100 {
            let hundreds: u8 = octet / 100;
            let rem: usize = ((octet - hundreds * 100) as usize) * 2;
            dst.add(pos).write(BYTE_ZERO + hundreds);
            dst.add(pos + 1).write(DEC_DIGITS_LUT[rem]);
            dst.add(pos + 2).write(DEC_DIGITS_LUT[rem + 1]);
            return pos + 3;
        }
        if octet >= 10 {
            let pair: usize = (octet as usize) * 2;
            dst.add(pos).write(DEC_DIGITS_LUT[pair]);
            dst.add(pos + 1).write(DEC_DIGITS_LUT[pair + 1]);
            return pos + 2;
        }
        dst.add(pos).write(BYTE_ZERO + octet);
        pos + 1
    }
}

/// Formats `ip` into an uninitialized stack buffer without zero-initialization or heap allocation.
///
/// # Arguments
///
/// - `IpAddr` - Peer IP address.
/// - `&mut [MaybeUninit<u8>; IP_STACK_BUF_LEN]` - Uninitialized stack byte buffer.
///
/// # Returns
///
/// - `&str` - Borrowed formatted IP string slice inside `buf`.
#[inline]
pub(crate) fn format_ip_stack_uninit(
    ip: IpAddr,
    buf: &mut [MaybeUninit<u8>; IP_STACK_BUF_LEN],
) -> &str {
    match ip {
        IpAddr::V4(v4) => {
            let octets: [u8; 4] = v4.octets();
            let dst: *mut u8 = buf.as_mut_ptr().cast::<u8>();
            // SAFETY: Every byte in `0..pos` is written with valid ASCII digits or dots.
            unsafe {
                let mut pos: usize = write_octet_ptr(octets[0], dst, 0);
                dst.add(pos).write(BYTE_DOT);
                pos = write_octet_ptr(octets[1], dst, pos + 1);
                dst.add(pos).write(BYTE_DOT);
                pos = write_octet_ptr(octets[2], dst, pos + 1);
                dst.add(pos).write(BYTE_DOT);
                pos = write_octet_ptr(octets[3], dst, pos + 1);
                from_utf8_unchecked(from_raw_parts(dst.cast_const(), pos))
            }
        }
        IpAddr::V6(v6) => {
            let initialized: &mut [u8; IP_STACK_BUF_LEN] = unsafe {
                buf.as_mut_ptr().write_bytes(0, 1);
                &mut *buf.as_mut_ptr().cast::<[u8; IP_STACK_BUF_LEN]>()
            };
            let mut writer: StackFmtWriter<'_> = StackFmtWriter {
                buf: initialized,
                len: 0,
            };
            let _: fmt::Result = write!(&mut writer, "{v6}");
            let written: usize = writer.len;
            from_utf8(&initialized[..written]).unwrap_or(FALLBACK_CLIENT_KEY)
        }
    }
}

/// Formats `ip` into `buf` without heap allocation.
///
/// # Arguments
///
/// - `IpAddr` - Peer IP address.
/// - `&mut [u8; IP_STACK_BUF_LEN]` - Stack byte buffer.
///
/// # Returns
///
/// - `&str` - Borrowed formatted IP string slice inside `buf`.
#[inline]
pub(crate) fn format_ip_stack(ip: IpAddr, buf: &mut [u8; IP_STACK_BUF_LEN]) -> &str {
    match ip {
        IpAddr::V4(v4) => {
            let octets: [u8; 4] = v4.octets();
            let mut pos: usize = write_octet(octets[0], buf, 0);
            buf[pos] = BYTE_DOT;
            pos = write_octet(octets[1], buf, pos + 1);
            buf[pos] = BYTE_DOT;
            pos = write_octet(octets[2], buf, pos + 1);
            buf[pos] = BYTE_DOT;
            pos = write_octet(octets[3], buf, pos + 1);
            unsafe { from_utf8_unchecked(&buf[..pos]) }
        }
        IpAddr::V6(v6) => {
            let mut writer: StackFmtWriter<'_> = StackFmtWriter { buf, len: 0 };
            let _: fmt::Result = write!(&mut writer, "{v6}");
            let written: usize = writer.len;
            from_utf8(&buf[..written]).unwrap_or(FALLBACK_CLIENT_KEY)
        }
    }
}

/// Extracts the first trimmed non-empty IP token from `X-Forwarded-For` or `X-Real-Ip` in a single pass on small maps.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Incoming HTTP request headers.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed proxy-forwarded client IP, if present and non-empty.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_forwarded_ip_ref<'a>(headers: &'a RequestHeaders) -> Option<&'a str> {
    if headers.is_empty() {
        return None;
    }
    let (xff_opt, real_ip_opt): (Option<&'a str>, Option<&'a str>) =
        if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
            let mut xff: Option<&'a str> = None;
            let mut real_ip: Option<&'a str> = None;
            for (k, values) in headers {
                if k.as_str() == X_FORWARDED_FOR {
                    xff = values.back().map(String::as_str);
                } else if k.as_str() == X_REAL_IP {
                    real_ip = values.back().map(String::as_str);
                }
            }
            (xff, real_ip)
        } else {
            let xff: Option<&'a str> = headers
                .get(X_FORWARDED_FOR)
                .and_then(|values: &VecDeque<String>| values.back())
                .map(String::as_str);
            let real_ip: Option<&'a str> = headers
                .get(X_REAL_IP)
                .and_then(|values: &VecDeque<String>| values.back())
                .map(String::as_str);
            (xff, real_ip)
        };
    if let Some(xff) = xff_opt {
        let xff_bytes: &[u8] = xff.as_bytes();
        let first: &'a str = match find_comma_simd(xff_bytes) {
            Some(pos) => &xff[..pos],
            None => xff,
        };
        let trimmed: &'a str = first.trim_ascii();
        if !trimmed.is_empty() {
            return Some(trimmed);
        }
    }
    if let Some(real_ip) = real_ip_opt {
        let trimmed: &'a str = real_ip.trim_ascii();
        if !trimmed.is_empty() {
            return Some(trimmed);
        }
    }
    None
}

/// Resolves the client IP key directly as a borrowed slice without heap allocation.
///
/// # Arguments
///
/// - `&Stream` - Transport stream.
/// - `&'a Context` - Request context.
/// - `bool` - Whether forwarding headers (`X-Forwarded-For` / `X-Real-Ip`) are trusted.
/// - `&'a mut [u8; IP_STACK_BUF_LEN]` - Stack scratch buffer used when formatting peer socket IPs.
///
/// # Returns
///
/// - `&'a str` - Borrowed client IP partition key.
#[inline]
pub(crate) fn resolve_client_ip_ref<'a>(
    stream: &Stream,
    ctx: &'a Context,
    trust_proxy: bool,
    buf: &'a mut [u8; IP_STACK_BUF_LEN],
) -> &'a str {
    if trust_proxy && let Some(forwarded) = find_forwarded_ip_ref(ctx.get_request().get_headers()) {
        return forwarded;
    }
    if let Ok(addr) = stream.get_peer_addr() {
        let peer: SocketAddr = addr;
        return format_ip_stack(peer.ip(), buf);
    }
    FALLBACK_CLIENT_KEY
}

/// Extracts the first client IP token from `X-Forwarded-For`, `X-Real-Ip`, or peer socket address.
///
/// # Arguments
///
/// - `&Stream` - Transport stream.
/// - `&Context` - Request context.
/// - `bool` - Whether forwarding headers (`X-Forwarded-For` / `X-Real-Ip`) are trusted.
///
/// # Returns
///
/// - `String` - Resolved client key.
#[inline]
pub(crate) fn resolve_client_ip(stream: &Stream, ctx: &Context, trust_proxy: bool) -> String {
    if trust_proxy && let Some(forwarded) = find_forwarded_ip_ref(ctx.get_request().get_headers()) {
        return forwarded.to_owned();
    }
    if let Ok(addr) = stream.get_peer_addr() {
        let mut ip_buf: [u8; IP_STACK_BUF_LEN] = [0u8; IP_STACK_BUF_LEN];
        return format_ip_stack(addr.ip(), &mut ip_buf).to_owned();
    }
    FALLBACK_CLIENT_KEY.to_owned()
}

/// Outlined cold path populating a `429 Too Many Requests` response when a request is throttled.
///
/// # Arguments
///
/// - `bool` - Whether `RateLimit-*` headers should be attached alongside `Retry-After`.
/// - `u64` - Expected quota limit matching `preformatted_limit`.
/// - `&str` - Preformatted decimal string for `expected_limit`.
/// - `&RateLimitDecision` - Throttled quota decision.
/// - `&mut Response` - Target HTTP response.
#[cold]
#[inline(never)]
fn apply_rate_limit_429_cold(
    include_headers: bool,
    expected_limit: u64,
    preformatted_limit: &str,
    decision: &RateLimitDecision,
    response: &mut Response,
) {
    let mut retry_buf: [MaybeUninit<u8>; U64_STACK_BUF_LEN] =
        [MaybeUninit::uninit(); U64_STACK_BUF_LEN];
    let retry_str: &str = format_u64_stack(decision.get_retry_after_secs(), &mut retry_buf);
    response.set_status_code(HttpStatus::TooManyRequests.code());
    response.get_mut_body().clear();
    if include_headers {
        let mut limit_buf: [MaybeUninit<u8>; U64_STACK_BUF_LEN] =
            [MaybeUninit::uninit(); U64_STACK_BUF_LEN];
        let mut rem_buf: [MaybeUninit<u8>; U64_STACK_BUF_LEN] =
            [MaybeUninit::uninit(); U64_STACK_BUF_LEN];
        let mut reset_buf: [MaybeUninit<u8>; U64_STACK_BUF_LEN] =
            [MaybeUninit::uninit(); U64_STACK_BUF_LEN];
        let limit_str: &str = if decision.get_limit() == expected_limit {
            preformatted_limit
        } else {
            format_u64_stack(decision.get_limit(), &mut limit_buf)
        };
        let rem_str: &str = format_u64_stack(decision.get_remaining(), &mut rem_buf);
        let reset_str: &str = format_u64_stack(decision.get_reset_after_secs(), &mut reset_buf);
        response.set_headers_batch(&[
            (HEADER_RATE_LIMIT_LIMIT, limit_str),
            (HEADER_RATE_LIMIT_REMAINING, rem_str),
            (HEADER_RATE_LIMIT_RESET, reset_str),
            (RETRY_AFTER, retry_str),
        ]);
    } else {
        response.set_header(RETRY_AFTER, retry_str);
    }
}

/// Applies `RateLimit-*` headers and `429 Too Many Requests` status onto `response` in one batch.
///
/// # Arguments
///
/// - `&RateLimitPolicy` - Active rate-limiting policy.
/// - `u64` - Expected quota limit matching `preformatted_limit`.
/// - `&str` - Preformatted decimal string for `expected_limit`.
/// - `&RateLimitDecision` - Evaluated quota decision.
/// - `&mut Response` - Target HTTP response.
#[inline]
pub(crate) fn apply_rate_limit_response(
    policy: &RateLimitPolicy,
    expected_limit: u64,
    preformatted_limit: &str,
    decision: &RateLimitDecision,
    response: &mut Response,
) {
    let include_headers: bool = policy.get_include_headers();
    if decision.get_allowed() {
        if include_headers {
            let mut limit_buf: [MaybeUninit<u8>; U64_STACK_BUF_LEN] =
                [MaybeUninit::uninit(); U64_STACK_BUF_LEN];
            let mut rem_buf: [MaybeUninit<u8>; U64_STACK_BUF_LEN] =
                [MaybeUninit::uninit(); U64_STACK_BUF_LEN];
            let mut reset_buf: [MaybeUninit<u8>; U64_STACK_BUF_LEN] =
                [MaybeUninit::uninit(); U64_STACK_BUF_LEN];
            let limit_str: &str = if decision.get_limit() == expected_limit {
                preformatted_limit
            } else {
                format_u64_stack(decision.get_limit(), &mut limit_buf)
            };
            let rem_str: &str = format_u64_stack(decision.get_remaining(), &mut rem_buf);
            let reset_str: &str = format_u64_stack(decision.get_reset_after_secs(), &mut reset_buf);
            let resp_headers: &mut ResponseHeaders = response.get_mut_headers();
            if resp_headers.len() >= 3 && resp_headers.capacity() <= SMALL_MAP_CAP_LIMIT {
                let mut updated: u8 = 0;
                for (k, vals) in resp_headers.iter_mut() {
                    let k_str: &str = k.as_str();
                    let val_opt: Option<&str> = match k_str.len() {
                        15 => {
                            if k_str == HEADER_RATE_LIMIT_LIMIT {
                                updated |= 1;
                                Some(limit_str)
                            } else if k_str == HEADER_RATE_LIMIT_RESET {
                                updated |= 4;
                                Some(reset_str)
                            } else {
                                None
                            }
                        }
                        19 if k_str == HEADER_RATE_LIMIT_REMAINING => {
                            updated |= 2;
                            Some(rem_str)
                        }
                        _ => None,
                    };
                    if let Some(val) = val_opt {
                        if let Some(slot) = vals.back_mut() {
                            if slot.as_str() != val {
                                slot.clear();
                                slot.push_str(val);
                            }
                        } else {
                            vals.push_back(val.to_owned());
                        }
                        if updated == 7 {
                            return;
                        }
                    }
                }
            }
            response.set_headers_batch(&[
                (HEADER_RATE_LIMIT_LIMIT, limit_str),
                (HEADER_RATE_LIMIT_REMAINING, rem_str),
                (HEADER_RATE_LIMIT_RESET, reset_str),
            ]);
        }
        return;
    }
    apply_rate_limit_429_cold(
        include_headers,
        expected_limit,
        preformatted_limit,
        decision,
        response,
    );
}

/// Appends `bytes` into an uninitialized stack wire buffer at `*pos`.
///
/// # Arguments
///
/// - `&mut [MaybeUninit<u8>; WIRE_429_STACK_BUF_LEN]` - Destination stack buffer.
/// - `&mut usize` - Running write cursor updated in place.
/// - `&[u8]` - Source byte slice to copy.
#[inline(always)]
pub(crate) fn push_wire_bytes(
    buf: &mut [MaybeUninit<u8>; WIRE_429_STACK_BUF_LEN],
    pos: &mut usize,
    bytes: &[u8],
) {
    let start: usize = *pos;
    let len: usize = bytes.len();
    unsafe {
        copy_nonoverlapping(
            bytes.as_ptr(),
            buf.as_mut_ptr().add(start).cast::<u8>(),
            len,
        );
    }
    *pos = start + len;
}

/// Formats `value` directly into `buf` at `*pos` without intermediate buffers.
///
/// # Arguments
///
/// - `&mut [MaybeUninit<u8>; WIRE_429_STACK_BUF_LEN]` - Destination stack wire buffer.
/// - `&mut usize` - Running write cursor updated in place.
/// - `u64` - Unsigned decimal value to append.
#[inline(always)]
pub(crate) fn push_u64_wire_bytes(
    buf: &mut [MaybeUninit<u8>; WIRE_429_STACK_BUF_LEN],
    pos: &mut usize,
    value: u64,
) {
    if value < 100 {
        push_wire_bytes(buf, pos, DEC_0_99[value as usize].as_bytes());
        return;
    }
    let mut tmp: [MaybeUninit<u8>; U64_STACK_BUF_LEN] = [MaybeUninit::uninit(); U64_STACK_BUF_LEN];
    let digits: &str = format_u64_stack(value, &mut tmp);
    push_wire_bytes(buf, pos, digits.as_bytes());
}

/// Builds the frozen HTTP/1.1 `429 Too Many Requests` wire prefix through the first dynamic field.
///
/// # Arguments
///
/// - `bool` - Whether `RateLimit-*` headers are enabled.
/// - `&str` - Preformatted `RateLimit-Limit` value.
///
/// # Returns
///
/// - `Box<[u8]>` - Frozen HTTP/1.1 `429` header prefix bytes.
pub(crate) fn build_prebuilt_429_prefix(
    include_headers: bool,
    preformatted_limit: &str,
) -> Box<[u8]> {
    let mut out: Vec<u8> = Vec::with_capacity(96);
    out.extend_from_slice(WIRE_429_STATUS);
    if include_headers {
        out.extend_from_slice(WIRE_HDR_LIMIT);
        out.extend_from_slice(preformatted_limit.as_bytes());
        out.extend_from_slice(WIRE_CRLF);
        out.extend_from_slice(WIRE_HDR_REMAINING);
    } else {
        out.extend_from_slice(WIRE_HDR_RETRY_AFTER);
    }
    out.into_boxed_slice()
}

/// Formats a complete HTTP/1.1 `429 Too Many Requests` wire response using a pre-baked frozen header prefix.
///
/// # Arguments
///
/// - `bool` - Whether `RateLimit-*` headers should be emitted alongside `Retry-After`.
/// - `&[u8]` - Pre-baked frozen HTTP/1.1 `429` prefix matching `expected_limit`.
/// - `u64` - Expected quota limit matching `preformatted_limit`.
/// - `&str` - Preformatted decimal string for `expected_limit`.
/// - `&RateLimitDecision` - Throttled quota decision.
/// - `&'a mut [MaybeUninit<u8>; WIRE_429_STACK_BUF_LEN]` - Uninitialized stack output buffer.
///
/// # Returns
///
/// - `&'a [u8]` - Complete initialized HTTP/1.1 `429` wire slice inside `buf`.
#[inline]
pub(crate) fn format_rate_limit_429_wire_prefixed<'a>(
    include_headers: bool,
    prebuilt_prefix: &[u8],
    expected_limit: u64,
    preformatted_limit: &str,
    decision: &RateLimitDecision,
    buf: &'a mut [MaybeUninit<u8>; WIRE_429_STACK_BUF_LEN],
) -> &'a [u8] {
    if include_headers && decision.get_limit() != expected_limit {
        return format_rate_limit_429_wire(
            include_headers,
            expected_limit,
            preformatted_limit,
            decision,
            buf,
        );
    }
    let mut pos: usize = 0;
    push_wire_bytes(buf, &mut pos, prebuilt_prefix);
    if include_headers {
        push_u64_wire_bytes(buf, &mut pos, decision.get_remaining());
        push_wire_bytes(buf, &mut pos, WIRE_CRLF);
        push_wire_bytes(buf, &mut pos, WIRE_HDR_RESET);
        push_u64_wire_bytes(buf, &mut pos, decision.get_reset_after_secs());
        push_wire_bytes(buf, &mut pos, WIRE_CRLF);
        push_wire_bytes(buf, &mut pos, WIRE_HDR_RETRY_AFTER);
    }
    push_u64_wire_bytes(buf, &mut pos, decision.get_retry_after_secs());
    push_wire_bytes(buf, &mut pos, WIRE_CRLF);
    push_wire_bytes(buf, &mut pos, WIRE_429_TAIL);
    unsafe { from_raw_parts(buf.as_ptr().cast::<u8>(), pos) }
}

/// Formats a complete HTTP/1.1 `429 Too Many Requests` wire response onto `buf` without heap allocation.
///
/// # Arguments
///
/// - `bool` - Whether `RateLimit-*` headers should be emitted alongside `Retry-After`.
/// - `u64` - Expected quota limit matching `preformatted_limit`.
/// - `&str` - Preformatted decimal string for `expected_limit`.
/// - `&RateLimitDecision` - Throttled quota decision.
/// - `&'a mut [MaybeUninit<u8>; WIRE_429_STACK_BUF_LEN]` - Uninitialized stack output buffer.
///
/// # Returns
///
/// - `&'a [u8]` - Complete initialized HTTP/1.1 `429` wire slice inside `buf`.
#[inline]
pub(crate) fn format_rate_limit_429_wire<'a>(
    include_headers: bool,
    expected_limit: u64,
    preformatted_limit: &str,
    decision: &RateLimitDecision,
    buf: &'a mut [MaybeUninit<u8>; WIRE_429_STACK_BUF_LEN],
) -> &'a [u8] {
    let mut pos: usize = 0;
    push_wire_bytes(buf, &mut pos, WIRE_429_STATUS);
    if include_headers {
        push_wire_bytes(buf, &mut pos, WIRE_HDR_LIMIT);
        if decision.get_limit() == expected_limit {
            push_wire_bytes(buf, &mut pos, preformatted_limit.as_bytes());
        } else {
            push_u64_wire_bytes(buf, &mut pos, decision.get_limit());
        }
        push_wire_bytes(buf, &mut pos, WIRE_CRLF);
        push_wire_bytes(buf, &mut pos, WIRE_HDR_REMAINING);
        push_u64_wire_bytes(buf, &mut pos, decision.get_remaining());
        push_wire_bytes(buf, &mut pos, WIRE_CRLF);
        push_wire_bytes(buf, &mut pos, WIRE_HDR_RESET);
        push_u64_wire_bytes(buf, &mut pos, decision.get_reset_after_secs());
        push_wire_bytes(buf, &mut pos, WIRE_CRLF);
    }
    push_wire_bytes(buf, &mut pos, WIRE_HDR_RETRY_AFTER);
    push_u64_wire_bytes(buf, &mut pos, decision.get_retry_after_secs());
    push_wire_bytes(buf, &mut pos, WIRE_CRLF);
    push_wire_bytes(buf, &mut pos, WIRE_429_TAIL);
    unsafe { from_raw_parts(buf.as_ptr().cast::<u8>(), pos) }
}

/// Stashes a sync rejection in `ctx`, reusing any existing unique attribute slot in place on keep-alive.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `Option<RateLimitDecision>` - Optional HTTP/1.1 decision (`None` for H2/H3).
#[inline(always)]
pub(crate) fn stash_rate_limit_slot(ctx: &mut Context, decision: Option<RateLimitDecision>) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let slot_opt: Option<&mut ArcAnySendSync> = if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| {
                k.as_str() == ATTR_RATE_LIMIT_REJECTED_MAP_KEY
            })
            .map(|(_, v): (&String, &mut ArcAnySendSync)| v)
    } else {
        attrs.get_mut(ATTR_RATE_LIMIT_REJECTED_MAP_KEY)
    };
    if let Some(slot) = slot_opt
        && let Some(any_mut) = Arc::get_mut(slot)
        && let Some(existing) = any_mut.downcast_mut::<RateLimitStagedSlot>()
    {
        existing.pending = true;
        existing.decision = decision;
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(
        ATTR_RATE_LIMIT_REJECTED_MAP_KEY.to_owned(),
        Arc::new(RateLimitStagedSlot {
            pending: true,
            decision,
        }),
    );
}

/// Marks `ctx` as having a pre-populated `429` response ready for async flush in `RateLimitHook::handle`.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
#[inline(always)]
pub(crate) fn stash_rate_limit_rejected(ctx: &mut Context) {
    stash_rate_limit_slot(ctx, None);
}

/// Stashes a rejected [`RateLimitDecision`] for zero-allocation HTTP/1.1 stack wire flushing in `RateLimitHook::handle`.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `RateLimitDecision` - Throttled quota decision.
#[inline(always)]
pub(crate) fn stash_rate_limit_decision(ctx: &mut Context, decision: RateLimitDecision) {
    stash_rate_limit_slot(ctx, Some(decision));
}

/// Consumes any sync-rejection marker or HTTP/1.1 decision placed by `RateLimitHook::try_handle_sync`, retaining the slot for keep-alive reuse.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
///
/// # Returns
///
/// - `Option<Option<RateLimitDecision>>` - `None` when nothing was staged, `Some(Some(decision))` for HTTP/1.1 stack wire send, or `Some(None)` when `ctx.get_response()` is ready.
#[inline(always)]
pub(crate) fn take_rate_limit_staged(ctx: &mut Context) -> Option<Option<RateLimitDecision>> {
    if ctx.get_attributes().is_empty() {
        return None;
    }
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let slot: &mut ArcAnySendSync = if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| {
                k.as_str() == ATTR_RATE_LIMIT_REJECTED_MAP_KEY
            })
            .map(|(_, v): (&String, &mut ArcAnySendSync)| v)?
    } else {
        attrs.get_mut(ATTR_RATE_LIMIT_REJECTED_MAP_KEY)?
    };
    if let Some(any_mut) = Arc::get_mut(slot)
        && let Some(existing) = any_mut.downcast_mut::<RateLimitStagedSlot>()
        && existing.pending
    {
        existing.pending = false;
        return Some(existing.decision.take());
    }
    None
}
