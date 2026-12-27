use super::*;

/// Returns the calling thread's dedicated cache-line-isolated telemetry stripe index (`0..TELEMETRY_STRIPE_COUNT`).
///
/// # Returns
///
/// - `usize` - Thread-local stripe index.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn current_telemetry_stripe() -> usize {
    THREAD_TELEMETRY_STRIPE.with(|idx: &usize| *idx)
}

/// Returns the current Unix epoch timestamp in seconds using a monotonic anchor initialized once.
///
/// # Returns
///
/// - `u64` - Whole seconds elapsed since `1970-01-01T00:00:00Z`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn current_unix_secs() -> u64 {
    let anchor: &ClockAnchor = CLOCK_ANCHOR.get_or_init(|| {
        let unix_secs: u64 = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |dur: Duration| dur.as_secs());
        ClockAnchor {
            instant: Instant::now(),
            unix_secs,
        }
    });
    anchor
        .unix_secs
        .saturating_add(anchor.instant.elapsed().as_secs())
}

/// Maps a Hyperlane HTTP [`Method`] into its corresponding [`HTTP_SIG_METHOD_ANY`] bitmask flag.
///
/// # Arguments
///
/// - `&Method` - Incoming HTTP request method.
///
/// # Returns
///
/// - `u16` - Single-bit HTTP method flag.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn method_to_mask(method: &Method) -> u16 {
    match method {
        Method::Get => HTTP_SIG_METHOD_GET,
        Method::Post => HTTP_SIG_METHOD_POST,
        Method::Put => HTTP_SIG_METHOD_PUT,
        Method::Delete => HTTP_SIG_METHOD_DELETE,
        Method::Patch => HTTP_SIG_METHOD_PATCH,
        Method::Head => HTTP_SIG_METHOD_HEAD,
        Method::Options => HTTP_SIG_METHOD_OPTIONS,
        _ => HTTP_SIG_METHOD_OTHER,
    }
}

/// Returns the static uppercase HTTP method slice for standard methods without allocating.
///
/// # Arguments
///
/// - `&Method` - Incoming HTTP request method.
///
/// # Returns
///
/// - `Option<&'static str>` - Static uppercase method string, or `None` for custom methods.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn method_as_static_str(method: &Method) -> Option<&'static str> {
    match method {
        Method::Get => Some(METHOD_GET_STR),
        Method::Post => Some(METHOD_POST_STR),
        Method::Put => Some(METHOD_PUT_STR),
        Method::Delete => Some(METHOD_DELETE_STR),
        Method::Patch => Some(METHOD_PATCH_STR),
        Method::Head => Some(METHOD_HEAD_STR),
        Method::Options => Some(METHOD_OPTIONS_STR),
        _ => None,
    }
}

/// Compares two byte slices in constant time using 16-byte NEON/SSE2 SIMD with overlapping tail.
///
/// # Arguments
///
/// - `&[u8]` - First byte slice.
/// - `&[u8]` - Second byte slice.
///
/// # Returns
///
/// - `bool` - `true` when lengths and every byte match identically.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn constant_time_eq_simd(left: &[u8], right: &[u8]) -> bool {
    let len: usize = left.len();
    if len != right.len() {
        return false;
    }
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let lp: *const u8 = left.as_ptr();
        let rp: *const u8 = right.as_ptr();
        unsafe {
            let mut acc: uint8x16_t = vdupq_n_u8(0);
            let mut idx: usize = 0;
            loop {
                let a: uint8x16_t = vld1q_u8(lp.add(idx));
                let b: uint8x16_t = vld1q_u8(rp.add(idx));
                acc = vorrq_u8(acc, veorq_u8(a, b));
                if idx + 16 >= len {
                    break;
                }
                idx += 16;
                if idx + 16 > len {
                    idx = len - 16;
                }
            }
            return vmaxvq_u8(acc) == 0;
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let lp: *const u8 = left.as_ptr();
        let rp: *const u8 = right.as_ptr();
        unsafe {
            let mut acc: __m128i = _mm_setzero_si128();
            let mut idx: usize = 0;
            loop {
                let a: __m128i = _mm_loadu_si128(lp.add(idx).cast::<__m128i>());
                let b: __m128i = _mm_loadu_si128(rp.add(idx).cast::<__m128i>());
                acc = _mm_or_si128(acc, _mm_xor_si128(a, b));
                if idx + 16 >= len {
                    break;
                }
                idx += 16;
                if idx + 16 > len {
                    idx = len - 16;
                }
            }
            let eq_zero: __m128i = _mm_cmpeq_epi8(acc, _mm_setzero_si128());
            return _mm_movemask_epi8(eq_zero) == 0xFFFF;
        }
    }
    let mut diff: u8 = 0;
    let mut idx: usize = 0;
    while idx < len {
        diff |= left[idx] ^ right[idx];
        idx += 1;
    }
    diff == 0
}

/// Validates an RFC 8941 Structured Field dictionary key using 16-byte NEON/SSE2 SIMD with LUT fallback.
///
/// # Arguments
///
/// - `&str` - Candidate RFC 8941 key label.
///
/// # Returns
///
/// - `bool` - `true` when non-empty and conforming to `(lcalpha / "*") *(lcalpha / DIGIT / "_" / "-" / "." / "*")`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn is_valid_sf_key_simd(name: &str) -> bool {
    let bytes: &[u8] = name.as_bytes();
    let len: usize = bytes.len();
    if len == 0 {
        return false;
    }
    let first: u8 = bytes[0];
    if !((BYTE_LOWER_A..=BYTE_LOWER_Z).contains(&first) || first == BYTE_ASTERISK) {
        return false;
    }
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        unsafe {
            let vla: uint8x16_t = vdupq_n_u8(BYTE_LOWER_A);
            let vlz: uint8x16_t = vdupq_n_u8(BYTE_LOWER_Z);
            let v0: uint8x16_t = vdupq_n_u8(BYTE_ZERO);
            let v9: uint8x16_t = vdupq_n_u8(BYTE_NINE);
            let vunder: uint8x16_t = vdupq_n_u8(BYTE_UNDERSCORE);
            let vdash: uint8x16_t = vdupq_n_u8(BYTE_DASH);
            let vdot: uint8x16_t = vdupq_n_u8(BYTE_DOT);
            let vast: uint8x16_t = vdupq_n_u8(BYTE_ASTERISK);
            let mut idx: usize = 0;
            loop {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let alpha_ok: uint8x16_t = vandq_u8(vcgeq_u8(chunk, vla), vcleq_u8(chunk, vlz));
                let digit_ok: uint8x16_t = vandq_u8(vcgeq_u8(chunk, v0), vcleq_u8(chunk, v9));
                let punct_ok: uint8x16_t = vorrq_u8(
                    vorrq_u8(vceqq_u8(chunk, vunder), vceqq_u8(chunk, vdash)),
                    vorrq_u8(vceqq_u8(chunk, vdot), vceqq_u8(chunk, vast)),
                );
                let ok: uint8x16_t = vorrq_u8(alpha_ok, vorrq_u8(digit_ok, punct_ok));
                if vminvq_u8(ok) == 0 {
                    return false;
                }
                if idx + 16 >= len {
                    break;
                }
                idx += 16;
                if idx + 16 > len {
                    idx = len - 16;
                }
            }
        }
        return true;
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        unsafe {
            let vla: __m128i = _mm_set1_epi8(SSE2_BEFORE_LOWER_A);
            let vlz: __m128i = _mm_set1_epi8(SSE2_AFTER_LOWER_Z);
            let v0: __m128i = _mm_set1_epi8(SSE2_BEFORE_ZERO);
            let v9: __m128i = _mm_set1_epi8(SSE2_AFTER_NINE);
            let vunder: __m128i = _mm_set1_epi8(BYTE_UNDERSCORE as i8);
            let vdash: __m128i = _mm_set1_epi8(BYTE_DASH as i8);
            let vdot: __m128i = _mm_set1_epi8(BYTE_DOT as i8);
            let vast: __m128i = _mm_set1_epi8(BYTE_ASTERISK as i8);
            let mut idx: usize = 0;
            loop {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let alpha_ok: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(chunk, vla), _mm_cmplt_epi8(chunk, vlz));
                let digit_ok: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(chunk, v0), _mm_cmplt_epi8(chunk, v9));
                let punct_ok: __m128i = _mm_or_si128(
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, vunder), _mm_cmpeq_epi8(chunk, vdash)),
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, vdot), _mm_cmpeq_epi8(chunk, vast)),
                );
                let ok: __m128i = _mm_or_si128(alpha_ok, _mm_or_si128(digit_ok, punct_ok));
                if _mm_movemask_epi8(ok) != 0xFFFF {
                    return false;
                }
                if idx + 16 >= len {
                    break;
                }
                idx += 16;
                if idx + 16 > len {
                    idx = len - 16;
                }
            }
        }
        return true;
    }
    for &b in bytes {
        if !SF_KEY_CHAR_LUT[b as usize] {
            return false;
        }
    }
    true
}

/// Checks whether `value` is a safe unescaped RFC 8941 quoted string (`0x20..=0x7E`, excluding `"` and `\`).
///
/// # Arguments
///
/// - `&str` - Candidate RFC 8941 string parameter value.
///
/// # Returns
///
/// - `bool` - `true` when safe to embed directly in quotes without escaping or CRLF injection.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn is_safe_sf_string(value: &str) -> bool {
    for &b in value.as_bytes() {
        if !(0x20..=0x7E).contains(&b) || b == b'"' || b == b'\\' {
            return false;
        }
    }
    true
}

/// Validates an RFC 9421 component identifier (supported `@`-derived component or lowercase HTTP header name).
///
/// # Arguments
///
/// - `&str` - Candidate component identifier.
///
/// # Returns
///
/// - `bool` - `true` when valid per RFC 9421 §2.1 and §2.2.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn is_valid_component_id(name: &str) -> bool {
    if name.starts_with('@') {
        return matches!(
            name,
            COMPONENT_METHOD
                | COMPONENT_PATH
                | COMPONENT_AUTHORITY
                | COMPONENT_QUERY
                | COMPONENT_STATUS
        );
    }
    let bytes: &[u8] = name.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    for &b in bytes {
        let valid: bool = (BYTE_LOWER_A..=BYTE_LOWER_Z).contains(&b)
            || (BYTE_ZERO..=BYTE_NINE).contains(&b)
            || b == BYTE_DASH
            || b == BYTE_UNDERSCORE;
        if !valid {
            return false;
        }
    }
    true
}

/// Validates a segment-bounded path prefix starting with `'/'` and containing no ASCII control bytes.
///
/// # Arguments
///
/// - `&str` - Candidate path prefix.
///
/// # Returns
///
/// - `bool` - `true` when well-formed.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn is_valid_path_prefix(prefix: &str) -> bool {
    let bytes: &[u8] = prefix.as_bytes();
    if bytes.is_empty() || bytes[0] != b'/' {
        return false;
    }
    for &b in bytes {
        if b < 0x20 || b == 0x7F {
            return false;
        }
    }
    true
}

/// Normalizes a valid path prefix by trimming trailing slashes while preserving `"/"`.
///
/// # Arguments
///
/// - `&str` - Validated path prefix.
///
/// # Returns
///
/// - `Box<str>` - Normalized prefix string.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn normalize_prefix(prefix: &str) -> Box<str> {
    let trimmed: &str = prefix.trim_end_matches('/');
    if trimmed.is_empty() {
        ROOT_PATH.into()
    } else {
        trimmed.into()
    }
}

/// Checks whether normalized segment-bounded `prefix` matches request `path`.
///
/// # Arguments
///
/// - `&str` - Normalized path prefix (`"/"` or `"/api/v1"`).
/// - `&str` - Incoming request path.
///
/// # Returns
///
/// - `bool` - `true` when `path` equals `prefix` or starts with `prefix` followed by `'/'`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn prefix_matches_path(prefix: &str, path: &str) -> bool {
    if prefix == ROOT_PATH {
        return true;
    }
    let pb: &[u8] = prefix.as_bytes();
    let tb: &[u8] = path.as_bytes();
    if tb.len() < pb.len() || &tb[..pb.len()] != pb {
        return false;
    }
    tb.len() == pb.len() || tb[pb.len()] == b'/'
}

/// Encodes `input` into padded standard Base64 directly into uninitialized stack memory `dst`.
///
/// # Arguments
///
/// - `&[u8]` - Raw input bytes (length must satisfy `((input.len() + 2) / 3) * 4 <= dst.len()`).
/// - `&'a mut [MaybeUninit<u8>]` - Stack destination slice.
///
/// # Returns
///
/// - `&'a str` - Borrowed ASCII Base64 slice backed by `dst`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn base64_encode_into<'a>(input: &[u8], dst: &'a mut [MaybeUninit<u8>]) -> &'a str {
    let len: usize = input.len();
    let mut in_idx: usize = 0;
    let mut out_idx: usize = 0;
    while in_idx + 3 <= len {
        let b0: usize = usize::from(input[in_idx]);
        let b1: usize = usize::from(input[in_idx + 1]);
        let b2: usize = usize::from(input[in_idx + 2]);
        dst[out_idx].write(BASE64_ALPHABET[b0 >> 2]);
        dst[out_idx + 1].write(BASE64_ALPHABET[((b0 & 0x03) << 4) | (b1 >> 4)]);
        dst[out_idx + 2].write(BASE64_ALPHABET[((b1 & 0x0F) << 2) | (b2 >> 6)]);
        dst[out_idx + 3].write(BASE64_ALPHABET[b2 & 0x3F]);
        in_idx += 3;
        out_idx += 4;
    }
    let rem: usize = len - in_idx;
    if rem == 1 {
        let b0: usize = usize::from(input[in_idx]);
        dst[out_idx].write(BASE64_ALPHABET[b0 >> 2]);
        dst[out_idx + 1].write(BASE64_ALPHABET[(b0 & 0x03) << 4]);
        dst[out_idx + 2].write(BYTE_BASE64_PAD);
        dst[out_idx + 3].write(BYTE_BASE64_PAD);
        out_idx += 4;
    } else if rem == 2 {
        let b0: usize = usize::from(input[in_idx]);
        let b1: usize = usize::from(input[in_idx + 1]);
        dst[out_idx].write(BASE64_ALPHABET[b0 >> 2]);
        dst[out_idx + 1].write(BASE64_ALPHABET[((b0 & 0x03) << 4) | (b1 >> 4)]);
        dst[out_idx + 2].write(BASE64_ALPHABET[(b1 & 0x0F) << 2]);
        dst[out_idx + 3].write(BYTE_BASE64_PAD);
        out_idx += 4;
    }
    // SAFETY: `dst[..out_idx]` was completely initialized with valid ASCII Base64 bytes above.
    unsafe {
        let slice_bytes: &[u8] = slice::from_raw_parts(dst.as_ptr().cast::<u8>(), out_idx);
        from_utf8_unchecked(slice_bytes)
    }
}

/// Decodes a standard Base64 ASCII slice directly into a stack buffer without heap allocation.
///
/// # Arguments
///
/// - `&[u8]` - Base64-encoded ASCII bytes.
/// - `&mut [MaybeUninit<u8>; MAX_RAW_SIGNATURE_LEN]` - Uninitialized stack destination buffer.
///
/// # Returns
///
/// - `Option<usize>` - Decoded raw byte count on success, or `None` when malformed or oversized.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn base64_decode_into(
    input: &[u8],
    dst: &mut [MaybeUninit<u8>; MAX_RAW_SIGNATURE_LEN],
) -> Option<usize> {
    let len: usize = input.len();
    if len == 0 || (len & 3) != 0 {
        return None;
    }
    let max_out: usize = (len / 4) * 3;
    if max_out > MAX_RAW_SIGNATURE_LEN {
        return None;
    }
    let mut in_idx: usize = 0;
    let mut out_idx: usize = 0;
    while in_idx < len {
        let c0: u8 = BASE64_DECODE_LUT[input[in_idx] as usize];
        let c1: u8 = BASE64_DECODE_LUT[input[in_idx + 1] as usize];
        if (c0 | c1) == 0xFF {
            return None;
        }
        let b2_raw: u8 = input[in_idx + 2];
        let b3_raw: u8 = input[in_idx + 3];
        let is_last: bool = in_idx + 4 == len;
        if b2_raw == BYTE_BASE64_PAD {
            if !is_last || b3_raw != BYTE_BASE64_PAD {
                return None;
            }
            dst[out_idx].write((c0 << 2) | (c1 >> 4));
            out_idx += 1;
            return Some(out_idx);
        }
        let c2: u8 = BASE64_DECODE_LUT[b2_raw as usize];
        if c2 == 0xFF {
            return None;
        }
        if b3_raw == BYTE_BASE64_PAD {
            if !is_last {
                return None;
            }
            dst[out_idx].write((c0 << 2) | (c1 >> 4));
            dst[out_idx + 1].write((c1 << 4) | (c2 >> 2));
            out_idx += 2;
            return Some(out_idx);
        }
        let c3: u8 = BASE64_DECODE_LUT[b3_raw as usize];
        if c3 == 0xFF {
            return None;
        }
        dst[out_idx].write((c0 << 2) | (c1 >> 4));
        dst[out_idx + 1].write((c1 << 4) | (c2 >> 2));
        dst[out_idx + 2].write((c2 << 6) | c3);
        out_idx += 3;
        in_idx += 4;
    }
    Some(out_idx)
}

/// Formats an unsigned 64-bit integer into decimal ASCII inside a 20-byte stack buffer.
///
/// # Arguments
///
/// - `u64` - Integer value to format.
/// - `&mut [MaybeUninit<u8>; 20]` - Uninitialized 20-byte stack buffer.
///
/// # Returns
///
/// - `&str` - Borrowed decimal ASCII string slice backed by `dst`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn format_u64_into(mut value: u64, dst: &mut [MaybeUninit<u8>; 20]) -> &str {
    let mut pos: usize = 20;
    loop {
        pos -= 1;
        dst[pos].write(BYTE_ZERO + (value % 10) as u8);
        value /= 10;
        if value == 0 {
            break;
        }
    }
    // SAFETY: `dst[pos..20]` was initialized with ASCII digit bytes above.
    unsafe {
        let ptr: *const u8 = dst.as_ptr().cast::<u8>().add(pos);
        from_utf8_unchecked(slice::from_raw_parts(ptr, 20 - pos))
    }
}

/// Computes a 64-bit `XxHash3_64` anti-replay fingerprint for `(key_id, nonce)`.
///
/// # Arguments
///
/// - `&str` - Signing key identifier.
/// - `&str` - Request nonce string.
///
/// # Returns
///
/// - `u64` - 64-bit domain-separated fingerprint.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn nonce_fingerprint(key_id: &str, nonce: &str) -> u64 {
    let mut hasher: XxHash3_64 = XxHash3_64::default();
    hasher.write(&0x9421_CAFE_BABE_1337u64.to_le_bytes());
    hasher.write(key_id.as_bytes());
    hasher.write(&[0u8]);
    hasher.write(nonce.as_bytes());
    hasher.finish()
}

/// Records `byte` into a 256-bit prefilter bitset.
///
/// # Arguments
///
/// - `&mut [u64; 4]` - Destination bitset.
/// - `u8` - Byte value to mark.
#[inline(always)]
pub(crate) fn prefix_mask_insert(mask: &mut [u64; 4], byte: u8) {
    mask[usize::from(byte >> 6)] |= 1u64 << u32::from(byte & 63);
}

/// Reports whether `byte` is set in a 256-bit prefilter bitset.
///
/// # Arguments
///
/// - `&[u64; 4]` - Prefilter bitset.
/// - `u8` - Byte value to query.
///
/// # Returns
///
/// - `bool` - `true` when set.
#[inline(always)]
pub(crate) fn prefix_mask_contains(mask: &[u64; 4], byte: u8) -> bool {
    ((mask[usize::from(byte >> 6)] >> u32::from(byte & 63)) & 1) != 0
}

/// Extracts `signature-input` and `signature` last header values in a single pass for compact maps.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Request headers map.
///
/// # Returns
///
/// - `(Option<&'a str>, Option<&'a str>)` - `(signature_input, signature)` header slices.
#[inline]
pub(crate) fn extract_sig_headers_fast<'a>(
    headers: &'a RequestHeaders,
) -> (Option<&'a str>, Option<&'a str>) {
    if headers.is_empty() {
        return (None, None);
    }
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        let mut sig_input: Option<&'a str> = None;
        let mut sig: Option<&'a str> = None;
        for (k, v) in headers.iter() {
            match k.len() {
                15 if k.as_str() == HEADER_SIGNATURE_INPUT => {
                    sig_input = v.back().map(String::as_str);
                }
                9 if k.as_str() == HEADER_SIGNATURE => {
                    sig = v.back().map(String::as_str);
                }
                _ => {}
            }
        }
        return (sig_input, sig);
    }
    (
        get_request_header_last(headers, HEADER_SIGNATURE_INPUT),
        get_request_header_last(headers, HEADER_SIGNATURE),
    )
}

/// Upserts a lowercase response header in place reusing `String` capacity and bypassing SipHash on compact maps.
///
/// # Arguments
///
/// - `&mut ResponseHeaders` - Mutable response headers map.
/// - `&str` - Lowercase header name.
/// - `&str` - New header value.
#[inline]
pub(crate) fn set_response_header_reusing_slot(
    headers: &mut ResponseHeaders,
    name: &str,
    value: &str,
) {
    let existing: Option<&mut VecDeque<String>> = if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        let mut hit: Option<&mut VecDeque<String>> = None;
        for (k, v) in headers.iter_mut() {
            if k.as_str() == name {
                hit = Some(v);
                break;
            }
        }
        hit
    } else {
        headers.get_mut(name)
    };
    if let Some(queue) = existing {
        if let Some(first) = queue.front_mut() {
            first.clear();
            first.push_str(value);
            queue.truncate(1);
        } else {
            queue.push_back(value.to_owned());
        }
        return;
    }
    let mut queue: VecDeque<String> = VecDeque::with_capacity(1);
    queue.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = headers.insert(name.to_owned(), queue);
}

/// Reads the stashed [`VerifiedHttpSignature`] from `ctx` without formatting the map key.
///
/// # Arguments
///
/// - `&Context` - Active request context.
///
/// # Returns
///
/// - `Option<VerifiedHttpSignature>` - Cloned verified signature metadata if present.
#[inline]
pub(crate) fn read_verified_attr_fast(ctx: &Context) -> Option<VerifiedHttpSignature> {
    let attrs: &HashMap<String, ArcAnySendSync> = ctx.get_attributes();
    if attrs.is_empty() {
        return None;
    }
    let found: Option<&ArcAnySendSync> = if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        let mut hit: Option<&ArcAnySendSync> = None;
        for (k, v) in attrs.iter() {
            if k.as_str() == ATTR_MAP_KEY_VERIFIED {
                hit = Some(v);
                break;
            }
        }
        hit
    } else {
        attrs.get(ATTR_MAP_KEY_VERIFIED)
    };
    found.and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<VerifiedHttpSignature>().cloned())
}

/// Stores `verified` in `ctx`, reusing the keep-alive `Arc<VerifiedHttpSignature>` slot and internal buffers in place.
///
/// # Arguments
///
/// - `&mut Context` - Mutable request context.
/// - `&VerifiedHttpSignature` - Verified signature metadata to store.
#[inline]
pub(crate) fn store_verified_attr_reusing_slot(
    ctx: &mut Context,
    verified: &VerifiedHttpSignature,
) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let existing: Option<&mut ArcAnySendSync> = if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        let mut hit: Option<&mut ArcAnySendSync> = None;
        for (k, v) in attrs.iter_mut() {
            if k.as_str() == ATTR_MAP_KEY_VERIFIED {
                hit = Some(v);
                break;
            }
        }
        hit
    } else {
        attrs.get_mut(ATTR_MAP_KEY_VERIFIED)
    };
    if let Some(slot) = existing {
        if let Some(prev) = Arc::get_mut(slot)
            .and_then(|u: &mut (dyn Any + Send + Sync)| u.downcast_mut::<VerifiedHttpSignature>())
        {
            let VerifiedHttpSignature {
                label,
                key_id,
                algorithm,
                created,
                expires,
                nonce,
                covered_components,
            } = prev;
            label.clear();
            label.push_str(verified.get_label());
            key_id.clear();
            key_id.push_str(verified.get_key_id());
            *algorithm = verified.get_algorithm();
            *created = verified.get_created();
            *expires = verified.get_expires();
            match verified.get_nonce().as_deref() {
                Some(n) => {
                    if let Some(existing_n) = nonce.as_mut() {
                        existing_n.clear();
                        existing_n.push_str(n);
                    } else {
                        *nonce = Some(n.to_owned());
                    }
                }
                None => {
                    *nonce = None;
                }
            }
            let src_comps: &[String] = verified.get_covered_components().as_slice();
            let shared_len: usize = covered_components.len().min(src_comps.len());
            let mut idx: usize = 0;
            while idx < shared_len {
                covered_components[idx].clear();
                covered_components[idx].push_str(src_comps[idx].as_str());
                idx += 1;
            }
            covered_components.truncate(src_comps.len());
            while idx < src_comps.len() {
                covered_components.push(src_comps[idx].clone());
                idx += 1;
            }
            return;
        }
        *slot = Arc::new(verified.clone());
        return;
    }
    let _: Option<ArcAnySendSync> =
        attrs.insert(ATTR_MAP_KEY_VERIFIED.to_owned(), Arc::new(verified.clone()));
}

/// Copies `src` into a pre-sized stack buffer without bounds branching, advancing `pos`.
///
/// # Arguments
///
/// - `&mut [MaybeUninit<u8>]` - Destination stack buffer with verified remaining capacity.
/// - `&mut usize` - Current cursor position.
/// - `&[u8]` - Source bytes to append.
#[inline(always)]
pub(crate) fn write_stack_bytes(buf: &mut [MaybeUninit<u8>], pos: &mut usize, src: &[u8]) {
    let start: usize = *pos;
    // SAFETY: Caller pre-verified total serialized length fits inside `buf.len()`.
    unsafe {
        copy_nonoverlapping(
            src.as_ptr(),
            buf.as_mut_ptr().cast::<u8>().add(start),
            src.len(),
        );
    }
    *pos = start + src.len();
}

/// Finds the Base64 payload of label `target_label` inside an RFC 9421 `Signature` dictionary header.
///
/// # Arguments
///
/// - `&'a str` - Raw `Signature` header value (`sig1=:...:, sig2=:...:`).
/// - `&str` - Dictionary label to locate.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed Base64 content between `:...:`, if found and well-formed.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_signature_b64<'a>(sig_header: &'a str, target_label: &str) -> Option<&'a str> {
    let hb: &[u8] = sig_header.as_bytes();
    let lb: &[u8] = target_label.as_bytes();
    let ll: usize = lb.len();
    if hb.len() >= ll + 3
        && &hb[..ll] == lb
        && hb[ll] == b'='
        && hb[ll + 1] == b':'
        && hb[hb.len() - 1] == b':'
        && !hb[ll + 2..hb.len() - 1].contains(&b',')
    {
        return Some(&sig_header[ll + 2..hb.len() - 1]);
    }
    for raw_member in sig_header.split(',') {
        let member: &str = raw_member.trim();
        let Some((lbl, rest)) = member.split_once('=') else {
            continue;
        };
        if lbl.trim() != target_label {
            continue;
        }
        let val: &str = rest.trim();
        let inner: &str = val.strip_prefix(':')?.strip_suffix(':')?;
        return Some(inner);
    }
    None
}

/// Splits an RFC 9421 `Signature-Input` header into top-level dictionary member slices without allocating.
///
/// Respects double-quoted strings and parenthesized inner lists so commas inside quotes do not split members.
///
/// # Arguments
///
/// - `&'a str` - Raw `Signature-Input` header value.
/// - `&mut [&'a str; 8]` - Stack destination array receiving up to 8 member slices.
///
/// # Returns
///
/// - `usize` - Number of non-empty members written into `out`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn split_signature_input_members<'a>(header: &'a str, out: &mut [&'a str; 8]) -> usize {
    let bytes: &[u8] = header.as_bytes();
    let len: usize = bytes.len();
    let mut in_quotes: bool = false;
    let mut paren_depth: usize = 0;
    let mut start: usize = 0;
    let mut count: usize = 0;
    let mut idx: usize = 0;
    while idx < len {
        let b: u8 = bytes[idx];
        if b == b'"' {
            in_quotes = !in_quotes;
        } else if !in_quotes {
            if b == b'(' {
                paren_depth += 1;
            } else if b == b')' {
                paren_depth = paren_depth.saturating_sub(1);
            } else if b == b',' && paren_depth == 0 {
                let piece: &str = header[start..idx].trim();
                if !piece.is_empty() && count < 8 {
                    out[count] = piece;
                    count += 1;
                }
                start = idx + 1;
            }
        }
        idx += 1;
    }
    let tail: &str = header[start..len].trim();
    if !tail.is_empty() && count < 8 {
        out[count] = tail;
        count += 1;
    }
    count
}

/// Parses a single RFC 9421 `Signature-Input` dictionary member into zero-copy slices.
///
/// # Arguments
///
/// - `&'a str` - One trimmed `Signature-Input` dictionary member (`label=(...);keyid="...";...`).
///
/// # Returns
///
/// - `Option<ParsedSignatureInput<'a>>` - Parsed member metadata, or `None` if malformed.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn parse_signature_input_member<'a>(entry: &'a str) -> Option<ParsedSignatureInput<'a>> {
    let (label_raw, value_raw): (&str, &str) = entry.split_once('=')?;
    let label: &str = label_raw.trim();
    if !is_valid_sf_key_simd(label) {
        return None;
    }
    let signature_params_value: &str = value_raw.trim();
    let after_open: &str = signature_params_value.strip_prefix('(')?;
    let close_pos: usize = after_open.find(')')?;
    let components_raw: &str = &after_open[..close_pos];
    let params_str: &str = &after_open[close_pos + 1..];
    let mut key_id: Option<&str> = None;
    let mut alg: Option<&str> = None;
    let mut created: Option<u64> = None;
    let mut expires: Option<u64> = None;
    let mut nonce: Option<&str> = None;
    if !params_str.is_empty() {
        let rest: &str = params_str.strip_prefix(';')?;
        for param in rest.split(';') {
            let trimmed: &str = param.trim();
            let (k_raw, v_raw): (&str, &str) = trimmed.split_once('=')?;
            let k: &str = k_raw.trim();
            let v: &str = v_raw.trim();
            match k {
                PARAM_KEYID => {
                    let unquoted: &str = v
                        .strip_prefix(CHAR_DOUBLE_QUOTE)?
                        .strip_suffix(CHAR_DOUBLE_QUOTE)?;
                    if unquoted.is_empty() || !is_safe_sf_string(unquoted) {
                        return None;
                    }
                    key_id = Some(unquoted);
                }
                PARAM_ALG => {
                    let unquoted: &str = v
                        .strip_prefix(CHAR_DOUBLE_QUOTE)?
                        .strip_suffix(CHAR_DOUBLE_QUOTE)?;
                    alg = Some(unquoted);
                }
                PARAM_CREATED => {
                    created = Some(v.parse::<u64>().ok()?);
                }
                PARAM_EXPIRES => {
                    expires = Some(v.parse::<u64>().ok()?);
                }
                PARAM_NONCE => {
                    let unquoted: &str = v
                        .strip_prefix(CHAR_DOUBLE_QUOTE)?
                        .strip_suffix(CHAR_DOUBLE_QUOTE)?;
                    if unquoted.is_empty() || !is_safe_sf_string(unquoted) {
                        return None;
                    }
                    nonce = Some(unquoted);
                }
                _ => {}
            }
        }
    }
    let resolved_key_id: &str = key_id?;
    Some(ParsedSignatureInput {
        label,
        components_raw,
        signature_params_value,
        key_id: resolved_key_id,
        alg,
        created,
        expires,
        nonce,
    })
}

/// Parses quoted RFC 9421 component identifiers inside `(...)` into a fixed stack array.
///
/// # Arguments
///
/// - `&'a str` - Raw contents inside `Signature-Input` component parentheses.
/// - `&mut [&'a str; MAX_COVERED_COMPONENTS]` - Stack destination array.
///
/// # Returns
///
/// - `Option<usize>` - Number of covered components parsed, or `None` when malformed or exceeding cap.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn parse_covered_components<'a>(
    components_raw: &'a str,
    out: &mut [&'a str; MAX_COVERED_COMPONENTS],
) -> Option<usize> {
    let mut count: usize = 0;
    for token in components_raw.split_ascii_whitespace() {
        let comp: &str = token
            .strip_prefix(CHAR_DOUBLE_QUOTE)?
            .strip_suffix(CHAR_DOUBLE_QUOTE)?;
        if !is_valid_component_id(comp) || count >= MAX_COVERED_COMPONENTS {
            return None;
        }
        out[count] = comp;
        count += 1;
    }
    Some(count)
}

/// Appends `bytes` into the stack canonical signature-base buffer, spilling to `heap` only past 2048 bytes.
///
/// # Arguments
///
/// - `&mut [MaybeUninit<u8>; STACK_SIGNATURE_BASE_CAP]` - Primary stack buffer.
/// - `&mut usize` - Current initialized byte count in `stack`.
/// - `&mut Option<SignatureBaseStorage>` - Lazy heap spill storage when length exceeds `STACK_SIGNATURE_BASE_CAP`.
/// - `&[u8]` - Bytes to append.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn append_base_bytes(
    stack: &mut [MaybeUninit<u8>; STACK_SIGNATURE_BASE_CAP],
    stack_len: &mut usize,
    heap: &mut Option<SignatureBaseStorage>,
    bytes: &[u8],
) {
    if let Some(buf) = heap.as_mut() {
        buf.extend_from_slice(bytes);
        return;
    }
    let next_len: usize = *stack_len + bytes.len();
    if next_len <= STACK_SIGNATURE_BASE_CAP {
        // SAFETY: `next_len <= STACK_SIGNATURE_BASE_CAP` guarantees non-overlapping destination bounds.
        unsafe {
            copy_nonoverlapping(
                bytes.as_ptr(),
                stack.as_mut_ptr().cast::<u8>().add(*stack_len),
                bytes.len(),
            );
        }
        *stack_len = next_len;
        return;
    }
    let mut vec_buf: SignatureBaseStorage = Vec::with_capacity(next_len);
    // SAFETY: `stack[..*stack_len]` was initialized by prior writes.
    unsafe {
        let existing: &[u8] = slice::from_raw_parts(stack.as_ptr().cast::<u8>(), *stack_len);
        vec_buf.extend_from_slice(existing);
    }
    vec_buf.extend_from_slice(bytes);
    *heap = Some(vec_buf);
}

/// Borrows the final assembled signature-base byte slice from either `heap` or `stack[..stack_len]`.
///
/// # Arguments
///
/// - `&'a [MaybeUninit<u8>; STACK_SIGNATURE_BASE_CAP]` - Stack buffer.
/// - `usize` - Number of initialized bytes in `stack`.
/// - `&'a Option<SignatureBaseStorage>` - Optional heap spill buffer.
///
/// # Returns
///
/// - `&'a [u8]` - Contiguous canonical RFC 9421 signature-base bytes.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn signature_base_slice<'a>(
    stack: &'a [MaybeUninit<u8>; STACK_SIGNATURE_BASE_CAP],
    stack_len: usize,
    heap: &'a Option<SignatureBaseStorage>,
) -> &'a [u8] {
    if let Some(buf) = heap.as_ref() {
        return buf.as_slice();
    }
    // SAFETY: `stack[..stack_len]` was initialized by `append_base_bytes`.
    unsafe { slice::from_raw_parts(stack.as_ptr().cast::<u8>(), stack_len) }
}

/// Appends one canonical RFC 9421 component line `"<name>": <value>\n` for a request message.
///
/// # Arguments
///
/// - `&Request` - Incoming Hyperlane request.
/// - `&str` - Validated RFC 9421 component identifier.
/// - `&mut [MaybeUninit<u8>; STACK_SIGNATURE_BASE_CAP]` - Stack signature-base buffer.
/// - `&mut usize` - Current stack byte count.
/// - `&mut Option<SignatureBaseStorage>` - Optional heap spill storage.
///
/// # Returns
///
/// - `bool` - `true` when the component resolved and was appended, `false` when absent.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn append_request_component_line(
    request: &Request,
    comp: &str,
    stack: &mut [MaybeUninit<u8>; STACK_SIGNATURE_BASE_CAP],
    stack_len: &mut usize,
    heap: &mut Option<SignatureBaseStorage>,
) -> bool {
    append_base_bytes(stack, stack_len, heap, b"\"");
    append_base_bytes(stack, stack_len, heap, comp.as_bytes());
    append_base_bytes(stack, stack_len, heap, b"\": ");
    match comp {
        COMPONENT_METHOD => {
            if let Some(static_method) = method_as_static_str(request.get_method()) {
                append_base_bytes(stack, stack_len, heap, static_method.as_bytes());
            } else {
                let method_str: String = request.get_method().to_string();
                append_base_bytes(stack, stack_len, heap, method_str.as_bytes());
            }
        }
        COMPONENT_PATH => {
            let path: &str = request.get_path().as_str();
            let resolved: &str = if path.is_empty() { ROOT_PATH } else { path };
            append_base_bytes(stack, stack_len, heap, resolved.as_bytes());
        }
        COMPONENT_AUTHORITY => {
            let headers: &RequestHeaders = request.get_headers();
            let Some(host_vals) = headers.get(HEADER_HOST) else {
                return false;
            };
            let Some(host) = host_vals.back() else {
                return false;
            };
            append_base_bytes(stack, stack_len, heap, host.trim().as_bytes());
        }
        COMPONENT_QUERY => {
            append_base_bytes(stack, stack_len, heap, b"?");
            let querys: &HashMapXxHash3_64<String, VecDeque<String>> = request.get_querys();
            if !querys.is_empty() {
                let mut pairs: Vec<(&str, &str)> = Vec::with_capacity(querys.len());
                for (k, vals) in querys {
                    for v in vals {
                        pairs.push((k.as_str(), v.as_str()));
                    }
                }
                pairs.sort_unstable();
                let mut first: bool = true;
                for (k, v) in pairs {
                    if !first {
                        append_base_bytes(stack, stack_len, heap, b"&");
                    }
                    first = false;
                    append_base_bytes(stack, stack_len, heap, k.as_bytes());
                    append_base_bytes(stack, stack_len, heap, b"=");
                    append_base_bytes(stack, stack_len, heap, v.as_bytes());
                }
            }
        }
        COMPONENT_STATUS => {
            return false;
        }
        header_name => {
            let headers: &RequestHeaders = request.get_headers();
            let Some(vals) = headers.get(header_name) else {
                return false;
            };
            if vals.is_empty() {
                return false;
            }
            let mut first: bool = true;
            for val in vals {
                if !first {
                    append_base_bytes(stack, stack_len, heap, b", ");
                }
                first = false;
                append_base_bytes(stack, stack_len, heap, val.trim().as_bytes());
            }
        }
    }
    append_base_bytes(stack, stack_len, heap, b"\n");
    true
}

/// Appends one canonical RFC 9421 component line `"<name>": <value>\n` for a response message.
///
/// # Arguments
///
/// - `&Response` - Outgoing Hyperlane response.
/// - `&str` - Validated RFC 9421 component identifier.
/// - `&mut [MaybeUninit<u8>; STACK_SIGNATURE_BASE_CAP]` - Stack signature-base buffer.
/// - `&mut usize` - Current stack byte count.
/// - `&mut Option<SignatureBaseStorage>` - Optional heap spill storage.
///
/// # Returns
///
/// - `bool` - `true` when the component resolved and was appended, `false` when absent.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn append_response_component_line(
    response: &Response,
    comp: &str,
    stack: &mut [MaybeUninit<u8>; STACK_SIGNATURE_BASE_CAP],
    stack_len: &mut usize,
    heap: &mut Option<SignatureBaseStorage>,
) -> bool {
    append_base_bytes(stack, stack_len, heap, b"\"");
    append_base_bytes(stack, stack_len, heap, comp.as_bytes());
    append_base_bytes(stack, stack_len, heap, b"\": ");
    if comp == COMPONENT_STATUS {
        let mut num_buf: [MaybeUninit<u8>; 20] = [const { MaybeUninit::uninit() }; 20];
        let code_str: &str = format_u64_into(response.get_status_code() as u64, &mut num_buf);
        append_base_bytes(stack, stack_len, heap, code_str.as_bytes());
        append_base_bytes(stack, stack_len, heap, b"\n");
        return true;
    }
    if comp.starts_with('@') {
        return false;
    }
    let headers: &ResponseHeaders = response.get_headers();
    let Some(vals) = headers.get(comp) else {
        return false;
    };
    if vals.is_empty() {
        return false;
    }
    let mut first: bool = true;
    for val in vals {
        if !first {
            append_base_bytes(stack, stack_len, heap, b", ");
        }
        first = false;
        append_base_bytes(stack, stack_len, heap, val.trim().as_bytes());
    }
    append_base_bytes(stack, stack_len, heap, b"\n");
    true
}

/// Borrows the last value of lowercase request header `name` without allocation.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Request header map.
/// - `&str` - Lowercase header name.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed last header value, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn get_request_header_last<'a>(
    headers: &'a RequestHeaders,
    name: &str,
) -> Option<&'a str> {
    headers
        .get(name)
        .and_then(|vals: &VecDeque<String>| vals.back())
        .map(String::as_str)
}

/// Records a pending rejection reason into a keep-alive reusable [`Context`] attribute slot.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `HttpSignatureRejectReason` - Rejection reason to emit in `HttpSignaturesRequestHook::handle`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn store_pending_reject(ctx: &mut Context, reason: HttpSignatureRejectReason) {
    let code: u8 = reason.to_code();
    if let Some(existing) = ctx
        .get_attributes()
        .get(ATTR_PENDING_REJECT_KEY)
        .and_then(|slot: &ArcAnySendSync| slot.downcast_ref::<PendingRejectSlot>())
    {
        existing.reason_code.store(code, Ordering::Relaxed);
        return;
    }
    let _: Option<ArcAnySendSync> = ctx.get_mut_attributes().insert(
        ATTR_PENDING_REJECT_KEY.to_owned(),
        Arc::new(PendingRejectSlot {
            reason_code: AtomicU8::new(code),
        }),
    );
}

/// Consumes any staged rejection reason from `ctx` while retaining the slot for keep-alive reuse.
///
/// # Arguments
///
/// - `&Context` - Active request context.
///
/// # Returns
///
/// - `Option<HttpSignatureRejectReason>` - Pending rejection reason, if staged.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn take_pending_reject(ctx: &Context) -> Option<HttpSignatureRejectReason> {
    let slot: &PendingRejectSlot = ctx
        .get_attributes()
        .get(ATTR_PENDING_REJECT_KEY)
        .and_then(|entry: &ArcAnySendSync| entry.downcast_ref::<PendingRejectSlot>())?;
    let code: u8 = slot.reason_code.swap(REJECT_CODE_NONE, Ordering::Relaxed);
    HttpSignatureRejectReason::from_code(code)
}
