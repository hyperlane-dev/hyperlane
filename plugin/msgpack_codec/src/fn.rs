use super::*;

/// Returns the calling thread's stable cache-line-isolated telemetry stripe index (`0..32`).
///
/// # Returns
///
/// - `usize` - Telemetry stripe index.
#[inline(always)]
pub(crate) fn current_telemetry_stripe() -> usize {
    TELEMETRY_STRIPE_INDEX.with(|idx: &usize| *idx)
}

/// Finds the first offset of `needle` inside `bytes` using 16-byte NEON/SSE2, 8-byte SWAR, or scalar scanning.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
/// - `u8` - Target delimiter byte.
///
/// # Returns
///
/// - `Option<usize>` - Byte offset of the first matching byte, or `None`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_byte_simd(bytes: &[u8], needle: u8) -> Option<usize> {
    let len: usize = bytes.len();
    let mut idx: usize = 0;
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on aarch64 and every 16-byte load stays within `0..len`.
        unsafe {
            let vneedle: uint8x16_t = vdupq_n_u8(needle);
            loop {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let eq: uint8x16_t = vceqq_u8(chunk, vneedle);
                if vmaxvq_u8(eq) != 0 {
                    let nibbles: u64 = vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(eq), 4)),
                        0,
                    );
                    return Some(idx + ((nibbles.trailing_zeros() as usize) >> 2));
                }
                if idx + 16 >= len {
                    return None;
                }
                idx += 16;
                if idx + 16 > len {
                    idx = len - 16;
                }
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on x86_64 and every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let vneedle: __m128i = _mm_set1_epi8(needle as i8);
            loop {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let mask: i32 = _mm_movemask_epi8(_mm_cmpeq_epi8(chunk, vneedle));
                if mask != 0 {
                    return Some(idx + (mask.trailing_zeros() as usize));
                }
                if idx + 16 >= len {
                    return None;
                }
                idx += 16;
                if idx + 16 > len {
                    idx = len - 16;
                }
            }
        }
    }
    if len >= 8 {
        let spread: u64 = SWAR_LO_ONES * u64::from(needle);
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: `len >= 8`; both unaligned 8-byte loads lie within `0..len`.
        unsafe {
            let w0: u64 = ptr.cast::<u64>().read_unaligned().to_le();
            let x0: u64 = w0 ^ spread;
            let h0: u64 = x0.wrapping_sub(SWAR_LO_ONES) & !x0 & SWAR_HI_BITS;
            if h0 != 0 {
                return Some((h0.trailing_zeros() as usize) >> 3);
            }
            if len > 8 {
                let tail_off: usize = len - 8;
                let w1: u64 = ptr.add(tail_off).cast::<u64>().read_unaligned().to_le();
                let x1: u64 = w1 ^ spread;
                let h1: u64 = x1.wrapping_sub(SWAR_LO_ONES) & !x1 & SWAR_HI_BITS;
                if h1 != 0 {
                    return Some(tail_off + ((h1.trailing_zeros() as usize) >> 3));
                }
            }
            return None;
        }
    }
    while idx < len {
        if bytes[idx] == needle {
            return Some(idx);
        }
        idx += 1;
    }
    None
}

/// Trims leading and trailing HTTP optional whitespace (`SP` / `HTAB`) from `bytes`.
///
/// # Arguments
///
/// - `&[u8]` - Raw byte slice.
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

/// Reports whether `value` contains only valid RFC 9110 HTTP header field-value bytes.
///
/// # Arguments
///
/// - `&str` - Candidate HTTP header value.
///
/// # Returns
///
/// - `bool` - `true` when non-empty and free of control bytes.
#[inline(always)]
pub(crate) fn is_valid_header_value(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b: u8| b == BYTE_TAB || (b >= BYTE_SPACE && b != BYTE_DEL))
}

/// Validates and normalizes a route prefix (must begin with `/`, contain no CTL/space, trims trailing `/`).
///
/// # Arguments
///
/// - `&str` - Raw route path prefix.
///
/// # Returns
///
/// - `Result<String, MsgPackCodecError>` - Normalized prefix or [`MsgPackCodecError::InvalidPathRule`].
pub(crate) fn normalize_route_prefix(raw: &str) -> Result<String, MsgPackCodecError> {
    let bytes: &[u8] = raw.as_bytes();
    let printable: bool = bytes.iter().all(|&b: &u8| b > BYTE_SPACE && b != BYTE_DEL);
    if bytes.is_empty() || bytes[0] != BYTE_SLASH || !printable {
        return Err(MsgPackCodecError::InvalidPathRule(raw.to_owned()));
    }
    let trimmed: &str = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        return Ok(ROOT_PATH.to_owned());
    }
    Ok(trimmed.to_owned())
}

/// Computes a 256-bit mixed prefilter bit index for a non-root `/`-anchored path (`len >= min_len`).
///
/// # Arguments
///
/// - `&[u8]` - Normalized path bytes.
/// - `usize` - Minimum byte length among guarded non-root rules.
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

/// Reports whether `path` matches normalized `prefix` on a segment boundary.
///
/// # Arguments
///
/// - `&str` - Incoming HTTP request path.
/// - `&str` - Normalized prefix starting with `/`.
///
/// # Returns
///
/// - `bool` - `true` when matched.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn matches_segment_prefix(path: &str, prefix: &str) -> bool {
    let pb: &[u8] = prefix.as_bytes();
    let plen: usize = pb.len();
    if plen == 1 {
        return true;
    }
    let bytes: &[u8] = path.as_bytes();
    if bytes.len() < plen {
        return false;
    }
    if bytes.len() > plen && bytes[plen] != BYTE_SLASH {
        return false;
    }
    if bytes[plen - 1] != pb[plen - 1] {
        return false;
    }
    &bytes[..plen] == pb
}

/// Compiles a user-facing [`MsgPackExtPolicy`] into an `O(1)` lookup [`CompiledExtPolicy`].
///
/// # Arguments
///
/// - `&MsgPackExtPolicy` - Raw extension policy.
///
/// # Returns
///
/// - `CompiledExtPolicy` - Compiled bitmask policy.
pub(crate) fn compile_ext_policy(policy: &MsgPackExtPolicy) -> CompiledExtPolicy {
    match policy {
        MsgPackExtPolicy::AllowAll => CompiledExtPolicy::AllowAll,
        MsgPackExtPolicy::RejectAll => CompiledExtPolicy::RejectAll,
        MsgPackExtPolicy::AllowList(allowed) => {
            let mut mask: [u64; 4] = [0u64; 4];
            for &code in allowed {
                let idx: usize = usize::from(code as u8);
                mask[idx >> 6] |= 1u64 << (idx & 63);
            }
            CompiledExtPolicy::Mask(mask)
        }
    }
}

/// Checks whether `ext_type` is permitted under `policy` in `O(1)`.
///
/// # Arguments
///
/// - `CompiledExtPolicy` - Active compiled extension policy.
/// - `i8` - Signed 8-bit MessagePack extension type code.
///
/// # Returns
///
/// - `bool` - `true` when allowed.
#[inline(always)]
pub(crate) fn ext_policy_allows(policy: CompiledExtPolicy, ext_type: i8) -> bool {
    match policy {
        CompiledExtPolicy::AllowAll => true,
        CompiledExtPolicy::RejectAll => false,
        CompiledExtPolicy::Mask(mask) => {
            let idx: usize = usize::from(ext_type as u8);
            (mask[idx >> 6] & (1u64 << (idx & 63))) != 0
        }
    }
}

/// Classifies an HTTP `Content-Type` header value as MessagePack, JSON, or Other without allocating.
///
/// # Arguments
///
/// - `&str` - Raw `Content-Type` header value.
///
/// # Returns
///
/// - `MediaKind` - Detected media kind.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn classify_content_type(raw: &str) -> MediaKind {
    let bytes: &[u8] = raw.as_bytes();
    let media_end: usize = find_byte_simd(bytes, BYTE_SEMICOLON).unwrap_or(bytes.len());
    let media: &[u8] = trim_ows(&bytes[..media_end]);
    match media.len() {
        16 if media.eq_ignore_ascii_case(MIME_APPLICATION_JSON.as_bytes()) => MediaKind::Json,
        19 if media.eq_ignore_ascii_case(MIME_APPLICATION_MSGPACK.as_bytes()) => MediaKind::MsgPack,
        21 if media.eq_ignore_ascii_case(MIME_APPLICATION_X_MSGPACK.as_bytes()) => {
            MediaKind::MsgPack
        }
        23 if media.eq_ignore_ascii_case(MIME_APPLICATION_VND_MSGPACK.as_bytes()) => {
            MediaKind::MsgPack
        }
        _ => MediaKind::Other,
    }
}

/// Parses an RFC 9110 `q=` quality parameter from media-range parameters into fixed-point `0..=1000`.
///
/// # Arguments
///
/// - `&[u8]` - Slice starting immediately after the first `;` parameter delimiter.
///
/// # Returns
///
/// - `u16` - Fixed-point quality weight in `0..=1000` (defaults to `1000` when no `q=` parameter appears).
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn parse_accept_q(mut params: &[u8]) -> u16 {
    while !params.is_empty() {
        let sep: usize = find_byte_simd(params, BYTE_SEMICOLON).unwrap_or(params.len());
        let part: &[u8] = trim_ows(&params[..sep]);
        params = if sep < params.len() {
            &params[sep + 1..]
        } else {
            &[]
        };
        if part.len() >= 3 && (part[0] == b'q' || part[0] == b'Q') && part[1] == b'=' {
            let val: &[u8] = trim_ows(&part[2..]);
            return parse_q_number(val);
        }
    }
    Q_MAX
}

/// Parses an ASCII quality value (`0`, `1`, `0.5`, `0.125`, `1.000`) into `0..=1000`.
///
/// # Arguments
///
/// - `&[u8]` - Trimmed quality number bytes.
///
/// # Returns
///
/// - `u16` - Fixed-point weight (`0..=1000`; malformed values resolve to `0`).
#[inline(always)]
pub(crate) fn parse_q_number(val: &[u8]) -> u16 {
    if val.is_empty() {
        return 0;
    }
    if val[0] == b'1' {
        if val.len() == 1 {
            return Q_MAX;
        }
        if val[1] == b'.' && val.len() <= 5 && val[2..].iter().all(|&b: &u8| b == b'0') {
            return Q_MAX;
        }
        return 0;
    }
    if val[0] != b'0' {
        return 0;
    }
    if val.len() == 1 {
        return 0;
    }
    if val[1] != b'.' || val.len() > 5 {
        return 0;
    }
    let frac: &[u8] = &val[2..];
    let mut weight: u16 = 0;
    let mut scale: u16 = 100;
    for &b in frac {
        let digit: u8 = b.wrapping_sub(b'0');
        if digit > 9 {
            return 0;
        }
        weight += u16::from(digit) * scale;
        scale /= 10;
    }
    weight
}

/// Evaluates HTTP `Accept` header values into a [`MsgPackAcceptPreference`] using fixed-point `q`-values.
///
/// # Arguments
///
/// - `&VecDeque<String>` - All `Accept` header values on the request.
///
/// # Returns
///
/// - `MsgPackAcceptPreference` - Negotiated preference.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn negotiate_accept_values(values: &VecDeque<String>) -> MsgPackAcceptPreference {
    let mut msgpack_exact_q: Option<u16> = None;
    let mut json_exact_q: Option<u16> = None;
    let mut app_wild_q: Option<u16> = None;
    let mut any_wild_q: Option<u16> = None;
    for raw in values.iter() {
        let mut rest: &[u8] = raw.as_bytes();
        while !rest.is_empty() {
            let comma: usize = find_byte_simd(rest, BYTE_COMMA).unwrap_or(rest.len());
            let item: &[u8] = trim_ows(&rest[..comma]);
            rest = if comma < rest.len() {
                &rest[comma + 1..]
            } else {
                &[]
            };
            if item.is_empty() {
                continue;
            }
            let (media_raw, params): (&[u8], &[u8]) = match find_byte_simd(item, BYTE_SEMICOLON) {
                Some(semi) => (&item[..semi], &item[semi + 1..]),
                None => (item, &[]),
            };
            let media: &[u8] = trim_ows(media_raw);
            let q: u16 = if params.is_empty() {
                Q_MAX
            } else {
                parse_accept_q(params)
            };
            match media.len() {
                3 if media == MEDIA_WILDCARD_ALL.as_bytes() => {
                    any_wild_q = Some(any_wild_q.map_or(q, |prev: u16| prev.max(q)));
                }
                13 if media.eq_ignore_ascii_case(MEDIA_WILDCARD_APP.as_bytes()) => {
                    app_wild_q = Some(app_wild_q.map_or(q, |prev: u16| prev.max(q)));
                }
                16 if media.eq_ignore_ascii_case(MIME_APPLICATION_JSON.as_bytes()) => {
                    json_exact_q = Some(json_exact_q.map_or(q, |prev: u16| prev.max(q)));
                }
                19 if media.eq_ignore_ascii_case(MIME_APPLICATION_MSGPACK.as_bytes()) => {
                    msgpack_exact_q = Some(msgpack_exact_q.map_or(q, |prev: u16| prev.max(q)));
                }
                21 if media.eq_ignore_ascii_case(MIME_APPLICATION_X_MSGPACK.as_bytes()) => {
                    msgpack_exact_q = Some(msgpack_exact_q.map_or(q, |prev: u16| prev.max(q)));
                }
                23 if media.eq_ignore_ascii_case(MIME_APPLICATION_VND_MSGPACK.as_bytes()) => {
                    msgpack_exact_q = Some(msgpack_exact_q.map_or(q, |prev: u16| prev.max(q)));
                }
                _ => {}
            }
        }
    }
    let msgpack_q: u16 = msgpack_exact_q.or(app_wild_q).or(any_wild_q).unwrap_or(0);
    let json_q: u16 = json_exact_q.or(app_wild_q).or(any_wild_q).unwrap_or(0);
    if msgpack_exact_q.is_some() && msgpack_q > 0 && msgpack_q >= json_q {
        return MsgPackAcceptPreference::PreferMsgPack;
    }
    if json_exact_q.is_some() && json_q > 0 && json_q >= msgpack_q {
        return MsgPackAcceptPreference::PreferJson;
    }
    if msgpack_q == 0 {
        return MsgPackAcceptPreference::NotAcceptable;
    }
    MsgPackAcceptPreference::Default
}

/// Borrows request header values for `lower_key`, avoiding SipHash on compact maps.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Incoming request header map.
/// - `&str` - Lowercased header key.
///
/// # Returns
///
/// - `Option<&'a VecDeque<String>>` - Borrowed header value queue, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_req_header_vals<'a>(
    headers: &'a RequestHeaders,
    lower_key: &str,
) -> Option<&'a VecDeque<String>> {
    if headers.is_empty() {
        return None;
    }
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        let mut found: Option<&'a VecDeque<String>> = None;
        for (k, v) in headers.iter() {
            if k.as_str() == lower_key {
                found = Some(v);
            }
        }
        return found;
    }
    headers.get(lower_key)
}

/// Borrows the last response header value for `lower_key`, avoiding SipHash on compact maps.
///
/// # Arguments
///
/// - `&'a ResponseHeaders` - Outgoing response header map.
/// - `&str` - Lowercased header key.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed last value slice, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_resp_header_back<'a>(
    headers: &'a ResponseHeaders,
    lower_key: &str,
) -> Option<&'a str> {
    if headers.is_empty() {
        return None;
    }
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        let mut found: Option<&'a str> = None;
        for (k, v) in headers.iter() {
            if k.as_str() == lower_key {
                found = v.back().map(String::as_str);
            }
        }
        return found;
    }
    headers
        .get(lower_key)
        .and_then(|vals: &VecDeque<String>| vals.back().map(String::as_str))
}

/// Overwrites or inserts a single-value header in `headers` reusing existing `String` capacity in place.
///
/// # Arguments
///
/// - `&mut RequestHeaders` - Target header map.
/// - `&str` - Lowercased canonical header name.
/// - `&str` - Header value to write.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn upsert_req_header(headers: &mut RequestHeaders, lower_key: &str, value: &str) {
    let existing: Option<&mut VecDeque<String>> = if headers.is_empty() {
        None
    } else if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        let mut found: Option<&mut VecDeque<String>> = None;
        for (k, v) in headers.iter_mut() {
            if k.as_str() == lower_key {
                found = Some(v);
            }
        }
        found
    } else {
        headers.get_mut(lower_key)
    };
    if let Some(vals) = existing {
        if let Some(slot) = vals.front_mut() {
            if slot.as_str() != value {
                slot.clear();
                slot.push_str(value);
            }
            vals.truncate(1);
        } else {
            vals.push_back(value.to_owned());
        }
        return;
    }
    let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
    dq.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = headers.insert(lower_key.to_owned(), dq);
}

/// Overwrites or inserts a single-value response header reusing existing `String` capacity in place.
///
/// # Arguments
///
/// - `&mut ResponseHeaders` - Target response header map.
/// - `&str` - Lowercased canonical header name.
/// - `&str` - Header value to write.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn upsert_resp_header(headers: &mut ResponseHeaders, lower_key: &str, value: &str) {
    let existing: Option<&mut VecDeque<String>> = if headers.is_empty() {
        None
    } else if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        let mut found: Option<&mut VecDeque<String>> = None;
        for (k, v) in headers.iter_mut() {
            if k.as_str() == lower_key {
                found = Some(v);
            }
        }
        found
    } else {
        headers.get_mut(lower_key)
    };
    if let Some(vals) = existing {
        if let Some(slot) = vals.front_mut() {
            if slot.as_str() != value {
                slot.clear();
                slot.push_str(value);
            }
            vals.truncate(1);
        } else {
            vals.push_back(value.to_owned());
        }
        return;
    }
    let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
    dq.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = headers.insert(lower_key.to_owned(), dq);
}

/// Checks whether a comma-separated `Vary` header value already contains `Accept` or `*`.
///
/// # Arguments
///
/// - `&str` - Raw `Vary` header value.
///
/// # Returns
///
/// - `bool` - `true` when `Accept` (case-insensitive) or `*` is already present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn vary_contains_accept_or_star(raw: &str) -> bool {
    let mut rest: &[u8] = raw.as_bytes();
    while !rest.is_empty() {
        let comma: usize = find_byte_simd(rest, BYTE_COMMA).unwrap_or(rest.len());
        let token: &[u8] = trim_ows(&rest[..comma]);
        if (token.len() == 1 && token[0] == BYTE_ASTERISK)
            || (token.len() == VARY_TOKEN_ACCEPT.len()
                && token.eq_ignore_ascii_case(VARY_TOKEN_ACCEPT.as_bytes()))
        {
            return true;
        }
        rest = if comma < rest.len() {
            &rest[comma + 1..]
        } else {
            &[]
        };
    }
    false
}

/// Ensures `Vary: Accept` is present on `response` without duplicating existing tokens or `*`.
///
/// # Arguments
///
/// - `&mut Response` - Outgoing HTTP response.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn merge_vary_accept(response: &mut Response) {
    let headers: &mut ResponseHeaders = response.get_mut_headers();
    let existing: Option<&mut VecDeque<String>> = if headers.is_empty() {
        None
    } else if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        let mut found: Option<&mut VecDeque<String>> = None;
        for (k, v) in headers.iter_mut() {
            if k.as_str() == HEADER_VARY_LOWER {
                found = Some(v);
            }
        }
        found
    } else {
        headers.get_mut(HEADER_VARY_LOWER)
    };
    if let Some(vals) = existing {
        for v in vals.iter() {
            if vary_contains_accept_or_star(v.as_str()) {
                return;
            }
        }
        if let Some(last) = vals.back_mut() {
            if trim_ows(last.as_bytes()).is_empty() {
                last.clear();
                last.push_str(VARY_TOKEN_ACCEPT);
            } else {
                last.push_str(VARY_APPEND_ACCEPT);
            }
            return;
        }
        vals.push_back(VARY_TOKEN_ACCEPT.to_owned());
        return;
    }
    let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
    dq.push_back(VARY_TOKEN_ACCEPT.to_owned());
    let _: Option<VecDeque<String>> = headers.insert(HEADER_VARY_LOWER.to_owned(), dq);
}

/// Formats `value` as ASCII decimal bytes inside an uninitialized stack buffer.
///
/// # Arguments
///
/// - `usize` - Non-negative integer to format.
/// - `&mut [MaybeUninit<u8>; INT_STACK_BUF_LEN]` - Uninitialized stack buffer.
///
/// # Returns
///
/// - `&str` - Borrowed decimal ASCII string slice.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn format_usize_stack(
    mut value: usize,
    buf: &mut [MaybeUninit<u8>; INT_STACK_BUF_LEN],
) -> &str {
    let mut pos: usize = INT_STACK_BUF_LEN;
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
        buf[pos].write(b'0' + (value as u8));
    }
    // SAFETY: All bytes in `pos..INT_STACK_BUF_LEN` are initialized ASCII decimal digits.
    unsafe {
        let slice: &[u8] =
            from_raw_parts(buf.as_ptr().add(pos).cast::<u8>(), INT_STACK_BUF_LEN - pos);
        from_utf8_unchecked(slice)
    }
}

/// Appends decimal ASCII representation of unsigned `value` directly onto `out`.
///
/// # Arguments
///
/// - `u64` - Unsigned 64-bit integer.
/// - `&mut Vec<u8>` - Destination JSON output buffer.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn format_u64_into(mut value: u64, out: &mut Vec<u8>) {
    let mut buf: [MaybeUninit<u8>; INT_STACK_BUF_LEN] =
        [const { MaybeUninit::uninit() }; INT_STACK_BUF_LEN];
    let mut pos: usize = INT_STACK_BUF_LEN;
    while value >= 100 {
        let pair: usize = ((value % 100) as usize) * 2;
        value /= 100;
        pos -= 2;
        buf[pos].write(DEC_PAIR_LUT[pair]);
        buf[pos + 1].write(DEC_PAIR_LUT[pair + 1]);
    }
    if value >= 10 {
        let pair: usize = (value as usize) * 2;
        pos -= 2;
        buf[pos].write(DEC_PAIR_LUT[pair]);
        buf[pos + 1].write(DEC_PAIR_LUT[pair + 1]);
    } else {
        pos -= 1;
        buf[pos].write(b'0' + (value as u8));
    }
    // SAFETY: Bytes `pos..INT_STACK_BUF_LEN` are initialized ASCII digits.
    let slice: &[u8] =
        unsafe { from_raw_parts(buf.as_ptr().add(pos).cast::<u8>(), INT_STACK_BUF_LEN - pos) };
    out.extend_from_slice(slice);
}

/// Appends decimal ASCII representation of signed `value` directly onto `out`.
///
/// # Arguments
///
/// - `i64` - Signed 64-bit integer.
/// - `&mut Vec<u8>` - Destination JSON output buffer.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn format_i64_into(value: i64, out: &mut Vec<u8>) {
    if value < 0 {
        out.push(b'-');
    }
    format_u64_into(value.unsigned_abs(), out);
}

/// Appends standard Base64-encoded `bytes` directly onto `out`.
///
/// # Arguments
///
/// - `&[u8]` - Binary payload bytes.
/// - `&mut Vec<u8>` - Destination JSON output buffer.
pub(crate) fn encode_base64_into(bytes: &[u8], out: &mut Vec<u8>) {
    let (chunks, rem): (&[[u8; 3]], &[u8]) = bytes.as_chunks::<3>();
    out.reserve(bytes.len().div_ceil(3) * 4);
    for &[b0, b1, b2] in chunks {
        let hi: u32 = (u32::from(b0) << 16) | (u32::from(b1) << 8);
        let n: u32 = hi | u32::from(b2);
        out.push(BASE64_ALPHABET[((n >> 18) & 0x3F) as usize]);
        out.push(BASE64_ALPHABET[((n >> 12) & 0x3F) as usize]);
        out.push(BASE64_ALPHABET[((n >> 6) & 0x3F) as usize]);
        out.push(BASE64_ALPHABET[(n & 0x3F) as usize]);
    }
    if rem.len() == 1 {
        let n: u32 = u32::from(rem[0]) << 16;
        out.push(BASE64_ALPHABET[((n >> 18) & 0x3F) as usize]);
        out.push(BASE64_ALPHABET[((n >> 12) & 0x3F) as usize]);
        out.push(b'=');
        out.push(b'=');
    } else if rem.len() == 2 {
        let n: u32 = (u32::from(rem[0]) << 16) | (u32::from(rem[1]) << 8);
        out.push(BASE64_ALPHABET[((n >> 18) & 0x3F) as usize]);
        out.push(BASE64_ALPHABET[((n >> 12) & 0x3F) as usize]);
        out.push(BASE64_ALPHABET[((n >> 6) & 0x3F) as usize]);
        out.push(b'=');
    }
}

/// Writes a UTF-8 string as a quoted, RFC 8259 escaped JSON string into `out`.
///
/// # Arguments
///
/// - `&str` - Validated UTF-8 string slice.
/// - `&mut Vec<u8>` - Destination JSON output buffer.
#[inline]
pub(crate) fn write_json_escaped_str(s: &str, out: &mut Vec<u8>) {
    out.push(BYTE_QUOTE);
    let bytes: &[u8] = s.as_bytes();
    let mut start: usize = 0;
    for (i, &b) in bytes.iter().enumerate() {
        if b < BYTE_SPACE || b == BYTE_QUOTE || b == BYTE_BACKSLASH {
            if i > start {
                out.extend_from_slice(&bytes[start..i]);
            }
            match b {
                BYTE_QUOTE => out.extend_from_slice(b"\\\""),
                BYTE_BACKSLASH => out.extend_from_slice(b"\\\\"),
                0x08 => out.extend_from_slice(b"\\b"),
                0x0C => out.extend_from_slice(b"\\f"),
                b'\n' => out.extend_from_slice(b"\\n"),
                b'\r' => out.extend_from_slice(b"\\r"),
                BYTE_TAB => out.extend_from_slice(b"\\t"),
                ctl => {
                    out.extend_from_slice(b"\\u00");
                    out.push(HEX_LOWER[(ctl >> 4) as usize]);
                    out.push(HEX_LOWER[(ctl & 0x0F) as usize]);
                }
            }
            start = i + 1;
        }
    }
    if start < bytes.len() {
        out.extend_from_slice(&bytes[start..]);
    }
    out.push(BYTE_QUOTE);
}

/// Reads `n` bytes from `input` at `*pos` and advances `*pos`, returning `UnexpectedEof` if truncated.
///
/// # Arguments
///
/// - `&'a [u8]` - Input byte slice.
/// - `&mut usize` - Read cursor.
/// - `usize` - Number of bytes to consume.
///
/// # Returns
///
/// - `Result<&'a [u8], MsgPackValidationError>` - Borrowed slice of length `n`.
#[inline(always)]
pub(crate) fn take_bytes<'a>(
    input: &'a [u8],
    pos: &mut usize,
    n: usize,
) -> Result<&'a [u8], MsgPackValidationError> {
    let end: usize = pos
        .checked_add(n)
        .ok_or(MsgPackValidationError::UnexpectedEof)?;
    let slice: &'a [u8] = input
        .get(*pos..end)
        .ok_or(MsgPackValidationError::UnexpectedEof)?;
    *pos = end;
    Ok(slice)
}

/// Reads one byte from `input` at `*pos`.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
/// - `&mut usize` - Read cursor.
///
/// # Returns
///
/// - `Result<u8, MsgPackValidationError>` - Next byte or `UnexpectedEof`.
#[inline(always)]
pub(crate) fn read_u8(input: &[u8], pos: &mut usize) -> Result<u8, MsgPackValidationError> {
    let b: u8 = *input
        .get(*pos)
        .ok_or(MsgPackValidationError::UnexpectedEof)?;
    *pos += 1;
    Ok(b)
}

/// Reads a big-endian `u16` from `input` at `*pos`.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
/// - `&mut usize` - Read cursor.
///
/// # Returns
///
/// - `Result<u16, MsgPackValidationError>` - Decoded `u16` or `UnexpectedEof`.
#[inline(always)]
pub(crate) fn read_be_u16(input: &[u8], pos: &mut usize) -> Result<u16, MsgPackValidationError> {
    let s: &[u8] = take_bytes(input, pos, 2)?;
    Ok(u16::from_be_bytes([s[0], s[1]]))
}

/// Reads a big-endian `u32` from `input` at `*pos`.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
/// - `&mut usize` - Read cursor.
///
/// # Returns
///
/// - `Result<u32, MsgPackValidationError>` - Decoded `u32` or `UnexpectedEof`.
#[inline(always)]
pub(crate) fn read_be_u32(input: &[u8], pos: &mut usize) -> Result<u32, MsgPackValidationError> {
    let s: &[u8] = take_bytes(input, pos, 4)?;
    Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

/// Reads a big-endian `u64` from `input` at `*pos`.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
/// - `&mut usize` - Read cursor.
///
/// # Returns
///
/// - `Result<u64, MsgPackValidationError>` - Decoded `u64` or `UnexpectedEof`.
#[inline(always)]
pub(crate) fn read_be_u64(input: &[u8], pos: &mut usize) -> Result<u64, MsgPackValidationError> {
    let s: &[u8] = take_bytes(input, pos, 8)?;
    Ok(u64::from_be_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

/// Iteratively validates a full-spec MessagePack payload and optionally streams it directly into JSON bytes.
///
/// # Arguments
///
/// - `&[u8]` - Raw MessagePack input bytes.
/// - `usize` - Hard maximum payload length in bytes.
/// - `usize` - Hard maximum container nesting depth (`1..=128`).
/// - `usize` - Hard maximum total elements/entries across the payload.
/// - `bool` - Whether trailing unread bytes after the root value are rejected.
/// - `CompiledExtPolicy` - Compiled extension type policy.
/// - `Option<&mut Vec<u8>>` - Optional JSON output buffer (`None` for zero-alloc validation only).
///
/// # Returns
///
/// - `Result<MsgPackStats, MsgPackValidationError>` - Structural statistics on success or validation error.
pub(crate) fn decode_msgpack_stream(
    input: &[u8],
    max_payload: usize,
    max_depth: usize,
    max_elements: usize,
    reject_trailing: bool,
    ext_policy: CompiledExtPolicy,
    mut json_out: Option<&mut Vec<u8>>,
) -> Result<MsgPackStats, MsgPackValidationError> {
    if input.is_empty() {
        return Err(MsgPackValidationError::EmptyPayload);
    }
    if input.len() > max_payload {
        return Err(MsgPackValidationError::PayloadTooLarge);
    }
    let mut stack: [ContainerFrame; MAX_ALLOWED_NESTING_DEPTH] = [ContainerFrame {
        kind: ContainerKind::Array,
        remaining: 0,
        emitted_any: false,
    }; MAX_ALLOWED_NESTING_DEPTH];
    let mut depth: usize = 0;
    let mut max_depth_seen: usize = 0;
    let mut element_count: usize = 0;
    let mut ext_count: usize = 0;
    let mut pos: usize = 0;
    let mut expecting_root: bool = true;
    while expecting_root || depth > 0 {
        let mut is_map_key: bool = false;
        if expecting_root {
            expecting_root = false;
        } else {
            let top: &mut ContainerFrame = &mut stack[depth - 1];
            match top.kind {
                ContainerKind::Array => {
                    if let Some(out) = json_out.as_deref_mut()
                        && top.emitted_any
                    {
                        out.push(BYTE_COMMA);
                    }
                    top.emitted_any = true;
                    top.remaining -= 1;
                }
                ContainerKind::MapKey => {
                    if let Some(out) = json_out.as_deref_mut()
                        && top.emitted_any
                    {
                        out.push(BYTE_COMMA);
                    }
                    top.emitted_any = true;
                    top.kind = ContainerKind::MapValue;
                    is_map_key = true;
                }
                ContainerKind::MapValue => {
                    if let Some(out) = json_out.as_deref_mut() {
                        out.push(b':');
                    }
                    top.remaining -= 1;
                    top.kind = ContainerKind::MapKey;
                }
            }
        }
        element_count += 1;
        if element_count > max_elements {
            return Err(MsgPackValidationError::MaxElementsExceeded);
        }
        let marker: u8 = read_u8(input, &mut pos)?;
        let is_str_marker: bool = (0xa0..=0xbf).contains(&marker) || matches!(marker, 0xd9..=0xdb);
        if is_map_key && json_out.is_some() && !is_str_marker {
            return Err(MsgPackValidationError::NonStringMapKey);
        }
        match marker {
            0x00..=0x7f => {
                if let Some(out) = json_out.as_deref_mut() {
                    format_u64_into(u64::from(marker), out);
                }
            }
            0xe0..=0xff => {
                if let Some(out) = json_out.as_deref_mut() {
                    format_i64_into(i64::from(marker as i8), out);
                }
            }
            0xc0 => {
                if let Some(out) = json_out.as_deref_mut() {
                    out.extend_from_slice(JSON_NULL);
                }
            }
            0xc1 => return Err(MsgPackValidationError::ReservedFormatByte),
            0xc2 => {
                if let Some(out) = json_out.as_deref_mut() {
                    out.extend_from_slice(JSON_FALSE);
                }
            }
            0xc3 => {
                if let Some(out) = json_out.as_deref_mut() {
                    out.extend_from_slice(JSON_TRUE);
                }
            }
            0xc4..=0xc6 => {
                let len: usize = match marker {
                    0xc4 => usize::from(read_u8(input, &mut pos)?),
                    0xc5 => usize::from(read_be_u16(input, &mut pos)?),
                    _ => read_be_u32(input, &mut pos)? as usize,
                };
                let bin: &[u8] = take_bytes(input, &mut pos, len)?;
                if let Some(out) = json_out.as_deref_mut() {
                    out.extend_from_slice(JSON_BIN_PREFIX);
                    encode_base64_into(bin, out);
                    out.extend_from_slice(JSON_BIN_SUFFIX);
                }
            }
            0xc7..=0xc9 | 0xd4..=0xd8 => {
                let len: usize = match marker {
                    0xd4 => 1,
                    0xd5 => 2,
                    0xd6 => 4,
                    0xd7 => 8,
                    0xd8 => 16,
                    0xc7 => usize::from(read_u8(input, &mut pos)?),
                    0xc8 => usize::from(read_be_u16(input, &mut pos)?),
                    _ => read_be_u32(input, &mut pos)? as usize,
                };
                let ext_type: i8 = read_u8(input, &mut pos)? as i8;
                if !ext_policy_allows(ext_policy, ext_type) {
                    return Err(MsgPackValidationError::ExtTypeDisallowed(ext_type));
                }
                let payload: &[u8] = take_bytes(input, &mut pos, len)?;
                ext_count += 1;
                if let Some(out) = json_out.as_deref_mut() {
                    out.extend_from_slice(JSON_EXT_PREFIX);
                    format_i64_into(i64::from(ext_type), out);
                    out.extend_from_slice(JSON_EXT_DATA_KEY);
                    encode_base64_into(payload, out);
                    out.extend_from_slice(JSON_BIN_SUFFIX);
                }
            }
            0xca => {
                let bits: u32 = read_be_u32(input, &mut pos)?;
                let val: f32 = f32::from_bits(bits);
                if let Some(out) = json_out.as_deref_mut() {
                    if !val.is_finite() {
                        return Err(MsgPackValidationError::NonFiniteFloat);
                    }
                    let mut tmp: String = String::with_capacity(24);
                    let _: fmt::Result = write!(&mut tmp, "{val}");
                    out.extend_from_slice(tmp.as_bytes());
                }
            }
            0xcb => {
                let bits: u64 = read_be_u64(input, &mut pos)?;
                let val: f64 = f64::from_bits(bits);
                if let Some(out) = json_out.as_deref_mut() {
                    if !val.is_finite() {
                        return Err(MsgPackValidationError::NonFiniteFloat);
                    }
                    let mut tmp: String = String::with_capacity(32);
                    let _: fmt::Result = write!(&mut tmp, "{val}");
                    out.extend_from_slice(tmp.as_bytes());
                }
            }
            0xcc..=0xcf => {
                let val: u64 = match marker {
                    0xcc => u64::from(read_u8(input, &mut pos)?),
                    0xcd => u64::from(read_be_u16(input, &mut pos)?),
                    0xce => u64::from(read_be_u32(input, &mut pos)?),
                    _ => read_be_u64(input, &mut pos)?,
                };
                if let Some(out) = json_out.as_deref_mut() {
                    format_u64_into(val, out);
                }
            }
            0xd0..=0xd3 => {
                let val: i64 = match marker {
                    0xd0 => i64::from(read_u8(input, &mut pos)? as i8),
                    0xd1 => i64::from(read_be_u16(input, &mut pos)? as i16),
                    0xd2 => i64::from(read_be_u32(input, &mut pos)? as i32),
                    _ => read_be_u64(input, &mut pos)? as i64,
                };
                if let Some(out) = json_out.as_deref_mut() {
                    format_i64_into(val, out);
                }
            }
            0xa0..=0xbf | 0xd9..=0xdb => {
                let len: usize = match marker {
                    0xa0..=0xbf => usize::from(marker & 0x1f),
                    0xd9 => usize::from(read_u8(input, &mut pos)?),
                    0xda => usize::from(read_be_u16(input, &mut pos)?),
                    _ => read_be_u32(input, &mut pos)? as usize,
                };
                let raw: &[u8] = take_bytes(input, &mut pos, len)?;
                let text: &str = from_utf8(raw).map_err(|_| MsgPackValidationError::InvalidUtf8)?;
                if let Some(out) = json_out.as_deref_mut() {
                    write_json_escaped_str(text, out);
                }
            }
            0x90..=0x9f | 0xdc | 0xdd => {
                let count: usize = match marker {
                    0x90..=0x9f => usize::from(marker & 0x0f),
                    0xdc => usize::from(read_be_u16(input, &mut pos)?),
                    _ => read_be_u32(input, &mut pos)? as usize,
                };
                if count > max_elements {
                    return Err(MsgPackValidationError::MaxElementsExceeded);
                }
                if depth + 1 > max_depth {
                    return Err(MsgPackValidationError::MaxDepthExceeded);
                }
                if depth + 1 > max_depth_seen {
                    max_depth_seen = depth + 1;
                }
                if let Some(out) = json_out.as_deref_mut() {
                    out.push(b'[');
                }
                if count == 0 {
                    if let Some(out) = json_out.as_deref_mut() {
                        out.push(b']');
                    }
                } else {
                    stack[depth] = ContainerFrame {
                        kind: ContainerKind::Array,
                        remaining: count,
                        emitted_any: false,
                    };
                    depth += 1;
                    continue;
                }
            }
            0x80..=0x8f | 0xde | 0xdf => {
                let pairs: usize = match marker {
                    0x80..=0x8f => usize::from(marker & 0x0f),
                    0xde => usize::from(read_be_u16(input, &mut pos)?),
                    _ => read_be_u32(input, &mut pos)? as usize,
                };
                if pairs > max_elements {
                    return Err(MsgPackValidationError::MaxElementsExceeded);
                }
                if depth + 1 > max_depth {
                    return Err(MsgPackValidationError::MaxDepthExceeded);
                }
                if depth + 1 > max_depth_seen {
                    max_depth_seen = depth + 1;
                }
                if let Some(out) = json_out.as_deref_mut() {
                    out.push(b'{');
                }
                if pairs == 0 {
                    if let Some(out) = json_out.as_deref_mut() {
                        out.push(b'}');
                    }
                } else {
                    stack[depth] = ContainerFrame {
                        kind: ContainerKind::MapKey,
                        remaining: pairs,
                        emitted_any: false,
                    };
                    depth += 1;
                    continue;
                }
            }
        }
        while depth > 0 {
            let top: &ContainerFrame = &stack[depth - 1];
            if top.kind == ContainerKind::MapValue || top.remaining > 0 {
                break;
            }
            if let Some(out) = json_out.as_deref_mut() {
                let closer: u8 = if top.kind == ContainerKind::Array {
                    b']'
                } else {
                    b'}'
                };
                out.push(closer);
            }
            depth -= 1;
        }
    }
    if reject_trailing && pos != input.len() {
        return Err(MsgPackValidationError::TrailingBytes);
    }
    Ok(MsgPackStats {
        byte_len: input.len(),
        max_depth: max_depth_seen,
        element_count,
        ext_count,
    })
}

/// Writes a shortest-form MessagePack string header and UTF-8 bytes into `out`.
///
/// # Arguments
///
/// - `&[u8]` - Valid UTF-8 string bytes.
/// - `&mut Vec<u8>` - Destination MessagePack output buffer.
#[inline]
pub(crate) fn write_msgpack_str(bytes: &[u8], out: &mut Vec<u8>) {
    let len: usize = bytes.len();
    if len <= 31 {
        out.push(0xa0 | (len as u8));
    } else if len <= usize::from(u8::MAX) {
        out.push(0xd9);
        out.push(len as u8);
    } else if len <= usize::from(u16::MAX) {
        out.push(0xda);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0xdb);
        out.extend_from_slice(&(len as u32).to_be_bytes());
    }
    out.extend_from_slice(bytes);
}

/// Writes a shortest-form MessagePack unsigned integer into `out`.
///
/// # Arguments
///
/// - `u64` - Unsigned integer value.
/// - `&mut Vec<u8>` - Destination MessagePack output buffer.
#[inline]
pub(crate) fn write_msgpack_u64(val: u64, out: &mut Vec<u8>) {
    if val <= 0x7f {
        out.push(val as u8);
    } else if val <= u64::from(u8::MAX) {
        out.push(0xcc);
        out.push(val as u8);
    } else if val <= u64::from(u16::MAX) {
        out.push(0xcd);
        out.extend_from_slice(&(val as u16).to_be_bytes());
    } else if val <= u64::from(u32::MAX) {
        out.push(0xce);
        out.extend_from_slice(&(val as u32).to_be_bytes());
    } else {
        out.push(0xcf);
        out.extend_from_slice(&val.to_be_bytes());
    }
}

/// Writes a shortest-form MessagePack signed negative integer into `out`.
///
/// # Arguments
///
/// - `i64` - Negative signed integer (`< 0`).
/// - `&mut Vec<u8>` - Destination MessagePack output buffer.
#[inline]
pub(crate) fn write_msgpack_neg_i64(val: i64, out: &mut Vec<u8>) {
    if val >= -32 {
        out.push(val as u8);
    } else if val >= i64::from(i8::MIN) {
        out.push(0xd0);
        out.push(val as u8);
    } else if val >= i64::from(i16::MIN) {
        out.push(0xd1);
        out.extend_from_slice(&(val as i16).to_be_bytes());
    } else if val >= i64::from(i32::MIN) {
        out.push(0xd2);
        out.extend_from_slice(&(val as i32).to_be_bytes());
    } else {
        out.push(0xd3);
        out.extend_from_slice(&val.to_be_bytes());
    }
}

/// Writes a shortest-form MessagePack container header (`array` or `map`) into `out`.
///
/// # Arguments
///
/// - `bool` - `true` for map, `false` for array.
/// - `usize` - Number of elements (array) or key-value pairs (map).
/// - `&mut Vec<u8>` - Destination MessagePack output buffer.
#[inline]
pub(crate) fn write_msgpack_container_header(is_map: bool, count: usize, out: &mut Vec<u8>) {
    if count <= 15 {
        let base: u8 = if is_map { 0x80 } else { 0x90 };
        out.push(base | (count as u8));
    } else if count <= usize::from(u16::MAX) {
        out.push(if is_map { 0xde } else { 0xdc });
        out.extend_from_slice(&(count as u16).to_be_bytes());
    } else {
        out.push(if is_map { 0xdf } else { 0xdd });
        out.extend_from_slice(&(count as u32).to_be_bytes());
    }
}

/// Skips JSON whitespace (`SP`, `HTAB`, `LF`, `CR`) advancing `*pos`.
///
/// # Arguments
///
/// - `&[u8]` - JSON input bytes.
/// - `&mut usize` - Read cursor.
#[inline(always)]
pub(crate) fn skip_json_ws(input: &[u8], pos: &mut usize) {
    while *pos < input.len() {
        let b: u8 = input[*pos];
        if b == BYTE_SPACE || b == BYTE_TAB || b == b'\n' || b == b'\r' {
            *pos += 1;
        } else {
            break;
        }
    }
}

/// Parses 4 ASCII hex digits from `input[*pos..*pos + 4]` into a `u16`.
///
/// # Arguments
///
/// - `&[u8]` - JSON input bytes.
/// - `&mut usize` - Read cursor positioned after `\u`.
///
/// # Returns
///
/// - `Result<u16, MsgPackValidationError>` - Decoded 16-bit code unit or `InvalidJson`.
#[inline(always)]
pub(crate) fn parse_json_hex4(
    input: &[u8],
    pos: &mut usize,
) -> Result<u16, MsgPackValidationError> {
    let slice: &[u8] = input
        .get(*pos..*pos + 4)
        .ok_or(MsgPackValidationError::InvalidJson)?;
    let mut val: u16 = 0;
    for &b in slice {
        let nibble: u16 = match b {
            b'0'..=b'9' => u16::from(b - b'0'),
            b'a'..=b'f' => u16::from(b - b'a' + 10),
            b'A'..=b'F' => u16::from(b - b'A' + 10),
            _ => return Err(MsgPackValidationError::InvalidJson),
        };
        val = (val << 4) | nibble;
    }
    *pos += 4;
    Ok(val)
}

/// Parses a JSON string literal starting at `"` and appends it as a MessagePack string into `out`.
///
/// # Arguments
///
/// - `&[u8]` - Valid UTF-8 JSON input bytes.
/// - `&mut usize` - Read cursor positioned at opening `"`.
/// - `&mut Vec<u8>` - Destination MessagePack output buffer.
///
/// # Returns
///
/// - `Result<(), MsgPackValidationError>` - `Ok(())` on success or `InvalidJson`.
pub(crate) fn encode_json_string(
    input: &[u8],
    pos: &mut usize,
    out: &mut Vec<u8>,
) -> Result<(), MsgPackValidationError> {
    if input.get(*pos) != Some(&BYTE_QUOTE) {
        return Err(MsgPackValidationError::InvalidJson);
    }
    *pos += 1;
    let start: usize = *pos;
    let mut scan: usize = start;
    let mut has_escape: bool = false;
    while scan < input.len() {
        let b: u8 = input[scan];
        if b == BYTE_QUOTE {
            write_msgpack_str(&input[start..scan], out);
            *pos = scan + 1;
            return Ok(());
        }
        if b == BYTE_BACKSLASH {
            has_escape = true;
            break;
        }
        if b < BYTE_SPACE {
            return Err(MsgPackValidationError::InvalidJson);
        }
        scan += 1;
    }
    if !has_escape {
        return Err(MsgPackValidationError::InvalidJson);
    }
    let mut buf: Vec<u8> = Vec::with_capacity(32);
    buf.extend_from_slice(&input[start..scan]);
    *pos = scan;
    while *pos < input.len() {
        let b: u8 = input[*pos];
        if b == BYTE_QUOTE {
            *pos += 1;
            write_msgpack_str(&buf, out);
            return Ok(());
        }
        if b < BYTE_SPACE {
            return Err(MsgPackValidationError::InvalidJson);
        }
        if b != BYTE_BACKSLASH {
            buf.push(b);
            *pos += 1;
            continue;
        }
        *pos += 1;
        let esc: u8 = *input.get(*pos).ok_or(MsgPackValidationError::InvalidJson)?;
        *pos += 1;
        match esc {
            BYTE_QUOTE => buf.push(BYTE_QUOTE),
            BYTE_BACKSLASH => buf.push(BYTE_BACKSLASH),
            BYTE_SLASH => buf.push(BYTE_SLASH),
            b'b' => buf.push(0x08),
            b'f' => buf.push(0x0C),
            b'n' => buf.push(b'\n'),
            b'r' => buf.push(b'\r'),
            b't' => buf.push(BYTE_TAB),
            b'u' => {
                let code1: u16 = parse_json_hex4(input, pos)?;
                let ch: char = if (0xD800..=0xDBFF).contains(&code1) {
                    if input.get(*pos..*pos + 2) != Some(b"\\u") {
                        return Err(MsgPackValidationError::InvalidJson);
                    }
                    *pos += 2;
                    let code2: u16 = parse_json_hex4(input, pos)?;
                    if !(0xDC00..=0xDFFF).contains(&code2) {
                        return Err(MsgPackValidationError::InvalidJson);
                    }
                    let combined: u32 =
                        0x10000 + ((u32::from(code1 - 0xD800) << 10) | u32::from(code2 - 0xDC00));
                    // SAFETY: Valid UTF-16 surrogate pairs always produce a scalar in `0x10000..=0x10FFFF`.
                    unsafe { char::from_u32_unchecked(combined) }
                } else {
                    char::from_u32(u32::from(code1)).ok_or(MsgPackValidationError::InvalidJson)?
                };
                let mut utf8_buf: [u8; 4] = [0u8; 4];
                buf.extend_from_slice(ch.encode_utf8(&mut utf8_buf).as_bytes());
            }
            _ => return Err(MsgPackValidationError::InvalidJson),
        }
    }
    Err(MsgPackValidationError::InvalidJson)
}

/// Parses a JSON number starting at `*pos` and appends shortest-form MessagePack integer or `float64` into `out`.
///
/// # Arguments
///
/// - `&[u8]` - Valid UTF-8 JSON input bytes.
/// - `&mut usize` - Read cursor positioned at `-` or digit.
/// - `&mut Vec<u8>` - Destination MessagePack output buffer.
///
/// # Returns
///
/// - `Result<(), MsgPackValidationError>` - `Ok(())` on success or `InvalidJson`.
pub(crate) fn encode_json_number(
    input: &[u8],
    pos: &mut usize,
    out: &mut Vec<u8>,
) -> Result<(), MsgPackValidationError> {
    let start: usize = *pos;
    let neg: bool = input.get(*pos) == Some(&b'-');
    if neg {
        *pos += 1;
    }
    let int_start: usize = *pos;
    while *pos < input.len() && input[*pos].is_ascii_digit() {
        *pos += 1;
    }
    if *pos == int_start {
        return Err(MsgPackValidationError::InvalidJson);
    }
    if *pos - int_start > 1 && input[int_start] == b'0' {
        return Err(MsgPackValidationError::InvalidJson);
    }
    let mut is_float: bool = false;
    if input.get(*pos) == Some(&b'.') {
        is_float = true;
        *pos += 1;
        let frac_start: usize = *pos;
        while *pos < input.len() && input[*pos].is_ascii_digit() {
            *pos += 1;
        }
        if *pos == frac_start {
            return Err(MsgPackValidationError::InvalidJson);
        }
    }
    if matches!(input.get(*pos), Some(b'e' | b'E')) {
        is_float = true;
        *pos += 1;
        if matches!(input.get(*pos), Some(b'+' | b'-')) {
            *pos += 1;
        }
        let exp_start: usize = *pos;
        while *pos < input.len() && input[*pos].is_ascii_digit() {
            *pos += 1;
        }
        if *pos == exp_start {
            return Err(MsgPackValidationError::InvalidJson);
        }
    }
    // SAFETY: Every byte in `start..*pos` is ASCII (`-`, `+`, `.`, `e`, `E`, `0..=9`).
    let num_str: &str = unsafe { from_utf8_unchecked(&input[start..*pos]) };
    if !is_float {
        if neg {
            if let Ok(v) = num_str.parse::<i64>() {
                write_msgpack_neg_i64(v, out);
                return Ok(());
            }
        } else if let Ok(v) = num_str.parse::<u64>() {
            write_msgpack_u64(v, out);
            return Ok(());
        }
    }
    let f: f64 = num_str.parse::<f64>().unwrap_or(f64::INFINITY);
    if !f.is_finite() {
        return Err(MsgPackValidationError::NonFiniteFloat);
    }
    out.push(0xcb);
    out.extend_from_slice(&f.to_bits().to_be_bytes());
    Ok(())
}

/// Recursively encodes one bounded JSON value into canonical shortest-form MessagePack bytes.
///
/// # Arguments
///
/// - `&[u8]` - Valid UTF-8 JSON input bytes.
/// - `&mut usize` - Read cursor.
/// - `usize` - Current nesting depth.
/// - `usize` - Maximum allowed nesting depth.
/// - `usize` - Maximum allowed element count.
/// - `&mut usize` - Running element count.
/// - `&mut Vec<u8>` - Destination MessagePack output buffer.
///
/// # Returns
///
/// - `Result<(), MsgPackValidationError>` - `Ok(())` on success or validation error.
pub(crate) fn encode_json_value(
    input: &[u8],
    pos: &mut usize,
    depth: usize,
    max_depth: usize,
    max_elements: usize,
    elements: &mut usize,
    out: &mut Vec<u8>,
) -> Result<(), MsgPackValidationError> {
    skip_json_ws(input, pos);
    *elements += 1;
    if *elements > max_elements {
        return Err(MsgPackValidationError::MaxElementsExceeded);
    }
    let b: u8 = *input.get(*pos).ok_or(MsgPackValidationError::InvalidJson)?;
    match b {
        b'n' => {
            if input.get(*pos..*pos + 4) != Some(JSON_NULL) {
                return Err(MsgPackValidationError::InvalidJson);
            }
            *pos += 4;
            out.push(0xc0);
            Ok(())
        }
        b't' => {
            if input.get(*pos..*pos + 4) != Some(JSON_TRUE) {
                return Err(MsgPackValidationError::InvalidJson);
            }
            *pos += 4;
            out.push(0xc3);
            Ok(())
        }
        b'f' => {
            if input.get(*pos..*pos + 5) != Some(JSON_FALSE) {
                return Err(MsgPackValidationError::InvalidJson);
            }
            *pos += 5;
            out.push(0xc2);
            Ok(())
        }
        BYTE_QUOTE => encode_json_string(input, pos, out),
        b'-' | b'0'..=b'9' => encode_json_number(input, pos, out),
        b'[' => {
            if depth + 1 > max_depth {
                return Err(MsgPackValidationError::MaxDepthExceeded);
            }
            *pos += 1;
            skip_json_ws(input, pos);
            if input.get(*pos) == Some(&b']') {
                *pos += 1;
                out.push(0x90);
                return Ok(());
            }
            let mut items_buf: Vec<u8> = Vec::with_capacity(64);
            let mut count: usize = 0;
            loop {
                encode_json_value(
                    input,
                    pos,
                    depth + 1,
                    max_depth,
                    max_elements,
                    elements,
                    &mut items_buf,
                )?;
                count += 1;
                skip_json_ws(input, pos);
                let next: u8 = *input.get(*pos).ok_or(MsgPackValidationError::InvalidJson)?;
                if next == BYTE_COMMA {
                    *pos += 1;
                } else if next == b']' {
                    *pos += 1;
                    break;
                } else {
                    return Err(MsgPackValidationError::InvalidJson);
                }
            }
            write_msgpack_container_header(false, count, out);
            out.extend_from_slice(&items_buf);
            Ok(())
        }
        b'{' => {
            if depth + 1 > max_depth {
                return Err(MsgPackValidationError::MaxDepthExceeded);
            }
            *pos += 1;
            skip_json_ws(input, pos);
            if input.get(*pos) == Some(&b'}') {
                *pos += 1;
                out.push(0x80);
                return Ok(());
            }
            let mut entries_buf: Vec<u8> = Vec::with_capacity(64);
            let mut pairs: usize = 0;
            loop {
                skip_json_ws(input, pos);
                encode_json_string(input, pos, &mut entries_buf)?;
                skip_json_ws(input, pos);
                if input.get(*pos) != Some(&b':') {
                    return Err(MsgPackValidationError::InvalidJson);
                }
                *pos += 1;
                encode_json_value(
                    input,
                    pos,
                    depth + 1,
                    max_depth,
                    max_elements,
                    elements,
                    &mut entries_buf,
                )?;
                pairs += 1;
                skip_json_ws(input, pos);
                let next: u8 = *input.get(*pos).ok_or(MsgPackValidationError::InvalidJson)?;
                if next == BYTE_COMMA {
                    *pos += 1;
                } else if next == b'}' {
                    *pos += 1;
                    break;
                } else {
                    return Err(MsgPackValidationError::InvalidJson);
                }
            }
            write_msgpack_container_header(true, pairs, out);
            out.extend_from_slice(&entries_buf);
            Ok(())
        }
        _ => Err(MsgPackValidationError::InvalidJson),
    }
}

/// Transcodes a UTF-8 JSON payload into canonical shortest-form MessagePack bytes with strict DoS limits.
///
/// # Arguments
///
/// - `&[u8]` - Raw JSON payload bytes.
/// - `usize` - Hard maximum input payload size in bytes.
/// - `usize` - Hard maximum nesting depth.
/// - `usize` - Hard maximum element budget.
///
/// # Returns
///
/// - `Result<Vec<u8>, MsgPackValidationError>` - Canonical MessagePack bytes or validation error.
pub(crate) fn transcode_json_to_msgpack(
    input: &[u8],
    max_payload: usize,
    max_depth: usize,
    max_elements: usize,
) -> Result<Vec<u8>, MsgPackValidationError> {
    if input.is_empty() {
        return Err(MsgPackValidationError::EmptyPayload);
    }
    if input.len() > max_payload {
        return Err(MsgPackValidationError::PayloadTooLarge);
    }
    if from_utf8(input).is_err() {
        return Err(MsgPackValidationError::InvalidUtf8);
    }
    let mut out: Vec<u8> = Vec::with_capacity(input.len());
    let mut pos: usize = 0;
    let mut elements: usize = 0;
    encode_json_value(
        input,
        &mut pos,
        0,
        max_depth,
        max_elements,
        &mut elements,
        &mut out,
    )?;
    skip_json_ws(input, &mut pos);
    if pos != input.len() {
        return Err(MsgPackValidationError::InvalidJson);
    }
    Ok(out)
}

/// Maps a [`RejectKind`] to its HTTP status code.
///
/// # Arguments
///
/// - `RejectKind` - Rejection class.
///
/// # Returns
///
/// - `HttpStatus` - Corresponding HTTP status.
#[inline(always)]
pub(crate) fn reject_http_status(kind: RejectKind) -> HttpStatus {
    match kind {
        RejectKind::BadRequest => HttpStatus::BadRequest,
        RejectKind::NotAcceptable => HttpStatus::NotAcceptable,
        RejectKind::PayloadTooLarge => HttpStatus::PayloadTooLarge,
        RejectKind::UnsupportedMediaType => HttpStatus::UnsupportedMediaType,
    }
}

/// Maps a [`RejectKind`] to its frozen default JSON response body.
///
/// # Arguments
///
/// - `RejectKind` - Rejection class.
///
/// # Returns
///
/// - `&'static [u8]` - Frozen response body bytes.
#[inline(always)]
pub(crate) fn reject_body_bytes(kind: RejectKind) -> &'static [u8] {
    match kind {
        RejectKind::BadRequest => DEFAULT_BODY_400.as_bytes(),
        RejectKind::NotAcceptable => DEFAULT_BODY_406.as_bytes(),
        RejectKind::PayloadTooLarge => DEFAULT_BODY_413.as_bytes(),
        RejectKind::UnsupportedMediaType => DEFAULT_BODY_415.as_bytes(),
    }
}

/// Pre-serializes a frozen HTTP/1.1 rejection wire frame (`400`/`406`/`413`/`415`, full or `HEAD`).
///
/// # Arguments
///
/// - `RejectKind` - Rejection class.
/// - `&str` - Validated `Content-Type` header value.
/// - `bool` - Whether to include `Vary: Accept`.
/// - `bool` - Whether to include `X-MsgPack-Codec: rejected`.
/// - `bool` - When `true`, omits body bytes while preserving `Content-Length` for `HEAD`.
///
/// # Returns
///
/// - `Box<[u8]>` - Frozen HTTP/1.1 wire bytes.
pub(crate) fn build_frozen_reject_wire(
    kind: RejectKind,
    content_type: &str,
    emit_vary: bool,
    emit_codec_header: bool,
    head_only: bool,
) -> Box<[u8]> {
    let status_line: &str = match kind {
        RejectKind::BadRequest => WIRE_STATUS_400,
        RejectKind::NotAcceptable => WIRE_STATUS_406,
        RejectKind::PayloadTooLarge => WIRE_STATUS_413,
        RejectKind::UnsupportedMediaType => WIRE_STATUS_415,
    };
    let body: &[u8] = reject_body_bytes(kind);
    let mut len_buf: [MaybeUninit<u8>; INT_STACK_BUF_LEN] =
        [const { MaybeUninit::uninit() }; INT_STACK_BUF_LEN];
    let len_str: &str = format_usize_stack(body.len(), &mut len_buf);
    let mut wire: Vec<u8> =
        Vec::with_capacity(status_line.len() + content_type.len() + body.len() + 128);
    wire.extend_from_slice(status_line.as_bytes());
    wire.extend_from_slice(WIRE_HDR_CONTENT_TYPE.as_bytes());
    wire.extend_from_slice(content_type.as_bytes());
    wire.extend_from_slice(WIRE_CRLF.as_bytes());
    wire.extend_from_slice(WIRE_HDR_CONTENT_LENGTH.as_bytes());
    wire.extend_from_slice(len_str.as_bytes());
    wire.extend_from_slice(WIRE_CRLF.as_bytes());
    wire.extend_from_slice(WIRE_HDR_KEEP_ALIVE.as_bytes());
    if emit_vary {
        wire.extend_from_slice(WIRE_HDR_VARY_ACCEPT.as_bytes());
    }
    if emit_codec_header {
        wire.extend_from_slice(WIRE_HDR_CODEC_REJECTED.as_bytes());
    }
    wire.extend_from_slice(WIRE_CRLF.as_bytes());
    if !head_only {
        wire.extend_from_slice(body);
    }
    wire.into_boxed_slice()
}

/// Maps a [`MsgPackCodecDecision`] to its canonical `X-MsgPack-Codec` header value.
///
/// # Arguments
///
/// - `MsgPackCodecDecision` - Request/response codec decision.
///
/// # Returns
///
/// - `&'static str` - Canonical lowercase diagnostic status token.
#[inline(always)]
pub(crate) fn codec_status_label(decision: MsgPackCodecDecision) -> &'static str {
    match decision {
        MsgPackCodecDecision::Passthrough => CODEC_STATUS_PASSTHROUGH,
        MsgPackCodecDecision::Validated => CODEC_STATUS_VALIDATED,
        MsgPackCodecDecision::TranscodedRequest => CODEC_STATUS_TRANSCODED_REQ,
        MsgPackCodecDecision::TranscodedResponse => CODEC_STATUS_TRANSCODED_RESP,
        MsgPackCodecDecision::TranscodedBoth => CODEC_STATUS_TRANSCODED_BOTH,
        MsgPackCodecDecision::Bypassed => CODEC_STATUS_BYPASS,
        MsgPackCodecDecision::MonitorViolation => CODEC_STATUS_MONITOR_VIOLATION,
        MsgPackCodecDecision::RejectedBadRequest
        | MsgPackCodecDecision::RejectedNotAcceptable
        | MsgPackCodecDecision::RejectedPayloadTooLarge
        | MsgPackCodecDecision::RejectedUnsupportedMediaType => CODEC_STATUS_REJECTED,
    }
}

/// Borrows the [`MsgPackCodecSummary`] attribute from `ctx` avoiding SipHash on compact maps.
///
/// # Arguments
///
/// - `&'a Context` - Active Hyperlane request context.
///
/// # Returns
///
/// - `Option<&'a MsgPackCodecSummary>` - Borrowed summary reference, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_summary_ref<'a>(ctx: &'a Context) -> Option<&'a MsgPackCodecSummary> {
    let attrs: &'a HashMap<String, ArcAnySendSync> = ctx.get_attributes();
    if attrs.is_empty() {
        return None;
    }
    let slot: &'a ArcAnySendSync = if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        let mut found: Option<&'a ArcAnySendSync> = None;
        for (k, v) in attrs.iter() {
            if k.as_str() == ATTR_MAP_KEY_SUMMARY {
                found = Some(v);
            }
        }
        found?
    } else {
        attrs.get(ATTR_MAP_KEY_SUMMARY)?
    };
    slot.downcast_ref::<MsgPackCodecSummary>()
}

/// Updates or inserts [`MsgPackCodecSummary`] in `ctx`, reusing any unique keep-alive `Arc` slot in place.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `&mut dyn FnMut(&mut MsgPackCodecSummary)` - Mutator callback updating the summary slot.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn with_summary_slot_mut(
    ctx: &mut Context,
    update: &mut dyn FnMut(&mut MsgPackCodecSummary),
) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let existing: Option<&mut ArcAnySendSync> = if attrs.is_empty() {
        None
    } else if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        let mut found: Option<&mut ArcAnySendSync> = None;
        for (k, v) in attrs.iter_mut() {
            if k.as_str() == ATTR_MAP_KEY_SUMMARY {
                found = Some(v);
            }
        }
        found
    } else {
        attrs.get_mut(ATTR_MAP_KEY_SUMMARY)
    };
    if let Some(slot) = existing {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(summary) = any_mut.downcast_mut::<MsgPackCodecSummary>()
        {
            update(summary);
            return;
        }
        let mut fresh: MsgPackCodecSummary = MsgPackCodecSummary::default();
        update(&mut fresh);
        *slot = Arc::new(fresh);
        return;
    }
    let mut fresh: MsgPackCodecSummary = MsgPackCodecSummary::default();
    update(&mut fresh);
    let _: Option<ArcAnySendSync> = attrs.insert(ATTR_MAP_KEY_SUMMARY.to_owned(), Arc::new(fresh));
}

/// Stashes a deferred synchronous rejection kind in `ctx`, reusing any unique keep-alive slot in place.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `RejectKind` - Rejection class to emit asynchronously.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn put_pending_reject(ctx: &mut Context, kind: RejectKind) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let existing: Option<&mut ArcAnySendSync> = if attrs.is_empty() {
        None
    } else if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        let mut found: Option<&mut ArcAnySendSync> = None;
        for (k, v) in attrs.iter_mut() {
            if k.as_str() == ATTR_MAP_KEY_PENDING_REJECT {
                found = Some(v);
            }
        }
        found
    } else {
        attrs.get_mut(ATTR_MAP_KEY_PENDING_REJECT)
    };
    if let Some(slot) = existing {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(state) = any_mut.downcast_mut::<PendingRejectSlot>()
        {
            state.kind = Some(kind);
            return;
        }
        *slot = Arc::new(PendingRejectSlot { kind: Some(kind) });
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(
        ATTR_MAP_KEY_PENDING_REJECT.to_owned(),
        Arc::new(PendingRejectSlot { kind: Some(kind) }),
    );
}

/// Consumes any deferred synchronous rejection kind from `ctx`, retaining the keep-alive slot for reuse.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
///
/// # Returns
///
/// - `Option<RejectKind>` - Staged rejection class, if any.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn take_pending_reject(ctx: &mut Context) -> Option<RejectKind> {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if attrs.is_empty() {
        return None;
    }
    let existing: Option<&mut ArcAnySendSync> = if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        let mut found: Option<&mut ArcAnySendSync> = None;
        for (k, v) in attrs.iter_mut() {
            if k.as_str() == ATTR_MAP_KEY_PENDING_REJECT {
                found = Some(v);
            }
        }
        found
    } else {
        attrs.get_mut(ATTR_MAP_KEY_PENDING_REJECT)
    };
    let slot: &mut ArcAnySendSync = existing?;
    if let Some(any_mut) = Arc::get_mut(slot)
        && let Some(state) = any_mut.downcast_mut::<PendingRejectSlot>()
    {
        return state.kind.take();
    }
    let val: Option<RejectKind> = slot
        .downcast_ref::<PendingRejectSlot>()
        .and_then(|state: &PendingRejectSlot| state.kind);
    let _: Option<ArcAnySendSync> = attrs.remove(ATTR_MAP_KEY_PENDING_REJECT);
    val
}
