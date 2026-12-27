use super::*;

/// Returns the calling thread's stable telemetry stripe index in `0..TELEMETRY_STRIPE_COUNT`.
///
/// # Returns
///
/// - `usize` - Cache-line-isolated telemetry stripe index.
#[inline(always)]
pub(crate) fn current_telemetry_stripe() -> usize {
    TELEMETRY_STRIPE_INDEX.with(|idx: &usize| *idx)
}

/// Finds the first offset of `needle_a` or `needle_b` inside `bytes` using NEON, SSE2, or SWAR scanning.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice to scan.
/// - `u8` - First target delimiter byte.
/// - `u8` - Second target delimiter byte.
///
/// # Returns
///
/// - `Option<usize>` - Zero-based offset of the first matching byte, if present.
#[inline(always)]
pub(crate) fn find_either_byte_simd(bytes: &[u8], needle_a: u8, needle_b: u8) -> Option<usize> {
    let len: usize = bytes.len();
    let mut index: usize = 0;
    #[cfg(target_arch = "aarch64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let va: uint8x16_t = vdupq_n_u8(needle_a);
            let vb: uint8x16_t = vdupq_n_u8(needle_b);
            while index + 16 <= len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(index));
                let eq: uint8x16_t = vorrq_u8(vceqq_u8(chunk, va), vceqq_u8(chunk, vb));
                if vmaxvq_u8(eq) != 0 {
                    let nibbles: u64 = vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(eq), 4)),
                        0,
                    );
                    return Some(index + ((nibbles.trailing_zeros() as usize) >> 2));
                }
                index += 16;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let va: __m128i = _mm_set1_epi8(needle_a as i8);
            let vb: __m128i = _mm_set1_epi8(needle_b as i8);
            while index + 16 <= len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(index).cast::<__m128i>());
                let eq: __m128i =
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, va), _mm_cmpeq_epi8(chunk, vb));
                let mask: i32 = _mm_movemask_epi8(eq);
                if mask != 0 {
                    return Some(index + (mask.trailing_zeros() as usize));
                }
                index += 16;
            }
        }
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let mask_a: u64 = u64::from_ne_bytes([needle_a; 8]);
        let mask_b: u64 = u64::from_ne_bytes([needle_b; 8]);
        let lo_ones: u64 = 0x0101_0101_0101_0101u64;
        let hi_bits: u64 = 0x8080_8080_8080_8080u64;
        while index + 8 <= len {
            let mut block: [u8; 8] = [0u8; 8];
            block.copy_from_slice(&bytes[index..index + 8]);
            let word: u64 = u64::from_le_bytes(block);
            let xa: u64 = word ^ mask_a;
            let xb: u64 = word ^ mask_b;
            let ma: u64 = xa.wrapping_sub(lo_ones) & !xa & hi_bits;
            let mb: u64 = xb.wrapping_sub(lo_ones) & !xb & hi_bits;
            let combined: u64 = ma | mb;
            if combined != 0 {
                return Some(index + ((combined.trailing_zeros() as usize) >> 3));
            }
            index += 8;
        }
    }
    while index < len {
        let byte: u8 = bytes[index];
        if byte == needle_a || byte == needle_b {
            return Some(index);
        }
        index += 1;
    }
    None
}

/// Extracts the trimmed media-type essence before any `;` parameter separator using SIMD scanning.
///
/// # Arguments
///
/// - `&str` - Raw `Content-Type` header value.
///
/// # Returns
///
/// - `&str` - Trimmed media-type essence without parameters.
#[inline(always)]
pub(crate) fn extract_media_essence(raw: &str) -> &str {
    let bytes: &[u8] = raw.as_bytes();
    let end: usize = find_either_byte_simd(bytes, b';', b';').unwrap_or(bytes.len());
    raw[..end].trim()
}

/// Reports whether a `Content-Type` value denotes CBOR (`application/cbor` or optional `+cbor` structured suffix).
///
/// # Arguments
///
/// - `&str` - Raw `Content-Type` header value.
/// - `bool` - Whether structured `+cbor` suffixes (e.g. `application/problem+cbor`) are accepted.
///
/// # Returns
///
/// - `bool` - `true` when the media type denotes CBOR.
#[inline(always)]
pub(crate) fn is_cbor_media_type(raw: &str, accept_structured_suffix: bool) -> bool {
    let essence: &str = extract_media_essence(raw);
    if essence.eq_ignore_ascii_case(MEDIA_TYPE_CBOR) {
        return true;
    }
    if accept_structured_suffix && essence.len() > MEDIA_SUFFIX_CBOR.len() {
        let suffix_start: usize = essence.len() - MEDIA_SUFFIX_CBOR.len();
        if essence.as_bytes()[suffix_start..].eq_ignore_ascii_case(MEDIA_SUFFIX_CBOR.as_bytes())
            && essence[..suffix_start].contains('/')
        {
            return true;
        }
    }
    false
}

/// Reports whether a `Content-Type` value denotes JSON (`application/json` or `+json` structured suffix).
///
/// # Arguments
///
/// - `&str` - Raw `Content-Type` header value.
///
/// # Returns
///
/// - `bool` - `true` when the media type denotes JSON.
#[inline(always)]
pub(crate) fn is_json_media_type(raw: &str) -> bool {
    let essence: &str = extract_media_essence(raw);
    if essence.eq_ignore_ascii_case(MEDIA_TYPE_JSON) {
        return true;
    }
    if essence.len() > MEDIA_SUFFIX_JSON.len() {
        let suffix_start: usize = essence.len() - MEDIA_SUFFIX_JSON.len();
        if essence.as_bytes()[suffix_start..].eq_ignore_ascii_case(MEDIA_SUFFIX_JSON.as_bytes())
            && essence[..suffix_start].contains('/')
        {
            return true;
        }
    }
    false
}

/// Parses an RFC 9110 `q=` quality value (`0.000`..=`1.000`) into fixed-point milli-units (`0..=1000`).
///
/// # Arguments
///
/// - `&str` - Raw quality parameter value after `q=`.
///
/// # Returns
///
/// - `Option<u16>` - Fixed-point quality in `0..=1000`, or `None` when malformed.
pub(crate) fn parse_accept_quality(raw: &str) -> Option<u16> {
    let bytes: &[u8] = raw.trim().as_bytes();
    if bytes.is_empty() {
        return None;
    }
    match bytes[0] {
        b'1' => {
            if bytes.len() == 1 {
                return Some(QUALITY_MAX);
            }
            if bytes[1] != b'.' || bytes.len() > 5 {
                return None;
            }
            for &digit in &bytes[2..] {
                if digit != b'0' {
                    return None;
                }
            }
            Some(QUALITY_MAX)
        }
        b'0' => {
            if bytes.len() == 1 {
                return Some(0);
            }
            if bytes[1] != b'.' || bytes.len() > 5 {
                return None;
            }
            let frac: &[u8] = &bytes[2..];
            let mut value: u16 = 0;
            let mut scale: u16 = 100;
            for &digit in frac {
                if !digit.is_ascii_digit() {
                    return None;
                }
                value += u16::from(digit - b'0') * scale;
                scale /= 10;
            }
            Some(value)
        }
        _ => None,
    }
}

/// Evaluates an HTTP `Accept` header using SIMD delimiter scanning to negotiate CBOR vs JSON preference.
///
/// # Arguments
///
/// - `Option<&str>` - Optional raw `Accept` header value.
/// - `bool` - Whether structured `+cbor` ranges count as CBOR preferences.
/// - `bool` - When `true`, requires CBOR acceptability strictly (`StrictCborOnly` mode).
///
/// # Returns
///
/// - `CborNegotiatedFormat` - Negotiated response representation.
pub(crate) fn negotiate_accept_format(
    accept_header: Option<&str>,
    accept_structured_suffix: bool,
    cbor_only: bool,
) -> CborNegotiatedFormat {
    let Some(raw) = accept_header else {
        return if cbor_only {
            CborNegotiatedFormat::Cbor
        } else {
            CborNegotiatedFormat::Default
        };
    };
    let trimmed_all: &str = raw.trim();
    if trimmed_all.is_empty() {
        return if cbor_only {
            CborNegotiatedFormat::Cbor
        } else {
            CborNegotiatedFormat::Default
        };
    }
    let mut cbor_q: Option<u16> = None;
    let mut json_q: Option<u16> = None;
    let mut app_any_q: Option<u16> = None;
    let mut star_any_q: Option<u16> = None;
    let bytes: &[u8] = trimmed_all.as_bytes();
    let mut pos: usize = 0;
    while pos < bytes.len() {
        let rest: &[u8] = &bytes[pos..];
        let seg_len: usize = find_either_byte_simd(rest, b',', b',').unwrap_or(rest.len());
        let item: &str = trimmed_all[pos..pos + seg_len].trim();
        pos += seg_len + usize::from(pos + seg_len < bytes.len());
        if item.is_empty() {
            continue;
        }
        let item_bytes: &[u8] = item.as_bytes();
        let semi_pos: usize =
            find_either_byte_simd(item_bytes, b';', b';').unwrap_or(item_bytes.len());
        let media: &str = item[..semi_pos].trim();
        let mut quality: u16 = QUALITY_MAX;
        let mut param_valid: bool = true;
        if semi_pos < item.len() {
            let mut p_pos: usize = semi_pos + 1;
            while p_pos < item_bytes.len() {
                let p_rest: &[u8] = &item_bytes[p_pos..];
                let p_len: usize =
                    find_either_byte_simd(p_rest, b';', b';').unwrap_or(p_rest.len());
                let param: &str = item[p_pos..p_pos + p_len].trim();
                p_pos += p_len + usize::from(p_pos + p_len < item_bytes.len());
                if let Some((key, val)) = param.split_once('=')
                    && key.trim().eq_ignore_ascii_case("q")
                {
                    match parse_accept_quality(val) {
                        Some(q) => quality = q,
                        None => param_valid = false,
                    }
                    break;
                }
            }
        }
        if !param_valid {
            continue;
        }
        if is_cbor_media_type(media, accept_structured_suffix) {
            cbor_q = Some(cbor_q.map_or(quality, |prev: u16| prev.max(quality)));
        } else if is_json_media_type(media) {
            json_q = Some(json_q.map_or(quality, |prev: u16| prev.max(quality)));
        } else if media.eq_ignore_ascii_case(MEDIA_RANGE_APP_ANY) {
            app_any_q = Some(app_any_q.map_or(quality, |prev: u16| prev.max(quality)));
        } else if media == MEDIA_RANGE_ANY {
            star_any_q = Some(star_any_q.map_or(quality, |prev: u16| prev.max(quality)));
        }
    }
    let effective_cbor: u16 = cbor_q.or(app_any_q).or(star_any_q).unwrap_or(0);
    let effective_json: u16 = json_q.or(app_any_q).or(star_any_q).unwrap_or(0);
    if cbor_only {
        return if effective_cbor > 0 {
            CborNegotiatedFormat::Cbor
        } else {
            CborNegotiatedFormat::Unacceptable
        };
    }
    if effective_cbor == 0 && effective_json == 0 {
        return CborNegotiatedFormat::Unacceptable;
    }
    if cbor_q.is_some_and(|q: u16| q > 0 && q >= effective_json) {
        return CborNegotiatedFormat::Cbor;
    }
    if json_q.is_some_and(|q: u16| q > 0) {
        return CborNegotiatedFormat::Json;
    }
    CborNegotiatedFormat::Default
}

/// Finds the first value for a case-insensitive header name inside [`RequestHeaders`].
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Request header map.
/// - `&str` - Lowercase canonical header name.
///
/// # Returns
///
/// - `Option<&'a str>` - First value for the matched header, if present.
#[inline(always)]
pub(crate) fn find_request_header_value<'a>(
    headers: &'a RequestHeaders,
    lower_name: &str,
) -> Option<&'a str> {
    if let Some(values) = headers.get(lower_name) {
        return values.front().map(String::as_str);
    }
    let mut matched: Option<&'a str> = None;
    for (key, values) in headers.iter() {
        if key.eq_ignore_ascii_case(lower_name) {
            matched = values.front().map(String::as_str);
        }
    }
    matched
}

/// Finds the first value for a case-insensitive header name inside [`ResponseHeaders`].
///
/// # Arguments
///
/// - `&'a ResponseHeaders` - Response header map.
/// - `&str` - Lowercase canonical header name.
///
/// # Returns
///
/// - `Option<&'a str>` - First value for the matched header, if present.
#[inline(always)]
pub(crate) fn find_response_header_value<'a>(
    headers: &'a ResponseHeaders,
    lower_name: &str,
) -> Option<&'a str> {
    if let Some(values) = headers.get(lower_name) {
        return values.front().map(String::as_str);
    }
    let mut matched: Option<&'a str> = None;
    for (key, values) in headers.iter() {
        if key.eq_ignore_ascii_case(lower_name) {
            matched = values.front().map(String::as_str);
        }
    }
    matched
}

/// Removes any existing header entries matching `lower_name` case-insensitively and sets the new value on `Request`.
///
/// # Arguments
///
/// - `&mut Request` - Mutable HTTP request.
/// - `&str` - Lowercase header name to replace.
/// - `&str` - Replacement header value.
pub(crate) fn replace_request_header(request: &mut Request, lower_name: &str, value: &str) {
    let headers: &mut RequestHeaders = request.get_mut_headers();
    headers.retain(|key: &String, _: &mut VecDeque<String>| !key.eq_ignore_ascii_case(lower_name));
    let mut values: VecDeque<String> = VecDeque::with_capacity(1);
    values.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = headers.insert(lower_name.to_owned(), values);
}

/// Removes any existing header entries matching `lower_name` case-insensitively and sets the new value on `Response`.
///
/// # Arguments
///
/// - `&mut Response` - Mutable HTTP response.
/// - `&str` - Canonical header name to insert.
/// - `&str` - Lowercase comparison key.
/// - `&str` - Replacement header value.
pub(crate) fn replace_response_header(
    response: &mut Response,
    canonical_name: &str,
    lower_name: &str,
    value: &str,
) {
    let headers: &mut ResponseHeaders = response.get_mut_headers();
    headers.retain(|key: &String, _: &mut VecDeque<String>| !key.eq_ignore_ascii_case(lower_name));
    let _: &mut Response = response.set_header(canonical_name, value);
}

/// Merges `Accept` into the response `Vary` header without duplicating existing tokens.
///
/// # Arguments
///
/// - `&mut Response` - Outgoing HTTP response.
pub(crate) fn merge_vary_accept(response: &mut Response) {
    let existing: Option<String> =
        find_response_header_value(response.get_headers(), HEADER_VARY_LOWER).map(str::to_owned);
    match existing {
        None => {
            let _: &mut Response = response.set_header(VARY, VARY_TOKEN_ACCEPT);
        }
        Some(raw) => {
            let already_present: bool = raw.split(',').any(|token: &str| {
                let t: &str = token.trim();
                t == "*" || t.eq_ignore_ascii_case(VARY_TOKEN_ACCEPT)
            });
            if !already_present {
                let mut merged: String = String::with_capacity(raw.len() + 8);
                merged.push_str(raw.trim());
                if !merged.is_empty() {
                    merged.push_str(", ");
                }
                merged.push_str(VARY_TOKEN_ACCEPT);
                replace_response_header(response, VARY, HEADER_VARY_LOWER, merged.as_str());
            }
        }
    }
}

/// Validates and normalizes a route path rule ensuring a leading `/` and rejecting control characters or queries.
///
/// # Arguments
///
/// - `&str` - Raw route path rule string.
///
/// # Returns
///
/// - `Result<String, CborCodecError>` - Normalized path rule or [`CborCodecError::InvalidPathRule`].
pub(crate) fn normalize_route_path(raw: &str) -> Result<String, CborCodecError> {
    if raw.is_empty()
        || !raw.starts_with('/')
        || raw
            .bytes()
            .any(|b: u8| b <= 0x20 || b == 0x7F || b == b'?' || b == b'#')
    {
        return Err(CborCodecError::InvalidPathRule(raw.to_owned()));
    }
    let trimmed: &str = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        return Ok(ROOT_PATH.to_owned());
    }
    Ok(trimmed.to_owned())
}

/// Sets the bit for `byte` inside a 256-bit prefilter mask `[u64; 4]`.
///
/// # Arguments
///
/// - `&mut [u64; 4]` - Target 256-bit mask.
/// - `u8` - Byte value to mark.
#[inline(always)]
pub(crate) fn set_u256_mask_bit(mask: &mut [u64; 4], byte: u8) {
    let idx: usize = usize::from(byte >> 6);
    let bit: u64 = 1u64 << (byte & 63);
    mask[idx] |= bit;
}

/// Tests whether `byte` is marked inside a 256-bit prefilter mask `[u64; 4]`.
///
/// # Arguments
///
/// - `&[u64; 4]` - 256-bit mask.
/// - `u8` - Byte value to test.
///
/// # Returns
///
/// - `bool` - `true` when the bit for `byte` is set.
#[inline(always)]
pub(crate) fn test_u256_mask_bit(mask: &[u64; 4], byte: u8) -> bool {
    let idx: usize = usize::from(byte >> 6);
    let bit: u64 = 1u64 << (byte & 63);
    (mask[idx] & bit) != 0
}

/// Reports whether `path` matches `prefix` on a clean `/` segment boundary.
///
/// # Arguments
///
/// - `&str` - Incoming request path.
/// - `&str` - Normalized prefix rule (no trailing `/` unless `"/"`).
///
/// # Returns
///
/// - `bool` - `true` when `path` equals `prefix` or starts with `prefix/` (or `prefix == "/"`).
#[inline(always)]
pub(crate) fn matches_segment_prefix(path: &str, prefix: &str) -> bool {
    if prefix == ROOT_PATH {
        return path.starts_with('/');
    }
    if !path.starts_with(prefix) {
        return false;
    }
    let rest: &[u8] = &path.as_bytes()[prefix.len()..];
    rest.is_empty() || rest[0] == b'/'
}

/// Builds pre-frozen HTTP/1.1 full and `HEAD` rejection wire frames for a given status code.
///
/// # Arguments
///
/// - `usize` - HTTP rejection status code (`400`, `406`, `413`, or `415`).
/// - `&str` - HTTP reason phrase.
/// - `&str` - Response body text.
/// - `bool` - Whether to include `vary: Accept`.
/// - `bool` - Whether to include `x-cbor-codec: rejected`.
///
/// # Returns
///
/// - `(Box<[u8]>, Box<[u8]>)` - `(full_wire_frame, head_wire_frame)`.
pub(crate) fn build_frozen_frame_pair(
    status: usize,
    reason: &str,
    body: &str,
    emit_vary_accept: bool,
    emit_diagnostic_header: bool,
) -> (Box<[u8]>, Box<[u8]>) {
    let mut head: String = String::with_capacity(192);
    head.push_str(WIRE_HTTP11_PREFIX);
    head.push_str(&status.to_string());
    head.push(' ');
    head.push_str(reason);
    head.push_str(WIRE_CONTENT_TYPE_PREFIX);
    head.push_str(REJECT_CONTENT_TYPE);
    head.push_str(WIRE_CONTENT_LENGTH_PREFIX);
    head.push_str(&body.len().to_string());
    if emit_vary_accept {
        head.push_str(WIRE_VARY_ACCEPT_HEADER);
    }
    if emit_diagnostic_header {
        head.push_str(WIRE_CODEC_REJECTED_HEADER);
    }
    head.push_str(WIRE_CRLF_END);
    let head_bytes: Box<[u8]> = head.as_bytes().to_vec().into_boxed_slice();
    let mut full: Vec<u8> = Vec::with_capacity(head_bytes.len() + body.len());
    full.extend_from_slice(&head_bytes);
    full.extend_from_slice(body.as_bytes());
    (full.into_boxed_slice(), head_bytes)
}

/// Stores `summary` under [`CBOR_CODEC_ATTR`], reusing the existing keep-alive slot when present.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `CborCodecSummary` - Summary value to stash.
#[inline(always)]
pub(crate) fn stash_summary_reusing_slot(ctx: &mut Context, summary: CborCodecSummary) {
    let _: &mut Context = ctx.set_attribute(CBOR_CODEC_ATTR, summary);
}

/// Decodes one RFC 8949 initial byte and integer argument starting at `pos`.
///
/// # Arguments
///
/// - `&[u8]` - Full CBOR input slice.
/// - `usize` - Start byte index.
///
/// # Returns
///
/// - `Result<DecodedCborHead, CborViolationKind>` - `(major, ai, arg, is_minimal, next_pos)`.
pub(crate) fn decode_cbor_head(
    input: &[u8],
    pos: usize,
) -> Result<DecodedCborHead, CborViolationKind> {
    let Some(&initial) = input.get(pos) else {
        return Err(CborViolationKind::Truncated);
    };
    let major: u8 = initial >> 5;
    let ai: u8 = initial & 0x1F;
    let next: usize = pos + 1;
    match ai {
        0..=23 => Ok((major, ai, u64::from(ai), true, next)),
        AI_ONE_BYTE => {
            let Some(&b0) = input.get(next) else {
                return Err(CborViolationKind::Truncated);
            };
            let minimal: bool = b0 >= 24;
            Ok((major, ai, u64::from(b0), minimal, next + 1))
        }
        AI_TWO_BYTES => {
            if next + 2 > input.len() {
                return Err(CborViolationKind::Truncated);
            }
            let val: u16 = u16::from_be_bytes([input[next], input[next + 1]]);
            let minimal: bool = val > u16::from(u8::MAX);
            Ok((major, ai, u64::from(val), minimal, next + 2))
        }
        AI_FOUR_BYTES => {
            if next + 4 > input.len() {
                return Err(CborViolationKind::Truncated);
            }
            let val: u32 = u32::from_be_bytes([
                input[next],
                input[next + 1],
                input[next + 2],
                input[next + 3],
            ]);
            let minimal: bool = val > u32::from(u16::MAX);
            Ok((major, ai, u64::from(val), minimal, next + 4))
        }
        AI_EIGHT_BYTES => {
            if next + 8 > input.len() {
                return Err(CborViolationKind::Truncated);
            }
            let val: u64 = u64::from_be_bytes([
                input[next],
                input[next + 1],
                input[next + 2],
                input[next + 3],
                input[next + 4],
                input[next + 5],
                input[next + 6],
                input[next + 7],
            ]);
            let minimal: bool = val > u64::from(u32::MAX);
            Ok((major, ai, val, minimal, next + 8))
        }
        AI_INDEFINITE => Ok((major, ai, 0, false, next)),
        _ => Err(CborViolationKind::ReservedAdditionalInfo),
    }
}

/// Checks whether a CBOR semantic tag number is permitted under `policy` and sorted `tag_list`.
///
/// # Arguments
///
/// - `u64` - Decoded RFC 8949 semantic tag number.
/// - `CborTagPolicy` - Active tag policy.
/// - `&[u64]` - Sorted tag list for allowlist/denylist evaluation.
///
/// # Returns
///
/// - `bool` - `true` when the tag is allowed.
#[inline(always)]
pub(crate) fn is_cbor_tag_allowed(tag: u64, policy: CborTagPolicy, tag_list: &[u64]) -> bool {
    match policy {
        CborTagPolicy::AllowAll => true,
        CborTagPolicy::DenyAll => false,
        CborTagPolicy::AllowList => tag_list.binary_search(&tag).is_ok(),
        CborTagPolicy::DenyList => tag_list.binary_search(&tag).is_err(),
    }
}

/// Checks whether an IEEE 754 `f16` bit pattern can be losslessly represented as a finite `f64`.
///
/// # Arguments
///
/// - `u16` - Raw big-endian IEEE 754 binary16 bits.
///
/// # Returns
///
/// - `f64` - Decoded IEEE 754 double-precision value.
pub(crate) fn decode_f16_bits(bits: u16) -> f64 {
    let sign: f64 = if (bits & 0x8000) != 0 { -1.0 } else { 1.0 };
    let exp: u16 = (bits >> 10) & 0x1F;
    let frac: u16 = bits & 0x03FF;
    if exp == 0 {
        return sign * (f64::from(frac) * 2.0_f64.powi(-24));
    }
    if exp == 31 {
        return if frac == 0 {
            sign * f64::INFINITY
        } else {
            f64::NAN
        };
    }
    let mantissa: f64 = 1.0 + f64::from(frac) / 1024.0;
    sign * mantissa * 2.0_f64.powi(i32::from(exp) - 15)
}

/// Validates an indefinite-length byte or text string (major type 2 or 3 with `ai=31`).
///
/// # Arguments
///
/// - `&[u8]` - Full CBOR input bytes.
/// - `usize` - Position immediately after the indefinite header byte.
/// - `u8` - Expected chunk major type (`MAJOR_BYTES` or `MAJOR_TEXT`).
/// - `usize` - Maximum remaining item budget.
/// - `&mut usize` - Running item counter incremented per chunk.
///
/// # Returns
///
/// - `Result<usize, CborViolationKind>` - Byte offset immediately after the terminating `0xff`.
pub(crate) fn validate_indefinite_string(
    input: &[u8],
    mut pos: usize,
    expected_major: u8,
    max_items: usize,
    item_count: &mut usize,
) -> Result<usize, CborViolationKind> {
    loop {
        let Some(&byte) = input.get(pos) else {
            return Err(CborViolationKind::Truncated);
        };
        if byte == CBOR_BREAK_BYTE {
            return Ok(pos + 1);
        }
        *item_count += 1;
        if *item_count > max_items {
            return Err(CborViolationKind::MaxItemsExceeded);
        }
        let (major, ai, arg, _, next): DecodedCborHead = decode_cbor_head(input, pos)?;
        if major != expected_major || ai == AI_INDEFINITE {
            return Err(CborViolationKind::IndefiniteLengthDisallowed);
        }
        let chunk_len: usize = usize::try_from(arg).map_err(|_: _| CborViolationKind::Truncated)?;
        let end: usize = next
            .checked_add(chunk_len)
            .ok_or(CborViolationKind::Truncated)?;
        if end > input.len() {
            return Err(CborViolationKind::Truncated);
        }
        if expected_major == MAJOR_TEXT && from_utf8(&input[next..end]).is_err() {
            return Err(CborViolationKind::InvalidUtf8);
        }
        pos = end;
    }
}

/// Iteratively validates an RFC 8949 CBOR payload enforcing depth, item, size, UTF-8, tag,
/// deterministic, and duplicate map-key invariants without recursion.
///
/// # Arguments
///
/// - `&[u8]` - Candidate CBOR payload bytes.
/// - `CborValidateOpts<'_>` - Validation policy and resource limits.
///
/// # Returns
///
/// - `Result<CborValidationReport, CborViolationKind>` - Structural validation report or violation kind.
pub(crate) fn validate_cbor_bytes(
    input: &[u8],
    opts: CborValidateOpts<'_>,
) -> Result<CborValidationReport, CborViolationKind> {
    if input.len() > opts.max_body_bytes {
        return Err(CborViolationKind::MaxBodyBytesExceeded);
    }
    if input.is_empty() {
        return Err(CborViolationKind::Truncated);
    }
    let mut frames: Vec<CborFrameKind> = Vec::with_capacity(16);
    let mut map_keys: Vec<(usize, usize)> = Vec::new();
    let mut key_start_stack: Vec<usize> = Vec::new();
    let mut pos: usize = 0;
    let mut item_count: usize = 0;
    let mut max_depth_seen: usize = 0;
    let mut tag_count: usize = 0;
    let mut is_deterministic: bool = true;
    let mut root_started: bool = false;
    let mut pending_tags: usize = 0;
    loop {
        if root_started && frames.is_empty() && pending_tags == 0 {
            break;
        }
        if let Some(top) = frames.last().copied() {
            match top {
                CborFrameKind::IndefiniteArray => {
                    let Some(&byte) = input.get(pos) else {
                        return Err(CborViolationKind::Truncated);
                    };
                    if byte == CBOR_BREAK_BYTE {
                        pos += 1;
                        let _: Option<CborFrameKind> = frames.pop();
                        finish_validated_item(
                            input,
                            pos,
                            &mut frames,
                            &mut map_keys,
                            &mut key_start_stack,
                            opts.reject_duplicate_keys,
                        )?;
                        continue;
                    }
                }
                CborFrameKind::IndefiniteMap {
                    expecting_key,
                    key_base,
                } => {
                    let Some(&byte) = input.get(pos) else {
                        return Err(CborViolationKind::Truncated);
                    };
                    if byte == CBOR_BREAK_BYTE {
                        if !expecting_key {
                            return Err(CborViolationKind::Truncated);
                        }
                        pos += 1;
                        let _: Option<CborFrameKind> = frames.pop();
                        map_keys.truncate(key_base);
                        finish_validated_item(
                            input,
                            pos,
                            &mut frames,
                            &mut map_keys,
                            &mut key_start_stack,
                            opts.reject_duplicate_keys,
                        )?;
                        continue;
                    }
                }
                CborFrameKind::Array { .. } | CborFrameKind::Map { .. } => {}
            }
        }
        let item_start: usize = pos;
        let is_map_key_start: bool = pending_tags == 0
            && matches!(
                frames.last(),
                Some(
                    CborFrameKind::Map {
                        expecting_key: true,
                        ..
                    } | CborFrameKind::IndefiniteMap {
                        expecting_key: true,
                        ..
                    }
                )
            );
        if is_map_key_start {
            key_start_stack.push(item_start);
        }
        root_started = true;
        item_count += 1;
        if item_count > opts.max_items {
            return Err(CborViolationKind::MaxItemsExceeded);
        }
        let (major, ai, arg, minimal, next): DecodedCborHead = decode_cbor_head(input, pos)?;
        if ai == AI_INDEFINITE {
            is_deterministic = false;
            if opts.require_deterministic {
                return Err(CborViolationKind::IndefiniteLengthDisallowed);
            }
        } else if major != MAJOR_SIMPLE && !minimal {
            is_deterministic = false;
            if opts.require_deterministic {
                return Err(CborViolationKind::NonCanonicalEncoding);
            }
        }
        match major {
            MAJOR_UINT | MAJOR_NEGINT => {
                if ai == AI_INDEFINITE {
                    return Err(CborViolationKind::IndefiniteLengthDisallowed);
                }
                pos = next;
                pending_tags = 0;
                finish_validated_item(
                    input,
                    pos,
                    &mut frames,
                    &mut map_keys,
                    &mut key_start_stack,
                    opts.reject_duplicate_keys,
                )?;
            }
            MAJOR_BYTES | MAJOR_TEXT => {
                if ai == AI_INDEFINITE {
                    pos = validate_indefinite_string(
                        input,
                        next,
                        major,
                        opts.max_items,
                        &mut item_count,
                    )?;
                } else {
                    let byte_len: usize =
                        usize::try_from(arg).map_err(|_: _| CborViolationKind::Truncated)?;
                    let end: usize = next
                        .checked_add(byte_len)
                        .ok_or(CborViolationKind::Truncated)?;
                    if end > input.len() {
                        return Err(CborViolationKind::Truncated);
                    }
                    if major == MAJOR_TEXT && from_utf8(&input[next..end]).is_err() {
                        return Err(CborViolationKind::InvalidUtf8);
                    }
                    pos = end;
                }
                pending_tags = 0;
                finish_validated_item(
                    input,
                    pos,
                    &mut frames,
                    &mut map_keys,
                    &mut key_start_stack,
                    opts.reject_duplicate_keys,
                )?;
            }
            MAJOR_ARRAY => {
                pos = next;
                pending_tags = 0;
                if ai == AI_INDEFINITE {
                    let next_depth: usize = frames.len() + 1;
                    if next_depth > opts.max_depth {
                        return Err(CborViolationKind::MaxDepthExceeded);
                    }
                    max_depth_seen = max_depth_seen.max(next_depth);
                    frames.push(CborFrameKind::IndefiniteArray);
                } else {
                    let count: usize =
                        usize::try_from(arg).map_err(|_: _| CborViolationKind::MaxItemsExceeded)?;
                    if count == 0 {
                        let next_depth: usize = frames.len() + 1;
                        if next_depth > opts.max_depth {
                            return Err(CborViolationKind::MaxDepthExceeded);
                        }
                        max_depth_seen = max_depth_seen.max(next_depth);
                        finish_validated_item(
                            input,
                            pos,
                            &mut frames,
                            &mut map_keys,
                            &mut key_start_stack,
                            opts.reject_duplicate_keys,
                        )?;
                    } else {
                        if count > opts.max_items {
                            return Err(CborViolationKind::MaxItemsExceeded);
                        }
                        let next_depth: usize = frames.len() + 1;
                        if next_depth > opts.max_depth {
                            return Err(CborViolationKind::MaxDepthExceeded);
                        }
                        max_depth_seen = max_depth_seen.max(next_depth);
                        frames.push(CborFrameKind::Array { remaining: count });
                    }
                }
            }
            MAJOR_MAP => {
                pos = next;
                pending_tags = 0;
                let key_base: usize = map_keys.len();
                if ai == AI_INDEFINITE {
                    let next_depth: usize = frames.len() + 1;
                    if next_depth > opts.max_depth {
                        return Err(CborViolationKind::MaxDepthExceeded);
                    }
                    max_depth_seen = max_depth_seen.max(next_depth);
                    frames.push(CborFrameKind::IndefiniteMap {
                        expecting_key: true,
                        key_base,
                    });
                } else {
                    let pairs: usize =
                        usize::try_from(arg).map_err(|_: _| CborViolationKind::MaxItemsExceeded)?;
                    if pairs == 0 {
                        let next_depth: usize = frames.len() + 1;
                        if next_depth > opts.max_depth {
                            return Err(CborViolationKind::MaxDepthExceeded);
                        }
                        max_depth_seen = max_depth_seen.max(next_depth);
                        finish_validated_item(
                            input,
                            pos,
                            &mut frames,
                            &mut map_keys,
                            &mut key_start_stack,
                            opts.reject_duplicate_keys,
                        )?;
                    } else {
                        if pairs.saturating_mul(2) > opts.max_items {
                            return Err(CborViolationKind::MaxItemsExceeded);
                        }
                        let next_depth: usize = frames.len() + 1;
                        if next_depth > opts.max_depth {
                            return Err(CborViolationKind::MaxDepthExceeded);
                        }
                        max_depth_seen = max_depth_seen.max(next_depth);
                        frames.push(CborFrameKind::Map {
                            remaining_pairs: pairs,
                            expecting_key: true,
                            key_base,
                        });
                    }
                }
            }
            MAJOR_TAG => {
                if ai == AI_INDEFINITE {
                    return Err(CborViolationKind::IndefiniteLengthDisallowed);
                }
                if !is_cbor_tag_allowed(arg, opts.tag_policy, opts.tag_list) {
                    return Err(CborViolationKind::DisallowedTag);
                }
                tag_count += 1;
                pending_tags += 1;
                if frames.len() + pending_tags > opts.max_depth {
                    return Err(CborViolationKind::MaxDepthExceeded);
                }
                pos = next;
            }
            _ => {
                if ai == AI_INDEFINITE {
                    return Err(CborViolationKind::Truncated);
                }
                if ai == AI_ONE_BYTE && arg < 32 {
                    return Err(CborViolationKind::NonCanonicalEncoding);
                }
                pos = next;
                pending_tags = 0;
                finish_validated_item(
                    input,
                    pos,
                    &mut frames,
                    &mut map_keys,
                    &mut key_start_stack,
                    opts.reject_duplicate_keys,
                )?;
            }
        }
    }
    if pos != input.len() {
        return Err(CborViolationKind::TrailingBytes);
    }
    Ok(CborValidationReport {
        byte_len: pos,
        item_count,
        max_depth_seen,
        tag_count,
        is_deterministic,
    })
}

/// Advances enclosing container frames after one complete CBOR data item finishes at `item_end`.
///
/// # Arguments
///
/// - `&[u8]` - Full CBOR input slice.
/// - `usize` - End byte offset of the item that just completed.
/// - `&mut Vec<CborFrameKind>` - Active container frame stack.
/// - `&mut Vec<(usize, usize)>` - Recorded encoded map-key byte spans for active map scopes.
/// - `&mut Vec<usize>` - Start byte offsets of in-progress map keys.
/// - `bool` - Whether duplicate map keys must be rejected.
///
/// # Returns
///
/// - `Result<(), CborViolationKind>` - `Ok(())` or [`CborViolationKind::DuplicateMapKey`].
pub(crate) fn finish_validated_item(
    input: &[u8],
    item_end: usize,
    frames: &mut Vec<CborFrameKind>,
    map_keys: &mut Vec<(usize, usize)>,
    key_start_stack: &mut Vec<usize>,
    reject_duplicate_keys: bool,
) -> Result<(), CborViolationKind> {
    while let Some(top) = frames.last_mut() {
        match top {
            CborFrameKind::Array { remaining } => {
                *remaining -= 1;
                if *remaining == 0 {
                    let _: Option<CborFrameKind> = frames.pop();
                    continue;
                }
                break;
            }
            CborFrameKind::IndefiniteArray => break,
            CborFrameKind::Map {
                remaining_pairs,
                expecting_key,
                key_base,
            } => {
                if *expecting_key {
                    let key_start: usize = key_start_stack.pop().unwrap_or(item_end);
                    let key_slice: &[u8] = &input[key_start..item_end];
                    if reject_duplicate_keys {
                        for &(prev_start, prev_end) in &map_keys[*key_base..] {
                            if &input[prev_start..prev_end] == key_slice {
                                return Err(CborViolationKind::DuplicateMapKey);
                            }
                        }
                        map_keys.push((key_start, item_end));
                    }
                    *expecting_key = false;
                    break;
                }
                *remaining_pairs -= 1;
                if *remaining_pairs == 0 {
                    let base: usize = *key_base;
                    let _: Option<CborFrameKind> = frames.pop();
                    map_keys.truncate(base);
                    continue;
                }
                *expecting_key = true;
                break;
            }
            CborFrameKind::IndefiniteMap {
                expecting_key,
                key_base,
            } => {
                if *expecting_key {
                    let key_start: usize = key_start_stack.pop().unwrap_or(item_end);
                    let key_slice: &[u8] = &input[key_start..item_end];
                    if reject_duplicate_keys {
                        for &(prev_start, prev_end) in &map_keys[*key_base..] {
                            if &input[prev_start..prev_end] == key_slice {
                                return Err(CborViolationKind::DuplicateMapKey);
                            }
                        }
                        map_keys.push((key_start, item_end));
                    }
                    *expecting_key = false;
                } else {
                    *expecting_key = true;
                }
                break;
            }
        }
    }
    Ok(())
}

/// Appends a JSON-escaped UTF-8 string (including enclosing quotes) to `out`.
///
/// # Arguments
///
/// - `&str` - Valid UTF-8 text string.
/// - `&mut Vec<u8>` - Destination JSON byte buffer.
pub(crate) fn push_json_escaped_str(text: &str, out: &mut Vec<u8>) {
    out.push(b'"');
    for byte in text.bytes() {
        match byte {
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            0x08 => out.extend_from_slice(b"\\b"),
            0x0C => out.extend_from_slice(b"\\f"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\t' => out.extend_from_slice(b"\\t"),
            0x00..=0x1F => {
                out.extend_from_slice(b"\\u00");
                out.push(HEX_LOWER[usize::from(byte >> 4)]);
                out.push(HEX_LOWER[usize::from(byte & 0x0F)]);
            }
            _ => out.push(byte),
        }
    }
    out.push(b'"');
}

/// Appends an unpadded URL-safe Base64 string representing a CBOR byte string into `out`.
///
/// # Arguments
///
/// - `&[u8]` - Raw CBOR byte-string bytes.
/// - `&mut Vec<u8>` - Destination JSON byte buffer.
pub(crate) fn push_json_base64url(bytes: &[u8], out: &mut Vec<u8>) {
    out.push(b'"');
    let mut idx: usize = 0;
    while idx + 3 <= bytes.len() {
        let n: u32 = (u32::from(bytes[idx]) << 16)
            | (u32::from(bytes[idx + 1]) << 8)
            | u32::from(bytes[idx + 2]);
        out.push(BASE64URL_ALPHABET[((n >> 18) & 0x3F) as usize]);
        out.push(BASE64URL_ALPHABET[((n >> 12) & 0x3F) as usize]);
        out.push(BASE64URL_ALPHABET[((n >> 6) & 0x3F) as usize]);
        out.push(BASE64URL_ALPHABET[(n & 0x3F) as usize]);
        idx += 3;
    }
    let rem: usize = bytes.len() - idx;
    if rem == 1 {
        let n: u32 = u32::from(bytes[idx]) << 16;
        out.push(BASE64URL_ALPHABET[((n >> 18) & 0x3F) as usize]);
        out.push(BASE64URL_ALPHABET[((n >> 12) & 0x3F) as usize]);
    } else if rem == 2 {
        let n: u32 = (u32::from(bytes[idx]) << 16) | (u32::from(bytes[idx + 1]) << 8);
        out.push(BASE64URL_ALPHABET[((n >> 18) & 0x3F) as usize]);
        out.push(BASE64URL_ALPHABET[((n >> 12) & 0x3F) as usize]);
        out.push(BASE64URL_ALPHABET[((n >> 6) & 0x3F) as usize]);
    }
    out.push(b'"');
}

/// Advances container separators and closes completed JSON arrays/objects after emitting one CBOR value.
///
/// # Arguments
///
/// - `&mut Vec<CborJsonFrame>` - Active JSON emission container stack.
/// - `&mut Vec<u8>` - Destination JSON byte buffer.
pub(crate) fn close_json_frames(frames: &mut Vec<CborJsonFrame>, out: &mut Vec<u8>) {
    while let Some(top) = frames.last_mut() {
        if top.is_map {
            if top.expecting_key {
                out.push(b':');
                top.expecting_key = false;
                break;
            }
            top.emitted_any = true;
            if top.indefinite {
                top.expecting_key = true;
                break;
            }
            top.remaining -= 1;
            if top.remaining == 0 {
                out.push(b'}');
                let _: Option<CborJsonFrame> = frames.pop();
                continue;
            }
            top.expecting_key = true;
            break;
        }
        top.emitted_any = true;
        if top.indefinite {
            break;
        }
        top.remaining -= 1;
        if top.remaining == 0 {
            out.push(b']');
            let _: Option<CborJsonFrame> = frames.pop();
            continue;
        }
        break;
    }
}

/// Transcodes a validated RFC 8949 CBOR payload into UTF-8 JSON bytes using an iterative container stack.
///
/// # Arguments
///
/// - `&[u8]` - CBOR payload bytes (must already pass [`validate_cbor_bytes`]).
/// - `usize` - Maximum permitted output JSON byte size.
///
/// # Returns
///
/// - `Result<Vec<u8>, CborViolationKind>` - Encoded JSON bytes or violation error.
pub(crate) fn cbor_to_json_bytes(
    input: &[u8],
    max_output_bytes: usize,
) -> Result<Vec<u8>, CborViolationKind> {
    let mut out: Vec<u8> = Vec::with_capacity(input.len().saturating_mul(2).min(max_output_bytes));
    let mut frames: Vec<CborJsonFrame> = Vec::with_capacity(16);
    let mut pos: usize = 0;
    let mut root_started: bool = false;
    let mut in_tag: bool = false;
    loop {
        if root_started && frames.is_empty() && !in_tag {
            break;
        }
        if let Some(top) = frames.last().copied()
            && top.indefinite
            && input.get(pos) == Some(&CBOR_BREAK_BYTE)
        {
            pos += 1;
            out.push(if top.is_map { b'}' } else { b']' });
            let _: Option<CborJsonFrame> = frames.pop();
            close_json_frames(&mut frames, &mut out);
            continue;
        }
        let expecting_map_key: bool = !in_tag
            && frames
                .last()
                .is_some_and(|frame: &CborJsonFrame| frame.is_map && frame.expecting_key);
        if !in_tag
            && let Some(top) = frames.last()
            && top.emitted_any
            && (!top.is_map || top.expecting_key)
        {
            out.push(b',');
        }
        root_started = true;
        let (major, ai, arg, _, next): DecodedCborHead = decode_cbor_head(input, pos)?;
        if expecting_map_key && major != MAJOR_TEXT && major != MAJOR_TAG {
            return Err(CborViolationKind::TranscodeUnsupported);
        }
        match major {
            MAJOR_UINT => {
                out.extend_from_slice(arg.to_string().as_bytes());
                pos = next;
                in_tag = false;
                close_json_frames(&mut frames, &mut out);
            }
            MAJOR_NEGINT => {
                let neg: i128 = -1i128 - i128::from(arg);
                out.extend_from_slice(neg.to_string().as_bytes());
                pos = next;
                in_tag = false;
                close_json_frames(&mut frames, &mut out);
            }
            MAJOR_BYTES => {
                if ai == AI_INDEFINITE {
                    let mut collected: Vec<u8> = Vec::new();
                    let mut cur: usize = next;
                    while input.get(cur) != Some(&CBOR_BREAK_BYTE) {
                        let (_, _, chunk_len_u64, _, cnext): DecodedCborHead =
                            decode_cbor_head(input, cur)?;
                        let clen: usize = chunk_len_u64 as usize;
                        collected.extend_from_slice(&input[cnext..cnext + clen]);
                        cur = cnext + clen;
                    }
                    push_json_base64url(&collected, &mut out);
                    pos = cur + 1;
                } else {
                    let blen: usize = arg as usize;
                    push_json_base64url(&input[next..next + blen], &mut out);
                    pos = next + blen;
                }
                in_tag = false;
                close_json_frames(&mut frames, &mut out);
            }
            MAJOR_TEXT => {
                if ai == AI_INDEFINITE {
                    let mut collected: String = String::new();
                    let mut cur: usize = next;
                    while input.get(cur) != Some(&CBOR_BREAK_BYTE) {
                        let (_, _, chunk_len_u64, _, cnext): DecodedCborHead =
                            decode_cbor_head(input, cur)?;
                        let clen: usize = chunk_len_u64 as usize;
                        // SAFETY: Validated by `validate_cbor_bytes` before transcoding.
                        let piece: &str =
                            unsafe { from_utf8_unchecked(&input[cnext..cnext + clen]) };
                        collected.push_str(piece);
                        cur = cnext + clen;
                    }
                    push_json_escaped_str(collected.as_str(), &mut out);
                    pos = cur + 1;
                } else {
                    let tlen: usize = arg as usize;
                    // SAFETY: Validated by `validate_cbor_bytes` before transcoding.
                    let text: &str = unsafe { from_utf8_unchecked(&input[next..next + tlen]) };
                    push_json_escaped_str(text, &mut out);
                    pos = next + tlen;
                }
                in_tag = false;
                close_json_frames(&mut frames, &mut out);
            }
            MAJOR_ARRAY => {
                out.push(b'[');
                pos = next;
                in_tag = false;
                if ai == AI_INDEFINITE {
                    frames.push(CborJsonFrame {
                        is_map: false,
                        indefinite: true,
                        remaining: 0,
                        expecting_key: false,
                        emitted_any: false,
                    });
                } else if arg == 0 {
                    out.push(b']');
                    close_json_frames(&mut frames, &mut out);
                } else {
                    frames.push(CborJsonFrame {
                        is_map: false,
                        indefinite: false,
                        remaining: arg as usize,
                        expecting_key: false,
                        emitted_any: false,
                    });
                }
            }
            MAJOR_MAP => {
                out.push(b'{');
                pos = next;
                in_tag = false;
                if ai == AI_INDEFINITE {
                    frames.push(CborJsonFrame {
                        is_map: true,
                        indefinite: true,
                        remaining: 0,
                        expecting_key: true,
                        emitted_any: false,
                    });
                } else if arg == 0 {
                    out.push(b'}');
                    close_json_frames(&mut frames, &mut out);
                } else {
                    frames.push(CborJsonFrame {
                        is_map: true,
                        indefinite: false,
                        remaining: arg as usize,
                        expecting_key: true,
                        emitted_any: false,
                    });
                }
            }
            MAJOR_TAG => {
                pos = next;
                in_tag = true;
            }
            _ => {
                match ai {
                    SIMPLE_FALSE => out.extend_from_slice(JSON_FALSE),
                    SIMPLE_TRUE => out.extend_from_slice(JSON_TRUE),
                    SIMPLE_NULL | SIMPLE_UNDEFINED => out.extend_from_slice(JSON_NULL),
                    AI_TWO_BYTES => {
                        let f: f64 = decode_f16_bits(arg as u16);
                        if !f.is_finite() {
                            return Err(CborViolationKind::TranscodeUnsupported);
                        }
                        out.extend_from_slice(f.to_string().as_bytes());
                    }
                    AI_FOUR_BYTES => {
                        let f: f32 = f32::from_bits(arg as u32);
                        if !f.is_finite() {
                            return Err(CborViolationKind::TranscodeUnsupported);
                        }
                        out.extend_from_slice(f.to_string().as_bytes());
                    }
                    AI_EIGHT_BYTES => {
                        let f: f64 = f64::from_bits(arg);
                        if !f.is_finite() {
                            return Err(CborViolationKind::TranscodeUnsupported);
                        }
                        out.extend_from_slice(f.to_string().as_bytes());
                    }
                    _ => return Err(CborViolationKind::TranscodeUnsupported),
                }
                pos = next;
                in_tag = false;
                close_json_frames(&mut frames, &mut out);
            }
        }
        if out.len() > max_output_bytes {
            return Err(CborViolationKind::MaxBodyBytesExceeded);
        }
    }
    Ok(out)
}

/// Encodes a minimal RFC 8949 major-type + unsigned integer head directly into `out`.
///
/// # Arguments
///
/// - `u8` - CBOR major type (`0..=7`).
/// - `u64` - Unsigned integer argument.
/// - `&mut Vec<u8>` - Destination CBOR byte buffer.
#[inline(always)]
pub(crate) fn encode_cbor_head(major: u8, value: u64, out: &mut Vec<u8>) {
    let prefix: u8 = major << 5;
    if value < 24 {
        out.push(prefix | (value as u8));
    } else if value <= u64::from(u8::MAX) {
        out.push(prefix | AI_ONE_BYTE);
        out.push(value as u8);
    } else if value <= u64::from(u16::MAX) {
        out.push(prefix | AI_TWO_BYTES);
        out.extend_from_slice(&(value as u16).to_be_bytes());
    } else if value <= u64::from(u32::MAX) {
        out.push(prefix | AI_FOUR_BYTES);
        out.extend_from_slice(&(value as u32).to_be_bytes());
    } else {
        out.push(prefix | AI_EIGHT_BYTES);
        out.extend_from_slice(&value.to_be_bytes());
    }
}

/// Skips RFC 8259 JSON whitespace bytes (`SP`, `HT`, `LF`, `CR`).
///
/// # Arguments
///
/// - `&[u8]` - JSON input bytes.
/// - `&mut usize` - Mutable scan cursor.
#[inline(always)]
pub(crate) fn skip_json_ws(input: &[u8], pos: &mut usize) {
    while *pos < input.len() {
        match input[*pos] {
            b' ' | b'\t' | b'\n' | b'\r' => *pos += 1,
            _ => break,
        }
    }
}

/// Parses four ASCII hex digits into a `u16` code unit for JSON `\uXXXX` escapes.
///
/// # Arguments
///
/// - `&[u8]` - Four-byte hex digit slice.
///
/// # Returns
///
/// - `Option<u16>` - Parsed 16-bit code unit, or `None` on invalid hex.
pub(crate) fn parse_hex_u16(slice: &[u8]) -> Option<u16> {
    if slice.len() != 4 {
        return None;
    }
    let mut acc: u16 = 0;
    for &byte in slice {
        let nibble: u16 = match byte {
            b'0'..=b'9' => u16::from(byte - b'0'),
            b'a'..=b'f' => u16::from(byte - b'a' + 10),
            b'A'..=b'F' => u16::from(byte - b'A' + 10),
            _ => return None,
        };
        acc = (acc << 4) | nibble;
    }
    Some(acc)
}

/// Parses an RFC 8259 JSON string literal starting at the opening `"` into a UTF-8 `String`.
///
/// # Arguments
///
/// - `&[u8]` - JSON input bytes.
/// - `&mut usize` - Cursor positioned at the opening `"`.
///
/// # Returns
///
/// - `Result<String, CborViolationKind>` - Unescaped UTF-8 string or [`CborViolationKind::InvalidJson`].
pub(crate) fn parse_json_string(
    input: &[u8],
    pos: &mut usize,
) -> Result<String, CborViolationKind> {
    if input.get(*pos) != Some(&b'"') {
        return Err(CborViolationKind::InvalidJson);
    }
    *pos += 1;
    let start: usize = *pos;
    if let Some(rel) = find_either_byte_simd(&input[start..], b'"', b'\\')
        && input[start + rel] == b'"'
    {
        let raw: &[u8] = &input[start..start + rel];
        if !raw.iter().any(|b: &u8| *b < 0x20)
            && let Ok(text) = from_utf8(raw)
        {
            *pos = start + rel + 1;
            return Ok(text.to_owned());
        }
    }
    let mut out: String = String::new();
    while *pos < input.len() {
        let byte: u8 = input[*pos];
        if byte == b'"' {
            *pos += 1;
            return Ok(out);
        }
        if byte < 0x20 {
            return Err(CborViolationKind::InvalidJson);
        }
        if byte == b'\\' {
            *pos += 1;
            let Some(&esc) = input.get(*pos) else {
                return Err(CborViolationKind::InvalidJson);
            };
            *pos += 1;
            match esc {
                b'"' => out.push('"'),
                b'\\' => out.push('\\'),
                b'/' => out.push('/'),
                b'b' => out.push('\u{0008}'),
                b'f' => out.push('\u{000C}'),
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                b'u' => {
                    if *pos + 4 > input.len() {
                        return Err(CborViolationKind::InvalidJson);
                    }
                    let code: u16 = parse_hex_u16(&input[*pos..*pos + 4])
                        .ok_or(CborViolationKind::InvalidJson)?;
                    *pos += 4;
                    if (0xD800..=0xDBFF).contains(&code) {
                        if *pos + 6 > input.len() || input[*pos] != b'\\' || input[*pos + 1] != b'u'
                        {
                            return Err(CborViolationKind::InvalidJson);
                        }
                        let low: u16 = parse_hex_u16(&input[*pos + 2..*pos + 6])
                            .ok_or(CborViolationKind::InvalidJson)?;
                        if !(0xDC00..=0xDFFF).contains(&low) {
                            return Err(CborViolationKind::InvalidJson);
                        }
                        *pos += 6;
                        let combined: u32 =
                            0x10000 + ((u32::from(code - 0xD800) << 10) | u32::from(low - 0xDC00));
                        let ch: char =
                            char::from_u32(combined).ok_or(CborViolationKind::InvalidJson)?;
                        out.push(ch);
                    } else if (0xDC00..=0xDFFF).contains(&code) {
                        return Err(CborViolationKind::InvalidJson);
                    } else {
                        let ch: char = char::from_u32(u32::from(code))
                            .ok_or(CborViolationKind::InvalidJson)?;
                        out.push(ch);
                    }
                }
                _ => return Err(CborViolationKind::InvalidJson),
            }
            continue;
        }
        let rest_str: &str =
            from_utf8(&input[*pos..]).map_err(|_: _| CborViolationKind::InvalidJson)?;
        let ch: char = rest_str
            .chars()
            .next()
            .ok_or(CborViolationKind::InvalidJson)?;
        out.push(ch);
        *pos += ch.len_utf8();
    }
    Err(CborViolationKind::InvalidJson)
}

/// Parses one RFC 8259 JSON number and encodes it deterministically as CBOR integer or `f64`.
///
/// # Arguments
///
/// - `&[u8]` - JSON input bytes.
/// - `&mut usize` - Scan cursor positioned at `-` or digit.
/// - `&mut Vec<u8>` - Destination CBOR byte buffer.
///
/// # Returns
///
/// - `Result<(), CborViolationKind>` - `Ok(())` or [`CborViolationKind::InvalidJson`].
pub(crate) fn encode_json_number_to_cbor(
    input: &[u8],
    pos: &mut usize,
    out: &mut Vec<u8>,
) -> Result<(), CborViolationKind> {
    let start: usize = *pos;
    if input.get(*pos) == Some(&b'-') {
        *pos += 1;
    }
    match input.get(*pos) {
        Some(b'0') => *pos += 1,
        Some(b'1'..=b'9') => {
            *pos += 1;
            while *pos < input.len() && input[*pos].is_ascii_digit() {
                *pos += 1;
            }
        }
        _ => return Err(CborViolationKind::InvalidJson),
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
            return Err(CborViolationKind::InvalidJson);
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
            return Err(CborViolationKind::InvalidJson);
        }
    }
    // SAFETY: Every byte scanned between `start..*pos` is ASCII numeric punctuation or digits.
    let token: &str = unsafe { from_utf8_unchecked(&input[start..*pos]) };
    if !is_float {
        if input[start] == b'-' {
            if let Ok(neg_val) = token.parse::<i128>() {
                if neg_val == 0 {
                    encode_cbor_head(MAJOR_UINT, 0, out);
                    return Ok(());
                }
                let encoded_mag: i128 = -1i128 - neg_val;
                if let Ok(mag_u64) = u64::try_from(encoded_mag) {
                    encode_cbor_head(MAJOR_NEGINT, mag_u64, out);
                    return Ok(());
                }
            }
        } else if let Ok(uval) = token.parse::<u64>() {
            encode_cbor_head(MAJOR_UINT, uval, out);
            return Ok(());
        }
    }
    let float_val: f64 = token.parse::<f64>().unwrap_or(f64::INFINITY);
    if !float_val.is_finite() {
        return Err(CborViolationKind::InvalidJson);
    }
    out.push((MAJOR_SIMPLE << 5) | AI_EIGHT_BYTES);
    out.extend_from_slice(&float_val.to_bits().to_be_bytes());
    Ok(())
}

/// Recursively (depth-bounded by `max_depth <= 256`) encodes one JSON value into deterministic CBOR.
///
/// # Arguments
///
/// - `&[u8]` - Full JSON payload bytes.
/// - `&mut usize` - Mutable scan cursor.
/// - `usize` - Current container nesting depth.
/// - `(usize, usize, usize, bool)` - `(max_depth, max_items, max_body_bytes, sort_map_keys)`.
/// - `&mut usize` - Running item counter.
/// - `&mut Vec<u8>` - Destination CBOR byte buffer.
///
/// # Returns
///
/// - `Result<(), CborViolationKind>` - `Ok(())` on success or codec violation.
pub(crate) fn encode_json_value_to_cbor(
    input: &[u8],
    pos: &mut usize,
    depth: usize,
    limits: (usize, usize, usize, bool),
    item_count: &mut usize,
    out: &mut Vec<u8>,
) -> Result<(), CborViolationKind> {
    let (max_depth, max_items, max_body_bytes, sort_map_keys): (usize, usize, usize, bool) = limits;
    skip_json_ws(input, pos);
    let Some(&byte) = input.get(*pos) else {
        return Err(CborViolationKind::InvalidJson);
    };
    *item_count += 1;
    if *item_count > max_items {
        return Err(CborViolationKind::MaxItemsExceeded);
    }
    match byte {
        b'n' => {
            if !input[*pos..].starts_with(JSON_NULL) {
                return Err(CborViolationKind::InvalidJson);
            }
            *pos += JSON_NULL.len();
            out.push((MAJOR_SIMPLE << 5) | SIMPLE_NULL);
        }
        b't' => {
            if !input[*pos..].starts_with(JSON_TRUE) {
                return Err(CborViolationKind::InvalidJson);
            }
            *pos += JSON_TRUE.len();
            out.push((MAJOR_SIMPLE << 5) | SIMPLE_TRUE);
        }
        b'f' => {
            if !input[*pos..].starts_with(JSON_FALSE) {
                return Err(CborViolationKind::InvalidJson);
            }
            *pos += JSON_FALSE.len();
            out.push((MAJOR_SIMPLE << 5) | SIMPLE_FALSE);
        }
        b'"' => {
            let text: String = parse_json_string(input, pos)?;
            encode_cbor_head(MAJOR_TEXT, text.len() as u64, out);
            out.extend_from_slice(text.as_bytes());
        }
        b'-' | b'0'..=b'9' => {
            encode_json_number_to_cbor(input, pos, out)?;
        }
        b'[' => {
            let next_depth: usize = depth + 1;
            if next_depth > max_depth {
                return Err(CborViolationKind::MaxDepthExceeded);
            }
            *pos += 1;
            skip_json_ws(input, pos);
            if input.get(*pos) == Some(&b']') {
                *pos += 1;
                encode_cbor_head(MAJOR_ARRAY, 0, out);
                return Ok(());
            }
            let mut elem_buf: Vec<u8> = Vec::new();
            let mut count: u64 = 0;
            loop {
                encode_json_value_to_cbor(
                    input,
                    pos,
                    next_depth,
                    limits,
                    item_count,
                    &mut elem_buf,
                )?;
                count += 1;
                if out.len() + elem_buf.len() > max_body_bytes {
                    return Err(CborViolationKind::MaxBodyBytesExceeded);
                }
                skip_json_ws(input, pos);
                match input.get(*pos) {
                    Some(b',') => *pos += 1,
                    Some(b']') => {
                        *pos += 1;
                        break;
                    }
                    _ => return Err(CborViolationKind::InvalidJson),
                }
            }
            encode_cbor_head(MAJOR_ARRAY, count, out);
            out.extend_from_slice(&elem_buf);
        }
        b'{' => {
            let next_depth: usize = depth + 1;
            if next_depth > max_depth {
                return Err(CborViolationKind::MaxDepthExceeded);
            }
            *pos += 1;
            skip_json_ws(input, pos);
            if input.get(*pos) == Some(&b'}') {
                *pos += 1;
                encode_cbor_head(MAJOR_MAP, 0, out);
                return Ok(());
            }
            let mut entries: Vec<EncodedMapEntry> = Vec::new();
            let mut total_bytes: usize = 0;
            loop {
                skip_json_ws(input, pos);
                let key: String = parse_json_string(input, pos)?;
                *item_count += 1;
                if *item_count > max_items {
                    return Err(CborViolationKind::MaxItemsExceeded);
                }
                skip_json_ws(input, pos);
                if input.get(*pos) != Some(&b':') {
                    return Err(CborViolationKind::InvalidJson);
                }
                *pos += 1;
                let mut key_bytes: Vec<u8> = Vec::with_capacity(key.len() + 5);
                encode_cbor_head(MAJOR_TEXT, key.len() as u64, &mut key_bytes);
                key_bytes.extend_from_slice(key.as_bytes());
                let mut val_bytes: Vec<u8> = Vec::new();
                encode_json_value_to_cbor(
                    input,
                    pos,
                    next_depth,
                    limits,
                    item_count,
                    &mut val_bytes,
                )?;
                total_bytes += key_bytes.len() + val_bytes.len();
                if out.len() + total_bytes > max_body_bytes {
                    return Err(CborViolationKind::MaxBodyBytesExceeded);
                }
                entries.push((key_bytes, val_bytes));
                skip_json_ws(input, pos);
                match input.get(*pos) {
                    Some(b',') => *pos += 1,
                    Some(b'}') => {
                        *pos += 1;
                        break;
                    }
                    _ => return Err(CborViolationKind::InvalidJson),
                }
            }
            if sort_map_keys {
                entries.sort_by(|a: &EncodedMapEntry, b: &EncodedMapEntry| {
                    a.0.len().cmp(&b.0.len()).then_with(|| a.0.cmp(&b.0))
                });
            }
            encode_cbor_head(MAJOR_MAP, entries.len() as u64, out);
            for (k_bytes, v_bytes) in entries {
                out.extend_from_slice(&k_bytes);
                out.extend_from_slice(&v_bytes);
            }
        }
        _ => return Err(CborViolationKind::InvalidJson),
    }
    if out.len() > max_body_bytes {
        return Err(CborViolationKind::MaxBodyBytesExceeded);
    }
    Ok(())
}

/// Transcodes RFC 8259 UTF-8 JSON bytes into definite-length RFC 8949 CBOR bytes.
///
/// # Arguments
///
/// - `&[u8]` - Input UTF-8 JSON payload bytes.
/// - `usize` - Maximum container nesting depth.
/// - `usize` - Maximum total CBOR/JSON items.
/// - `usize` - Maximum input/output payload bytes.
/// - `bool` - When `true`, sorts map keys in canonical RFC 8949 §4.2.1 bytewise order.
///
/// # Returns
///
/// - `Result<Vec<u8>, CborViolationKind>` - Encoded CBOR bytes or violation kind.
pub(crate) fn json_to_cbor_bytes(
    input: &[u8],
    max_depth: usize,
    max_items: usize,
    max_body_bytes: usize,
    sort_map_keys: bool,
) -> Result<Vec<u8>, CborViolationKind> {
    if input.len() > max_body_bytes {
        return Err(CborViolationKind::MaxBodyBytesExceeded);
    }
    let mut pos: usize = 0;
    let mut item_count: usize = 0;
    let mut out: Vec<u8> = Vec::with_capacity(input.len().min(max_body_bytes));
    encode_json_value_to_cbor(
        input,
        &mut pos,
        0,
        (max_depth, max_items, max_body_bytes, sort_map_keys),
        &mut item_count,
        &mut out,
    )?;
    skip_json_ws(input, &mut pos);
    if pos != input.len() {
        return Err(CborViolationKind::TrailingBytes);
    }
    Ok(out)
}

/// Returns the human-readable diagnostic label for a [`CborViolationKind`].
///
/// # Arguments
///
/// - `CborViolationKind` - Violation category.
///
/// # Returns
///
/// - `&'static str` - Static diagnostic description.
pub(crate) fn violation_label(kind: CborViolationKind) -> &'static str {
    match kind {
        CborViolationKind::Truncated => VIOLATION_TRUNCATED,
        CborViolationKind::ReservedAdditionalInfo => VIOLATION_RESERVED_AI,
        CborViolationKind::IndefiniteLengthDisallowed => VIOLATION_INDEFINITE,
        CborViolationKind::NonCanonicalEncoding => VIOLATION_NON_CANONICAL,
        CborViolationKind::InvalidUtf8 => VIOLATION_INVALID_UTF8,
        CborViolationKind::MaxDepthExceeded => VIOLATION_MAX_DEPTH,
        CborViolationKind::MaxItemsExceeded => VIOLATION_MAX_ITEMS,
        CborViolationKind::MaxBodyBytesExceeded => VIOLATION_MAX_BODY,
        CborViolationKind::DuplicateMapKey => VIOLATION_DUPLICATE_KEY,
        CborViolationKind::DisallowedTag => VIOLATION_DISALLOWED_TAG,
        CborViolationKind::TrailingBytes => VIOLATION_TRAILING_BYTES,
        CborViolationKind::InvalidJson => VIOLATION_INVALID_JSON,
        CborViolationKind::TranscodeUnsupported => VIOLATION_TRANSCODE_UNSUPPORTED,
    }
}

/// Reports whether an HTTP request method normally carries a request body (`POST`, `PUT`, `PATCH`).
///
/// # Arguments
///
/// - `&Method` - Incoming HTTP request method.
///
/// # Returns
///
/// - `bool` - `true` for body-bearing mutation methods.
#[inline(always)]
pub(crate) fn method_expects_body(method: &Method) -> bool {
    matches!(method, Method::Post | Method::Put | Method::Patch)
}

/// Compares two compiled route rules by descending path length, then lexicographically.
///
/// # Arguments
///
/// - `&CompiledRouteRule` - Left rule.
/// - `&CompiledRouteRule` - Right rule.
///
/// # Returns
///
/// - `Ordering` - Sort order placing longest prefix first.
pub(crate) fn cmp_prefix_rules_desc(a: &CompiledRouteRule, b: &CompiledRouteRule) -> Ordering {
    b.path
        .len()
        .cmp(&a.path.len())
        .then_with(|| a.path.cmp(&b.path))
}
