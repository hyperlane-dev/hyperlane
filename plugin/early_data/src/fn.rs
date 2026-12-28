use super::*;

/// Sets a byte bit inside a 256-bit prefilter bitset.
///
/// # Arguments
///
/// - `&mut [u64; 4]` - Target 256-bit bitset.
/// - `u8` - Byte to mark present.
#[inline(always)]
pub(crate) fn bitset_set(mask: &mut [u64; 4], byte: u8) {
    mask[(byte >> 6) as usize] |= 1u64 << (byte & 63);
}

/// Tests whether `byte` is present in a 256-bit prefilter bitset.
///
/// # Arguments
///
/// - `&[u64; 4]` - 256-bit prefilter bitset.
/// - `u8` - Byte to test.
///
/// # Returns
///
/// - `bool` - `true` when the byte's bit is set.
#[inline(always)]
pub(crate) fn bitset_contains(mask: &[u64; 4], byte: u8) -> bool {
    ((mask[(byte >> 6) as usize] >> (byte & 63)) & 1) != 0
}

/// Computes a 256-bit mixed prefilter byte for a non-root `/`-anchored path (`len >= min_len`).
///
/// # Arguments
///
/// - `&[u8]` - Normalized path bytes.
/// - `usize` - Minimum length across guarded non-root entries.
///
/// # Returns
///
/// - `u8` - Prefilter bit index in `0..=255`.
#[inline(always)]
pub(crate) fn path_mix_byte(bytes: &[u8], min_len: usize) -> u8 {
    if min_len >= 3 {
        bytes[1].wrapping_mul(31).wrapping_add(bytes[min_len - 1])
    } else {
        bytes[1]
    }
}

/// Computes the 64-bit length bitmask bit for `len` (saturating at bit 63).
///
/// # Arguments
///
/// - `usize` - Path byte length.
///
/// # Returns
///
/// - `u64` - Single-bit length mask.
#[inline(always)]
pub(crate) fn len_mask_bit(len: usize) -> u64 {
    1u64 << len.min(63)
}

/// Returns the calling thread's dedicated cache-line-isolated telemetry stripe index (`0..32`).
///
/// # Returns
///
/// - `usize` - Telemetry stripe index.
#[inline(always)]
pub(crate) fn current_telemetry_stripe() -> usize {
    THREAD_TELEMETRY_STRIPE.with(|idx: &usize| *idx)
}

/// Maps a standard HTTP [`Method`] to a bitmask bit (`0` for custom unknown methods).
///
/// # Arguments
///
/// - `&Method` - Incoming HTTP method.
///
/// # Returns
///
/// - `u16` - Unique bitmask bit for standard methods, or `0` for `Method::Unknown`.
#[inline(always)]
pub(crate) fn method_to_bit(method: &Method) -> u16 {
    match method {
        Method::Get => 1 << 0,
        Method::Post => 1 << 1,
        Method::Put => 1 << 2,
        Method::Delete => 1 << 3,
        Method::Patch => 1 << 4,
        Method::Head => 1 << 5,
        Method::Options => 1 << 6,
        Method::Connect => 1 << 7,
        Method::Trace => 1 << 8,
        Method::Unknown(_) => 0,
    }
}

/// Validates that `bytes` consists exclusively of printable ASCII bytes (`0x20..=0x7E`) using 16-byte SIMD.
///
/// # Arguments
///
/// - `&[u8]` - Raw byte slice to inspect.
///
/// # Returns
///
/// - `bool` - `true` when every byte is printable ASCII.
#[inline]
pub(crate) fn is_printable_ascii_simd(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            let v_sp: uint8x16_t = unsafe { vdupq_n_u8(BYTE_SPACE) };
            let v_del: uint8x16_t = unsafe { vdupq_n_u8(BYTE_DEL) };
            let mut i: usize = 0;
            while i + 16 <= len {
                let chunk: uint8x16_t = unsafe { vld1q_u8(ptr.add(i)) };
                let bad: uint8x16_t =
                    unsafe { vorrq_u8(vcltq_u8(chunk, v_sp), vcgeq_u8(chunk, v_del)) };
                if unsafe { vmaxvq_u8(bad) } != 0 {
                    return false;
                }
                i += 16;
            }
            let tail: uint8x16_t = unsafe { vld1q_u8(ptr.add(len - 16)) };
            let bad: uint8x16_t = unsafe { vorrq_u8(vcltq_u8(tail, v_sp), vcgeq_u8(tail, v_del)) };
            return unsafe { vmaxvq_u8(bad) } == 0;
        }
        bytes
            .iter()
            .all(|&b: &u8| (BYTE_SPACE..BYTE_DEL).contains(&b))
    }
    #[cfg(target_arch = "x86_64")]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            let v_bias: __m128i = unsafe { _mm_set1_epi8(i8::MIN) };
            let v_lo: __m128i = unsafe { _mm_set1_epi8(i8::MIN.wrapping_add(BYTE_SPACE as i8)) };
            let v_hi: __m128i = unsafe { _mm_set1_epi8(i8::MIN.wrapping_add(0x7E)) };
            let mut i: usize = 0;
            while i + 16 <= len {
                let chunk: __m128i = unsafe { _mm_loadu_si128(ptr.add(i).cast::<__m128i>()) };
                let biased: __m128i = unsafe { _mm_add_epi8(chunk, v_bias) };
                let bad: __m128i = unsafe {
                    _mm_or_si128(_mm_cmplt_epi8(biased, v_lo), _mm_cmpgt_epi8(biased, v_hi))
                };
                if unsafe { _mm_movemask_epi8(bad) } != 0 {
                    return false;
                }
                i += 16;
            }
            let tail: __m128i = unsafe { _mm_loadu_si128(ptr.add(len - 16).cast::<__m128i>()) };
            let biased: __m128i = unsafe { _mm_add_epi8(tail, v_bias) };
            let bad: __m128i =
                unsafe { _mm_or_si128(_mm_cmplt_epi8(biased, v_lo), _mm_cmpgt_epi8(biased, v_hi)) };
            return unsafe { _mm_movemask_epi8(bad) } == 0;
        }
        bytes
            .iter()
            .all(|&b: &u8| (BYTE_SPACE..BYTE_DEL).contains(&b))
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        bytes
            .iter()
            .all(|&b: &u8| (BYTE_SPACE..BYTE_DEL).contains(&b))
    }
}

/// Finds the byte offset of the first ASCII comma (`','`) in `bytes` using 16-byte SIMD.
///
/// # Arguments
///
/// - `&[u8]` - Remaining HTTP header value bytes.
///
/// # Returns
///
/// - `usize` - Offset of the first `','` byte, or `bytes.len()` when absent.
#[inline(always)]
pub(crate) fn find_comma_offset_simd(bytes: &[u8]) -> usize {
    let len: usize = bytes.len();
    let mut i: usize = 0;
    #[cfg(target_arch = "aarch64")]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            let v_comma: uint8x16_t = unsafe { vdupq_n_u8(BYTE_COMMA) };
            while i + 16 <= len {
                let chunk: uint8x16_t = unsafe { vld1q_u8(ptr.add(i)) };
                let eq: uint8x16_t = unsafe { vceqq_u8(chunk, v_comma) };
                if unsafe { vmaxvq_u8(eq) } != 0 {
                    let nibbles: u64 = unsafe {
                        vget_lane_u64(
                            vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(eq), 4)),
                            0,
                        )
                    };
                    return i + ((nibbles.trailing_zeros() as usize) >> 2);
                }
                i += 16;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            let v_comma: __m128i = unsafe { _mm_set1_epi8(BYTE_COMMA as i8) };
            while i + 16 <= len {
                let chunk: __m128i = unsafe { _mm_loadu_si128(ptr.add(i).cast::<__m128i>()) };
                let mask: i32 = unsafe { _mm_movemask_epi8(_mm_cmpeq_epi8(chunk, v_comma)) };
                if mask != 0 {
                    return i + (mask.trailing_zeros() as usize);
                }
                i += 16;
            }
        }
    }
    if i + 8 <= len {
        let word: u64 = u64::from_le_bytes([
            bytes[i],
            bytes[i + 1],
            bytes[i + 2],
            bytes[i + 3],
            bytes[i + 4],
            bytes[i + 5],
            bytes[i + 6],
            bytes[i + 7],
        ]);
        let xored: u64 = word ^ 0x2C2C_2C2C_2C2C_2C2C;
        let has_zero: u64 =
            xored.wrapping_sub(0x0101_0101_0101_0101) & !xored & 0x8080_8080_8080_8080;
        if has_zero != 0 {
            return i + ((has_zero.trailing_zeros() as usize) >> 3);
        }
        i += 8;
        if i < len {
            let tail_start: usize = len - 8;
            let tail_word: u64 = u64::from_le_bytes([
                bytes[tail_start],
                bytes[tail_start + 1],
                bytes[tail_start + 2],
                bytes[tail_start + 3],
                bytes[tail_start + 4],
                bytes[tail_start + 5],
                bytes[tail_start + 6],
                bytes[tail_start + 7],
            ]);
            let tail_xored: u64 = tail_word ^ 0x2C2C_2C2C_2C2C_2C2C;
            let tail_zero: u64 = tail_xored.wrapping_sub(0x0101_0101_0101_0101)
                & !tail_xored
                & 0x8080_8080_8080_8080;
            if tail_zero != 0 {
                return tail_start + ((tail_zero.trailing_zeros() as usize) >> 3);
            }
        }
        return len;
    }
    while i < len {
        if bytes[i] == BYTE_COMMA {
            return i;
        }
        i += 1;
    }
    len
}

/// Trims leading and trailing HTTP optional whitespace (`SP` / `HTAB`) from `bytes`.
///
/// # Arguments
///
/// - `&[u8]` - Raw HTTP header token bytes.
///
/// # Returns
///
/// - `&[u8]` - Slice with leading and trailing OWS removed.
#[inline(always)]
pub(crate) fn trim_http_ows(bytes: &[u8]) -> &[u8] {
    let mut end: usize = bytes.len();
    if end == 0 || (bytes[0] > BYTE_SPACE && bytes[end - 1] > BYTE_SPACE) {
        return bytes;
    }
    let mut start: usize = 0;
    while start < end && (bytes[start] == BYTE_SPACE || bytes[start] == BYTE_TAB) {
        start += 1;
    }
    while end > start && (bytes[end - 1] == BYTE_SPACE || bytes[end - 1] == BYTE_TAB) {
        end -= 1;
    }
    &bytes[start..end]
}

/// Parses a single `Early-Data` header value according to RFC 8470 §5.1 (`Early-Data = "1"`).
///
/// # Arguments
///
/// - `&str` - Raw `Early-Data` header value.
///
/// # Returns
///
/// - `EarlyDataHeaderState` - `ValidOne` for valid `"1"` (with optional OWS), or `Malformed`.
#[inline(always)]
pub(crate) fn parse_early_data_value(raw: &str) -> EarlyDataHeaderState {
    let bytes: &[u8] = raw.as_bytes();
    if bytes == b"1" {
        return EarlyDataHeaderState::ValidOne;
    }
    let trimmed: &[u8] = trim_http_ows(bytes);
    if trimmed == b"1" {
        EarlyDataHeaderState::ValidOne
    } else {
        EarlyDataHeaderState::Malformed
    }
}

/// Inspects all `Early-Data` headers on `request` with a zero-allocation fast path when absent.
///
/// # Arguments
///
/// - `&Request` - Incoming HTTP request.
///
/// # Returns
///
/// - `EarlyDataHeaderState` - `Absent`, `ValidOne`, or `Malformed`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn inspect_early_data_headers(request: &Request) -> EarlyDataHeaderState {
    let headers: &RequestHeaders = request.get_headers();
    if headers.is_empty() {
        return EarlyDataHeaderState::Absent;
    }
    let values_opt: Option<&VecDeque<String>> = if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        headers
            .iter()
            .find(|(k, _): &(&String, &VecDeque<String>)| {
                k.len() == HEADER_EARLY_DATA.len() && k.as_str() == HEADER_EARLY_DATA
            })
            .map(|(_, v): (&String, &VecDeque<String>)| v)
    } else {
        headers.get(HEADER_EARLY_DATA)
    };
    let Some(values) = values_opt else {
        return EarlyDataHeaderState::Absent;
    };
    if values.len() == 1 {
        return parse_early_data_value(values[0].as_str());
    }
    if values.is_empty() {
        return EarlyDataHeaderState::Absent;
    }
    for value in values {
        if parse_early_data_value(value.as_str()) != EarlyDataHeaderState::ValidOne {
            return EarlyDataHeaderState::Malformed;
        }
    }
    EarlyDataHeaderState::ValidOne
}

/// Reports whether a comma-separated `Vary` header value already contains `Early-Data` or `*`.
///
/// # Arguments
///
/// - `&str` - Raw `Vary` header value.
///
/// # Returns
///
/// - `bool` - `true` when `Early-Data` (case-insensitive) or `*` is already listed.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn vary_contains_early_data_or_star(raw: &str) -> bool {
    let bytes: &[u8] = raw.as_bytes();
    let len: usize = bytes.len();
    let mut pos: usize = 0;
    while pos < len {
        let rel: usize = find_comma_offset_simd(&bytes[pos..]);
        let token: &[u8] = trim_http_ows(&bytes[pos..pos + rel]);
        if token.len() == 1 && token[0] == BYTE_WILDCARD {
            return true;
        }
        if token.len() == HEADER_EARLY_DATA.len() {
            let w0: u64 = u64::from_le_bytes([
                token[0], token[1], token[2], token[3], token[4], token[5], token[6], token[7],
            ]);
            let w1: u16 = u16::from_le_bytes([token[8], token[9]]);
            if (w0 | PACKED_EARLY_DA_CASE_MASK) == PACKED_EARLY_DA_LOWER
                && (w1 | PACKED_TA_CASE_MASK) == PACKED_TA_LOWER
            {
                return true;
            }
        }
        pos += rel + 1;
    }
    false
}

/// Merges `Early-Data` into an existing `Vary` value queue when neither `Early-Data` nor `*` is listed.
///
/// # Arguments
///
/// - `&mut VecDeque<String>` - Existing `Vary` header value queue.
///
/// # Returns
///
/// - `Option<bool>` - `Some(false)` if already covered, `Some(true)` if updated in place, or `None` if queue is empty.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn merge_vary_deque(values: &mut VecDeque<String>) -> Option<bool> {
    if values.len() == 1 && values[0].as_str() == HEADER_EARLY_DATA_VARY_TOKEN {
        return Some(false);
    }
    for val in values.iter() {
        if vary_contains_early_data_or_star(val.as_str()) {
            return Some(false);
        }
    }
    let last: &mut String = values.back_mut()?;
    let raw: &[u8] = last.as_bytes();
    let trimmed: &[u8] = trim_http_ows(raw);
    if !trimmed.is_empty() {
        if trimmed.len() == raw.len() {
            last.push_str(VARY_APPEND_SUFFIX);
        } else {
            let start: usize = trimmed.as_ptr() as usize - raw.as_ptr() as usize;
            let end: usize = start + trimmed.len();
            last.truncate(end);
            if start > 0 {
                let _: String = last.drain(..start).collect();
            }
            last.push_str(VARY_APPEND_SUFFIX);
        }
        return Some(true);
    }
    last.clear();
    last.push_str(HEADER_EARLY_DATA_VARY_TOKEN);
    Some(true)
}

/// Replaces a single-value response header queue in place, reusing the `String` buffer when possible.
///
/// # Arguments
///
/// - `&mut VecDeque<String>` - Target header value queue.
/// - `&str` - Canonical static header value.
#[inline(always)]
pub(crate) fn set_header_deque_in_place(values: &mut VecDeque<String>, value: &str) {
    if values.len() == 1 {
        if values[0].as_str() == value {
            return;
        }
        values[0].clear();
        values[0].push_str(value);
        return;
    }
    values.clear();
    values.push_back(value.to_owned());
}

/// Inserts a fresh single-value response header entry into `headers`.
///
/// # Arguments
///
/// - `&mut ResponseHeaders` - Destination response header map.
/// - `&str` - Lowercase canonical header name.
/// - `&str` - Header value.
#[inline(always)]
pub(crate) fn insert_response_header(headers: &mut ResponseHeaders, name: &str, value: &str) {
    let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
    deque.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = headers.insert(name.to_owned(), deque);
}

/// Ensures `Vary: Early-Data` is present on `response` without duplicating existing entries or `*`.
///
/// # Arguments
///
/// - `&mut Response` - Outgoing HTTP response.
///
/// # Returns
///
/// - `bool` - `true` when `Vary` was inserted or appended, `false` when already covered.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn inject_vary_early_data(response: &mut Response) -> bool {
    let headers: &mut ResponseHeaders = response.get_mut_headers();
    if headers.is_empty() {
        insert_response_header(headers, VARY, HEADER_EARLY_DATA_VARY_TOKEN);
        return true;
    }
    let existing: Option<&mut VecDeque<String>> = if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        headers
            .iter_mut()
            .find(|(k, _): &(&String, &mut VecDeque<String>)| {
                k.len() == VARY.len() && k.as_str() == VARY
            })
            .map(|(_, v): (&String, &mut VecDeque<String>)| v)
    } else {
        headers.get_mut(VARY)
    };
    if let Some(values) = existing
        && let Some(injected) = merge_vary_deque(values)
    {
        return injected;
    }
    insert_response_header(headers, VARY, HEADER_EARLY_DATA_VARY_TOKEN);
    true
}

/// Applies `Vary: Early-Data` and optional `Early-Data-Status` in a single compact-map pass.
///
/// # Arguments
///
/// - `&mut Response` - Outgoing HTTP response.
/// - `bool` - Whether `Vary: Early-Data` must be ensured.
/// - `Option<&str>` - Optional `Early-Data-Status` diagnostic value to write.
///
/// # Returns
///
/// - `bool` - `true` when `Vary: Early-Data` was inserted or merged.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn apply_response_headers(
    response: &mut Response,
    should_vary: bool,
    status_val: Option<&str>,
) -> bool {
    if !should_vary && status_val.is_none() {
        return false;
    }
    let headers: &mut ResponseHeaders = response.get_mut_headers();
    if headers.is_empty() {
        if should_vary {
            insert_response_header(headers, VARY, HEADER_EARLY_DATA_VARY_TOKEN);
        }
        if let Some(status) = status_val {
            insert_response_header(headers, HEADER_EARLY_DATA_STATUS, status);
        }
        return should_vary;
    }
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        let mut vary_handled: bool = !should_vary;
        let mut vary_injected: bool = false;
        let mut pending_status: Option<&str> = status_val;
        for (k, values) in headers.iter_mut() {
            if !vary_handled && k.as_str() == VARY {
                if let Some(injected) = merge_vary_deque(values) {
                    vary_handled = true;
                    vary_injected = injected;
                } else {
                    values.push_back(HEADER_EARLY_DATA_VARY_TOKEN.to_owned());
                    vary_handled = true;
                    vary_injected = true;
                }
                if pending_status.is_none() {
                    break;
                }
            } else if let Some(status) = pending_status
                && k.as_str() == HEADER_EARLY_DATA_STATUS
            {
                set_header_deque_in_place(values, status);
                pending_status = None;
                if vary_handled {
                    break;
                }
            }
        }
        if !vary_handled {
            insert_response_header(headers, VARY, HEADER_EARLY_DATA_VARY_TOKEN);
            vary_injected = true;
        }
        if let Some(status) = pending_status {
            insert_response_header(headers, HEADER_EARLY_DATA_STATUS, status);
        }
        return vary_injected;
    }
    let vary_injected: bool = if should_vary {
        inject_vary_early_data(response)
    } else {
        false
    };
    if let Some(status) = status_val {
        let large_headers: &mut ResponseHeaders = response.get_mut_headers();
        if let Some(values) = large_headers.get_mut(HEADER_EARLY_DATA_STATUS) {
            set_header_deque_in_place(values, status);
        } else {
            insert_response_header(large_headers, HEADER_EARLY_DATA_STATUS, status);
        }
    }
    vary_injected
}

/// Validates and normalizes an exact or prefix path rule string.
///
/// # Arguments
///
/// - `&str` - Raw path or prefix.
/// - `bool` - `true` when normalizing a segment-bounded prefix (strips trailing `'/'` except `"/"`).
///
/// # Returns
///
/// - `Result<String, EarlyDataError>` - Validated path string.
pub(crate) fn validate_path(raw: &str, is_prefix: bool) -> Result<String, EarlyDataError> {
    let trimmed: &str = raw.trim();
    if !trimmed.starts_with('/') || !is_printable_ascii_simd(trimmed.as_bytes()) {
        return Err(EarlyDataError::InvalidPath(raw.to_owned()));
    }
    if is_prefix && trimmed.len() > 1 {
        let stripped: &str = trimmed.trim_end_matches('/');
        if stripped.is_empty() {
            return Ok(ROOT_PATH.to_owned());
        }
        return Ok(stripped.to_owned());
    }
    Ok(trimmed.to_owned())
}

/// Reports whether `path` matches a normalized `prefix` on a segment boundary.
///
/// # Arguments
///
/// - `&str` - Incoming request path.
/// - `&str` - Normalized prefix starting with `'/'`.
///
/// # Returns
///
/// - `bool` - `true` when `path` equals `prefix` or begins with `prefix/` (or `prefix == "/"`).
#[inline(always)]
pub(crate) fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    let p_bytes: &[u8] = prefix.as_bytes();
    let plen: usize = p_bytes.len();
    if plen == 1 {
        return true;
    }
    let path_bytes: &[u8] = path.as_bytes();
    if path_bytes.len() < plen {
        return false;
    }
    if path_bytes.len() > plen && path_bytes[plen] != BYTE_SLASH {
        return false;
    }
    if path_bytes[plen - 1] != p_bytes[plen - 1] {
        return false;
    }
    &path_bytes[..plen] == p_bytes
}

/// Builds the `425 Too Early` payload bytes for `format` and printable ASCII `message`.
///
/// # Arguments
///
/// - `EarlyDataResponseFormat` - `Json` or `PlainText`.
/// - `&str` - Validated printable ASCII rejection message.
///
/// # Returns
///
/// - `Box<[u8]>` - Pre-serialized `425 Too Early` response body bytes.
pub(crate) fn build_425_body(format: EarlyDataResponseFormat, message: &str) -> Box<[u8]> {
    match format {
        EarlyDataResponseFormat::PlainText => message.as_bytes().to_vec().into_boxed_slice(),
        EarlyDataResponseFormat::Json => {
            let mut out: Vec<u8> = Vec::with_capacity(
                JSON_425_PREFIX.len() + message.len() + JSON_425_SUFFIX.len() + 8,
            );
            out.extend_from_slice(JSON_425_PREFIX);
            for &b in message.as_bytes() {
                if b == BYTE_QUOTE {
                    out.extend_from_slice(ESC_QUOTE);
                } else if b == BYTE_BACKSLASH {
                    out.extend_from_slice(ESC_BACKSLASH);
                } else {
                    out.push(b);
                }
            }
            out.extend_from_slice(JSON_425_SUFFIX);
            out.into_boxed_slice()
        }
    }
}

/// Pre-serializes a frozen HTTP/1.1 `425 Too Early` wire buffer matching [`Response::build`].
///
/// # Arguments
///
/// - `&str` - `Content-Type` header value.
/// - `Option<&str>` - Optional `Retry-After` decimal string.
/// - `bool` - Whether to include `Vary: Early-Data`.
/// - `bool` - Whether to include `Early-Data-Status: rejected`.
/// - `&[u8]` - Body bytes (`&[]` for `HEAD` wire variant).
///
/// # Returns
///
/// - `Box<[u8]>` - Complete frozen HTTP/1.1 wire bytes.
pub(crate) fn build_425_wire(
    content_type: &str,
    retry_after: Option<&str>,
    include_vary: bool,
    emit_status_header: bool,
    body: &[u8],
) -> Box<[u8]> {
    let mut resp: Response = Response::default();
    resp.set_status_code(HttpStatus::TooEarly.code())
        .set_header(CONTENT_TYPE, content_type)
        .set_header(CACHE_CONTROL, CACHE_CONTROL_NO_STORE)
        .set_body(body);
    if let Some(secs) = retry_after {
        resp.set_header(RETRY_AFTER, secs);
    }
    if include_vary {
        resp.set_header(VARY, HEADER_EARLY_DATA_VARY_TOKEN);
    }
    if emit_status_header {
        resp.set_header(HEADER_EARLY_DATA_STATUS, STATUS_REJECTED);
    }
    resp.build().into_boxed_slice()
}

/// Returns a static reference to the pre-allocated [`ArcAnySendSync`] wrapper for `decision`.
///
/// # Arguments
///
/// - `EarlyDataDecision` - Evaluated early-data decision.
///
/// # Returns
///
/// - `&'static ArcAnySendSync` - Borrowed static attribute value.
#[inline(always)]
pub(crate) fn static_decision_arc_ref(decision: EarlyDataDecision) -> &'static ArcAnySendSync {
    match decision {
        EarlyDataDecision::NotEarlyData => {
            DECISION_NOT_EARLY_DATA.get_or_init(|| Arc::new(decision))
        }
        EarlyDataDecision::AllowedSafe => DECISION_ALLOWED_SAFE.get_or_init(|| Arc::new(decision)),
        EarlyDataDecision::AllowedByRule => {
            DECISION_ALLOWED_BY_RULE.get_or_init(|| Arc::new(decision))
        }
        EarlyDataDecision::RejectedTooEarly => {
            DECISION_REJECTED_TOO_EARLY.get_or_init(|| Arc::new(decision))
        }
        EarlyDataDecision::RejectedMalformed => {
            DECISION_REJECTED_MALFORMED.get_or_init(|| Arc::new(decision))
        }
        EarlyDataDecision::MonitoredUnsafe => {
            DECISION_MONITORED_UNSAFE.get_or_init(|| Arc::new(decision))
        }
        EarlyDataDecision::MonitoredMalformed => {
            DECISION_MONITORED_MALFORMED.get_or_init(|| Arc::new(decision))
        }
        EarlyDataDecision::Bypassed => DECISION_BYPASSED.get_or_init(|| Arc::new(decision)),
    }
}

/// Stores `decision` in `ctx` under [`ATTR_EARLY_DATA_DECISION`], reusing any existing slot in place.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `EarlyDataDecision` - Decision to record.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_decision_attr(ctx: &mut Context, decision: EarlyDataDecision) {
    let val_ref: &'static ArcAnySendSync = static_decision_arc_ref(decision);
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, slot) in attrs.iter_mut() {
            if k.as_str() == ATTR_DECISION_MAP_KEY {
                if !Arc::ptr_eq(slot, val_ref) {
                    *slot = Arc::clone(val_ref);
                }
                return;
            }
        }
    } else if let Some(slot) = attrs.get_mut(ATTR_DECISION_MAP_KEY) {
        if !Arc::ptr_eq(slot, val_ref) {
            *slot = Arc::clone(val_ref);
        }
        return;
    }
    let _: Option<ArcAnySendSync> =
        attrs.insert(ATTR_DECISION_MAP_KEY.to_owned(), Arc::clone(val_ref));
}

/// Reads the stored [`EarlyDataDecision`] from `ctx`, if present.
///
/// # Arguments
///
/// - `&Context` - Active request context.
///
/// # Returns
///
/// - `Option<EarlyDataDecision>` - Recorded decision, or `None` when absent.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn get_decision_attr(ctx: &Context) -> Option<EarlyDataDecision> {
    let attrs: &HashMap<String, ArcAnySendSync> = ctx.get_attributes();
    if attrs.is_empty() {
        return None;
    }
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, arc) in attrs.iter() {
            if k.as_str() == ATTR_DECISION_MAP_KEY {
                return arc.downcast_ref::<EarlyDataDecision>().copied();
            }
        }
        return None;
    }
    attrs
        .get(ATTR_DECISION_MAP_KEY)
        .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<EarlyDataDecision>())
        .copied()
}

/// Marks `ctx` as having a pending `425 Too Early` rejection deferred from `try_handle_sync` to `handle`.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn mark_pending_reject(ctx: &mut Context) {
    let marker_ref: &'static ArcAnySendSync = PENDING_REJECT_MARKER.get_or_init(|| Arc::new(true));
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        for k in attrs.keys() {
            if k.as_str() == ATTR_PENDING_REJECT_MAP_KEY {
                return;
            }
        }
    } else if attrs.contains_key(ATTR_PENDING_REJECT_MAP_KEY) {
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(
        ATTR_PENDING_REJECT_MAP_KEY.to_owned(),
        Arc::clone(marker_ref),
    );
}

/// Consumes any pending `425 Too Early` rejection marker on `ctx`.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
///
/// # Returns
///
/// - `bool` - `true` when `try_handle_sync` already decided to reject with `425 Too Early`.
#[inline(always)]
pub(crate) fn take_pending_reject(ctx: &mut Context) -> bool {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if attrs.is_empty() {
        return false;
    }
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        let present: bool = attrs
            .keys()
            .any(|k: &String| k.as_str() == ATTR_PENDING_REJECT_MAP_KEY);
        if !present {
            return false;
        }
    }
    attrs.remove(ATTR_PENDING_REJECT_MAP_KEY).is_some()
}

/// Maps an [`EarlyDataDecision`] to its canonical `Early-Data-Status` diagnostic header value.
///
/// # Arguments
///
/// - `EarlyDataDecision` - Request evaluation decision.
///
/// # Returns
///
/// - `&'static str` - Canonical lowercase diagnostic status token.
#[inline(always)]
pub(crate) fn decision_status_str(decision: EarlyDataDecision) -> &'static str {
    match decision {
        EarlyDataDecision::NotEarlyData => STATUS_NONE,
        EarlyDataDecision::AllowedSafe | EarlyDataDecision::AllowedByRule => STATUS_ALLOWED,
        EarlyDataDecision::RejectedTooEarly | EarlyDataDecision::RejectedMalformed => {
            STATUS_REJECTED
        }
        EarlyDataDecision::MonitoredUnsafe | EarlyDataDecision::MonitoredMalformed => {
            STATUS_MONITORED
        }
        EarlyDataDecision::Bypassed => STATUS_BYPASSED,
    }
}
