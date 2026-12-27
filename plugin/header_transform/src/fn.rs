use super::*;

/// Maps an HTTP [`Method`] into its single-bit [`METHOD_MASK_ALL`] representation.
///
/// # Arguments
///
/// - `&Method` - Request HTTP method.
///
/// # Returns
///
/// - `u16` - Single-bit method mask.
#[inline(always)]
pub(crate) fn method_to_bit(method: &Method) -> u16 {
    match method {
        Method::Get => METHOD_MASK_GET,
        Method::Post => METHOD_MASK_POST,
        Method::Put => METHOD_MASK_PUT,
        Method::Delete => METHOD_MASK_DELETE,
        Method::Patch => METHOD_MASK_PATCH,
        Method::Head => METHOD_MASK_HEAD,
        Method::Options => METHOD_MASK_OPTIONS,
        Method::Connect => METHOD_MASK_CONNECT,
        Method::Trace => METHOD_MASK_TRACE,
        Method::Unknown(_) => METHOD_MASK_OTHER,
    }
}

/// Maps an HTTP status code into its single-bit [`STATUS_CLASS_ALL`] class bit.
///
/// # Arguments
///
/// - `usize` - Numeric HTTP response status code.
///
/// # Returns
///
/// - `u8` - Class bit (`STATUS_CLASS_1XX`..=`STATUS_CLASS_5XX`), or `0` if outside `100..=599`.
#[inline(always)]
pub(crate) fn status_to_class_bit(status: usize) -> u8 {
    match status {
        100..=199 => STATUS_CLASS_1XX,
        200..=299 => STATUS_CLASS_2XX,
        300..=399 => STATUS_CLASS_3XX,
        400..=499 => STATUS_CLASS_4XX,
        500..=599 => STATUS_CLASS_5XX,
        _ => 0,
    }
}

/// Validates an RFC 9110 header name using 16-byte NEON/SSE2 fast scanning with a `TCHAR_TABLE` fallback.
///
/// # Arguments
///
/// - `&str` - Candidate HTTP header name or prefix.
///
/// # Returns
///
/// - `bool` - `true` when non-empty and every byte is a valid RFC 9110 `tchar`.
#[inline(always)]
pub(crate) fn is_valid_header_name_simd(name: &str) -> bool {
    let bytes: &[u8] = name.as_bytes();
    let len: usize = bytes.len();
    if len == 0 {
        return false;
    }
    let mut pos: usize = 0;
    #[cfg(target_arch = "aarch64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let vla: uint8x16_t = vdupq_n_u8(b'a');
            let vlz: uint8x16_t = vdupq_n_u8(b'z');
            let vua: uint8x16_t = vdupq_n_u8(b'A');
            let vuz: uint8x16_t = vdupq_n_u8(b'Z');
            let v0: uint8x16_t = vdupq_n_u8(b'0');
            let v9: uint8x16_t = vdupq_n_u8(b'9');
            let vdash: uint8x16_t = vdupq_n_u8(b'-');
            let vunder: uint8x16_t = vdupq_n_u8(b'_');
            if len >= 16 {
                loop {
                    let chunk: uint8x16_t = vld1q_u8(ptr.add(pos));
                    let is_lower: uint8x16_t = vandq_u8(vcgeq_u8(chunk, vla), vcleq_u8(chunk, vlz));
                    let is_upper: uint8x16_t = vandq_u8(vcgeq_u8(chunk, vua), vcleq_u8(chunk, vuz));
                    let is_digit: uint8x16_t = vandq_u8(vcgeq_u8(chunk, v0), vcleq_u8(chunk, v9));
                    let is_punct: uint8x16_t =
                        vorrq_u8(vceqq_u8(chunk, vdash), vceqq_u8(chunk, vunder));
                    let ok: uint8x16_t =
                        vorrq_u8(vorrq_u8(is_lower, is_upper), vorrq_u8(is_digit, is_punct));
                    if vminvq_u8(ok) == 0 {
                        break;
                    }
                    if pos + 16 >= len {
                        return true;
                    }
                    pos += 16;
                    if pos + 16 > len {
                        pos = len - 16;
                    }
                }
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let vla: __m128i = _mm_set1_epi8((b'a' - 1) as i8);
            let vlz: __m128i = _mm_set1_epi8((b'z' + 1) as i8);
            let vua: __m128i = _mm_set1_epi8((b'A' - 1) as i8);
            let vuz: __m128i = _mm_set1_epi8((b'Z' + 1) as i8);
            let v0: __m128i = _mm_set1_epi8((b'0' - 1) as i8);
            let v9: __m128i = _mm_set1_epi8((b'9' + 1) as i8);
            let vdash: __m128i = _mm_set1_epi8(b'-' as i8);
            let vunder: __m128i = _mm_set1_epi8(b'_' as i8);
            if len >= 16 {
                loop {
                    let chunk: __m128i = _mm_loadu_si128(ptr.add(pos).cast::<__m128i>());
                    let is_lower: __m128i =
                        _mm_and_si128(_mm_cmpgt_epi8(chunk, vla), _mm_cmplt_epi8(chunk, vlz));
                    let is_upper: __m128i =
                        _mm_and_si128(_mm_cmpgt_epi8(chunk, vua), _mm_cmplt_epi8(chunk, vuz));
                    let is_digit: __m128i =
                        _mm_and_si128(_mm_cmpgt_epi8(chunk, v0), _mm_cmplt_epi8(chunk, v9));
                    let is_punct: __m128i =
                        _mm_or_si128(_mm_cmpeq_epi8(chunk, vdash), _mm_cmpeq_epi8(chunk, vunder));
                    let ok: __m128i = _mm_or_si128(
                        _mm_or_si128(is_lower, is_upper),
                        _mm_or_si128(is_digit, is_punct),
                    );
                    if _mm_movemask_epi8(ok) != 0xFFFF {
                        break;
                    }
                    if pos + 16 >= len {
                        return true;
                    }
                    pos += 16;
                    if pos + 16 > len {
                        pos = len - 16;
                    }
                }
            }
        }
    }
    while pos < len {
        if !TCHAR_TABLE[bytes[pos] as usize] {
            return false;
        }
        pos += 1;
    }
    true
}

/// Validates an RFC 9110 header value using 16-byte NEON/SSE2 (8-byte SWAR fallback), rejecting CRLF and CTL bytes.
///
/// # Arguments
///
/// - `&[u8]` - Candidate header value bytes.
///
/// # Returns
///
/// - `bool` - `true` when no forbidden control bytes (`NUL`, `CR`, `LF`, `DEL`, or non-HTAB CTL) appear.
#[inline(always)]
pub(crate) fn is_valid_header_value_simd(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    let mut pos: usize = 0;
    #[cfg(target_arch = "aarch64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let vspace: uint8x16_t = vdupq_n_u8(0x20);
            let vdel: uint8x16_t = vdupq_n_u8(0x7f);
            if len >= 16 {
                loop {
                    let chunk: uint8x16_t = vld1q_u8(ptr.add(pos));
                    let bad: uint8x16_t = vorrq_u8(vcltq_u8(chunk, vspace), vceqq_u8(chunk, vdel));
                    if vmaxvq_u8(bad) != 0 {
                        break;
                    }
                    if pos + 16 >= len {
                        return true;
                    }
                    pos += 16;
                    if pos + 16 > len {
                        pos = len - 16;
                    }
                }
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let vspace: __m128i = _mm_set1_epi8(0x20);
            let vdel: __m128i = _mm_set1_epi8(0x7f);
            if len >= 16 {
                loop {
                    let chunk: __m128i = _mm_loadu_si128(ptr.add(pos).cast::<__m128i>());
                    let bad: __m128i =
                        _mm_or_si128(_mm_cmpgt_epi8(vspace, chunk), _mm_cmpeq_epi8(chunk, vdel));
                    if _mm_movemask_epi8(bad) != 0 {
                        break;
                    }
                    if pos + 16 >= len {
                        return true;
                    }
                    pos += 16;
                    if pos + 16 > len {
                        pos = len - 16;
                    }
                }
            }
        }
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        while pos + 8 <= len {
            let word: u64 = u64::from_ne_bytes([
                bytes[pos],
                bytes[pos + 1],
                bytes[pos + 2],
                bytes[pos + 3],
                bytes[pos + 4],
                bytes[pos + 5],
                bytes[pos + 6],
                bytes[pos + 7],
            ]);
            let mut bad_mask: u64 = word & SWAR_HIGH_BITS;
            bad_mask |= word.wrapping_sub(SWAR_SPACES) & !word & SWAR_HIGH_BITS;
            let xored_del: u64 = word ^ SWAR_DEL;
            bad_mask |= xored_del.wrapping_sub(SWAR_LO_ONES) & !xored_del & SWAR_HIGH_BITS;
            if bad_mask != 0 {
                break;
            }
            pos += 8;
        }
    }
    while pos < len {
        let byte: u8 = bytes[pos];
        if (byte < 0x20 && byte != b'\t') || byte == 0x7f {
            return false;
        }
        pos += 1;
    }
    true
}

/// Validates and normalizes a configured route path or prefix (stripping trailing `/` except for `/`).
///
/// # Arguments
///
/// - `&str` - Raw route path or prefix.
///
/// # Returns
///
/// - `Result<String, HeaderTransformError>` - Normalized path or [`HeaderTransformError::InvalidPath`].
pub(crate) fn normalize_route_path(raw: &str) -> Result<String, HeaderTransformError> {
    if !raw.starts_with(ROOT_PATH)
        || raw
            .bytes()
            .any(|byte: u8| byte < 0x20 || byte == 0x7f || byte == b' ')
    {
        return Err(HeaderTransformError::InvalidPath(raw.to_owned()));
    }
    if raw.len() > 1 {
        let trimmed: &str = raw.trim_end_matches('/');
        if trimmed.is_empty() {
            return Ok(ROOT_PATH.to_owned());
        }
        return Ok(trimmed.to_owned());
    }
    Ok(raw.to_owned())
}

/// Checks segment-bounded prefix equality (`prefix = "/api"` matches `"/api"` and `"/api/v1"` but not `"/apiv2"`).
///
/// # Arguments
///
/// - `&str` - Incoming normalized request path.
/// - `&str` - Pre-normalized route prefix.
///
/// # Returns
///
/// - `bool` - `true` when `path` falls within `prefix`.
#[inline(always)]
pub(crate) fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    if prefix == ROOT_PATH {
        return true;
    }
    let Some(rest) = path.strip_prefix(prefix) else {
        return false;
    };
    rest.is_empty() || rest.starts_with('/')
}

/// Checks whether `path` is present in either a small linear slice or an `XxHash3_64` hash set.
///
/// # Arguments
///
/// - `&str` - Incoming request path.
/// - `&[String]` - Small exact-path linear slice.
/// - `&Option<HashSetXxHash3_64<String>>` - Large exact-path hash set.
///
/// # Returns
///
/// - `bool` - `true` when an exact match exists.
#[inline(always)]
pub(crate) fn path_matches_exact(
    path: &str,
    small: &[String],
    set: &Option<HashSetXxHash3_64<String>>,
) -> bool {
    if let Some(hash_set) = set {
        return hash_set.contains(path);
    }
    small.iter().any(|entry: &String| entry.as_str() == path)
}

/// Checks whether a header name begins with `lower_prefix` ignoring ASCII case without allocating.
///
/// # Arguments
///
/// - `&str` - Existing header name from request or response map.
/// - `&str` - Pre-lowercased prefix string.
///
/// # Returns
///
/// - `bool` - `true` when `key` starts with `lower_prefix` ASCII case-insensitively.
#[inline(always)]
pub(crate) fn header_starts_with_ci(key: &str, lower_prefix: &str) -> bool {
    let key_bytes: &[u8] = key.as_bytes();
    let prefix_bytes: &[u8] = lower_prefix.as_bytes();
    key_bytes.len() >= prefix_bytes.len()
        && key_bytes[..prefix_bytes.len()].eq_ignore_ascii_case(prefix_bytes)
}

/// Marks `byte` in a 256-bit four-word lookup mask.
///
/// # Arguments
///
/// - `&mut [u64; 4]` - Target 256-bit mask.
/// - `u8` - Byte value to set.
#[inline(always)]
pub(crate) fn mask256_set(mask: &mut [u64; 4], byte: u8) {
    mask[(byte >> 6) as usize] |= 1u64 << (byte & 63);
}

/// Tests whether `byte` is present in a 256-bit four-word lookup mask.
///
/// # Arguments
///
/// - `&[u64; 4]` - Prebuilt 256-bit mask.
/// - `u8` - Candidate byte value.
///
/// # Returns
///
/// - `bool` - `true` when the bit for `byte` is set.
#[inline(always)]
pub(crate) fn mask256_contains(mask: &[u64; 4], byte: u8) -> bool {
    (mask[(byte >> 6) as usize] & (1u64 << (byte & 63))) != 0
}

/// Builds a 256-bit first-byte prefilter mask and root flag over normalized paths.
///
/// # Arguments
///
/// - `&[String]` - Normalized path entries.
///
/// # Returns
///
/// - `([u64; 4], bool)` - `(first_byte_mask, has_root_entry)`.
pub(crate) fn build_prefix_filter_meta(paths: &[String]) -> ([u64; 4], bool) {
    let mut mask: [u64; 4] = [0u64; 4];
    let mut has_root: bool = false;
    for path in paths {
        let pb: &[u8] = path.as_bytes();
        if pb.len() == 1 {
            has_root = true;
        } else {
            mask256_set(&mut mask, pb[1]);
        }
    }
    (mask, has_root)
}

/// Tests whether HTTP status `code` (`100..=599`) is set in a 500-bit `[u64; 8]` status bitset.
///
/// # Arguments
///
/// - `&[u64; 8]` - Compiled 500-bit status bitset.
/// - `usize` - HTTP status code.
///
/// # Returns
///
/// - `bool` - `true` when `code` is in `100..=599` and its bit is set.
#[inline(always)]
pub(crate) fn status_bitset_contains(bitset: &[u64; 8], code: usize) -> bool {
    if !(MIN_HTTP_STATUS..=MAX_HTTP_STATUS).contains(&code) {
        return false;
    }
    let idx: usize = code - MIN_HTTP_STATUS;
    ((bitset[idx >> 6] >> (idx & 63)) & 1) != 0
}

/// Redacts `item` in place with zero heap allocations on ASCII values and static replacements.
///
/// # Arguments
///
/// - `&mut String` - Header value buffer to redact in place.
/// - `usize` - Trailing characters to preserve when `replacement` is `None`.
/// - `char` - Validated ASCII masking character.
/// - `&Option<String>` - Optional static replacement token.
#[inline]
pub(crate) fn redact_header_value_in_place(
    item: &mut String,
    preserve_last: usize,
    mask_char: char,
    replacement: &Option<String>,
) {
    if let Some(rep) = replacement {
        item.clear();
        item.push_str(rep);
        return;
    }
    if preserve_last == 0 {
        item.clear();
        item.push_str(DEFAULT_REDACT_REPLACEMENT);
        return;
    }
    if item.is_ascii() {
        let len: usize = item.len();
        if len <= preserve_last {
            item.clear();
            item.push_str(DEFAULT_REDACT_REPLACEMENT);
            return;
        }
        let mask_count: usize = len - preserve_last;
        // SAFETY: `item` is pure ASCII and `mask_char` is validated ASCII, preserving UTF-8 validity.
        unsafe {
            item.as_bytes_mut()[..mask_count].fill(mask_char as u8);
        }
        return;
    }
    *item = redact_header_value(item, preserve_last, mask_char, replacement);
}

/// Redacts a single header value string according to `preserve_last`, `mask_char`, and `replacement`.
///
/// # Arguments
///
/// - `&str` - Sensitive original header value.
/// - `usize` - Number of trailing Unicode scalar values to preserve when `replacement` is `None`.
/// - `char` - Validated ASCII masking character.
/// - `&Option<String>` - Optional static replacement token.
///
/// # Returns
///
/// - `String` - Redacted header value.
pub(crate) fn redact_header_value(
    value: &str,
    preserve_last: usize,
    mask_char: char,
    replacement: &Option<String>,
) -> String {
    if let Some(rep) = replacement {
        return rep.clone();
    }
    if preserve_last == 0 {
        return DEFAULT_REDACT_REPLACEMENT.to_owned();
    }
    if value.is_ascii() {
        let len: usize = value.len();
        if len <= preserve_last {
            return DEFAULT_REDACT_REPLACEMENT.to_owned();
        }
        let mask_count: usize = len - preserve_last;
        let mut out_bytes: Vec<u8> = Vec::with_capacity(len);
        out_bytes.resize(mask_count, mask_char as u8);
        out_bytes.extend_from_slice(&value.as_bytes()[mask_count..]);
        return unsafe { String::from_utf8_unchecked(out_bytes) };
    }
    let char_count: usize = value.chars().count();
    if char_count <= preserve_last {
        return DEFAULT_REDACT_REPLACEMENT.to_owned();
    }
    let mask_count: usize = char_count - preserve_last;
    let suffix_byte_idx: usize = value
        .char_indices()
        .nth(mask_count)
        .map_or(value.len(), |(idx, _): (usize, char)| idx);
    let suffix: &str = &value[suffix_byte_idx..];
    let mut out: String = String::with_capacity(mask_count + suffix.len());
    for _ in 0..mask_count {
        out.push(mask_char);
    }
    out.push_str(suffix);
    out
}

/// Reports whether a matching header key already exists without heap allocation, bypassing SipHash on small maps.
///
/// # Arguments
///
/// - `&RequestHeaders` - Header map to inspect.
/// - `&str` - Pre-lowercased header name.
/// - `&str` - Canonical wire header name for response fast lookup.
/// - `bool` - `true` when operating on lowercase-normalized request headers.
///
/// # Returns
///
/// - `bool` - `true` when any matching header key exists.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn has_matching_header_key(
    headers: &RequestHeaders,
    lower_name: &str,
    wire_name: &str,
    is_request: bool,
) -> bool {
    if headers.is_empty() {
        return false;
    }
    if headers.capacity() <= 16 {
        if is_request {
            for key in headers.keys() {
                if key.as_str() == lower_name {
                    return true;
                }
            }
            return false;
        }
        for key in headers.keys() {
            if key.eq_ignore_ascii_case(lower_name) {
                return true;
            }
        }
        return false;
    }
    if headers.contains_key(lower_name) {
        return true;
    }
    if is_request {
        return false;
    }
    if headers.contains_key(wire_name) {
        return true;
    }
    headers
        .keys()
        .any(|key: &String| key.eq_ignore_ascii_case(lower_name))
}

/// Finds a mutable header value deque matching `lower_name` without heap allocation, bypassing SipHash on small maps.
///
/// # Arguments
///
/// - `&'a mut RequestHeaders` - Header map to inspect.
/// - `&str` - Pre-lowercased header name.
/// - `&str` - Canonical wire header name for response fast lookup.
/// - `bool` - `true` when operating on lowercase-normalized request headers.
///
/// # Returns
///
/// - `Option<&'a mut VecDeque<String>>` - Mutable reference to matching values deque if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_matching_header_mut<'a>(
    headers: &'a mut RequestHeaders,
    lower_name: &str,
    wire_name: &str,
    is_request: bool,
) -> Option<&'a mut VecDeque<String>> {
    if headers.is_empty() {
        return None;
    }
    if headers.capacity() <= 16 {
        if is_request {
            for (key, vals) in headers.iter_mut() {
                if key.as_str() == lower_name {
                    return Some(vals);
                }
            }
            return None;
        }
        for (key, vals) in headers.iter_mut() {
            if key.eq_ignore_ascii_case(lower_name) {
                return Some(vals);
            }
        }
        return None;
    }
    if is_request {
        return headers.get_mut(lower_name);
    }
    if headers.contains_key(lower_name) {
        return headers.get_mut(lower_name);
    }
    if headers.contains_key(wire_name) {
        return headers.get_mut(wire_name);
    }
    for (key, vals) in headers.iter_mut() {
        if key.eq_ignore_ascii_case(lower_name) {
            return Some(vals);
        }
    }
    None
}

/// Finds the existing map key matching `lower_name` (O(1) fast path first, case-insensitive scan fallback for responses).
///
/// # Arguments
///
/// - `&RequestHeaders` - Header map to inspect.
/// - `&str` - Pre-lowercased header name.
///
/// # Returns
///
/// - `Option<String>` - Matching map key if present.
#[inline]
pub(crate) fn find_matching_header_key(
    headers: &RequestHeaders,
    lower_name: &str,
) -> Option<String> {
    if headers.contains_key(lower_name) {
        return Some(lower_name.to_owned());
    }
    headers
        .keys()
        .find(|key: &&String| key.eq_ignore_ascii_case(lower_name))
        .cloned()
}

/// Applies one compiled action to a header map (or simulates it in `Monitor` mode) and returns `(set, removed, redacted)` counts.
///
/// # Arguments
///
/// - `&mut RequestHeaders` - Request or response header map.
/// - `&CompiledAction` - Pre-compiled action to execute.
/// - `bool` - `true` for request phase (lowercase keys), `false` for response phase (case-preserving keys).
/// - `bool` - `true` in `Active` mode (mutates map), `false` in `Monitor` mode (read-only telemetry).
///
/// # Returns
///
/// - `(u64, u64, u64)` - Tuple of `(headers_set, headers_removed, headers_redacted)`.
pub(crate) fn apply_compiled_action(
    headers: &mut RequestHeaders,
    action: &CompiledAction,
    is_request: bool,
    active: bool,
) -> (u64, u64, u64) {
    match action {
        CompiledAction::Set {
            lower_name,
            wire_name,
            value,
        } => {
            if !active {
                return (1, 0, 0);
            }
            let target_key: &str = if is_request {
                lower_name.as_str()
            } else {
                wire_name.as_str()
            };
            if !is_request && !headers.is_empty() {
                let mut updated: bool = false;
                headers.retain(|k: &String, existing: &mut VecDeque<String>| {
                    if k.as_str() == target_key {
                        if existing.len() > 1 {
                            existing.truncate(1);
                        }
                        if let Some(first) = existing.front_mut() {
                            first.clear();
                            first.push_str(value);
                        } else {
                            existing.push_back(value.clone());
                        }
                        updated = true;
                        true
                    } else {
                        !k.eq_ignore_ascii_case(lower_name)
                    }
                });
                if !updated {
                    let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
                    deque.push_back(value.clone());
                    headers.insert(target_key.to_owned(), deque);
                }
                return (1, 0, 0);
            }
            let existing_slot: Option<&mut VecDeque<String>> = if headers.is_empty() {
                None
            } else if headers.capacity() <= 16 {
                let mut found: Option<&mut VecDeque<String>> = None;
                for (k, v) in headers.iter_mut() {
                    if k.as_str() == target_key {
                        found = Some(v);
                        break;
                    }
                }
                found
            } else {
                headers.get_mut(target_key)
            };
            if let Some(existing) = existing_slot {
                if existing.len() > 1 {
                    existing.truncate(1);
                }
                if let Some(first) = existing.front_mut() {
                    first.clear();
                    first.push_str(value);
                } else {
                    existing.push_back(value.clone());
                }
            } else {
                let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
                deque.push_back(value.clone());
                headers.insert(target_key.to_owned(), deque);
            }
            (1, 0, 0)
        }
        CompiledAction::Add {
            lower_name,
            wire_name,
            value,
        } => {
            if !active {
                return (1, 0, 0);
            }
            if let Some(existing) =
                find_matching_header_mut(headers, lower_name, wire_name.as_str(), is_request)
            {
                existing.push_back(value.clone());
            } else {
                let target_key: String = if is_request {
                    lower_name.clone()
                } else {
                    wire_name.clone()
                };
                let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
                deque.push_back(value.clone());
                headers.insert(target_key, deque);
            }
            (1, 0, 0)
        }
        CompiledAction::SetIfMissing {
            lower_name,
            wire_name,
            value,
        } => {
            if has_matching_header_key(headers, lower_name, wire_name.as_str(), is_request) {
                return (0, 0, 0);
            }
            if active {
                let target_key: &str = if is_request {
                    lower_name.as_str()
                } else {
                    wire_name.as_str()
                };
                let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
                deque.push_back(value.clone());
                headers.insert(target_key.to_owned(), deque);
            }
            (1, 0, 0)
        }
        CompiledAction::Remove { lower_name } => {
            if headers.is_empty() {
                return (0, 0, 0);
            }
            if is_request {
                if active {
                    if headers.remove(lower_name.as_str()).is_some() {
                        return (0, 1, 0);
                    }
                    return (0, 0, 0);
                }
                if !has_matching_header_key(headers, lower_name, lower_name, true) {
                    return (0, 0, 0);
                }
                return (0, 1, 0);
            }
            let mut matched: u64 = 0;
            if active {
                headers.retain(|key: &String, _: &mut VecDeque<String>| {
                    if key.eq_ignore_ascii_case(lower_name) {
                        matched += 1;
                        false
                    } else {
                        true
                    }
                });
            } else {
                for key in headers.keys() {
                    if key.eq_ignore_ascii_case(lower_name) {
                        matched += 1;
                    }
                }
            }
            (0, matched, 0)
        }
        CompiledAction::RemovePrefix { lower_prefix } => {
            if headers.is_empty() {
                return (0, 0, 0);
            }
            let mut removed: u64 = 0;
            let pref_bytes: &[u8] = lower_prefix.as_bytes();
            if is_request {
                if active {
                    headers.retain(|key: &String, _: &mut VecDeque<String>| {
                        if key.as_bytes().starts_with(pref_bytes) {
                            removed += 1;
                            false
                        } else {
                            true
                        }
                    });
                } else {
                    for key in headers.keys() {
                        if key.as_bytes().starts_with(pref_bytes) {
                            removed += 1;
                        }
                    }
                }
                return (0, removed, 0);
            }
            if active {
                headers.retain(|key: &String, _: &mut VecDeque<String>| {
                    if header_starts_with_ci(key, lower_prefix) {
                        removed += 1;
                        false
                    } else {
                        true
                    }
                });
            } else {
                for key in headers.keys() {
                    if header_starts_with_ci(key, lower_prefix) {
                        removed += 1;
                    }
                }
            }
            (0, removed, 0)
        }
        CompiledAction::Rename {
            from_lower,
            to_lower,
            to_wire,
        } => {
            if headers.is_empty() {
                return (0, 0, 0);
            }
            if is_request {
                if !active {
                    if has_matching_header_key(headers, from_lower, from_lower, true) {
                        return (1, 1, 0);
                    }
                    return (0, 0, 0);
                }
                let Some(moved_values) = headers.remove(from_lower.as_str()) else {
                    return (0, 0, 0);
                };
                headers.insert(to_lower.clone(), moved_values);
                return (1, 1, 0);
            }
            let src_key: Option<String> = find_matching_header_key(headers, from_lower);
            let Some(found_src) = src_key else {
                return (0, 0, 0);
            };
            if !active {
                return (1, 1, 0);
            }
            let moved_values: VecDeque<String> =
                headers.remove(found_src.as_str()).unwrap_or_default();
            let target_key: &str = to_wire.as_str();
            headers.retain(|k: &String, _: &mut VecDeque<String>| {
                k.as_str() == target_key || !k.eq_ignore_ascii_case(to_lower)
            });
            headers.insert(target_key.to_owned(), moved_values);
            (1, 1, 0)
        }
        CompiledAction::Redact {
            lower_name,
            preserve_last,
            mask_char,
            replacement,
        } => {
            let mut redacted: u64 = 0;
            if is_request {
                if let Some(values) =
                    find_matching_header_mut(headers, lower_name, lower_name, true)
                {
                    redacted = values.len() as u64;
                    if active {
                        for item in values.iter_mut() {
                            redact_header_value_in_place(
                                item,
                                *preserve_last,
                                *mask_char,
                                replacement,
                            );
                        }
                    }
                }
                return (0, 0, redacted);
            }
            for (key, values) in headers.iter_mut() {
                if key.eq_ignore_ascii_case(lower_name) {
                    redacted += values.len() as u64;
                    if active {
                        for item in values.iter_mut() {
                            redact_header_value_in_place(
                                item,
                                *preserve_last,
                                *mask_char,
                                replacement,
                            );
                        }
                    }
                }
            }
            (0, 0, redacted)
        }
    }
}
