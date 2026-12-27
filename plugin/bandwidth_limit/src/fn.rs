use super::*;

/// Returns the calling thread's stable cache-line-isolated telemetry stripe index in `0..STRIPE_COUNT`.
///
/// # Returns
///
/// - `usize` - Per-thread telemetry stripe index.
#[inline]
pub(crate) fn current_telemetry_stripe_index() -> usize {
    TELEMETRY_STRIPE_INDEX.with(|idx: &usize| *idx)
}

/// Returns the elapsed monotonic nanoseconds since the process-wide epoch anchor (`>= 1`).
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

/// Computes the burst tolerance window in nanoseconds for `burst_bytes` at `bytes_per_sec`.
///
/// # Arguments
///
/// - `u64` - Burst capacity in bytes.
/// - `u64` - Sustained refill rate in bytes per second (validated `> 0`).
///
/// # Returns
///
/// - `u64` - Burst tolerance duration in nanoseconds.
#[inline]
pub(crate) fn compute_burst_ns(burst_bytes: u64, bytes_per_sec: u64) -> u64 {
    let scaled: u128 = u128::from(burst_bytes).saturating_mul(NANOS_PER_SEC);
    let nanos: u128 = scaled / u128::from(bytes_per_sec);
    u64::try_from(nanos).unwrap_or(u64::MAX).max(1)
}

/// Computes the integer nanosecond cost of transmitting `bytes` at `bytes_per_sec`.
///
/// # Arguments
///
/// - `u64` - Payload size in bytes.
/// - `u64` - Sustained refill rate in bytes per second (validated `> 0`).
///
/// # Returns
///
/// - `u64` - Required refill time in nanoseconds.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn compute_cost_ns(bytes: u64, bytes_per_sec: u64) -> u64 {
    if bytes == 0 {
        return 0;
    }
    if bytes <= U64_MAX_DIV_NANOS {
        return (bytes * NANOS_PER_SEC_U64).div_ceil(bytes_per_sec).max(1);
    }
    let numerator: u128 = u128::from(bytes).saturating_mul(NANOS_PER_SEC);
    let denom: u128 = u128::from(bytes_per_sec);
    let ceil_ns: u128 = numerator.div_ceil(denom);
    u64::try_from(ceil_ns).unwrap_or(u64::MAX).max(1)
}

/// Converts remaining nanosecond credit back to remaining burst bytes via pure integer math.
///
/// # Arguments
///
/// - `u64` - Remaining burst time credit in nanoseconds.
/// - `u64` - Sustained refill rate in bytes per second.
///
/// # Returns
///
/// - `u64` - Remaining burst budget in bytes.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn remaining_bytes_from_ns(credit_ns: u64, bytes_per_sec: u64) -> u64 {
    if let Some(prod) = credit_ns.checked_mul(bytes_per_sec) {
        return prod / NANOS_PER_SEC_U64;
    }
    let prod: u128 = u128::from(credit_ns).saturating_mul(u128::from(bytes_per_sec));
    let bytes: u128 = prod / NANOS_PER_SEC;
    u64::try_from(bytes).unwrap_or(u64::MAX)
}

/// Computes the `Retry-After` interval in whole seconds (`>= 1`) from a nanosecond wait duration.
///
/// # Arguments
///
/// - `u64` - Wait duration in nanoseconds.
///
/// # Returns
///
/// - `u64` - Rounded-up retry interval in seconds (at least `1`).
#[inline]
pub(crate) fn retry_after_secs_from_ns(wait_ns: u64) -> u64 {
    let secs: u128 = u128::from(wait_ns).div_ceil(NANOS_PER_SEC);
    u64::try_from(secs).unwrap_or(u64::MAX).max(1)
}

/// Evaluates and atomically updates one lock-free GCRA token bucket using pure integer nanosecond CAS.
///
/// # Arguments
///
/// - `&AtomicU64` - Atomic theoretical arrival time (`tat_ns`) cell.
/// - `u64` - Current monotonic timestamp in nanoseconds.
/// - `u64` - Byte count to charge against the bucket.
/// - `(u64, u64, u64)` - Tuple `(bytes_per_sec, burst_ns, max_throttle_delay_ns)`.
/// - `(bool, bool)` - Tuple `(allow_throttle, dry_run)`.
///
/// # Returns
///
/// - `BucketConsumeResult` - Decision, wait duration, remaining burst bytes, and retry interval.
#[inline]
pub(crate) fn consume_bucket_atomic(
    tat_cell: &AtomicU64,
    now_ns: u64,
    bytes: u64,
    limits: (u64, u64, u64),
    flags: (bool, bool),
) -> BucketConsumeResult {
    let (bytes_per_sec, burst_ns, max_throttle_ns): (u64, u64, u64) = limits;
    let (allow_throttle, dry_run): (bool, bool) = flags;
    let cost_ns: u64 = compute_cost_ns(bytes, bytes_per_sec);
    let mut current_tat: u64 = tat_cell.load(Ordering::Acquire);
    loop {
        let base_ns: u64 = current_tat.max(now_ns);
        let next_tat: u64 = base_ns.saturating_add(cost_ns);
        let allow_at: u64 = next_tat.saturating_sub(burst_ns);
        let result: BucketConsumeResult = if allow_at <= now_ns {
            let credit_ns: u64 = now_ns.saturating_add(burst_ns).saturating_sub(next_tat);
            let remaining_bytes: u64 = remaining_bytes_from_ns(credit_ns, bytes_per_sec);
            BucketConsumeResult {
                allowed: true,
                wait_ns: 0,
                throttled: false,
                remaining_bytes,
                retry_after_secs: 0,
            }
        } else {
            let wait_ns: u64 = allow_at.saturating_sub(now_ns);
            if allow_throttle && wait_ns <= max_throttle_ns {
                BucketConsumeResult {
                    allowed: false,
                    wait_ns,
                    throttled: true,
                    remaining_bytes: 0,
                    retry_after_secs: 0,
                }
            } else {
                return BucketConsumeResult {
                    allowed: false,
                    wait_ns,
                    throttled: false,
                    remaining_bytes: 0,
                    retry_after_secs: retry_after_secs_from_ns(wait_ns),
                };
            }
        };
        if dry_run {
            return result;
        }
        match tat_cell.compare_exchange(current_tat, next_tat, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => return result,
            Err(observed) => current_tat = observed,
        }
    }
}

/// Computes a non-zero 64-bit FNV-1a hash combining `rule_idx` and `client_key` bytes.
///
/// # Arguments
///
/// - `usize` - Active policy bucket scope index (`0` for default, `1..` for path rules).
/// - `&[u8]` - Resolved client key byte slice.
///
/// # Returns
///
/// - `u64` - Non-zero 64-bit partition hash.
#[inline]
pub(crate) fn hash_client_bucket_key(rule_idx: usize, client_key: &[u8]) -> u64 {
    let mut hash: u64 = FNV_OFFSET_BASIS ^ (rule_idx as u64);
    hash = hash.wrapping_mul(FNV_PRIME);
    for &byte in client_key {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    let mut mixed: u64 = hash ^ (hash >> 33);
    mixed |= 1;
    mixed
}

/// Locates the lock-free client [`BucketSlot`] in `stripes`, resetting `tat_ns` if a different key reuses the slot.
///
/// # Arguments
///
/// - `&BucketStripeArray` - 32 cache-line-aligned atomic bucket stripes.
/// - `u64` - Non-zero 64-bit hash produced by [`hash_client_bucket_key`].
/// - `u64` - Current monotonic timestamp in nanoseconds.
///
/// # Returns
///
/// - `&BucketSlot` - Reference to the assigned lock-free client bucket slot.
#[inline]
pub(crate) fn resolve_client_bucket_slot(
    stripes: &BucketStripeArray,
    key_hash: u64,
    now_ns: u64,
) -> &BucketSlot {
    let stripe_idx: usize = (key_hash as usize) & STRIPE_MASK;
    let slot_idx: usize = ((key_hash >> 8) as usize) & BUCKET_SLOT_MASK;
    let slot: &BucketSlot = &stripes[stripe_idx].slots[slot_idx];
    let existing: u64 = slot.key_hash.load(Ordering::Acquire);
    if existing != key_hash {
        slot.key_hash.store(key_hash, Ordering::Release);
        slot.tat_ns.store(now_ns, Ordering::Release);
    }
    slot
}

/// Tests ASCII case-insensitive equality between `input` and lowercase ASCII `lower_needle`.
///
/// Uses 16-byte NEON on `aarch64`, 16-byte SSE2 on `x86_64`, and scalar fallback elsewhere.
///
/// # Arguments
///
/// - `&[u8]` - Candidate input bytes.
/// - `&[u8]` - Lowercase ASCII reference bytes.
///
/// # Returns
///
/// - `bool` - `true` when lengths match and every byte equals ignoring ASCII case.
#[inline]
pub(crate) fn eq_ignore_ascii_case_fast(input: &[u8], lower_needle: &[u8]) -> bool {
    let len: usize = input.len();
    if len != lower_needle.len() {
        return false;
    }
    let mut idx: usize = 0;
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let a_ptr: *const u8 = input.as_ptr();
        let b_ptr: *const u8 = lower_needle.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let va: uint8x16_t = vdupq_n_u8(b'A');
            let vz: uint8x16_t = vdupq_n_u8(b'Z');
            let vbit: uint8x16_t = vdupq_n_u8(0x20);
            while idx + 16 <= len {
                let va_chunk: uint8x16_t = vld1q_u8(a_ptr.add(idx));
                let vb_chunk: uint8x16_t = vld1q_u8(b_ptr.add(idx));
                let is_upper: uint8x16_t = vandq_u8(vcgeq_u8(va_chunk, va), vcleq_u8(va_chunk, vz));
                let lowered: uint8x16_t = vorrq_u8(va_chunk, vandq_u8(is_upper, vbit));
                let eq: uint8x16_t = vceqq_u8(lowered, vb_chunk);
                if vminvq_u8(eq) != 0xFF {
                    return false;
                }
                idx += 16;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let a_ptr: *const u8 = input.as_ptr();
        let b_ptr: *const u8 = lower_needle.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let va_m1: __m128i = _mm_set1_epi8((b'A' - 1) as i8);
            let vz_p1: __m128i = _mm_set1_epi8((b'Z' + 1) as i8);
            let vbit: __m128i = _mm_set1_epi8(0x20);
            while idx + 16 <= len {
                let va_chunk: __m128i = _mm_loadu_si128(a_ptr.add(idx).cast::<__m128i>());
                let vb_chunk: __m128i = _mm_loadu_si128(b_ptr.add(idx).cast::<__m128i>());
                let is_upper: __m128i = _mm_and_si128(
                    _mm_cmpgt_epi8(va_chunk, va_m1),
                    _mm_cmplt_epi8(va_chunk, vz_p1),
                );
                let lowered: __m128i = _mm_or_si128(va_chunk, _mm_and_si128(is_upper, vbit));
                let eq: __m128i = _mm_cmpeq_epi8(lowered, vb_chunk);
                if _mm_movemask_epi8(eq) != 0xFFFF {
                    return false;
                }
                idx += 16;
            }
        }
    }
    while idx < len {
        if input[idx].to_ascii_lowercase() != lower_needle[idx] {
            return false;
        }
        idx += 1;
    }
    true
}

/// Tests whether `input` starts with lowercase ASCII `lower_prefix`, ignoring ASCII letter case.
///
/// # Arguments
///
/// - `&[u8]` - Candidate byte slice (for example a `Content-Type` header value).
/// - `&[u8]` - Lowercase ASCII prefix bytes.
///
/// # Returns
///
/// - `bool` - `true` when `input` begins with `lower_prefix` ignoring ASCII case.
#[inline]
pub(crate) fn starts_with_ignore_ascii_case_fast(input: &[u8], lower_prefix: &[u8]) -> bool {
    if input.len() < lower_prefix.len() {
        return false;
    }
    eq_ignore_ascii_case_fast(&input[..lower_prefix.len()], lower_prefix)
}

/// Formats an unsigned `u64` into an uninitialized stack buffer using a 2-digit lookup table.
///
/// # Arguments
///
/// - `u64` - Non-negative integer to render.
/// - `&'a mut DecimalStackBuf` - Uninitialized 20-byte stack buffer.
///
/// # Returns
///
/// - `&'a str` - Borrowed ASCII decimal string slice.
#[inline]
pub(crate) fn format_u64_stack<'a>(mut value: u64, buf: &'a mut DecimalStackBuf) -> &'a str {
    if value < 10 {
        let idx: usize = (value as usize) * 2 + 1;
        // SAFETY: `DIGITS_200` contains pure ASCII digit bytes.
        return unsafe { from_utf8_unchecked(&DIGITS_200[idx..idx + 1]) };
    }
    if value < 100 {
        let pair: usize = (value as usize) * 2;
        // SAFETY: `DIGITS_200` contains pure ASCII digit bytes.
        return unsafe { from_utf8_unchecked(&DIGITS_200[pair..pair + 2]) };
    }
    let mut pos: usize = DECIMAL_STACK_CAP;
    while value >= 100 {
        let pair: usize = ((value % 100) as usize) * 2;
        value /= 100;
        pos -= 2;
        buf[pos].write(DIGITS_200[pair]);
        buf[pos + 1].write(DIGITS_200[pair + 1]);
    }
    if value < 10 {
        pos -= 1;
        buf[pos].write(b'0' + (value as u8));
    } else {
        let pair: usize = (value as usize) * 2;
        pos -= 2;
        buf[pos].write(DIGITS_200[pair]);
        buf[pos + 1].write(DIGITS_200[pair + 1]);
    }
    let len: usize = DECIMAL_STACK_CAP - pos;
    // SAFETY: Every byte in `buf[pos..DECIMAL_STACK_CAP]` was initialized with ASCII digits above.
    let bytes: &'a [u8] = unsafe { from_raw_parts(buf[pos..].as_ptr().cast::<u8>(), len) };
    // SAFETY: `bytes` contains exclusively ASCII digits (`0x30..=0x39`).
    unsafe { from_utf8_unchecked(bytes) }
}

/// Parses an ASCII decimal `u64` length (such as a `Content-Length` header value).
///
/// # Arguments
///
/// - `&str` - Trimmed candidate decimal string.
///
/// # Returns
///
/// - `Option<u64>` - Parsed byte length, or `None` if empty, non-digit, or overflowing.
#[inline]
pub(crate) fn parse_ascii_u64(raw: &str) -> Option<u64> {
    let bytes: &[u8] = raw.trim().as_bytes();
    if bytes.is_empty() {
        return None;
    }
    let mut acc: u64 = 0;
    for &byte in bytes {
        if !byte.is_ascii_digit() {
            return None;
        }
        let digit: u64 = u64::from(byte - b'0');
        acc = acc.checked_mul(10)?.checked_add(digit)?;
    }
    Some(acc)
}

/// Validates and normalizes an exact path or path prefix rule.
///
/// Strips trailing slashes (except `"/"`) and rejects empty strings, missing leading `'/'`,
/// query/fragment delimiters, and ASCII control bytes.
///
/// # Arguments
///
/// - `&str` - Raw path rule string.
///
/// # Returns
///
/// - `Result<String, BandwidthLimitError>` - Normalized path rule or [`BandwidthLimitError::InvalidPathRule`].
pub(crate) fn normalize_path_rule(raw: &str) -> Result<String, BandwidthLimitError> {
    let trimmed: &str = raw.trim();
    if trimmed.is_empty() || !trimmed.starts_with('/') {
        return Err(BandwidthLimitError::InvalidPathRule(raw.to_owned()));
    }
    for &byte in trimmed.as_bytes() {
        let is_bad_ctl: bool = byte < 0x20 || byte == 0x7F;
        let is_delim: bool = byte == b'?' || byte == b'#';
        if is_bad_ctl || is_delim {
            return Err(BandwidthLimitError::InvalidPathRule(raw.to_owned()));
        }
    }
    let mut end: usize = trimmed.len();
    while end > 1 && trimmed.as_bytes()[end - 1] == b'/' {
        end -= 1;
    }
    Ok(trimmed[..end].to_owned())
}

/// Normalizes a live incoming request path slice without allocating (strips query/fragment and trailing `/`).
///
/// # Arguments
///
/// - `&str` - Raw incoming request path.
///
/// # Returns
///
/// - `&str` - Normalized path slice.
#[inline]
pub(crate) fn normalize_request_path(raw: &str) -> &str {
    let bytes: &[u8] = raw.as_bytes();
    let mut end: usize = bytes.len();
    for (idx, &byte) in bytes.iter().enumerate() {
        if byte == b'?' || byte == b'#' {
            end = idx;
            break;
        }
    }
    while end > 1 && bytes[end - 1] == b'/' {
        end -= 1;
    }
    if end == 0 {
        return ROOT_PATH;
    }
    &raw[..end]
}

/// Reports whether `path` matches segment-bounded `prefix` (exact match or followed by `'/'`).
///
/// # Arguments
///
/// - `&str` - Normalized incoming request path.
/// - `&str` - Normalized prefix rule (`!= "/"`).
///
/// # Returns
///
/// - `bool` - `true` when `path` equals `prefix` or starts with `prefix/` on a segment boundary.
#[inline]
pub(crate) fn matches_segment_prefix(path: &str, prefix: &str) -> bool {
    let path_bytes: &[u8] = path.as_bytes();
    let prefix_bytes: &[u8] = prefix.as_bytes();
    let plen: usize = prefix_bytes.len();
    if path_bytes.len() < plen {
        return false;
    }
    if &path_bytes[..plen] != prefix_bytes {
        return false;
    }
    path_bytes.len() == plen || path_bytes[plen] == b'/'
}

/// Validates and lowercases an HTTP header name token (RFC 9110 tchar subset).
///
/// # Arguments
///
/// - `&str` - Candidate header name.
///
/// # Returns
///
/// - `Result<String, BandwidthLimitError>` - Lowercase header name or [`BandwidthLimitError::InvalidHeaderName`].
pub(crate) fn validate_header_name(raw: &str) -> Result<String, BandwidthLimitError> {
    let trimmed: &str = raw.trim();
    if trimmed.is_empty() {
        return Err(BandwidthLimitError::InvalidHeaderName(raw.to_owned()));
    }
    for &byte in trimmed.as_bytes() {
        let is_alnum: bool = byte.is_ascii_alphanumeric();
        let is_punct: bool = byte == b'-' || byte == b'_';
        if !is_alnum && !is_punct {
            return Err(BandwidthLimitError::InvalidHeaderName(raw.to_owned()));
        }
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Validates an HTTP header value (non-empty and free of CR/LF/NUL control bytes).
///
/// # Arguments
///
/// - `&str` - Candidate header value.
///
/// # Returns
///
/// - `Result<String, BandwidthLimitError>` - Trimmed header value or [`BandwidthLimitError::InvalidHeaderValue`].
pub(crate) fn validate_header_value(raw: &str) -> Result<String, BandwidthLimitError> {
    for &byte in raw.as_bytes() {
        if byte < 0x20 || byte == 0x7F {
            return Err(BandwidthLimitError::InvalidHeaderValue(raw.to_owned()));
        }
    }
    let trimmed: &str = raw.trim();
    if trimmed.is_empty() {
        return Err(BandwidthLimitError::InvalidHeaderValue(raw.to_owned()));
    }
    Ok(trimmed.to_owned())
}

/// Validates and lowercases a MIME `Content-Type` prefix filter.
///
/// # Arguments
///
/// - `&str` - Candidate MIME prefix (for example `"video/"` or `"application/json"`).
///
/// # Returns
///
/// - `Result<String, BandwidthLimitError>` - Lowercase trimmed MIME prefix or [`BandwidthLimitError::InvalidContentType`].
pub(crate) fn validate_content_type_prefix(raw: &str) -> Result<String, BandwidthLimitError> {
    let trimmed: &str = raw.trim();
    if trimmed.is_empty() {
        return Err(BandwidthLimitError::InvalidContentType(raw.to_owned()));
    }
    for &byte in trimmed.as_bytes() {
        let is_bad_ctl: bool = byte <= 0x20 || byte == 0x7F;
        if is_bad_ctl {
            return Err(BandwidthLimitError::InvalidContentType(raw.to_owned()));
        }
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Finds the first header value matching lowercase `needle` in `headers` ignoring ASCII case.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Request headers map.
/// - `&str` - Lowercase ASCII header name.
///
/// # Returns
///
/// - `Option<&'a str>` - First value for the matched header, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_request_header<'a>(
    headers: &'a RequestHeaders,
    needle: &str,
) -> Option<&'a str> {
    if headers.is_empty() {
        return None;
    }
    if let Some(vals) = headers.get(needle) {
        return vals.front().map(String::as_str);
    }
    let needle_bytes: &[u8] = needle.as_bytes();
    for (name, vals) in headers {
        if name.len() == needle_bytes.len()
            && eq_ignore_ascii_case_fast(name.as_bytes(), needle_bytes)
        {
            return vals.front().map(String::as_str);
        }
    }
    None
}

/// Finds the first response header value matching lowercase `needle` in `headers` ignoring ASCII case.
///
/// # Arguments
///
/// - `&'a ResponseHeaders` - Response headers map.
/// - `&str` - Lowercase ASCII header name.
///
/// # Returns
///
/// - `Option<&'a str>` - First value for the matched header, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_response_header<'a>(
    headers: &'a ResponseHeaders,
    needle: &str,
) -> Option<&'a str> {
    if headers.is_empty() {
        return None;
    }
    if let Some(vals) = headers.get(needle) {
        return vals.front().map(String::as_str);
    }
    let needle_bytes: &[u8] = needle.as_bytes();
    for (name, vals) in headers {
        if name.len() == needle_bytes.len()
            && eq_ignore_ascii_case_fast(name.as_bytes(), needle_bytes)
        {
            return vals.front().map(String::as_str);
        }
    }
    None
}

/// Sets or updates a response header case-insensitively without duplicating existing casing variants or reallocating existing slots.
///
/// # Arguments
///
/// - `&mut ResponseHeaders` - Destination response headers map.
/// - `&str` - Lowercase canonical header key.
/// - `&str` - Header value to assign.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_response_header_case_insensitive(
    headers: &mut ResponseHeaders,
    lower_key: &str,
    value: &str,
) {
    let key_bytes: &[u8] = lower_key.as_bytes();
    let existing_opt: Option<&mut VecDeque<String>> = if headers.is_empty() {
        None
    } else if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        let mut found: Option<&mut VecDeque<String>> = None;
        for (name, vals) in headers.iter_mut() {
            if name.len() == key_bytes.len()
                && eq_ignore_ascii_case_fast(name.as_bytes(), key_bytes)
            {
                found = Some(vals);
                break;
            }
        }
        found
    } else if headers.contains_key(lower_key) {
        headers.get_mut(lower_key)
    } else {
        let mut found: Option<&mut VecDeque<String>> = None;
        for (name, vals) in headers.iter_mut() {
            if eq_ignore_ascii_case_fast(name.as_bytes(), key_bytes) {
                found = Some(vals);
                break;
            }
        }
        found
    };
    if let Some(vals) = existing_opt {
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
    let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
    deque.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = headers.insert(lower_key.to_owned(), deque);
}

/// Extracts the leftmost trimmed client token from an `X-Forwarded-For` header value.
///
/// # Arguments
///
/// - `&str` - Raw `X-Forwarded-For` value.
///
/// # Returns
///
/// - `Option<&str>` - Non-empty leftmost client IP slice, if present.
#[inline]
pub(crate) fn extract_xff_leftmost(raw: &str) -> Option<&str> {
    let first: &str = match raw.as_bytes().iter().position(|byte: &u8| *byte == b',') {
        Some(comma_idx) => &raw[..comma_idx],
        None => raw,
    };
    let trimmed: &str = first.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

/// Formats an IP address into a caller-provided stack buffer with zero heap allocation.
///
/// # Arguments
///
/// - `SocketAddr` - Remote socket address.
/// - `&mut ClientKeyStackBuf` - Uninitialized stack buffer.
///
/// # Returns
///
/// - `&str` - Borrowed IP string slice.
#[inline]
pub(crate) fn format_socket_ip_stack(addr: SocketAddr, buf: &mut ClientKeyStackBuf) -> &str {
    match addr.ip() {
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
                    buf[pos + 1].write(DIGITS_200[rem]);
                    buf[pos + 2].write(DIGITS_200[rem + 1]);
                    pos += 3;
                } else if val >= 10 {
                    let pair: usize = usize::from(val) * 2;
                    buf[pos].write(DIGITS_200[pair]);
                    buf[pos + 1].write(DIGITS_200[pair + 1]);
                    pos += 2;
                } else {
                    buf[pos].write(BYTE_ZERO + val);
                    pos += 1;
                }
                idx += 1;
            }
            // SAFETY: Every byte written to `buf[..pos]` is an ASCII digit or `'.'`.
            unsafe { from_utf8_unchecked(from_raw_parts(buf.as_ptr().cast::<u8>(), pos)) }
        }
        IpAddr::V6(v6) => {
            let mut cursor: ClientIpStackCursor<'_> = ClientIpStackCursor { dst: buf, len: 0 };
            let _: fmt::Result = write!(cursor, "{v6}");
            let written: usize = cursor.len;
            // SAFETY: `Ipv6Addr::fmt` writes only ASCII hex/colon/dot characters into `buf[..written]`.
            unsafe { from_utf8_unchecked(from_raw_parts(buf.as_ptr().cast::<u8>(), written)) }
        }
    }
}

/// Extracts the effective client key slice into `stack_buf` (when formatted) without allocating on the hot path.
///
/// # Arguments
///
/// - `&ClientKeySource` - Configured key extraction strategy.
/// - `&str` - Pre-lowercased custom header name (for [`ClientKeySource::Header`]).
/// - `&'a RequestHeaders` - Active request headers map.
/// - `Option<SocketAddr>` - Optional peer socket address.
/// - `&'a mut ClientKeyStackBuf` - Uninitialized stack buffer for formatted IP addresses.
///
/// # Returns
///
/// - `&'a str` - Resolved non-empty client key slice.
#[inline]
pub(crate) fn resolve_client_key<'a>(
    source: &ClientKeySource,
    custom_header_lower: &str,
    headers: &'a RequestHeaders,
    peer_addr: Option<SocketAddr>,
    stack_buf: &'a mut ClientKeyStackBuf,
) -> &'a str {
    match source {
        ClientKeySource::Global => GLOBAL_CLIENT_KEY,
        ClientKeySource::RemoteIp => match peer_addr {
            Some(addr) => format_socket_ip_stack(addr, stack_buf),
            None => UNKNOWN_CLIENT_KEY,
        },
        ClientKeySource::XForwardedFor => {
            if let Some(xff) = find_request_header(headers, REQ_HDR_XFF_LOWER)
                && let Some(leftmost) = extract_xff_leftmost(xff)
            {
                return leftmost;
            }
            match peer_addr {
                Some(addr) => format_socket_ip_stack(addr, stack_buf),
                None => UNKNOWN_CLIENT_KEY,
            }
        }
        ClientKeySource::Header(_) => {
            if let Some(val) = find_request_header(headers, custom_header_lower) {
                let trimmed: &str = val.trim();
                if !trimmed.is_empty() {
                    return trimmed;
                }
            }
            UNKNOWN_CLIENT_KEY
        }
    }
}

/// Computes accounted request bytes as `max(body.len(), Content-Length)`.
///
/// # Arguments
///
/// - `&RequestHeaders` - Request headers map.
/// - `usize` - In-memory request body byte length.
///
/// # Returns
///
/// - `u64` - Effective incoming request byte count.
#[inline]
pub(crate) fn accounted_request_bytes(headers: &RequestHeaders, body_len: usize) -> u64 {
    let mut bytes: u64 = body_len as u64;
    if let Some(cl_str) = find_request_header(headers, CONTENT_LENGTH)
        && let Some(cl_val) = parse_ascii_u64(cl_str)
        && cl_val > bytes
    {
        bytes = cl_val;
    }
    bytes
}

/// Computes accounted response bytes as `max(body.len(), Content-Length)`.
///
/// # Arguments
///
/// - `&ResponseHeaders` - Response headers map.
/// - `usize` - In-memory response body byte length.
///
/// # Returns
///
/// - `u64` - Effective outgoing response byte count.
#[inline]
pub(crate) fn accounted_response_bytes(headers: &ResponseHeaders, body_len: usize) -> u64 {
    let mut bytes: u64 = body_len as u64;
    if let Some(cl_str) = find_response_header(headers, CONTENT_LENGTH)
        && let Some(cl_val) = parse_ascii_u64(cl_str)
        && cl_val > bytes
    {
        bytes = cl_val;
    }
    bytes
}

/// Resolves the canonical HTTP reason phrase for a configured bandwidth rejection status code.
///
/// # Arguments
///
/// - `usize` - Rejection HTTP status code (`400..=599`).
///
/// # Returns
///
/// - `&'static str` - Canonical ASCII reason phrase.
#[inline]
pub(crate) fn reject_reason_phrase(status: usize) -> &'static str {
    if status == STATUS_TOO_MANY_REQUESTS {
        return REASON_TOO_MANY_REQUESTS;
    }
    if status == STATUS_BANDWIDTH_LIMIT_EXCEEDED {
        return REASON_BANDWIDTH_LIMIT_EXCEEDED;
    }
    REASON_LIMIT_EXCEEDED
}

/// Builds a frozen HTTP/1.1 rejection wire frame (full or `HEAD`) for zero-copy transmission.
///
/// # Arguments
///
/// - `usize` - Rejection HTTP status code.
/// - `(&str, &str)` - Tuple `(content_type, body)`.
/// - `(u64, u64)` - Tuple `(retry_after_secs, limit_bytes_per_sec)`.
/// - `(bool, bool, bool)` - Tuple `(emit_headers, emit_action_header, is_head)`.
///
/// # Returns
///
/// - `Box<[u8]>` - Serialized HTTP/1.1 wire bytes.
pub(crate) fn build_reject_wire_frame(
    status: usize,
    payload: (&str, &str),
    meta: (u64, u64),
    flags: (bool, bool, bool),
) -> Box<[u8]> {
    let (content_type, body): (&str, &str) = payload;
    let (retry_after_secs, limit_bytes_per_sec): (u64, u64) = meta;
    let (emit_headers, emit_action_header, is_head): (bool, bool, bool) = flags;
    let mut status_buf: DecimalStackBuf = [const { MaybeUninit::uninit() }; DECIMAL_STACK_CAP];
    let status_str: &str = format_u64_stack(status as u64, &mut status_buf);
    let reason: &str = reject_reason_phrase(status);
    let mut cl_buf: DecimalStackBuf = [const { MaybeUninit::uninit() }; DECIMAL_STACK_CAP];
    let cl_str: &str = format_u64_stack(body.len() as u64, &mut cl_buf);
    let mut retry_buf: DecimalStackBuf = [const { MaybeUninit::uninit() }; DECIMAL_STACK_CAP];
    let retry_str: &str = format_u64_stack(retry_after_secs.max(1), &mut retry_buf);
    let mut limit_buf: DecimalStackBuf = [const { MaybeUninit::uninit() }; DECIMAL_STACK_CAP];
    let limit_str: &str = format_u64_stack(limit_bytes_per_sec, &mut limit_buf);
    let mut wire: Vec<u8> = Vec::with_capacity(256 + body.len());
    wire.extend_from_slice(WIRE_HTTP11_PREFIX.as_bytes());
    wire.extend_from_slice(status_str.as_bytes());
    wire.push(b' ');
    wire.extend_from_slice(reason.as_bytes());
    wire.extend_from_slice(WIRE_CRLF.as_bytes());
    wire.extend_from_slice(WIRE_CONTENT_TYPE_PREFIX.as_bytes());
    wire.extend_from_slice(content_type.as_bytes());
    wire.extend_from_slice(WIRE_CRLF.as_bytes());
    wire.extend_from_slice(WIRE_CONTENT_LENGTH_PREFIX.as_bytes());
    wire.extend_from_slice(cl_str.as_bytes());
    wire.extend_from_slice(WIRE_CRLF.as_bytes());
    wire.extend_from_slice(WIRE_RETRY_AFTER_PREFIX.as_bytes());
    wire.extend_from_slice(retry_str.as_bytes());
    wire.extend_from_slice(WIRE_CRLF.as_bytes());
    if emit_headers {
        wire.extend_from_slice(WIRE_BANDWIDTH_LIMIT_PREFIX.as_bytes());
        wire.extend_from_slice(limit_str.as_bytes());
        wire.extend_from_slice(WIRE_CRLF.as_bytes());
        wire.extend_from_slice(WIRE_BANDWIDTH_REMAINING_ZERO.as_bytes());
    }
    if emit_action_header {
        wire.extend_from_slice(WIRE_BANDWIDTH_ACTION_REJECTED.as_bytes());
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
/// - `Option<&'a ArcAnySendSync>` - Borrowed attribute reference, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_attr_ref<'a>(
    attrs: &'a HashMap<String, ArcAnySendSync>,
    map_key: &str,
) -> Option<&'a ArcAnySendSync> {
    if attrs.is_empty() {
        return None;
    }
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, v) in attrs.iter() {
            if k.as_str() == map_key {
                return Some(v);
            }
        }
        return None;
    }
    attrs.get(map_key)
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
    map_key: &str,
) -> Option<&'a mut ArcAnySendSync> {
    if attrs.is_empty() {
        return None;
    }
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, v) in attrs.iter_mut() {
            if k.as_str() == map_key {
                return Some(v);
            }
        }
        return None;
    }
    attrs.get_mut(map_key)
}

/// Borrows the per-request [`BandwidthLimitSummary`] stored on `ctx`, bypassing SipHash on small maps.
///
/// # Arguments
///
/// - `&Context` - Active Hyperlane request context.
///
/// # Returns
///
/// - `Option<&BandwidthLimitSummary>` - Borrowed summary reference, if stored.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_summary_ref(ctx: &Context) -> Option<&BandwidthLimitSummary> {
    find_attr_ref(ctx.get_attributes(), BANDWIDTH_SUMMARY_MAP_KEY)
        .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<BandwidthLimitSummary>())
}

/// Reads the per-request [`BandwidthLimitSummary`] from `ctx`, if present.
///
/// # Arguments
///
/// - `&Context` - Active Hyperlane request context.
///
/// # Returns
///
/// - `Option<BandwidthLimitSummary>` - Cloned summary if stored.
#[inline]
pub(crate) fn read_summary_attr(ctx: &Context) -> Option<BandwidthLimitSummary> {
    find_summary_ref(ctx).cloned()
}

/// Mutates or initializes the per-request [`BandwidthLimitSummary`] slot on `ctx` in place, reusing keep-alive `Arc` and `String` buffers.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `&mut dyn FnMut(&mut BandwidthLimitSummary)` - Mutator updating the summary in place.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn mutate_summary_slot(
    ctx: &mut Context,
    f: &mut dyn FnMut(&mut BandwidthLimitSummary),
) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if let Some(slot) = find_attr_slot_mut(attrs, BANDWIDTH_SUMMARY_MAP_KEY) {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<BandwidthLimitSummary>()
        {
            f(existing);
            return;
        }
        let mut next: BandwidthLimitSummary = slot
            .downcast_ref::<BandwidthLimitSummary>()
            .cloned()
            .unwrap_or_default();
        f(&mut next);
        *slot = Arc::new(next);
        return;
    }
    let mut fresh: BandwidthLimitSummary = BandwidthLimitSummary::default();
    f(&mut fresh);
    let _: Option<ArcAnySendSync> =
        attrs.insert(BANDWIDTH_SUMMARY_MAP_KEY.to_owned(), Arc::new(fresh));
}

/// Copies `src` into `dst`, reusing `dst`'s existing heap buffer in place.
///
/// # Arguments
///
/// - `&mut String` - Destination string buffer.
/// - `&str` - Source string slice.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn reuse_string_in_place(dst: &mut String, src: &str) {
    if dst.as_str() != src {
        dst.clear();
        dst.push_str(src);
    }
}

/// Stores `summary` into `ctx`, reusing the keep-alive attribute slot in place when uniquely owned.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `BandwidthLimitSummary` - Summary value to record.
#[inline]
pub(crate) fn set_summary_attr_reusing_slot(ctx: &mut Context, mut summary: BandwidthLimitSummary) {
    mutate_summary_slot(ctx, &mut |slot: &mut BandwidthLimitSummary| {
        swap(slot, &mut summary);
    });
}

/// Writes a pending asynchronous action into a keep-alive reusable slot under `map_key`.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `&str` - Internal slot map key.
/// - `PendingAsyncAction` - Deferred action to stage.
#[inline]
pub(crate) fn set_pending_action_slot(
    ctx: &mut Context,
    map_key: &str,
    action: PendingAsyncAction,
) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if let Some(slot) = find_attr_slot_mut(attrs, map_key) {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<PendingActionSlot>()
        {
            existing.action = Some(action);
            return;
        }
        *slot = Arc::new(PendingActionSlot {
            action: Some(action),
        });
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(
        map_key.to_owned(),
        Arc::new(PendingActionSlot {
            action: Some(action),
        }),
    );
}

/// Consumes any staged pending asynchronous action under `map_key`, retaining the slot for keep-alive reuse.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `&str` - Internal slot map key.
///
/// # Returns
///
/// - `Option<PendingAsyncAction>` - Staged action, if present.
#[inline]
pub(crate) fn take_pending_action_slot(
    ctx: &mut Context,
    map_key: &str,
) -> Option<PendingAsyncAction> {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let slot: &mut ArcAnySendSync = find_attr_slot_mut(attrs, map_key)?;
    if let Some(any_mut) = Arc::get_mut(slot)
        && let Some(existing) = any_mut.downcast_mut::<PendingActionSlot>()
    {
        return existing.action.take();
    }
    slot.downcast_ref::<PendingActionSlot>()
        .and_then(|existing: &PendingActionSlot| existing.action)
}

/// Records a pending asynchronous request action on `ctx`.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `PendingAsyncAction` - Deferred rejection or throttle delay action.
#[inline]
pub(crate) fn set_pending_request_action(ctx: &mut Context, action: PendingAsyncAction) {
    set_pending_action_slot(ctx, PENDING_REQ_MAP_KEY, action);
}

/// Removes and returns any pending asynchronous request action stored on `ctx`.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
///
/// # Returns
///
/// - `Option<PendingAsyncAction>` - Pending action if present.
#[inline]
pub(crate) fn take_pending_request_action(ctx: &mut Context) -> Option<PendingAsyncAction> {
    take_pending_action_slot(ctx, PENDING_REQ_MAP_KEY)
}

/// Records a pending asynchronous response action on `ctx`.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `PendingAsyncAction` - Deferred throttle delay action.
#[inline]
pub(crate) fn set_pending_response_action(ctx: &mut Context, action: PendingAsyncAction) {
    set_pending_action_slot(ctx, PENDING_RESP_MAP_KEY, action);
}

/// Removes and returns any pending asynchronous response action stored on `ctx`.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
///
/// # Returns
///
/// - `Option<PendingAsyncAction>` - Pending action if present.
#[inline]
pub(crate) fn take_pending_response_action(ctx: &mut Context) -> Option<PendingAsyncAction> {
    take_pending_action_slot(ctx, PENDING_RESP_MAP_KEY)
}
