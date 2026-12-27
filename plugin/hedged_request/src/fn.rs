use super::*;

/// Returns the calling thread's dedicated telemetry stripe index (`0..TELEMETRY_STRIPES`).
///
/// # Returns
///
/// - `usize` - Cache-line-isolated telemetry stripe index.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn current_telemetry_stripe() -> usize {
    TELEMETRY_STRIPE_IDX.with(|idx: &usize| *idx)
}

/// Maps an HTTP [`Method`] to its compact `METHOD_BIT_*` flag (`0` for unsupported methods).
///
/// # Arguments
///
/// - `&Method` - Incoming HTTP method.
///
/// # Returns
///
/// - `u16` - Bitmask flag for the method, or `0`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn method_to_bit(method: &Method) -> u16 {
    match method {
        Method::Get => METHOD_BIT_GET,
        Method::Head => METHOD_BIT_HEAD,
        Method::Options => METHOD_BIT_OPTIONS,
        Method::Post => METHOD_BIT_POST,
        Method::Put => METHOD_BIT_PUT,
        Method::Delete => METHOD_BIT_DELETE,
        Method::Patch => METHOD_BIT_PATCH,
        _ => 0,
    }
}

/// Maps a latency sample in milliseconds to its `O(1)` logarithmic histogram bucket index (`0..32`).
///
/// Bucket `0` covers `0..=1` ms, and bucket `b` (`1..=31`) covers `(1 << (b - 1)) + 1 ..= (1 << b)` ms.
///
/// # Arguments
///
/// - `u64` - Observed latency sample in milliseconds.
///
/// # Returns
///
/// - `usize` - Histogram bucket index in `0..HISTOGRAM_BUCKETS`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn latency_ms_to_bucket(latency_ms: u64) -> usize {
    if latency_ms <= 1 {
        return 0;
    }
    let idx: usize = (64 - (latency_ms - 1).leading_zeros()) as usize;
    idx.min(HISTOGRAM_BUCKETS - 1)
}

/// Maps a logarithmic histogram bucket index (`0..32`) back to its representative upper-bound millisecond value.
///
/// # Arguments
///
/// - `usize` - Histogram bucket index in `0..HISTOGRAM_BUCKETS`.
///
/// # Returns
///
/// - `u64` - Upper-bound latency in milliseconds represented by `bucket`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn bucket_to_latency_ms(bucket: usize) -> u64 {
    1u64 << (bucket.min(HISTOGRAM_BUCKETS - 1) as u32)
}

/// Checks whether `bytes` contains any ASCII control character (`< 0x20` or `0x7F`) using 16-byte NEON/SSE2 SIMD.
///
/// # Arguments
///
/// - `&[u8]` - Candidate ASCII string bytes.
///
/// # Returns
///
/// - `bool` - `true` when any control byte is present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn has_control_bytes_simd(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64` and every 16-byte load stays within `0..len`.
        unsafe {
            let vspace: uint8x16_t = vdupq_n_u8(BYTE_SPACE);
            let vdel: uint8x16_t = vdupq_n_u8(BYTE_DEL);
            let mut idx: usize = 0;
            loop {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let bad: uint8x16_t = vorrq_u8(vcltq_u8(chunk, vspace), vceqq_u8(chunk, vdel));
                if vmaxvq_u8(bad) != 0 {
                    return true;
                }
                if idx + 16 >= len {
                    return false;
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
        // SAFETY: SSE2 is mandatory on `x86_64` and every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let vzero: __m128i = _mm_set1_epi8(0);
            let vspace: __m128i = _mm_set1_epi8(BYTE_SPACE as i8);
            let vdel: __m128i = _mm_set1_epi8(BYTE_DEL as i8);
            let mut idx: usize = 0;
            loop {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let is_low: __m128i =
                    _mm_andnot_si128(_mm_cmplt_epi8(chunk, vzero), _mm_cmplt_epi8(chunk, vspace));
                let bad: __m128i = _mm_or_si128(is_low, _mm_cmpeq_epi8(chunk, vdel));
                if _mm_movemask_epi8(bad) != 0 {
                    return true;
                }
                if idx + 16 >= len {
                    return false;
                }
                idx += 16;
                if idx + 16 > len {
                    idx = len - 16;
                }
            }
        }
    }
    let mut idx: usize = 0;
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        while idx + 8 <= len {
            let word: u64 = u64::from_le_bytes([
                bytes[idx],
                bytes[idx + 1],
                bytes[idx + 2],
                bytes[idx + 3],
                bytes[idx + 4],
                bytes[idx + 5],
                bytes[idx + 6],
                bytes[idx + 7],
            ]);
            let lt_sp: u64 = word.wrapping_sub(SWAR_SPACES) & !word & SWAR_HI_BITS;
            let x_del: u64 = word ^ SWAR_DEL;
            let eq_del: u64 = x_del.wrapping_sub(SWAR_LO_ONES) & !x_del & SWAR_HI_BITS;
            if (lt_sp | eq_del) != 0 {
                return true;
            }
            idx += 8;
        }
    }
    while idx < len {
        let b: u8 = bytes[idx];
        if b < BYTE_SPACE || b == BYTE_DEL {
            return true;
        }
        idx += 1;
    }
    false
}

/// Validates and lowercases an HTTP header name against RFC 9110 `tchar` rules.
///
/// # Arguments
///
/// - `&str` - Raw configured header name.
///
/// # Returns
///
/// - `Result<Box<str>, HedgedRequestError>` - Lowercased header name or [`HedgedRequestError::InvalidHeaderName`].
pub(crate) fn validate_header_name(raw: &str) -> Result<Box<str>, HedgedRequestError> {
    let trimmed: &str = raw.trim();
    let bytes: &[u8] = trimmed.as_bytes();
    if bytes.is_empty() {
        return Err(HedgedRequestError::InvalidHeaderName(raw.to_owned()));
    }
    for &b in bytes {
        if HTTP_TOKEN_LUT[usize::from(b)] == 0 {
            return Err(HedgedRequestError::InvalidHeaderName(raw.to_owned()));
        }
    }
    Ok(trimmed.to_ascii_lowercase().into_boxed_str())
}

/// Validates and normalizes a `/`-anchored path or prefix pattern, stripping trailing slashes except `"/"`.
///
/// # Arguments
///
/// - `&str` - Raw configured path or prefix pattern.
///
/// # Returns
///
/// - `Result<Box<str>, HedgedRequestError>` - Normalized path pattern or [`HedgedRequestError::InvalidPath`].
pub(crate) fn normalize_config_path(raw: &str) -> Result<Box<str>, HedgedRequestError> {
    let trimmed: &str = raw.trim();
    let bytes: &[u8] = trimmed.as_bytes();
    if bytes.is_empty()
        || bytes[0] != BYTE_SLASH
        || has_control_bytes_simd(bytes)
        || bytes.contains(&BYTE_SPACE)
    {
        return Err(HedgedRequestError::InvalidPath(raw.to_owned()));
    }
    let clean: &str = trimmed.trim_end_matches('/');
    if clean.is_empty() {
        Ok(Box::from(ROOT_PATH))
    } else {
        Ok(Box::from(clean))
    }
}

/// Normalizes an incoming request path into a borrowed lookup slice without allocating.
///
/// # Arguments
///
/// - `&'a str` - Raw incoming request path.
///
/// # Returns
///
/// - `&'a str` - Borrowed path stripped of trailing `/` (preserving `"/"`).
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn normalize_runtime_path<'a>(path: &'a str) -> &'a str {
    let bytes: &'a [u8] = path.as_bytes();
    if bytes.len() <= 1 || bytes[bytes.len() - 1] != BYTE_SLASH {
        return path;
    }
    let clean: &'a str = path.trim_end_matches('/');
    if clean.is_empty() { ROOT_PATH } else { clean }
}

/// Builds a 256-bit first-segment-byte prefilter mask, root flag, and minimum length over normalized prefixes.
///
/// # Arguments
///
/// - `I` - Iterator yielding normalized prefix slices.
///
/// # Returns
///
/// - `PrefixPrefilter` - `(first_byte_mask, has_root, min_non_root_len)`.
pub(crate) fn build_prefix_prefilter<'a, I>(prefixes: I) -> PrefixPrefilter
where
    I: IntoIterator<Item = &'a str>,
{
    let mut mask: [u64; 4] = [0u64; 4];
    let mut has_root: bool = false;
    let mut min_len: usize = usize::MAX;
    for prefix in prefixes {
        let bytes: &[u8] = prefix.as_bytes();
        if bytes.len() <= 1 {
            has_root = true;
            continue;
        }
        let b: usize = usize::from(bytes[1]);
        mask[b >> 6] |= 1u64 << (b & 63);
        if bytes.len() < min_len {
            min_len = bytes.len();
        }
    }
    (mask, has_root, min_len)
}

/// Checks in `O(1)` whether normalized `path` passes a 256-bit first-segment-byte prefilter.
///
/// # Arguments
///
/// - `&str` - Normalized incoming request path.
/// - `&[u64; 4]` - 256-bit mask over byte 1 of non-root prefixes.
/// - `bool` - Whether a root `"/"` prefix is present.
/// - `usize` - Minimum length across non-root prefixes.
///
/// # Returns
///
/// - `bool` - `true` when scanning the guarded prefix list is needed.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn prefix_prefilter_may_match(
    path: &str,
    mask: &[u64; 4],
    has_root: bool,
    min_len: usize,
) -> bool {
    if has_root {
        return true;
    }
    let bytes: &[u8] = path.as_bytes();
    if bytes.len() < min_len {
        return false;
    }
    let b: usize = usize::from(bytes[1]);
    (mask[b >> 6] & (1u64 << (b & 63))) != 0
}

/// Reports whether normalized `path` matches normalized `prefix` on a clean `/` segment boundary.
///
/// # Arguments
///
/// - `&str` - Normalized incoming request path.
/// - `&str` - Normalized route prefix.
/// - `bool` - `true` when `prefix == "/"`.
///
/// # Returns
///
/// - `bool` - `true` when `is_root` or `path` equals `prefix` or starts with `prefix/`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn matches_segment_prefix(path: &str, prefix: &str, is_root: bool) -> bool {
    if is_root {
        return true;
    }
    let p_bytes: &[u8] = path.as_bytes();
    let pre_bytes: &[u8] = prefix.as_bytes();
    let pre_len: usize = pre_bytes.len();
    if p_bytes.len() < pre_len {
        return false;
    }
    if p_bytes.len() > pre_len && p_bytes[pre_len] != BYTE_SLASH {
        return false;
    }
    p_bytes[pre_len - 1] == pre_bytes[pre_len - 1] && &p_bytes[..pre_len] == pre_bytes
}

/// Compiles normalized exact excluded paths into a compact linear slice or `XxHash3_64` set with bitmask prefilters.
///
/// # Arguments
///
/// - `Vec<Box<str>>` - Normalized exact excluded paths.
///
/// # Returns
///
/// - `CompiledExactExclusions` - Compiled exact-exclusion lookup table and prefilter masks.
pub(crate) fn compile_exact_exclusions(paths: Vec<Box<str>>) -> CompiledExactExclusions {
    let mut first_mask: [u64; 4] = [0u64; 4];
    let mut len_mask: u64 = 0;
    let mut min_len: usize = usize::MAX;
    let mut max_len: usize = 0;
    for path in &paths {
        let bytes: &[u8] = path.as_bytes();
        let len: usize = bytes.len();
        if len < min_len {
            min_len = len;
        }
        if len > max_len {
            max_len = len;
        }
        len_mask |= 1u64 << (len.min(63) as u32);
        if len >= 2 {
            let b: usize = usize::from(bytes[1]);
            first_mask[b >> 6] |= 1u64 << (b & 63);
        }
    }
    if paths.len() <= EXCLUDED_SMALL_MAX {
        (
            paths.into_boxed_slice(),
            None,
            first_mask,
            len_mask,
            min_len,
            max_len,
        )
    } else {
        let mut set: HashSetXxHash3_64<String> = HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
        for path in paths {
            let _: bool = set.insert(path.into_string());
        }
        (
            Box::new([]),
            Some(set),
            first_mask,
            len_mask,
            min_len,
            max_len,
        )
    }
}

/// Validates a [`TierParams`] parameter bundle before compiling a [`HedgeRouteTier`].
///
/// # Arguments
///
/// - `&TierParams` - Candidate tier parameters.
///
/// # Returns
///
/// - `Result<(), HedgedRequestError>` - `Ok(())` when valid, or a specific validation error.
pub(crate) fn validate_tier_params(params: &TierParams) -> Result<(), HedgedRequestError> {
    if params.min_hedge_delay_ms == 0
        || params.min_hedge_delay_ms > params.initial_hedge_delay_ms
        || params.initial_hedge_delay_ms > params.max_hedge_delay_ms
    {
        return Err(HedgedRequestError::InvalidDelayBounds);
    }
    if params.target_quantile_bps < MIN_QUANTILE_BPS
        || params.target_quantile_bps > MAX_QUANTILE_BPS
    {
        return Err(HedgedRequestError::InvalidQuantile);
    }
    if params.rolling_window_samples == 0 || params.rolling_window_samples < params.min_samples {
        return Err(HedgedRequestError::InvalidRollingWindow);
    }
    if params.max_hedge_ratio_bps == 0 || params.max_hedge_ratio_bps > MAX_HEDGE_RATIO_BPS {
        return Err(HedgedRequestError::InvalidHedgeRatio);
    }
    if params.budget_burst_tokens == 0 || params.max_inflight_hedges == 0 {
        return Err(HedgedRequestError::InvalidBudgetCap);
    }
    if params.deadline_budget_ms == 0 {
        return Err(HedgedRequestError::InvalidDeadlineBudget);
    }
    if params.max_attempts < 2 || params.max_attempts > MAX_CONFIGURABLE_ATTEMPTS {
        return Err(HedgedRequestError::InvalidMaxAttempts);
    }
    Ok(())
}

/// Extracts `cache-control`, `x-no-hedge`, `x-hedge-attempt`, and optional idempotency key header in one pass.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Incoming request header map.
/// - `bool` - Whether to also look up `idempotency_key_header`.
/// - `&str` - Lowercased idempotency key header name.
///
/// # Returns
///
/// - `RequestHedgeSignals<'a>` - Borrowed `(cache_control, no_hedge, hedge_attempt, idempotency_key)`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn extract_request_hedge_signals<'a>(
    headers: &'a RequestHeaders,
    check_idempotency: bool,
    idempotency_header_lower: &str,
) -> RequestHedgeSignals<'a> {
    if headers.is_empty() {
        return (None, None, None, None);
    }
    let cc_len: usize = CACHE_CONTROL.len();
    let nh_len: usize = HEADER_X_NO_HEDGE.len();
    let ha_len: usize = HEADER_X_HEDGE_ATTEMPT.len();
    let ik_len: usize = idempotency_header_lower.len();
    if headers.capacity() <= SMALL_MAP_LIMIT {
        let mut cache_control: Option<&'a str> = None;
        let mut no_hedge: Option<&'a str> = None;
        let mut hedge_attempt: Option<&'a str> = None;
        let mut idempotency_key: Option<&'a str> = None;
        for (key, vals) in headers.iter() {
            let ks: &str = key.as_str();
            let klen: usize = ks.len();
            if klen == cc_len && ks.eq_ignore_ascii_case(CACHE_CONTROL) {
                cache_control = vals.back().map(String::as_str);
            } else if klen == nh_len && ks.eq_ignore_ascii_case(HEADER_X_NO_HEDGE) {
                no_hedge = vals.back().map(String::as_str);
            } else if klen == ha_len && ks.eq_ignore_ascii_case(HEADER_X_HEDGE_ATTEMPT) {
                hedge_attempt = vals.back().map(String::as_str);
            } else if check_idempotency
                && klen == ik_len
                && ks.eq_ignore_ascii_case(idempotency_header_lower)
            {
                idempotency_key = vals.back().map(String::as_str);
            }
        }
        return (cache_control, no_hedge, hedge_attempt, idempotency_key);
    }
    let cache_control: Option<&'a str> = headers
        .get(CACHE_CONTROL)
        .and_then(|vals: &VecDeque<String>| vals.back())
        .map(String::as_str);
    let no_hedge: Option<&'a str> = headers
        .get(HEADER_X_NO_HEDGE)
        .and_then(|vals: &VecDeque<String>| vals.back())
        .map(String::as_str);
    let hedge_attempt: Option<&'a str> = headers
        .get(HEADER_X_HEDGE_ATTEMPT)
        .and_then(|vals: &VecDeque<String>| vals.back())
        .map(String::as_str);
    let idempotency_key: Option<&'a str> = if check_idempotency {
        headers
            .get(idempotency_header_lower)
            .and_then(|vals: &VecDeque<String>| vals.back())
            .map(String::as_str)
    } else {
        None
    };
    (cache_control, no_hedge, hedge_attempt, idempotency_key)
}

/// Checks whether a `Cache-Control` header value contains the `no-store` directive without allocating.
///
/// # Arguments
///
/// - `&str` - Raw `Cache-Control` header value.
///
/// # Returns
///
/// - `bool` - `true` when `no-store` is present as a comma-delimited directive token.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn cache_control_has_no_store(raw: &str) -> bool {
    let bytes: &[u8] = raw.as_bytes();
    let len: usize = bytes.len();
    if len < DIRECTIVE_NO_STORE.len() {
        return false;
    }
    let mut start: usize = 0;
    while start < len {
        let mut end: usize = start;
        while end < len && bytes[end] != BYTE_COMMA {
            end += 1;
        }
        let token: &[u8] = bytes[start..end].trim_ascii();
        if token.len() == DIRECTIVE_NO_STORE.len() && token.eq_ignore_ascii_case(DIRECTIVE_NO_STORE)
        {
            return true;
        }
        start = end + 1;
    }
    false
}

/// Reports whether an `X-No-Hedge` header value explicitly requests opting out (`"1"` or `"true"`).
///
/// # Arguments
///
/// - `&str` - Raw `X-No-Hedge` header value.
///
/// # Returns
///
/// - `bool` - `true` when the trimmed value equals `"1"` or ASCII-case-insensitive `"true"`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn is_no_hedge_opt_out(raw: &str) -> bool {
    let trimmed: &str = raw.trim();
    trimmed == OPT_OUT_ONE || trimmed.eq_ignore_ascii_case(OPT_OUT_TRUE)
}

/// Parses an inbound `X-Hedge-Attempt` ASCII decimal attempt counter (saturating at `u8::MAX`).
///
/// # Arguments
///
/// - `&str` - Raw `X-Hedge-Attempt` header value.
///
/// # Returns
///
/// - `Option<u8>` - Parsed positive attempt number (`>= 1`), or `None` when empty/non-numeric/zero.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn parse_hedge_attempt_header(raw: &str) -> Option<u8> {
    let bytes: &[u8] = raw.trim().as_bytes();
    if bytes.is_empty() || bytes.len() > 3 {
        return None;
    }
    let mut acc: u16 = 0;
    for &b in bytes {
        if !(BYTE_ZERO..=BYTE_NINE).contains(&b) {
            return None;
        }
        acc = acc * 10 + u16::from(b - BYTE_ZERO);
    }
    if acc == 0 {
        return None;
    }
    Some(acc.min(u16::from(u8::MAX)) as u8)
}

/// Formats `value` as ASCII decimal into an uninitialized stack buffer using a 2-digit lookup table.
///
/// # Arguments
///
/// - `u64` - Unsigned integer to format.
/// - `&mut MaybeUninit<[u8; U64_STACK_CAP]>` - Stack destination buffer.
///
/// # Returns
///
/// - `&str` - Borrowed ASCII decimal string slice inside `buf`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn format_u64_stack(mut value: u64, buf: &mut MaybeUninit<[u8; U64_STACK_CAP]>) -> &str {
    let base: *mut u8 = buf.as_mut_ptr().cast::<u8>();
    let mut pos: usize = U64_STACK_CAP;
    // SAFETY: `U64_STACK_CAP == 20` covers `u64::MAX` (`20` digits); every write stays inside `0..20`
    // and writes exclusively ASCII digits `0..=9`.
    unsafe {
        while value >= 100 {
            let (q, rem): (u64, usize) = if value <= FAST_DIV100_MAX {
                let q_fast: u64 = (value * RECIP_DIV100_MUL) >> RECIP_DIV100_SHIFT;
                (q_fast, (value - q_fast * 100) as usize)
            } else {
                (value / 100, (value % 100) as usize)
            };
            let pair: usize = rem * 2;
            value = q;
            pos -= 2;
            copy_nonoverlapping(DEC_DIGITS_LUT.as_ptr().add(pair), base.add(pos), 2);
        }
        if value < 10 {
            pos -= 1;
            base.add(pos).write(BYTE_ZERO + (value as u8));
        } else {
            let pair: usize = (value as usize) * 2;
            pos -= 2;
            copy_nonoverlapping(DEC_DIGITS_LUT.as_ptr().add(pair), base.add(pos), 2);
        }
        from_utf8_unchecked(from_raw_parts(
            base.add(pos).cast_const(),
            U64_STACK_CAP - pos,
        ))
    }
}

/// Upserts a lowercase response header in place on compact maps without SipHash or reallocation.
///
/// # Arguments
///
/// - `&mut ResponseHeaders` - Outgoing HTTP response header map.
/// - `&str` - Lowercase response header name.
/// - `&str` - Header value to write.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn upsert_response_header_fast(
    headers: &mut ResponseHeaders,
    lower_name: &str,
    value: &str,
) {
    if headers.is_empty() {
        let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
        deque.push_back(value.to_owned());
        let _: Option<VecDeque<String>> = headers.insert(lower_name.to_owned(), deque);
        return;
    }
    let existing: Option<&mut VecDeque<String>> = if headers.capacity() <= SMALL_MAP_LIMIT {
        let target_len: usize = lower_name.len();
        headers
            .iter_mut()
            .find(|(k, _): &(&String, &mut VecDeque<String>)| {
                k.len() == target_len && k.as_str() == lower_name
            })
            .map(|(_, v): (&String, &mut VecDeque<String>)| v)
    } else {
        headers.get_mut(lower_name)
    };
    if let Some(vals) = existing {
        if let Some(first) = vals.front_mut() {
            if first.as_str() != value {
                first.clear();
                first.push_str(value);
            }
            vals.truncate(1);
        } else {
            vals.push_back(value.to_owned());
        }
        return;
    }
    let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
    deque.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = headers.insert(lower_name.to_owned(), deque);
}

/// Finds an immutable [`HedgedRequestSummary`] slot reference in `attrs` without SipHash on compact maps.
///
/// # Arguments
///
/// - `&'a HashMap<String, ArcAnySendSync>` - Request context attributes map.
///
/// # Returns
///
/// - `Option<&'a HedgedRequestSummary>` - Borrowed summary reference, if stored.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_summary_ref<'a>(
    attrs: &'a HashMap<String, ArcAnySendSync>,
) -> Option<&'a HedgedRequestSummary> {
    if attrs.is_empty() {
        return None;
    }
    let slot: &'a ArcAnySendSync = if attrs.capacity() <= SMALL_MAP_LIMIT {
        attrs
            .iter()
            .find(|(k, _): &(&String, &ArcAnySendSync)| k.as_str() == HEDGED_REQUEST_ATTR_MAP_KEY)
            .map(|(_, v): (&String, &ArcAnySendSync)| v)?
    } else {
        attrs.get(HEDGED_REQUEST_ATTR_MAP_KEY)?
    };
    slot.downcast_ref::<HedgedRequestSummary>()
}

/// Stores [`HedgedRequestSummary`] into `ctx`, reusing any unique keep-alive `Arc` slot in place.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `HedgedRequestSummary` - Evaluated hedging summary to store.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn stash_summary_reusing_slot(ctx: &mut Context, summary: HedgedRequestSummary) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let existing_slot: Option<&mut ArcAnySendSync> = if attrs.is_empty() {
        None
    } else if attrs.capacity() <= SMALL_MAP_LIMIT {
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| {
                k.as_str() == HEDGED_REQUEST_ATTR_MAP_KEY
            })
            .map(|(_, v): (&String, &mut ArcAnySendSync)| v)
    } else {
        attrs.get_mut(HEDGED_REQUEST_ATTR_MAP_KEY)
    };
    if let Some(slot) = existing_slot {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<HedgedRequestSummary>()
        {
            *existing = summary;
            return;
        }
        *slot = Arc::new(summary);
        return;
    }
    let _: Option<ArcAnySendSync> =
        attrs.insert(HEDGED_REQUEST_ATTR_MAP_KEY.to_owned(), Arc::new(summary));
}
