use super::*;

/// Returns the calling thread's stable telemetry stripe index in `0..TELEMETRY_STRIPE_COUNT`.
///
/// # Returns
///
/// - `usize` - Thread-local stripe index.
#[inline]
pub(crate) fn current_telemetry_stripe() -> usize {
    TELEMETRY_STRIPE_INDEX.with(|idx: &usize| *idx)
}

/// Maps an HTTP [`Method`] to its bitmask bit (`0` for unsupported methods).
///
/// # Arguments
///
/// - `&Method` - Incoming HTTP request method.
///
/// # Returns
///
/// - `u8` - Bitmask bit matching `METHOD_MASK_*`, or `0` if unsupported.
#[inline]
pub(crate) fn method_bit(method: &Method) -> u8 {
    match method {
        Method::Get => METHOD_MASK_GET,
        Method::Head => METHOD_MASK_HEAD,
        Method::Options => METHOD_MASK_OPTIONS,
        Method::Post => METHOD_MASK_POST,
        _ => 0,
    }
}

/// Formats a `usize` value as decimal ASCII into a caller-owned uninitialized stack buffer.
///
/// # Arguments
///
/// - `usize` - Value to format.
/// - `&'a mut [MaybeUninit<u8>; DECIMAL_STACK_CAP]` - Uninitialized stack buffer.
///
/// # Returns
///
/// - `&'a str` - Borrowed decimal ASCII slice inside `buf`.
#[inline]
pub(crate) fn format_usize_stack<'a>(
    mut value: usize,
    buf: &'a mut [MaybeUninit<u8>; DECIMAL_STACK_CAP],
) -> &'a str {
    let mut pos: usize = DECIMAL_STACK_CAP;
    if value == 0 {
        pos -= 1;
        buf[pos].write(b'0');
    } else {
        while value > 0 {
            pos -= 1;
            let digit: u8 = (value % 10) as u8;
            buf[pos].write(b'0' + digit);
            value /= 10;
        }
    }
    let ptr: *const u8 = buf.as_ptr().cast::<u8>();
    // SAFETY: Every byte in `pos..DECIMAL_STACK_CAP` was initialized with ASCII digits (`b'0'..=b'9'`).
    let bytes: &'a [u8] = unsafe { from_raw_parts(ptr.add(pos), DECIMAL_STACK_CAP - pos) };
    // SAFETY: ASCII digit bytes are guaranteed valid UTF-8.
    unsafe { from_utf8_unchecked(bytes) }
}

/// Validates and normalizes an excluded path or prefix rule.
///
/// # Arguments
///
/// - `&str` - Candidate path rule string.
///
/// # Returns
///
/// - `Result<String, RequestCoalesceError>` - Normalized rule without trailing slash (except `"/"`), or error.
pub(crate) fn normalize_path_rule(raw: &str) -> Result<String, RequestCoalesceError> {
    let bytes: &[u8] = raw.as_bytes();
    if bytes.is_empty() || bytes[0] != b'/' {
        return Err(RequestCoalesceError::InvalidPathRule(raw.to_owned()));
    }
    for &byte in bytes {
        let is_ctl: bool = byte <= 0x20 || byte == 0x7f;
        let is_delim: bool = byte == b'?' || byte == b'#';
        if is_ctl || is_delim {
            return Err(RequestCoalesceError::InvalidPathRule(raw.to_owned()));
        }
    }
    if raw.len() > 1 && bytes[raw.len() - 1] == b'/' {
        let trimmed: &str = raw.trim_end_matches('/');
        if trimmed.is_empty() {
            return Ok(ROOT_PATH.to_owned());
        }
        return Ok(trimmed.to_owned());
    }
    Ok(raw.to_owned())
}

/// Validates an HTTP header field name and normalizes it to lowercase ASCII.
///
/// # Arguments
///
/// - `&str` - Candidate header field name.
///
/// # Returns
///
/// - `Result<String, RequestCoalesceError>` - Lowercase validated header name, or error.
pub(crate) fn normalize_header_name(raw: &str) -> Result<String, RequestCoalesceError> {
    let bytes: &[u8] = raw.as_bytes();
    if bytes.is_empty() {
        return Err(RequestCoalesceError::InvalidHeaderName(raw.to_owned()));
    }
    let mut out: String = String::with_capacity(bytes.len());
    for &byte in bytes {
        if !HEADER_NAME_VALID_TABLE[byte as usize] {
            return Err(RequestCoalesceError::InvalidHeaderName(raw.to_owned()));
        }
        out.push(byte.to_ascii_lowercase() as char);
    }
    Ok(out)
}

/// Validates an HTTP header value (non-empty and free of control bytes / CRLF injection).
///
/// # Arguments
///
/// - `&str` - Candidate header value string.
///
/// # Returns
///
/// - `Result<(), RequestCoalesceError>` - `Ok(())` when valid, or `InvalidHeaderValue`.
pub(crate) fn validate_header_value(raw: &str) -> Result<(), RequestCoalesceError> {
    for &byte in raw.as_bytes() {
        let is_bad_ctl: bool = byte < 0x20 && byte != b'\t';
        if is_bad_ctl || byte == 0x7f {
            return Err(RequestCoalesceError::InvalidHeaderValue(raw.to_owned()));
        }
    }
    if raw.trim().is_empty() {
        return Err(RequestCoalesceError::InvalidHeaderValue(raw.to_owned()));
    }
    Ok(())
}

/// Checks whether a byte is a valid `Cache-Control` directive delimiter (whitespace or `,`).
///
/// # Arguments
///
/// - `u8` - Candidate byte.
///
/// # Returns
///
/// - `bool` - `true` when the byte terminates or separates a directive token.
#[inline]
fn is_cc_left_delim(byte: u8) -> bool {
    let is_ws: bool = byte == b' ' || byte == b'\t';
    is_ws || byte == b','
}

/// Checks whether a byte is a valid right-side delimiter for `no-cache` or `no-store`.
///
/// # Arguments
///
/// - `u8` - Candidate byte.
///
/// # Returns
///
/// - `bool` - `true` when the byte validly terminates `no-cache` or `no-store`.
#[inline]
fn is_cc_right_delim(byte: u8) -> bool {
    is_cc_left_delim(byte) || byte == b'='
}

/// Case-insensitively compares an 8-byte slice against a lowercase ASCII target (`no-cache` / `no-store`).
///
/// # Arguments
///
/// - `&[u8]` - 8-byte slice from the `Cache-Control` header value.
/// - `&[u8]` - 8-byte lowercase reference directive.
///
/// # Returns
///
/// - `bool` - `true` when every byte matches ASCII case-insensitively.
#[inline]
fn eq_ascii_8(slice: &[u8], target: &[u8]) -> bool {
    let mut idx: usize = 0;
    while idx < 8 {
        if slice[idx].to_ascii_lowercase() != target[idx] {
            return false;
        }
        idx += 1;
    }
    true
}

/// Finds the first offset at or after `start` containing ASCII `'n'` or `'N'` using 16-byte SIMD (NEON/SSE2) or 64-bit SWAR.
///
/// # Arguments
///
/// - `&[u8]` - Header value bytes.
/// - `usize` - Starting byte offset.
///
/// # Returns
///
/// - `Option<usize>` - Byte offset of the next `'n'`/`'N'`, or `None`.
#[inline]
pub(crate) fn find_next_ascii_n(bytes: &[u8], mut idx: usize) -> Option<usize> {
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    {
        if idx + 16 <= len {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
            unsafe {
                let v_fold: uint8x16_t = vdupq_n_u8(0x20);
                let v_n: uint8x16_t = vdupq_n_u8(b'n');
                while idx + 16 <= len {
                    let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                    let lowered: uint8x16_t = vorrq_u8(chunk, v_fold);
                    let eq: uint8x16_t = vceqq_u8(lowered, v_n);
                    if vmaxvq_u8(eq) != 0 {
                        break;
                    }
                    idx += 16;
                }
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        if idx + 16 <= len {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
            unsafe {
                let v_fold: __m128i = _mm_set1_epi8(0x20);
                let v_n: __m128i = _mm_set1_epi8(b'n' as i8);
                while idx + 16 <= len {
                    let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                    let lowered: __m128i = _mm_or_si128(chunk, v_fold);
                    let mask: i32 = _mm_movemask_epi8(_mm_cmpeq_epi8(lowered, v_n));
                    if mask != 0 {
                        return Some(idx + (mask.trailing_zeros() as usize));
                    }
                    idx += 16;
                }
            }
        }
    }
    find_next_ascii_n_swar(bytes, idx)
}

/// 64-bit SWAR + scalar tail scanner locating the first ASCII `'n'` or `'N'` at or after `idx`.
///
/// # Arguments
///
/// - `&[u8]` - Header value bytes.
/// - `usize` - Starting byte offset.
///
/// # Returns
///
/// - `Option<usize>` - Byte offset of the next `'n'`/`'N'`, or `None`.
#[inline]
pub(crate) fn find_next_ascii_n_swar(bytes: &[u8], mut idx: usize) -> Option<usize> {
    let len: usize = bytes.len();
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
        let folded: u64 = (word | SWAR_CASE_FOLD) ^ SWAR_LOWER_N;
        let zero_mask: u64 = folded.wrapping_sub(SWAR_LO_ONES) & !folded & SWAR_HI_BITS;
        if zero_mask != 0 {
            return Some(idx + ((zero_mask.trailing_zeros() as usize) >> 3));
        }
        idx += 8;
    }
    while idx < len {
        if (bytes[idx] | 0x20) == b'n' {
            return Some(idx);
        }
        idx += 1;
    }
    None
}

/// Scans a `Cache-Control` header value for standalone `no-cache` or `no-store` directives.
///
/// Uses SIMD/SWAR prefiltering for `'n'`/`'N'` so typical `public, max-age=60` values skip in
/// vectorized chunks without allocation.
///
/// # Arguments
///
/// - `&[u8]` - Raw `Cache-Control` header value bytes.
///
/// # Returns
///
/// - `bool` - `true` when `no-cache` or `no-store` appears as a directive token.
#[inline]
pub(crate) fn has_no_cache_or_no_store_directive(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    if len < 8 {
        return false;
    }
    let mut pos: usize = 0;
    while let Some(n_pos) = find_next_ascii_n(bytes, pos) {
        if n_pos + 8 > len {
            return false;
        }
        let left_ok: bool = n_pos == 0 || is_cc_left_delim(bytes[n_pos - 1]);
        let right_ok: bool = n_pos + 8 == len || is_cc_right_delim(bytes[n_pos + 8]);
        if left_ok && right_ok {
            let candidate: &[u8] = &bytes[n_pos..n_pos + 8];
            let is_nc: bool = eq_ascii_8(candidate, DIRECTIVE_NO_CACHE);
            let is_ns: bool = eq_ascii_8(candidate, DIRECTIVE_NO_STORE);
            if is_nc || is_ns {
                return true;
            }
        }
        pos = n_pos + 1;
    }
    false
}

/// Checks whether a request carries any `Cache-Control` header containing `no-cache` or `no-store`.
///
/// # Arguments
///
/// - `&RequestHeaders` - Request headers map.
///
/// # Returns
///
/// - `bool` - `true` when any `Cache-Control` value carries `no-cache` or `no-store`.
#[inline]
pub(crate) fn request_has_no_cache(headers: &RequestHeaders) -> bool {
    let Some(values) = headers.get(CACHE_CONTROL) else {
        return false;
    };
    for value in values.iter() {
        if has_no_cache_or_no_store_directive(value.as_bytes()) {
            return true;
        }
    }
    false
}

/// Checks whether an HTTP response status code is eligible for sharing under `policy`.
///
/// # Arguments
///
/// - `CoalesceStatusPolicy` - Configured status sharing policy.
/// - `usize` - Leader response HTTP status code.
///
/// # Returns
///
/// - `bool` - `true` when the response status may be broadcast to followers.
#[inline]
pub(crate) fn status_is_shareable(policy: CoalesceStatusPolicy, status_code: usize) -> bool {
    match policy {
        CoalesceStatusPolicy::CacheableOnly => CACHEABLE_STATUS_CODES.contains(&status_code),
        CoalesceStatusPolicy::SuccessOnly => SUCCESS_STATUS_CODES.contains(&status_code),
        CoalesceStatusPolicy::AllNonServerError => (100..500).contains(&status_code),
        CoalesceStatusPolicy::AllStatuses => (100..=599).contains(&status_code),
    }
}

/// Builds a collision-proof composite singleflight key and computes its 64-bit `XxHash3_64` digest.
///
/// # Arguments
///
/// - `&Request` - Incoming Hyperlane request.
/// - `bool` - Whether sorted query parameters are included in the key.
/// - `&[String]` - Normalized lowercase Vary header names to partition on.
/// - `Option<&str>` - Optional lowercase tenant header name to partition on.
///
/// # Returns
///
/// - `(u64, Vec<u8>)` - `(key_hash, key_bytes)` composite key pair.
pub(crate) fn build_composite_key(
    request: &Request,
    include_query: bool,
    vary_headers: &[String],
    tenant_header: Option<&str>,
) -> (u64, Vec<u8>) {
    let path: &str = request.get_path().as_str();
    let mut key_bytes: Vec<u8> = Vec::with_capacity(path.len() + 32);
    key_bytes.push(method_bit(request.get_method()));
    key_bytes.push(KEY_FIELD_SEP);
    key_bytes.extend_from_slice(path.as_bytes());
    key_bytes.push(KEY_FIELD_SEP);
    if include_query {
        let querys: &RequestQuerys = request.get_querys();
        if !querys.is_empty() {
            let mut sorted_entries: Vec<(&String, &VecDeque<String>)> = querys.iter().collect();
            sorted_entries.sort_unstable_by(
                |a: &(&String, &VecDeque<String>), b: &(&String, &VecDeque<String>)| a.0.cmp(b.0),
            );
            for (q_key, vals) in sorted_entries {
                key_bytes.extend_from_slice(q_key.as_bytes());
                key_bytes.push(b'=');
                for val in vals.iter() {
                    key_bytes.extend_from_slice(val.as_bytes());
                    key_bytes.push(KEY_ITEM_SEP);
                }
                key_bytes.push(KEY_FIELD_SEP);
            }
        }
    }
    let headers: &RequestHeaders = request.get_headers();
    for vary_name in vary_headers {
        key_bytes.extend_from_slice(vary_name.as_bytes());
        key_bytes.push(b':');
        if let Some(vals) = headers.get(vary_name.as_str()) {
            for val in vals.iter() {
                key_bytes.extend_from_slice(val.trim().as_bytes());
                key_bytes.push(KEY_ITEM_SEP);
            }
        }
        key_bytes.push(KEY_FIELD_SEP);
    }
    if let Some(tenant_name) = tenant_header {
        key_bytes.extend_from_slice(tenant_name.as_bytes());
        key_bytes.push(b':');
        if let Some(vals) = headers.get(tenant_name) {
            for val in vals.iter() {
                key_bytes.extend_from_slice(val.trim().as_bytes());
                key_bytes.push(KEY_ITEM_SEP);
            }
        }
        key_bytes.push(KEY_FIELD_SEP);
    }
    let mut hasher: XxHash3_64 = XxHash3_64::with_seed(0);
    hasher.write(&key_bytes);
    let hash: u64 = hasher.finish();
    (hash, key_bytes)
}

/// Returns the HTTP reason phrase corresponding to a configured overflow rejection status code.
///
/// # Arguments
///
/// - `usize` - Overflow HTTP status code (`400..=599`).
///
/// # Returns
///
/// - `&'static str` - Canonical ASCII reason phrase.
#[inline]
pub(crate) fn overflow_reason_phrase(status_code: usize) -> &'static str {
    match status_code {
        STATUS_SERVICE_UNAVAILABLE => REASON_SERVICE_UNAVAILABLE,
        STATUS_TOO_MANY_REQUESTS => REASON_TOO_MANY_REQUESTS,
        _ => REASON_COALESCE_OVERFLOW,
    }
}

/// Precompiles a frozen HTTP/1.1 overflow rejection wire frame (full or `HEAD`).
///
/// # Arguments
///
/// - `usize` - HTTP status code (`400..=599`).
/// - `&str` - Validated `Content-Type` header value.
/// - `&[u8]` - Rejection response body bytes.
/// - `Option<&str>` - Optional formatted `Retry-After` seconds value.
/// - `bool` - When `true`, omits the response body (`HEAD` response).
///
/// # Returns
///
/// - `Vec<u8>` - Complete HTTP/1.1 wire bytes ready for zero-allocation transmission.
pub(crate) fn build_frozen_overflow_wire(
    status_code: usize,
    content_type: &str,
    body: &[u8],
    retry_after: Option<&str>,
    is_head: bool,
) -> Vec<u8> {
    let mut status_buf: [MaybeUninit<u8>; DECIMAL_STACK_CAP] =
        [const { MaybeUninit::uninit() }; DECIMAL_STACK_CAP];
    let status_str: &str = format_usize_stack(status_code, &mut status_buf);
    let mut len_buf: [MaybeUninit<u8>; DECIMAL_STACK_CAP] =
        [const { MaybeUninit::uninit() }; DECIMAL_STACK_CAP];
    let len_str: &str = format_usize_stack(body.len(), &mut len_buf);
    let reason: &str = overflow_reason_phrase(status_code);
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
    wire.extend_from_slice(len_str.as_bytes());
    wire.extend_from_slice(WIRE_CRLF.as_bytes());
    if let Some(retry) = retry_after {
        wire.extend_from_slice(WIRE_RETRY_AFTER_PREFIX.as_bytes());
        wire.extend_from_slice(retry.as_bytes());
        wire.extend_from_slice(WIRE_CRLF.as_bytes());
    }
    wire.extend_from_slice(WIRE_OVERFLOW_STATUS_HEADER.as_bytes());
    wire.extend_from_slice(WIRE_OVERFLOW_WAITERS_HEADER.as_bytes());
    wire.extend_from_slice(WIRE_CONNECTION_KEEP_ALIVE.as_bytes());
    wire.extend_from_slice(WIRE_CRLF.as_bytes());
    if !is_head {
        wire.extend_from_slice(body);
    }
    wire
}

/// Inserts or updates the per-request [`RequestCoalesceSummary`] in `ctx`, reusing the existing
/// keep-alive attribute slot when present to avoid repeated `String` key allocations.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `RequestCoalesceSummary` - Summary value to record.
#[inline]
pub(crate) fn stash_summary_reusing_slot(ctx: &mut Context, summary: RequestCoalesceSummary) {
    let _: &mut Context = ctx.set_attribute(REQUEST_COALESCE_ATTR, summary);
}

/// Inserts or updates the internal [`RequestCoalesceState`] in `ctx`, reusing the existing slot.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `RequestCoalesceState` - Internal per-request bridge state to store.
#[inline]
pub(crate) fn stash_state_reusing_slot(ctx: &mut Context, state: RequestCoalesceState) {
    let _: &mut Context = ctx.set_attribute(REQUEST_STATE_ATTR, Arc::new(state));
}

/// Removes and returns any staged [`RequestCoalesceState`] stored on `ctx`.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
///
/// # Returns
///
/// - `Option<Arc<RequestCoalesceState>>` - Staged request state if present.
#[inline]
pub(crate) fn take_request_state(ctx: &mut Context) -> Option<Arc<RequestCoalesceState>> {
    let state: Option<Arc<RequestCoalesceState>> =
        ctx.try_get_attribute::<Arc<RequestCoalesceState>, &str>(REQUEST_STATE_ATTR);
    if state.is_some() {
        let _: &mut Context = ctx.remove_attribute(REQUEST_STATE_ATTR);
    }
    state
}

/// Stamps `X-Coalesce-Status` and `X-Coalesce-Waiters` diagnostic headers onto `response`.
///
/// # Arguments
///
/// - `&mut Response` - Active response to annotate.
/// - `&str` - Status token (`leader|follower|bypass|timeout|overflow`).
/// - `usize` - Number of coalesced follower waiters.
#[inline]
pub(crate) fn stamp_coalesce_headers(response: &mut Response, status_label: &str, waiters: usize) {
    let mut waiters_buf: [MaybeUninit<u8>; DECIMAL_STACK_CAP] =
        [const { MaybeUninit::uninit() }; DECIMAL_STACK_CAP];
    let waiters_str: &str = format_usize_stack(waiters, &mut waiters_buf);
    let _: &mut Response = response
        .set_header(HEADER_COALESCE_STATUS, status_label)
        .set_header(HEADER_COALESCE_WAITERS, waiters_str);
}

/// Captures an immutable [`CoalescedResponse`] snapshot from a completed leader [`Response`].
///
/// # Arguments
///
/// - `&Response` - Leader response to snapshot.
///
/// # Returns
///
/// - `Arc<CoalescedResponse>` - Shareable response snapshot excluding plugin diagnostic headers.
pub(crate) fn capture_coalesced_response(response: &Response) -> Arc<CoalescedResponse> {
    let raw_headers: &ResponseHeaders = response.get_headers();
    let mut headers: SharedHeaderPairs = Vec::with_capacity(raw_headers.len());
    for (name, values) in raw_headers.iter() {
        let is_status_hdr: bool = name.eq_ignore_ascii_case(HEADER_COALESCE_STATUS);
        let is_waiters_hdr: bool = name.eq_ignore_ascii_case(HEADER_COALESCE_WAITERS);
        if is_status_hdr || is_waiters_hdr {
            continue;
        }
        headers.push((name.clone(), values.clone()));
    }
    Arc::new(CoalescedResponse {
        status_code: response.get_status_code(),
        reason_phrase: response.get_reason_phrase().clone(),
        headers,
        body: response.get_body().clone(),
    })
}

/// Applies a shared [`CoalescedResponse`] snapshot onto a follower's [`Response`].
///
/// # Arguments
///
/// - `&mut Response` - Follower response to populate.
/// - `&CoalescedResponse` - Shared leader response snapshot.
pub(crate) fn apply_coalesced_response(response: &mut Response, shared: &CoalescedResponse) {
    let _: &mut Response = response
        .clear_headers()
        .set_status_code(shared.status_code)
        .set_reason_phrase(shared.reason_phrase.clone())
        .set_body(shared.body.clone());
    let dest: &mut ResponseHeaders = response.get_mut_headers();
    for (name, values) in shared.headers.iter() {
        let _: Option<VecDeque<String>> = dest.insert(name.clone(), values.clone());
    }
}
