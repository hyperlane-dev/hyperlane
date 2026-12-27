use super::*;

/// Returns the calling thread's stable cache-line-isolated telemetry stripe index in `0..32`.
///
/// # Returns
///
/// - `usize` - Telemetry stripe index.
#[inline]
pub(crate) fn telemetry_stripe_index() -> usize {
    TELEMETRY_STRIPE_INDEX
        .try_with(|idx: &usize| *idx)
        .unwrap_or(0)
}

/// Computes a 64-bit FNV-1a hash of `bytes` for lock-free ledger shard indexing.
///
/// # Arguments
///
/// - `&[u8]` - Validated tenant identifier bytes.
///
/// # Returns
///
/// - `u64` - 64-bit FNV-1a hash value.
#[inline]
pub(crate) fn fnv1a_hash(bytes: &[u8]) -> u64 {
    let mut hash: u64 = FNV_OFFSET_BASIS;
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

/// Converts a byte count to ceiling KiB units using pure integer shift arithmetic (`0` bytes yields `0` KiB).
///
/// # Arguments
///
/// - `u64` - Exact payload byte count.
///
/// # Returns
///
/// - `u64` - Ceiling KiB unit count (`(bytes + 1023) >> 10` when `bytes > 0`).
#[inline]
pub(crate) fn ceil_kib(bytes: u64) -> u64 {
    if bytes == 0 {
        0
    } else {
        bytes.saturating_add(KIB_ROUND_ADDEND) >> KIB_SHIFT
    }
}

/// Scales integer micro-credits by a basis-points weight (`10_000 = 1.00x`) using overflow-safe `u128` arithmetic.
///
/// # Arguments
///
/// - `u64` - Base integer micro-credit value.
/// - `u64` - Fixed-point basis-points multiplier or weight (`10_000 = 100%`).
///
/// # Returns
///
/// - `u64` - Scaled integer micro-credits, saturated at `u64::MAX`.
#[inline]
pub(crate) fn scale_by_bps(units: u64, bps: u64) -> u64 {
    if bps == COST_BPS_SCALE {
        return units;
    }
    if bps == 0 || units == 0 {
        return 0;
    }
    let scaled: u128 = (u128::from(units) * u128::from(bps)) / u128::from(COST_BPS_SCALE);
    if scaled > u128::from(u64::MAX) {
        u64::MAX
    } else {
        scaled as u64
    }
}

/// Formats `value` as ASCII decimal digits inside `buf` without heap allocation.
///
/// # Arguments
///
/// - `u64` - Non-negative integer to format.
/// - `&'a mut DecimalStackBuf` - Uninitialized 20-byte stack buffer.
///
/// # Returns
///
/// - `&'a str` - Formatted ASCII decimal string slice backed by `buf`.
#[inline]
pub(crate) fn format_u64_stack<'a>(mut value: u64, buf: &'a mut DecimalStackBuf) -> &'a str {
    let mut pos: usize = DECIMAL_STACK_CAP;
    loop {
        pos -= 1;
        let digit: u8 = b'0' + (value % 10) as u8;
        buf[pos].write(digit);
        value /= 10;
        if value == 0 {
            break;
        }
    }
    let len: usize = DECIMAL_STACK_CAP - pos;
    // SAFETY: Every byte in `buf[pos..DECIMAL_STACK_CAP]` was initialized with ASCII digits above.
    unsafe {
        let slice: &'a [u8] = from_raw_parts(buf.as_ptr().add(pos).cast::<u8>(), len);
        from_utf8_unchecked(slice)
    }
}

/// Portable 64-bit SWAR + LUT validator checking whether every byte of `bytes` is in `[A-Za-z0-9._:-]`.
///
/// # Arguments
///
/// - `&[u8]` - Non-empty candidate tenant identifier bytes (`<= 64` bytes).
///
/// # Returns
///
/// - `bool` - `true` when every byte is a valid tenant identifier character.
#[inline]
pub(crate) fn validate_tenant_id_swar(bytes: &[u8]) -> bool {
    let mut idx: usize = 0;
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
        if (word & 0x8080_8080_8080_8080) != 0 {
            return false;
        }
        let mut lane: usize = 0;
        while lane < 8 {
            if !TENANT_ID_VALID_TABLE[usize::from(bytes[idx + lane])] {
                return false;
            }
            lane += 1;
        }
        idx += 8;
    }
    while idx < len {
        if !TENANT_ID_VALID_TABLE[usize::from(bytes[idx])] {
            return false;
        }
        idx += 1;
    }
    true
}

/// ARM64 16-byte NEON validator checking whether every byte of `bytes` is in `[A-Za-z0-9._:-]`.
///
/// # Arguments
///
/// - `&[u8]` - Candidate tenant identifier bytes (`1..=64` bytes).
///
/// # Returns
///
/// - `bool` - `true` when every byte is a valid tenant identifier character.
#[cfg(target_arch = "aarch64")]
#[inline]
pub(crate) fn validate_tenant_id_neon(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    let ptr: *const u8 = bytes.as_ptr();
    let mut idx: usize = 0;
    // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
    unsafe {
        let va_lo: uint8x16_t = vdupq_n_u8(b'a');
        let vz_lo: uint8x16_t = vdupq_n_u8(b'z');
        let va_hi: uint8x16_t = vdupq_n_u8(b'A');
        let vz_hi: uint8x16_t = vdupq_n_u8(b'Z');
        let v0: uint8x16_t = vdupq_n_u8(b'0');
        let v9: uint8x16_t = vdupq_n_u8(b'9');
        let vdot: uint8x16_t = vdupq_n_u8(b'.');
        let vunder: uint8x16_t = vdupq_n_u8(b'_');
        let vdash: uint8x16_t = vdupq_n_u8(b'-');
        let vcolon: uint8x16_t = vdupq_n_u8(b':');
        while idx + 16 <= len {
            let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
            let is_lower: uint8x16_t = vandq_u8(vcgeq_u8(chunk, va_lo), vcleq_u8(chunk, vz_lo));
            let is_upper: uint8x16_t = vandq_u8(vcgeq_u8(chunk, va_hi), vcleq_u8(chunk, vz_hi));
            let is_digit: uint8x16_t = vandq_u8(vcgeq_u8(chunk, v0), vcleq_u8(chunk, v9));
            let is_p1: uint8x16_t = vorrq_u8(vceqq_u8(chunk, vdot), vceqq_u8(chunk, vunder));
            let is_p2: uint8x16_t = vorrq_u8(vceqq_u8(chunk, vdash), vceqq_u8(chunk, vcolon));
            let valid: uint8x16_t = vorrq_u8(
                vorrq_u8(is_lower, is_upper),
                vorrq_u8(is_digit, vorrq_u8(is_p1, is_p2)),
            );
            if vminvq_u8(valid) == 0 {
                return false;
            }
            idx += 16;
        }
    }
    validate_tenant_id_swar(&bytes[idx..])
}

/// x86_64 16-byte SSE2 validator checking whether every byte of `bytes` is in `[A-Za-z0-9._:-]`.
///
/// # Arguments
///
/// - `&[u8]` - Candidate tenant identifier bytes (`1..=64` bytes).
///
/// # Returns
///
/// - `bool` - `true` when every byte is a valid tenant identifier character.
#[cfg(target_arch = "x86_64")]
#[inline]
pub(crate) fn validate_tenant_id_sse2(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    let ptr: *const u8 = bytes.as_ptr();
    let mut idx: usize = 0;
    // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
    unsafe {
        let va_lo_m1: __m128i = _mm_set1_epi8((b'a' - 1) as i8);
        let vz_lo_p1: __m128i = _mm_set1_epi8((b'z' + 1) as i8);
        let va_hi_m1: __m128i = _mm_set1_epi8((b'A' - 1) as i8);
        let vz_hi_p1: __m128i = _mm_set1_epi8((b'Z' + 1) as i8);
        let v0_m1: __m128i = _mm_set1_epi8((b'0' - 1) as i8);
        let v9_p1: __m128i = _mm_set1_epi8((b'9' + 1) as i8);
        let vdot: __m128i = _mm_set1_epi8(b'.' as i8);
        let vunder: __m128i = _mm_set1_epi8(b'_' as i8);
        let vdash: __m128i = _mm_set1_epi8(b'-' as i8);
        let vcolon: __m128i = _mm_set1_epi8(b':' as i8);
        while idx + 16 <= len {
            let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
            let is_lower: __m128i = _mm_and_si128(
                _mm_cmpgt_epi8(chunk, va_lo_m1),
                _mm_cmplt_epi8(chunk, vz_lo_p1),
            );
            let is_upper: __m128i = _mm_and_si128(
                _mm_cmpgt_epi8(chunk, va_hi_m1),
                _mm_cmplt_epi8(chunk, vz_hi_p1),
            );
            let is_digit: __m128i =
                _mm_and_si128(_mm_cmpgt_epi8(chunk, v0_m1), _mm_cmplt_epi8(chunk, v9_p1));
            let is_p1: __m128i =
                _mm_or_si128(_mm_cmpeq_epi8(chunk, vdot), _mm_cmpeq_epi8(chunk, vunder));
            let is_p2: __m128i =
                _mm_or_si128(_mm_cmpeq_epi8(chunk, vdash), _mm_cmpeq_epi8(chunk, vcolon));
            let valid: __m128i = _mm_or_si128(
                _mm_or_si128(is_lower, is_upper),
                _mm_or_si128(is_digit, _mm_or_si128(is_p1, is_p2)),
            );
            if _mm_movemask_epi8(valid) != 0xFFFF {
                return false;
            }
            idx += 16;
        }
    }
    validate_tenant_id_swar(&bytes[idx..])
}

/// Validates that `bytes` is a legal tenant identifier (`1..=64` ASCII `[A-Za-z0-9._:-]`).
///
/// # Arguments
///
/// - `&[u8]` - Candidate tenant identifier bytes.
///
/// # Returns
///
/// - `bool` - `true` when non-empty, `<= 64` bytes, and every byte is permitted.
#[inline]
pub(crate) fn validate_tenant_id(bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes.len() > MAX_TENANT_ID_LEN {
        return false;
    }
    #[cfg(target_arch = "aarch64")]
    {
        validate_tenant_id_neon(bytes)
    }
    #[cfg(target_arch = "x86_64")]
    {
        validate_tenant_id_sse2(bytes)
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        validate_tenant_id_swar(bytes)
    }
}

/// Validates an HTTP header or cookie token name (`!empty`, printable ASCII token characters).
///
/// # Arguments
///
/// - `&[u8]` - Candidate header or cookie name bytes.
///
/// # Returns
///
/// - `bool` - `true` when every byte is a valid token byte.
#[inline]
pub(crate) fn is_valid_token_name(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    for &byte in bytes {
        let valid: bool =
            byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_' || byte == b'.';
        if !valid {
            return false;
        }
    }
    true
}

/// Validates a non-empty HTTP header value against control bytes (`\r`, `\n`, `\0`, DEL).
///
/// # Arguments
///
/// - `&[u8]` - Candidate header value bytes.
///
/// # Returns
///
/// - `bool` - `true` when non-empty and free of unsafe control bytes.
#[inline]
pub(crate) fn is_valid_header_value(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    for &byte in bytes {
        if byte < 0x20 || byte == 0x7F {
            return false;
        }
    }
    true
}

/// Normalizes and validates a path exclusion or route-prefix rule (`/`-prefixed, no control bytes, trailing `/` trimmed except `"/"`).
///
/// # Arguments
///
/// - `&str` - Raw path rule supplied by configuration.
///
/// # Returns
///
/// - `Result<String, CostAttributionError>` - Normalized path rule, or [`CostAttributionError::InvalidPathRule`].
pub(crate) fn normalize_path_rule(raw: &str) -> Result<String, CostAttributionError> {
    let trimmed: &str = raw.trim();
    if trimmed.is_empty() || !trimmed.starts_with(ROOT_PATH) {
        return Err(CostAttributionError::InvalidPathRule(raw.to_owned()));
    }
    for &byte in trimmed.as_bytes() {
        if byte <= 0x20 || byte == 0x7F || byte == b'?' || byte == b'#' {
            return Err(CostAttributionError::InvalidPathRule(raw.to_owned()));
        }
    }
    let mut normalized: &str = trimmed;
    while normalized.len() > 1 && normalized.ends_with('/') {
        normalized = &normalized[..normalized.len() - 1];
    }
    Ok(normalized.to_owned())
}

/// Checks whether `path` matches a segment-bounded normalized `prefix`.
///
/// # Arguments
///
/// - `&str` - Incoming normalized request path.
/// - `&str` - Non-root normalized prefix (for example `"/api/search"`).
///
/// # Returns
///
/// - `bool` - `true` when `path == prefix` or `path` continues with `'/'`.
#[inline]
pub(crate) fn path_matches_segment_prefix(path: &str, prefix: &str) -> bool {
    let path_bytes: &[u8] = path.as_bytes();
    let prefix_bytes: &[u8] = prefix.as_bytes();
    let prefix_len: usize = prefix_bytes.len();
    if path_bytes.len() < prefix_len || &path_bytes[..prefix_len] != prefix_bytes {
        return false;
    }
    path_bytes.len() == prefix_len || path_bytes[prefix_len] == b'/'
}

/// Extracts the first trimmed non-empty value of a request header matching `lower_name` case-insensitively.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Incoming request header map.
/// - `&str` - Pre-lowercased header name.
///
/// # Returns
///
/// - `Option<&'a str>` - Trimmed header value slice when present and non-empty.
#[inline]
pub(crate) fn extract_header_value<'a>(
    headers: &'a RequestHeaders,
    lower_name: &str,
) -> Option<&'a str> {
    if let Some(values) = headers.get(lower_name)
        && let Some(first) = values.front()
    {
        let trimmed: &str = first.trim();
        if !trimmed.is_empty() {
            return Some(trimmed);
        }
    }
    for (name, values) in headers {
        if name.len() == lower_name.len()
            && name.eq_ignore_ascii_case(lower_name)
            && let Some(first) = values.front()
        {
            let trimmed: &str = first.trim();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    None
}

/// Extracts the trimmed value of `cookie_name` from incoming `Cookie` request headers.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Incoming request header map.
/// - `&str` - Exact cookie name to match.
///
/// # Returns
///
/// - `Option<&'a str>` - Trimmed cookie value when present and non-empty.
#[inline]
pub(crate) fn extract_cookie_value<'a>(
    headers: &'a RequestHeaders,
    cookie_name: &str,
) -> Option<&'a str> {
    for (name, values) in headers {
        if name.len() == COOKIE.len() && name.eq_ignore_ascii_case(COOKIE) {
            for raw_header in values {
                for pair in raw_header.split(';') {
                    let entry: &str = pair.trim();
                    if let Some((key, val)) = entry.split_once('=')
                        && key.trim() == cookie_name
                    {
                        let trimmed: &str = val.trim();
                        if !trimmed.is_empty() {
                            return Some(trimmed);
                        }
                    }
                }
            }
        }
    }
    None
}

/// Extracts the 0-based non-empty path segment at `segment_index` from `path`.
///
/// # Arguments
///
/// - `&str` - Incoming request path (for example `"/tenants/acme/orders"`).
/// - `usize` - 0-based index among non-empty `/`-delimited segments.
///
/// # Returns
///
/// - `Option<&str>` - Matched segment slice if present.
#[inline]
pub(crate) fn extract_path_segment(path: &str, segment_index: usize) -> Option<&str> {
    let mut current: usize = 0;
    for segment in path.split('/') {
        if segment.is_empty() {
            continue;
        }
        if current == segment_index {
            return Some(segment);
        }
        current += 1;
    }
    None
}

/// Resolves the incoming request payload byte count using the maximum of `body_len` and parsed `Content-Length`.
///
/// # Arguments
///
/// - `&RequestHeaders` - Incoming request header map.
/// - `usize` - Actual buffered request body length.
///
/// # Returns
///
/// - `u64` - Accounted incoming ingress byte count.
#[inline]
pub(crate) fn extract_request_ingress_bytes(headers: &RequestHeaders, body_len: usize) -> u64 {
    let actual: u64 = body_len as u64;
    if let Some(raw_len) = extract_header_value(headers, CONTENT_LENGTH)
        && let Ok(parsed) = raw_len.parse::<u64>()
    {
        return actual.max(parsed);
    }
    actual
}

/// Updates or inserts a single-valued response header case-insensitively while reusing existing map entries.
///
/// # Arguments
///
/// - `&mut ResponseHeaders` - Outgoing response header map.
/// - `&str` - Canonical header name.
/// - `&str` - Header value to store.
#[inline]
pub(crate) fn set_response_header_case_insensitive(
    headers: &mut ResponseHeaders,
    canonical_name: &str,
    value: &str,
) {
    if let Some(values) = headers.get_mut(canonical_name) {
        if values.len() == 1 {
            if values[0].as_str() != value {
                values[0].clear();
                values[0].push_str(value);
            }
            return;
        }
        values.clear();
        values.push_back(value.to_owned());
        return;
    }
    for (name, values) in headers.iter_mut() {
        if name.len() == canonical_name.len() && name.eq_ignore_ascii_case(canonical_name) {
            values.clear();
            values.push_back(value.to_owned());
            return;
        }
    }
    let mut values: VecDeque<String> = VecDeque::with_capacity(1);
    values.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = headers.insert(canonical_name.to_owned(), values);
}

/// Returns the HTTP reason phrase associated with a hard-budget rejection status code.
///
/// # Arguments
///
/// - `usize` - Validated HTTP rejection status code (`400..=599`).
///
/// # Returns
///
/// - `&'static str` - Canonical ASCII reason phrase.
#[inline]
pub(crate) fn reject_reason_phrase(status_code: usize) -> &'static str {
    if status_code == STATUS_PAYMENT_REQUIRED {
        REASON_PAYMENT_REQUIRED
    } else if status_code == STATUS_TOO_MANY_REQUESTS {
        REASON_TOO_MANY_REQUESTS
    } else {
        REASON_BUDGET_EXCEEDED
    }
}

/// Builds a frozen HTTP/1.1 hard-budget rejection wire frame (full or `HEAD`) once at engine compile time.
///
/// # Arguments
///
/// - `usize` - Rejection HTTP status code (`400..=599`).
/// - `&str` - Validated `Content-Type` header value.
/// - `&[u8]` - Rejection body payload bytes.
/// - `bool` - Whether `X-Cost-Budget-Warning` should be included.
/// - `bool` - `true` for a `HEAD` frame (omitting the body while preserving `Content-Length`).
///
/// # Returns
///
/// - `Vec<u8>` - Complete pre-encoded HTTP/1.1 wire bytes.
pub(crate) fn build_frozen_reject_wire(
    status_code: usize,
    content_type: &str,
    body: &[u8],
    emit_headers: bool,
    is_head: bool,
) -> Vec<u8> {
    let mut status_buf: DecimalStackBuf = [const { MaybeUninit::uninit() }; DECIMAL_STACK_CAP];
    let status_str: &str = format_u64_stack(status_code as u64, &mut status_buf);
    let mut len_buf: DecimalStackBuf = [const { MaybeUninit::uninit() }; DECIMAL_STACK_CAP];
    let len_str: &str = format_u64_stack(body.len() as u64, &mut len_buf);
    let reason: &str = reject_reason_phrase(status_code);
    let mut out: Vec<u8> = Vec::with_capacity(192 + content_type.len() + body.len());
    out.extend_from_slice(WIRE_HTTP11_PREFIX.as_bytes());
    out.extend_from_slice(status_str.as_bytes());
    out.push(b' ');
    out.extend_from_slice(reason.as_bytes());
    out.extend_from_slice(WIRE_CRLF.as_bytes());
    out.extend_from_slice(WIRE_CONTENT_TYPE_PREFIX.as_bytes());
    out.extend_from_slice(content_type.as_bytes());
    out.extend_from_slice(WIRE_CRLF.as_bytes());
    out.extend_from_slice(WIRE_CONTENT_LENGTH_PREFIX.as_bytes());
    out.extend_from_slice(len_str.as_bytes());
    out.extend_from_slice(WIRE_CRLF.as_bytes());
    if emit_headers {
        out.extend_from_slice(WIRE_BUDGET_EXHAUSTED_HEADER.as_bytes());
    }
    out.extend_from_slice(WIRE_CONNECTION_KEEP_ALIVE.as_bytes());
    out.extend_from_slice(WIRE_CRLF.as_bytes());
    if !is_head {
        out.extend_from_slice(body);
    }
    out
}

/// Checks whether an active [`TenantLedgerSlot`] matches `(hash, tenant_bytes)` lock-free.
///
/// # Arguments
///
/// - `&TenantLedgerSlot` - Active ledger slot (`state == SLOT_STATE_ACTIVE`).
/// - `u64` - Pre-computed FNV-1a hash of `tenant_bytes`.
/// - `&[u8]` - Validated tenant identifier bytes.
///
/// # Returns
///
/// - `bool` - `true` when the slot belongs to `tenant_bytes`.
#[inline]
pub(crate) fn slot_matches_tenant(slot: &TenantLedgerSlot, hash: u64, tenant_bytes: &[u8]) -> bool {
    if slot.key_hash.load(Ordering::Relaxed) != hash {
        return false;
    }
    let stored_len: usize = slot.name_len.load(Ordering::Relaxed);
    if stored_len != tenant_bytes.len() {
        return false;
    }
    let mut idx: usize = 0;
    while idx < stored_len {
        if slot.name_bytes[idx].load(Ordering::Relaxed) != tenant_bytes[idx] {
            return false;
        }
        idx += 1;
    }
    true
}

/// Reconstructs the tenant identifier string stored inside an active [`TenantLedgerSlot`].
///
/// # Arguments
///
/// - `&TenantLedgerSlot` - Active ledger slot (`state == SLOT_STATE_ACTIVE`).
///
/// # Returns
///
/// - `String` - Reconstructed tenant identifier string.
#[inline]
pub(crate) fn read_slot_tenant_name(slot: &TenantLedgerSlot) -> String {
    let stored_len: usize = slot.name_len.load(Ordering::Relaxed).min(MAX_TENANT_ID_LEN);
    let mut raw: [u8; MAX_TENANT_ID_LEN] = [0u8; MAX_TENANT_ID_LEN];
    let mut idx: usize = 0;
    while idx < stored_len {
        raw[idx] = slot.name_bytes[idx].load(Ordering::Relaxed);
        idx += 1;
    }
    // SAFETY: Every stored tenant identifier passed `validate_tenant_id`, guaranteeing pure ASCII UTF-8.
    unsafe { from_utf8_unchecked(&raw[..stored_len]) }.to_owned()
}

/// Stores [`CostAttributionSummary`] on `ctx` under [`COST_ATTRIBUTION_ATTR`], reusing the attribute slot across keep-alive requests.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `CostAttributionSummary` - Summary value to record.
#[inline]
pub(crate) fn set_summary_attr_reusing_slot(ctx: &mut Context, summary: CostAttributionSummary) {
    let _: &mut Context = ctx.set_attribute(COST_ATTRIBUTION_ATTR, summary);
}

/// Records per-request metering state on `ctx` for handoff from request hook (`-163`) to response hook (`-3`).
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `RequestCostState` - Captured request ingress metadata and start timestamp.
#[inline]
pub(crate) fn set_request_cost_state(ctx: &mut Context, state: RequestCostState) {
    let _: &mut Context = ctx.set_attribute(REQUEST_STATE_ATTR, state);
}

/// Removes and returns any staged [`RequestCostState`] stored on `ctx`.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
///
/// # Returns
///
/// - `Option<RequestCostState>` - Staged request state if present.
#[inline]
pub(crate) fn take_request_cost_state(ctx: &mut Context) -> Option<RequestCostState> {
    let state: Option<RequestCostState> =
        ctx.try_get_attribute::<RequestCostState, _>(REQUEST_STATE_ATTR);
    if state.is_some() {
        let _: &mut Context = ctx.remove_attribute(REQUEST_STATE_ATTR);
    }
    state
}
