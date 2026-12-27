use super::*;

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
    #[cfg(target_arch = "x86_64")]
    {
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
            .find(|(k, _): &(&String, &VecDeque<String>)| k.as_str() == HEADER_EARLY_DATA)
            .map(|(_, v): (&String, &VecDeque<String>)| v)
    } else {
        headers.get(HEADER_EARLY_DATA)
    };
    let Some(values) = values_opt else {
        return EarlyDataHeaderState::Absent;
    };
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
#[inline]
pub(crate) fn vary_contains_early_data_or_star(raw: &str) -> bool {
    let bytes: &[u8] = raw.as_bytes();
    let len: usize = bytes.len();
    let mut pos: usize = 0;
    while pos < len {
        let rel: usize = find_comma_offset_simd(&bytes[pos..]);
        let token: &[u8] = trim_http_ows(&bytes[pos..pos + rel]);
        if token == VARY_WILDCARD.as_bytes()
            || token.eq_ignore_ascii_case(HEADER_EARLY_DATA.as_bytes())
        {
            return true;
        }
        pos += rel + 1;
    }
    false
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
#[inline]
pub(crate) fn inject_vary_early_data(response: &mut Response) -> bool {
    let headers: &mut ResponseHeaders = response.get_mut_headers();
    let existing: Option<&mut VecDeque<String>> = if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        headers
            .iter_mut()
            .find(|(k, _): &(&String, &mut VecDeque<String>)| k.as_str() == VARY)
            .map(|(_, v): (&String, &mut VecDeque<String>)| v)
    } else {
        headers.get_mut(VARY)
    };
    if let Some(values) = existing {
        for val in values.iter() {
            if vary_contains_early_data_or_star(val.as_str()) {
                return false;
            }
        }
        if let Some(last) = values.back_mut() {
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
                return true;
            }
            last.clear();
            last.push_str(HEADER_EARLY_DATA_VARY_TOKEN);
            return true;
        }
    }
    response.set_header(VARY, HEADER_EARLY_DATA_VARY_TOKEN);
    true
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

/// Returns a pre-allocated static [`ArcAnySendSync`] wrapper for `decision` with zero allocation.
///
/// # Arguments
///
/// - `EarlyDataDecision` - Evaluated early-data decision.
///
/// # Returns
///
/// - `ArcAnySendSync` - Cloned static attribute value.
#[inline(always)]
pub(crate) fn static_decision_arc(decision: EarlyDataDecision) -> ArcAnySendSync {
    match decision {
        EarlyDataDecision::NotEarlyData => {
            Arc::clone(DECISION_NOT_EARLY_DATA.get_or_init(|| Arc::new(decision)))
        }
        EarlyDataDecision::AllowedSafe => {
            Arc::clone(DECISION_ALLOWED_SAFE.get_or_init(|| Arc::new(decision)))
        }
        EarlyDataDecision::AllowedByRule => {
            Arc::clone(DECISION_ALLOWED_BY_RULE.get_or_init(|| Arc::new(decision)))
        }
        EarlyDataDecision::RejectedTooEarly => {
            Arc::clone(DECISION_REJECTED_TOO_EARLY.get_or_init(|| Arc::new(decision)))
        }
        EarlyDataDecision::RejectedMalformed => {
            Arc::clone(DECISION_REJECTED_MALFORMED.get_or_init(|| Arc::new(decision)))
        }
        EarlyDataDecision::MonitoredUnsafe => {
            Arc::clone(DECISION_MONITORED_UNSAFE.get_or_init(|| Arc::new(decision)))
        }
        EarlyDataDecision::MonitoredMalformed => {
            Arc::clone(DECISION_MONITORED_MALFORMED.get_or_init(|| Arc::new(decision)))
        }
        EarlyDataDecision::Bypassed => {
            Arc::clone(DECISION_BYPASSED.get_or_init(|| Arc::new(decision)))
        }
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
    let val: ArcAnySendSync = static_decision_arc(decision);
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, slot) in attrs.iter_mut() {
            if k == ATTR_DECISION_MAP_KEY {
                *slot = val;
                return;
            }
        }
    } else if let Some(slot) = attrs.get_mut(ATTR_DECISION_MAP_KEY) {
        *slot = val;
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(ATTR_DECISION_MAP_KEY.to_owned(), val);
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
            if k == ATTR_DECISION_MAP_KEY {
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
    let marker: ArcAnySendSync = Arc::clone(PENDING_REJECT_MARKER.get_or_init(|| Arc::new(true)));
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, slot) in attrs.iter_mut() {
            if k == ATTR_PENDING_REJECT_MAP_KEY {
                *slot = marker;
                return;
            }
        }
    } else if let Some(slot) = attrs.get_mut(ATTR_PENDING_REJECT_MAP_KEY) {
        *slot = marker;
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(ATTR_PENDING_REJECT_MAP_KEY.to_owned(), marker);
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
    if ctx.get_attributes().is_empty() {
        return false;
    }
    ctx.get_mut_attributes()
        .remove(ATTR_PENDING_REJECT_MAP_KEY)
        .is_some()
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
