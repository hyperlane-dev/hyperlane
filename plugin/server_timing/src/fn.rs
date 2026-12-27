use super::*;

/// Returns the calling thread's dedicated cache-line-isolated telemetry stripe index (`0..TELEMETRY_STRIPE_COUNT`).
///
/// # Returns
///
/// - `usize` - Thread-local stripe slot index.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn current_telemetry_stripe() -> usize {
    THREAD_TELEMETRY_STRIPE.with(|idx: &usize| *idx)
}

/// Scans `bytes` for forbidden HTTP header control bytes (`< 0x20` or `>= 0x7F`) using 16-byte NEON/SSE2 SIMD (or 8-byte SWAR fallback).
///
/// # Arguments
///
/// - `&[u8]` - Candidate ASCII byte slice.
///
/// # Returns
///
/// - `bool` - `true` when any control byte (`< 0x20`), `DEL` (`0x7F`), or non-ASCII byte (`>= 0x80`) is present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn has_invalid_header_bytes_simd(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            unsafe {
                let v_sp: uint8x16_t = vdupq_n_u8(BYTE_SPACE);
                let v_del: uint8x16_t = vdupq_n_u8(BYTE_DEL);
                let mut i: usize = 0;
                while i + 16 <= len {
                    let chunk: uint8x16_t = vld1q_u8(ptr.add(i));
                    let bad: uint8x16_t = vorrq_u8(vcltq_u8(chunk, v_sp), vcgeq_u8(chunk, v_del));
                    if vmaxvq_u8(bad) != 0 {
                        return true;
                    }
                    i += 16;
                }
                let tail: uint8x16_t = vld1q_u8(ptr.add(len - 16));
                let bad: uint8x16_t = vorrq_u8(vcltq_u8(tail, v_sp), vcgeq_u8(tail, v_del));
                return vmaxvq_u8(bad) != 0;
            }
        }
        bytes
            .iter()
            .any(|&b: &u8| !(BYTE_SPACE..BYTE_DEL).contains(&b))
    }
    #[cfg(target_arch = "x86_64")]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            unsafe {
                let v_bias: __m128i = _mm_set1_epi8(i8::MIN);
                let v_lo: __m128i = _mm_set1_epi8(i8::MIN.wrapping_add(BYTE_SPACE as i8));
                let v_hi: __m128i = _mm_set1_epi8(i8::MIN.wrapping_add(0x7E));
                let mut i: usize = 0;
                while i + 16 <= len {
                    let chunk: __m128i = _mm_loadu_si128(ptr.add(i).cast::<__m128i>());
                    let biased: __m128i = _mm_add_epi8(chunk, v_bias);
                    let bad: __m128i =
                        _mm_or_si128(_mm_cmplt_epi8(biased, v_lo), _mm_cmpgt_epi8(biased, v_hi));
                    if _mm_movemask_epi8(bad) != 0 {
                        return true;
                    }
                    i += 16;
                }
                let tail: __m128i = _mm_loadu_si128(ptr.add(len - 16).cast::<__m128i>());
                let biased: __m128i = _mm_add_epi8(tail, v_bias);
                let bad: __m128i =
                    _mm_or_si128(_mm_cmplt_epi8(biased, v_lo), _mm_cmpgt_epi8(biased, v_hi));
                return _mm_movemask_epi8(bad) != 0;
            }
        }
        bytes
            .iter()
            .any(|&b: &u8| !(BYTE_SPACE..BYTE_DEL).contains(&b))
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let (chunks, tail): (&[[u8; 8]], &[u8]) = bytes.as_chunks::<8>();
        for &block in chunks {
            let word: u64 = u64::from_le_bytes(block);
            let non_ascii: u64 = word & SWAR_HI_BITS;
            let low_ctl: u64 = word.wrapping_sub(SWAR_SPACES) & !word & SWAR_HI_BITS;
            let del_xor: u64 = word ^ SWAR_DEL;
            let is_del: u64 = del_xor.wrapping_sub(SWAR_LO_ONES) & !del_xor & SWAR_HI_BITS;
            let invalid_lo: u64 = non_ascii | low_ctl;
            if (invalid_lo | is_del) != 0 {
                return true;
            }
        }
        tail.iter()
            .any(|&b: &u8| !(BYTE_SPACE..BYTE_DEL).contains(&b))
    }
}

/// Checks whether `bytes` contains `"` or `\` using 16-byte NEON/SSE2 SIMD (or scalar fallback).
///
/// # Arguments
///
/// - `&[u8]` - Validated printable ASCII byte slice.
///
/// # Returns
///
/// - `bool` - `true` when at least one `"` or `\` byte is present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn has_quote_or_backslash_simd(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            unsafe {
                let v_q: uint8x16_t = vdupq_n_u8(BYTE_QUOTE);
                let v_bs: uint8x16_t = vdupq_n_u8(BYTE_BACKSLASH);
                let mut i: usize = 0;
                while i + 16 <= len {
                    let chunk: uint8x16_t = vld1q_u8(ptr.add(i));
                    let hit: uint8x16_t = vorrq_u8(vceqq_u8(chunk, v_q), vceqq_u8(chunk, v_bs));
                    if vmaxvq_u8(hit) != 0 {
                        return true;
                    }
                    i += 16;
                }
                let tail: uint8x16_t = vld1q_u8(ptr.add(len - 16));
                let hit: uint8x16_t = vorrq_u8(vceqq_u8(tail, v_q), vceqq_u8(tail, v_bs));
                return vmaxvq_u8(hit) != 0;
            }
        }
        bytes
            .iter()
            .any(|&b: &u8| b == BYTE_QUOTE || b == BYTE_BACKSLASH)
    }
    #[cfg(target_arch = "x86_64")]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            unsafe {
                let v_q: __m128i = _mm_set1_epi8(BYTE_QUOTE as i8);
                let v_bs: __m128i = _mm_set1_epi8(BYTE_BACKSLASH as i8);
                let mut i: usize = 0;
                while i + 16 <= len {
                    let chunk: __m128i = _mm_loadu_si128(ptr.add(i).cast::<__m128i>());
                    let hit: __m128i =
                        _mm_or_si128(_mm_cmpeq_epi8(chunk, v_q), _mm_cmpeq_epi8(chunk, v_bs));
                    if _mm_movemask_epi8(hit) != 0 {
                        return true;
                    }
                    i += 16;
                }
                let tail: __m128i = _mm_loadu_si128(ptr.add(len - 16).cast::<__m128i>());
                let hit: __m128i =
                    _mm_or_si128(_mm_cmpeq_epi8(tail, v_q), _mm_cmpeq_epi8(tail, v_bs));
                return _mm_movemask_epi8(hit) != 0;
            }
        }
        bytes
            .iter()
            .any(|&b: &u8| b == BYTE_QUOTE || b == BYTE_BACKSLASH)
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        bytes
            .iter()
            .any(|&b: &u8| b == BYTE_QUOTE || b == BYTE_BACKSLASH)
    }
}

/// Builds a 256-bit first-segment byte prefilter mask over byte 1 of normalized paths starting with `'/'`.
///
/// # Arguments
///
/// - `&[Box<str>]` - Primary normalized paths or prefixes.
/// - `&[Box<str>]` - Secondary normalized prefixes combined into the same mask.
///
/// # Returns
///
/// - `([u64; 4], bool)` - `(first_byte_mask, has_root_slash)`.
pub(crate) fn build_path_first_mask(
    primary: &[Box<str>],
    secondary: &[Box<str>],
) -> ([u64; 4], bool) {
    let mut mask: [u64; 4] = [0u64; 4];
    let mut has_root: bool = false;
    for entry in primary.iter().chain(secondary.iter()) {
        let bytes: &[u8] = entry.as_bytes();
        if bytes.len() <= 1 {
            has_root = true;
        } else {
            let b: u8 = bytes[1];
            mask[(b >> 6) as usize] |= 1u64 << (b & 63);
        }
    }
    (mask, has_root)
}

/// Tests whether `path` can possibly match any path/prefix represented by `(mask, has_root)`.
///
/// # Arguments
///
/// - `&str` - Incoming request path.
/// - `&[u64; 4]` - 256-bit prefilter mask over byte 1.
/// - `bool` - Whether a root `"/"` rule is present.
///
/// # Returns
///
/// - `bool` - `true` when `path` passes the 1-cycle prefilter check.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn path_mask_may_match(path: &str, mask: &[u64; 4], has_root: bool) -> bool {
    if has_root {
        return true;
    }
    let bytes: &[u8] = path.as_bytes();
    if bytes.len() <= 1 {
        return false;
    }
    let b: u8 = bytes[1];
    ((mask[(b >> 6) as usize] >> (b & 63)) & 1) != 0
}

/// Validates that every byte in non-empty `bytes` is an RFC 7230 `tchar` using 6-instruction NEON nibble LUTs.
///
/// # Arguments
///
/// - `&[u8]` - Non-empty candidate byte slice.
///
/// # Returns
///
/// - `bool` - `true` when every byte is a valid HTTP token character.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn all_tchar_bytes_fast(bytes: &[u8]) -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        let len: usize = bytes.len();
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            unsafe {
                let hi_lut: uint8x16_t = vld1q_u8(TCHAR_HI_LUT_NEON.as_ptr());
                let lo_lut: uint8x16_t = vld1q_u8(TCHAR_LO_LUT_NEON.as_ptr());
                let mask_lo: uint8x16_t = vdupq_n_u8(0x0F);
                let mut idx: usize = 0;
                while idx + 16 < len {
                    let c: uint8x16_t = vld1q_u8(ptr.add(idx));
                    let ok: uint8x16_t = vandq_u8(
                        vqtbl1q_u8(hi_lut, vshrq_n_u8::<4>(c)),
                        vqtbl1q_u8(lo_lut, vandq_u8(c, mask_lo)),
                    );
                    if vminvq_u8(ok) == 0 {
                        return false;
                    }
                    idx += 16;
                }
                let c: uint8x16_t = vld1q_u8(ptr.add(len - 16));
                let ok: uint8x16_t = vandq_u8(
                    vqtbl1q_u8(hi_lut, vshrq_n_u8::<4>(c)),
                    vqtbl1q_u8(lo_lut, vandq_u8(c, mask_lo)),
                );
                return vminvq_u8(ok) != 0;
            }
        }
    }
    #[cfg(not(target_arch = "aarch64"))]
    if has_invalid_header_bytes_simd(bytes) {
        return false;
    }
    bytes.iter().all(|&b: &u8| TCHAR_LUT[b as usize])
}

/// Validates that `raw` is a non-empty RFC 7230 / RFC 9110 HTTP token within `max_len`.
///
/// # Arguments
///
/// - `&str` - Candidate metric name or header token.
/// - `usize` - Inclusive maximum permitted byte length.
///
/// # Returns
///
/// - `bool` - `true` when non-empty, within `max_len`, and every byte is a valid `tchar`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn is_valid_tchar_token(raw: &str, max_len: usize) -> bool {
    let bytes: &[u8] = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > max_len {
        return false;
    }
    all_tchar_bytes_fast(bytes)
}

/// Classifies a candidate metric `desc` value using 16-byte SIMD validation and `TCHAR_LUT`.
///
/// # Arguments
///
/// - `&str` - Candidate W3C Server Timing description string.
///
/// # Returns
///
/// - `DescScanKind` - Classification indicating token-safe, quote-only, escape-required, or invalid.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn scan_description_simd(raw: &str) -> DescScanKind {
    let bytes: &[u8] = raw.as_bytes();
    if bytes.len() > MAX_METRIC_DESC_LEN {
        return DescScanKind::Invalid;
    }
    if !bytes.is_empty() && all_tchar_bytes_fast(bytes) {
        return DescScanKind::PureToken;
    }
    if has_invalid_header_bytes_simd(bytes) {
        return DescScanKind::Invalid;
    }
    if has_quote_or_backslash_simd(bytes) {
        DescScanKind::NeedsEscaping
    } else {
        DescScanKind::NeedsQuoting
    }
}

/// Pre-formats a validated description into a canonical `;desc=...` suffix string.
///
/// # Arguments
///
/// - `&str` - Validated description string.
/// - `DescScanKind` - Pre-scanned description classification (not `Invalid`).
///
/// # Returns
///
/// - `String` - Formatted `;desc=token` or `;desc="escaped"` suffix.
pub(crate) fn format_desc_suffix(desc: &str, kind: DescScanKind) -> String {
    match kind {
        DescScanKind::PureToken => {
            let mut out: String = String::with_capacity(PARAM_DESC_PREFIX.len() + desc.len());
            out.push_str(unsafe { from_utf8_unchecked(PARAM_DESC_PREFIX) });
            out.push_str(desc);
            out
        }
        DescScanKind::NeedsQuoting => {
            let mut out: String = String::with_capacity(PARAM_DESC_PREFIX.len() + desc.len() + 2);
            out.push_str(unsafe { from_utf8_unchecked(PARAM_DESC_PREFIX) });
            out.push('"');
            out.push_str(desc);
            out.push('"');
            out
        }
        DescScanKind::NeedsEscaping | DescScanKind::Invalid => {
            let mut out: String =
                String::with_capacity(PARAM_DESC_PREFIX.len() + desc.len() * 2 + 2);
            out.push_str(unsafe { from_utf8_unchecked(PARAM_DESC_PREFIX) });
            out.push('"');
            for &b in desc.as_bytes() {
                if b == BYTE_QUOTE || b == BYTE_BACKSLASH {
                    out.push('\\');
                }
                out.push(b as char);
            }
            out.push('"');
            out
        }
    }
}

/// Validates and normalizes an exact path or segment-bounded path prefix starting with `'/'`.
///
/// # Arguments
///
/// - `&str` - Raw configured path or prefix.
///
/// # Returns
///
/// - `Result<Box<str>, ServerTimingError>` - Normalized path without trailing `'/'` (except `"/"`).
pub(crate) fn normalize_path(raw: &str) -> Result<Box<str>, ServerTimingError> {
    let trimmed: &str = raw.trim();
    let bytes: &[u8] = trimmed.as_bytes();
    if bytes.is_empty() || bytes[0] != BYTE_SLASH || has_invalid_header_bytes_simd(bytes) {
        return Err(ServerTimingError::InvalidPath(raw.to_owned()));
    }
    if trimmed.len() > 1 {
        let stripped: &str = trimmed.trim_end_matches('/');
        if stripped.is_empty() {
            return Ok(ROOT_PATH.into());
        }
        return Ok(stripped.into());
    }
    Ok(ROOT_PATH.into())
}

/// Reports whether `path` matches a normalized segment-bounded `prefix`.
///
/// # Arguments
///
/// - `&str` - Incoming request path.
/// - `&str` - Normalized path prefix starting with `'/'`.
///
/// # Returns
///
/// - `bool` - `true` when `prefix == "/"` or `path` equals `prefix` or starts with `prefix/`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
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
    &path_bytes[..plen] == p_bytes
}

/// Borrows the last value of a lowercased request header without heap allocation or small-map SipHash.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Incoming request header map.
/// - `&str` - Lowercased header key name.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed last header value, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn request_header_back<'a>(
    headers: &'a RequestHeaders,
    lower_key: &str,
) -> Option<&'a str> {
    if headers.is_empty() {
        return None;
    }
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, vals) in headers.iter() {
            if k == lower_key {
                return vals.back().map(String::as_str);
            }
        }
        return None;
    }
    headers
        .get(lower_key)
        .and_then(|vals: &VecDeque<String>| vals.back())
        .map(String::as_str)
}

/// Reports whether `headers` already contains a header with exact lowercased key `lower_key`.
///
/// # Arguments
///
/// - `&ResponseHeaders` - Outgoing response header map.
/// - `&str` - Lowercased header name.
///
/// # Returns
///
/// - `bool` - `true` when present with at least one value.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn response_has_header(headers: &ResponseHeaders, lower_key: &str) -> bool {
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, vals) in headers.iter() {
            if k == lower_key {
                return !vals.is_empty();
            }
        }
        return false;
    }
    headers
        .get(lower_key)
        .is_some_and(|vals: &VecDeque<String>| !vals.is_empty())
}

/// Borrows a [`ServerTimingState`] stored in `ctx` avoiding SipHash on small attribute maps.
///
/// # Arguments
///
/// - `&'a Context` - Active request context.
///
/// # Returns
///
/// - `Option<&'a ServerTimingState>` - Borrowed timing state, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_timing_state_ref<'a>(ctx: &'a Context) -> Option<&'a ServerTimingState> {
    let attrs: &'a HashMap<String, ArcAnySendSync> = ctx.get_attributes();
    if attrs.is_empty() {
        return None;
    }
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, arc) in attrs.iter() {
            if k == ATTR_SERVER_TIMING_STATE_MAP_KEY {
                return arc.downcast_ref::<ServerTimingState>();
            }
        }
        return None;
    }
    attrs
        .get(ATTR_SERVER_TIMING_STATE_MAP_KEY)
        .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<ServerTimingState>())
}

/// Resets or installs a reusable [`ServerTimingState`] inside `ctx` with zero allocation on keep-alive connections.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `Instant` - Monotonic request start timestamp.
/// - `bool` - Whether timing emission is allowed for this request.
/// - `usize` - Maximum custom metrics accepted on this request.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn upsert_timing_state(
    ctx: &mut Context,
    started_at: Instant,
    allowed: bool,
    max_metrics: usize,
) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let existing_opt: Option<&mut ArcAnySendSync> = if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| {
                k.as_str() == ATTR_SERVER_TIMING_STATE_MAP_KEY
            })
            .map(|(_, v): (&String, &mut ArcAnySendSync)| v)
    } else {
        attrs.get_mut(ATTR_SERVER_TIMING_STATE_MAP_KEY)
    };
    if let Some(slot) = existing_opt {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(state) = any_mut.downcast_mut::<ServerTimingState>()
        {
            state.started_at = started_at;
            state.allowed = allowed;
            state.max_metrics = max_metrics;
            state.metrics.clear();
            state.dropped_metrics = 0;
            return;
        }
        *slot = Arc::new(ServerTimingState {
            started_at,
            allowed,
            max_metrics,
            metrics: Vec::new(),
            dropped_metrics: 0,
        });
        return;
    }
    let state: ServerTimingState = ServerTimingState {
        started_at,
        allowed,
        max_metrics,
        metrics: Vec::new(),
        dropped_metrics: 0,
    };
    let _: Option<ArcAnySendSync> =
        attrs.insert(ATTR_SERVER_TIMING_STATE_MAP_KEY.to_owned(), Arc::new(state));
}

/// Mutates the [`ServerTimingState`] attached to `ctx` in place (falling back to cloning if shared) to record one metric.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `&str` - Candidate RFC 7230 metric token name.
/// - `Option<u64>` - Optional duration in microseconds.
/// - `Option<&str>` - Optional human-readable description.
///
/// # Returns
///
/// - `bool` - `true` when the metric was validated and recorded; `false` when no state exists, validation failed, or `max_metrics` was reached.
#[inline]
pub(crate) fn record_metric_on_ctx(
    ctx: &mut Context,
    name: &str,
    duration_micros: Option<u64>,
    description: Option<&str>,
) -> bool {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let slot_opt: Option<&mut ArcAnySendSync> = if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| {
                k.as_str() == ATTR_SERVER_TIMING_STATE_MAP_KEY
            })
            .map(|(_, v): (&String, &mut ArcAnySendSync)| v)
    } else {
        attrs.get_mut(ATTR_SERVER_TIMING_STATE_MAP_KEY)
    };
    let Some(slot) = slot_opt else {
        return false;
    };
    let desc_valid: bool = match description {
        Some(desc) => scan_description_simd(desc) != DescScanKind::Invalid,
        None => true,
    };
    let valid: bool = is_valid_tchar_token(name, MAX_METRIC_NAME_LEN) && desc_valid;
    if let Some(any_mut) = Arc::get_mut(slot)
        && let Some(state) = any_mut.downcast_mut::<ServerTimingState>()
    {
        return push_metric_to_state(state, valid, name, duration_micros, description);
    }
    let Some(cloned) = slot.downcast_ref::<ServerTimingState>().cloned() else {
        return false;
    };
    let mut owned: ServerTimingState = cloned;
    let recorded: bool =
        push_metric_to_state(&mut owned, valid, name, duration_micros, description);
    *slot = Arc::new(owned);
    recorded
}

/// Appends one metric into `state` if `valid` and under `max_metrics`, otherwise increments `dropped_metrics`.
///
/// # Arguments
///
/// - `&mut ServerTimingState` - Mutable per-request timing state.
/// - `bool` - Whether `name` and `description` passed RFC 7230 / SIMD validation.
/// - `&str` - Metric token name.
/// - `Option<u64>` - Optional duration in microseconds.
/// - `Option<&str>` - Optional description text.
///
/// # Returns
///
/// - `bool` - `true` when appended; `false` when dropped.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn push_metric_to_state(
    state: &mut ServerTimingState,
    valid: bool,
    name: &str,
    duration_micros: Option<u64>,
    description: Option<&str>,
) -> bool {
    if !state.allowed {
        return false;
    }
    if !valid || state.metrics.len() >= state.max_metrics {
        state.dropped_metrics += 1;
        return false;
    }
    state.metrics.push(ServerTimingMetric {
        name: name.to_owned(),
        duration_micros,
        description: description.map(str::to_owned),
    });
    true
}

/// Copies `src` bytes into raw destination `base` at `*pos` and advances `*pos`.
///
/// # Arguments
///
/// - `*mut u8` - Destination buffer base pointer with sufficient capacity.
/// - `&mut usize` - Running write offset updated in place.
/// - `&[u8]` - Source byte slice to copy.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) unsafe fn write_bytes_raw(base: *mut u8, pos: &mut usize, src: &[u8]) {
    unsafe {
        copy_nonoverlapping(src.as_ptr(), base.add(*pos), src.len());
    }
    *pos += src.len();
}

/// Formats an unsigned integer `value` as ASCII decimal into `base` at `*pos` using [`DEC_DIGITS_LUT`].
///
/// # Arguments
///
/// - `*mut u8` - Destination buffer base pointer with at least 20 bytes remaining.
/// - `&mut usize` - Running write offset updated in place.
/// - `u64` - Unsigned integer to format.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) unsafe fn write_u64_raw(base: *mut u8, pos: &mut usize, mut value: u64) {
    if value < 10 {
        unsafe {
            base.add(*pos).write(BYTE_ZERO + (value as u8));
        }
        *pos += 1;
        return;
    }
    if value < 100 {
        let pair: usize = (value as usize) * 2;
        unsafe {
            base.add(*pos).write(DEC_DIGITS_LUT[pair]);
            base.add(*pos + 1).write(DEC_DIGITS_LUT[pair + 1]);
        }
        *pos += 2;
        return;
    }
    let mut tmp: [MaybeUninit<u8>; 20] = [MaybeUninit::uninit(); 20];
    let mut idx: usize = 20;
    while value >= 100 {
        let pair: usize = ((value % 100) as usize) * 2;
        value /= 100;
        idx -= 2;
        tmp[idx].write(DEC_DIGITS_LUT[pair]);
        tmp[idx + 1].write(DEC_DIGITS_LUT[pair + 1]);
    }
    if value >= 10 {
        let pair: usize = (value as usize) * 2;
        idx -= 2;
        tmp[idx].write(DEC_DIGITS_LUT[pair]);
        tmp[idx + 1].write(DEC_DIGITS_LUT[pair + 1]);
    } else {
        idx -= 1;
        tmp[idx].write(BYTE_ZERO + (value as u8));
    }
    let n: usize = 20 - idx;
    unsafe {
        copy_nonoverlapping(tmp.as_ptr().add(idx).cast::<u8>(), base.add(*pos), n);
    }
    *pos += n;
}

/// Formats `micros` as fixed-point fractional milliseconds (`0..=3` digits) into `base` at `*pos`.
///
/// Trims trailing fractional zeroes and decimal point for compact W3C `dur` values (for example `12.50` -> `12.5`, `3.00` -> `3`, `0.05` -> `0.05`).
///
/// # Arguments
///
/// - `*mut u8` - Destination buffer base pointer with at least 24 bytes remaining.
/// - `&mut usize` - Running write offset updated in place.
/// - `u64` - Duration in microseconds.
/// - `u8` - Fractional decimal digits (`0..=3`).
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) unsafe fn write_duration_ms_raw(
    base: *mut u8,
    pos: &mut usize,
    micros: u64,
    precision: u8,
) {
    let whole_ms: u64 = micros / 1_000;
    let rem_us: u64 = micros - whole_ms * 1_000;
    unsafe {
        write_u64_raw(base, pos, whole_ms);
    }
    if precision == 0 || rem_us == 0 {
        return;
    }
    let d1: u8 = (rem_us / 100) as u8;
    let rem_low: usize = ((rem_us - u64::from(d1) * 100) as usize) * 2;
    let frac: [u8; 3] = [
        BYTE_ZERO + d1,
        DEC_DIGITS_LUT[rem_low],
        DEC_DIGITS_LUT[rem_low + 1],
    ];
    let mut frac_len: usize = usize::from(precision);
    while frac_len > 0 && frac[frac_len - 1] == BYTE_ZERO {
        frac_len -= 1;
    }
    if frac_len == 0 {
        return;
    }
    unsafe {
        base.add(*pos).write(BYTE_DOT);
        *pos += 1;
        write_bytes_raw(base, pos, &frac[..frac_len]);
    }
    let _: [u8; 3] = frac;
}

/// Writes a formatted `;desc=...` parameter into `base` at `*pos`, quoting and escaping only when needed.
///
/// # Arguments
///
/// - `*mut u8` - Destination buffer base pointer with sufficient capacity (`6 + desc.len() * 2 + 2`).
/// - `&mut usize` - Running write offset updated in place.
/// - `&str` - Validated description text.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) unsafe fn write_desc_param_raw(base: *mut u8, pos: &mut usize, desc: &str) {
    let kind: DescScanKind = scan_description_simd(desc);
    unsafe {
        write_bytes_raw(base, pos, PARAM_DESC_PREFIX);
        match kind {
            DescScanKind::PureToken => {
                write_bytes_raw(base, pos, desc.as_bytes());
            }
            DescScanKind::NeedsQuoting => {
                base.add(*pos).write(BYTE_QUOTE);
                *pos += 1;
                write_bytes_raw(base, pos, desc.as_bytes());
                base.add(*pos).write(BYTE_QUOTE);
                *pos += 1;
            }
            DescScanKind::NeedsEscaping | DescScanKind::Invalid => {
                base.add(*pos).write(BYTE_QUOTE);
                *pos += 1;
                for &b in desc.as_bytes() {
                    if b == BYTE_QUOTE {
                        write_bytes_raw(base, pos, ESC_QUOTE);
                    } else if b == BYTE_BACKSLASH {
                        write_bytes_raw(base, pos, ESC_BACKSLASH);
                    } else {
                        base.add(*pos).write(b);
                        *pos += 1;
                    }
                }
                base.add(*pos).write(BYTE_QUOTE);
                *pos += 1;
            }
        }
    }
}

/// Computes a tight upper bound in bytes for serializing `total` plus `metrics`.
///
/// # Arguments
///
/// - `bool` - Whether the automatic total metric is included.
/// - `&str` - Total metric name.
/// - `Option<&str>` - Optional pre-formatted `;desc=...` suffix for the total metric.
/// - `&[ServerTimingMetric]` - Custom stage metrics to serialize.
///
/// # Returns
///
/// - `usize` - Upper-bound byte capacity sufficient for raw formatting without reallocation.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn estimate_header_capacity(
    include_total: bool,
    total_name: &str,
    total_desc_suffix: Option<&str>,
    metrics: &[ServerTimingMetric],
) -> usize {
    let mut cap: usize = 0;
    if include_total {
        cap +=
            total_name.len() + PARAM_DUR_PREFIX.len() + 24 + total_desc_suffix.map_or(0, str::len);
    }
    for metric in metrics {
        cap += METRIC_SEP.len() + metric.name.len();
        if metric.duration_micros.is_some() {
            cap += PARAM_DUR_PREFIX.len() + 24;
        }
        if let Some(ref desc) = metric.description {
            cap += PARAM_DESC_PREFIX.len() + desc.len() * 2 + 2;
        }
    }
    cap
}

/// Formats all metrics (custom stages + optional automatic total) directly into `base` and returns bytes written.
///
/// # Arguments
///
/// - `*mut u8` - Destination buffer with capacity at least [`estimate_header_capacity`].
/// - `bool` - Whether to include the automatic total metric.
/// - `&str` - Total metric name.
/// - `Option<&str>` - Optional pre-formatted `;desc=...` suffix for total.
/// - `u64` - Total elapsed request duration in microseconds.
/// - `u8` - Millisecond fractional precision digits (`0..=3`).
/// - `&[ServerTimingMetric]` - Custom stage metrics.
///
/// # Returns
///
/// - `usize` - Exact number of UTF-8 ASCII bytes written into `base`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) unsafe fn write_server_timing_header_raw(
    base: *mut u8,
    include_total: bool,
    total_name: &str,
    total_desc_suffix: Option<&str>,
    total_micros: u64,
    precision: u8,
    metrics: &[ServerTimingMetric],
) -> usize {
    let mut pos: usize = 0;
    for metric in metrics {
        if pos > 0 {
            unsafe {
                write_bytes_raw(base, &mut pos, METRIC_SEP);
            }
        }
        unsafe {
            write_bytes_raw(base, &mut pos, metric.name.as_bytes());
        }
        if let Some(micros) = metric.duration_micros {
            unsafe {
                write_bytes_raw(base, &mut pos, PARAM_DUR_PREFIX);
                write_duration_ms_raw(base, &mut pos, micros, precision);
            }
        }
        if let Some(ref desc) = metric.description {
            unsafe {
                write_desc_param_raw(base, &mut pos, desc.as_str());
            }
        }
    }
    if include_total {
        if pos > 0 {
            unsafe {
                write_bytes_raw(base, &mut pos, METRIC_SEP);
            }
        }
        unsafe {
            write_bytes_raw(base, &mut pos, total_name.as_bytes());
            write_bytes_raw(base, &mut pos, PARAM_DUR_PREFIX);
            write_duration_ms_raw(base, &mut pos, total_micros, precision);
            if let Some(suffix) = total_desc_suffix {
                write_bytes_raw(base, &mut pos, suffix.as_bytes());
            }
        }
    }
    pos
}

/// Applies `header_value` onto `response`'s `Server-Timing` header using either `AppendExisting` or `Replace` semantics.
///
/// # Arguments
///
/// - `&mut Response` - Outgoing HTTP response.
/// - `&str` - Newly formatted `Server-Timing` header value.
/// - `ServerTimingHeaderMode` - `AppendExisting` or `Replace`.
/// - `Option<&str>` - Optional frozen `Timing-Allow-Origin` header value to emit simultaneously.
/// - `bool` - Whether existing `Timing-Allow-Origin` headers should be preserved.
///
/// # Returns
///
/// - `bool` - `true` when `Timing-Allow-Origin` was emitted by this call.
#[inline]
pub(crate) fn stamp_response_headers(
    response: &mut Response,
    server_timing_val: &str,
    header_mode: ServerTimingHeaderMode,
    tao_opt: Option<&str>,
    skip_tao_if_present: bool,
) -> bool {
    if response.get_headers().is_empty() {
        if let Some(tao) = tao_opt {
            response.set_headers_batch(&[
                (HEADER_SERVER_TIMING, server_timing_val),
                (HEADER_TIMING_ALLOW_ORIGIN, tao),
            ]);
            return true;
        }
        response.set_header(HEADER_SERVER_TIMING, server_timing_val);
        return false;
    }
    if header_mode == ServerTimingHeaderMode::AppendExisting {
        let headers: &mut ResponseHeaders = response.get_mut_headers();
        let existing_opt: Option<&mut VecDeque<String>> =
            if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
                headers
                    .iter_mut()
                    .find(|(k, _): &(&String, &mut VecDeque<String>)| {
                        k.as_str() == HEADER_SERVER_TIMING
                    })
                    .map(|(_, v): (&String, &mut VecDeque<String>)| v)
            } else {
                headers.get_mut(HEADER_SERVER_TIMING)
            };
        if let Some(values) = existing_opt
            && let Some(last) = values.back_mut()
        {
            let trimmed_empty: bool = last
                .as_bytes()
                .iter()
                .all(|&b: &u8| b == BYTE_SPACE || b == BYTE_TAB);
            if trimmed_empty {
                last.clear();
                last.push_str(server_timing_val);
            } else {
                last.reserve(METRIC_SEP.len() + server_timing_val.len());
                last.push_str(unsafe { from_utf8_unchecked(METRIC_SEP) });
                last.push_str(server_timing_val);
            }
        } else {
            response.set_header(HEADER_SERVER_TIMING, server_timing_val);
        }
    } else {
        let headers: &mut ResponseHeaders = response.get_mut_headers();
        let existing_opt: Option<&mut VecDeque<String>> =
            if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
                headers
                    .iter_mut()
                    .find(|(k, _): &(&String, &mut VecDeque<String>)| {
                        k.as_str() == HEADER_SERVER_TIMING
                    })
                    .map(|(_, v): (&String, &mut VecDeque<String>)| v)
            } else {
                headers.get_mut(HEADER_SERVER_TIMING)
            };
        if let Some(values) = existing_opt
            && let Some(first) = values.front_mut()
        {
            first.clear();
            first.push_str(server_timing_val);
            values.truncate(1);
        } else {
            response.set_header(HEADER_SERVER_TIMING, server_timing_val);
        }
    }
    if let Some(tao) = tao_opt
        && (!skip_tao_if_present
            || !response_has_header(response.get_headers(), HEADER_TIMING_ALLOW_ORIGIN))
    {
        response.set_header(HEADER_TIMING_ALLOW_ORIGIN, tao);
        return true;
    }
    false
}
