use super::*;

/// Returns the calling worker thread's fixed telemetry stripe index in `0..TELEMETRY_STRIPE_COUNT`.
///
/// # Returns
///
/// - `usize` - Thread-local telemetry stripe index.
#[inline]
pub(crate) fn current_telemetry_stripe() -> usize {
    THREAD_TELEMETRY_STRIPE.with(|idx: &usize| *idx)
}

/// Decodes a raw atomic phase discriminant into [`DrainPhase`].
///
/// # Arguments
///
/// - `u8` - Atomic phase discriminant (`0..=3`).
///
/// # Returns
///
/// - `DrainPhase` - Corresponding drain lifecycle phase.
#[inline]
pub(crate) const fn phase_from_u8(raw: u8) -> DrainPhase {
    match raw {
        PHASE_SERVING => DrainPhase::Serving,
        PHASE_SOFT_DRAINING => DrainPhase::SoftDraining,
        PHASE_HARD_DRAINING => DrainPhase::HardDraining,
        _ => DrainPhase::Drained,
    }
}

/// Encodes a [`DrainPhase`] into its compact `u8` atomic representation.
///
/// # Arguments
///
/// - `DrainPhase` - Drain lifecycle phase to encode.
///
/// # Returns
///
/// - `u8` - Atomic discriminant (`0..=3`).
#[inline]
pub(crate) const fn phase_to_u8(phase: DrainPhase) -> u8 {
    match phase {
        DrainPhase::Serving => PHASE_SERVING,
        DrainPhase::SoftDraining => PHASE_SOFT_DRAINING,
        DrainPhase::HardDraining => PHASE_HARD_DRAINING,
        DrainPhase::Drained => PHASE_DRAINED,
    }
}

/// Maps a standard Hyperlane [`Method`] to its 1-bit method bitmask flag (`0` for unknown methods).
///
/// # Arguments
///
/// - `&Method` - HTTP request method.
///
/// # Returns
///
/// - `u16` - Single-bit method flag or `0` for non-standard methods.
#[inline]
pub(crate) const fn method_bit(method: &Method) -> u16 {
    match method {
        Method::Get => METHOD_BIT_GET,
        Method::Head => METHOD_BIT_HEAD,
        Method::Options => METHOD_BIT_OPTIONS,
        Method::Trace => METHOD_BIT_TRACE,
        Method::Post => METHOD_BIT_POST,
        Method::Put => METHOD_BIT_PUT,
        Method::Delete => METHOD_BIT_DELETE,
        Method::Patch => METHOD_BIT_PATCH,
        Method::Connect => METHOD_BIT_CONNECT,
        Method::Unknown(_) => 0,
    }
}

/// Validates an HTTP header name against RFC 9110 `tchar` token syntax and length bounds.
///
/// # Arguments
///
/// - `&str` - Candidate header name.
///
/// # Returns
///
/// - `bool` - `true` when non-empty, within [`MAX_HEADER_LEN`], and composed exclusively of `tchar` bytes.
#[inline]
pub(crate) fn is_valid_header_name(name: &str) -> bool {
    let bytes: &[u8] = name.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_HEADER_LEN {
        return false;
    }
    bytes.iter().all(|&b: &u8| HEADER_TCHAR_LUT[b as usize])
}

/// Validates an HTTP header value or bypass token against control characters and length bounds.
///
/// # Arguments
///
/// - `&str` - Candidate header value or secret token.
///
/// # Returns
///
/// - `bool` - `true` when non-empty, within [`MAX_HEADER_LEN`], and free of CR/LF/NUL/CTL bytes.
#[inline]
pub(crate) fn is_valid_header_value(value: &str) -> bool {
    let bytes: &[u8] = value.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_HEADER_LEN {
        return false;
    }
    bytes
        .iter()
        .all(|&b: &u8| b == BYTE_TAB || (b >= BYTE_SPACE && b != BYTE_DEL))
}

/// Validates and normalizes an exempt path or prefix pattern, stripping trailing slashes except `"/"`.
///
/// # Arguments
///
/// - `&str` - Raw configured path pattern.
///
/// # Returns
///
/// - `Result<Box<str>, GracefulDrainError>` - Normalized path pattern or validation error.
pub(crate) fn normalize_and_validate_path(raw: &str) -> Result<Box<str>, GracefulDrainError> {
    let bytes: &[u8] = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_PATH_LEN || bytes[0] != BYTE_SLASH {
        return Err(GracefulDrainError::InvalidPath(raw.to_owned()));
    }
    for &b in bytes {
        if b <= BYTE_SPACE || b == BYTE_DEL {
            return Err(GracefulDrainError::InvalidPath(raw.to_owned()));
        }
    }
    let trimmed: &str = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        Ok(ROOT_SLASH.into())
    } else {
        Ok(trimmed.into())
    }
}

/// Trims trailing slashes from an incoming request path without allocating while preserving `"/"`.
///
/// # Arguments
///
/// - `&str` - Incoming HTTP request path.
///
/// # Returns
///
/// - `&str` - Normalized path slice.
#[inline]
pub(crate) fn normalize_request_path(path: &str) -> &str {
    let trimmed: &str = path.trim_end_matches('/');
    if trimmed.is_empty() {
        ROOT_SLASH
    } else {
        trimmed
    }
}

/// Builds a 256-bit first-segment byte prefilter mask over byte 1 of all exact paths and prefixes.
///
/// # Arguments
///
/// - `&[Box<str>]` - Normalized exact exempt paths.
/// - `&[Box<str>]` - Normalized exempt prefixes.
///
/// # Returns
///
/// - `PathMaskAndRoot` - `(mask, has_root_entry)` prefilter tuple.
pub(crate) fn build_exempt_mask(exact: &[Box<str>], prefixes: &[Box<str>]) -> PathMaskAndRoot {
    let mut mask: [u64; 4] = [0u64; 4];
    let mut has_root: bool = false;
    for item in exact.iter().chain(prefixes.iter()) {
        let bytes: &[u8] = item.as_bytes();
        if bytes.len() <= 1 {
            has_root = true;
        } else {
            let b: u8 = bytes[1];
            let word: usize = (b >> 6) as usize;
            let bit: u32 = u32::from(b & 63);
            mask[word] |= 1u64 << bit;
        }
    }
    (mask, has_root)
}

/// Tests whether a normalized request path can possibly match any configured exempt path or prefix.
///
/// # Arguments
///
/// - `&str` - Normalized request path.
/// - `&[u64; 4]` - 256-bit prefilter mask over byte 1 of configured paths.
/// - `bool` - Whether a root `"/"` entry is configured.
///
/// # Returns
///
/// - `bool` - `true` when the path passes the 1-cycle prefilter check.
#[inline]
pub(crate) fn exempt_mask_may_match(path: &str, mask: &[u64; 4], has_root: bool) -> bool {
    if has_root {
        return true;
    }
    let bytes: &[u8] = path.as_bytes();
    if bytes.len() <= 1 {
        return false;
    }
    let b: u8 = bytes[1];
    let word: usize = (b >> 6) as usize;
    let bit: u32 = u32::from(b & 63);
    ((mask[word] >> bit) & 1) != 0
}

/// Reports whether a normalized request `path` matches a segment-bounded normalized `prefix`.
///
/// # Arguments
///
/// - `&str` - Normalized request path.
/// - `&str` - Normalized exempt prefix.
///
/// # Returns
///
/// - `bool` - `true` when `prefix == "/"`, `path == prefix`, or `path` starts with `prefix/`.
#[inline]
pub(crate) fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    if prefix == ROOT_SLASH {
        return true;
    }
    let p_bytes: &[u8] = path.as_bytes();
    let pref_bytes: &[u8] = prefix.as_bytes();
    if p_bytes.len() < pref_bytes.len() {
        return false;
    }
    if &p_bytes[..pref_bytes.len()] != pref_bytes {
        return false;
    }
    p_bytes.len() == pref_bytes.len() || p_bytes[pref_bytes.len()] == BYTE_SLASH
}

/// Compiles normalized exact exempt paths into either a flat linear slice or an `XxHash3_64` set.
///
/// # Arguments
///
/// - `Vec<Box<str>>` - Deduplicated normalized exact exempt paths.
///
/// # Returns
///
/// - `CompiledExactExempts` - Linear small slice or hashed lookup set.
pub(crate) fn compile_exact_exempts(exact: Vec<Box<str>>) -> CompiledExactExempts {
    if exact.len() <= LINEAR_SET_THRESHOLD {
        return (exact.into_boxed_slice(), None);
    }
    let mut set: HashSetXxHash3_64<String> = HashSetXxHash3_64::default();
    set.reserve(exact.len());
    for item in exact {
        let _: bool = set.insert(item.into_string());
    }
    (Box::default(), Some(set))
}

/// Performs constant-time byte-slice equality using 8-byte word XOR accumulation and tail folding.
///
/// # Arguments
///
/// - `&[u8]` - First byte slice.
/// - `&[u8]` - Second byte slice.
///
/// # Returns
///
/// - `bool` - `true` when both slices have equal length and identical contents.
#[inline]
pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let (a_chunks, a_rem): (&[[u8; 8]], &[u8]) = a.as_chunks::<8>();
    let (b_chunks, b_rem): (&[[u8; 8]], &[u8]) = b.as_chunks::<8>();
    let mut diff_wide: u64 = 0u64;
    for (ca, cb) in a_chunks.iter().zip(b_chunks.iter()) {
        diff_wide |= u64::from_ne_bytes(*ca) ^ u64::from_ne_bytes(*cb);
    }
    let mut diff_tail: u8 = 0u8;
    for (&xa, &xb) in a_rem.iter().zip(b_rem.iter()) {
        diff_tail |= xa ^ xb;
    }
    diff_wide == 0 && diff_tail == 0
}

/// Packs `(phase, epoch)` into a single 64-bit atomic word `(epoch << 2) | (phase & 3)`.
///
/// # Arguments
///
/// - `u8` - Phase discriminant (`0..=3`).
/// - `u64` - Monotonic transition epoch.
///
/// # Returns
///
/// - `u64` - Packed `(phase, epoch)` word.
#[inline(always)]
pub(crate) const fn pack_phase_epoch(phase: u8, epoch: u64) -> u64 {
    (epoch << PACKED_EPOCH_SHIFT) | (phase as u64 & PACKED_PHASE_MASK)
}

/// Looks up the most recent value for a lowercase header name without hashing small request maps.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Incoming request headers map.
/// - `&str` - Pre-lowercased target header name.
///
/// # Returns
///
/// - `Option<&'a str>` - Last header value slice when present and non-empty.
#[inline]
pub(crate) fn find_req_header_back<'a>(
    headers: &'a RequestHeaders,
    lower_key: &str,
) -> Option<&'a str> {
    if headers.is_empty() {
        return None;
    }
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        let key_len: usize = lower_key.len();
        for (k, values) in headers.iter() {
            if k.len() == key_len && k.eq_ignore_ascii_case(lower_key) {
                return values.back().map(String::as_str);
            }
        }
        return None;
    }
    headers
        .get(lower_key)
        .and_then(|values: &VecDeque<String>| values.back().map(String::as_str))
}

/// Inserts or updates a response header value in place without allocating a fresh key on overwrite.
///
/// # Arguments
///
/// - `&mut ResponseHeaders` - Destination response headers map.
/// - `&str` - Canonical lowercase header name.
/// - `&str` - Pre-frozen header value string.
#[cfg(test)]
#[inline]
pub(crate) fn set_resp_header_in_place(headers: &mut ResponseHeaders, name: &str, value: &str) {
    let existing: Option<&mut VecDeque<String>> = if headers.is_empty() {
        None
    } else if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        let nlen: usize = name.len();
        let mut hit: Option<&mut VecDeque<String>> = None;
        for (k, v) in headers.iter_mut() {
            if k.len() == nlen && k.as_str() == name {
                hit = Some(v);
                break;
            }
        }
        hit
    } else {
        headers.get_mut(name)
    };
    if let Some(values) = existing {
        if values.len() == 1 && values[0].as_str() == value {
            return;
        }
        values.clear();
        values.push_back(value.to_owned());
        return;
    }
    let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
    deque.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = headers.insert(name.to_owned(), deque);
}

/// Stamps up to 3 drain response headers in a single pass on compact maps, reusing slot buffers in place.
///
/// # Arguments
///
/// - `&mut ResponseHeaders` - Destination response headers map.
/// - `&[(&str, &str)]` - Canonical lowercase `(name, value)` pairs (`len <= 3`).
#[inline]
pub(crate) fn write_drain_response_headers(headers: &mut ResponseHeaders, pairs: &[(&str, &str)]) {
    let mut found_mask: u8 = 0;
    if !headers.is_empty() {
        if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
            for (k, values) in headers.iter_mut() {
                let ks: &str = k.as_str();
                for (idx, &(name, value)) in pairs.iter().enumerate() {
                    let bit: u8 = 1u8 << idx;
                    if (found_mask & bit) == 0 && ks.len() == name.len() && ks == name {
                        found_mask |= bit;
                        if values.len() == 1 {
                            if values[0].as_str() != value {
                                values[0].clear();
                                values[0].push_str(value);
                            }
                        } else {
                            values.clear();
                            values.push_back(value.to_owned());
                        }
                        break;
                    }
                }
            }
        } else {
            for (idx, &(name, value)) in pairs.iter().enumerate() {
                if let Some(values) = headers.get_mut(name) {
                    found_mask |= 1u8 << idx;
                    if values.len() == 1 {
                        if values[0].as_str() != value {
                            values[0].clear();
                            values[0].push_str(value);
                        }
                    } else {
                        values.clear();
                        values.push_back(value.to_owned());
                    }
                }
            }
        }
    }
    for (idx, &(name, value)) in pairs.iter().enumerate() {
        if (found_mask & (1u8 << idx)) == 0 {
            let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
            deque.push_back(value.to_owned());
            let _: Option<VecDeque<String>> = headers.insert(name.to_owned(), deque);
        }
    }
}

/// Finds a mutable attribute slot by key using linear scan on small maps to avoid SipHash overhead.
///
/// # Arguments
///
/// - `&'a mut HashMap<String, ArcAnySendSync>` - Context attributes map.
/// - `&str` - Exact map key to search.
///
/// # Returns
///
/// - `Option<&'a mut ArcAnySendSync>` - Mutable reference to the stored attribute slot when present.
#[inline]
pub(crate) fn find_attr_slot_mut<'a>(
    attrs: &'a mut HashMap<String, ArcAnySendSync>,
    key: &str,
) -> Option<&'a mut ArcAnySendSync> {
    if attrs.is_empty() {
        return None;
    }
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, v) in attrs.iter_mut() {
            if k.as_str() == key {
                return Some(v);
            }
        }
        return None;
    }
    attrs.get_mut(key)
}

/// Updates the stored [`GracefulDrainSummary`] in `ctx` in a single map lookup during response finalization.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane context.
/// - `bool` - Whether `Connection: close` is applicable when draining.
/// - `bool` - Whether the live engine phase is currently draining.
///
/// # Returns
///
/// - `Option<(GracefulDrainSummary, bool)>` - `(updated_summary, was_in_flight_tracked)` when present.
#[inline]
pub(crate) fn finalize_summary_in_place(
    ctx: &mut Context,
    can_apply_close: bool,
    live_draining: bool,
) -> Option<(GracefulDrainSummary, bool)> {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let slot: &mut ArcAnySendSync = find_attr_slot_mut(attrs, ATTR_SUMMARY_MAP_KEY)?;
    if let Some(any_mut) = Arc::get_mut(slot)
        && let Some(existing) = any_mut.downcast_mut::<GracefulDrainSummary>()
    {
        let was_tracked: bool = existing.in_flight_tracked;
        existing.in_flight_tracked = false;
        let draining_now: bool = existing.phase.is_draining() || live_draining;
        if can_apply_close && draining_now {
            existing.connection_close_applied = true;
        }
        return Some((*existing, was_tracked));
    }
    let mut copied: GracefulDrainSummary = *slot.downcast_ref::<GracefulDrainSummary>()?;
    let was_tracked: bool = copied.in_flight_tracked;
    copied.in_flight_tracked = false;
    let draining_now: bool = copied.phase.is_draining() || live_draining;
    if can_apply_close && draining_now {
        copied.connection_close_applied = true;
    }
    *slot = Arc::new(copied);
    Some((copied, was_tracked))
}

/// Writes or reuses the per-request [`GracefulDrainSummary`] in `ctx` with zero keep-alive allocation.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane context.
/// - `GracefulDrainSummary` - Evaluation summary to record.
#[inline]
pub(crate) fn write_summary_reusing_slot(ctx: &mut Context, summary: GracefulDrainSummary) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if let Some(slot) = find_attr_slot_mut(attrs, ATTR_SUMMARY_MAP_KEY) {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<GracefulDrainSummary>()
        {
            *existing = summary;
            return;
        }
        *slot = Arc::new(summary);
        return;
    }
    let _: Option<ArcAnySendSync> =
        attrs.insert(ATTR_SUMMARY_MAP_KEY.to_owned(), Arc::new(summary));
}

/// Reads the current [`GracefulDrainSummary`] from `ctx` without allocating.
///
/// # Arguments
///
/// - `&Context` - Active Hyperlane context.
///
/// # Returns
///
/// - `Option<GracefulDrainSummary>` - Recorded summary when present.
#[inline]
pub(crate) fn read_summary_fast(ctx: &Context) -> Option<GracefulDrainSummary> {
    let attrs: &HashMap<String, ArcAnySendSync> = ctx.get_attributes();
    if attrs.is_empty() {
        return None;
    }
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, v) in attrs.iter() {
            if k.as_str() == ATTR_SUMMARY_MAP_KEY {
                return v.downcast_ref::<GracefulDrainSummary>().copied();
            }
        }
        return None;
    }
    attrs
        .get(ATTR_SUMMARY_MAP_KEY)
        .and_then(|v: &ArcAnySendSync| v.downcast_ref::<GracefulDrainSummary>().copied())
}

/// Stages a pending hard-drain or drained rejection in `ctx` for async wire flushing, reusing the slot on keep-alive.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane context.
/// - `DrainPhase` - Rejection phase (`HardDraining` or `Drained`).
#[inline]
pub(crate) fn stage_pending_reject(ctx: &mut Context, phase: DrainPhase) {
    let next_slot: GracefulDrainSlot = GracefulDrainSlot {
        reject_phase: phase,
        reject_pending: true,
    };
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if let Some(slot) = find_attr_slot_mut(attrs, ATTR_SLOT_MAP_KEY) {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<GracefulDrainSlot>()
        {
            *existing = next_slot;
            return;
        }
        *slot = Arc::new(next_slot);
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(ATTR_SLOT_MAP_KEY.to_owned(), Arc::new(next_slot));
}

/// Consumes any pending rejection staged by [`GracefulDrainRequestHook::try_handle_sync`], retaining the slot for keep-alive reuse.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane context.
///
/// # Returns
///
/// - `Option<DrainPhase>` - Staged rejection phase when pending, or `None`.
#[inline]
pub(crate) fn take_pending_reject(ctx: &mut Context) -> Option<DrainPhase> {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let slot: &mut ArcAnySendSync = find_attr_slot_mut(attrs, ATTR_SLOT_MAP_KEY)?;
    if let Some(any_mut) = Arc::get_mut(slot)
        && let Some(existing) = any_mut.downcast_mut::<GracefulDrainSlot>()
    {
        if !existing.reject_pending {
            return None;
        }
        existing.reject_pending = false;
        return Some(existing.reject_phase);
    }
    let copied: GracefulDrainSlot = *slot.downcast_ref::<GracefulDrainSlot>()?;
    if !copied.reject_pending {
        return None;
    }
    *slot = Arc::new(GracefulDrainSlot {
        reject_phase: copied.reject_phase,
        reject_pending: false,
    });
    Some(copied.reject_phase)
}

/// Prebuilds frozen canonical HTTP/1.1 rejection wire frames (full body and `HEAD`) for a drain phase.
///
/// # Arguments
///
/// - `&GracefulDrainConfig` - Validated graceful drain configuration.
/// - `&str` - Preformatted `Retry-After` decimal header value.
/// - `DrainPhase` - Target rejection phase (`HardDraining` or `Drained`).
/// - `DrainOutcome` - Diagnostic outcome label corresponding to `phase`.
///
/// # Returns
///
/// - `FrozenWirePair` - `(full_body_wire, head_empty_body_wire)`.
pub(crate) fn build_frozen_reject_wire(
    config: &GracefulDrainConfig,
    retry_after: &str,
    phase: DrainPhase,
    outcome: DrainOutcome,
) -> FrozenWirePair {
    let body: &[u8] = config.get_reject_body().as_slice();
    let mut resp: Response = Response::default();
    let _: &mut Response = resp
        .set_status_code(config.get_hard_drain_status())
        .set_header(RETRY_AFTER, retry_after)
        .set_header(CONTENT_TYPE, config.get_reject_content_type().as_str())
        .set_body(body);
    if config.get_soft_drain_add_connection_close() {
        let _: &mut Response = resp.set_header(CONNECTION, VALUE_CONNECTION_CLOSE);
    }
    if config.get_emit_drain_state_header() {
        let _: &mut Response = resp.set_header(HEADER_X_DRAIN_STATE, phase.as_str());
    }
    if config.get_emit_diagnostic_header() {
        let _: &mut Response = resp.set_header(HEADER_X_GRACEFUL_DRAIN, outcome.as_str());
    }
    let full_bytes: Vec<u8> = resp.build();
    let head_len: usize = full_bytes.len().saturating_sub(body.len());
    let head_bytes: Box<[u8]> = full_bytes[..head_len].into();
    (full_bytes.into_boxed_slice(), head_bytes)
}
