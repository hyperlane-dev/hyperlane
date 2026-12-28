use super::*;

/// Returns the current worker thread's telemetry stripe index (`0..32`).
///
/// # Returns
///
/// - `usize` - Thread-local telemetry stripe index.
#[inline(always)]
pub(crate) fn current_stripe_index() -> usize {
    TELEMETRY_STRIPE_INDEX.with(|idx: &usize| *idx)
}

/// Maps an HTTP [`Method`] to its single-bit [`METHOD_BIT_*`] mask.
///
/// # Arguments
///
/// - `&Method` - Request HTTP method.
///
/// # Returns
///
/// - `u16` - Single-bit mask corresponding to `method`.
#[inline(always)]
pub(crate) fn method_to_bit(method: &Method) -> u16 {
    match method {
        Method::Get => METHOD_BIT_GET,
        Method::Post => METHOD_BIT_POST,
        Method::Put => METHOD_BIT_PUT,
        Method::Delete => METHOD_BIT_DELETE,
        Method::Patch => METHOD_BIT_PATCH,
        Method::Head => METHOD_BIT_HEAD,
        Method::Options => METHOD_BIT_OPTIONS,
        Method::Connect => METHOD_BIT_CONNECT,
        Method::Trace => METHOD_BIT_TRACE,
        Method::Unknown(_) => METHOD_BIT_OTHER,
    }
}

/// Maps a [`VersionSource`] variant to its compact array slot index (`0..VERSION_SOURCE_SLOTS`).
///
/// # Arguments
///
/// - `VersionSource` - Resolution source variant.
///
/// # Returns
///
/// - `usize` - Slot index in `0..VERSION_SOURCE_SLOTS`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn version_source_slot(source: VersionSource) -> usize {
    match source {
        VersionSource::PathPrefix => 0,
        VersionSource::Header => 1,
        VersionSource::AcceptMediaType => 2,
        VersionSource::QueryParam => 3,
        VersionSource::DefaultFallback => 4,
    }
}

/// Builds the 5 pre-allocated canonical `Context` attribute slots for a compiled version policy.
///
/// # Arguments
///
/// - `&str` - Canonical version identifier.
/// - `CompiledLifecycleKind` - Compiled lifecycle kind.
/// - `usize` - Index into `ApiVersionEngineInner::policies`.
///
/// # Returns
///
/// - `[ArcAnySendSync; VERSION_SOURCE_SLOTS]` - Pre-allocated `Arc<ResolvedApiVersion>` slots.
pub(crate) fn build_canonical_attr_slots(
    canonical_version: &str,
    kind: CompiledLifecycleKind,
    policy_index: usize,
) -> [ArcAnySendSync; VERSION_SOURCE_SLOTS] {
    let sources: [VersionSource; VERSION_SOURCE_SLOTS] = [
        VersionSource::PathPrefix,
        VersionSource::Header,
        VersionSource::AcceptMediaType,
        VersionSource::QueryParam,
        VersionSource::DefaultFallback,
    ];
    let is_deprecated: bool = kind == CompiledLifecycleKind::Deprecated;
    let is_sunset: bool = kind == CompiledLifecycleKind::Sunset;
    from_fn(|i: usize| {
        let slot: ArcAnySendSync = Arc::new(ResolvedApiVersion {
            canonical_version: canonical_version.to_owned(),
            matched_token: canonical_version.to_owned(),
            source: sources[i],
            is_deprecated,
            is_sunset,
            policy_index,
        });
        slot
    })
}

/// Stores an [`ArcAnySendSync`] attribute inside `ctx`, reusing the existing keep-alive key slot when present.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `&str` - Preformatted `Context` attributes map key.
/// - `ArcAnySendSync` - Attribute value handle.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_context_attr_reusing_slot(
    ctx: &mut Context,
    map_key: &str,
    value: ArcAnySendSync,
) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let existing_slot: Option<&mut ArcAnySendSync> = if attrs.is_empty() {
        None
    } else if attrs.capacity() <= SMALL_MAP_CAPACITY_LIMIT {
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| k.as_str() == map_key)
            .map(|(_, v): (&String, &mut ArcAnySendSync)| v)
    } else {
        attrs.get_mut(map_key)
    };
    if let Some(slot) = existing_slot {
        *slot = value;
    } else {
        let _: Option<ArcAnySendSync> = attrs.insert(map_key.to_owned(), value);
    }
}

/// Inserts or replaces a single request header entry in `headers`, reusing existing slot capacity on keep-alive.
///
/// # Arguments
///
/// - `&mut RequestHeaders` - Target request headers map.
/// - `&str` - Lowercase header name.
/// - `&str` - Header value string.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_request_header_reusing_slot(
    headers: &mut RequestHeaders,
    name: &str,
    value: &str,
) {
    let existing_opt: Option<&mut VecDeque<String>> = if headers.is_empty() {
        None
    } else if headers.capacity() <= SMALL_MAP_CAPACITY_LIMIT {
        headers
            .iter_mut()
            .find(|(k, _): &(&String, &mut VecDeque<String>)| k.as_str() == name)
            .map(|(_, v): (&String, &mut VecDeque<String>)| v)
    } else {
        headers.get_mut(name)
    };
    if let Some(existing) = existing_opt {
        if let Some(slot) = existing.front_mut() {
            if slot.as_str() != value {
                slot.clear();
                slot.push_str(value);
            }
            existing.truncate(1);
        } else {
            existing.push_back(value.to_owned());
        }
        return;
    }
    let mut vals: VecDeque<String> = VecDeque::with_capacity(1);
    vals.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = headers.insert(name.to_owned(), vals);
}

/// Trims leading and trailing ASCII optional whitespace (`' '` and `'\t'`) from `input`.
///
/// # Arguments
///
/// - `&str` - Candidate header slice.
///
/// # Returns
///
/// - `&str` - Trimmed ASCII slice.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn trim_ascii_ows(input: &str) -> &str {
    let bytes: &[u8] = input.as_bytes();
    let mut start: usize = 0;
    let mut end: usize = bytes.len();
    while start < end && (bytes[start] == BYTE_SPACE || bytes[start] == BYTE_TAB) {
        start += 1;
    }
    while end > start && (bytes[end - 1] == BYTE_SPACE || bytes[end - 1] == BYTE_TAB) {
        end -= 1;
    }
    &input[start..end]
}

/// Validates that `bytes` is a non-empty RFC 9110 HTTP token within `max_len` using 16-byte SIMD fast validation.
///
/// # Arguments
///
/// - `&[u8]` - Candidate token bytes.
/// - `usize` - Maximum permitted byte length.
///
/// # Returns
///
/// - `bool` - `true` when non-empty, within `max_len`, and every byte is a valid RFC 9110 token byte.
#[inline(always)]
pub(crate) fn is_valid_token(bytes: &[u8], max_len: usize) -> bool {
    let len: usize = bytes.len();
    if len == 0 || len > max_len {
        return false;
    }
    let mut i: usize = 0;
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on aarch64 and every 16-byte load stays within `0..len`.
        unsafe {
            let hi_lut: uint8x16_t = vld1q_u8(HTTP_TOKEN_HI_LUT_NEON.as_ptr());
            let lo_lut: uint8x16_t = vld1q_u8(HTTP_TOKEN_LO_LUT_NEON.as_ptr());
            let mask_lo: uint8x16_t = vdupq_n_u8(0x0F);
            while i + 16 < len {
                let c: uint8x16_t = vld1q_u8(ptr.add(i));
                let ok: uint8x16_t = vandq_u8(
                    vqtbl1q_u8(hi_lut, vshrq_n_u8::<4>(c)),
                    vqtbl1q_u8(lo_lut, vandq_u8(c, mask_lo)),
                );
                if vminvq_u8(ok) == 0 {
                    return false;
                }
                i += 16;
            }
            let c: uint8x16_t = vld1q_u8(ptr.add(len - 16));
            let ok: uint8x16_t = vandq_u8(
                vqtbl1q_u8(hi_lut, vshrq_n_u8::<4>(c)),
                vqtbl1q_u8(lo_lut, vandq_u8(c, mask_lo)),
            );
            return vminvq_u8(ok) != 0;
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on x86_64 and every 16-byte load stays within `0..len`.
        unsafe {
            let v_a_m1: __m128i = _mm_set1_epi8((b'a' - 1) as i8);
            let v_z_p1: __m128i = _mm_set1_epi8((b'z' + 1) as i8);
            let v_ca_m1: __m128i = _mm_set1_epi8((b'A' - 1) as i8);
            let v_cz_p1: __m128i = _mm_set1_epi8((b'Z' + 1) as i8);
            let v_0_m1: __m128i = _mm_set1_epi8((b'0' - 1) as i8);
            let v_9_p1: __m128i = _mm_set1_epi8((b'9' + 1) as i8);
            let v_dash: __m128i = _mm_set1_epi8(b'-' as i8);
            let v_under: __m128i = _mm_set1_epi8(b'_' as i8);
            let v_dot: __m128i = _mm_set1_epi8(b'.' as i8);
            while i + 16 <= len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(i).cast::<__m128i>());
                let ok_lo: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(chunk, v_a_m1), _mm_cmplt_epi8(chunk, v_z_p1));
                let ok_hi: __m128i = _mm_and_si128(
                    _mm_cmpgt_epi8(chunk, v_ca_m1),
                    _mm_cmplt_epi8(chunk, v_cz_p1),
                );
                let ok_dg: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(chunk, v_0_m1), _mm_cmplt_epi8(chunk, v_9_p1));
                let ok_pn: __m128i = _mm_or_si128(
                    _mm_or_si128(
                        _mm_cmpeq_epi8(chunk, v_dash),
                        _mm_cmpeq_epi8(chunk, v_under),
                    ),
                    _mm_cmpeq_epi8(chunk, v_dot),
                );
                let ok: __m128i =
                    _mm_or_si128(_mm_or_si128(ok_lo, ok_hi), _mm_or_si128(ok_dg, ok_pn));
                if _mm_movemask_epi8(ok) != 0xFFFF {
                    let mut k: usize = 0;
                    while k < 16 {
                        if !HTTP_TOKEN_LUT[bytes[i + k] as usize] {
                            return false;
                        }
                        k += 1;
                    }
                }
                i += 16;
            }
        }
    }
    while i < len {
        if !HTTP_TOKEN_LUT[bytes[i] as usize] {
            return false;
        }
        i += 1;
    }
    true
}

/// Checks whether `bytes` contains forbidden HTTP header control bytes (`< 0x20` except HTAB, or `0x7F`)
/// using 16-byte NEON/SSE2 SIMD chunks with overlapping tail, an 8-byte SWAR fast path, and a scalar tail.
///
/// # Arguments
///
/// - `&[u8]` - Candidate HTTP header value bytes.
///
/// # Returns
///
/// - `bool` - `true` when any disallowed control byte is present.
#[inline(always)]
pub(crate) fn has_invalid_header_bytes(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    let mut i: usize = 0;
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64` and every 16-byte load stays within `0..len`.
        unsafe {
            let v_space: uint8x16_t = vdupq_n_u8(0x20);
            let v_tab: uint8x16_t = vdupq_n_u8(b'\t');
            let v_del: uint8x16_t = vdupq_n_u8(0x7F);
            while i + 16 < len {
                let v: uint8x16_t = vld1q_u8(ptr.add(i));
                let low_ctl: uint8x16_t = vbicq_u8(vcltq_u8(v, v_space), vceqq_u8(v, v_tab));
                let bad: uint8x16_t = vorrq_u8(low_ctl, vceqq_u8(v, v_del));
                if vmaxvq_u8(bad) != 0 {
                    return true;
                }
                i += 16;
            }
            let v: uint8x16_t = vld1q_u8(ptr.add(len - 16));
            let low_ctl: uint8x16_t = vbicq_u8(vcltq_u8(v, v_space), vceqq_u8(v, v_tab));
            let bad: uint8x16_t = vorrq_u8(low_ctl, vceqq_u8(v, v_del));
            return vmaxvq_u8(bad) != 0;
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64` and every 16-byte load stays within `0..len`.
        unsafe {
            let v_neg1: __m128i = _mm_set1_epi8(-1);
            let v_space: __m128i = _mm_set1_epi8(0x20);
            let v_tab: __m128i = _mm_set1_epi8(b'\t' as i8);
            let v_del: __m128i = _mm_set1_epi8(0x7F);
            while i + 16 < len {
                let v: __m128i = _mm_loadu_si128(ptr.add(i).cast::<__m128i>());
                let non_neg: __m128i = _mm_cmplt_epi8(v_neg1, v);
                let lt_space: __m128i = _mm_and_si128(non_neg, _mm_cmplt_epi8(v, v_space));
                let low_ctl: __m128i = _mm_andnot_si128(_mm_cmpeq_epi8(v, v_tab), lt_space);
                let bad: __m128i = _mm_or_si128(low_ctl, _mm_cmpeq_epi8(v, v_del));
                if _mm_movemask_epi8(bad) != 0 {
                    return true;
                }
                i += 16;
            }
            let v: __m128i = _mm_loadu_si128(ptr.add(len - 16).cast::<__m128i>());
            let non_neg: __m128i = _mm_cmplt_epi8(v_neg1, v);
            let lt_space: __m128i = _mm_and_si128(non_neg, _mm_cmplt_epi8(v, v_space));
            let low_ctl: __m128i = _mm_andnot_si128(_mm_cmpeq_epi8(v, v_tab), lt_space);
            let bad: __m128i = _mm_or_si128(low_ctl, _mm_cmpeq_epi8(v, v_del));
            return _mm_movemask_epi8(bad) != 0;
        }
    }
    while i + 8 <= len {
        let word: u64 = u64::from_ne_bytes([
            bytes[i],
            bytes[i + 1],
            bytes[i + 2],
            bytes[i + 3],
            bytes[i + 4],
            bytes[i + 5],
            bytes[i + 6],
            bytes[i + 7],
        ]);
        let lt_space: u64 = word.wrapping_sub(SWAR_SPACES) & !word & SWAR_HI_BITS;
        let del_xor: u64 = word ^ SWAR_DEL;
        let is_del: u64 = del_xor.wrapping_sub(SWAR_ONES) & !del_xor & SWAR_HI_BITS;
        if (lt_space | is_del) != 0 {
            break;
        }
        i += 8;
    }
    while i < len {
        let b: u8 = bytes[i];
        if (b < 0x20 && b != b'\t') || b == 0x7F {
            return true;
        }
        i += 1;
    }
    false
}

/// Borrows the values queue for lowercase `lower_name` from `headers`, avoiding SipHash on compact maps.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Incoming request header map.
/// - `&str` - Lowercase header name.
///
/// # Returns
///
/// - `Option<&'a VecDeque<String>>` - Borrowed header values when present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_request_header_values<'a>(
    headers: &'a RequestHeaders,
    lower_name: &str,
) -> Option<&'a VecDeque<String>> {
    if headers.is_empty() {
        return None;
    }
    if headers.capacity() <= SMALL_MAP_CAPACITY_LIMIT {
        for (k, vals) in headers.iter() {
            if k.as_str() == lower_name {
                return Some(vals);
            }
        }
        return None;
    }
    headers.get(lower_name)
}

/// Computes a 0..256 prefilter bit index for a normalized `/`-anchored path (`len >= min_len`).
///
/// # Arguments
///
/// - `&[u8]` - Normalized path bytes.
/// - `usize` - Minimum non-root length (`>= 2`).
///
/// # Returns
///
/// - `usize` - Bit index in `0..256`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn path_filter_bit(bytes: &[u8], min_len: usize) -> usize {
    if min_len >= 3 {
        (usize::from(bytes[1])
            .wrapping_mul(31)
            .wrapping_add(usize::from(bytes[2])))
            & 0xFF
    } else {
        usize::from(bytes[1])
    }
}

/// Borrows the first value of a query parameter from `querys`, avoiding hashing on compact maps.
///
/// # Arguments
///
/// - `&'a RequestQuerys` - Request query parameter map.
/// - `&str` - Query parameter name.
///
/// # Returns
///
/// - `Option<&'a str>` - First parameter value slice if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_query_param_front<'a>(
    querys: &'a RequestQuerys,
    param_name: &str,
) -> Option<&'a str> {
    if querys.is_empty() {
        return None;
    }
    if querys.capacity() <= SMALL_MAP_CAPACITY_LIMIT {
        for (k, vals) in querys.iter() {
            if k.as_str() == param_name {
                return vals.front().map(String::as_str);
            }
        }
        return None;
    }
    querys
        .get(param_name)
        .and_then(|vals: &VecDeque<String>| vals.front())
        .map(String::as_str)
}

/// Borrows the resolved [`ResolvedApiVersion`] from `ctx`, avoiding SipHash on compact attribute maps.
///
/// # Arguments
///
/// - `&Context` - Active Hyperlane request context.
///
/// # Returns
///
/// - `Option<&ResolvedApiVersion>` - Borrowed resolved version metadata if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_resolved_attr_ref(ctx: &Context) -> Option<&ResolvedApiVersion> {
    let attrs: &HashMap<String, ArcAnySendSync> = ctx.get_attributes();
    if attrs.is_empty() {
        return None;
    }
    let slot: &ArcAnySendSync = if attrs.capacity() <= SMALL_MAP_CAPACITY_LIMIT {
        attrs
            .iter()
            .find(|(k, _): &(&String, &ArcAnySendSync)| k.as_str() == ATTR_API_VERSION_MAP_KEY)
            .map(|(_, v): (&String, &ArcAnySendSync)| v)?
    } else {
        attrs.get(ATTR_API_VERSION_MAP_KEY)?
    };
    slot.downcast_ref::<ResolvedApiVersion>()
}

/// Scans `bytes` for the first `;`, `,`, or invalid control byte (`< 0x20` except HTAB, or `0x7F`) in one SIMD pass.
///
/// # Arguments
///
/// - `&[u8]` - Slice inside an RFC 9110 `Accept` header value.
///
/// # Returns
///
/// - `Option<usize>` - `Some(offset)` of first `;` or `,` (or `bytes.len()`), or `None` if an invalid control byte appeared first.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_accept_delim_validated(bytes: &[u8]) -> Option<usize> {
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: NEON is mandatory on aarch64 and every 16-byte load stays within `0..len`.
            unsafe {
                let v_semi: uint8x16_t = vdupq_n_u8(b';');
                let v_comma: uint8x16_t = vdupq_n_u8(b',');
                let v_space: uint8x16_t = vdupq_n_u8(BYTE_SPACE);
                let v_tab: uint8x16_t = vdupq_n_u8(BYTE_TAB);
                let v_del: uint8x16_t = vdupq_n_u8(BYTE_DEL);
                let mut i: usize = 0;
                while i + 16 < len {
                    let v: uint8x16_t = vld1q_u8(ptr.add(i));
                    let delim: uint8x16_t = vorrq_u8(vceqq_u8(v, v_semi), vceqq_u8(v, v_comma));
                    let ctl: uint8x16_t = vorrq_u8(
                        vbicq_u8(vcltq_u8(v, v_space), vceqq_u8(v, v_tab)),
                        vceqq_u8(v, v_del),
                    );
                    let hit: uint8x16_t = vorrq_u8(delim, ctl);
                    if vmaxvq_u8(hit) != 0 {
                        let bits: u64 = vget_lane_u64::<0>(vreinterpret_u64_u8(vshrn_n_u16::<4>(
                            vreinterpretq_u16_u8(hit),
                        )));
                        let pos: usize = i + ((bits.trailing_zeros() as usize) >> 2);
                        let b: u8 = bytes[pos];
                        if b == b';' || b == b',' {
                            return Some(pos);
                        }
                        return None;
                    }
                    i += 16;
                }
                let tail_start: usize = len - 16;
                let v: uint8x16_t = vld1q_u8(ptr.add(tail_start));
                let delim: uint8x16_t = vorrq_u8(vceqq_u8(v, v_semi), vceqq_u8(v, v_comma));
                let ctl: uint8x16_t = vorrq_u8(
                    vbicq_u8(vcltq_u8(v, v_space), vceqq_u8(v, v_tab)),
                    vceqq_u8(v, v_del),
                );
                let hit: uint8x16_t = vorrq_u8(delim, ctl);
                if vmaxvq_u8(hit) != 0 {
                    let bits: u64 = vget_lane_u64::<0>(vreinterpret_u64_u8(vshrn_n_u16::<4>(
                        vreinterpretq_u16_u8(hit),
                    )));
                    let pos: usize = tail_start + ((bits.trailing_zeros() as usize) >> 2);
                    let b: u8 = bytes[pos];
                    if b == b';' || b == b',' {
                        return Some(pos);
                    }
                    return None;
                }
                return Some(len);
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: SSE2 is mandatory on x86_64 and every 16-byte load stays within `0..len`.
            unsafe {
                let v_semi: __m128i = _mm_set1_epi8(b';' as i8);
                let v_comma: __m128i = _mm_set1_epi8(b',' as i8);
                let v_neg1: __m128i = _mm_set1_epi8(-1);
                let v_space: __m128i = _mm_set1_epi8(BYTE_SPACE as i8);
                let v_tab: __m128i = _mm_set1_epi8(BYTE_TAB as i8);
                let v_del: __m128i = _mm_set1_epi8(BYTE_DEL as i8);
                let mut i: usize = 0;
                while i + 16 < len {
                    let v: __m128i = _mm_loadu_si128(ptr.add(i).cast::<__m128i>());
                    let delim: __m128i =
                        _mm_or_si128(_mm_cmpeq_epi8(v, v_semi), _mm_cmpeq_epi8(v, v_comma));
                    let non_neg: __m128i = _mm_cmplt_epi8(v_neg1, v);
                    let lt_space: __m128i = _mm_and_si128(non_neg, _mm_cmplt_epi8(v, v_space));
                    let low_ctl: __m128i = _mm_andnot_si128(_mm_cmpeq_epi8(v, v_tab), lt_space);
                    let ctl: __m128i = _mm_or_si128(low_ctl, _mm_cmpeq_epi8(v, v_del));
                    let mask: i32 = _mm_movemask_epi8(_mm_or_si128(delim, ctl));
                    if mask != 0 {
                        let pos: usize = i + (mask.trailing_zeros() as usize);
                        let b: u8 = bytes[pos];
                        if b == b';' || b == b',' {
                            return Some(pos);
                        }
                        return None;
                    }
                    i += 16;
                }
                let tail_start: usize = len - 16;
                let v: __m128i = _mm_loadu_si128(ptr.add(tail_start).cast::<__m128i>());
                let delim: __m128i =
                    _mm_or_si128(_mm_cmpeq_epi8(v, v_semi), _mm_cmpeq_epi8(v, v_comma));
                let non_neg: __m128i = _mm_cmplt_epi8(v_neg1, v);
                let lt_space: __m128i = _mm_and_si128(non_neg, _mm_cmplt_epi8(v, v_space));
                let low_ctl: __m128i = _mm_andnot_si128(_mm_cmpeq_epi8(v, v_tab), lt_space);
                let ctl: __m128i = _mm_or_si128(low_ctl, _mm_cmpeq_epi8(v, v_del));
                let mask: i32 = _mm_movemask_epi8(_mm_or_si128(delim, ctl));
                if mask != 0 {
                    let pos: usize = tail_start + (mask.trailing_zeros() as usize);
                    let b: u8 = bytes[pos];
                    if b == b';' || b == b',' {
                        return Some(pos);
                    }
                    return None;
                }
                return Some(len);
            }
        }
    }
    let mut i: usize = 0;
    while i < len {
        let b: u8 = bytes[i];
        if b == b';' || b == b',' {
            return Some(i);
        }
        if (b < BYTE_SPACE && b != BYTE_TAB) || b == BYTE_DEL {
            return None;
        }
        i += 1;
    }
    Some(len)
}

/// Validates and normalizes a path or path prefix so it begins with `/` and drops trailing slashes
/// (except for `"/"` itself).
///
/// # Arguments
///
/// - `&str` - Candidate path or prefix.
///
/// # Returns
///
/// - `Result<String, ApiVersionConfigError>` - Normalized path string or `InvalidPath`.
pub(crate) fn normalize_path(path: &str) -> Result<String, ApiVersionConfigError> {
    if !path.starts_with(ROOT_PATH) || has_invalid_header_bytes(path.as_bytes()) {
        return Err(ApiVersionConfigError::InvalidPath);
    }
    let trimmed: &str = path.trim_end_matches('/');
    if trimmed.is_empty() {
        Ok(ROOT_PATH.to_owned())
    } else {
        Ok(trimmed.to_owned())
    }
}

/// Checks whether `path` matches a normalized segment-bounded `prefix` (e.g., `"/health"` matches
/// `"/health"` and `"/health/live"`, but not `"/healthz"`).
///
/// # Arguments
///
/// - `&str` - Request path.
/// - `&str` - Normalized prefix starting with `/`.
///
/// # Returns
///
/// - `bool` - `true` when `path` is equal to `prefix` or starts with `prefix` followed by `/`.
#[inline(always)]
pub(crate) fn path_matches_segment_prefix(path: &str, prefix: &str) -> bool {
    if prefix == ROOT_PATH {
        return true;
    }
    let Some(rest) = path.strip_prefix(prefix) else {
        return false;
    };
    rest.is_empty() || rest.starts_with('/')
}

/// Extracts an API version segment and unstripped remainder tail from a URL path prefix without allocating.
///
/// # Arguments
///
/// - `&'a str` - Incoming request path.
/// - `&str` - Optional normalized base prefix (empty for `/v1/...` or `"/api"` for `/api/v1/...`).
///
/// # Returns
///
/// - `Option<(&'a str, &'a str)>` - `(candidate_segment, tail_after_segment)` when structurally present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn split_path_prefix_segment<'a>(
    path: &'a str,
    base_prefix: &str,
) -> Option<(&'a str, &'a str)> {
    let after_base: &'a str = if base_prefix.is_empty() {
        path.strip_prefix('/')?
    } else {
        let rem: &'a str = path.strip_prefix(base_prefix)?;
        rem.strip_prefix('/')?
    };
    let (seg, tail): (&'a str, &'a str) = match after_base.find('/') {
        Some(idx) => (&after_base[..idx], &after_base[idx..]),
        None => (after_base, ""),
    };
    if seg.is_empty() {
        return None;
    }
    Some((seg, tail))
}

/// Builds the stripped normalized path when `strip_version_prefix` is enabled.
///
/// # Arguments
///
/// - `&str` - Optional normalized base prefix.
/// - `&str` - Remainder path tail after the matched version segment.
///
/// # Returns
///
/// - `String` - Rewritten path without the version segment.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn build_stripped_path(base_prefix: &str, tail: &str) -> String {
    if base_prefix.is_empty() {
        if tail.is_empty() {
            ROOT_PATH.to_owned()
        } else {
            tail.to_owned()
        }
    } else {
        let mut buf: String = String::with_capacity(base_prefix.len() + tail.len());
        buf.push_str(base_prefix);
        buf.push_str(tail);
        buf
    }
}

/// Extracts a borrowed version token from an RFC 9110 `Accept` header value via either a configured
/// vendor media-type prefix (`application/vnd.acme.v2+json`) or a media-type parameter (`; version=2`).
///
/// # Arguments
///
/// - `&'a str` - Raw `Accept` header value.
/// - `Option<&str>` - Optional lowercase vendor prefix (e.g., `"application/vnd.acme."`).
/// - `&str` - Lowercase parameter name (e.g., `"version"`).
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed extracted version token when matched.
pub(crate) fn extract_accept_version<'a>(
    accept: &'a str,
    vendor_prefix: Option<&str>,
    param_name: &str,
) -> Option<&'a str> {
    let mut rest: &'a str = accept;
    while !rest.is_empty() {
        let delim_pos: usize = find_accept_delim_validated(rest.as_bytes())?;
        let media_part: &'a str = trim_ascii_ows(&rest[..delim_pos]);
        let delim: Option<u8> = rest.as_bytes().get(delim_pos).copied();
        rest = if delim_pos < rest.len() {
            &rest[delim_pos + 1..]
        } else {
            ""
        };
        if let Some(prefix) = vendor_prefix
            && media_part.len() > prefix.len()
            && media_part.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
        {
            let tail: &'a str = &media_part[prefix.len()..];
            let token: &'a str = match tail.find('+') {
                Some(plus) => &tail[..plus],
                None => tail,
            };
            if is_valid_token(token.as_bytes(), MAX_VERSION_TOKEN_LEN) {
                if !rest.is_empty() && has_invalid_header_bytes(rest.as_bytes()) {
                    return None;
                }
                return Some(token);
            }
        }
        let mut next_delim: Option<u8> = delim;
        while next_delim == Some(b';') {
            let p_delim: usize = find_accept_delim_validated(rest.as_bytes())?;
            let param: &'a str = trim_ascii_ows(&rest[..p_delim]);
            next_delim = rest.as_bytes().get(p_delim).copied();
            rest = if p_delim < rest.len() {
                &rest[p_delim + 1..]
            } else {
                ""
            };
            if let Some((k, v)) = param.split_once('=') {
                let key: &str = trim_ascii_ows(k);
                if key.eq_ignore_ascii_case(param_name) {
                    let raw_val: &'a str = trim_ascii_ows(v);
                    let unquoted: &'a str = trim_ascii_ows(
                        raw_val
                            .strip_prefix('"')
                            .and_then(|s: &'a str| s.strip_suffix('"'))
                            .unwrap_or(raw_val),
                    );
                    if is_valid_token(unquoted.as_bytes(), MAX_VERSION_TOKEN_LEN) {
                        if !rest.is_empty() && has_invalid_header_bytes(rest.as_bytes()) {
                            return None;
                        }
                        return Some(unquoted);
                    }
                }
            }
        }
    }
    None
}

/// Stores a shared pre-allocated `ArcAnySendSync` in `ctx`, skipping refcount writes when the slot already points to the same `Arc`.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `&str` - Preformatted attribute map key.
/// - `&ArcAnySendSync` - Shared attribute value reference.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_context_attr_ref_reusing_slot(
    ctx: &mut Context,
    map_key: &str,
    value: &ArcAnySendSync,
) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let existing_slot: Option<&mut ArcAnySendSync> = if attrs.is_empty() {
        None
    } else if attrs.capacity() <= SMALL_MAP_CAPACITY_LIMIT {
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| k.as_str() == map_key)
            .map(|(_, v): (&String, &mut ArcAnySendSync)| v)
    } else {
        attrs.get_mut(map_key)
    };
    if let Some(slot) = existing_slot {
        if !Arc::ptr_eq(slot, value) {
            *slot = Arc::clone(value);
        }
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(map_key.to_owned(), Arc::clone(value));
}

/// Directly inserts a distinct header key/value into a known-empty `ResponseHeaders` without probing.
///
/// # Arguments
///
/// - `&mut ResponseHeaders` - Target response headers map.
/// - `&str` - Lowercase header name.
/// - `&str` - Header value string.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn insert_fresh_response_header(headers: &mut ResponseHeaders, name: &str, value: &str) {
    let mut vals: VecDeque<String> = VecDeque::with_capacity(1);
    vals.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = headers.insert(name.to_owned(), vals);
}

/// Inserts or replaces a single response header entry in `headers`, reusing existing slot capacity.
///
/// # Arguments
///
/// - `&mut ResponseHeaders` - Target response headers map.
/// - `&str` - Lowercase header name.
/// - `&str` - Header value string.
#[inline(always)]
pub(crate) fn set_response_header(headers: &mut ResponseHeaders, name: &str, value: &str) {
    let existing_opt: Option<&mut VecDeque<String>> = if headers.is_empty() {
        None
    } else if headers.capacity() <= SMALL_MAP_CAPACITY_LIMIT {
        headers
            .iter_mut()
            .find(|(k, _): &(&String, &mut VecDeque<String>)| k.as_str() == name)
            .map(|(_, v): (&String, &mut VecDeque<String>)| v)
    } else {
        headers.get_mut(name)
    };
    if let Some(existing) = existing_opt {
        if let Some(slot) = existing.front_mut() {
            if slot.as_str() != value {
                slot.clear();
                slot.push_str(value);
            }
            existing.truncate(1);
        } else {
            existing.push_back(value.to_owned());
        }
        return;
    }
    let mut vals: VecDeque<String> = VecDeque::with_capacity(1);
    vals.push_back(value.to_owned());
    headers.insert(name.to_owned(), vals);
}

/// Appends a single response header entry without clobbering existing values (used for `Link`).
///
/// # Arguments
///
/// - `&mut ResponseHeaders` - Target response headers map.
/// - `&str` - Lowercase header name.
/// - `&str` - Header value to append if not already present.
#[inline(always)]
pub(crate) fn append_response_header_unique(
    headers: &mut ResponseHeaders,
    name: &str,
    value: &str,
) {
    let existing_opt: Option<&mut VecDeque<String>> = if headers.is_empty() {
        None
    } else if headers.capacity() <= SMALL_MAP_CAPACITY_LIMIT {
        headers
            .iter_mut()
            .find(|(k, _): &(&String, &mut VecDeque<String>)| k.as_str() == name)
            .map(|(_, v): (&String, &mut VecDeque<String>)| v)
    } else {
        headers.get_mut(name)
    };
    if let Some(existing) = existing_opt {
        if !existing.iter().any(|v: &String| v == value) {
            existing.push_back(value.to_owned());
        }
    } else {
        set_response_header(headers, name, value);
    }
}

/// Merges pre-computed `Vary` tokens into an existing `Vary` value queue in a single pass.
///
/// # Arguments
///
/// - `&mut VecDeque<String>` - Existing `Vary` header value queue.
/// - `&[String]` - Individual `Vary` tokens required by active extraction strategies.
/// - `&str` - Pre-formatted joined `Vary` header value when the existing value is empty.
#[inline(always)]
pub(crate) fn merge_vary_values_in_place(
    existing_vals: &mut VecDeque<String>,
    tokens: &[String],
    joined: &str,
) {
    let Some(first) = existing_vals.front_mut() else {
        existing_vals.push_back(joined.to_owned());
        return;
    };
    let trimmed_first: &str = first.trim();
    if trimmed_first == "*" || trimmed_first.eq_ignore_ascii_case(joined) {
        return;
    }
    if trimmed_first.is_empty() {
        first.clear();
        first.push_str(joined);
        return;
    }
    if tokens.len() <= 64 {
        let mut seen_mask: u64 = 0;
        let all_mask: u64 = if tokens.len() == 64 {
            u64::MAX
        } else {
            (1u64 << tokens.len()) - 1
        };
        for part in first.split(',') {
            let trimmed: &str = part.trim();
            if trimmed == "*" {
                return;
            }
            for (idx, token) in tokens.iter().enumerate() {
                let bit: u64 = 1u64 << idx;
                if (seen_mask & bit) == 0 && trimmed.eq_ignore_ascii_case(token) {
                    seen_mask |= bit;
                    break;
                }
            }
        }
        if seen_mask == all_mask {
            return;
        }
        if seen_mask == 0 {
            first.reserve(COMMA_SPACE.len() + joined.len());
            first.push_str(COMMA_SPACE);
            first.push_str(joined);
            return;
        }
        for (idx, token) in tokens.iter().enumerate() {
            if ((seen_mask >> idx) & 1) == 0 {
                first.push_str(COMMA_SPACE);
                first.push_str(token);
            }
        }
        return;
    }
    for token in tokens {
        let present: bool = first
            .split(',')
            .any(|part: &str| part.trim().eq_ignore_ascii_case(token));
        if !present {
            first.push_str(COMMA_SPACE);
            first.push_str(token);
        }
    }
}

/// Merges pre-computed `Vary` tokens into `headers` without duplicating existing entries.
///
/// # Arguments
///
/// - `&mut ResponseHeaders` - Target response headers map.
/// - `&[String]` - Individual `Vary` tokens required by active extraction strategies.
/// - `&str` - Pre-formatted joined `Vary` header value when no `Vary` header exists yet.
#[inline(always)]
pub(crate) fn merge_vary_header(headers: &mut ResponseHeaders, tokens: &[String], joined: &str) {
    let existing_opt: Option<&mut VecDeque<String>> = if headers.is_empty() {
        None
    } else if headers.capacity() <= SMALL_MAP_CAPACITY_LIMIT {
        headers
            .iter_mut()
            .find(|(k, _): &(&String, &mut VecDeque<String>)| k.as_str() == VARY)
            .map(|(_, v): (&String, &mut VecDeque<String>)| v)
    } else {
        headers.get_mut(VARY)
    };
    if let Some(existing_vals) = existing_opt {
        merge_vary_values_in_place(existing_vals, tokens, joined);
        return;
    }
    set_response_header(headers, VARY, joined);
}

/// Builds a frozen HTTP/1.1 wire response frame for `410 Gone` sunset rejections.
///
/// # Arguments
///
/// - `&str` - Canonical sunset version string.
/// - `Option<&str>` - Optional `Sunset` IMF-fixdate value.
/// - `Option<&str>` - Optional RFC 8288 `Link` header value.
/// - `Option<&str>` - Optional `X-API-Version` response header name.
/// - `&[u8]` - Pre-serialized JSON payload bytes.
///
/// # Returns
///
/// - `Arc<[u8]>` - Frozen HTTP/1.1 wire frame bytes.
pub(crate) fn build_sunset_wire(
    canonical_version: &str,
    sunset_header: Option<&str>,
    link_header: Option<&str>,
    response_version_header: Option<&str>,
    body: &[u8],
) -> Arc<[u8]> {
    let mut wire: String = String::with_capacity(256 + body.len());
    wire.push_str(H1_STATUS_410);
    wire.push_str(CONTENT_TYPE);
    wire.push_str(WIRE_COLON_SPACE);
    wire.push_str(JSON_CONTENT_TYPE);
    wire.push_str(WIRE_CRLF);
    wire.push_str(CONTENT_LENGTH);
    wire.push_str(WIRE_COLON_SPACE);
    wire.push_str(&body.len().to_string());
    wire.push_str(WIRE_CRLF);
    wire.push_str(DEPRECATION_HEADER);
    wire.push_str(WIRE_COLON_SPACE);
    wire.push_str(DEPRECATION_TRUE_VALUE);
    wire.push_str(WIRE_CRLF);
    if let Some(sunset) = sunset_header {
        wire.push_str(SUNSET_HEADER);
        wire.push_str(WIRE_COLON_SPACE);
        wire.push_str(sunset);
        wire.push_str(WIRE_CRLF);
    }
    if let Some(link) = link_header {
        wire.push_str(LINK_HEADER);
        wire.push_str(WIRE_COLON_SPACE);
        wire.push_str(link);
        wire.push_str(WIRE_CRLF);
    }
    if let Some(ver_hdr) = response_version_header {
        wire.push_str(ver_hdr);
        wire.push_str(WIRE_COLON_SPACE);
        wire.push_str(canonical_version);
        wire.push_str(WIRE_CRLF);
    }
    wire.push_str(WIRE_CRLF);
    let mut bytes: Vec<u8> = wire.into_bytes();
    bytes.extend_from_slice(body);
    Arc::from(bytes)
}

/// Builds a frozen HTTP/1.1 wire response frame for `400`/`406` unsupported version rejections.
///
/// # Arguments
///
/// - `UnsupportedVersionStatus` - Configured rejection status (`400` or `406`).
/// - `Option<&str>` - Optional `X-API-Supported-Versions` value.
/// - `Option<&str>` - Optional pre-formatted `Vary` header value.
///
/// # Returns
///
/// - `Arc<[u8]>` - Frozen HTTP/1.1 wire frame bytes.
pub(crate) fn build_unsupported_wire(
    status: UnsupportedVersionStatus,
    supported_header: Option<&str>,
    vary_joined: Option<&str>,
) -> Arc<[u8]> {
    let status_line: &str = match status {
        UnsupportedVersionStatus::BadRequest => H1_STATUS_400,
        UnsupportedVersionStatus::NotAcceptable => H1_STATUS_406,
    };
    let body: &[u8] = UNSUPPORTED_BODY.as_bytes();
    let mut wire: String = String::with_capacity(256 + body.len());
    wire.push_str(status_line);
    wire.push_str(CONTENT_TYPE);
    wire.push_str(WIRE_COLON_SPACE);
    wire.push_str(JSON_CONTENT_TYPE);
    wire.push_str(WIRE_CRLF);
    wire.push_str(CONTENT_LENGTH);
    wire.push_str(WIRE_COLON_SPACE);
    wire.push_str(&body.len().to_string());
    wire.push_str(WIRE_CRLF);
    if let Some(supported) = supported_header {
        wire.push_str(SUPPORTED_VERSIONS_HEADER);
        wire.push_str(WIRE_COLON_SPACE);
        wire.push_str(supported);
        wire.push_str(WIRE_CRLF);
    }
    if let Some(vary) = vary_joined {
        wire.push_str(VARY);
        wire.push_str(WIRE_COLON_SPACE);
        wire.push_str(vary);
        wire.push_str(WIRE_CRLF);
    }
    wire.push_str(WIRE_CRLF);
    let mut bytes: Vec<u8> = wire.into_bytes();
    bytes.extend_from_slice(body);
    Arc::from(bytes)
}

/// Reports whether the active request can emit a frozen HTTP/1.1 wire frame directly.
///
/// # Arguments
///
/// - `&Request` - Incoming HTTP request.
///
/// # Returns
///
/// - `bool` - `true` for non-`HEAD` HTTP/1.1 requests.
#[inline(always)]
pub(crate) fn can_use_frozen_h1_wire(req: &Request) -> bool {
    *req.get_version() == HttpVersion::Http1_1 && !req.get_method().is_head()
}

/// Sends a `410 Gone` sunset rejection using the frozen HTTP/1.1 wire fast path or structured
/// HTTP/2, HTTP/3, and `HEAD` fallback.
///
/// # Arguments
///
/// - `&ApiVersionEngineInner` - Compiled engine state.
/// - `usize` - Matched sunset policy index.
/// - `&mut Stream` - Active client transport stream.
/// - `&mut Context` - Active request/response context.
pub(crate) async fn send_sunset_rejection(
    inner: &ApiVersionEngineInner,
    policy_index: usize,
    stream: &mut Stream,
    ctx: &mut Context,
) {
    let policy: &CompiledPolicy = &inner.policies[policy_index];
    if can_use_frozen_h1_wire(ctx.get_request()) {
        let _: Result<(), ResponseError> = stream.try_send(policy.sunset_wire.as_ref()).await;
        return;
    }
    let version: HttpVersion = ctx.get_request().get_version().clone();
    let is_head: bool = ctx.get_request().get_method().is_head();
    let resp: &mut Response = ctx.get_mut_response();
    resp.reset()
        .set_version(version)
        .set_status_code(HttpStatus::Gone.code());
    let headers: &mut ResponseHeaders = resp.get_mut_headers();
    set_response_header(headers, CONTENT_TYPE, JSON_CONTENT_TYPE);
    set_response_header(headers, DEPRECATION_HEADER, DEPRECATION_TRUE_VALUE);
    if let Some(sunset) = policy.sunset_header.as_deref() {
        set_response_header(headers, SUNSET_HEADER, sunset);
    }
    if let Some(link) = policy.link_header.as_deref() {
        set_response_header(headers, LINK_HEADER, link);
    }
    if let Some(ver_hdr) = inner.response_version_header.as_deref() {
        set_response_header(headers, ver_hdr, &policy.canonical_version);
    }
    if is_head {
        set_response_header(
            headers,
            CONTENT_LENGTH,
            &policy.sunset_body.len().to_string(),
        );
        let _: Result<(), ResponseError> = stream.try_send_response_head(resp).await;
    } else {
        resp.set_body(policy.sunset_body.as_ref());
        let _: Result<(), ResponseError> = stream.try_send_response(resp).await;
    }
}

/// Sends a `400`/`406` unsupported-version rejection using the frozen HTTP/1.1 wire fast path
/// or structured HTTP/2, HTTP/3, and `HEAD` fallback.
///
/// # Arguments
///
/// - `&ApiVersionEngineInner` - Compiled engine state.
/// - `&mut Stream` - Active client transport stream.
/// - `&mut Context` - Active request/response context.
pub(crate) async fn send_unsupported_rejection(
    inner: &ApiVersionEngineInner,
    stream: &mut Stream,
    ctx: &mut Context,
) {
    if can_use_frozen_h1_wire(ctx.get_request()) {
        let _: Result<(), ResponseError> = stream.try_send(inner.unsupported_wire.as_ref()).await;
        return;
    }
    let version: HttpVersion = ctx.get_request().get_version().clone();
    let is_head: bool = ctx.get_request().get_method().is_head();
    let status_code: usize = match inner.unknown_status {
        UnsupportedVersionStatus::BadRequest => HttpStatus::BadRequest.code(),
        UnsupportedVersionStatus::NotAcceptable => HttpStatus::NotAcceptable.code(),
    };
    let resp: &mut Response = ctx.get_mut_response();
    resp.reset()
        .set_version(version)
        .set_status_code(status_code);
    let headers: &mut ResponseHeaders = resp.get_mut_headers();
    set_response_header(headers, CONTENT_TYPE, JSON_CONTENT_TYPE);
    if let Some(supported) = inner.supported_versions_header.as_deref() {
        set_response_header(headers, SUPPORTED_VERSIONS_HEADER, supported);
    }
    if let Some(vary) = inner.vary_joined.as_deref() {
        set_response_header(headers, VARY, vary);
    }
    if is_head {
        set_response_header(headers, CONTENT_LENGTH, &UNSUPPORTED_BODY.len().to_string());
        let _: Result<(), ResponseError> = stream.try_send_response_head(resp).await;
    } else {
        resp.set_body(UNSUPPORTED_BODY.as_bytes());
        let _: Result<(), ResponseError> = stream.try_send_response(resp).await;
    }
}
