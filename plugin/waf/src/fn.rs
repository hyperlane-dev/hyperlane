use super::*;

/// Returns the calling thread's dedicated telemetry stripe index (`0..WAF_METRIC_STRIPES`).
///
/// # Returns
///
/// - `usize` - Cache-line-isolated metric stripe index.
#[inline(always)]
pub(crate) fn current_waf_stripe() -> usize {
    WAF_THREAD_STRIPE.with(|idx: &usize| *idx)
}

/// Reports whether the running `x86_64` CPU supports SSSE3 (`pshufb`) instructions.
///
/// # Returns
///
/// - `bool` - `true` when SSSE3 is available at runtime.
#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub(crate) fn has_x86_ssse3() -> bool {
    is_x86_feature_detected!("ssse3")
}

/// Checks in a single pass whether `input` contains `%` (or `+` when `decode_plus` is true) using overlapping-tail 16-byte SIMD/SWAR.
///
/// # Arguments
///
/// - `&[u8]` - Raw byte slice to scan.
/// - `bool` - Whether `+` should also trigger streaming decoding.
///
/// # Returns
///
/// - `bool` - `true` when streaming URL decoding is required.
#[inline(always)]
pub(crate) fn needs_url_decode_simd(input: &[u8], decode_plus: bool) -> bool {
    let len: usize = input.len();
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = input.as_ptr();
        unsafe {
            let vpct: uint8x16_t = vdupq_n_u8(BYTE_PERCENT);
            if decode_plus {
                let vplus: uint8x16_t = vdupq_n_u8(BYTE_PLUS);
                let mut idx: usize = 0;
                loop {
                    let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                    let hit: uint8x16_t = vorrq_u8(vceqq_u8(chunk, vpct), vceqq_u8(chunk, vplus));
                    if vmaxvq_u8(hit) != 0 {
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
            let mut idx: usize = 0;
            loop {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                if vmaxvq_u8(vceqq_u8(chunk, vpct)) != 0 {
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
        let ptr: *const u8 = input.as_ptr();
        unsafe {
            let vpct: __m128i = _mm_set1_epi8(BYTE_PERCENT as i8);
            if decode_plus {
                let vplus: __m128i = _mm_set1_epi8(BYTE_PLUS as i8);
                let mut idx: usize = 0;
                loop {
                    let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                    let hit: __m128i =
                        _mm_or_si128(_mm_cmpeq_epi8(chunk, vpct), _mm_cmpeq_epi8(chunk, vplus));
                    if _mm_movemask_epi8(hit) != 0 {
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
            let mut idx: usize = 0;
            loop {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                if _mm_movemask_epi8(_mm_cmpeq_epi8(chunk, vpct)) != 0 {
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
    let (chunks, tail): (&[[u8; 8]], &[u8]) = input.as_chunks::<8>();
    for &block in chunks {
        let word: u64 = u64::from_ne_bytes(block);
        let xp: u64 = word ^ SWAR_PERCENT;
        let mut mask: u64 = xp.wrapping_sub(SWAR_LO_ONES) & !xp;
        if decode_plus {
            let xplus: u64 = word ^ SWAR_PLUS;
            mask |= xplus.wrapping_sub(SWAR_LO_ONES) & !xplus;
        }
        if (mask & SWAR_HI_BITS) != 0 {
            return true;
        }
    }
    for &byte in tail {
        if byte == BYTE_PERCENT || (decode_plus && byte == BYTE_PLUS) {
            return true;
        }
    }
    false
}

/// Decodes one ASCII hexadecimal digit byte into its 4-bit value (`0..=15`).
///
/// # Arguments
///
/// - `u8` - Candidate ASCII hex byte.
///
/// # Returns
///
/// - `Option<u8>` - Decoded nibble value or `None` for non-hex bytes.
#[inline(always)]
pub(crate) fn hex_nibble(byte: u8) -> Option<u8> {
    let val: u8 = HEX_DECODE_LUT[usize::from(byte)];
    if val != HEX_INVALID { Some(val) } else { None }
}

/// Normalizes a route prefix to always start with `/` and omit trailing slashes except for `/`.
///
/// # Arguments
///
/// - `&str` - Raw configured prefix.
///
/// # Returns
///
/// - `String` - Normalized route prefix.
pub(crate) fn normalize_prefix(prefix: &str) -> String {
    let trimmed: &str = prefix.trim();
    if trimmed.is_empty() || trimmed == PATH_SLASH {
        return PATH_SLASH.to_owned();
    }
    let without_trailing: &str = trimmed.trim_end_matches(PATH_SLASH_CHAR);
    if without_trailing.starts_with(PATH_SLASH) {
        without_trailing.to_owned()
    } else {
        let mut out: String = String::with_capacity(without_trailing.len() + 1);
        out.push(PATH_SLASH_CHAR);
        out.push_str(without_trailing);
        out
    }
}

/// Checks whether `path` matches `normalized_prefix` at a clean `/` segment boundary.
///
/// # Arguments
///
/// - `&str` - Incoming request path.
/// - `&str` - Prefix previously normalized with [`normalize_prefix`].
///
/// # Returns
///
/// - `bool` - `true` when `path` is equal to or nested beneath `normalized_prefix`.
#[inline(always)]
pub(crate) fn prefix_matches(path: &str, normalized_prefix: &str) -> bool {
    if normalized_prefix == PATH_SLASH {
        return path.starts_with(PATH_SLASH);
    }
    let Some(rest) = path.strip_prefix(normalized_prefix) else {
        return false;
    };
    rest.is_empty() || rest.as_bytes()[0] == PATH_SLASH_BYTE
}

/// Prebuilds the frozen canonical HTTP/1.1 rejection response wire bytes for `config`.
///
/// # Arguments
///
/// - `&WafConfig` - Active WAF configuration.
///
/// # Returns
///
/// - `Arc<[u8]>` - Pre-serialized frozen HTTP/1.1 wire bytes.
pub(crate) fn build_reject_wire(config: &WafConfig) -> Arc<[u8]> {
    let mut resp: Response = Response::default();
    resp.set_status_code(config.get_reject_status().code())
        .set_header(CONTENT_TYPE, config.get_reject_content_type())
        .set_body(config.get_reject_body().clone());
    Arc::from(resp.build())
}

/// Builds a 256-bit first-segment byte prefilter mask covering all exact exempt paths and prefixes.
///
/// # Arguments
///
/// - `&[String]` - Raw exact exempt paths.
/// - `&[String]` - Normalized exempt prefixes.
///
/// # Returns
///
/// - `([u64; 4], bool)` - `(first_byte_mask, has_short_or_root_entry)`.
pub(crate) fn build_exempt_first_mask(
    exact_paths: &[String],
    prefixes: &[String],
) -> ([u64; 4], bool) {
    let mut mask: [u64; 4] = [0u64; 4];
    let mut has_root: bool = false;
    for path in exact_paths.iter().chain(prefixes.iter()) {
        let bytes: &[u8] = path.as_bytes();
        if bytes.len() <= 1 {
            has_root = true;
        } else {
            let b: u8 = bytes[1];
            mask[(b >> 6) as usize] |= 1u64 << (b & 63);
        }
    }
    (mask, has_root)
}

/// Borrows a mutable attribute entry from `attrs`, avoiding SipHash on small attribute maps.
///
/// # Arguments
///
/// - `&'a mut HashMap<String, ArcAnySendSync>` - Mutable request context attributes.
/// - `&str` - Attribute key.
///
/// # Returns
///
/// - `Option<&'a mut ArcAnySendSync>` - Mutable attribute slot, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_attr_mut<'a>(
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

/// Borrows an immutable attribute entry from `attrs`, avoiding SipHash on small attribute maps.
///
/// # Arguments
///
/// - `&'a HashMap<String, ArcAnySendSync>` - Request context attributes.
/// - `&str` - Attribute key.
///
/// # Returns
///
/// - `Option<&'a ArcAnySendSync>` - Attribute slot reference, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_attr_ref<'a>(
    attrs: &'a HashMap<String, ArcAnySendSync>,
    key: &str,
) -> Option<&'a ArcAnySendSync> {
    if attrs.is_empty() {
        return None;
    }
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, v) in attrs.iter() {
            if k.as_str() == key {
                return Some(v);
            }
        }
        return None;
    }
    attrs.get(key)
}

/// Stashes a synchronous WAF rejection marker in `ctx`, reusing any unique slot in place for keep-alive connections.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
#[inline(always)]
pub(crate) fn mark_waf_rejected(ctx: &mut Context) {
    if let Some(slot) = find_attr_mut(ctx.get_mut_attributes(), ATTR_WAF_REJECTED_MARKER)
        && let Some(any_mut) = Arc::get_mut(slot)
        && let Some(existing) = any_mut.downcast_mut::<WafRejectPending>()
    {
        existing.pending = true;
        return;
    }
    let _: Option<ArcAnySendSync> = ctx.get_mut_attributes().insert(
        ATTR_WAF_REJECTED_MARKER.to_owned(),
        Arc::new(WafRejectPending { pending: true }),
    );
}

/// Consumes a previously stashed synchronous WAF rejection marker from `ctx`, retaining the slot for keep-alive reuse.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
///
/// # Returns
///
/// - `bool` - `true` if a synchronous rejection marker was present.
#[inline(always)]
pub(crate) fn take_waf_rejected(ctx: &mut Context) -> bool {
    if let Some(slot) = find_attr_mut(ctx.get_mut_attributes(), ATTR_WAF_REJECTED_MARKER)
        && let Some(any_mut) = Arc::get_mut(slot)
        && let Some(existing) = any_mut.downcast_mut::<WafRejectPending>()
        && existing.pending
    {
        existing.pending = false;
        return true;
    }
    false
}
