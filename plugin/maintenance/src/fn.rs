use super::*;

/// Normalizes a path prefix by ensuring a leading `/` and stripping trailing `/`.
///
/// # Arguments
///
/// - `&str` - Raw prefix string.
///
/// # Returns
///
/// - `String` - Normalized prefix.
pub(crate) fn normalize_prefix(raw: &str) -> String {
    let trimmed: &str = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return ROOT_SLASH.to_owned();
    }
    if trimmed.starts_with('/') {
        trimmed.to_owned()
    } else {
        format!("/{trimmed}")
    }
}

/// Reports whether `path` matches a normalized `prefix` on a segment boundary.
///
/// # Arguments
///
/// - `&str` - Incoming request path.
/// - `&str` - Normalized path prefix.
///
/// # Returns
///
/// - `bool` - `true` when matched.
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
    if path_bytes.len() > plen && path_bytes[plen] != b'/' {
        return false;
    }
    if path_bytes[plen - 1] != p_bytes[plen - 1] {
        return false;
    }
    &path_bytes[..plen] == p_bytes
}

/// Performs constant-time equality comparison for bypass tokens using 16-byte SIMD XOR accumulation.
///
/// # Arguments
///
/// - `&[u8]` - First byte slice.
/// - `&[u8]` - Second byte slice.
///
/// # Returns
///
/// - `bool` - `true` iff slices match identically.
#[inline(never)]
pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let len: usize = a.len();
    if len != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    let mut i: usize = 0;
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let mut acc: uint8x16_t = unsafe { veorq_u8(vld1q_u8(a.as_ptr()), vld1q_u8(b.as_ptr())) };
        i = 16;
        while i + 16 <= len {
            let x: uint8x16_t =
                unsafe { veorq_u8(vld1q_u8(a.as_ptr().add(i)), vld1q_u8(b.as_ptr().add(i))) };
            acc = unsafe { vorrq_u8(acc, x) };
            i += 16;
        }
        if i < len {
            let tail: usize = len - 16;
            let x: uint8x16_t = unsafe {
                veorq_u8(
                    vld1q_u8(a.as_ptr().add(tail)),
                    vld1q_u8(b.as_ptr().add(tail)),
                )
            };
            acc = unsafe { vorrq_u8(acc, x) };
        }
        return black_box(unsafe { vmaxvq_u8(acc) }) == 0;
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let mut acc: __m128i = unsafe { _mm_setzero_si128() };
        while i + 16 <= len {
            let va: __m128i = unsafe { _mm_loadu_si128(a.as_ptr().add(i).cast::<__m128i>()) };
            let vb: __m128i = unsafe { _mm_loadu_si128(b.as_ptr().add(i).cast::<__m128i>()) };
            acc = unsafe { _mm_or_si128(acc, _mm_xor_si128(va, vb)) };
            i += 16;
        }
        if i < len {
            let tail: usize = len - 16;
            let va: __m128i = unsafe { _mm_loadu_si128(a.as_ptr().add(tail).cast::<__m128i>()) };
            let vb: __m128i = unsafe { _mm_loadu_si128(b.as_ptr().add(tail).cast::<__m128i>()) };
            acc = unsafe { _mm_or_si128(acc, _mm_xor_si128(va, vb)) };
        }
        let eq_mask: i32 = unsafe { _mm_movemask_epi8(_mm_cmpeq_epi8(acc, _mm_setzero_si128())) };
        return black_box(eq_mask) == 0xFFFF;
    }
    if len >= 8 {
        let lo: u64 = unsafe {
            read_unaligned(a.as_ptr().cast::<u64>()) ^ read_unaligned(b.as_ptr().cast::<u64>())
        };
        let hi: u64 = unsafe {
            read_unaligned(a.as_ptr().add(len - 8).cast::<u64>())
                ^ read_unaligned(b.as_ptr().add(len - 8).cast::<u64>())
        };
        return black_box(lo | hi) == 0;
    }
    if len >= 4 {
        let lo: u32 = unsafe {
            read_unaligned(a.as_ptr().cast::<u32>()) ^ read_unaligned(b.as_ptr().cast::<u32>())
        };
        let hi: u32 = unsafe {
            read_unaligned(a.as_ptr().add(len - 4).cast::<u32>())
                ^ read_unaligned(b.as_ptr().add(len - 4).cast::<u32>())
        };
        return black_box(lo | hi) == 0;
    }
    while i < len {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    black_box(diff) == 0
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
/// - `&[Box<str>]` - Normalized path entries.
///
/// # Returns
///
/// - `([u64; 4], bool)` - `(first_byte_mask, has_root_entry)`.
pub(crate) fn build_prefix_filter_meta(paths: &[Box<str>]) -> ([u64; 4], bool) {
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

/// Inserts a fresh keep-alive atomic rejection slot into `attrs` on the first rejected request.
///
/// # Arguments
///
/// - `&mut HashMap<String, ArcAnySendSync>` - Mutable request attribute map.
/// - `u8` - Encoded rejection tag.
#[cold]
#[inline(never)]
fn insert_reject_slot(attrs: &mut HashMap<String, ArcAnySendSync>, encoded: u8) {
    let _: Option<ArcAnySendSync> = attrs.insert(
        ATTR_MAINTENANCE_REJECT_MAP_KEY.to_owned(),
        Arc::new(PendingMaintenanceRejectSlot {
            tag: AtomicU8::new(encoded),
        }),
    );
}

/// Stashes a rejected [`MaintenanceDecision`] into `ctx`, reusing an atomic keep-alive slot and bypassing SipHash on small maps.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `MaintenanceDecision` - Rejection decision.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn stash_reject_decision(ctx: &mut Context, decision: MaintenanceDecision) {
    let encoded: u8 = match decision {
        MaintenanceDecision::RejectReadOnly => PENDING_REJECT_READ_ONLY,
        _ => PENDING_REJECT_MAINTENANCE,
    };
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if !attrs.is_empty() {
        let slot_opt: Option<&ArcAnySendSync> = if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
            let kb: &[u8] = ATTR_MAINTENANCE_REJECT_MAP_KEY.as_bytes();
            let klen: usize = kb.len();
            let mut found: Option<&ArcAnySendSync> = None;
            for (k, v) in attrs.iter() {
                if k.len() == klen && k.as_bytes() == kb {
                    found = Some(v);
                    break;
                }
            }
            found
        } else {
            attrs.get(ATTR_MAINTENANCE_REJECT_MAP_KEY)
        };
        if let Some(slot) = slot_opt
            && let Some(existing) = slot.downcast_ref::<PendingMaintenanceRejectSlot>()
        {
            existing.tag.store(encoded, Ordering::Relaxed);
            return;
        }
    }
    insert_reject_slot(attrs, encoded);
}

/// Takes a stashed [`MaintenanceDecision`] from `ctx`, retaining the atomic attribute slot and bypassing SipHash on small maps.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
///
/// # Returns
///
/// - `Option<MaintenanceDecision>` - Stashed rejection decision, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn take_reject_decision(ctx: &mut Context) -> Option<MaintenanceDecision> {
    let attrs: &HashMap<String, ArcAnySendSync> = ctx.get_attributes();
    if attrs.is_empty() {
        return None;
    }
    let slot: &ArcAnySendSync = if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        let kb: &[u8] = ATTR_MAINTENANCE_REJECT_MAP_KEY.as_bytes();
        let klen: usize = kb.len();
        let mut found: Option<&ArcAnySendSync> = None;
        for (k, v) in attrs.iter() {
            if k.len() == klen && k.as_bytes() == kb {
                found = Some(v);
                break;
            }
        }
        found?
    } else {
        attrs.get(ATTR_MAINTENANCE_REJECT_MAP_KEY)?
    };
    let existing: &PendingMaintenanceRejectSlot =
        slot.downcast_ref::<PendingMaintenanceRejectSlot>()?;
    match existing.tag.swap(PENDING_REJECT_NONE, Ordering::Relaxed) {
        PENDING_REJECT_READ_ONLY => Some(MaintenanceDecision::RejectReadOnly),
        PENDING_REJECT_MAINTENANCE => Some(MaintenanceDecision::RejectMaintenance),
        _ => None,
    }
}

/// Reports whether `method` is a safe read-only HTTP method.
///
/// # Arguments
///
/// - `&Method` - Request HTTP method.
///
/// # Returns
///
/// - `bool` - `true` for `GET`, `HEAD`, and `OPTIONS`.
#[inline(always)]
pub(crate) fn is_read_only_method(method: &Method) -> bool {
    method.is_get() || method.is_head() || method.is_options()
}

/// Encodes a [`MaintenanceMode`] into a compact `u8` for atomic storage.
///
/// # Arguments
///
/// - `MaintenanceMode` - Operating mode.
///
/// # Returns
///
/// - `u8` - Encoded tag.
#[inline(always)]
pub(crate) fn mode_to_u8(mode: MaintenanceMode) -> u8 {
    match mode {
        MaintenanceMode::Active => MODE_TAG_ACTIVE,
        MaintenanceMode::ReadOnly => MODE_TAG_READ_ONLY,
        MaintenanceMode::Maintenance => MODE_TAG_MAINTENANCE,
    }
}

/// Decodes a `u8` tag back into a [`MaintenanceMode`].
///
/// # Arguments
///
/// - `u8` - Atomic tag value.
///
/// # Returns
///
/// - `MaintenanceMode` - Decoded operating mode.
#[inline(always)]
pub(crate) fn mode_from_u8(tag: u8) -> MaintenanceMode {
    match tag {
        MODE_TAG_READ_ONLY => MaintenanceMode::ReadOnly,
        MODE_TAG_MAINTENANCE => MaintenanceMode::Maintenance,
        _ => MaintenanceMode::Active,
    }
}

/// Pre-serializes a `503 Service Unavailable` wire response with optional `Retry-After`.
///
/// # Arguments
///
/// - `HttpStatus` - Rejection status code.
/// - `&str` - Content-Type header value.
/// - `Option<u64>` - Optional `Retry-After` seconds.
/// - `&[u8]` - Response payload bytes.
///
/// # Returns
///
/// - `Vec<u8>` - Complete HTTP/1.1 wire bytes.
pub(crate) fn build_reject_wire(
    status: HttpStatus,
    content_type: &str,
    retry_after_secs: Option<u64>,
    body: &[u8],
) -> Vec<u8> {
    let mut resp: Response = Response::default();
    resp.set_status_code(status.code())
        .set_header(CONTENT_TYPE, content_type)
        .set_body(body);
    if let Some(secs) = retry_after_secs {
        resp.set_header(RETRY_AFTER, secs.to_string());
    }
    resp.build()
}
