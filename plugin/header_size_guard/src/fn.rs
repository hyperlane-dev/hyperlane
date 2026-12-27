use super::*;

/// Returns the calling thread's dedicated telemetry stripe index in `0..TELEMETRY_STRIPE_COUNT`.
///
/// # Returns
///
/// - `usize` - Cache-line-isolated telemetry stripe index.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn current_telemetry_stripe() -> usize {
    THREAD_TELEMETRY_STRIPE.with(|idx: &usize| *idx)
}

/// Converts a raw budget limit (`0` = unlimited) into a branchless runtime ceiling (`usize::MAX`).
///
/// # Arguments
///
/// - `usize` - Configured budget limit where `0` disables the limit.
///
/// # Returns
///
/// - `usize` - `usize::MAX` when unlimited, or the configured ceiling.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn compile_budget_limit(raw: usize) -> usize {
    if raw == 0 { usize::MAX } else { raw }
}

/// Reports whether a 6-byte header name matches `"cookie"` ASCII case-insensitively via word operations.
///
/// # Arguments
///
/// - `&[u8]` - Header name byte slice whose length has already been verified equal to `6`.
///
/// # Returns
///
/// - `bool` - `true` when `bytes` equals `"cookie"` ignoring ASCII case.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn is_cookie_header_name_6(bytes: &[u8]) -> bool {
    let ptr: *const u8 = bytes.as_ptr();
    // SAFETY: Caller guarantees `bytes.len() == COOKIE_HEADER_LEN` (6), so offsets 0..4 and 4..6 are in bounds.
    let prefix: u32 = unsafe { ptr.cast::<u32>().read_unaligned() } | ASCII_CASE_BIT_U32;
    let suffix: u16 = unsafe { ptr.add(4).cast::<u16>().read_unaligned() } | ASCII_CASE_BIT_U16;
    prefix == COOKIE_PREFIX_U32 && suffix == COOKIE_SUFFIX_U16
}

/// Reports whether any byte in an 8-byte SWAR word is `< 0x20` (including `HTAB`) or `== 0x7F`.
///
/// # Arguments
///
/// - `u64` - Unaligned 8-byte word loaded from a header slice.
///
/// # Returns
///
/// - `bool` - `true` if any lane is `< 0x20` or `0x7F`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn swar_has_header_ctl_or_tab(word: u64) -> bool {
    let low: u64 = !((word | SWAR_HI_BITS) - SWAR_SPACE_BYTES);
    let del: u64 = (word & SWAR_LO7_BITS) + SWAR_ONE_BYTES;
    ((low | del) & !word & SWAR_HI_BITS) != 0
}

/// Reports whether any byte in an 8-byte SWAR word is `<= 0x20` or `== 0x7F`.
///
/// # Arguments
///
/// - `u64` - Unaligned 8-byte word loaded from a URI slice.
///
/// # Returns
///
/// - `bool` - `true` if any lane is `<= 0x20` or `0x7F`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn swar_has_uri_ctl(word: u64) -> bool {
    let low_or_sp: u64 = !((word | SWAR_HI_BITS) - SWAR_AFTER_SPACE_BYTES);
    let del: u64 = (word & SWAR_LO7_BITS) + SWAR_ONE_BYTES;
    ((low_or_sp | del) & !word & SWAR_HI_BITS) != 0
}

/// Reports whether `bytes` contains any forbidden HTTP header control byte (`< 0x20` except `HTAB`, or `0x7F` `DEL`) using 16-byte SIMD and 8-byte SWAR.
///
/// # Arguments
///
/// - `&[u8]` - Header name or value byte slice.
///
/// # Returns
///
/// - `bool` - `true` when NUL, CR, LF, C0 control, or DEL byte is present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn has_forbidden_header_ctl(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    let ptr: *const u8 = bytes.as_ptr();
    if len >= 16 {
        #[cfg(target_arch = "aarch64")]
        // SAFETY: `len >= 16`, so all 16-byte loads at `idx` (`idx + 16 < len`) and `len - 16` stay within `bytes`.
        unsafe {
            let vspace: uint8x16_t = vdupq_n_u8(BYTE_SPACE);
            let vtab: uint8x16_t = vdupq_n_u8(BYTE_TAB);
            let vdel: uint8x16_t = vdupq_n_u8(BYTE_DEL);
            let mut idx: usize = 0;
            while idx + 16 < len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let low_ctl: uint8x16_t = vbicq_u8(vcltq_u8(chunk, vspace), vceqq_u8(chunk, vtab));
                let bad: uint8x16_t = vorrq_u8(low_ctl, vceqq_u8(chunk, vdel));
                if vmaxvq_u8(bad) != 0 {
                    return true;
                }
                idx += 16;
            }
            let tail: uint8x16_t = vld1q_u8(ptr.add(len - 16));
            let low_ctl: uint8x16_t = vbicq_u8(vcltq_u8(tail, vspace), vceqq_u8(tail, vtab));
            let bad: uint8x16_t = vorrq_u8(low_ctl, vceqq_u8(tail, vdel));
            return vmaxvq_u8(bad) != 0;
        }
        #[cfg(target_arch = "x86_64")]
        // SAFETY: `len >= 16`, so all 16-byte loads at `idx` (`idx + 16 < len`) and `len - 16` stay within `bytes`.
        unsafe {
            let vzero: __m128i = _mm_set1_epi8(0);
            let vspace: __m128i = _mm_set1_epi8(BYTE_SPACE as i8);
            let vtab: __m128i = _mm_set1_epi8(BYTE_TAB as i8);
            let vdel: __m128i = _mm_set1_epi8(BYTE_DEL as i8);
            let mut idx: usize = 0;
            while idx + 16 < len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let is_low: __m128i =
                    _mm_andnot_si128(_mm_cmplt_epi8(chunk, vzero), _mm_cmplt_epi8(chunk, vspace));
                let bad_low: __m128i = _mm_andnot_si128(_mm_cmpeq_epi8(chunk, vtab), is_low);
                let is_del: __m128i = _mm_cmpeq_epi8(chunk, vdel);
                if _mm_movemask_epi8(_mm_or_si128(bad_low, is_del)) != 0 {
                    return true;
                }
                idx += 16;
            }
            let tail: __m128i = _mm_loadu_si128(ptr.add(len - 16).cast::<__m128i>());
            let is_low: __m128i =
                _mm_andnot_si128(_mm_cmplt_epi8(tail, vzero), _mm_cmplt_epi8(tail, vspace));
            let bad_low: __m128i = _mm_andnot_si128(_mm_cmpeq_epi8(tail, vtab), is_low);
            let is_del: __m128i = _mm_cmpeq_epi8(tail, vdel);
            return _mm_movemask_epi8(_mm_or_si128(bad_low, is_del)) != 0;
        }
    }
    if len >= 8 {
        // SAFETY: `len >= 8`, so unaligned 8-byte reads at `0` and `len - 8` are in bounds.
        let w0: u64 = unsafe { ptr.cast::<u64>().read_unaligned() };
        let w1: u64 = unsafe { ptr.add(len - 8).cast::<u64>().read_unaligned() };
        if !swar_has_header_ctl_or_tab(w0) && !swar_has_header_ctl_or_tab(w1) {
            return false;
        }
    }
    let mut idx: usize = 0;
    while idx < len {
        let b: u8 = bytes[idx];
        if b != BYTE_TAB && (b < BYTE_SPACE || b == BYTE_DEL) {
            return true;
        }
        idx += 1;
    }
    false
}

/// Reports whether `bytes` contains any forbidden URI control or whitespace byte (`<= 0x20` or `0x7F` `DEL`) using 16-byte SIMD and 8-byte SWAR.
///
/// # Arguments
///
/// - `&[u8]` - Request path or query byte slice.
///
/// # Returns
///
/// - `bool` - `true` when NUL, CR, LF, space, C0 control, or DEL byte is present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn has_forbidden_uri_ctl(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    let ptr: *const u8 = bytes.as_ptr();
    if len >= 16 {
        #[cfg(target_arch = "aarch64")]
        // SAFETY: `len >= 16`, so all 16-byte loads at `idx` (`idx + 16 < len`) and `len - 16` stay within `bytes`.
        unsafe {
            let vspace: uint8x16_t = vdupq_n_u8(BYTE_SPACE);
            let vdel: uint8x16_t = vdupq_n_u8(BYTE_DEL);
            let mut idx: usize = 0;
            while idx + 16 < len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let bad: uint8x16_t = vorrq_u8(vcleq_u8(chunk, vspace), vceqq_u8(chunk, vdel));
                if vmaxvq_u8(bad) != 0 {
                    return true;
                }
                idx += 16;
            }
            let tail: uint8x16_t = vld1q_u8(ptr.add(len - 16));
            let bad: uint8x16_t = vorrq_u8(vcleq_u8(tail, vspace), vceqq_u8(tail, vdel));
            return vmaxvq_u8(bad) != 0;
        }
        #[cfg(target_arch = "x86_64")]
        // SAFETY: `len >= 16`, so all 16-byte loads at `idx` (`idx + 16 < len`) and `len - 16` stay within `bytes`.
        unsafe {
            let vzero: __m128i = _mm_set1_epi8(0);
            let vafter_space: __m128i = _mm_set1_epi8(BYTE_AFTER_SPACE_I8);
            let vdel: __m128i = _mm_set1_epi8(BYTE_DEL as i8);
            let mut idx: usize = 0;
            while idx + 16 < len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let is_low_or_sp: __m128i = _mm_andnot_si128(
                    _mm_cmplt_epi8(chunk, vzero),
                    _mm_cmplt_epi8(chunk, vafter_space),
                );
                let is_del: __m128i = _mm_cmpeq_epi8(chunk, vdel);
                if _mm_movemask_epi8(_mm_or_si128(is_low_or_sp, is_del)) != 0 {
                    return true;
                }
                idx += 16;
            }
            let tail: __m128i = _mm_loadu_si128(ptr.add(len - 16).cast::<__m128i>());
            let is_low_or_sp: __m128i = _mm_andnot_si128(
                _mm_cmplt_epi8(tail, vzero),
                _mm_cmplt_epi8(tail, vafter_space),
            );
            let is_del: __m128i = _mm_cmpeq_epi8(tail, vdel);
            return _mm_movemask_epi8(_mm_or_si128(is_low_or_sp, is_del)) != 0;
        }
    }
    if len >= 8 {
        // SAFETY: `len >= 8`, so unaligned 8-byte reads at `0` and `len - 8` are in bounds.
        let w0: u64 = unsafe { ptr.cast::<u64>().read_unaligned() };
        let w1: u64 = unsafe { ptr.add(len - 8).cast::<u64>().read_unaligned() };
        return swar_has_uri_ctl(w0) || swar_has_uri_ctl(w1);
    }
    let mut idx: usize = 0;
    while idx < len {
        let b: u8 = bytes[idx];
        if b <= BYTE_SPACE || b == BYTE_DEL {
            return true;
        }
        idx += 1;
    }
    false
}

/// Validates and normalizes a configured path or prefix pattern starting with `/`.
///
/// # Arguments
///
/// - `&str` - Raw configured path or prefix pattern.
///
/// # Returns
///
/// - `HeaderSizeGuardResult<String>` - Normalized path string or [`HeaderSizeGuardError::InvalidPath`].
pub(crate) fn normalize_config_path(raw: &str) -> HeaderSizeGuardResult<String> {
    let trimmed: &str = raw.trim();
    let bytes: &[u8] = trimmed.as_bytes();
    if bytes.is_empty()
        || bytes.len() > MAX_PATH_LEN
        || bytes[0] != BYTE_SLASH
        || bytes
            .iter()
            .any(|&b: &u8| !(BYTE_PRINTABLE_MIN..=BYTE_PRINTABLE_MAX).contains(&b))
    {
        return Err(HeaderSizeGuardError::InvalidPath(raw.to_owned()));
    }
    let clean: &str = trimmed.trim_end_matches('/');
    if clean.is_empty() {
        Ok(ROOT_PATH.to_owned())
    } else {
        Ok(clean.to_owned())
    }
}

/// Validates and lowercases a configured exempt HTTP header name per RFC 9110 `tchar` syntax.
///
/// # Arguments
///
/// - `&str` - Raw configured header name.
///
/// # Returns
///
/// - `HeaderSizeGuardResult<String>` - Lowercased valid header name or [`HeaderSizeGuardError::InvalidHeaderName`].
pub(crate) fn normalize_header_name(raw: &str) -> HeaderSizeGuardResult<String> {
    let trimmed: &str = raw.trim();
    let bytes: &[u8] = trimmed.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_CONFIG_NAME_LEN {
        return Err(HeaderSizeGuardError::InvalidHeaderName(raw.to_owned()));
    }
    for &b in bytes.iter() {
        if !HTTP_TCHAR_LUT[b as usize] {
            return Err(HeaderSizeGuardError::InvalidHeaderName(raw.to_owned()));
        }
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Compiles a deduplicated string list into either a linear small slice or an `XxHash3_64` set.
///
/// # Arguments
///
/// - `Vec<String>` - Normalized unique strings.
/// - `usize` - Maximum count retained in the flat linear slice.
///
/// # Returns
///
/// - `CompiledStringSet` - `(linear_small, hash_set_opt)`.
pub(crate) fn compile_string_set(items: Vec<String>, threshold: usize) -> CompiledStringSet {
    if items.len() <= threshold {
        let small: Box<[Box<str>]> = items
            .into_iter()
            .map(String::into_boxed_str)
            .collect::<Vec<Box<str>>>()
            .into_boxed_slice();
        (small, None)
    } else {
        let mut set: HashSetXxHash3_64<String> = HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
        for item in items {
            let _: bool = set.insert(item);
        }
        (Box::new([]), Some(set))
    }
}

/// Builds a 256-bit first-segment byte prefilter mask and root-slash flag over normalized paths/prefixes.
///
/// # Arguments
///
/// - `&[&str]` - Normalized paths or prefixes starting with `/`.
///
/// # Returns
///
/// - `PrefixFilterMask` - `(first_byte_mask, has_root_entry)`.
pub(crate) fn build_prefix_filter_mask(entries: &[&str]) -> PrefixFilterMask {
    let mut mask: [u64; 4] = [0u64; 4];
    let mut has_root: bool = false;
    for &entry in entries {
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

/// Reports whether `path` passes the 256-bit first-segment byte prefilter mask.
///
/// # Arguments
///
/// - `&str` - Incoming request path.
/// - `&[u64; 4]` - 256-bit prefilter mask over byte 1.
/// - `bool` - Whether a root `"/"` entry is present.
///
/// # Returns
///
/// - `bool` - `true` when `path` may match one of the guarded entries.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn filter_mask_may_match(path: &str, mask: &[u64; 4], has_root: bool) -> bool {
    if has_root {
        return true;
    }
    let bytes: &[u8] = path.as_bytes();
    bytes.len() >= 2 && (mask[(bytes[1] >> 6) as usize] & (1u64 << (bytes[1] & 63))) != 0
}

/// Reports whether `path` matches `prefix` on a clean `/` segment boundary.
///
/// # Arguments
///
/// - `&str` - Incoming request path.
/// - `&str` - Normalized path prefix.
///
/// # Returns
///
/// - `bool` - `true` when `path` equals `prefix` or starts with `prefix/`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    let pre_bytes: &[u8] = prefix.as_bytes();
    let pre_len: usize = pre_bytes.len();
    if pre_len == 1 {
        return true;
    }
    let p_bytes: &[u8] = path.as_bytes();
    let p_len: usize = p_bytes.len();
    if p_len < pre_len || (p_len > pre_len && p_bytes[pre_len] != BYTE_SLASH) {
        return false;
    }
    p_bytes[pre_len - 1] == pre_bytes[pre_len - 1] && &p_bytes[..pre_len] == pre_bytes
}

/// Formats `value` as ASCII decimal into an uninitialized stack buffer using a 2-digit lookup table.
///
/// # Arguments
///
/// - `usize` - Non-negative integer value.
/// - `&mut MaybeUninit<[u8; USIZE_STACK_BUF_LEN]>` - Uninitialized stack buffer.
///
/// # Returns
///
/// - `&str` - Borrowed decimal string slice inside `buf`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn format_usize_stack(
    mut value: usize,
    buf: &mut MaybeUninit<[u8; USIZE_STACK_BUF_LEN]>,
) -> &str {
    let base: *mut u8 = buf.as_mut_ptr().cast::<u8>();
    let mut pos: usize = USIZE_STACK_BUF_LEN;
    unsafe {
        while value >= 100 {
            let pair: usize = (value % 100) * 2;
            value /= 100;
            pos -= 2;
            base.add(pos).write(DEC_DIGITS_LUT[pair]);
            base.add(pos + 1).write(DEC_DIGITS_LUT[pair + 1]);
        }
        if value < 10 {
            pos -= 1;
            base.add(pos).write(BYTE_ZERO + (value as u8));
        } else {
            let pair: usize = value * 2;
            pos -= 2;
            base.add(pos).write(DEC_DIGITS_LUT[pair]);
            base.add(pos + 1).write(DEC_DIGITS_LUT[pair + 1]);
        }
        from_utf8_unchecked(from_raw_parts(
            base.add(pos).cast_const(),
            USIZE_STACK_BUF_LEN - pos,
        ))
    }
}

/// Prebuilds a frozen HTTP/1.1 rejection wire frame (full or `HEAD`) once at engine compile time.
///
/// # Arguments
///
/// - `&str` - Status line (`"431 Request Header Fields Too Large"`, `"414 URI Too Long"`, or `"400 Bad Request"`).
/// - `&str` - Plain-text response body string.
/// - `bool` - `true` to omit the body bytes for `HEAD` responses while keeping `Content-Length`.
///
/// # Returns
///
/// - `Box<[u8]>` - Immutable pre-serialized HTTP/1.1 wire frame.
pub(crate) fn build_frozen_wire(status_line: &str, body: &str, is_head: bool) -> Box<[u8]> {
    let mut len_buf: MaybeUninit<[u8; USIZE_STACK_BUF_LEN]> = MaybeUninit::uninit();
    let len_str: &str = format_usize_stack(body.len(), &mut len_buf);
    let cap: usize = WIRE_HTTP11_PREFIX.len()
        + status_line.len()
        + WIRE_CONTENT_TYPE_LINE.len()
        + DEFAULT_REJECT_CONTENT_TYPE.len()
        + WIRE_CONTENT_LENGTH_LINE.len()
        + len_str.len()
        + WIRE_KEEP_ALIVE_END.len()
        + if is_head { 0 } else { body.len() };
    let mut wire: Vec<u8> = Vec::with_capacity(cap);
    wire.extend_from_slice(WIRE_HTTP11_PREFIX.as_bytes());
    wire.extend_from_slice(status_line.as_bytes());
    wire.extend_from_slice(WIRE_CONTENT_TYPE_LINE.as_bytes());
    wire.extend_from_slice(DEFAULT_REJECT_CONTENT_TYPE.as_bytes());
    wire.extend_from_slice(WIRE_CONTENT_LENGTH_LINE.as_bytes());
    wire.extend_from_slice(len_str.as_bytes());
    wire.extend_from_slice(WIRE_KEEP_ALIVE_END.as_bytes());
    if !is_head {
        wire.extend_from_slice(body.as_bytes());
    }
    wire.into_boxed_slice()
}

/// Maps a [`HeaderSizeGuardViolation`] to its HTTP status code and plain-text diagnostic body.
///
/// # Arguments
///
/// - `HeaderSizeGuardViolation` - Detected guard violation.
///
/// # Returns
///
/// - `RejectionMeta` - `(status_code, body)`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn rejection_meta_for_violation(violation: HeaderSizeGuardViolation) -> RejectionMeta {
    match violation {
        HeaderSizeGuardViolation::HeaderCountExceeded
        | HeaderSizeGuardViolation::HeaderNameTooLong
        | HeaderSizeGuardViolation::HeaderValueTooLong
        | HeaderSizeGuardViolation::TotalHeaderBytesExceeded
        | HeaderSizeGuardViolation::CookieBytesExceeded => {
            (STATUS_431_CODE, DEFAULT_REJECT_431_BODY)
        }
        HeaderSizeGuardViolation::UriTooLong | HeaderSizeGuardViolation::QueryTooLong => {
            (STATUS_414_CODE, DEFAULT_REJECT_414_BODY)
        }
        HeaderSizeGuardViolation::ControlCharDetected => (STATUS_400_CODE, DEFAULT_REJECT_400_BODY),
    }
}

/// Maps a [`HeaderSizeGuardAction`] to its static lowercase diagnostic header label.
///
/// # Arguments
///
/// - `HeaderSizeGuardAction` - Evaluated guard action.
///
/// # Returns
///
/// - `&'static str` - Diagnostic header value (`"allow"`, `"monitor"`, `"reject"`, or `"bypass"`).
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn action_header_label(action: HeaderSizeGuardAction) -> &'static str {
    match action {
        HeaderSizeGuardAction::Allowed => ACTION_LABEL_ALLOW,
        HeaderSizeGuardAction::Monitored => ACTION_LABEL_MONITOR,
        HeaderSizeGuardAction::Rejected => ACTION_LABEL_REJECT,
        HeaderSizeGuardAction::Bypassed => ACTION_LABEL_BYPASS,
    }
}

/// Borrows a mutable attribute slot from `attrs`, avoiding SipHash on small maps.
///
/// # Arguments
///
/// - `&'a mut HashMap<String, ArcAnySendSync>` - Mutable request context attributes.
/// - `&str` - Preformatted internal attribute map key.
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

/// Borrows an immutable attribute slot from `attrs`, avoiding SipHash on small maps.
///
/// # Arguments
///
/// - `&'a HashMap<String, ArcAnySendSync>` - Request context attributes.
/// - `&str` - Preformatted internal attribute map key.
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

/// Stores `summary` under [`ATTR_HEADER_BUDGET_SUMMARY`], reusing any unique slot in place on keep-alive.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `HeaderBudgetSummary` - Evaluated header budget summary.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn store_budget_summary(ctx: &mut Context, summary: HeaderBudgetSummary) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if let Some(slot) = find_attr_mut(attrs, ATTR_HEADER_BUDGET_SUMMARY_MAP_KEY)
        && let Some(any_mut) = Arc::get_mut(slot)
        && let Some(existing) = any_mut.downcast_mut::<HeaderBudgetSummary>()
    {
        *existing = summary;
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(
        ATTR_HEADER_BUDGET_SUMMARY_MAP_KEY.to_owned(),
        Arc::new(summary),
    );
}

/// Reads the evaluated [`HeaderBudgetSummary`] from `ctx` with zero allocation.
///
/// # Arguments
///
/// - `&Context` - Active request context.
///
/// # Returns
///
/// - `Option<HeaderBudgetSummary>` - Stored summary, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn read_budget_summary(ctx: &Context) -> Option<HeaderBudgetSummary> {
    find_attr_ref(ctx.get_attributes(), ATTR_HEADER_BUDGET_SUMMARY_MAP_KEY)
        .and_then(|slot: &ArcAnySendSync| slot.downcast_ref::<HeaderBudgetSummary>().copied())
}

/// Stashes a synchronous rejection violation in `ctx`, reusing any unique slot in place on keep-alive.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `HeaderSizeGuardViolation` - Detected violation to flush asynchronously.
#[cold]
#[inline(never)]
pub(crate) fn stash_guard_reject(ctx: &mut Context, violation: HeaderSizeGuardViolation) {
    if let Some(slot) = find_attr_mut(ctx.get_mut_attributes(), ATTR_HEADER_GUARD_REJECT_MAP_KEY)
        && let Some(any_mut) = Arc::get_mut(slot)
        && let Some(existing) = any_mut.downcast_mut::<HeaderSizeGuardRejectPending>()
    {
        existing.pending = true;
        existing.violation = violation;
        return;
    }
    let _: Option<ArcAnySendSync> = ctx.get_mut_attributes().insert(
        ATTR_HEADER_GUARD_REJECT_MAP_KEY.to_owned(),
        Arc::new(HeaderSizeGuardRejectPending {
            pending: true,
            violation,
        }),
    );
}

/// Consumes any staged synchronous rejection violation from `ctx`, retaining the slot for keep-alive reuse.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
///
/// # Returns
///
/// - `Option<HeaderSizeGuardViolation>` - Pending rejection violation, if staged.
#[cold]
#[inline(never)]
pub(crate) fn take_guard_reject(ctx: &mut Context) -> Option<HeaderSizeGuardViolation> {
    let slot: &mut ArcAnySendSync =
        find_attr_mut(ctx.get_mut_attributes(), ATTR_HEADER_GUARD_REJECT_MAP_KEY)?;
    if let Some(any_mut) = Arc::get_mut(slot)
        && let Some(existing) = any_mut.downcast_mut::<HeaderSizeGuardRejectPending>()
        && existing.pending
    {
        existing.pending = false;
        return Some(existing.violation);
    }
    None
}

/// Updates or inserts both diagnostic headers in a single scan on small response header maps.
///
/// # Arguments
///
/// - `&mut Response` - Target HTTP response.
/// - `&str` - Decimal byte budget string for `X-Header-Budget-Used`.
/// - `&str` - Static action label for `X-Header-Guard-Action`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn upsert_diagnostic_headers_fast(
    response: &mut Response,
    used_str: &str,
    action_str: &str,
) {
    let headers: &mut ResponseHeaders = response.get_mut_headers();
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        let mut found: u8 = 0;
        for (k, vals) in headers.iter_mut() {
            let key: &str = k.as_str();
            let val_opt: Option<&str> = if key == HEADER_X_HEADER_BUDGET_USED {
                found |= DIAG_USED_FOUND_BIT;
                Some(used_str)
            } else if key == HEADER_X_HEADER_GUARD_ACTION {
                found |= DIAG_ACTION_FOUND_BIT;
                Some(action_str)
            } else {
                None
            };
            if let Some(val) = val_opt {
                if let Some(slot) = vals.back_mut() {
                    slot.clear();
                    slot.push_str(val);
                } else {
                    vals.push_back(val.to_owned());
                }
                if found == DIAG_BOTH_FOUND_MASK {
                    return;
                }
            }
        }
        if (found & DIAG_USED_FOUND_BIT) == 0 {
            response.set_header(HEADER_X_HEADER_BUDGET_USED, used_str);
        }
        if (found & DIAG_ACTION_FOUND_BIT) == 0 {
            response.set_header(HEADER_X_HEADER_GUARD_ACTION, action_str);
        }
        return;
    }
    response.set_header(HEADER_X_HEADER_BUDGET_USED, used_str);
    response.set_header(HEADER_X_HEADER_GUARD_ACTION, action_str);
}

/// Computes serialized query string byte length (`k=v&k2=v2`) and optionally scans keys/values for URI CTL smuggling.
///
/// # Arguments
///
/// - `&RequestQuerys` - Parsed request query map.
/// - `bool` - Whether to scan query keys and values for forbidden URI control bytes.
///
/// # Returns
///
/// - `(usize, bool)` - `(query_bytes, ctl_detected)`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn measure_query_bytes(querys: &RequestQuerys, check_ctl: bool) -> (usize, bool) {
    if querys.is_empty() {
        return (0, false);
    }
    let mut total: usize = 0;
    let mut pairs: usize = 0;
    for (key, vals) in querys {
        if check_ctl && has_forbidden_uri_ctl(key.as_bytes()) {
            return (total, true);
        }
        if vals.is_empty() {
            total += key.len();
            pairs += 1;
        } else {
            for val in vals {
                if check_ctl && has_forbidden_uri_ctl(val.as_bytes()) {
                    return (total, true);
                }
                total += key.len() + 1 + val.len();
                pairs += 1;
            }
        }
    }
    if pairs > 1 {
        total += pairs - 1;
    }
    (total, false)
}
