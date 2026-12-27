use super::*;

/// Advances one SplitMix64 mixing step to initialize `xoroshiro128++` state from a 64-bit seed.
///
/// # Arguments
///
/// - `&mut u64` - Mutable SplitMix64 state word.
///
/// # Returns
///
/// - `u64` - Mixed 64-bit output word.
#[inline(always)]
pub(crate) fn splitmix64_next(state: &mut u64) -> u64 {
    *state = state.wrapping_add(SPLITMIX64_GAMMA);
    let mut z: u64 = *state;
    z = (z ^ (z >> 30)).wrapping_mul(SPLITMIX64_MUL1);
    z = (z ^ (z >> 27)).wrapping_mul(SPLITMIX64_MUL2);
    z ^ (z >> 31)
}

/// Maps a 64-bit uniform value onto `[0, 10_000)` using zero-float, zero-division Lemire scaling.
///
/// # Arguments
///
/// - `u64` - Uniform 64-bit random or hashed value.
///
/// # Returns
///
/// - `u16` - Basis-point bucket in `0..10_000`.
#[inline(always)]
pub(crate) fn u64_to_bps_bucket(value: u64) -> u16 {
    ((u128::from(value) * u128::from(MAX_SAMPLE_BPS)) >> 64) as u16
}

/// Computes a deterministic 64-bit `XxHash3_64` digest over `bytes`.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
///
/// # Returns
///
/// - `u64` - 64-bit hash value.
#[inline(always)]
pub(crate) fn hash_bytes_xxh3(bytes: &[u8]) -> u64 {
    XxHash3_64::oneshot(bytes)
}

/// Formats a 64-bit integer into a 16-character lowercase hexadecimal correlation identifier.
///
/// # Arguments
///
/// - `u64` - 64-bit random value from per-thread `xoroshiro128++`.
///
/// # Returns
///
/// - `String` - 16-character lowercase hex string.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn format_hex_u64(value: u64) -> String {
    let buf: [u8; 16] = [
        HEX_LOWER[((value >> 60) & 0x0f) as usize],
        HEX_LOWER[((value >> 56) & 0x0f) as usize],
        HEX_LOWER[((value >> 52) & 0x0f) as usize],
        HEX_LOWER[((value >> 48) & 0x0f) as usize],
        HEX_LOWER[((value >> 44) & 0x0f) as usize],
        HEX_LOWER[((value >> 40) & 0x0f) as usize],
        HEX_LOWER[((value >> 36) & 0x0f) as usize],
        HEX_LOWER[((value >> 32) & 0x0f) as usize],
        HEX_LOWER[((value >> 28) & 0x0f) as usize],
        HEX_LOWER[((value >> 24) & 0x0f) as usize],
        HEX_LOWER[((value >> 20) & 0x0f) as usize],
        HEX_LOWER[((value >> 16) & 0x0f) as usize],
        HEX_LOWER[((value >> 12) & 0x0f) as usize],
        HEX_LOWER[((value >> 8) & 0x0f) as usize],
        HEX_LOWER[((value >> 4) & 0x0f) as usize],
        HEX_LOWER[(value & 0x0f) as usize],
    ];
    // SAFETY: Every byte in `buf` comes from ASCII `HEX_LOWER`.
    let text: &str = unsafe { from_utf8_unchecked(&buf) };
    text.to_owned()
}

/// Validates an HTTP header name using 16-byte NEON/SSE2 fast scanning with an RFC 9110 `tchar` fallback.
///
/// # Arguments
///
/// - `&str` - Candidate header name.
///
/// # Returns
///
/// - `bool` - `true` when `name` is non-empty and every byte is a valid RFC 9110 `tchar`.
#[inline(always)]
pub(crate) fn is_valid_header_name_simd(name: &str) -> bool {
    let bytes: &[u8] = name.as_bytes();
    let len: usize = bytes.len();
    if len == 0 {
        return false;
    }
    let mut pos: usize = 0;
    #[cfg(target_arch = "aarch64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let vla: uint8x16_t = vdupq_n_u8(b'a');
            let vlz: uint8x16_t = vdupq_n_u8(b'z');
            let vua: uint8x16_t = vdupq_n_u8(b'A');
            let vuz: uint8x16_t = vdupq_n_u8(b'Z');
            let v0: uint8x16_t = vdupq_n_u8(b'0');
            let v9: uint8x16_t = vdupq_n_u8(b'9');
            let vdash: uint8x16_t = vdupq_n_u8(b'-');
            let vunder: uint8x16_t = vdupq_n_u8(b'_');
            while pos + 16 <= len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(pos));
                let is_lower: uint8x16_t = vandq_u8(vcgeq_u8(chunk, vla), vcleq_u8(chunk, vlz));
                let is_upper: uint8x16_t = vandq_u8(vcgeq_u8(chunk, vua), vcleq_u8(chunk, vuz));
                let is_digit: uint8x16_t = vandq_u8(vcgeq_u8(chunk, v0), vcleq_u8(chunk, v9));
                let is_punct: uint8x16_t =
                    vorrq_u8(vceqq_u8(chunk, vdash), vceqq_u8(chunk, vunder));
                let ok: uint8x16_t =
                    vorrq_u8(vorrq_u8(is_lower, is_upper), vorrq_u8(is_digit, is_punct));
                if vminvq_u8(ok) == 0 {
                    break;
                }
                pos += 16;
            }
            if pos >= 16 && pos < len {
                let tail: uint8x16_t = vld1q_u8(ptr.add(len - 16));
                let is_lower: uint8x16_t = vandq_u8(vcgeq_u8(tail, vla), vcleq_u8(tail, vlz));
                let is_upper: uint8x16_t = vandq_u8(vcgeq_u8(tail, vua), vcleq_u8(tail, vuz));
                let is_digit: uint8x16_t = vandq_u8(vcgeq_u8(tail, v0), vcleq_u8(tail, v9));
                let is_punct: uint8x16_t = vorrq_u8(vceqq_u8(tail, vdash), vceqq_u8(tail, vunder));
                let ok: uint8x16_t =
                    vorrq_u8(vorrq_u8(is_lower, is_upper), vorrq_u8(is_digit, is_punct));
                if vminvq_u8(ok) != 0 {
                    return true;
                }
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let vla: __m128i = _mm_set1_epi8((b'a' - 1) as i8);
            let vlz: __m128i = _mm_set1_epi8((b'z' + 1) as i8);
            let vua: __m128i = _mm_set1_epi8((b'A' - 1) as i8);
            let vuz: __m128i = _mm_set1_epi8((b'Z' + 1) as i8);
            let v0: __m128i = _mm_set1_epi8((b'0' - 1) as i8);
            let v9: __m128i = _mm_set1_epi8((b'9' + 1) as i8);
            let vdash: __m128i = _mm_set1_epi8(b'-' as i8);
            let vunder: __m128i = _mm_set1_epi8(b'_' as i8);
            while pos + 16 <= len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(pos).cast::<__m128i>());
                let is_lower: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(chunk, vla), _mm_cmplt_epi8(chunk, vlz));
                let is_upper: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(chunk, vua), _mm_cmplt_epi8(chunk, vuz));
                let is_digit: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(chunk, v0), _mm_cmplt_epi8(chunk, v9));
                let is_punct: __m128i =
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, vdash), _mm_cmpeq_epi8(chunk, vunder));
                let ok: __m128i = _mm_or_si128(
                    _mm_or_si128(is_lower, is_upper),
                    _mm_or_si128(is_digit, is_punct),
                );
                if _mm_movemask_epi8(ok) != 0xFFFF {
                    break;
                }
                pos += 16;
            }
            if pos >= 16 && pos < len {
                let tail: __m128i = _mm_loadu_si128(ptr.add(len - 16).cast::<__m128i>());
                let is_lower: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(tail, vla), _mm_cmplt_epi8(tail, vlz));
                let is_upper: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(tail, vua), _mm_cmplt_epi8(tail, vuz));
                let is_digit: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(tail, v0), _mm_cmplt_epi8(tail, v9));
                let is_punct: __m128i =
                    _mm_or_si128(_mm_cmpeq_epi8(tail, vdash), _mm_cmpeq_epi8(tail, vunder));
                let ok: __m128i = _mm_or_si128(
                    _mm_or_si128(is_lower, is_upper),
                    _mm_or_si128(is_digit, is_punct),
                );
                if _mm_movemask_epi8(ok) == 0xFFFF {
                    return true;
                }
            }
        }
    }
    while pos < len {
        if !TCHAR_TABLE[bytes[pos] as usize] {
            return false;
        }
        pos += 1;
    }
    true
}

/// Validates an HTTP header value using an 8-byte SWAR scan over printable ASCII plus a scalar tail.
///
/// # Arguments
///
/// - `&[u8]` - Header value byte slice.
///
/// # Returns
///
/// - `bool` - `true` when no forbidden control bytes (`NUL`, `CR`, `LF`, `DEL`, or non-HTAB CTL) appear.
#[inline(always)]
pub(crate) fn is_valid_header_value_swar(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    let mut pos: usize = 0;
    while pos + 8 <= len {
        let word: u64 = u64::from_ne_bytes([
            bytes[pos],
            bytes[pos + 1],
            bytes[pos + 2],
            bytes[pos + 3],
            bytes[pos + 4],
            bytes[pos + 5],
            bytes[pos + 6],
            bytes[pos + 7],
        ]);
        let mut bad_mask: u64 = word & SWAR_HIGH_BITS;
        bad_mask |= word.wrapping_sub(SWAR_SPACES) & !word & SWAR_HIGH_BITS;
        let xored_del: u64 = word ^ SWAR_DEL;
        bad_mask |= xored_del.wrapping_sub(SWAR_LO_ONES) & !xored_del & SWAR_HIGH_BITS;
        if bad_mask != 0 {
            break;
        }
        pos += 8;
    }
    while pos < len {
        let byte: u8 = bytes[pos];
        if (byte < 0x20 && byte != b'\t') || byte == 0x7f {
            return false;
        }
        pos += 1;
    }
    true
}

/// Validates an HTTP header value using 16-byte NEON/SSE2 fast scanning with an 8-byte SWAR fallback.
///
/// # Arguments
///
/// - `&str` - Candidate header value.
///
/// # Returns
///
/// - `bool` - `true` when no forbidden control bytes appear.
#[inline(always)]
pub(crate) fn is_valid_header_value_simd(value: &str) -> bool {
    let bytes: &[u8] = value.as_bytes();
    let len: usize = bytes.len();
    let mut pos: usize = 0;
    #[cfg(target_arch = "aarch64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let vspace: uint8x16_t = vdupq_n_u8(0x20);
            let vtilde: uint8x16_t = vdupq_n_u8(0x7e);
            let vtab: uint8x16_t = vdupq_n_u8(b'\t');
            while pos + 16 <= len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(pos));
                let is_print: uint8x16_t =
                    vandq_u8(vcgeq_u8(chunk, vspace), vcleq_u8(chunk, vtilde));
                let ok: uint8x16_t = vorrq_u8(is_print, vceqq_u8(chunk, vtab));
                if vminvq_u8(ok) == 0 {
                    break;
                }
                pos += 16;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let v1f: __m128i = _mm_set1_epi8(0x1f);
            let v7f: __m128i = _mm_set1_epi8(0x7f);
            let vtab: __m128i = _mm_set1_epi8(b'\t' as i8);
            while pos + 16 <= len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(pos).cast::<__m128i>());
                let is_print: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(chunk, v1f), _mm_cmplt_epi8(chunk, v7f));
                let ok: __m128i = _mm_or_si128(is_print, _mm_cmpeq_epi8(chunk, vtab));
                if _mm_movemask_epi8(ok) != 0xFFFF {
                    break;
                }
                pos += 16;
            }
        }
    }
    is_valid_header_value_swar(&bytes[pos..])
}

/// Validates a configured shadow target URI or label at compile time.
///
/// # Arguments
///
/// - `&str` - Candidate target string.
///
/// # Returns
///
/// - `bool` - `true` when non-empty and free of whitespace or control bytes.
pub(crate) fn is_valid_target(target: &str) -> bool {
    !target.is_empty() && target.bytes().all(|byte: u8| byte > 0x20 && byte < 0x7f)
}

/// Validates a configured route path or prefix at compile time.
///
/// # Arguments
///
/// - `&str` - Candidate path or prefix.
///
/// # Returns
///
/// - `bool` - `true` when starting with `/` and containing no control bytes or whitespace.
pub(crate) fn is_valid_path(path: &str) -> bool {
    path.starts_with('/') && path.bytes().all(|byte: u8| byte > 0x20 && byte < 0x7f)
}

/// Normalizes a configured path prefix by trimming redundant trailing slashes (keeping `"/"`).
///
/// # Arguments
///
/// - `&str` - Validated route prefix.
///
/// # Returns
///
/// - `String` - Normalized prefix string.
pub(crate) fn normalize_prefix(prefix: &str) -> String {
    let trimmed: &str = prefix.trim_end_matches('/');
    if trimmed.is_empty() {
        "/".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Checks whether `path` matches `prefix` on a path segment boundary.
///
/// # Arguments
///
/// - `&str` - Incoming request path.
/// - `&str` - Normalized path prefix.
///
/// # Returns
///
/// - `bool` - `true` when `path` equals `prefix` or starts with `prefix/` (or `prefix == "/"`).
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn matches_segment_prefix(path: &str, prefix: &str) -> bool {
    let pref_bytes: &[u8] = prefix.as_bytes();
    let plen: usize = pref_bytes.len();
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
    if path_bytes[plen - 1] != pref_bytes[plen - 1] {
        return false;
    }
    &path_bytes[..plen] == pref_bytes
}

/// Maps an HTTP [`Method`] to its bit flag in `allowed_methods`.
///
/// # Arguments
///
/// - `&Method` - Incoming HTTP method.
///
/// # Returns
///
/// - `u16` - Corresponding `METHOD_BIT_*` flag.
#[inline(always)]
pub(crate) fn method_to_bit(method: &Method) -> u16 {
    match method {
        Method::Get => METHOD_BIT_GET,
        Method::Head => METHOD_BIT_HEAD,
        Method::Post => METHOD_BIT_POST,
        Method::Put => METHOD_BIT_PUT,
        Method::Delete => METHOD_BIT_DELETE,
        Method::Patch => METHOD_BIT_PATCH,
        Method::Options => METHOD_BIT_OPTIONS,
        Method::Connect => METHOD_BIT_CONNECT,
        Method::Trace => METHOD_BIT_TRACE,
        Method::Unknown(_) => METHOD_BIT_OTHER,
    }
}

/// Compiles exact excluded paths into a small linear slice or `XxHash3_64` hash set.
///
/// # Arguments
///
/// - `&[String]` - Configured exact excluded paths.
///
/// # Returns
///
/// - `Result<CompiledExcludePaths, ShadowError>` - Compiled path table or validation error.
pub(crate) fn compile_exclude_paths(paths: &[String]) -> Result<CompiledExcludePaths, ShadowError> {
    for path in paths {
        if !is_valid_path(path) {
            return Err(ShadowError::InvalidPath(path.clone()));
        }
    }
    if paths.len() <= EXCLUDE_SET_THRESHOLD {
        Ok((paths.to_vec().into_boxed_slice(), None))
    } else {
        let mut set: HashSetXxHash3_64<String> = HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
        set.reserve(paths.len());
        for path in paths {
            let _: bool = set.insert(path.clone());
        }
        Ok((Vec::new().into_boxed_slice(), Some(set)))
    }
}

/// Compiles normalized segment-bounded path prefixes after validation.
///
/// # Arguments
///
/// - `&[String]` - Configured path prefixes.
///
/// # Returns
///
/// - `Result<Box<[String]>, ShadowError>` - Normalized prefix array or validation error.
pub(crate) fn compile_prefixes(prefixes: &[String]) -> Result<Box<[String]>, ShadowError> {
    let mut out: Vec<String> = Vec::with_capacity(prefixes.len());
    for prefix in prefixes {
        if !is_valid_path(prefix) {
            return Err(ShadowError::InvalidPath(prefix.clone()));
        }
        out.push(normalize_prefix(prefix));
    }
    Ok(out.into_boxed_slice())
}

/// Returns the first value of a request header matched case-insensitively without allocating.
///
/// Uses an `O(1)` direct lookup on normalized lowercase keys before falling back to a
/// case-insensitive scan for manually constructed mixed-case headers.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Request header map.
/// - `&str` - Lowercase target header name.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed first header value when present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_header_value_ci<'a>(
    headers: &'a RequestHeaders,
    lower_name: &str,
) -> Option<&'a str> {
    if headers.is_empty() {
        return None;
    }
    if let Some(values) = headers.get(lower_name) {
        return values.front().map(String::as_str);
    }
    for (name, values) in headers {
        if name.eq_ignore_ascii_case(lower_name) {
            return values.front().map(String::as_str);
        }
    }
    None
}

/// Stores [`ShadowDecisionRecord`] in `ctx`, reusing any unique existing `Arc` slot in place.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `ShadowDecisionRecord` - Decision metadata to store under [`ATTR_SHADOW_DECISION`].
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn put_shadow_decision(ctx: &mut Context, record: ShadowDecisionRecord) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let slot_opt: Option<&mut ArcAnySendSync> = if attrs.is_empty() {
        None
    } else if attrs.len() <= 2 {
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| {
                k.as_str() == ATTR_SHADOW_DECISION_MAP_KEY
            })
            .map(|(_, slot): (&String, &mut ArcAnySendSync)| slot)
    } else {
        attrs.get_mut(ATTR_SHADOW_DECISION_MAP_KEY)
    };
    if let Some(slot) = slot_opt {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<ShadowDecisionRecord>()
        {
            *existing = record;
            return;
        }
        *slot = Arc::new(record);
        return;
    }
    let _: Option<ArcAnySendSync> =
        attrs.insert(ATTR_SHADOW_DECISION_MAP_KEY.to_owned(), Arc::new(record));
}

/// Serializes request query parameters into a canonical `k=v&...` string without leading `?`.
///
/// # Arguments
///
/// - `&RequestQuerys` - Parsed request query map.
///
/// # Returns
///
/// - `String` - Reconstructed query string (empty when no query parameters exist).
pub(crate) fn serialize_query(querys: &RequestQuerys) -> String {
    if querys.is_empty() {
        return String::new();
    }
    let mut pairs: Vec<(&str, &str)> = Vec::with_capacity(querys.len());
    let mut total_len: usize = 0;
    for (key, values) in querys {
        for value in values {
            if total_len > 0 {
                total_len += 1;
            }
            total_len += key.len();
            if !value.is_empty() {
                total_len += 1 + value.len();
            }
            pairs.push((key.as_str(), value.as_str()));
        }
    }
    pairs.sort_unstable();
    let mut out: String = String::with_capacity(total_len);
    for (idx, (key, value)) in pairs.iter().enumerate() {
        if idx > 0 {
            out.push('&');
        }
        out.push_str(key);
        if !value.is_empty() {
            out.push('=');
            out.push_str(value);
        }
    }
    out
}

/// Returns the worker-local stripe index into [`ShadowEngineInner::telemetry`].
///
/// # Returns
///
/// - `usize` - Stripe index in `0..TELEMETRY_STRIPE_COUNT`.
#[inline(always)]
pub(crate) fn current_telemetry_stripe() -> usize {
    TELEMETRY_STRIPE_IDX.with(|idx: &usize| *idx)
}

/// Draws the next uniform 64-bit value from the worker-local `xoroshiro128++` PRNG.
///
/// # Returns
///
/// - `u64` - Uniform 64-bit pseudo-random word.
#[inline(always)]
pub(crate) fn next_thread_random_u64() -> u64 {
    SHADOW_RNG.with(|cell: &Cell<Xoroshiro128PlusPlus>| {
        let mut rng: Xoroshiro128PlusPlus = cell.get();
        let value: u64 = rng.next_u64();
        cell.set(rng);
        value
    })
}
