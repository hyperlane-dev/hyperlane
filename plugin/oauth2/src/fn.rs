use super::*;

/// Initializes the monotonic wall-clock anchor once on cold startup.
///
/// # Returns
///
/// - `OAuth2ClockAnchor` - Initialized monotonic anchor.
#[cold]
#[inline(never)]
fn init_oauth2_clock_anchor() -> OAuth2ClockAnchor {
    let unix_secs: u64 = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |dur: Duration| dur.as_secs());
    OAuth2ClockAnchor {
        instant: Instant::now(),
        unix_secs,
    }
}

/// Returns the current Unix epoch timestamp in seconds using a monotonic anchor after first initialization.
///
/// # Returns
///
/// - `u64` - Current Unix timestamp in seconds.
#[inline(always)]
pub(crate) fn current_unix_secs() -> u64 {
    let anchor: &OAuth2ClockAnchor = OAUTH2_CLOCK_ANCHOR.get_or_init(init_oauth2_clock_anchor);
    anchor
        .unix_secs
        .saturating_add(anchor.instant.elapsed().as_secs())
}

/// Returns this worker thread's stable telemetry stripe index in `0..SHARD_COUNT`.
///
/// # Returns
///
/// - `usize` - Thread-local stripe index.
#[inline(always)]
pub(crate) fn current_telemetry_stripe() -> usize {
    OAUTH2_THREAD_STRIPE.with(|stripe: &usize| *stripe)
}

/// Computes a deterministic 64-bit shard hash for `token` using 8-byte unaligned word mixing.
///
/// # Arguments
///
/// - `&str` - OAuth 2.0 access token string.
///
/// # Returns
///
/// - `u64` - 64-bit mixed hash value.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn token_hash_u64(token: &str) -> u64 {
    let bytes: &[u8] = token.as_bytes();
    let (chunks, tail): (&[[u8; 8]], &[u8]) = bytes.as_chunks::<8>();
    let mut hash: u64 = bytes.len() as u64;
    for &block in chunks {
        let word: u64 = u64::from_ne_bytes(block);
        hash = (hash.rotate_left(5) ^ word).wrapping_mul(TOKEN_HASH_K);
    }
    for &byte in tail {
        hash = (hash.rotate_left(5) ^ u64::from(byte)).wrapping_mul(TOKEN_HASH_K);
    }
    hash ^ (hash >> 32)
}

/// Sets `byte` inside a 256-bit four-word lookup mask.
///
/// # Arguments
///
/// - `&mut [u64; 4]` - Destination 256-bit mask.
/// - `u8` - Byte value to insert.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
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
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn mask256_has(mask: &[u64; 4], byte: u8) -> bool {
    (mask[(byte >> 6) as usize] & (1u64 << (byte & 63))) != 0
}

/// Borrows the first value of lowercased request header `lower_name`, avoiding SipHash on small maps.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Incoming HTTP request headers.
/// - `&str` - Lowercased header name.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed first header value, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_header_front_ref<'a>(
    headers: &'a RequestHeaders,
    lower_name: &str,
) -> Option<&'a str> {
    if headers.is_empty() {
        return None;
    }
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        let tb: &[u8] = lower_name.as_bytes();
        let tlen: usize = tb.len();
        for (k, vals) in headers.iter() {
            if k.len() == tlen && k.as_bytes() == tb {
                return vals.front().map(String::as_str);
            }
        }
        return None;
    }
    headers
        .get(lower_name)
        .and_then(|vals: &VecDeque<String>| vals.front())
        .map(String::as_str)
}

/// Borrows the first value of query parameter `key`, avoiding SipHash on small maps.
///
/// # Arguments
///
/// - `&'a RequestQuerys` - Incoming HTTP request query map.
/// - `&str` - Exact query parameter name.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed first query value, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_query_front_ref<'a>(querys: &'a RequestQuerys, key: &str) -> Option<&'a str> {
    if querys.is_empty() {
        return None;
    }
    if querys.capacity() <= SMALL_MAP_CAP_LIMIT {
        let tb: &[u8] = key.as_bytes();
        let tlen: usize = tb.len();
        for (k, vals) in querys.iter() {
            if k.len() == tlen && k.as_bytes() == tb {
                return vals.front().map(String::as_str);
            }
        }
        return None;
    }
    querys
        .get(key)
        .and_then(|vals: &VecDeque<String>| vals.front())
        .map(String::as_str)
}

/// Borrows an attribute slot from `attrs`, avoiding SipHash on compact attribute maps.
///
/// # Arguments
///
/// - `&'a HashMap<String, ArcAnySendSync>` - Context attribute map.
/// - `&str` - Preformatted internal attribute map key.
///
/// # Returns
///
/// - `Option<&'a ArcAnySendSync>` - Matching attribute slot, if present.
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
        let kb: &[u8] = key.as_bytes();
        let klen: usize = kb.len();
        for (k, v) in attrs.iter() {
            if k.len() == klen && k.as_bytes() == kb {
                return Some(v);
            }
        }
        return None;
    }
    attrs.get(key)
}

/// Borrows a mutable attribute slot from `attrs`, avoiding SipHash on compact attribute maps.
///
/// # Arguments
///
/// - `&'a mut HashMap<String, ArcAnySendSync>` - Mutable context attribute map.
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
        let kb: &[u8] = key.as_bytes();
        let klen: usize = kb.len();
        for (k, v) in attrs.iter_mut() {
            if k.len() == klen && k.as_bytes() == kb {
                return Some(v);
            }
        }
        return None;
    }
    attrs.get_mut(key)
}

/// Sets or updates a single-value request header in place, reusing existing key/buffer allocations on keep-alive.
///
/// # Arguments
///
/// - `&mut RequestHeaders` - Target request header map.
/// - `&str` - Lowercase header name.
/// - `&str` - Header value to write.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_req_header_reuse(headers: &mut RequestHeaders, name: &str, value: &str) {
    let slot_opt: Option<&mut VecDeque<String>> = if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        let nb: &[u8] = name.as_bytes();
        let nlen: usize = nb.len();
        let mut found: Option<&mut VecDeque<String>> = None;
        for (k, vals) in headers.iter_mut() {
            if k.len() == nlen && k.as_bytes() == nb {
                found = Some(vals);
                break;
            }
        }
        found
    } else {
        headers.get_mut(name)
    };
    if let Some(vals) = slot_opt {
        if let Some(first) = vals.front_mut() {
            first.clear();
            first.push_str(value);
            vals.truncate(1);
        } else {
            vals.push_back(value.to_owned());
        }
        return;
    }
    let _: Option<VecDeque<String>> =
        headers.insert(name.to_owned(), VecDeque::from([value.to_owned()]));
}

/// Maps a Hyperlane [`Method`] into its corresponding 16-bit method bitmask bit.
///
/// # Arguments
///
/// - `&Method` - Request HTTP method.
///
/// # Returns
///
/// - `u16` - Single-bit method mask.
#[inline(always)]
pub(crate) fn method_bit(method: &Method) -> u16 {
    match method {
        Method::Get => METHOD_MASK_GET,
        Method::Post => METHOD_MASK_POST,
        Method::Put => METHOD_MASK_PUT,
        Method::Delete => METHOD_MASK_DELETE,
        Method::Patch => METHOD_MASK_PATCH,
        Method::Head => METHOD_MASK_HEAD,
        Method::Options => METHOD_MASK_OPTIONS,
        Method::Connect => METHOD_MASK_CONNECT,
        Method::Trace => METHOD_MASK_TRACE,
        Method::Unknown(_) => METHOD_MASK_OTHER,
    }
}

/// Normalizes a configured path prefix, trimming any redundant trailing `/` except root `"/"`.
///
/// # Arguments
///
/// - `&str` - Raw configured path prefix.
///
/// # Returns
///
/// - `Result<String, OAuth2Error>` - Normalized prefix or [`OAuth2Error::InvalidPath`].
pub(crate) fn normalize_prefix(raw: &str) -> Result<String, OAuth2Error> {
    if !raw.starts_with('/') {
        return Err(OAuth2Error::InvalidPath(raw.to_owned()));
    }
    if raw.len() > 1 && raw.ends_with('/') {
        Ok(raw.trim_end_matches('/').to_owned())
    } else {
        Ok(raw.to_owned())
    }
}

/// Validates an exact configured route path starting with `/`.
///
/// # Arguments
///
/// - `&str` - Raw exact route path.
///
/// # Returns
///
/// - `Result<String, OAuth2Error>` - Validated path or [`OAuth2Error::InvalidPath`].
pub(crate) fn validate_exact_path(raw: &str) -> Result<String, OAuth2Error> {
    if !raw.starts_with('/') {
        return Err(OAuth2Error::InvalidPath(raw.to_owned()));
    }
    Ok(raw.to_owned())
}

/// Checks whether `path` matches a normalized segment-bounded prefix.
///
/// # Arguments
///
/// - `&str` - Incoming request path.
/// - `&str` - Normalized prefix starting with `/`.
///
/// # Returns
///
/// - `bool` - `true` when `path` equals `prefix` or starts with `prefix` followed by `/`.
#[inline(always)]
pub(crate) fn segment_prefix_matches(path: &str, prefix: &str) -> bool {
    let pb: &[u8] = path.as_bytes();
    let pr: &[u8] = prefix.as_bytes();
    let pr_len: usize = pr.len();
    if pr_len == 1 {
        return pb.first() == Some(&b'/');
    }
    if pb.len() < pr_len {
        return false;
    }
    if pb.len() > pr_len && pb[pr_len] != b'/' {
        return false;
    }
    pb[pr_len - 1] == pr[pr_len - 1] && &pb[..pr_len] == pr
}

/// Validates whether a configured `WWW-Authenticate` realm is non-empty safe ASCII without quotes or control bytes.
///
/// # Arguments
///
/// - `&str` - Configured realm string.
///
/// # Returns
///
/// - `bool` - `true` when safe to embed inside `realm="..."`.
#[inline(always)]
pub(crate) fn is_valid_realm(realm: &str) -> bool {
    !realm.is_empty()
        && realm
            .bytes()
            .all(|byte: u8| (0x20..=0x7E).contains(&byte) && byte != b'"' && byte != b'\\')
}

/// Validates whether a scope token conforms to RFC 6749 `scope-token` syntax.
///
/// # Arguments
///
/// - `&str` - Scope name to validate.
///
/// # Returns
///
/// - `bool` - `true` when non-empty and composed solely of valid RFC 6749 scope-token bytes.
#[inline(always)]
pub(crate) fn is_valid_scope_token(scope: &str) -> bool {
    !scope.is_empty()
        && scope
            .bytes()
            .all(|byte: u8| SCOPE_TOKEN_TABLE[usize::from(byte)])
}

/// Validates an RFC 6750 `b64token` Bearer token using 6-instruction NEON `vqtbl1q_u8` / SSE2 SIMD with a scalar table tail.
///
/// # Arguments
///
/// - `&[u8]` - Candidate Bearer token bytes.
///
/// # Returns
///
/// - `bool` - `true` when non-empty, within [`MAX_BEARER_TOKEN_LEN`], and every byte is a valid `b64token` character.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn is_valid_bearer_token(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    if len == 0 || len > MAX_BEARER_TOKEN_LEN {
        return false;
    }
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        unsafe {
            let bitset: uint8x16_t = vld1q_u8(BEARER_TOKEN_BITSET_128.as_ptr());
            let bit_lut: uint8x16_t = vld1q_u8(NEON_BIT_MASK_LUT.as_ptr());
            let v7: uint8x16_t = vdupq_n_u8(7);
            let mut acc: uint8x16_t = vdupq_n_u8(0xFF);
            let mut idx: usize = 0;
            while idx + 16 < len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let row: uint8x16_t = vqtbl1q_u8(bitset, vshrq_n_u8::<3>(chunk));
                let mask: uint8x16_t = vqtbl1q_u8(bit_lut, vandq_u8(chunk, v7));
                acc = vandq_u8(acc, vtstq_u8(row, mask));
                idx += 16;
            }
            let tail: uint8x16_t = vld1q_u8(ptr.add(len - 16));
            let row: uint8x16_t = vqtbl1q_u8(bitset, vshrq_n_u8::<3>(tail));
            let mask: uint8x16_t = vqtbl1q_u8(bit_lut, vandq_u8(tail, v7));
            acc = vandq_u8(acc, vtstq_u8(row, mask));
            return vminvq_u8(acc) != 0;
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        unsafe {
            let vla: __m128i = _mm_set1_epi8((b'a' - 1) as i8);
            let vlz: __m128i = _mm_set1_epi8((b'z' + 1) as i8);
            let vcase: __m128i = _mm_set1_epi8(0x20);
            let v0: __m128i = _mm_set1_epi8((b'0' - 1) as i8);
            let v9: __m128i = _mm_set1_epi8((b'9' + 1) as i8);
            let vdash: __m128i = _mm_set1_epi8(b'-' as i8);
            let vdot: __m128i = _mm_set1_epi8(b'.' as i8);
            let vunder: __m128i = _mm_set1_epi8(b'_' as i8);
            let vtilde: __m128i = _mm_set1_epi8(b'~' as i8);
            let vplus: __m128i = _mm_set1_epi8(b'+' as i8);
            let vslash: __m128i = _mm_set1_epi8(b'/' as i8);
            let veq: __m128i = _mm_set1_epi8(b'=' as i8);
            let mut idx: usize = 0;
            loop {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let folded: __m128i = _mm_or_si128(chunk, vcase);
                let is_alpha: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(folded, vla), _mm_cmplt_epi8(folded, vlz));
                let is_digit: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(chunk, v0), _mm_cmplt_epi8(chunk, v9));
                let punct_a: __m128i = _mm_or_si128(
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, vdash), _mm_cmpeq_epi8(chunk, vdot)),
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, vunder), _mm_cmpeq_epi8(chunk, vtilde)),
                );
                let punct_b: __m128i = _mm_or_si128(
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, vplus), _mm_cmpeq_epi8(chunk, vslash)),
                    _mm_cmpeq_epi8(chunk, veq),
                );
                let ok: __m128i = _mm_or_si128(
                    _mm_or_si128(is_alpha, is_digit),
                    _mm_or_si128(punct_a, punct_b),
                );
                if _mm_movemask_epi8(ok) != 0xFFFF {
                    return false;
                }
                if idx + 16 >= len {
                    return true;
                }
                idx += 16;
                if idx + 16 > len {
                    idx = len - 16;
                }
            }
        }
    }
    let mut idx: usize = 0;
    while idx < len {
        if !BEARER_TOKEN_CHAR_TABLE[usize::from(bytes[idx])] {
            return false;
        }
        idx += 1;
    }
    true
}

/// Extracts and validates an RFC 6750 `Authorization: Bearer <token>` value.
///
/// # Arguments
///
/// - `&str` - Raw `Authorization` header value.
///
/// # Returns
///
/// - `Option<Result<&str, OAuth2RejectReason>>` - `None` when not a Bearer scheme, `Some(Ok(token))` when valid, or `Some(Err(InvalidTokenFormat))`.
#[inline]
pub(crate) fn extract_bearer_from_header(
    header_value: &str,
) -> Option<Result<&str, OAuth2RejectReason>> {
    let trimmed_start: &str = header_value.trim_ascii_start();
    let bytes: &[u8] = trimmed_start.as_bytes();
    if bytes.len() < BEARER_PREFIX.len() {
        return None;
    }
    if &bytes[..BEARER_PREFIX.len()] != BEARER_TITLE_PREFIX
        && !bytes[..BEARER_PREFIX.len()].eq_ignore_ascii_case(BEARER_PREFIX)
    {
        return None;
    }
    let token: &str = trimmed_start[BEARER_PREFIX.len()..].trim_ascii();
    if !is_valid_bearer_token(token.as_bytes()) {
        return Some(Err(OAuth2RejectReason::InvalidTokenFormat));
    }
    Some(Ok(token))
}

/// Extracts `access_token=<value>` from an `application/x-www-form-urlencoded` body.
///
/// # Arguments
///
/// - `&[u8]` - Raw HTTP request body bytes.
///
/// # Returns
///
/// - `Option<Result<&str, OAuth2RejectReason>>` - `None` when absent, `Some(Ok(token))` when valid, or `Some(Err(InvalidTokenFormat))`.
pub(crate) fn extract_token_from_form(body: &[u8]) -> Option<Result<&str, OAuth2RejectReason>> {
    let body_str: &str = from_utf8(body).ok()?;
    for pair in body_str.split('&') {
        let Some((key, value)) = pair.split_once('=') else {
            continue;
        };
        if key == ACCESS_TOKEN_PARAM {
            if !is_valid_bearer_token(value.as_bytes()) {
                return Some(Err(OAuth2RejectReason::InvalidTokenFormat));
            }
            return Some(Ok(value));
        }
    }
    None
}

/// Constant-time byte-slice comparison using 16-byte NEON/SSE2 SIMD chunks.
///
/// # Arguments
///
/// - `&[u8]` - Left byte slice.
/// - `&[u8]` - Right byte slice.
///
/// # Returns
///
/// - `bool` - `true` when both slices have equal length and identical contents.
#[inline(always)]
pub(crate) fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    let len: usize = left.len();
    if len != right.len() {
        return false;
    }
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let pl: *const u8 = left.as_ptr();
        let pr: *const u8 = right.as_ptr();
        unsafe {
            let mut acc: uint8x16_t = vdupq_n_u8(0);
            let mut idx: usize = 0;
            while idx + 16 <= len {
                let vl: uint8x16_t = vld1q_u8(pl.add(idx));
                let vr: uint8x16_t = vld1q_u8(pr.add(idx));
                acc = vorrq_u8(acc, veorq_u8(vl, vr));
                idx += 16;
            }
            if idx < len {
                let tail_off: usize = len - 16;
                let vl: uint8x16_t = vld1q_u8(pl.add(tail_off));
                let vr: uint8x16_t = vld1q_u8(pr.add(tail_off));
                acc = vorrq_u8(acc, veorq_u8(vl, vr));
            }
            return vmaxvq_u8(acc) == 0;
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let pl: *const u8 = left.as_ptr();
        let pr: *const u8 = right.as_ptr();
        unsafe {
            let zero: __m128i = _mm_setzero_si128();
            let mut acc: __m128i = zero;
            let mut idx: usize = 0;
            while idx + 16 <= len {
                let vl: __m128i = _mm_loadu_si128(pl.add(idx).cast::<__m128i>());
                let vr: __m128i = _mm_loadu_si128(pr.add(idx).cast::<__m128i>());
                acc = _mm_or_si128(acc, _mm_xor_si128(vl, vr));
                idx += 16;
            }
            if idx < len {
                let tail_off: usize = len - 16;
                let vl: __m128i = _mm_loadu_si128(pl.add(tail_off).cast::<__m128i>());
                let vr: __m128i = _mm_loadu_si128(pr.add(tail_off).cast::<__m128i>());
                acc = _mm_or_si128(acc, _mm_xor_si128(vl, vr));
            }
            return _mm_movemask_epi8(_mm_cmpeq_epi8(acc, zero)) == 0xFFFF;
        }
    }
    if len >= 8 {
        let lo: u64 = unsafe {
            read_unaligned(left.as_ptr().cast::<u64>())
                ^ read_unaligned(right.as_ptr().cast::<u64>())
        };
        let hi: u64 = unsafe {
            read_unaligned(left.as_ptr().add(len - 8).cast::<u64>())
                ^ read_unaligned(right.as_ptr().add(len - 8).cast::<u64>())
        };
        return (lo | hi) == 0;
    }
    if len >= 4 {
        let lo: u32 = unsafe {
            read_unaligned(left.as_ptr().cast::<u32>())
                ^ read_unaligned(right.as_ptr().cast::<u32>())
        };
        let hi: u32 = unsafe {
            read_unaligned(left.as_ptr().add(len - 4).cast::<u32>())
                ^ read_unaligned(right.as_ptr().add(len - 4).cast::<u32>())
        };
        return (lo | hi) == 0;
    }
    let mut diff: u8 = 0;
    for (&a, &b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

/// Encodes a 32-byte SHA-256 digest into a 43-byte stack Base64URL array without heap allocation.
///
/// # Arguments
///
/// - `&[u8]` - 32-byte SHA-256 digest bytes.
///
/// # Returns
///
/// - `[u8; PKCE_S256_CHALLENGE_LEN]` - 43-byte unpadded Base64URL ASCII bytes.
#[inline(always)]
pub(crate) fn base64url_encode_sha256_stack(digest_bytes: &[u8]) -> [u8; PKCE_S256_CHALLENGE_LEN] {
    let mut out: MaybeUninit<[u8; PKCE_S256_CHALLENGE_LEN]> = MaybeUninit::uninit();
    let dst: *mut u8 = out.as_mut_ptr().cast::<u8>();
    let mut idx: usize = 0;
    let mut w: usize = 0;
    unsafe {
        while idx < 30 {
            let b0: usize = usize::from(digest_bytes[idx]);
            let b1: usize = usize::from(digest_bytes[idx + 1]);
            let b2: usize = usize::from(digest_bytes[idx + 2]);
            dst.add(w).write(BASE64URL_ALPHABET[b0 >> 2]);
            dst.add(w + 1)
                .write(BASE64URL_ALPHABET[((b0 & 0x03) << 4) | (b1 >> 4)]);
            dst.add(w + 2)
                .write(BASE64URL_ALPHABET[((b1 & 0x0F) << 2) | (b2 >> 6)]);
            dst.add(w + 3).write(BASE64URL_ALPHABET[b2 & 0x3F]);
            idx += 3;
            w += 4;
        }
        let b0: usize = usize::from(digest_bytes[30]);
        let b1: usize = usize::from(digest_bytes[31]);
        dst.add(40).write(BASE64URL_ALPHABET[b0 >> 2]);
        dst.add(41)
            .write(BASE64URL_ALPHABET[((b0 & 0x03) << 4) | (b1 >> 4)]);
        dst.add(42).write(BASE64URL_ALPHABET[(b1 & 0x0F) << 2]);
        out.assume_init()
    }
}

/// Encodes a 32-byte SHA-256 digest into a 43-byte unpadded Base64URL ASCII string.
///
/// # Arguments
///
/// - `&[u8]` - 32-byte SHA-256 digest bytes.
///
/// # Returns
///
/// - `String` - 43-character unpadded Base64URL string.
pub(crate) fn base64url_encode_sha256(digest_bytes: &[u8]) -> String {
    let encoded: [u8; PKCE_S256_CHALLENGE_LEN] = base64url_encode_sha256_stack(digest_bytes);
    unsafe { String::from_utf8_unchecked(encoded.to_vec()) }
}

/// Builds an RFC 6750 `WWW-Authenticate: Bearer ...` challenge header value.
///
/// # Arguments
///
/// - `&str` - Validated protection realm.
/// - `&str` - RFC 6750 error code (`invalid_token`, `invalid_request`, `insufficient_scope`).
/// - `Option<&str>` - Optional space-delimited required scope list.
///
/// # Returns
///
/// - `String` - Formatted `WWW-Authenticate` header value.
pub(crate) fn build_www_authenticate_header(
    realm: &str,
    error_code: &str,
    scope: Option<&str>,
) -> String {
    match scope {
        Some(scopes) if !scopes.is_empty() => {
            format!("Bearer realm=\"{realm}\", error=\"{error_code}\", scope=\"{scopes}\"")
        }
        _ => format!("Bearer realm=\"{realm}\", error=\"{error_code}\""),
    }
}

/// Pre-serializes a frozen HTTP/1.1 error wire response for `401 Unauthorized` or `403 Forbidden`.
///
/// # Arguments
///
/// - `HttpStatus` - HTTP status code (`Unauthorized` or `Forbidden`).
/// - `&str` - Pre-formatted `WWW-Authenticate` header value.
/// - `&[u8]` - JSON error payload body.
///
/// # Returns
///
/// - `Box<[u8]>` - Immutable pre-serialized HTTP/1.1 wire bytes.
pub(crate) fn build_frozen_error_wire(
    status: HttpStatus,
    www_authenticate: &str,
    body: &[u8],
) -> Box<[u8]> {
    let mut resp: Response = Response::default();
    resp.set_status_code(status.code())
        .set_reason_phrase(HttpStatus::phrase_ref(status.code()))
        .set_header(CONTENT_TYPE, JSON_CONTENT_TYPE)
        .set_header(WWW_AUTHENTICATE, www_authenticate)
        .set_header(HEADER_CACHE_CONTROL, CACHE_CONTROL_NO_STORE)
        .set_body(body);
    resp.build().into_boxed_slice()
}
