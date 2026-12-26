use super::*;

/// Returns the current Unix epoch timestamp in seconds using a monotonic anchor after first initialization.
///
/// # Returns
///
/// - `u64` - Current Unix timestamp in seconds.
#[inline(always)]
pub(crate) fn current_unix_secs() -> u64 {
    let anchor: &OAuth2ClockAnchor = OAUTH2_CLOCK_ANCHOR.get_or_init(|| {
        let unix_secs: u64 = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |dur: Duration| dur.as_secs());
        OAuth2ClockAnchor {
            instant: Instant::now(),
            unix_secs,
        }
    });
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

/// Computes a deterministic 64-bit shard hash for `token`.
///
/// # Arguments
///
/// - `&str` - OAuth 2.0 access token string.
///
/// # Returns
///
/// - `u64` - 64-bit mixed hash value.
#[inline(always)]
pub(crate) fn token_hash_u64(token: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &byte in token.as_bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash ^ (hash >> 32)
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
    if prefix == "/" {
        return path.starts_with('/');
    }
    let Some(rest) = path.strip_prefix(prefix) else {
        return false;
    };
    rest.is_empty() || rest.starts_with('/')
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

/// Validates an RFC 6750 `b64token` Bearer token using 16-byte NEON/SSE2 SIMD with a scalar table tail.
///
/// # Arguments
///
/// - `&[u8]` - Candidate Bearer token bytes.
///
/// # Returns
///
/// - `bool` - `true` when non-empty, within [`MAX_BEARER_TOKEN_LEN`], and every byte is a valid `b64token` character.
#[inline(always)]
pub(crate) fn is_valid_bearer_token(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    if len == 0 || len > MAX_BEARER_TOKEN_LEN {
        return false;
    }
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        unsafe {
            let vla: uint8x16_t = vdupq_n_u8(b'a');
            let vlz: uint8x16_t = vdupq_n_u8(b'z');
            let vua: uint8x16_t = vdupq_n_u8(b'A');
            let vuz: uint8x16_t = vdupq_n_u8(b'Z');
            let v0: uint8x16_t = vdupq_n_u8(b'0');
            let v9: uint8x16_t = vdupq_n_u8(b'9');
            let vdash: uint8x16_t = vdupq_n_u8(b'-');
            let vdot: uint8x16_t = vdupq_n_u8(b'.');
            let vunder: uint8x16_t = vdupq_n_u8(b'_');
            let vtilde: uint8x16_t = vdupq_n_u8(b'~');
            let vplus: uint8x16_t = vdupq_n_u8(b'+');
            let vslash: uint8x16_t = vdupq_n_u8(b'/');
            let veq: uint8x16_t = vdupq_n_u8(b'=');
            let mut idx: usize = 0;
            loop {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let is_lower: uint8x16_t = vandq_u8(vcgeq_u8(chunk, vla), vcleq_u8(chunk, vlz));
                let is_upper: uint8x16_t = vandq_u8(vcgeq_u8(chunk, vua), vcleq_u8(chunk, vuz));
                let is_digit: uint8x16_t = vandq_u8(vcgeq_u8(chunk, v0), vcleq_u8(chunk, v9));
                let punct_a: uint8x16_t = vorrq_u8(
                    vorrq_u8(vceqq_u8(chunk, vdash), vceqq_u8(chunk, vdot)),
                    vorrq_u8(vceqq_u8(chunk, vunder), vceqq_u8(chunk, vtilde)),
                );
                let punct_b: uint8x16_t = vorrq_u8(
                    vorrq_u8(vceqq_u8(chunk, vplus), vceqq_u8(chunk, vslash)),
                    vceqq_u8(chunk, veq),
                );
                let ok: uint8x16_t = vorrq_u8(
                    vorrq_u8(is_lower, is_upper),
                    vorrq_u8(is_digit, vorrq_u8(punct_a, punct_b)),
                );
                if vminvq_u8(ok) == 0 {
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
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        unsafe {
            let vla: __m128i = _mm_set1_epi8((b'a' - 1) as i8);
            let vlz: __m128i = _mm_set1_epi8((b'z' + 1) as i8);
            let vua: __m128i = _mm_set1_epi8((b'A' - 1) as i8);
            let vuz: __m128i = _mm_set1_epi8((b'Z' + 1) as i8);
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
                let is_lower: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(chunk, vla), _mm_cmplt_epi8(chunk, vlz));
                let is_upper: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(chunk, vua), _mm_cmplt_epi8(chunk, vuz));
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
                    _mm_or_si128(is_lower, is_upper),
                    _mm_or_si128(is_digit, _mm_or_si128(punct_a, punct_b)),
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
    if bytes.len() < BEARER_PREFIX.len()
        || !bytes[..BEARER_PREFIX.len()].eq_ignore_ascii_case(BEARER_PREFIX)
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
