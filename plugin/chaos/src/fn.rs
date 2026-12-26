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
    ((u128::from(value) * u128::from(MAX_FAULT_BPS)) >> 64) as u16
}

/// Maps a 64-bit uniform value onto `[min_ms, max_ms]` using zero-float Lemire scaling.
///
/// # Arguments
///
/// - `u64` - Uniform 64-bit random or hashed value.
/// - `u64` - Inclusive lower delay bound in milliseconds.
/// - `u64` - Inclusive upper delay bound in milliseconds (`>= min_ms`).
///
/// # Returns
///
/// - `u64` - Selected delay in milliseconds within `min_ms..=max_ms`.
#[inline(always)]
pub(crate) fn u64_to_bounded_delay(value: u64, min_ms: u64, max_ms: u64) -> u64 {
    if min_ms >= max_ms {
        return min_ms;
    }
    let span: u128 = u128::from(max_ms - min_ms) + 1;
    min_ms + (((u128::from(value) * span) >> 64) as u64)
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
/// - `&str` - Validated path prefix.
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

/// Matches a request `path` against a normalized segment-bounded `prefix` without allocations.
///
/// # Arguments
///
/// - `&str` - Incoming request path.
/// - `&str` - Normalized path prefix.
///
/// # Returns
///
/// - `bool` - `true` when `path` equals `prefix`, `prefix` is `"/"`, or the next byte is `'/'`.
#[inline(always)]
pub(crate) fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    if prefix == "/" {
        return true;
    }
    let path_bytes: &[u8] = path.as_bytes();
    let pref_bytes: &[u8] = prefix.as_bytes();
    if path_bytes.len() < pref_bytes.len() {
        return false;
    }
    if &path_bytes[..pref_bytes.len()] != pref_bytes {
        return false;
    }
    path_bytes.len() == pref_bytes.len() || path_bytes[pref_bytes.len()] == b'/'
}

/// Maps an HTTP [`Method`] to its single-bit flag in `allowed_methods`.
///
/// # Arguments
///
/// - `&Method` - Request HTTP method.
///
/// # Returns
///
/// - `u16` - Single-bit flag for `method`.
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

/// Finds the first value of a request header matching `target_lower` ASCII case-insensitively.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Request headers map.
/// - `&str` - Pre-lowercased target header name.
///
/// # Returns
///
/// - `Option<&'a str>` - First matching header value if present.
#[inline(always)]
pub(crate) fn find_header_value_ci<'a>(
    headers: &'a RequestHeaders,
    target_lower: &str,
) -> Option<&'a str> {
    if let Some(values) = headers.get(target_lower)
        && let Some(first) = values.front()
    {
        return Some(first.as_str());
    }
    for (name, values) in headers.iter() {
        if name.eq_ignore_ascii_case(target_lower)
            && let Some(first) = values.front()
        {
            return Some(first.as_str());
        }
    }
    None
}

/// Validates and compiles a list of segment-bounded path prefixes.
///
/// # Arguments
///
/// - `&[String]` - Candidate path prefixes.
///
/// # Returns
///
/// - `Result<Box<[String]>, ChaosError>` - Normalized prefixes or `InvalidPath`.
pub(crate) fn compile_prefixes(prefixes: &[String]) -> Result<Box<[String]>, ChaosError> {
    let mut out: Vec<String> = Vec::with_capacity(prefixes.len());
    for prefix in prefixes {
        if !is_valid_path(prefix) {
            return Err(ChaosError::InvalidPath(prefix.clone()));
        }
        out.push(normalize_prefix(prefix));
    }
    Ok(out.into_boxed_slice())
}

/// Validates and compiles exact excluded paths into a small linear table or `XxHash3_64` hash set.
///
/// # Arguments
///
/// - `&[String]` - Candidate exact excluded paths.
///
/// # Returns
///
/// - `Result<CompiledExcludePaths, ChaosError>` - Compiled exclusion structures or `InvalidPath`.
pub(crate) fn compile_exclude_paths(paths: &[String]) -> Result<CompiledExcludePaths, ChaosError> {
    for path in paths {
        if !is_valid_path(path) {
            return Err(ChaosError::InvalidPath(path.clone()));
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

/// Maps a [`ChaosAbortStatus`] to its frozen HTTP/1.1 status line.
///
/// # Arguments
///
/// - `ChaosAbortStatus` - Configured abort status code.
///
/// # Returns
///
/// - `&'static str` - Pre-formatted HTTP/1.1 status line including CRLF.
#[inline(always)]
pub(crate) fn abort_status_line(status: ChaosAbortStatus) -> &'static str {
    match status {
        ChaosAbortStatus::InternalServerError => WIRE_STATUS_500,
        ChaosAbortStatus::BadGateway => WIRE_STATUS_502,
        ChaosAbortStatus::ServiceUnavailable => WIRE_STATUS_503,
        ChaosAbortStatus::GatewayTimeout => WIRE_STATUS_504,
        ChaosAbortStatus::TooManyRequests => WIRE_STATUS_429,
    }
}

/// Maps a [`ChaosAbortStatus`] to its corresponding [`HttpStatus`].
///
/// # Arguments
///
/// - `ChaosAbortStatus` - Configured abort status code.
///
/// # Returns
///
/// - `HttpStatus` - Equivalent Hyperlane HTTP status enum value.
#[inline(always)]
pub(crate) fn abort_http_status(status: ChaosAbortStatus) -> HttpStatus {
    match status {
        ChaosAbortStatus::InternalServerError => HttpStatus::InternalServerError,
        ChaosAbortStatus::BadGateway => HttpStatus::BadGateway,
        ChaosAbortStatus::ServiceUnavailable => HttpStatus::ServiceUnavailable,
        ChaosAbortStatus::GatewayTimeout => HttpStatus::GatewayTimeout,
        ChaosAbortStatus::TooManyRequests => HttpStatus::TooManyRequests,
    }
}

/// Builds a frozen HTTP/1.1 abort wire response (full or `HEAD`-only) once at engine compile time.
///
/// # Arguments
///
/// - `ChaosAbortStatus` - Status code emitted in the response status line.
/// - `&str` - Validated `Content-Type` header value.
/// - `&[u8]` - Response body bytes.
/// - `&str` - Optional diagnostic header name (empty omits header).
/// - `&[(String, String)]` - Validated custom headers to include.
/// - `bool` - Whether to omit the body bytes for `HEAD` responses while keeping `Content-Length`.
///
/// # Returns
///
/// - `Box<[u8]>` - Immutable pre-serialized HTTP/1.1 wire bytes.
pub(crate) fn build_frozen_abort_wire(
    status: ChaosAbortStatus,
    content_type: &str,
    body: &[u8],
    diagnostic_header: &str,
    inject_headers: &[(String, String)],
    head_only: bool,
) -> Box<[u8]> {
    let status_line: &str = abort_status_line(status);
    let len_str: String = body.len().to_string();
    let mut wire: Vec<u8> = Vec::with_capacity(
        status_line.len() + content_type.len() + len_str.len() + body.len() + 64,
    );
    wire.extend_from_slice(status_line.as_bytes());
    wire.extend_from_slice(WIRE_CONTENT_TYPE_PREFIX.as_bytes());
    wire.extend_from_slice(content_type.as_bytes());
    wire.extend_from_slice(WIRE_CRLF.as_bytes());
    wire.extend_from_slice(WIRE_CONTENT_LENGTH_PREFIX.as_bytes());
    wire.extend_from_slice(len_str.as_bytes());
    wire.extend_from_slice(WIRE_CRLF.as_bytes());
    if !diagnostic_header.is_empty() {
        wire.extend_from_slice(diagnostic_header.as_bytes());
        wire.extend_from_slice(WIRE_COLON_SPACE.as_bytes());
        wire.extend_from_slice(CHAOS_LABEL_ABORT.as_bytes());
        wire.extend_from_slice(WIRE_CRLF.as_bytes());
    }
    for (name, value) in inject_headers {
        wire.extend_from_slice(name.as_bytes());
        wire.extend_from_slice(WIRE_COLON_SPACE.as_bytes());
        wire.extend_from_slice(value.as_bytes());
        wire.extend_from_slice(WIRE_CRLF.as_bytes());
    }
    wire.extend_from_slice(WIRE_CRLF.as_bytes());
    if !head_only {
        wire.extend_from_slice(body);
    }
    wire.into_boxed_slice()
}

/// Draws the next 64-bit pseudorandom word from the worker-local `xoroshiro128++` generator.
///
/// # Returns
///
/// - `u64` - Uniform 64-bit random value.
#[inline(always)]
pub(crate) fn next_thread_random_u64() -> u64 {
    CHAOS_RNG.with(|cell: &Cell<Xoroshiro128PlusPlus>| {
        let mut rng: Xoroshiro128PlusPlus = cell.get();
        let value: u64 = rng.next_u64();
        cell.set(rng);
        value
    })
}

/// Applies response body corruption or truncation in place on `body`.
///
/// # Arguments
///
/// - `&mut Vec<u8>` - Mutable response body bytes.
/// - `ChaosCorruptKind` - Truncation or XOR corruption mode.
#[inline(always)]
pub(crate) fn apply_body_corruption(body: &mut Vec<u8>, kind: ChaosCorruptKind) {
    match kind {
        ChaosCorruptKind::Truncate(max_bytes) => {
            if body.len() > max_bytes {
                body.truncate(max_bytes);
            }
        }
        ChaosCorruptKind::XorMask(mask) => {
            let effective: u8 = if mask == 0 { 0xff } else { mask };
            for byte in body.iter_mut() {
                *byte ^= effective;
            }
        }
    }
}
