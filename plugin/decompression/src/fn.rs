use super::*;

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

/// Validates and compiles a list of segment-bounded path prefixes.
///
/// # Arguments
///
/// - `&[String]` - Candidate path prefixes.
///
/// # Returns
///
/// - `Result<Box<[String]>, DecompressionError>` - Normalized prefixes or `InvalidPath`.
pub(crate) fn compile_prefixes(prefixes: &[String]) -> Result<Box<[String]>, DecompressionError> {
    let mut out: Vec<String> = Vec::with_capacity(prefixes.len());
    for prefix in prefixes {
        if !is_valid_path(prefix) {
            return Err(DecompressionError::InvalidPath(prefix.clone()));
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
/// - `Result<CompiledExcludePaths, DecompressionError>` - Compiled exclusion structures or `InvalidPath`.
pub(crate) fn compile_exclude_paths(
    paths: &[String],
) -> Result<CompiledExcludePaths, DecompressionError> {
    for path in paths {
        if !is_valid_path(path) {
            return Err(DecompressionError::InvalidPath(path.clone()));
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

/// Formats `value` into decimal ASCII inside `buf` without heap allocation.
///
/// # Arguments
///
/// - `usize` - Unsigned integer to format.
/// - `&mut [u8; USIZE_STACK_BUF_LEN]` - Stack output buffer.
///
/// # Returns
///
/// - `&str` - Decimal ASCII slice inside `buf`.
#[inline(always)]
pub(crate) fn format_usize_stack(value: usize, buf: &mut [u8; USIZE_STACK_BUF_LEN]) -> &str {
    let mut rem: usize = value;
    let mut pos: usize = buf.len();
    while rem >= 100 {
        let pair: usize = (rem % 100) * 2;
        rem /= 100;
        pos -= 2;
        buf[pos] = DEC_PAIR_LUT[pair];
        buf[pos + 1] = DEC_PAIR_LUT[pair + 1];
    }
    if rem >= 10 {
        let pair: usize = rem * 2;
        pos -= 2;
        buf[pos] = DEC_PAIR_LUT[pair];
        buf[pos + 1] = DEC_PAIR_LUT[pair + 1];
    } else {
        pos -= 1;
        buf[pos] = b'0' + (rem as u8);
    }
    // SAFETY: Every byte written into `buf[pos..]` is an ASCII digit (`b'0'..=b'9'`).
    unsafe { from_utf8_unchecked(&buf[pos..]) }
}

/// Maps a [`DecompressionRejectReason`] to its HTTP status code.
///
/// # Arguments
///
/// - `DecompressionRejectReason` - Rejection classification.
///
/// # Returns
///
/// - `HttpStatus` - Equivalent Hyperlane HTTP status code.
#[inline(always)]
pub(crate) fn reject_http_status(reason: DecompressionRejectReason) -> HttpStatus {
    match reason {
        DecompressionRejectReason::ZipBomb => HttpStatus::PayloadTooLarge,
        DecompressionRejectReason::UnsupportedEncoding => HttpStatus::UnsupportedMediaType,
        DecompressionRejectReason::CorruptPayload => HttpStatus::BadRequest,
    }
}

/// Maps a [`DecompressionRejectReason`] to its frozen HTTP/1.1 status line.
///
/// # Arguments
///
/// - `DecompressionRejectReason` - Rejection classification.
///
/// # Returns
///
/// - `&'static str` - Pre-formatted HTTP/1.1 status line including CRLF.
#[inline(always)]
pub(crate) fn reject_status_line(reason: DecompressionRejectReason) -> &'static str {
    match reason {
        DecompressionRejectReason::ZipBomb => WIRE_STATUS_413,
        DecompressionRejectReason::UnsupportedEncoding => WIRE_STATUS_415,
        DecompressionRejectReason::CorruptPayload => WIRE_STATUS_400,
    }
}

/// Maps a [`DecompressionRejectReason`] to its diagnostic header label.
///
/// # Arguments
///
/// - `DecompressionRejectReason` - Rejection classification.
///
/// # Returns
///
/// - `&'static str` - Lowercase ASCII rejection label.
#[inline(always)]
pub(crate) fn reject_label(reason: DecompressionRejectReason) -> &'static str {
    match reason {
        DecompressionRejectReason::ZipBomb => REJECT_LABEL_ZIP_BOMB,
        DecompressionRejectReason::UnsupportedEncoding => REJECT_LABEL_UNSUPPORTED,
        DecompressionRejectReason::CorruptPayload => REJECT_LABEL_CORRUPT,
    }
}

/// Builds a frozen HTTP/1.1 rejection wire response (full or `HEAD`-only) once at compile time.
///
/// # Arguments
///
/// - `DecompressionRejectReason` - Rejection reason selecting the status line and label.
/// - `&str` - Validated `Content-Type` header value.
/// - `&[u8]` - Response body bytes.
/// - `&str` - Optional diagnostic header name (empty omits header).
/// - `bool` - Whether to omit body bytes for `HEAD` responses while preserving `Content-Length`.
///
/// # Returns
///
/// - `Box<[u8]>` - Immutable pre-serialized HTTP/1.1 wire bytes.
pub(crate) fn build_frozen_reject_wire(
    reason: DecompressionRejectReason,
    content_type: &str,
    body: &[u8],
    diagnostic_header: &str,
    head_only: bool,
) -> Box<[u8]> {
    let status_line: &str = reject_status_line(reason);
    let mut len_buf: [u8; USIZE_STACK_BUF_LEN] = [0u8; USIZE_STACK_BUF_LEN];
    let len_str: &str = format_usize_stack(body.len(), &mut len_buf);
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
        wire.extend_from_slice(reject_label(reason).as_bytes());
        wire.extend_from_slice(WIRE_CRLF.as_bytes());
    }
    wire.extend_from_slice(WIRE_CRLF.as_bytes());
    if !head_only {
        wire.extend_from_slice(body);
    }
    wire.into_boxed_slice()
}

/// Computes the effective decompressed byte ceiling from absolute and expansion-ratio caps.
///
/// # Arguments
///
/// - `usize` - Original compressed body length in bytes.
/// - `usize` - Hard maximum decompressed body size in bytes.
/// - `u32` - Maximum allowed expansion ratio (`0` disables ratio capping).
/// - `usize` - Minimum output bytes exempt from ratio capping.
///
/// # Returns
///
/// - `usize` - Effective maximum allowed decompressed bytes.
#[inline(always)]
pub(crate) fn compute_effective_limit(
    compressed_len: usize,
    max_decompressed_bytes: usize,
    max_expansion_ratio: u32,
    ratio_exempt_bytes: usize,
) -> usize {
    if max_expansion_ratio == 0 {
        return max_decompressed_bytes;
    }
    let ratio_cap: usize = compressed_len
        .saturating_mul(max_expansion_ratio as usize)
        .max(ratio_exempt_bytes);
    max_decompressed_bytes.min(ratio_cap)
}

/// Parses a single trimmed `Content-Encoding` token into its [`DecompressionEncoding`].
///
/// # Arguments
///
/// - `&str` - Trimmed encoding token.
/// - `(bool, bool, bool, bool)` - Enabled flags `(gzip, deflate, brotli, zstd)`.
///
/// # Returns
///
/// - `Result<Option<DecompressionEncoding>, DecompressionRejectReason>` - `Ok(None)` for `identity`, `Ok(Some(enc))` for enabled codecs, or `Err(UnsupportedEncoding)`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn parse_encoding_token(
    token: &str,
    enabled: (bool, bool, bool, bool),
) -> Result<Option<DecompressionEncoding>, DecompressionRejectReason> {
    let (allow_gzip, allow_deflate, allow_brotli, allow_zstd): (bool, bool, bool, bool) = enabled;
    let bytes: &[u8] = token.as_bytes();
    match bytes.len() {
        2 => {
            if (bytes[0] | 0x20) == b'b' && (bytes[1] | 0x20) == b'r' {
                return if allow_brotli {
                    Ok(Some(DecompressionEncoding::Brotli))
                } else {
                    Err(DecompressionRejectReason::UnsupportedEncoding)
                };
            }
        }
        4 => {
            let word: u32 =
                u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) | 0x2020_2020;
            if word == u32::from_ne_bytes(*b"gzip") {
                return if allow_gzip {
                    Ok(Some(DecompressionEncoding::Gzip))
                } else {
                    Err(DecompressionRejectReason::UnsupportedEncoding)
                };
            }
            if word == u32::from_ne_bytes(*b"zstd") {
                return if allow_zstd {
                    Ok(Some(DecompressionEncoding::Zstd))
                } else {
                    Err(DecompressionRejectReason::UnsupportedEncoding)
                };
            }
        }
        6 => {
            if token.eq_ignore_ascii_case(ENCODING_X_GZIP) {
                return if allow_gzip {
                    Ok(Some(DecompressionEncoding::Gzip))
                } else {
                    Err(DecompressionRejectReason::UnsupportedEncoding)
                };
            }
        }
        7 => {
            if token.eq_ignore_ascii_case(ENCODING_DEFLATE) {
                return if allow_deflate {
                    Ok(Some(DecompressionEncoding::Deflate))
                } else {
                    Err(DecompressionRejectReason::UnsupportedEncoding)
                };
            }
        }
        8 if token.eq_ignore_ascii_case(ENCODING_IDENTITY) => {
            return Ok(None);
        }
        _ => {}
    }
    Err(DecompressionRejectReason::UnsupportedEncoding)
}

/// Parses `Content-Encoding` values from a single `VecDeque<String>` into `chain`, updating `depth`.
///
/// # Arguments
///
/// - `&VecDeque<String>` - Header values for one `Content-Encoding` header entry.
/// - `usize` - Maximum allowed chain depth.
/// - `(bool, bool, bool, bool)` - Enabled flags `(gzip, deflate, brotli, zstd)`.
/// - `&mut [Option<DecompressionEncoding>; MAX_ALLOWED_CHAIN_DEPTH]` - Stack encoding chain.
/// - `&mut usize` - Running chain depth.
///
/// # Returns
///
/// - `Result<(), DecompressionRejectReason>` - `Ok(())` on success or rejection reason.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn parse_content_encoding_values(
    values: &VecDeque<String>,
    max_chain_depth: usize,
    enabled: (bool, bool, bool, bool),
    chain: &mut [Option<DecompressionEncoding>; MAX_ALLOWED_CHAIN_DEPTH],
    depth: &mut usize,
) -> Result<(), DecompressionRejectReason> {
    if values.len() == 1 && *depth == 0 {
        let raw: &str = values[0].as_str();
        if raw.len() <= 8
            && let Ok(parsed) = parse_encoding_token(raw, enabled)
        {
            if let Some(encoding) = parsed {
                chain[0] = Some(encoding);
                *depth = 1;
            }
            return Ok(());
        }
    }
    for raw in values.iter() {
        if !is_valid_header_value_simd(raw) {
            return Err(DecompressionRejectReason::CorruptPayload);
        }
        for part in raw.split(',') {
            let token: &str = part.trim_ascii();
            if token.is_empty() {
                continue;
            }
            if let Some(encoding) = parse_encoding_token(token, enabled)? {
                if *depth >= max_chain_depth {
                    return Err(DecompressionRejectReason::ZipBomb);
                }
                chain[*depth] = Some(encoding);
                *depth += 1;
            }
        }
    }
    Ok(())
}

/// Parses and validates all `Content-Encoding` header entries into a stack-allocated [`EncodingChain`].
///
/// # Arguments
///
/// - `&RequestHeaders` - Incoming request headers.
/// - `usize` - Configured maximum chain depth (`1..=8`).
/// - `(bool, bool, bool, bool)` - Enabled flags `(gzip, deflate, brotli, zstd)`.
///
/// # Returns
///
/// - `Result<EncodingChain, DecompressionRejectReason>` - Decoded chain and count, or rejection reason.
pub(crate) fn parse_content_encoding_chain(
    headers: &RequestHeaders,
    max_chain_depth: usize,
    enabled: (bool, bool, bool, bool),
) -> Result<EncodingChain, DecompressionRejectReason> {
    let mut chain: [Option<DecompressionEncoding>; MAX_ALLOWED_CHAIN_DEPTH] =
        [None; MAX_ALLOWED_CHAIN_DEPTH];
    let mut depth: usize = 0;
    let ce_len: usize = CONTENT_ENCODING.len();
    for (name, values) in headers.iter() {
        if name.len() != ce_len || !name.eq_ignore_ascii_case(CONTENT_ENCODING) {
            continue;
        }
        parse_content_encoding_values(values, max_chain_depth, enabled, &mut chain, &mut depth)?;
    }
    Ok((chain, depth))
}

/// Streams bytes from `reader` using a worker-local scratch buffer and initial capacity `hint`, aborting if output exceeds `limit`.
///
/// # Arguments
///
/// - `&mut R` - Streaming decompressor implementing [`Read`].
/// - `usize` - Hard output byte ceiling.
/// - `usize` - Initial output vector capacity hint (clamped safely to `limit.min(MAX_PREALLOC_HINT_BYTES)`).
///
/// # Returns
///
/// - `Result<Vec<u8>, DecompressionRejectReason>` - Decompressed bytes or `ZipBomb` / `CorruptPayload`.
pub(crate) fn read_bounded_stream_with_hint<R>(
    reader: &mut R,
    limit: usize,
    hint: usize,
) -> Result<Vec<u8>, DecompressionRejectReason>
where
    R: Read,
{
    let initial_cap: usize = hint.min(limit).min(MAX_PREALLOC_HINT_BYTES);
    let mut out: Vec<u8> = Vec::with_capacity(initial_cap);
    DECODE_SCRATCH_BUF.with(|cell: &RefCell<Box<[u8; DECODE_CHUNK_BYTES]>>| {
        let mut chunk: RefMut<'_, Box<[u8; DECODE_CHUNK_BYTES]>> = cell.borrow_mut();
        loop {
            let read_bytes: usize = reader
                .read(&mut chunk[..])
                .map_err(|_: io::Error| DecompressionRejectReason::CorruptPayload)?;
            if read_bytes == 0 {
                return Ok(out);
            }
            if read_bytes > limit.saturating_sub(out.len()) {
                return Err(DecompressionRejectReason::ZipBomb);
            }
            out.extend_from_slice(&chunk[..read_bytes]);
        }
    })
}

/// Inflates raw deflate or zlib streams directly into `Vec<u8>` spare capacity using a reusable [`Decompress`].
///
/// # Arguments
///
/// - `&mut Decompress` - Reusable worker-local inflate state.
/// - `bool` - `true` for zlib-wrapped streams, `false` for raw deflate.
/// - `&[u8]` - Compressed deflate/zlib payload bytes.
/// - `usize` - Hard decompressed output byte ceiling.
/// - `usize` - Initial output vector capacity hint.
///
/// # Returns
///
/// - `Result<(Vec<u8>, usize), DecompressionRejectReason>` - `(decompressed_bytes, input_bytes_consumed)` or error.
pub(crate) fn inflate_reusable_bounded(
    decompress: &mut Decompress,
    zlib_header: bool,
    input: &[u8],
    limit: usize,
    hint: usize,
) -> Result<(Vec<u8>, usize), DecompressionRejectReason> {
    decompress.reset(zlib_header);
    let hard_cap: usize = limit.saturating_add(1);
    let initial_cap: usize = hint.min(hard_cap).min(MAX_PREALLOC_HINT_BYTES);
    let mut out: Vec<u8> = Vec::with_capacity(initial_cap);
    let mut in_pos: usize = 0;
    loop {
        if out.len() == out.capacity() {
            let add: usize = out.capacity().max(256).min(hard_cap - out.len());
            out.reserve(add);
        }
        let allowed: usize = hard_cap - out.len();
        let before_in: u64 = decompress.total_in();
        let before_out: u64 = decompress.total_out();
        let spare: &mut [MaybeUninit<u8>] = out.spare_capacity_mut();
        let chunk_len: usize = spare.len().min(allowed);
        let status: flate2::Status = decompress
            .decompress_uninit(
                &input[in_pos..],
                &mut spare[..chunk_len],
                FlushDecompress::Sync,
            )
            .map_err(|_: DecompressError| DecompressionRejectReason::CorruptPayload)?;
        let consumed: usize = (decompress.total_in() - before_in) as usize;
        let produced: usize = (decompress.total_out() - before_out) as usize;
        in_pos += consumed;
        // SAFETY: `decompress_uninit` initialized `produced <= chunk_len` bytes in spare capacity.
        unsafe {
            out.set_len(out.len() + produced);
        }
        if out.len() > limit {
            return Err(DecompressionRejectReason::ZipBomb);
        }
        match status {
            flate2::Status::StreamEnd => return Ok((out, in_pos)),
            flate2::Status::Ok | flate2::Status::BufError => {
                if consumed == 0 && produced == 0 {
                    return Err(DecompressionRejectReason::CorruptPayload);
                }
            }
        }
    }
}

/// Parses an RFC 1952 single-member gzip header and returns `(deflate_offset, has_fhcrc)`.
///
/// # Arguments
///
/// - `&[u8]` - Raw gzip input bytes.
///
/// # Returns
///
/// - `Option<(usize, bool)>` - Deflate stream offset and `FHCRC` flag, or `None` if header is malformed.
#[inline(always)]
pub(crate) fn parse_gzip_header(input: &[u8]) -> Option<(usize, bool)> {
    let len: usize = input.len();
    if len < 18 || input[0] != 0x1F || input[1] != 0x8B || input[2] != 0x08 {
        return None;
    }
    let flg: u8 = input[3];
    if (flg & 0xE0) != 0 {
        return None;
    }
    let mut pos: usize = 10;
    let body_end: usize = len - 8;
    if (flg & 0x04) != 0 {
        if pos + 2 > body_end {
            return None;
        }
        let xlen: usize = usize::from(u16::from_le_bytes([input[pos], input[pos + 1]]));
        pos += 2 + xlen;
        if pos > body_end {
            return None;
        }
    }
    if (flg & 0x08) != 0 {
        let rel: usize = input[pos..body_end].iter().position(|&b: &u8| b == 0)?;
        pos += rel + 1;
    }
    if (flg & 0x10) != 0 {
        let rel: usize = input[pos..body_end].iter().position(|&b: &u8| b == 0)?;
        pos += rel + 1;
    }
    let has_fhcrc: bool = (flg & 0x02) != 0;
    if has_fhcrc {
        pos += 2;
        if pos > body_end {
            return None;
        }
    }
    Some((pos, has_fhcrc))
}

/// Decompresses an RFC 1952 `gzip` payload using reusable thread-local inflate state with multi-member fallback.
///
/// # Arguments
///
/// - `&[u8]` - Gzip-compressed input bytes.
/// - `usize` - Maximum allowed output bytes.
///
/// # Returns
///
/// - `Result<Vec<u8>, DecompressionRejectReason>` - Decompressed bytes or rejection reason.
pub(crate) fn decompress_gzip(
    input: &[u8],
    limit: usize,
) -> Result<Vec<u8>, DecompressionRejectReason> {
    let Some((deflate_start, has_fhcrc)) = parse_gzip_header(input) else {
        return Err(DecompressionRejectReason::CorruptPayload);
    };
    let trailer_start: usize = input.len() - 8;
    let expected_crc: u32 = u32::from_le_bytes([
        input[trailer_start],
        input[trailer_start + 1],
        input[trailer_start + 2],
        input[trailer_start + 3],
    ]);
    let expected_isize: u32 = u32::from_le_bytes([
        input[trailer_start + 4],
        input[trailer_start + 5],
        input[trailer_start + 6],
        input[trailer_start + 7],
    ]);
    let hint: usize = expected_isize as usize;
    if !has_fhcrc {
        let deflate_slice: &[u8] = &input[deflate_start..trailer_start];
        let fast_res: Result<(Vec<u8>, usize), DecompressionRejectReason> = TLS_DECOMPRESS_RAW
            .with(|cell: &RefCell<Decompress>| {
                let mut dec: RefMut<'_, Decompress> = cell.borrow_mut();
                inflate_reusable_bounded(&mut dec, false, deflate_slice, limit, hint)
            });
        match fast_res {
            Ok((out, consumed)) if consumed == deflate_slice.len() => {
                let mut crc: Crc = Crc::new();
                crc.update(&out);
                if crc.sum() == expected_crc && (out.len() as u32) == expected_isize {
                    return Ok(out);
                }
                return Err(DecompressionRejectReason::CorruptPayload);
            }
            Err(DecompressionRejectReason::ZipBomb) => {
                return Err(DecompressionRejectReason::ZipBomb);
            }
            Ok(_) | Err(_) => {}
        }
    }
    let mut decoder: GzDecoder<&[u8]> = GzDecoder::new(input);
    read_bounded_stream_with_hint(&mut decoder, limit, hint)
}

/// Decompresses an HTTP `deflate` payload (zlib-wrapped per RFC 9110 §8.4.2 with raw deflate fallback).
///
/// # Arguments
///
/// - `&[u8]` - Deflate-compressed input bytes.
/// - `usize` - Maximum allowed output bytes.
///
/// # Returns
///
/// - `Result<Vec<u8>, DecompressionRejectReason>` - Decompressed bytes or rejection reason.
pub(crate) fn decompress_deflate(
    input: &[u8],
    limit: usize,
) -> Result<Vec<u8>, DecompressionRejectReason> {
    let hint: usize = input.len().saturating_mul(2);
    let looks_zlib: bool = input.len() >= 2
        && (input[0] & 0x0F) == 8
        && (((u16::from(input[0]) << 8) | u16::from(input[1])) % 31 == 0);
    if looks_zlib {
        let zlib_res: Result<(Vec<u8>, usize), DecompressionRejectReason> = TLS_DECOMPRESS_ZLIB
            .with(|cell: &RefCell<Decompress>| {
                let mut dec: RefMut<'_, Decompress> = cell.borrow_mut();
                inflate_reusable_bounded(&mut dec, true, input, limit, hint)
            });
        match zlib_res {
            Ok((out, _)) => return Ok(out),
            Err(DecompressionRejectReason::ZipBomb) => {
                return Err(DecompressionRejectReason::ZipBomb);
            }
            Err(_) => {}
        }
    }
    TLS_DECOMPRESS_RAW
        .with(|cell: &RefCell<Decompress>| {
            let mut dec: RefMut<'_, Decompress> = cell.borrow_mut();
            inflate_reusable_bounded(&mut dec, false, input, limit, hint)
        })
        .map(|(out, _): (Vec<u8>, usize)| out)
}

/// Decompresses an RFC 7932 Brotli (`br`) payload with streaming byte-ceiling enforcement.
///
/// # Arguments
///
/// - `&[u8]` - Brotli-compressed input bytes.
/// - `usize` - Maximum allowed output bytes.
///
/// # Returns
///
/// - `Result<Vec<u8>, DecompressionRejectReason>` - Decompressed bytes or rejection reason.
pub(crate) fn decompress_brotli(
    input: &[u8],
    limit: usize,
) -> Result<Vec<u8>, DecompressionRejectReason> {
    let hint: usize = input.len().saturating_mul(2);
    let mut decoder: Decompressor<&[u8]> = Decompressor::new(input, BROTLI_DECODE_BUFFER_SIZE);
    read_bounded_stream_with_hint(&mut decoder, limit, hint)
}

/// Reads a little-endian `u32` from `input` at `*pos` and advances `*pos` by 4 bytes.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
/// - `&mut usize` - Read cursor.
///
/// # Returns
///
/// - `Result<u32, DecompressionRejectReason>` - Decoded `u32` or `CorruptPayload` on truncation.
#[inline(always)]
pub(crate) fn read_le_u32(input: &[u8], pos: &mut usize) -> Result<u32, DecompressionRejectReason> {
    let end: usize = pos
        .checked_add(4)
        .ok_or(DecompressionRejectReason::CorruptPayload)?;
    let slice: &[u8] = input
        .get(*pos..end)
        .ok_or(DecompressionRejectReason::CorruptPayload)?;
    *pos = end;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// Parses an RFC 8878 Zstandard `Frame_Content_Size` field based on descriptor flags.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
/// - `&mut usize` - Read cursor positioned at the FCS field.
/// - `u8` - 2-bit `FCS_Field_Size` flag from the frame header descriptor.
/// - `bool` - `Single_Segment_Flag` from the frame header descriptor.
///
/// # Returns
///
/// - `Result<Option<u64>, DecompressionRejectReason>` - Declared frame content size, `None`, or `CorruptPayload`.
pub(crate) fn parse_zstd_fcs(
    input: &[u8],
    pos: &mut usize,
    fcs_flag: u8,
    single_segment: bool,
) -> Result<Option<u64>, DecompressionRejectReason> {
    match fcs_flag {
        0 => {
            if !single_segment {
                return Ok(None);
            }
            let byte: u8 = *input
                .get(*pos)
                .ok_or(DecompressionRejectReason::CorruptPayload)?;
            *pos += 1;
            Ok(Some(u64::from(byte)))
        }
        1 => {
            let end: usize = pos
                .checked_add(2)
                .ok_or(DecompressionRejectReason::CorruptPayload)?;
            let slice: &[u8] = input
                .get(*pos..end)
                .ok_or(DecompressionRejectReason::CorruptPayload)?;
            *pos = end;
            Ok(Some(
                u64::from(u16::from_le_bytes([slice[0], slice[1]])) + 256,
            ))
        }
        2 => {
            let val: u32 = read_le_u32(input, pos)?;
            Ok(Some(u64::from(val)))
        }
        _ => {
            let end: usize = pos
                .checked_add(8)
                .ok_or(DecompressionRejectReason::CorruptPayload)?;
            let slice: &[u8] = input
                .get(*pos..end)
                .ok_or(DecompressionRejectReason::CorruptPayload)?;
            *pos = end;
            Ok(Some(u64::from_le_bytes([
                slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
            ])))
        }
    }
}

/// Decompresses an RFC 8878 Zstandard (`zstd`) payload (skippable, raw, and RLE frames) with
/// pre-allocation `Frame_Content_Size` zip-bomb rejection and `XXH64` content checksum verification.
///
/// # Arguments
///
/// - `&[u8]` - Zstandard frame stream bytes.
/// - `usize` - Maximum allowed decompressed output bytes.
///
/// # Returns
///
/// - `Result<Vec<u8>, DecompressionRejectReason>` - Decompressed bytes or rejection reason.
pub(crate) fn decompress_zstd(
    input: &[u8],
    limit: usize,
) -> Result<Vec<u8>, DecompressionRejectReason> {
    if input.is_empty() {
        return Err(DecompressionRejectReason::CorruptPayload);
    }
    let mut out: Vec<u8> = Vec::new();
    let mut pos: usize = 0;
    while pos < input.len() {
        let magic: u32 = read_le_u32(input, &mut pos)?;
        if (ZSTD_SKIPPABLE_MAGIC_MIN..=ZSTD_SKIPPABLE_MAGIC_MAX).contains(&magic) {
            let skip_len: usize = read_le_u32(input, &mut pos)? as usize;
            let next_pos: usize = pos
                .checked_add(skip_len)
                .ok_or(DecompressionRejectReason::CorruptPayload)?;
            if next_pos > input.len() {
                return Err(DecompressionRejectReason::CorruptPayload);
            }
            pos = next_pos;
            continue;
        }
        if magic != ZSTD_MAGIC {
            return Err(DecompressionRejectReason::CorruptPayload);
        }
        let fhd: u8 = *input
            .get(pos)
            .ok_or(DecompressionRejectReason::CorruptPayload)?;
        pos += 1;
        if (fhd & 0x08) != 0 {
            return Err(DecompressionRejectReason::CorruptPayload);
        }
        let fcs_flag: u8 = (fhd >> 6) & 0x03;
        let single_segment: bool = (fhd & 0x20) != 0;
        let has_checksum: bool = (fhd & 0x04) != 0;
        let dict_id_flag: u8 = fhd & 0x03;
        if !single_segment {
            let _: &u8 = input
                .get(pos)
                .ok_or(DecompressionRejectReason::CorruptPayload)?;
            pos += 1;
        }
        if dict_id_flag != 0 {
            return Err(DecompressionRejectReason::UnsupportedEncoding);
        }
        let declared_fcs: Option<u64> = parse_zstd_fcs(input, &mut pos, fcs_flag, single_segment)?;
        if let Some(fcs) = declared_fcs {
            if fcs > limit.saturating_sub(out.len()) as u64 {
                return Err(DecompressionRejectReason::ZipBomb);
            }
            let reserve_hint: usize = (fcs as usize).min(MAX_PREALLOC_HINT_BYTES);
            out.reserve(reserve_hint);
        }
        let frame_start: usize = out.len();
        loop {
            let hdr_end: usize = pos
                .checked_add(3)
                .ok_or(DecompressionRejectReason::CorruptPayload)?;
            let hdr_bytes: &[u8] = input
                .get(pos..hdr_end)
                .ok_or(DecompressionRejectReason::CorruptPayload)?;
            pos = hdr_end;
            let hdr: u32 = u32::from(hdr_bytes[0])
                | (u32::from(hdr_bytes[1]) << 8)
                | (u32::from(hdr_bytes[2]) << 16);
            let last_block: bool = (hdr & 1) != 0;
            let block_type: u8 = ((hdr >> 1) & 0x03) as u8;
            let block_size: usize = (hdr >> 3) as usize;
            if block_size > ZSTD_MAX_BLOCK_SIZE {
                return Err(DecompressionRejectReason::CorruptPayload);
            }
            match block_type {
                0 => {
                    let block_end: usize = pos
                        .checked_add(block_size)
                        .ok_or(DecompressionRejectReason::CorruptPayload)?;
                    let slice: &[u8] = input
                        .get(pos..block_end)
                        .ok_or(DecompressionRejectReason::CorruptPayload)?;
                    if block_size > limit.saturating_sub(out.len()) {
                        return Err(DecompressionRejectReason::ZipBomb);
                    }
                    out.extend_from_slice(slice);
                    pos = block_end;
                }
                1 => {
                    let fill_byte: u8 = *input
                        .get(pos)
                        .ok_or(DecompressionRejectReason::CorruptPayload)?;
                    pos += 1;
                    if block_size > limit.saturating_sub(out.len()) {
                        return Err(DecompressionRejectReason::ZipBomb);
                    }
                    out.resize(out.len() + block_size, fill_byte);
                }
                2 => {
                    return Err(DecompressionRejectReason::UnsupportedEncoding);
                }
                _ => {
                    return Err(DecompressionRejectReason::CorruptPayload);
                }
            }
            if last_block {
                break;
            }
        }
        let frame_written: u64 = (out.len() - frame_start) as u64;
        if let Some(fcs) = declared_fcs
            && frame_written != fcs
        {
            return Err(DecompressionRejectReason::CorruptPayload);
        }
        if has_checksum {
            let expected: u32 = read_le_u32(input, &mut pos)?;
            let actual: u32 = (XxHash64::oneshot(0, &out[frame_start..]) & 0xFFFF_FFFF) as u32;
            if actual != expected {
                return Err(DecompressionRejectReason::CorruptPayload);
            }
        }
    }
    Ok(out)
}

/// Decompresses one encoding layer using the selected algorithm and byte ceiling.
///
/// # Arguments
///
/// - `DecompressionEncoding` - Codec to apply.
/// - `&[u8]` - Compressed payload bytes.
/// - `usize` - Maximum allowed output bytes.
///
/// # Returns
///
/// - `Result<Vec<u8>, DecompressionRejectReason>` - Decompressed bytes or rejection reason.
pub(crate) fn decompress_layer(
    encoding: DecompressionEncoding,
    input: &[u8],
    limit: usize,
) -> Result<Vec<u8>, DecompressionRejectReason> {
    match encoding {
        DecompressionEncoding::Gzip => decompress_gzip(input, limit),
        DecompressionEncoding::Deflate => decompress_deflate(input, limit),
        DecompressionEncoding::Brotli => decompress_brotli(input, limit),
        DecompressionEncoding::Zstd => decompress_zstd(input, limit),
    }
}

/// Decompresses all layers in `chain[..depth]` in RFC 9110 reverse application order under one shared byte ceiling.
///
/// # Arguments
///
/// - `&[u8]` - Original compressed request body bytes.
/// - `&EncodingChain` - Decoded encoding chain and active layer count (`>= 1`).
/// - `usize` - Effective maximum allowed output bytes across all layers.
///
/// # Returns
///
/// - `Result<Vec<u8>, DecompressionRejectReason>` - Fully decompressed bytes or rejection reason.
pub(crate) fn decompress_chain(
    input: &[u8],
    chain: &EncodingChain,
    limit: usize,
) -> Result<Vec<u8>, DecompressionRejectReason> {
    let (layers, depth): &(
        [Option<DecompressionEncoding>; MAX_ALLOWED_CHAIN_DEPTH],
        usize,
    ) = chain;
    let mut current: Vec<u8> = Vec::new();
    for idx in (0..*depth).rev() {
        let Some(encoding) = layers[idx] else {
            return Err(DecompressionRejectReason::CorruptPayload);
        };
        let src: &[u8] = if idx + 1 == *depth {
            input
        } else {
            current.as_slice()
        };
        current = decompress_layer(encoding, src, limit)?;
    }
    Ok(current)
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

/// Builds a 256-bit first-byte prefilter mask, root flag, and minimum length over normalized paths.
///
/// # Arguments
///
/// - `&[String]` - Normalized path entries.
///
/// # Returns
///
/// - `([u64; 4], bool, usize)` - `(first_byte_mask, has_root_entry, min_len)`.
pub(crate) fn build_prefix_filter_meta(paths: &[String]) -> ([u64; 4], bool, usize) {
    let mut mask: [u64; 4] = [0u64; 4];
    let mut has_root: bool = false;
    let mut min_len: usize = usize::MAX;
    for path in paths {
        let pb: &[u8] = path.as_bytes();
        if pb.len() < min_len {
            min_len = pb.len();
        }
        if pb.len() == 1 {
            has_root = true;
        } else {
            mask256_set(&mut mask, pb[1]);
        }
    }
    (mask, has_root, min_len)
}

/// Scans `headers` in a single zero-hash pass to locate lowercase and mixed-case `Content-Encoding` keys.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Incoming request header map.
///
/// # Returns
///
/// - `(Option<&'a VecDeque<String>>, bool)` - Tuple `(exact_lowercase_values, has_mixed_case)`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn scan_content_encoding_presence<'a>(
    headers: &'a RequestHeaders,
) -> (Option<&'a VecDeque<String>>, bool) {
    let ce_len: usize = CONTENT_ENCODING.len();
    let ce_bytes: &[u8] = CONTENT_ENCODING.as_bytes();
    let mut exact_vals: Option<&'a VecDeque<String>> = None;
    let mut has_mixed_case: bool = false;
    for (key, vals) in headers.iter() {
        let kb: &[u8] = key.as_bytes();
        if kb.len() == ce_len {
            if kb == ce_bytes {
                exact_vals = Some(vals);
            } else if kb.eq_ignore_ascii_case(ce_bytes) {
                has_mixed_case = true;
            }
        }
    }
    (exact_vals, has_mixed_case)
}

/// Strips `Content-Encoding` headers and rewrites `Content-Length` to `new_len` using `O(1)` removal when lowercase-only.
///
/// # Arguments
///
/// - `&mut RequestHeaders` - Mutable request header map.
/// - `usize` - Decompressed body byte length.
/// - `bool` - When `true`, removes only the canonical lowercase `content-encoding` key in `O(1)`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn rewrite_decompressed_headers_fast(
    headers: &mut RequestHeaders,
    new_len: usize,
    exact_lowercase_only: bool,
) {
    if exact_lowercase_only {
        let _: Option<VecDeque<String>> = headers.remove(CONTENT_ENCODING);
    } else {
        let ce_len: usize = CONTENT_ENCODING.len();
        headers.retain(|name: &String, _: &mut VecDeque<String>| {
            name.len() != ce_len || !name.eq_ignore_ascii_case(CONTENT_ENCODING)
        });
    }
    let mut len_buf: [u8; USIZE_STACK_BUF_LEN] = [0u8; USIZE_STACK_BUF_LEN];
    let len_str: &str = format_usize_stack(new_len, &mut len_buf);
    let existing_opt: Option<&mut VecDeque<String>> = if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        let mut found: Option<&mut VecDeque<String>> = None;
        for (k, v) in headers.iter_mut() {
            if k.as_str() == CONTENT_LENGTH {
                found = Some(v);
            }
        }
        found
    } else {
        headers.get_mut(CONTENT_LENGTH)
    };
    if let Some(existing) = existing_opt {
        if let Some(slot) = existing.front_mut() {
            slot.clear();
            slot.push_str(len_str);
            existing.truncate(1);
        } else {
            existing.push_back(len_str.to_owned());
        }
    } else {
        let mut cl_deque: VecDeque<String> = VecDeque::with_capacity(1);
        cl_deque.push_back(len_str.to_owned());
        let _: Option<VecDeque<String>> = headers.insert(CONTENT_LENGTH.to_owned(), cl_deque);
    }
}

/// Strips all `Content-Encoding` headers (case-insensitively) and rewrites `Content-Length` to `new_len`.
///
/// # Arguments
///
/// - `&mut RequestHeaders` - Mutable request header map.
/// - `usize` - Decompressed body byte length.
#[cfg(test)]
pub(crate) fn rewrite_decompressed_headers(headers: &mut RequestHeaders, new_len: usize) {
    rewrite_decompressed_headers_fast(headers, new_len, false);
}

/// Borrows an attribute slot by `map_key`, bypassing SipHash on small attribute maps.
///
/// # Arguments
///
/// - `&'a HashMap<String, ArcAnySendSync>` - Context attribute map.
/// - `&str` - Preformatted attribute map key.
///
/// # Returns
///
/// - `Option<&'a ArcAnySendSync>` - Borrowed attribute slot, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_attr_ref<'a>(
    attrs: &'a HashMap<String, ArcAnySendSync>,
    map_key: &str,
) -> Option<&'a ArcAnySendSync> {
    if attrs.is_empty() {
        return None;
    }
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, v) in attrs.iter() {
            if k.as_str() == map_key {
                return Some(v);
            }
        }
        return None;
    }
    attrs.get(map_key)
}

/// Finds a mutable attribute slot by `map_key`, bypassing SipHash on small attribute maps.
///
/// # Arguments
///
/// - `&'a mut HashMap<String, ArcAnySendSync>` - Context attribute map.
/// - `&str` - Preformatted attribute map key.
///
/// # Returns
///
/// - `Option<&'a mut ArcAnySendSync>` - Mutable attribute slot, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_attr_slot_mut<'a>(
    attrs: &'a mut HashMap<String, ArcAnySendSync>,
    map_key: &str,
) -> Option<&'a mut ArcAnySendSync> {
    if attrs.is_empty() {
        return None;
    }
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, v) in attrs.iter_mut() {
            if k.as_str() == map_key {
                return Some(v);
            }
        }
        return None;
    }
    attrs.get_mut(map_key)
}

/// Stores a [`DecompressionDecisionRecord`] into `ctx`, reusing the keep-alive attribute slot in place.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `DecompressionDecisionRecord` - Evaluated decision record.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn store_decision_record(ctx: &mut Context, record: DecompressionDecisionRecord) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if let Some(slot) = find_attr_slot_mut(attrs, ATTR_DECOMPRESSION_DECISION_MAP_KEY) {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<DecompressionDecisionRecord>()
        {
            *existing = record;
            return;
        }
        *slot = Arc::new(record);
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(
        ATTR_DECOMPRESSION_DECISION_MAP_KEY.to_owned(),
        Arc::new(record),
    );
}

/// Stashes a pending synchronous rejection reason in `ctx`, reusing any unique slot in place.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `DecompressionRejectReason` - Rejection classification.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn put_pending_reject(ctx: &mut Context, reason: DecompressionRejectReason) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if let Some(slot) = find_attr_slot_mut(attrs, ATTR_DECOMPRESSION_PENDING_REJECT_MAP_KEY) {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<Option<DecompressionRejectReason>>()
        {
            *existing = Some(reason);
            return;
        }
        *slot = Arc::new(Some(reason));
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(
        ATTR_DECOMPRESSION_PENDING_REJECT_MAP_KEY.to_owned(),
        Arc::new(Some(reason)),
    );
}

/// Takes a pending synchronous rejection reason from `ctx`, retaining the unique slot for keep-alive reuse.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
///
/// # Returns
///
/// - `Option<DecompressionRejectReason>` - Stashed rejection reason, if any.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn take_pending_reject(ctx: &mut Context) -> Option<DecompressionRejectReason> {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let slot: &mut ArcAnySendSync =
        find_attr_slot_mut(attrs, ATTR_DECOMPRESSION_PENDING_REJECT_MAP_KEY)?;
    if let Some(any_mut) = Arc::get_mut(slot)
        && let Some(existing) = any_mut.downcast_mut::<Option<DecompressionRejectReason>>()
    {
        return existing.take();
    }
    let val: Option<DecompressionRejectReason> = slot
        .downcast_ref::<Option<DecompressionRejectReason>>()
        .and_then(|opt: &Option<DecompressionRejectReason>| *opt);
    let _: Option<ArcAnySendSync> = attrs.remove(ATTR_DECOMPRESSION_PENDING_REJECT_MAP_KEY);
    val
}
