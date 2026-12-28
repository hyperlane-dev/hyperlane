use super::*;

/// Converts a [`SystemTime`] value into Unix epoch milliseconds (`0` if prior to `UNIX_EPOCH`).
///
/// # Arguments
///
/// - `SystemTime` - Wall-clock timestamp to convert.
///
/// # Returns
///
/// - `u64` - Milliseconds elapsed since `UNIX_EPOCH`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn system_time_to_millis(now: SystemTime) -> u64 {
    now.duration_since(UNIX_EPOCH)
        .map_or(0, |dur: Duration| dur.as_millis() as u64)
}

/// Returns the current wall-clock Unix epoch timestamp in milliseconds.
///
/// # Returns
///
/// - `u64` - Milliseconds elapsed since `UNIX_EPOCH` (`0` if system clock precedes epoch).
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn current_unix_millis() -> u64 {
    system_time_to_millis(SystemTime::now())
}

/// Returns the calling thread's dedicated atomic telemetry stripe index in `0..TELEMETRY_STRIPES`.
///
/// # Returns
///
/// - `usize` - Thread-local stripe index.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn current_telemetry_stripe() -> usize {
    THREAD_STRIPE_IDX.with(|idx: &usize| *idx)
}

/// Marks byte `b` in a 256-bit prefilter bitset.
///
/// # Arguments
///
/// - `&mut [u64; 4]` - Target 256-bit mask.
/// - `u8` - Byte value to set.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn mask256_set(mask: &mut [u64; 4], b: u8) {
    let word_idx: usize = (b >> 6) as usize;
    let bit_idx: u32 = (b & 63) as u32;
    mask[word_idx] |= 1u64 << bit_idx;
}

/// Tests whether byte `b` is present in a 256-bit prefilter bitset.
///
/// # Arguments
///
/// - `&[u64; 4]` - Compiled 256-bit mask.
/// - `u8` - Byte value to test.
///
/// # Returns
///
/// - `bool` - `true` if `b` is set in `mask`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn mask256_has(mask: &[u64; 4], b: u8) -> bool {
    let word_idx: usize = (b >> 6) as usize;
    let bit_idx: u32 = (b & 63) as u32;
    (mask[word_idx] & (1u64 << bit_idx)) != 0
}

/// Converts a Hyperlane [`Method`] into its corresponding bit in `protected_methods`.
///
/// # Arguments
///
/// - `&Method` - Incoming HTTP request method.
///
/// # Returns
///
/// - `u16` - Single-bit method flag.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn method_to_bit(method: &Method) -> u16 {
    if method.is_get() {
        return METHOD_BIT_GET;
    }
    if method.is_head() {
        return METHOD_BIT_HEAD;
    }
    if method.is_post() {
        return METHOD_BIT_POST;
    }
    if method.is_put() {
        return METHOD_BIT_PUT;
    }
    if method.is_patch() {
        return METHOD_BIT_PATCH;
    }
    if method.is_delete() {
        return METHOD_BIT_DELETE;
    }
    if method.is_options() {
        return METHOD_BIT_OPTIONS;
    }
    if method.is_connect() {
        return METHOD_BIT_CONNECT;
    }
    if method.is_trace() {
        return METHOD_BIT_TRACE;
    }
    METHOD_BIT_OTHER
}

/// Validates that `name` is a non-empty RFC 9110 HTTP header token.
///
/// # Arguments
///
/// - `&str` - Candidate header name.
///
/// # Returns
///
/// - `bool` - `true` when every byte is a legal HTTP token character.
pub(crate) fn is_valid_header_name(name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    name.bytes()
        .all(|b: u8| b.is_ascii_alphanumeric() || HTTP_TOKEN_EXTRA_BYTES.contains(&b))
}

/// Validates that `value` is non-empty and contains no CR/LF/NUL/CTL header injection bytes.
///
/// # Arguments
///
/// - `&str` - Candidate header value.
///
/// # Returns
///
/// - `bool` - `true` when `value` contains only visible ASCII and horizontal whitespace.
pub(crate) fn is_valid_header_value(value: &str) -> bool {
    if value.is_empty() {
        return false;
    }
    value
        .bytes()
        .all(|b: u8| b == BYTE_TAB || (BYTE_SPACE..=PRINTABLE_MAX).contains(&b))
}

/// Normalizes and validates an excluded route path or prefix.
///
/// Ensures the path begins with `/`, rejects CR/LF/NUL control characters, and strips trailing
/// redundant slashes while preserving the root path `"/"`.
///
/// # Arguments
///
/// - `&str` - Raw configured path or prefix.
///
/// # Returns
///
/// - `Result<String, ReplayGuardError>` - Normalized path string, or [`ReplayGuardError::InvalidPath`].
pub(crate) fn normalize_route_path(raw: &str) -> Result<String, ReplayGuardError> {
    let trimmed: &str = trim_ascii_fast(raw);
    if !trimmed.starts_with(ROOT_PATH) {
        return Err(ReplayGuardError::InvalidPath(raw.to_owned()));
    }
    if trimmed.bytes().any(|b: u8| b < BYTE_SPACE || b == 0x7F) {
        return Err(ReplayGuardError::InvalidPath(raw.to_owned()));
    }
    let stripped: &str = trimmed.trim_end_matches(ROOT_PATH);
    if stripped.is_empty() {
        return Ok(ROOT_PATH.to_owned());
    }
    Ok(stripped.to_owned())
}

/// Checks whether `path` matches `prefix` on a strict path-segment boundary.
///
/// # Arguments
///
/// - `&[u8]` - Incoming request path bytes.
/// - `&[u8]` - Normalized prefix bytes.
///
/// # Returns
///
/// - `bool` - `true` when `path` equals `prefix` or starts with `prefix/` (or `prefix == "/"`).
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn matches_segment_prefix(path: &[u8], prefix: &[u8]) -> bool {
    let pref_len: usize = prefix.len();
    if pref_len == 1 && prefix[0] == BYTE_SLASH {
        return true;
    }
    if path.len() < pref_len || &path[..pref_len] != prefix {
        return false;
    }
    path.len() == pref_len || path[pref_len] == BYTE_SLASH
}

/// Trims leading and trailing ASCII optional whitespace (`' '` and `'\t'`) without Unicode overhead.
///
/// # Arguments
///
/// - `&str` - Input string slice.
///
/// # Returns
///
/// - `&str` - Trimmed sub-slice.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn trim_ascii_fast(input: &str) -> &str {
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

/// Extracts nonce, timestamp, and optional custom scope headers from `headers`.
///
/// Uses a single linear pass when `headers.len() <= 2` and direct `HashMapXxHash3_64` lookups
/// otherwise to minimize hashing overhead on small request header maps.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Incoming Hyperlane request headers map.
/// - `&str` - Lowercased nonce header name.
/// - `&str` - Lowercased timestamp header name.
/// - `Option<&str>` - Optional lowercased custom scope header name.
///
/// # Returns
///
/// - `ScannedReplayHeaders<'a>` - Borrowed last values of the matching headers.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn scan_replay_headers<'a>(
    headers: &'a RequestHeaders,
    nonce_name: &str,
    ts_name: &str,
    scope_name: Option<&str>,
) -> ScannedReplayHeaders<'a> {
    let mut out: ScannedReplayHeaders<'a> = ScannedReplayHeaders::default();
    if headers.is_empty() {
        return out;
    }
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        let nlen: usize = nonce_name.len();
        let tlen: usize = ts_name.len();
        for (k, vals) in headers.iter() {
            let key: &str = k.as_str();
            let klen: usize = key.len();
            if klen == nlen && key == nonce_name {
                out.nonce = vals.back().map(String::as_str);
            } else if klen == tlen && key == ts_name {
                out.timestamp = vals.back().map(String::as_str);
            }
            if let Some(sname) = scope_name
                && klen == sname.len()
                && key == sname
            {
                out.scope_header = vals.back().map(String::as_str);
            }
        }
        return out;
    }
    out.nonce = headers
        .get(nonce_name)
        .and_then(VecDeque::back)
        .map(String::as_str);
    out.timestamp = headers
        .get(ts_name)
        .and_then(VecDeque::back)
        .map(String::as_str);
    if let Some(sname) = scope_name {
        out.scope_header = headers
            .get(sname)
            .and_then(VecDeque::back)
            .map(String::as_str);
    }
    out
}

/// Validates a 16-byte SIMD vector against `format` on ARM64 NEON.
///
/// # Arguments
///
/// - `uint8x16_t` - 16-byte nonce slice loaded into a NEON register.
/// - `NonceFormat` - Enforced ASCII character class.
///
/// # Returns
///
/// - `bool` - `true` when all 16 lanes belong to `format`.
#[cfg(target_arch = "aarch64")]
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
unsafe fn neon_chunk_valid(chunk: uint8x16_t, format: NonceFormat) -> bool {
    unsafe {
        match format {
            NonceFormat::PrintableToken => {
                let ge: uint8x16_t = vcgeq_u8(chunk, vdupq_n_u8(PRINTABLE_MIN));
                let le: uint8x16_t = vcleq_u8(chunk, vdupq_n_u8(PRINTABLE_MAX));
                vminvq_u8(vandq_u8(ge, le)) == 0xFF
            }
            NonceFormat::Hex => {
                let lo_tbl: uint8x16_t = vld1q_u8(HEX_NIBBLE_LO.as_ptr());
                let hi_tbl: uint8x16_t = vld1q_u8(HEX_NIBBLE_HI.as_ptr());
                let lo_n: uint8x16_t = vandq_u8(chunk, vdupq_n_u8(0x0F));
                let hi_n: uint8x16_t = vshrq_n_u8::<4>(chunk);
                let hit: uint8x16_t = vandq_u8(vqtbl1q_u8(lo_tbl, lo_n), vqtbl1q_u8(hi_tbl, hi_n));
                vminvq_u8(hit) != 0
            }
            NonceFormat::Base64Url => {
                let lo_tbl: uint8x16_t = vld1q_u8(B64URL_NIBBLE_LO.as_ptr());
                let hi_tbl: uint8x16_t = vld1q_u8(B64URL_NIBBLE_HI.as_ptr());
                let lo_n: uint8x16_t = vandq_u8(chunk, vdupq_n_u8(0x0F));
                let hi_n: uint8x16_t = vshrq_n_u8::<4>(chunk);
                let hit: uint8x16_t = vandq_u8(vqtbl1q_u8(lo_tbl, lo_n), vqtbl1q_u8(hi_tbl, hi_n));
                vminvq_u8(hit) != 0
            }
        }
    }
}

/// Validates a 16-byte SIMD vector against `format` on baseline x86_64 SSE2.
///
/// # Arguments
///
/// - `__m128i` - 16-byte nonce slice loaded into an SSE2 register.
/// - `NonceFormat` - Enforced ASCII character class.
///
/// # Returns
///
/// - `bool` - `true` when all 16 lanes belong to `format`.
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
unsafe fn sse2_chunk_valid(chunk: __m128i, format: NonceFormat) -> bool {
    unsafe {
        let valid: __m128i = match format {
            NonceFormat::PrintableToken => {
                let gt: __m128i = _mm_cmpgt_epi8(chunk, _mm_set1_epi8(0x20));
                let lt: __m128i = _mm_cmplt_epi8(chunk, _mm_set1_epi8(0x7F));
                _mm_and_si128(gt, lt)
            }
            NonceFormat::Hex => {
                let d_gt: __m128i = _mm_cmpgt_epi8(chunk, _mm_set1_epi8(0x2F));
                let d_lt: __m128i = _mm_cmplt_epi8(chunk, _mm_set1_epi8(0x3A));
                let digits: __m128i = _mm_and_si128(d_gt, d_lt);
                let folded: __m128i = _mm_or_si128(chunk, _mm_set1_epi8(0x20));
                let a_gt: __m128i = _mm_cmpgt_epi8(folded, _mm_set1_epi8(0x60));
                let a_lt: __m128i = _mm_cmplt_epi8(folded, _mm_set1_epi8(0x67));
                let alpha: __m128i = _mm_and_si128(a_gt, a_lt);
                _mm_or_si128(digits, alpha)
            }
            NonceFormat::Base64Url => {
                let d_gt: __m128i = _mm_cmpgt_epi8(chunk, _mm_set1_epi8(0x2F));
                let d_lt: __m128i = _mm_cmplt_epi8(chunk, _mm_set1_epi8(0x3A));
                let digits: __m128i = _mm_and_si128(d_gt, d_lt);
                let folded: __m128i = _mm_or_si128(chunk, _mm_set1_epi8(0x20));
                let a_gt: __m128i = _mm_cmpgt_epi8(folded, _mm_set1_epi8(0x60));
                let a_lt: __m128i = _mm_cmplt_epi8(folded, _mm_set1_epi8(0x7B));
                let alpha: __m128i = _mm_and_si128(a_gt, a_lt);
                let dash: __m128i = _mm_cmpeq_epi8(chunk, _mm_set1_epi8(b'-' as i8));
                let under: __m128i = _mm_cmpeq_epi8(chunk, _mm_set1_epi8(b'_' as i8));
                let alnum: __m128i = _mm_or_si128(digits, alpha);
                let punct: __m128i = _mm_or_si128(dash, under);
                _mm_or_si128(alnum, punct)
            }
        };
        _mm_movemask_epi8(valid) == 0xFFFF
    }
}

/// Validates short (`< 16` bytes) or scalar fallback nonce slices using branchless 4-byte unrolled LUTs.
///
/// # Arguments
///
/// - `&[u8]` - Nonce bytes to check.
/// - `NonceFormat` - Enforced ASCII character class.
///
/// # Returns
///
/// - `bool` - `true` when every byte satisfies `format`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn is_valid_nonce_scalar(bytes: &[u8], format: NonceFormat) -> bool {
    let span: u8 = PRINTABLE_MAX - PRINTABLE_MIN;
    match format {
        NonceFormat::PrintableToken => bytes
            .iter()
            .all(|b: &u8| b.wrapping_sub(PRINTABLE_MIN) <= span),
        NonceFormat::Hex => bytes.iter().all(|b: &u8| HEX_LUT[*b as usize]),
        NonceFormat::Base64Url => bytes.iter().all(|b: &u8| B64URL_LUT[*b as usize]),
    }
}

/// Validates nonce bytes using 16-byte overlapping-tail NEON/SSE2 SIMD or scalar LUTs.
///
/// # Arguments
///
/// - `&[u8]` - Trimmed nonce byte slice.
/// - `NonceFormat` - Enforced ASCII character class.
///
/// # Returns
///
/// - `bool` - `true` when every byte satisfies `format`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn is_valid_nonce_bytes(bytes: &[u8], format: NonceFormat) -> bool {
    let len: usize = bytes.len();
    if len < 16 {
        return is_valid_nonce_scalar(bytes, format);
    }
    #[cfg(target_arch = "aarch64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        let mut offset: usize = 0;
        let full_end: usize = len - 16;
        while offset < full_end {
            let chunk: uint8x16_t = unsafe { vld1q_u8(ptr.add(offset)) };
            if !unsafe { neon_chunk_valid(chunk, format) } {
                return false;
            }
            offset += 16;
        }
        let tail: uint8x16_t = unsafe { vld1q_u8(ptr.add(full_end)) };
        unsafe { neon_chunk_valid(tail, format) }
    }
    #[cfg(target_arch = "x86_64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        let mut offset: usize = 0;
        let full_end: usize = len - 16;
        while offset < full_end {
            let chunk: __m128i = unsafe { _mm_loadu_si128(ptr.add(offset).cast::<__m128i>()) };
            if !unsafe { sse2_chunk_valid(chunk, format) } {
                return false;
            }
            offset += 16;
        }
        let tail: __m128i = unsafe { _mm_loadu_si128(ptr.add(full_end).cast::<__m128i>()) };
        unsafe { sse2_chunk_valid(tail, format) }
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        is_valid_nonce_scalar(bytes, format)
    }
}

/// Parses an 8-byte little-endian ASCII digit block via branchless SWAR arithmetic.
///
/// # Arguments
///
/// - `&[u8]` - Slice of length `>= 8`.
///
/// # Returns
///
/// - `Option<u64>` - Parsed 8-digit integer in `0..=99_999_999`, or `None` if any byte is non-digit.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn parse_8_digits_swar(bytes: &[u8]) -> Option<u64> {
    let chunk: u64 = u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]);
    let lo_check: u64 = (chunk ^ SWAR_ASCII_ZERO) & SWAR_HI_NIBBLE;
    let hi_check: u64 = (chunk.wrapping_add(SWAR_DIGIT_ADD6) ^ SWAR_ASCII_ZERO) & SWAR_HI_NIBBLE;
    if (lo_check | hi_check) != 0 {
        return None;
    }
    let d: u64 = chunk & SWAR_LO_NIBBLE;
    let pairs: u64 = ((d & 0x00FF_00FF_00FF_00FF).wrapping_mul(10))
        .wrapping_add((d >> 8) & 0x00FF_00FF_00FF_00FF);
    let quads: u64 = ((pairs & 0x0000_FFFF_0000_FFFF).wrapping_mul(100))
        .wrapping_add((pairs >> 16) & 0x0000_FFFF_0000_FFFF);
    Some(((quads & 0x0000_0000_FFFF_FFFF).wrapping_mul(10_000)).wrapping_add(quads >> 32))
}

/// Parses an unsigned ASCII base-10 Unix timestamp into normalized Unix milliseconds using SWAR.
///
/// # Arguments
///
/// - `&str` - Raw timestamp header value.
/// - `TimestampUnit` - Unit interpretation (`Auto`, `Seconds`, or `Milliseconds`).
///
/// # Returns
///
/// - `Option<u64>` - Normalized Unix epoch timestamp in milliseconds, or `None` on malformed/overflow input.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn parse_unix_timestamp_ms(raw: &str, unit: TimestampUnit) -> Option<u64> {
    let bytes: &[u8] = trim_ascii_fast(raw).as_bytes();
    let len: usize = bytes.len();
    if len == 0 || len > 20 {
        return None;
    }
    let mut acc: u64 = 0;
    let mut idx: usize = 0;
    while len - idx >= 8 {
        let block: u64 = parse_8_digits_swar(&bytes[idx..])?;
        acc = acc * 100_000_000 + block;
        idx += 8;
    }
    while idx < len {
        let digit: u8 = bytes[idx].wrapping_sub(BYTE_ZERO);
        if digit > 9 {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add(digit as u64)?;
        idx += 1;
    }
    match unit {
        TimestampUnit::Milliseconds => Some(acc),
        TimestampUnit::Seconds => acc.checked_mul(MILLIS_PER_SEC),
        TimestampUnit::Auto => {
            if acc < AUTO_MILLIS_THRESHOLD {
                Some(acc * MILLIS_PER_SEC)
            } else {
                Some(acc)
            }
        }
    }
}

/// 128-bit folded multiply-xor mixing step (`wymix`) for 64-bit WYHASH.
///
/// # Arguments
///
/// - `u64` - First 64-bit input operand.
/// - `u64` - Second 64-bit input operand.
///
/// # Returns
///
/// - `u64` - Mixed 64-bit state.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn wymix(a: u64, b: u64) -> u64 {
    let wide: u128 = (a as u128).wrapping_mul(b as u128);
    (wide as u64) ^ ((wide >> 64) as u64)
}

/// Hashes an arbitrary byte slice into a seeded 64-bit WYHASH state.
///
/// # Arguments
///
/// - `u64` - Initial 64-bit seed.
/// - `&[u8]` - Input byte slice.
///
/// # Returns
///
/// - `u64` - Mixed 64-bit hash state.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn wyhash_update(seed: u64, data: &[u8]) -> u64 {
    let mut state: u64 = seed ^ WYHASH_SECRET0;
    let len: usize = data.len();
    let mut idx: usize = 0;
    while len - idx >= 16 {
        let w0: u64 = u64::from_le_bytes([
            data[idx],
            data[idx + 1],
            data[idx + 2],
            data[idx + 3],
            data[idx + 4],
            data[idx + 5],
            data[idx + 6],
            data[idx + 7],
        ]);
        let w1: u64 = u64::from_le_bytes([
            data[idx + 8],
            data[idx + 9],
            data[idx + 10],
            data[idx + 11],
            data[idx + 12],
            data[idx + 13],
            data[idx + 14],
            data[idx + 15],
        ]);
        state = wymix(w0 ^ WYHASH_SECRET1, w1 ^ state);
        idx += 16;
    }
    let rem: usize = len - idx;
    let mut tail0: u64 = 0;
    let mut tail1: u64 = 0;
    if rem >= 8 {
        tail0 = u64::from_le_bytes([
            data[idx],
            data[idx + 1],
            data[idx + 2],
            data[idx + 3],
            data[idx + 4],
            data[idx + 5],
            data[idx + 6],
            data[idx + 7],
        ]);
        let mut k: usize = 8;
        while k < rem {
            tail1 |= (data[idx + k] as u64) << ((k - 8) * 8);
            k += 1;
        }
    } else {
        let mut k: usize = 0;
        while k < rem {
            tail0 |= (data[idx + k] as u64) << (k * 8);
            k += 1;
        }
    }
    wymix(
        tail0 ^ WYHASH_SECRET2,
        tail1 ^ state ^ ((len as u64).wrapping_mul(WYHASH_SECRET1)),
    )
}

/// Computes a non-zero 64-bit WYHASH digest for global unscoped nonces using precomputed [`EMPTY_SCOPE_SEED`].
///
/// # Arguments
///
/// - `&[u8]` - Validated nonce byte slice.
///
/// # Returns
///
/// - `u64` - Non-zero 64-bit digest bit-identical to `compute_scoped_nonce_hash(&[], nonce_bytes)`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn compute_unscoped_nonce_hash(nonce_bytes: &[u8]) -> u64 {
    wyhash_update(EMPTY_SCOPE_SEED, nonce_bytes) | 1
}

/// Computes a non-zero 64-bit domain-separated WYHASH digest over `(scope_bytes, nonce_bytes)`.
///
/// # Arguments
///
/// - `&[u8]` - Optional scope byte slice (empty for global scope).
/// - `&[u8]` - Validated nonce byte slice.
///
/// # Returns
///
/// - `u64` - Non-zero 64-bit scoped nonce digest.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn compute_scoped_nonce_hash(scope_bytes: &[u8], nonce_bytes: &[u8]) -> u64 {
    let s0: u64 = wyhash_update(WYHASH_SECRET0, scope_bytes);
    let s1: u64 = wymix(
        s0 ^ (SCOPE_NONCE_SEP as u64),
        (scope_bytes.len() as u64) ^ WYHASH_SECRET1,
    );
    wyhash_update(s1, nonce_bytes) | 1
}

/// Computes a scoped nonce hash keyed by normalized peer IP address (unwrapping IPv4-mapped IPv6).
///
/// # Arguments
///
/// - `Option<SocketAddr>` - Peer socket address, if available.
/// - `&[u8]` - Validated nonce byte slice.
///
/// # Returns
///
/// - `u64` - Non-zero 64-bit IP-scoped nonce digest.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn compute_ip_scoped_nonce_hash(peer: Option<SocketAddr>, nonce_bytes: &[u8]) -> u64 {
    match peer.map(|addr: SocketAddr| addr.ip()) {
        Some(IpAddr::V4(v4)) => {
            let octets: [u8; 4] = v4.octets();
            compute_scoped_nonce_hash(&octets, nonce_bytes)
        }
        Some(IpAddr::V6(v6)) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                let octets: [u8; 4] = mapped.octets();
                compute_scoped_nonce_hash(&octets, nonce_bytes)
            } else {
                let octets: [u8; 16] = v6.octets();
                compute_scoped_nonce_hash(&octets, nonce_bytes)
            }
        }
        None => compute_scoped_nonce_hash(&[], nonce_bytes),
    }
}

/// Pre-encodes frozen HTTP/1.1 full and `HEAD`-only wire frames for an anti-replay rejection.
///
/// # Arguments
///
/// - `HttpStatus` - Rejection HTTP status (`400`, `401`, or `409`).
/// - `&str` - `Content-Type` header value.
/// - `Option<(&str, &str)>` - Optional `(diagnostic_header_name, action_label)` pair.
/// - `&[u8]` - Response body bytes.
///
/// # Returns
///
/// - `FrozenWirePair` - `(full_wire, head_wire)` pre-encoded HTTP/1.1 byte buffers.
pub(crate) fn build_frozen_reject_wires(
    status: HttpStatus,
    content_type: &str,
    diagnostic: Option<(&str, &str)>,
    body: &[u8],
) -> FrozenWirePair {
    let mut resp: Response = Response::default();
    resp.set_status_code(status.code())
        .set_header(CONTENT_TYPE, content_type)
        .set_header(CACHE_CONTROL_HEADER, CACHE_CONTROL_NO_STORE)
        .set_body(body);
    if let Some((hdr_name, hdr_val)) = diagnostic {
        resp.set_header(hdr_name, hdr_val);
    }
    let full_wire: Vec<u8> = resp.build();
    let head_wire: Vec<u8> = resp.build_head();
    (full_wire, head_wire)
}

/// Performs a zero-hash linear attribute lookup on small `Context::attributes` maps (`cap <= 16`).
///
/// # Arguments
///
/// - `&'a HashMap<String, ArcAnySendSync>` - Context attributes map.
/// - `&str` - Exact preformatted attribute key.
///
/// # Returns
///
/// - `Option<&'a ArcAnySendSync>` - Borrowed attribute value, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_attr_ref<'a>(
    attrs: &'a HashMap<String, ArcAnySendSync>,
    key: &str,
) -> Option<&'a ArcAnySendSync> {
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

/// Performs a zero-hash mutable attribute lookup on small `Context::attributes` maps (`cap <= 16`).
///
/// # Arguments
///
/// - `&'a mut HashMap<String, ArcAnySendSync>` - Mutable context attributes map.
/// - `&str` - Exact preformatted attribute key.
///
/// # Returns
///
/// - `Option<&'a mut ArcAnySendSync>` - Mutable attribute slot, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_attr_slot_mut<'a>(
    attrs: &'a mut HashMap<String, ArcAnySendSync>,
    key: &str,
) -> Option<&'a mut ArcAnySendSync> {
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

/// Stores `summary` inside `ctx`, reusing the keep-alive `Arc<ReplayGuardSummary>` slot in-place when uniquely owned.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `ReplayGuardSummary` - Newly evaluated request summary.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn store_summary_reusing_slot(ctx: &mut Context, summary: ReplayGuardSummary) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if let Some(slot) = find_attr_slot_mut(attrs, ATTR_MAP_KEY_SUMMARY) {
        if let Some(existing_any) = Arc::get_mut(slot)
            && let Some(existing_summary) = existing_any.downcast_mut::<ReplayGuardSummary>()
        {
            *existing_summary = summary;
            return;
        }
        *slot = Arc::new(summary);
        return;
    }
    ctx.set_attribute(REPLAY_GUARD_ATTR, summary);
}

/// Stages a pending rejection code (`1`=400, `2`=401, `3`=409) in a keep-alive reusable atomic slot.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `u8` - Rejection code constant (`PENDING_REJECT_*`).
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn stage_pending_reject(ctx: &mut Context, code: u8) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if let Some(existing) = find_attr_ref(attrs, ATTR_MAP_KEY_PENDING_REJECT)
        && let Some(slot) = existing.downcast_ref::<PendingReplayRejectSlot>()
    {
        slot.code.store(code, Ordering::Relaxed);
        return;
    }
    let slot: PendingReplayRejectSlot = PendingReplayRejectSlot {
        code: AtomicU8::new(code),
    };
    attrs.insert(ATTR_MAP_KEY_PENDING_REJECT.to_owned(), Arc::new(slot));
}

/// Consumes and resets any staged pending rejection code from `ctx`.
///
/// # Arguments
///
/// - `&Context` - Active Hyperlane request context.
///
/// # Returns
///
/// - `u8` - Consumed rejection code (`PENDING_REJECT_NONE` when none was staged).
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn take_pending_reject(ctx: &Context) -> u8 {
    if let Some(existing) = find_attr_ref(ctx.get_attributes(), ATTR_MAP_KEY_PENDING_REJECT)
        && let Some(slot) = existing.downcast_ref::<PendingReplayRejectSlot>()
    {
        return slot.code.swap(PENDING_REJECT_NONE, Ordering::Relaxed);
    }
    PENDING_REJECT_NONE
}

/// Compiles deduplicated exact excluded paths into either a small linear slice or an overflow hash set.
///
/// # Arguments
///
/// - `Vec<String>` - Normalized exact excluded paths.
///
/// # Returns
///
/// - `CompiledExcludedPaths` - `(small_slice, optional_hash_set)`.
pub(crate) fn compile_excluded_paths(mut paths: Vec<String>) -> CompiledExcludedPaths {
    paths.sort();
    paths.dedup();
    if paths.len() <= EXCLUDED_SMALL_MAX {
        let small: Box<[Box<str>]> = paths
            .into_iter()
            .map(String::into_boxed_str)
            .collect::<Vec<Box<str>>>()
            .into_boxed_slice();
        return (small, None);
    }
    let mut set: HashSetXxHash3_64<String> = HashSetXxHash3_64::default();
    for path in paths {
        set.insert(path);
    }
    (Box::new([]), Some(set))
}
