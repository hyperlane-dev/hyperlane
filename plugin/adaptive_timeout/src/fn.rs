use super::*;

/// Returns the calling worker thread's cache-line-aligned telemetry stripe index in `0..TELEMETRY_STRIPES`.
///
/// # Returns
///
/// - `usize` - Worker-local stripe slot index.
#[inline(always)]
pub(crate) fn current_stripe_idx() -> usize {
    TELEMETRY_STRIPE_IDX.with(|idx: &usize| *idx)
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

/// Maps a byte length into its saturating 64-bit length bitmask bit (`0..=63`).
///
/// # Arguments
///
/// - `usize` - Byte length.
///
/// # Returns
///
/// - `u64` - Single-bit length mask.
#[inline(always)]
pub(crate) fn len_bit(len: usize) -> u64 {
    1u64 << (len.min(63) as u32)
}

/// Checks whether `bytes` contains any ASCII control byte (`< 0x20` or `0x7F`) using 16-byte NEON/SSE2 or 8-byte SWAR.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
///
/// # Returns
///
/// - `bool` - `true` when any control character is present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn contains_ctl_simd(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: NEON is mandatory on `aarch64` and every 16-byte load stays within `0..len`.
            unsafe {
                let vspace: uint8x16_t = vdupq_n_u8(BYTE_SPACE);
                let vdel: uint8x16_t = vdupq_n_u8(BYTE_DEL);
                let mut idx: usize = 0;
                while idx + 16 < len {
                    let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                    let bad: uint8x16_t = vorrq_u8(vcltq_u8(chunk, vspace), vceqq_u8(chunk, vdel));
                    if vmaxvq_u8(bad) != 0 {
                        return true;
                    }
                    idx += 16;
                }
                let tail: uint8x16_t = vld1q_u8(ptr.add(len - 16));
                let bad: uint8x16_t = vorrq_u8(vcltq_u8(tail, vspace), vceqq_u8(tail, vdel));
                return vmaxvq_u8(bad) != 0;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: SSE2 is mandatory on `x86_64` and every 16-byte load stays within `0..len`.
            unsafe {
                let vzero: __m128i = _mm_set1_epi8(0);
                let vspace: __m128i = _mm_set1_epi8(BYTE_SPACE as i8);
                let vdel: __m128i = _mm_set1_epi8(BYTE_DEL as i8);
                let mut idx: usize = 0;
                while idx + 16 < len {
                    let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                    let low_ctl: __m128i = _mm_andnot_si128(
                        _mm_cmplt_epi8(chunk, vzero),
                        _mm_cmplt_epi8(chunk, vspace),
                    );
                    let is_del: __m128i = _mm_cmpeq_epi8(chunk, vdel);
                    if _mm_movemask_epi8(_mm_or_si128(low_ctl, is_del)) != 0 {
                        return true;
                    }
                    idx += 16;
                }
                let tail: __m128i = _mm_loadu_si128(ptr.add(len - 16).cast::<__m128i>());
                let low_ctl: __m128i =
                    _mm_andnot_si128(_mm_cmplt_epi8(tail, vzero), _mm_cmplt_epi8(tail, vspace));
                let is_del: __m128i = _mm_cmpeq_epi8(tail, vdel);
                return _mm_movemask_epi8(_mm_or_si128(low_ctl, is_del)) != 0;
            }
        }
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let (chunks, tail): (&[[u8; 8]], &[u8]) = bytes.as_chunks::<8>();
        for &block in chunks {
            let word: u64 = u64::from_le_bytes(block);
            let low_ctl: u64 = word.wrapping_sub(SWAR_SPACES) & !word & SWAR_HI_BITS;
            let xored_del: u64 = word ^ SWAR_DEL;
            let is_del: u64 = xored_del.wrapping_sub(SWAR_LO_ONES) & !xored_del & SWAR_HI_BITS;
            if (low_ctl | is_del) != 0 {
                return true;
            }
        }
        return tail.iter().any(|&b: &u8| b < BYTE_SPACE || b == BYTE_DEL);
    }
    let mut i: usize = 0;
    while i < len {
        let b: u8 = bytes[i];
        if b < BYTE_SPACE || b == BYTE_DEL {
            return true;
        }
        i += 1;
    }
    false
}

/// Validates that `name` is a non-empty RFC 9110 HTTP header token (`[A-Za-z0-9!#$%&'*+-.^_`|~]`).
///
/// # Arguments
///
/// - `&str` - Candidate HTTP header name.
///
/// # Returns
///
/// - `bool` - `true` when valid.
#[inline]
pub(crate) fn is_valid_http_token(name: &str) -> bool {
    let bytes: &[u8] = name.as_bytes();
    if bytes.is_empty() || contains_ctl_simd(bytes) {
        return false;
    }
    bytes.iter().all(|&b: &u8| HTTP_TOKEN_LUT[b as usize] != 0)
}

/// Validates and normalizes an HTTP path or prefix (leading `/`, no trailing `/` except `"/"`, no CTL/space).
///
/// # Arguments
///
/// - `&str` - Candidate raw path or prefix.
///
/// # Returns
///
/// - `Result<String, AdaptiveTimeoutError>` - Normalized path or [`AdaptiveTimeoutError::InvalidPath`].
pub(crate) fn normalize_path(raw: &str) -> Result<String, AdaptiveTimeoutError> {
    let bytes: &[u8] = raw.as_bytes();
    if bytes.is_empty() || bytes[0] != BYTE_SLASH || contains_ctl_simd(bytes) {
        return Err(AdaptiveTimeoutError::InvalidPath(raw.to_owned()));
    }
    if bytes.contains(&BYTE_SPACE) {
        return Err(AdaptiveTimeoutError::InvalidPath(raw.to_owned()));
    }
    if bytes.len() == 1 {
        return Ok(ROOT_PATH.to_owned());
    }
    let trimmed: &str = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        Ok(ROOT_PATH.to_owned())
    } else {
        Ok(trimmed.to_owned())
    }
}

/// Validates latency policy parameters (`bounds`, `multiplier`, `percentile`, `alpha`, `window`).
///
/// # Arguments
///
/// - `&TrackerParams` - Candidate tracker parameters.
///
/// # Returns
///
/// - `Result<(), AdaptiveTimeoutError>` - `Ok(())` when valid.
#[inline]
pub(crate) fn validate_tracker_params(params: &TrackerParams) -> Result<(), AdaptiveTimeoutError> {
    if params.min_timeout_ms == 0
        || params.initial_timeout_ms < params.min_timeout_ms
        || params.max_timeout_ms < params.initial_timeout_ms
    {
        return Err(AdaptiveTimeoutError::InvalidBounds);
    }
    if !(MIN_MULTIPLIER_MILLIS..=MAX_MULTIPLIER_MILLIS).contains(&params.base_multiplier_millis) {
        return Err(AdaptiveTimeoutError::InvalidMultiplier);
    }
    if !(MIN_PERCENTILE_BPS..=MAX_PERCENTILE_BPS).contains(&params.target_percentile_bps) {
        return Err(AdaptiveTimeoutError::InvalidPercentile);
    }
    if params.ewma_alpha_256 == 0 || u64::from(params.ewma_alpha_256) > EWMA_FP_SCALE {
        return Err(AdaptiveTimeoutError::InvalidEwmaAlpha);
    }
    if params.rolling_window_samples == 0 || params.rolling_window_samples < params.min_samples {
        return Err(AdaptiveTimeoutError::InvalidRollingWindow);
    }
    Ok(())
}

/// Reports whether `path` matches a normalized segment-bounded `prefix`.
///
/// # Arguments
///
/// - `&str` - Incoming request path.
/// - `&str` - Normalized path prefix.
///
/// # Returns
///
/// - `bool` - `true` when `path` equals `prefix` or continues at a `/` boundary.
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
    if path_bytes.len() > plen && path_bytes[plen] != BYTE_SLASH {
        return false;
    }
    if path_bytes[plen - 1] != p_bytes[plen - 1] {
        return false;
    }
    &path_bytes[..plen] == p_bytes
}

/// Maps a latency sample in microseconds into one of `64` half-octave log2 histogram buckets in `O(1)`.
///
/// # Arguments
///
/// - `u64` - Observed latency in microseconds.
///
/// # Returns
///
/// - `usize` - Bucket index in `0..HISTOGRAM_BUCKETS`.
#[inline(always)]
pub(crate) fn latency_us_to_bucket(latency_us: u64) -> usize {
    if latency_us < 2 {
        return latency_us as usize;
    }
    let msb: u32 = 63 - latency_us.leading_zeros();
    let sub: u32 = ((latency_us >> (msb - 1)) & 1) as u32;
    let raw: u32 = msb * 2 + sub;
    if raw >= (HISTOGRAM_BUCKETS as u32) {
        HISTOGRAM_BUCKETS - 1
    } else {
        raw as usize
    }
}

/// Returns the upper latency bound in microseconds represented by half-octave log2 `bucket`.
///
/// # Arguments
///
/// - `usize` - Bucket index in `0..HISTOGRAM_BUCKETS`.
///
/// # Returns
///
/// - `u64` - Upper latency bound in microseconds.
#[cfg(test)]
#[inline(always)]
pub(crate) fn bucket_upper_bound_us(bucket: usize) -> u64 {
    if bucket < 2 {
        return bucket as u64;
    }
    let msb: u32 = (bucket / 2) as u32;
    let base: u64 = 1u64 << msb;
    if (bucket & 1) == 0 {
        base + (base >> 1)
    } else {
        base << 1
    }
}

/// Computes a mixed 8-bit prefilter index for a non-root `/`-anchored route prefix (`len >= min_len`).
///
/// # Arguments
///
/// - `&[u8]` - Path bytes.
/// - `usize` - Minimum normalized non-root route prefix length (`>= 2`).
///
/// # Returns
///
/// - `u8` - Mixed byte index into the 256-bit route prefilter mask.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn route_mix_byte(bytes: &[u8], min_len: usize) -> u8 {
    if min_len >= 3 {
        bytes[1]
            .wrapping_mul(31)
            .wrapping_add(bytes[min_len - 2].wrapping_mul(17))
            .wrapping_add(bytes[min_len - 1])
    } else {
        bytes[1]
    }
}

/// Converts a microsecond latency value into rounded-up whole milliseconds (`>= 1` when `us > 0`).
///
/// # Arguments
///
/// - `u64` - Latency in microseconds.
///
/// # Returns
///
/// - `u64` - Latency in milliseconds.
#[inline(always)]
pub(crate) fn us_to_ms_ceil(us: u64) -> u64 {
    if us == 0 {
        return 0;
    }
    us.saturating_add(999) / 1_000
}

/// Branchless 4-digit SWAR ASCII decimal parser (`"0000"..="9999"`).
///
/// # Arguments
///
/// - `&[u8]` - Slice of at least 4 bytes whose first 4 bytes are parsed.
///
/// # Returns
///
/// - `Option<u64>` - Parsed 4-digit integer, or `None` if any byte is non-digit.
#[inline(always)]
pub(crate) fn parse_4digits_swar(bytes: &[u8]) -> Option<u64> {
    let word: u32 = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let bad: u32 =
        ((word.wrapping_sub(0x3030_3030)) | (0x3939_3939u32.wrapping_sub(word))) & 0x8080_8080;
    if bad != 0 {
        return None;
    }
    let d: u32 = word.wrapping_sub(0x3030_3030);
    let pairs: u32 = ((d & 0x00FF_00FF).wrapping_mul(10) + ((d >> 8) & 0x00FF_00FF)) & 0x00FF_00FF;
    Some(u64::from((pairs & 0xFF) * 100 + (pairs >> 16)))
}

/// Parses a non-empty ASCII unsigned decimal integer with zero `ParseIntError` overhead.
///
/// # Arguments
///
/// - `&[u8]` - Trimmed ASCII digit slice (optionally prefixed with `+`).
///
/// # Returns
///
/// - `Option<u64>` - Parsed `u64` value when valid and within range.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn parse_ascii_u64_swar(raw: &[u8]) -> Option<u64> {
    let bytes: &[u8] = if !raw.is_empty() && raw[0] == BYTE_PLUS {
        &raw[1..]
    } else {
        raw
    };
    let len: usize = bytes.len();
    if len == 0 {
        return None;
    }
    if len <= FAST_U64_DIGITS_MAX {
        let mut acc: u64 = 0;
        for &b in bytes {
            let digit: u8 = b.wrapping_sub(BYTE_ZERO);
            if digit > 9 {
                return None;
            }
            acc = acc * 10 + u64::from(digit);
        }
        return Some(acc);
    }
    let mut acc: u64 = 0;
    for &b in bytes {
        let digit: u8 = b.wrapping_sub(BYTE_ZERO);
        if digit > 9 {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add(u64::from(digit))?;
    }
    Some(acc)
}

/// Cold-path parser for whitespace-padded, `+`-prefixed, or >18-digit HTTP timeout headers.
///
/// # Arguments
///
/// - `&[u8]` - Raw HTTP timeout header bytes.
///
/// # Returns
///
/// - `Option<u64>` - Positive timeout in milliseconds, or `None`.
#[cold]
#[inline(never)]
fn parse_http_timeout_ms_slow(raw: &[u8]) -> Option<u64> {
    let bytes: &[u8] = raw.trim_ascii();
    let len: usize = bytes.len();
    if len == 0 {
        return None;
    }
    let last: u8 = bytes[len - 1];
    let ms: u64 = if last.is_ascii_digit() {
        parse_ascii_u64_swar(bytes)?
    } else if last == BYTE_LOWER_S {
        if len >= 2 && bytes[len - 2] == BYTE_LOWER_M {
            parse_ascii_u64_swar(bytes[..len - 2].trim_ascii())?
        } else {
            parse_ascii_u64_swar(bytes[..len - 1].trim_ascii())?.saturating_mul(1_000)
        }
    } else {
        return None;
    };
    if ms == 0 { None } else { Some(ms) }
}

/// Parses an HTTP `X-Request-Timeout` header (`"2500"`, `"2500ms"`, `"5s"`) into positive milliseconds in one forward pass.
///
/// # Arguments
///
/// - `&str` - Raw client timeout header value.
///
/// # Returns
///
/// - `Option<u64>` - Positive timeout in milliseconds, or `None` when invalid or zero.
#[inline]
pub(crate) fn parse_http_timeout_ms(raw: &str) -> Option<u64> {
    let bytes: &[u8] = raw.as_bytes();
    let len: usize = bytes.len();
    if len == 6
        && bytes[4] == BYTE_LOWER_M
        && bytes[5] == BYTE_LOWER_S
        && let Some(ms) = parse_4digits_swar(bytes)
    {
        return if ms == 0 { None } else { Some(ms) };
    }
    if len == 0 {
        return None;
    }
    let first_digit: u8 = bytes[0].wrapping_sub(BYTE_ZERO);
    if first_digit > 9 || len > FAST_U64_DIGITS_MAX {
        return parse_http_timeout_ms_slow(bytes);
    }
    let mut acc: u64 = u64::from(first_digit);
    let mut pos: usize = 1;
    while pos < len {
        let d: u8 = bytes[pos].wrapping_sub(BYTE_ZERO);
        if d > 9 {
            break;
        }
        acc = acc * 10 + u64::from(d);
        pos += 1;
    }
    let rem: usize = len - pos;
    let ms: u64 = if rem == 0 {
        acc
    } else if rem == 1 && bytes[pos] == BYTE_LOWER_S {
        acc.saturating_mul(1_000)
    } else if rem == 2 && bytes[pos] == BYTE_LOWER_M && bytes[pos + 1] == BYTE_LOWER_S {
        acc
    } else {
        return parse_http_timeout_ms_slow(bytes);
    };
    if ms == 0 { None } else { Some(ms) }
}

/// Cold-path parser for whitespace-padded or >18-digit `Grpc-Timeout` headers.
///
/// # Arguments
///
/// - `&[u8]` - Raw `Grpc-Timeout` header bytes.
///
/// # Returns
///
/// - `Option<u64>` - Positive timeout in milliseconds, or `None`.
#[cold]
#[inline(never)]
fn parse_grpc_timeout_ms_slow(raw: &[u8]) -> Option<u64> {
    let bytes: &[u8] = raw.trim_ascii();
    let len: usize = bytes.len();
    if len < 2 {
        return None;
    }
    let unit: u8 = bytes[len - 1];
    let num: u64 = parse_ascii_u64_swar(&bytes[..len - 1])?;
    if num == 0 {
        return None;
    }
    let ms: u64 = match unit {
        BYTE_UPPER_H => num.saturating_mul(3_600_000),
        BYTE_UPPER_M => num.saturating_mul(60_000),
        BYTE_UPPER_S => num.saturating_mul(1_000),
        BYTE_LOWER_M => num,
        BYTE_LOWER_U => num.saturating_add(999) / 1_000,
        BYTE_LOWER_N => num.saturating_add(999_999) / 1_000_000,
        _ => return None,
    };
    Some(ms.max(1))
}

/// Parses a gRPC `Grpc-Timeout` header (`<digits><H|M|S|m|u|n>`) into positive milliseconds in one forward pass.
///
/// # Arguments
///
/// - `&str` - Raw `Grpc-Timeout` header value.
///
/// # Returns
///
/// - `Option<u64>` - Positive timeout in milliseconds (rounded up to `1` ms for sub-ms non-zero values), or `None`.
#[inline]
pub(crate) fn parse_grpc_timeout_ms(raw: &str) -> Option<u64> {
    let bytes: &[u8] = raw.as_bytes();
    let len: usize = bytes.len();
    if len < 2 {
        return None;
    }
    let unit_pos: usize = len - 1;
    let num: u64 = if unit_pos == 4 {
        if let Some(n) = parse_4digits_swar(bytes) {
            n
        } else {
            return parse_grpc_timeout_ms_slow(bytes);
        }
    } else {
        let first_digit: u8 = bytes[0].wrapping_sub(BYTE_ZERO);
        if first_digit > 9 || len > FAST_U64_DIGITS_MAX + 1 {
            return parse_grpc_timeout_ms_slow(bytes);
        }
        let mut acc: u64 = u64::from(first_digit);
        let mut pos: usize = 1;
        while pos < unit_pos {
            let d: u8 = bytes[pos].wrapping_sub(BYTE_ZERO);
            if d > 9 {
                return parse_grpc_timeout_ms_slow(bytes);
            }
            acc = acc * 10 + u64::from(d);
            pos += 1;
        }
        acc
    };
    if num == 0 {
        return None;
    }
    let ms: u64 = match bytes[unit_pos] {
        BYTE_UPPER_H => num.saturating_mul(3_600_000),
        BYTE_UPPER_M => num.saturating_mul(60_000),
        BYTE_UPPER_S => num.saturating_mul(1_000),
        BYTE_LOWER_M => num,
        BYTE_LOWER_U => num.saturating_add(999) / 1_000,
        BYTE_LOWER_N => num.saturating_add(999_999) / 1_000_000,
        _ => return parse_grpc_timeout_ms_slow(bytes),
    };
    Some(ms.max(1))
}

/// Cold-path lookup of inbound client timeout headers on large header maps (`len > SMALL_MAP_LIMIT`).
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Incoming request header map.
/// - `&str` - Lowercased primary client timeout header name.
/// - `bool` - Whether `grpc-timeout` should also be scanned.
///
/// # Returns
///
/// - `ScannedTimeoutHeaders<'a>` - Borrowed `(primary_header, grpc_header)` slices.
#[cold]
#[inline(never)]
fn scan_client_timeout_headers_large_cold<'a>(
    headers: &'a RequestHeaders,
    primary_lower: &str,
    honor_grpc: bool,
) -> ScannedTimeoutHeaders<'a> {
    let primary: Option<&'a str> = headers
        .get(primary_lower)
        .and_then(|vals: &VecDeque<String>| vals.back())
        .map(String::as_str);
    let grpc: Option<&'a str> = if primary.is_none() && honor_grpc {
        headers
            .get(GRPC_TIMEOUT_HEADER)
            .and_then(|vals: &VecDeque<String>| vals.back())
            .map(String::as_str)
    } else {
        None
    };
    (primary, grpc)
}

/// Extracts inbound client timeout headers (`client_header` and optional `grpc-timeout`) in a single small-map pass.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Incoming request header map.
/// - `&str` - Lowercased primary client timeout header name.
/// - `bool` - Whether `grpc-timeout` should also be scanned.
///
/// # Returns
///
/// - `ScannedTimeoutHeaders<'a>` - Borrowed `(primary_header, grpc_header)` slices.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn scan_client_timeout_headers<'a>(
    headers: &'a RequestHeaders,
    primary_lower: &str,
    honor_grpc: bool,
) -> ScannedTimeoutHeaders<'a> {
    if headers.is_empty() {
        return (None, None);
    }
    if headers.len() <= SMALL_MAP_LIMIT {
        let primary_len: usize = primary_lower.len();
        let grpc_len: usize = GRPC_TIMEOUT_HEADER.len();
        let mut primary: Option<&'a str> = None;
        let mut grpc: Option<&'a str> = None;
        for (k, vals) in headers.iter() {
            let klen: usize = k.len();
            if klen == primary_len && k.as_str() == primary_lower {
                primary = vals.back().map(String::as_str);
                if primary.is_some() {
                    return (primary, grpc);
                }
            } else if honor_grpc && klen == grpc_len && k.as_str() == GRPC_TIMEOUT_HEADER {
                grpc = vals.back().map(String::as_str);
            }
        }
        return (primary, grpc);
    }
    scan_client_timeout_headers_large_cold(headers, primary_lower, honor_grpc)
}

/// Formats `value` as ASCII decimal into an uninitialized stack buffer using reciprocal `/100` division and a 2-digit LUT.
///
/// # Arguments
///
/// - `u64` - Unsigned integer to format.
/// - `&mut MaybeUninit<[u8; U64_STACK_CAP]>` - Uninitialized stack output buffer.
///
/// # Returns
///
/// - `&str` - Borrowed decimal string slice inside `buf`.
#[inline]
pub(crate) fn format_u64_stack(mut value: u64, buf: &mut MaybeUninit<[u8; U64_STACK_CAP]>) -> &str {
    let base: *mut u8 = buf.as_mut_ptr().cast::<u8>();
    let mut pos: usize = U64_STACK_CAP;
    // SAFETY: Every write lands within `0..U64_STACK_CAP` (`u64::MAX` is 20 ASCII digits).
    unsafe {
        while value >= 100 {
            let q: u64 = value / 100;
            let pair: usize = ((value - q * 100) as usize) * 2;
            value = q;
            pos -= 2;
            base.add(pos).write(DEC_DIGITS_LUT[pair]);
            base.add(pos + 1).write(DEC_DIGITS_LUT[pair + 1]);
        }
        if value >= 10 {
            let pair: usize = (value as usize) * 2;
            pos -= 2;
            base.add(pos).write(DEC_DIGITS_LUT[pair]);
            base.add(pos + 1).write(DEC_DIGITS_LUT[pair + 1]);
        } else {
            pos -= 1;
            base.add(pos).write(BYTE_ZERO + (value as u8));
        }
        from_utf8_unchecked(from_raw_parts(
            base.add(pos).cast_const(),
            U64_STACK_CAP - pos,
        ))
    }
}

/// Cold-path overwrite of a header slot when the value changed or multiple values exist.
///
/// # Arguments
///
/// - `&mut VecDeque<String>` - Existing header value queue.
/// - `&str` - New wire-safe header value slice.
#[cold]
#[inline(never)]
fn overwrite_header_slot_cold(existing: &mut VecDeque<String>, value: &str) {
    if existing.len() == 1 {
        let slot: &mut String = &mut existing[0];
        slot.clear();
        slot.push_str(value);
        return;
    }
    existing.clear();
    existing.push_back(value.to_owned());
}

/// Cold-path update of a single response header on large maps (`len > SMALL_MAP_LIMIT`).
///
/// # Arguments
///
/// - `&mut ResponseHeaders` - Mutable HTTP response header map.
/// - `&str` - Lowercased response header name.
/// - `&str` - Guaranteed wire-safe header value slice.
#[cold]
#[inline(never)]
fn set_response_header_large_cold(headers: &mut ResponseHeaders, key: &str, value: &str) {
    if let Some(existing) = headers.get_mut(key) {
        overwrite_header_slot_cold(existing, value);
        return;
    }
    let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
    deque.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = headers.insert(key.to_owned(), deque);
}

/// Cold-path insertion of a single missing response header into `headers`.
///
/// # Arguments
///
/// - `&mut ResponseHeaders` - Mutable HTTP response header map.
/// - `&str` - Lowercased response header name.
/// - `&str` - Guaranteed wire-safe header value slice.
#[cold]
#[inline(never)]
fn insert_response_header_cold(headers: &mut ResponseHeaders, key: &str, value: &str) {
    let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
    deque.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = headers.insert(key.to_owned(), deque);
}

/// Sets a pre-validated single-value response header reusing any existing `String` buffer on keep-alive connections.
///
/// # Arguments
///
/// - `&mut Response` - Outgoing HTTP response.
/// - `&str` - Validated lowercased response header name.
/// - `&str` - Guaranteed wire-safe header value slice.
#[inline]
pub(crate) fn set_response_header_reused(response: &mut Response, key: &str, value: &str) {
    let headers: &mut ResponseHeaders = response.get_mut_headers();
    if headers.is_empty() {
        insert_response_header_cold(headers, key, value);
        return;
    }
    if headers.len() <= SMALL_MAP_LIMIT {
        let key_len: usize = key.len();
        for (k, existing) in headers.iter_mut() {
            if k.len() == key_len && k.as_str() == key {
                if existing.len() != 1 || existing[0].as_str() != value {
                    overwrite_header_slot_cold(existing, value);
                }
                return;
            }
        }
        insert_response_header_cold(headers, key, value);
        return;
    }
    set_response_header_large_cold(headers, key, value);
}

/// Cold-path insertion of one or both missing adaptive timeout response headers.
///
/// # Arguments
///
/// - `&mut ResponseHeaders` - Mutable response header map.
/// - `u8` - Bitmask of headers already updated in place (`PAIR_FOUND_*`).
/// - `&str` - First header name.
/// - `&str` - First header value.
/// - `&str` - Second header name.
/// - `&str` - Second header value.
#[cold]
#[inline(never)]
fn insert_missing_pair_headers_cold(
    headers: &mut ResponseHeaders,
    found: u8,
    k1: &str,
    v1: &str,
    k2: &str,
    v2: &str,
) {
    if (found & PAIR_FOUND_FIRST_BIT) == 0 {
        let mut d1: VecDeque<String> = VecDeque::with_capacity(1);
        d1.push_back(v1.to_owned());
        let _: Option<VecDeque<String>> = headers.insert(k1.to_owned(), d1);
    }
    if (found & PAIR_FOUND_SECOND_BIT) == 0 {
        let mut d2: VecDeque<String> = VecDeque::with_capacity(1);
        d2.push_back(v2.to_owned());
        let _: Option<VecDeque<String>> = headers.insert(k2.to_owned(), d2);
    }
}

/// Sets both adaptive timeout and p99 response headers in a single compact-map pass without validation overhead.
///
/// # Arguments
///
/// - `&mut Response` - Outgoing HTTP response.
/// - `&str` - Lowercased adaptive timeout header name.
/// - `&str` - ASCII decimal budget milliseconds slice.
/// - `&str` - Lowercased adaptive p99 header name.
/// - `&str` - ASCII decimal p99 milliseconds slice.
#[inline]
pub(crate) fn set_response_headers_pair_reused(
    response: &mut Response,
    k1: &str,
    v1: &str,
    k2: &str,
    v2: &str,
) {
    let headers: &mut ResponseHeaders = response.get_mut_headers();
    if headers.is_empty() {
        insert_missing_pair_headers_cold(headers, 0, k1, v1, k2, v2);
        return;
    }
    if headers.len() <= SMALL_MAP_LIMIT {
        let l1: usize = k1.len();
        let l2: usize = k2.len();
        let mut found: u8 = 0;
        for (k, existing) in headers.iter_mut() {
            let klen: usize = k.len();
            if klen == l1 && k.as_str() == k1 {
                if existing.len() != 1 || existing[0].as_str() != v1 {
                    overwrite_header_slot_cold(existing, v1);
                }
                found |= PAIR_FOUND_FIRST_BIT;
                if found == PAIR_FOUND_BOTH_MASK {
                    return;
                }
            } else if klen == l2 && k.as_str() == k2 {
                if existing.len() != 1 || existing[0].as_str() != v2 {
                    overwrite_header_slot_cold(existing, v2);
                }
                found |= PAIR_FOUND_SECOND_BIT;
                if found == PAIR_FOUND_BOTH_MASK {
                    return;
                }
            }
        }
        insert_missing_pair_headers_cold(headers, found, k1, v1, k2, v2);
        return;
    }
    set_response_header_large_cold(headers, k1, v1);
    set_response_header_large_cold(headers, k2, v2);
}

/// Cold-path lookup of [`AdaptiveTimeoutSummary`] on large attribute maps (`len > SMALL_MAP_LIMIT`).
///
/// # Arguments
///
/// - `&HashMap<String, ArcAnySendSync>` - Request attribute map.
///
/// # Returns
///
/// - `Option<&AdaptiveTimeoutSummary>` - Borrowed summary when present.
#[cold]
#[inline(never)]
fn read_summary_attr_large_cold(
    attrs: &HashMap<String, ArcAnySendSync>,
) -> Option<&AdaptiveTimeoutSummary> {
    attrs
        .get(ADAPTIVE_TIMEOUT_ATTR_MAP_KEY)
        .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<AdaptiveTimeoutSummary>())
}

/// Borrows the [`AdaptiveTimeoutSummary`] from `ctx` avoiding SipHash and struct copies on compact attribute maps.
///
/// # Arguments
///
/// - `&Context` - Active request context.
///
/// # Returns
///
/// - `Option<&AdaptiveTimeoutSummary>` - Borrowed summary when present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn read_summary_attr_ref(ctx: &Context) -> Option<&AdaptiveTimeoutSummary> {
    let attrs: &HashMap<String, ArcAnySendSync> = ctx.get_attributes();
    if attrs.is_empty() {
        return None;
    }
    if attrs.len() <= SMALL_MAP_LIMIT {
        let key_len: usize = ADAPTIVE_TIMEOUT_ATTR_MAP_KEY.len();
        for (k, v) in attrs.iter() {
            if k.len() == key_len && k.as_str() == ADAPTIVE_TIMEOUT_ATTR_MAP_KEY {
                return v.downcast_ref::<AdaptiveTimeoutSummary>();
            }
        }
        return None;
    }
    read_summary_attr_large_cold(attrs)
}

/// Reads the [`AdaptiveTimeoutSummary`] from `ctx` avoiding SipHash on compact attribute maps.
///
/// # Arguments
///
/// - `&Context` - Active request context.
///
/// # Returns
///
/// - `Option<AdaptiveTimeoutSummary>` - Stored summary when present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn read_summary_attr(ctx: &Context) -> Option<AdaptiveTimeoutSummary> {
    read_summary_attr_ref(ctx).copied()
}

/// Cold-path insertion or large-map update of [`AdaptiveTimeoutSummary`] in `attrs`.
///
/// # Arguments
///
/// - `&mut HashMap<String, ArcAnySendSync>` - Mutable request attribute map.
/// - `AdaptiveTimeoutSummary` - Summary value to store.
#[cold]
#[inline(never)]
fn store_summary_attr_cold(
    attrs: &mut HashMap<String, ArcAnySendSync>,
    summary: AdaptiveTimeoutSummary,
) {
    if let Some(slot) = attrs.get_mut(ADAPTIVE_TIMEOUT_ATTR_MAP_KEY) {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<AdaptiveTimeoutSummary>()
        {
            *existing = summary;
            return;
        }
        *slot = Arc::new(summary);
        return;
    }
    let _: Option<ArcAnySendSync> =
        attrs.insert(ADAPTIVE_TIMEOUT_ATTR_MAP_KEY.to_owned(), Arc::new(summary));
}

/// Writes `summary` into `ctx`, mutating any unique existing keep-alive `Arc` slot in place.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `AdaptiveTimeoutSummary` - Summary value to store.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn store_summary_attr_reuse(ctx: &mut Context, summary: AdaptiveTimeoutSummary) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if !attrs.is_empty() && attrs.len() <= SMALL_MAP_LIMIT {
        let key_len: usize = ADAPTIVE_TIMEOUT_ATTR_MAP_KEY.len();
        for (k, slot) in attrs.iter_mut() {
            if k.len() == key_len && k.as_str() == ADAPTIVE_TIMEOUT_ATTR_MAP_KEY {
                if let Some(any_mut) = Arc::get_mut(slot)
                    && let Some(existing) = any_mut.downcast_mut::<AdaptiveTimeoutSummary>()
                {
                    *existing = summary;
                    return;
                }
                *slot = Arc::new(summary);
                return;
            }
        }
    }
    store_summary_attr_cold(attrs, summary);
}

/// Stashes a pending HTTP/1.1 `504` wire action in `ctx` for async flushing in [`AdaptiveTimeoutResponseHook::handle`].
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `PendingTimeoutWire` - Pending HTTP/1.1 wire metadata.
#[inline(always)]
pub(crate) fn stash_pending_wire(ctx: &mut Context, pending: PendingTimeoutWire) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if attrs.len() <= SMALL_MAP_LIMIT {
        let key_len: usize = PENDING_TIMEOUT_WIRE_MAP_KEY.len();
        for (k, slot) in attrs.iter_mut() {
            if k.len() == key_len && k.as_str() == PENDING_TIMEOUT_WIRE_MAP_KEY {
                *slot = Arc::new(pending);
                return;
            }
        }
    } else if let Some(slot) = attrs.get_mut(PENDING_TIMEOUT_WIRE_MAP_KEY) {
        *slot = Arc::new(pending);
        return;
    }
    let _: Option<ArcAnySendSync> =
        attrs.insert(PENDING_TIMEOUT_WIRE_MAP_KEY.to_owned(), Arc::new(pending));
}

/// Removes and returns any pending HTTP/1.1 `504` wire action stashed inside `ctx`.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
///
/// # Returns
///
/// - `Option<PendingTimeoutWire>` - Stashed wire metadata when present.
#[inline(always)]
pub(crate) fn take_pending_wire(ctx: &mut Context) -> Option<PendingTimeoutWire> {
    if ctx.get_attributes().is_empty() {
        return None;
    }
    let raw: ArcAnySendSync = ctx
        .get_mut_attributes()
        .remove(PENDING_TIMEOUT_WIRE_MAP_KEY)?;
    raw.downcast_ref::<PendingTimeoutWire>().copied()
}

/// Compiles exact excluded paths into either a compact slice or hash set plus 256-bit and 64-bit prefilters.
///
/// # Arguments
///
/// - `&[String]` - Configured exact excluded paths.
///
/// # Returns
///
/// - `Result<(CompiledExcludedPaths, ExactExclusionMeta), AdaptiveTimeoutError>` - Compiled table and prefilters.
pub(crate) fn compile_exact_exclusions(
    raw_paths: &[String],
) -> Result<(CompiledExcludedPaths, ExactExclusionMeta), AdaptiveTimeoutError> {
    let mut normalized: Vec<String> = Vec::with_capacity(raw_paths.len());
    let mut first_mask: [u64; 4] = [0u64; 4];
    let mut len_mask: u64 = 0;
    let mut min_len: usize = usize::MAX;
    let mut max_len: usize = 0;
    for raw in raw_paths {
        let norm: String = normalize_path(raw)?;
        if !normalized.contains(&norm) {
            let pb: &[u8] = norm.as_bytes();
            len_mask |= len_bit(pb.len());
            if pb.len() < min_len {
                min_len = pb.len();
            }
            if pb.len() > max_len {
                max_len = pb.len();
            }
            if pb.len() >= 2 {
                mask256_set(&mut first_mask, pb[1]);
            }
            normalized.push(norm);
        }
    }
    let compiled: CompiledExcludedPaths = if normalized.len() <= EXCLUDED_SMALL_MAX {
        (
            normalized
                .into_iter()
                .map(String::into_boxed_str)
                .collect::<Vec<Box<str>>>()
                .into_boxed_slice(),
            None,
        )
    } else {
        let mut set: HashSetXxHash3_64<String> = HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
        for p in normalized {
            let _: bool = set.insert(p);
        }
        (Box::new([]), Some(set))
    };
    Ok((compiled, (first_mask, len_mask, min_len, max_len)))
}

/// Compiles segment-bounded excluded prefixes into a boxed slice plus 256-bit prefilter metadata.
///
/// # Arguments
///
/// - `&[String]` - Configured excluded path prefixes.
///
/// # Returns
///
/// - `Result<CompiledExcludedPrefixes, AdaptiveTimeoutError>` - Normalized prefixes and prefilters.
pub(crate) fn compile_prefix_exclusions(
    raw_prefixes: &[String],
) -> Result<CompiledExcludedPrefixes, AdaptiveTimeoutError> {
    let mut normalized: Vec<String> = Vec::with_capacity(raw_prefixes.len());
    let mut first_mask: [u64; 4] = [0u64; 4];
    let mut has_root: bool = false;
    let mut min_len: usize = usize::MAX;
    for raw in raw_prefixes {
        let norm: String = normalize_path(raw)?;
        if !normalized.contains(&norm) {
            let pb: &[u8] = norm.as_bytes();
            if pb.len() == 1 {
                has_root = true;
            } else {
                mask256_set(&mut first_mask, pb[1]);
                if pb.len() < min_len {
                    min_len = pb.len();
                }
            }
            normalized.push(norm);
        }
    }
    let out: Box<[Box<str>]> = normalized
        .into_iter()
        .map(String::into_boxed_str)
        .collect::<Vec<Box<str>>>()
        .into_boxed_slice();
    Ok((out, (first_mask, has_root, min_len)))
}

/// Pre-serializes the static HTTP/1.1 `504 Gateway Timeout` wire prefix ending at `<timeout_header>: `.
///
/// # Arguments
///
/// - `&str` - Validated `Content-Type` header value.
/// - `&str` - Preformatted `Retry-After` decimal string.
/// - `usize` - Response body byte length (advertised on both `GET` and `HEAD`).
/// - `&str` - Lowercased `X-Adaptive-Timeout-Ms` header name.
///
/// # Returns
///
/// - `Box<[u8]>` - Frozen HTTP/1.1 `504` wire prefix bytes.
pub(crate) fn build_wire_504_prefix(
    content_type: &str,
    retry_after: &str,
    body_len: usize,
    timeout_header_lower: &str,
) -> Box<[u8]> {
    let mut out: Vec<u8> = Vec::with_capacity(192);
    out.extend_from_slice(WIRE_504_STATUS_LINE);
    out.extend_from_slice(content_type.as_bytes());
    out.extend_from_slice(WIRE_RETRY_AFTER_PREFIX);
    out.extend_from_slice(retry_after.as_bytes());
    out.extend_from_slice(WIRE_CONTENT_LENGTH_PREFIX);
    out.extend_from_slice(body_len.to_string().as_bytes());
    out.extend_from_slice(WIRE_CONNECTION_KEEP_ALIVE);
    out.extend_from_slice(WIRE_CRLF);
    out.extend_from_slice(timeout_header_lower.as_bytes());
    out.extend_from_slice(WIRE_COLON_SP);
    out.into_boxed_slice()
}

/// Emits a frozen HTTP/1.1 `504 Gateway Timeout` wire frame (`GET` full or `HEAD` header-only) directly onto `stream`.
///
/// Uses a zero-allocation `MaybeUninit` stack buffer for frames `<= WIRE_504_STACK_CAP` bytes.
///
/// # Arguments
///
/// - `&mut Stream` - Active HTTP/1.1 transport stream.
/// - `&[u8]` - Frozen static prefix built by [`build_wire_504_prefix`].
/// - `u64` - Active request timeout budget in milliseconds.
/// - `&[u8]` - Configured response body bytes.
/// - `bool` - `true` for `HEAD` requests (omits body while preserving `Content-Length`).
pub(crate) async fn send_h1_504_wire(
    stream: &mut Stream,
    prefix: &[u8],
    budget_ms: u64,
    body: &[u8],
    is_head: bool,
) {
    let mut num_buf: MaybeUninit<[u8; U64_STACK_CAP]> = MaybeUninit::uninit();
    let budget_bytes: &[u8] = format_u64_stack(budget_ms, &mut num_buf).as_bytes();
    let tail_body: &[u8] = if is_head { &[] } else { body };
    let total: usize = prefix.len() + budget_bytes.len() + WIRE_HEADER_END.len() + tail_body.len();
    if total <= WIRE_504_STACK_CAP {
        let mut stack: [MaybeUninit<u8>; WIRE_504_STACK_CAP] =
            [const { MaybeUninit::uninit() }; WIRE_504_STACK_CAP];
        let base: *mut u8 = stack.as_mut_ptr().cast::<u8>();
        let wire: &[u8] = unsafe {
            let mut pos: usize = 0;
            copy_nonoverlapping(prefix.as_ptr(), base.add(pos), prefix.len());
            pos += prefix.len();
            copy_nonoverlapping(budget_bytes.as_ptr(), base.add(pos), budget_bytes.len());
            pos += budget_bytes.len();
            copy_nonoverlapping(
                WIRE_HEADER_END.as_ptr(),
                base.add(pos),
                WIRE_HEADER_END.len(),
            );
            pos += WIRE_HEADER_END.len();
            if !tail_body.is_empty() {
                copy_nonoverlapping(tail_body.as_ptr(), base.add(pos), tail_body.len());
            }
            from_raw_parts(base.cast_const(), total)
        };
        let _: Result<(), ResponseError> = stream.try_send(wire).await;
        let _: Result<(), ResponseError> = stream.try_flush().await;
        return;
    }
    let mut heap: Vec<u8> = Vec::with_capacity(total);
    heap.extend_from_slice(prefix);
    heap.extend_from_slice(budget_bytes);
    heap.extend_from_slice(WIRE_HEADER_END);
    heap.extend_from_slice(tail_body);
    let _: Result<(), ResponseError> = stream.try_send(heap.as_slice()).await;
    let _: Result<(), ResponseError> = stream.try_flush().await;
}
