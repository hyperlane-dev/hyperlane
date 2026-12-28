use super::*;

/// Returns the calling thread's stable telemetry stripe index in `0..TELEMETRY_STRIPES`.
///
/// # Returns
///
/// - `usize` - Cache-line-isolated stripe index.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn current_telemetry_stripe() -> usize {
    TELEMETRY_STRIPE_INDEX.with(|idx: &usize| *idx)
}

/// Returns the current Unix epoch timestamp in seconds via a process-wide monotonic anchor.
///
/// # Returns
///
/// - `i64` - Current signed Unix timestamp in seconds.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn current_unix_secs() -> i64 {
    let anchor: &DeprecationClockAnchor = DEPRECATION_CLOCK_ANCHOR.get_or_init(|| {
        let unix_secs: i64 = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        DeprecationClockAnchor {
            instant: Instant::now(),
            unix_secs,
        }
    });
    anchor
        .unix_secs
        .saturating_add(anchor.instant.elapsed().as_secs() as i64)
}

/// Maps an HTTP [`Method`] to its bitmask flag (`METHOD_BIT_*`).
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
    match method {
        Method::Get => METHOD_BIT_GET,
        Method::Head => METHOD_BIT_HEAD,
        Method::Post => METHOD_BIT_POST,
        Method::Put => METHOD_BIT_PUT,
        Method::Delete => METHOD_BIT_DELETE,
        Method::Patch => METHOD_BIT_PATCH,
        Method::Options => METHOD_BIT_OPTIONS,
        _ => METHOD_BIT_OTHER,
    }
}

/// Checks whether `bytes` contains any HTTP control byte (`< 0x20` or `0x7F`) using 16-byte NEON/SSE2 or 8-byte SWAR.
///
/// # Arguments
///
/// - `&[u8]` - Candidate HTTP header value or path bytes.
///
/// # Returns
///
/// - `bool` - `true` when any forbidden control byte is present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn contains_ctl_bytes(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: NEON is mandatory on aarch64 and every 16-byte load lies within `0..len`.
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
                let bad_tail: uint8x16_t = vorrq_u8(vcltq_u8(tail, vspace), vceqq_u8(tail, vdel));
                return vmaxvq_u8(bad_tail) != 0;
            }
        }
        bytes.iter().any(|&b: &u8| b < BYTE_SPACE || b == BYTE_DEL)
    }
    #[cfg(target_arch = "x86_64")]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: SSE2 is mandatory on x86_64 and every unaligned 16-byte load lies within `0..len`.
            unsafe {
                let vzero: __m128i = _mm_set1_epi8(0);
                let vspace: __m128i = _mm_set1_epi8(BYTE_SPACE as i8);
                let vdel: __m128i = _mm_set1_epi8(BYTE_DEL as i8);
                let mut idx: usize = 0;
                while idx + 16 < len {
                    let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                    let non_neg: __m128i = _mm_cmpgt_epi8(chunk, _mm_set1_epi8(-1));
                    let lt_space: __m128i = _mm_and_si128(non_neg, _mm_cmplt_epi8(chunk, vspace));
                    let is_del: __m128i = _mm_cmpeq_epi8(chunk, vdel);
                    let is_zero: __m128i = _mm_cmpeq_epi8(chunk, vzero);
                    let bad: __m128i = _mm_or_si128(_mm_or_si128(lt_space, is_del), is_zero);
                    if _mm_movemask_epi8(bad) != 0 {
                        return true;
                    }
                    idx += 16;
                }
                let tail: __m128i = _mm_loadu_si128(ptr.add(len - 16).cast::<__m128i>());
                let non_neg: __m128i = _mm_cmpgt_epi8(tail, _mm_set1_epi8(-1));
                let lt_space: __m128i = _mm_and_si128(non_neg, _mm_cmplt_epi8(tail, vspace));
                let is_del: __m128i = _mm_cmpeq_epi8(tail, vdel);
                let is_zero: __m128i = _mm_cmpeq_epi8(tail, vzero);
                let bad_tail: __m128i = _mm_or_si128(_mm_or_si128(lt_space, is_del), is_zero);
                return _mm_movemask_epi8(bad_tail) != 0;
            }
        }
        bytes.iter().any(|&b: &u8| b < BYTE_SPACE || b == BYTE_DEL)
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let _: usize = len;
        let (chunks, tail): (&[[u8; 8]], &[u8]) = bytes.as_chunks::<8>();
        let del_spread: u64 = SWAR_LO_ONES * u64::from(BYTE_DEL);
        let sp_spread: u64 = SWAR_LO_ONES * u64::from(BYTE_SPACE);
        for &block in chunks {
            let word: u64 = u64::from_le_bytes(block);
            let lt_sp: u64 = word.wrapping_sub(sp_spread) & !word & SWAR_HI_BITS;
            let x_del: u64 = word ^ del_spread;
            let eq_del: u64 = x_del.wrapping_sub(SWAR_LO_ONES) & !x_del & SWAR_HI_BITS;
            if (lt_sp | eq_del) != 0 {
                return true;
            }
        }
        tail.iter().any(|&b: &u8| b < BYTE_SPACE || b == BYTE_DEL)
    }
}

/// Validates whether `uri` is a safe non-empty RFC 8288 link target using 16-byte NEON/SSE2 or 8-byte SWAR.
///
/// Rejects empty strings, control bytes, ASCII whitespace, non-ASCII bytes (`>= 0x7F`), and `<`, `>`, `"`, `\`.
///
/// # Arguments
///
/// - `&str` - Candidate link URI or successor path.
///
/// # Returns
///
/// - `bool` - `true` when safe to embed inside `<...>`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn is_valid_link_uri(uri: &str) -> bool {
    let bytes: &[u8] = uri.as_bytes();
    let len: usize = bytes.len();
    if len == 0 {
        return false;
    }
    #[cfg(target_arch = "aarch64")]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: NEON is mandatory on aarch64 and every 16-byte load lies within `0..len`.
            unsafe {
                let vspace: uint8x16_t = vdupq_n_u8(BYTE_SPACE);
                let vdel: uint8x16_t = vdupq_n_u8(BYTE_DEL);
                let vlt: uint8x16_t = vdupq_n_u8(BYTE_LT);
                let vgt: uint8x16_t = vdupq_n_u8(BYTE_GT);
                let vquote: uint8x16_t = vdupq_n_u8(BYTE_QUOTE);
                let vbs: uint8x16_t = vdupq_n_u8(BYTE_BACKSLASH);
                let mut idx: usize = 0;
                while idx + 16 < len {
                    let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                    let bad_range: uint8x16_t =
                        vorrq_u8(vcleq_u8(chunk, vspace), vcgeq_u8(chunk, vdel));
                    let bad_char: uint8x16_t = vorrq_u8(
                        vorrq_u8(vceqq_u8(chunk, vlt), vceqq_u8(chunk, vgt)),
                        vorrq_u8(vceqq_u8(chunk, vquote), vceqq_u8(chunk, vbs)),
                    );
                    if vmaxvq_u8(vorrq_u8(bad_range, bad_char)) != 0 {
                        return false;
                    }
                    idx += 16;
                }
                let tail: uint8x16_t = vld1q_u8(ptr.add(len - 16));
                let bad_range: uint8x16_t = vorrq_u8(vcleq_u8(tail, vspace), vcgeq_u8(tail, vdel));
                let bad_char: uint8x16_t = vorrq_u8(
                    vorrq_u8(vceqq_u8(tail, vlt), vceqq_u8(tail, vgt)),
                    vorrq_u8(vceqq_u8(tail, vquote), vceqq_u8(tail, vbs)),
                );
                return vmaxvq_u8(vorrq_u8(bad_range, bad_char)) == 0;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: SSE2 is mandatory on x86_64 and every unaligned 16-byte load lies within `0..len`.
            unsafe {
                let vspace: __m128i = _mm_set1_epi8(BYTE_SPACE as i8);
                let vtilde: __m128i = _mm_set1_epi8(BYTE_TILDE as i8);
                let vlt: __m128i = _mm_set1_epi8(BYTE_LT as i8);
                let vgt: __m128i = _mm_set1_epi8(BYTE_GT as i8);
                let vquote: __m128i = _mm_set1_epi8(BYTE_QUOTE as i8);
                let vbs: __m128i = _mm_set1_epi8(BYTE_BACKSLASH as i8);
                let mut idx: usize = 0;
                while idx + 16 < len {
                    let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                    let le_space: __m128i =
                        _mm_or_si128(_mm_cmplt_epi8(chunk, vspace), _mm_cmpeq_epi8(chunk, vspace));
                    let gt_tilde: __m128i = _mm_cmpgt_epi8(chunk, vtilde);
                    let bad_char: __m128i = _mm_or_si128(
                        _mm_or_si128(_mm_cmpeq_epi8(chunk, vlt), _mm_cmpeq_epi8(chunk, vgt)),
                        _mm_or_si128(_mm_cmpeq_epi8(chunk, vquote), _mm_cmpeq_epi8(chunk, vbs)),
                    );
                    if _mm_movemask_epi8(_mm_or_si128(_mm_or_si128(le_space, gt_tilde), bad_char))
                        != 0
                    {
                        return false;
                    }
                    idx += 16;
                }
                let tail: __m128i = _mm_loadu_si128(ptr.add(len - 16).cast::<__m128i>());
                let le_space: __m128i =
                    _mm_or_si128(_mm_cmplt_epi8(tail, vspace), _mm_cmpeq_epi8(tail, vspace));
                let gt_tilde: __m128i = _mm_cmpgt_epi8(tail, vtilde);
                let bad_char: __m128i = _mm_or_si128(
                    _mm_or_si128(_mm_cmpeq_epi8(tail, vlt), _mm_cmpeq_epi8(tail, vgt)),
                    _mm_or_si128(_mm_cmpeq_epi8(tail, vquote), _mm_cmpeq_epi8(tail, vbs)),
                );
                return _mm_movemask_epi8(_mm_or_si128(_mm_or_si128(le_space, gt_tilde), bad_char))
                    == 0;
            }
        }
    }
    bytes.iter().all(|&b: &u8| {
        b > BYTE_SPACE
            && b <= BYTE_TILDE
            && b != BYTE_LT
            && b != BYTE_GT
            && b != BYTE_QUOTE
            && b != BYTE_BACKSLASH
    })
}

/// Validates and normalizes a rule path (must begin with `/`, contain no CTL bytes, and trim trailing `/`).
///
/// # Arguments
///
/// - `&str` - Raw configured rule path or prefix.
///
/// # Returns
///
/// - `DeprecationResult<String>` - Normalized path string.
pub(crate) fn normalize_rule_path(raw: &str) -> DeprecationResult<String> {
    if !raw.starts_with('/') || contains_ctl_bytes(raw.as_bytes()) {
        return Err(DeprecationError::InvalidPath(raw.to_owned()));
    }
    let trimmed: &str = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        return Ok(ROOT_PATH.to_owned());
    }
    Ok(trimmed.to_owned())
}

/// Normalizes an incoming request path into a borrowed slice without allocating.
///
/// # Arguments
///
/// - `&str` - Raw incoming request path.
///
/// # Returns
///
/// - `&str` - Borrowed path trimmed of trailing `/` (preserving `"/"`).
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn normalize_request_path(path: &str) -> &str {
    let bytes: &[u8] = path.as_bytes();
    if bytes.len() <= 1 || bytes[bytes.len() - 1] != b'/' {
        return path;
    }
    let trimmed: &str = path.trim_end_matches('/');
    if trimmed.is_empty() {
        ROOT_PATH
    } else {
        trimmed
    }
}

/// Reports whether normalized `path` matches a normalized segment-bounded `prefix`.
///
/// # Arguments
///
/// - `&str` - Normalized incoming request path.
/// - `&str` - Normalized prefix (either `"/"` or `"/a/b"`).
///
/// # Returns
///
/// - `bool` - `true` when `path` equals `prefix` or starts with `prefix/` (or `prefix == "/"`).
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn matches_segment_prefix(path: &str, prefix: &str) -> bool {
    let p_bytes: &[u8] = prefix.as_bytes();
    let plen: usize = p_bytes.len();
    if plen == 1 {
        return true;
    }
    let bytes: &[u8] = path.as_bytes();
    if bytes.len() < plen {
        return false;
    }
    if bytes.len() > plen && bytes[plen] != b'/' {
        return false;
    }
    if bytes[plen - 1] != p_bytes[plen - 1] {
        return false;
    }
    &bytes[..plen] == p_bytes
}

/// Validates that a signed Unix timestamp lies within RFC 9651 / IMF-fixdate bounds (`0001..=9999`).
///
/// # Arguments
///
/// - `i64` - Signed Unix timestamp in seconds.
///
/// # Returns
///
/// - `DeprecationResult<i64>` - Validated timestamp or [`DeprecationError::InvalidTimestamp`].
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn validate_unix_timestamp(ts: i64) -> DeprecationResult<i64> {
    if !(MIN_UNIX_TIMESTAMP..=MAX_UNIX_TIMESTAMP).contains(&ts) {
        return Err(DeprecationError::InvalidTimestamp(ts));
    }
    Ok(ts)
}

/// Formats an RFC 9745 `Deprecation` structured date (`@<unix_ts>`) into a 24-byte stack buffer.
///
/// # Arguments
///
/// - `i64` - Validated signed Unix timestamp in seconds.
/// - `&'a mut [MaybeUninit<u8>; DEP_DATE_STACK_CAP]` - Uninitialized stack output buffer.
///
/// # Returns
///
/// - `&'a str` - Borrowed ASCII `@<unix_ts>` string slice backed by `buf`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn format_rfc9745_date_stack(
    ts: i64,
    buf: &mut [MaybeUninit<u8>; DEP_DATE_STACK_CAP],
) -> &str {
    let negative: bool = ts < 0;
    let mut mag: u64 = ts.unsigned_abs();
    let mut pos: usize = DEP_DATE_STACK_CAP;
    while mag >= 100 {
        let pair: usize = ((mag % 100) as usize) * 2;
        mag /= 100;
        pos -= 2;
        buf[pos].write(DEC_PAIR_LUT[pair]);
        buf[pos + 1].write(DEC_PAIR_LUT[pair + 1]);
    }
    if mag >= 10 {
        let pair: usize = (mag as usize) * 2;
        pos -= 2;
        buf[pos].write(DEC_PAIR_LUT[pair]);
        buf[pos + 1].write(DEC_PAIR_LUT[pair + 1]);
    } else {
        pos -= 1;
        buf[pos].write(BYTE_ZERO + (mag as u8));
    }
    if negative {
        pos -= 1;
        buf[pos].write(BYTE_MINUS);
    }
    pos -= 1;
    buf[pos].write(BYTE_AT);
    // SAFETY: All bytes in `pos..DEP_DATE_STACK_CAP` were initialized with ASCII bytes above.
    unsafe {
        let slice: &[u8] =
            from_raw_parts(buf.as_ptr().add(pos).cast::<u8>(), DEP_DATE_STACK_CAP - pos);
        from_utf8_unchecked(slice)
    }
}

/// Formats an RFC 9110 / RFC 8594 IMF-fixdate HTTP-date (`Sun, 06 Nov 1994 08:49:37 GMT`) into a 29-byte stack buffer.
///
/// Uses Howard Hinnant's exact civil-from-days proleptic Gregorian calendar conversion with zero allocations.
///
/// # Arguments
///
/// - `i64` - Validated signed Unix timestamp in seconds (`MIN_UNIX_TIMESTAMP..=MAX_UNIX_TIMESTAMP`).
/// - `&'a mut [MaybeUninit<u8>; IMF_DATE_LEN]` - Uninitialized 29-byte stack destination.
///
/// # Returns
///
/// - `&'a str` - Borrowed 29-byte ASCII IMF-fixdate string slice backed by `buf`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn format_imf_fixdate_stack(ts: i64, buf: &mut [MaybeUninit<u8>; IMF_DATE_LEN]) -> &str {
    let days: i64 = ts.div_euclid(SECS_PER_DAY);
    let secs_of_day: usize = ts.rem_euclid(SECS_PER_DAY) as usize;
    let hour: usize = secs_of_day / 3600;
    let minute: usize = (secs_of_day % 3600) / 60;
    let second: usize = secs_of_day % 60;
    let dow: usize = (days + 4).rem_euclid(7) as usize;
    let z: i64 = days + 719_468;
    let era: i64 = z.div_euclid(146_097);
    let doe: u64 = (z - era * 146_097) as u64;
    let yoe: u64 = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y: i64 = (yoe as i64) + era * 400;
    let doy: u64 = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp: u64 = (5 * doy + 2) / 153;
    let day: usize = (doy - (153 * mp + 2) / 5 + 1) as usize;
    let month: usize = if mp < 10 {
        (mp + 3) as usize
    } else {
        (mp - 9) as usize
    };
    let year: usize = (y + i64::from(month <= 2)) as usize;
    let year_hi: usize = (year / 100) * 2;
    let year_lo: usize = (year % 100) * 2;
    let day_pair: usize = day * 2;
    let hour_pair: usize = hour * 2;
    let min_pair: usize = minute * 2;
    let sec_pair: usize = second * 2;
    let wday: &[u8; 3] = WEEKDAY_NAMES[dow];
    let mon: &[u8; 3] = MONTH_NAMES[month - 1];
    let dst: *mut u8 = buf.as_mut_ptr().cast::<u8>();
    // SAFETY: All 29 bytes of `buf` are written with valid ASCII bytes below.
    unsafe {
        copy_nonoverlapping(wday.as_ptr(), dst, 3);
        dst.add(3).write(BYTE_COMMA);
        dst.add(4).write(BYTE_SPACE);
        dst.add(5).write(DEC_PAIR_LUT[day_pair]);
        dst.add(6).write(DEC_PAIR_LUT[day_pair + 1]);
        dst.add(7).write(BYTE_SPACE);
        copy_nonoverlapping(mon.as_ptr(), dst.add(8), 3);
        dst.add(11).write(BYTE_SPACE);
        dst.add(12).write(DEC_PAIR_LUT[year_hi]);
        dst.add(13).write(DEC_PAIR_LUT[year_hi + 1]);
        dst.add(14).write(DEC_PAIR_LUT[year_lo]);
        dst.add(15).write(DEC_PAIR_LUT[year_lo + 1]);
        dst.add(16).write(BYTE_SPACE);
        dst.add(17).write(DEC_PAIR_LUT[hour_pair]);
        dst.add(18).write(DEC_PAIR_LUT[hour_pair + 1]);
        dst.add(19).write(BYTE_COLON);
        dst.add(20).write(DEC_PAIR_LUT[min_pair]);
        dst.add(21).write(DEC_PAIR_LUT[min_pair + 1]);
        dst.add(22).write(BYTE_COLON);
        dst.add(23).write(DEC_PAIR_LUT[sec_pair]);
        dst.add(24).write(DEC_PAIR_LUT[sec_pair + 1]);
        copy_nonoverlapping(IMF_GMT_SUFFIX.as_ptr(), dst.add(25), 4);
        from_utf8_unchecked(from_raw_parts(dst.cast_const(), IMF_DATE_LEN))
    }
}

/// Formats a decimal `usize` into an uninitialized 20-byte stack buffer.
///
/// # Arguments
///
/// - `usize` - Non-negative integer length.
/// - `&'a mut [MaybeUninit<u8>; USIZE_STACK_CAP]` - Uninitialized stack destination.
///
/// # Returns
///
/// - `&'a [u8]` - Borrowed ASCII decimal byte slice backed by `buf`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn format_usize_stack(
    mut value: usize,
    buf: &mut [MaybeUninit<u8>; USIZE_STACK_CAP],
) -> &[u8] {
    let mut pos: usize = USIZE_STACK_CAP;
    while value >= 100 {
        let pair: usize = (value % 100) * 2;
        value /= 100;
        pos -= 2;
        buf[pos].write(DEC_PAIR_LUT[pair]);
        buf[pos + 1].write(DEC_PAIR_LUT[pair + 1]);
    }
    if value >= 10 {
        let pair: usize = value * 2;
        pos -= 2;
        buf[pos].write(DEC_PAIR_LUT[pair]);
        buf[pos + 1].write(DEC_PAIR_LUT[pair + 1]);
    } else {
        pos -= 1;
        buf[pos].write(BYTE_ZERO + (value as u8));
    }
    // SAFETY: All bytes in `pos..USIZE_STACK_CAP` were initialized above.
    unsafe { from_raw_parts(buf.as_ptr().add(pos).cast::<u8>(), USIZE_STACK_CAP - pos) }
}

/// Appends one formatted RFC 8288 link member (`<uri>; rel="..."`) onto `out`.
///
/// # Arguments
///
/// - `&mut String` - Destination `Link` header value buffer.
/// - `&str` - Validated target URI.
/// - `&str` - Prebuilt relation suffix (for example `>; rel="deprecation"`).
pub(crate) fn append_link_member(out: &mut String, uri: &str, rel_suffix: &str) {
    if !out.is_empty() {
        out.push_str(LINK_SEPARATOR);
    }
    out.push('<');
    out.push_str(uri);
    out.push_str(rel_suffix);
}

/// Builds a frozen HTTP/1.1 `410 Gone` wire frame with lifecycle headers and optional body.
///
/// # Arguments
///
/// - `&str` - `Content-Type` header value.
/// - `&[u8]` - Response body bytes.
/// - `Option<&str>` - Pre-formatted `Deprecation` header value.
/// - `Option<&str>` - Pre-formatted `Sunset` header value.
/// - `Option<&str>` - Pre-formatted `Link` header value.
/// - `bool` - Whether to include the response body (`false` for `HEAD`).
///
/// # Returns
///
/// - `Arc<[u8]>` - Frozen HTTP/1.1 wire bytes ready for zero-copy `stream.try_send`.
pub(crate) fn build_410_wire(
    content_type: &str,
    body: &[u8],
    deprecation_header: Option<&str>,
    sunset_header: Option<&str>,
    link_header: Option<&str>,
    include_body: bool,
) -> Arc<[u8]> {
    let mut len_buf: [MaybeUninit<u8>; USIZE_STACK_CAP] =
        [const { MaybeUninit::uninit() }; USIZE_STACK_CAP];
    let cl_bytes: &[u8] = format_usize_stack(body.len(), &mut len_buf);
    let mut total: usize = WIRE_410_STATUS_LINE.len()
        + WIRE_HDR_CONTENT_TYPE.len()
        + content_type.len()
        + CRLF.len()
        + WIRE_HDR_CONTENT_LENGTH.len()
        + cl_bytes.len()
        + CRLF.len()
        + WIRE_HDR_KEEP_ALIVE.len()
        + CRLF.len();
    if let Some(dep) = deprecation_header {
        total += WIRE_HDR_DEPRECATION.len() + dep.len() + CRLF.len();
    }
    if let Some(sun) = sunset_header {
        total += WIRE_HDR_SUNSET.len() + sun.len() + CRLF.len();
    }
    if let Some(link) = link_header {
        total += WIRE_HDR_LINK.len() + link.len() + CRLF.len();
    }
    if include_body {
        total += body.len();
    }
    let mut wire: Vec<u8> = Vec::with_capacity(total);
    wire.extend_from_slice(WIRE_410_STATUS_LINE.as_bytes());
    wire.extend_from_slice(WIRE_HDR_CONTENT_TYPE.as_bytes());
    wire.extend_from_slice(content_type.as_bytes());
    wire.extend_from_slice(CRLF.as_bytes());
    wire.extend_from_slice(WIRE_HDR_CONTENT_LENGTH.as_bytes());
    wire.extend_from_slice(cl_bytes);
    wire.extend_from_slice(CRLF.as_bytes());
    wire.extend_from_slice(WIRE_HDR_KEEP_ALIVE.as_bytes());
    if let Some(dep) = deprecation_header {
        wire.extend_from_slice(WIRE_HDR_DEPRECATION.as_bytes());
        wire.extend_from_slice(dep.as_bytes());
        wire.extend_from_slice(CRLF.as_bytes());
    }
    if let Some(sun) = sunset_header {
        wire.extend_from_slice(WIRE_HDR_SUNSET.as_bytes());
        wire.extend_from_slice(sun.as_bytes());
        wire.extend_from_slice(CRLF.as_bytes());
    }
    if let Some(link) = link_header {
        wire.extend_from_slice(WIRE_HDR_LINK.as_bytes());
        wire.extend_from_slice(link.as_bytes());
        wire.extend_from_slice(CRLF.as_bytes());
    }
    wire.extend_from_slice(CRLF.as_bytes());
    if include_body {
        wire.extend_from_slice(body);
    }
    Arc::from(wire)
}

/// Computes a 256-bit mixed prefilter bit index for a non-root `/`-anchored path (`len >= min_len`).
///
/// # Arguments
///
/// - `&[u8]` - Normalized path bytes.
/// - `usize` - Minimum normalized byte length across guarded non-root entries.
///
/// # Returns
///
/// - `usize` - Bit index in `0..256`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn path_mix_bit(bytes: &[u8], min_len: usize) -> usize {
    if min_len >= 3 {
        (usize::from(bytes[1])
            .wrapping_mul(31)
            .wrapping_add(usize::from(bytes[min_len - 1])))
            & 0xFF
    } else {
        usize::from(bytes[1])
    }
}

/// Inserts or updates a [`Context`] attribute slot from an [`ArcAnySendSync`] reference,
/// skipping atomic refcount churn when `Arc::ptr_eq` matches on keep-alive connections.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `&str` - Preformatted `Context` attributes map key (`External("...")`).
/// - `&ArcAnySendSync` - Shared attribute payload reference.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_context_attr_reusing_slot_ref(
    ctx: &mut Context,
    map_key: &str,
    value: &ArcAnySendSync,
) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let existing: Option<&mut ArcAnySendSync> = if attrs.is_empty() {
        None
    } else if attrs.capacity() <= SMALL_MAP_SCAN_LIMIT {
        let key_len: usize = map_key.len();
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| {
                k.len() == key_len && k.as_str() == map_key
            })
            .map(|(_, v): (&String, &mut ArcAnySendSync)| v)
    } else {
        attrs.get_mut(map_key)
    };
    if let Some(slot) = existing {
        if !Arc::ptr_eq(slot, value) {
            *slot = Arc::clone(value);
        }
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(map_key.to_owned(), Arc::clone(value));
}

/// Removes `map_key` from `ctx` attributes only if present, avoiding SipHash on compact maps when absent.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `&str` - Preformatted attribute map key.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn remove_context_attr_if_present(ctx: &mut Context, map_key: &str) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if attrs.is_empty() {
        return;
    }
    if attrs.capacity() <= SMALL_MAP_SCAN_LIMIT {
        let key_len: usize = map_key.len();
        let present: bool = attrs
            .keys()
            .any(|k: &String| k.len() == key_len && k.as_str() == map_key);
        if !present {
            return;
        }
    }
    let _: Option<ArcAnySendSync> = attrs.remove(map_key);
}

/// Inserts or updates a [`Context`] attribute slot while reusing the existing key on keep-alive connections without SipHash on compact maps.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `&str` - Preformatted `Context` attributes map key (`External("...")`).
/// - `ArcAnySendSync` - Shared attribute payload.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_context_attr_reusing_slot(
    ctx: &mut Context,
    map_key: &str,
    value: ArcAnySendSync,
) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let existing: Option<&mut ArcAnySendSync> = if attrs.is_empty() {
        None
    } else if attrs.capacity() <= SMALL_MAP_SCAN_LIMIT {
        let key_len: usize = map_key.len();
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| {
                k.len() == key_len && k.as_str() == map_key
            })
            .map(|(_, v): (&String, &mut ArcAnySendSync)| v)
    } else {
        attrs.get_mut(map_key)
    };
    if let Some(slot) = existing {
        *slot = value;
    } else {
        let _: Option<ArcAnySendSync> = attrs.insert(map_key.to_owned(), value);
    }
}

/// Extracts both `ATTR_MAP_KEY_MATCH` and `ATTR_MAP_KEY_DYNAMIC` from `attrs` in a single pass on compact maps.
///
/// # Arguments
///
/// - `&HashMap<String, ArcAnySendSync>` - Context attribute map.
///
/// # Returns
///
/// - `DeprecationAttrPair` - `(matched_slot, dynamic_arc)`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_deprecation_attrs_pair(
    attrs: &HashMap<String, ArcAnySendSync>,
) -> DeprecationAttrPair {
    if attrs.capacity() <= SMALL_MAP_SCAN_LIMIT {
        let mut matched: Option<MatchedRuleSlot> = None;
        let mut dynamic: Option<ArcAnySendSync> = None;
        for (k, v) in attrs.iter() {
            if k.as_str() == ATTR_MAP_KEY_MATCH {
                matched = v.downcast_ref::<MatchedRuleSlot>().copied();
            } else if k.as_str() == ATTR_MAP_KEY_DYNAMIC {
                dynamic = Some(Arc::clone(v));
            }
        }
        return (matched, dynamic);
    }
    let matched: Option<MatchedRuleSlot> = attrs
        .get(ATTR_MAP_KEY_MATCH)
        .and_then(|any: &ArcAnySendSync| any.downcast_ref::<MatchedRuleSlot>())
        .copied();
    let dynamic: Option<ArcAnySendSync> = attrs.get(ATTR_MAP_KEY_DYNAMIC).cloned();
    (matched, dynamic)
}

/// Sets a lowercase lifecycle response header in place, optionally skipping if a case-insensitive match already exists.
///
/// # Arguments
///
/// - `&mut Response` - Outgoing HTTP response.
/// - `&str` - Lowercase header name to set.
/// - `&str` - Header value to write.
/// - `bool` - When `true`, skips overwriting any existing matching header.
///
/// # Returns
///
/// - `bool` - `true` when the header was inserted or updated, `false` when skipped due to `skip_if_present`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_lifecycle_header_in_place(
    response: &mut Response,
    lower_name: &str,
    value: &str,
    skip_if_present: bool,
) -> bool {
    let headers: &mut HashMapXxHash3_64<String, VecDeque<String>> = response.get_mut_headers();
    if headers.is_empty() {
        let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
        deque.push_back(value.to_owned());
        let _: Option<VecDeque<String>> = headers.insert(lower_name.to_owned(), deque);
        return true;
    }
    let target_len: usize = lower_name.len();
    if headers.capacity() <= SMALL_MAP_SCAN_LIMIT {
        let mut exact_slot: Option<&mut VecDeque<String>> = None;
        let mut has_ci: bool = false;
        for (k, v) in headers.iter_mut() {
            if k.len() != target_len {
                continue;
            }
            if k.as_str() == lower_name {
                exact_slot = Some(v);
                break;
            }
            if k.eq_ignore_ascii_case(lower_name) {
                has_ci = true;
            }
        }
        if skip_if_present && (exact_slot.is_some() || has_ci) {
            return false;
        }
        if let Some(vals) = exact_slot {
            if let Some(first) = vals.front_mut() {
                if first.as_str() != value {
                    first.clear();
                    first.push_str(value);
                }
                vals.truncate(1);
                return true;
            }
            vals.push_back(value.to_owned());
            return true;
        }
        let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
        deque.push_back(value.to_owned());
        let _: Option<VecDeque<String>> = headers.insert(lower_name.to_owned(), deque);
        return true;
    }
    if skip_if_present
        && (headers.contains_key(lower_name)
            || headers
                .keys()
                .any(|k: &String| k.len() == target_len && k.eq_ignore_ascii_case(lower_name)))
    {
        return false;
    }
    if let Some(vals) = headers.get_mut(lower_name)
        && let Some(first) = vals.front_mut()
    {
        if first.as_str() != value {
            first.clear();
            first.push_str(value);
        }
        vals.truncate(1);
        return true;
    }
    response.set_header(lower_name, value);
    true
}

/// Injects or appends an RFC 8288 `Link` header onto `response` in place without redundant hashing or stack copying.
///
/// # Arguments
///
/// - `&mut Response` - Outgoing HTTP response.
/// - `&str` - Pre-formatted lifecycle `Link` header value.
/// - `bool` - Whether to preserve and append onto an existing `Link` header.
///
/// # Returns
///
/// - `bool` - `true` when the `Link` header was inserted or updated.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn inject_or_merge_link(
    response: &mut Response,
    new_link: &str,
    preserve_existing: bool,
) -> bool {
    if !preserve_existing {
        return set_lifecycle_header_in_place(response, HEADER_LINK, new_link, false);
    }
    let headers: &mut HashMapXxHash3_64<String, VecDeque<String>> = response.get_mut_headers();
    let existing_vals: Option<&mut VecDeque<String>> = if headers.is_empty() {
        None
    } else if headers.capacity() <= SMALL_MAP_SCAN_LIMIT {
        headers
            .iter_mut()
            .find(|(k, _): &(&String, &mut VecDeque<String>)| k.as_str() == HEADER_LINK)
            .map(|(_, v): (&String, &mut VecDeque<String>)| v)
    } else {
        headers.get_mut(HEADER_LINK)
    };
    if let Some(vals) = existing_vals
        && let Some(existing) = vals.back_mut()
    {
        let trimmed_len: usize = existing.trim().len();
        if trimmed_len == 0 {
            existing.clear();
            existing.push_str(new_link);
            vals.truncate(1);
            return true;
        }
        if existing.contains(new_link) {
            return false;
        }
        if trimmed_len == existing.len() {
            existing.push_str(LINK_SEPARATOR);
            existing.push_str(new_link);
        } else {
            let mut merged: String =
                String::with_capacity(trimmed_len + LINK_SEPARATOR.len() + new_link.len());
            merged.push_str(existing.trim());
            merged.push_str(LINK_SEPARATOR);
            merged.push_str(new_link);
            *existing = merged;
        }
        vals.truncate(1);
        return true;
    }
    let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
    deque.push_back(new_link.to_owned());
    let _: Option<VecDeque<String>> = headers.insert(HEADER_LINK.to_owned(), deque);
    true
}

/// Merges `new_link` into an existing `Link` header value queue in place.
///
/// # Arguments
///
/// - `&mut VecDeque<String>` - Existing `Link` header values queue.
/// - `&str` - Pre-formatted lifecycle `Link` header value.
/// - `bool` - Whether to preserve and append onto existing values.
///
/// # Returns
///
/// - `bool` - `true` when the `Link` header was updated.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn merge_link_deque(
    vals: &mut VecDeque<String>,
    new_link: &str,
    preserve_existing: bool,
) -> bool {
    if !preserve_existing {
        if let Some(first) = vals.front_mut() {
            if first.as_str() != new_link {
                first.clear();
                first.push_str(new_link);
            }
            vals.truncate(1);
            return true;
        }
        vals.push_back(new_link.to_owned());
        return true;
    }
    if let Some(existing) = vals.back_mut() {
        let eb: &[u8] = existing.as_bytes();
        let has_edge_ws: bool =
            !eb.is_empty() && (eb[0] <= BYTE_SPACE || eb[eb.len() - 1] <= BYTE_SPACE);
        if !has_edge_ws && !eb.is_empty() {
            if eb.len() >= new_link.len() && existing.contains(new_link) {
                return false;
            }
            existing.push_str(LINK_SEPARATOR);
            existing.push_str(new_link);
            vals.truncate(1);
            return true;
        }
        let trimmed_len: usize = existing.trim().len();
        if trimmed_len == 0 {
            existing.clear();
            existing.push_str(new_link);
            vals.truncate(1);
            return true;
        }
        if existing.contains(new_link) {
            return false;
        }
        let mut merged: String =
            String::with_capacity(trimmed_len + LINK_SEPARATOR.len() + new_link.len());
        merged.push_str(existing.trim());
        merged.push_str(LINK_SEPARATOR);
        merged.push_str(new_link);
        *existing = merged;
        vals.truncate(1);
        return true;
    }
    vals.push_back(new_link.to_owned());
    true
}

/// Applies `Deprecation`, `Sunset`, and `Link` headers onto `response`, returning `(dep_set, sun_set, link_set, skipped)`.
///
/// # Arguments
///
/// - `&mut Response` - Outgoing HTTP response.
/// - `Option<&str>` - Optional `Deprecation` header value.
/// - `Option<&str>` - Optional `Sunset` header value.
/// - `Option<&str>` - Optional `Link` header value.
/// - `bool` - Whether to preserve existing `Link` header values.
/// - `bool` - Whether to skip overwriting existing `Deprecation` / `Sunset` headers.
///
/// # Returns
///
/// - `LifecycleApplyResult` - `(deprecation_injected, sunset_injected, link_injected, skipped_count)`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn apply_lifecycle_headers(
    response: &mut Response,
    deprecation_header: Option<&str>,
    sunset_header: Option<&str>,
    link_header: Option<&str>,
    preserve_existing_link: bool,
    skip_if_present: bool,
) -> LifecycleApplyResult {
    let mut dep_set: bool = false;
    let mut sun_set: bool = false;
    let mut link_set: bool = false;
    let mut skipped: u64 = 0;
    let headers: &mut HashMapXxHash3_64<String, VecDeque<String>> = response.get_mut_headers();
    if headers.is_empty() {
        if let Some(dep) = deprecation_header {
            let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
            dq.push_back(dep.to_owned());
            let _: Option<VecDeque<String>> = headers.insert(HEADER_DEPRECATION.to_owned(), dq);
            dep_set = true;
        }
        if let Some(sun) = sunset_header {
            let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
            dq.push_back(sun.to_owned());
            let _: Option<VecDeque<String>> = headers.insert(HEADER_SUNSET.to_owned(), dq);
            sun_set = true;
        }
        if let Some(link) = link_header {
            let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
            dq.push_back(link.to_owned());
            let _: Option<VecDeque<String>> = headers.insert(HEADER_LINK.to_owned(), dq);
            link_set = true;
        }
        return (dep_set, sun_set, link_set, skipped);
    }
    if headers.capacity() <= SMALL_MAP_SCAN_LIMIT {
        let mut found_mask: u8 = 0;
        let mut dep_has_ci: bool = false;
        let mut sun_has_ci: bool = false;
        for (k, vals) in headers.iter_mut() {
            let klen: usize = k.len();
            let ks: &str = k.as_str();
            match klen {
                4 if ks == HEADER_LINK => {
                    found_mask |= 1 << 2;
                    if let Some(link) = link_header {
                        link_set = merge_link_deque(vals, link, preserve_existing_link);
                    }
                }
                6 => {
                    if ks == HEADER_SUNSET {
                        found_mask |= 1 << 1;
                        if let Some(sun) = sunset_header {
                            if skip_if_present {
                                skipped += 1;
                            } else {
                                if let Some(first) = vals.front_mut() {
                                    if first.as_str() != sun {
                                        first.clear();
                                        first.push_str(sun);
                                    }
                                    vals.truncate(1);
                                } else {
                                    vals.push_back(sun.to_owned());
                                }
                                sun_set = true;
                            }
                        }
                    } else if ks.eq_ignore_ascii_case(HEADER_SUNSET) {
                        sun_has_ci = true;
                    }
                }
                11 => {
                    if ks == HEADER_DEPRECATION {
                        found_mask |= 1 << 0;
                        if let Some(dep) = deprecation_header {
                            if skip_if_present {
                                skipped += 1;
                            } else {
                                if let Some(first) = vals.front_mut() {
                                    if first.as_str() != dep {
                                        first.clear();
                                        first.push_str(dep);
                                    }
                                    vals.truncate(1);
                                } else {
                                    vals.push_back(dep.to_owned());
                                }
                                dep_set = true;
                            }
                        }
                    } else if ks.eq_ignore_ascii_case(HEADER_DEPRECATION) {
                        dep_has_ci = true;
                    }
                }
                _ => {}
            }
        }
        if (found_mask & (1 << 0)) == 0
            && let Some(dep) = deprecation_header
        {
            if skip_if_present && dep_has_ci {
                skipped += 1;
            } else {
                let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
                dq.push_back(dep.to_owned());
                let _: Option<VecDeque<String>> = headers.insert(HEADER_DEPRECATION.to_owned(), dq);
                dep_set = true;
            }
        }
        if (found_mask & (1 << 1)) == 0
            && let Some(sun) = sunset_header
        {
            if skip_if_present && sun_has_ci {
                skipped += 1;
            } else {
                let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
                dq.push_back(sun.to_owned());
                let _: Option<VecDeque<String>> = headers.insert(HEADER_SUNSET.to_owned(), dq);
                sun_set = true;
            }
        }
        if (found_mask & (1 << 2)) == 0
            && let Some(link) = link_header
        {
            let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
            dq.push_back(link.to_owned());
            let _: Option<VecDeque<String>> = headers.insert(HEADER_LINK.to_owned(), dq);
            link_set = true;
        }
        return (dep_set, sun_set, link_set, skipped);
    }
    if let Some(dep) = deprecation_header {
        if set_lifecycle_header_in_place(response, HEADER_DEPRECATION, dep, skip_if_present) {
            dep_set = true;
        } else {
            skipped += 1;
        }
    }
    if let Some(sun) = sunset_header {
        if set_lifecycle_header_in_place(response, HEADER_SUNSET, sun, skip_if_present) {
            sun_set = true;
        } else {
            skipped += 1;
        }
    }
    if let Some(link) = link_header {
        link_set = inject_or_merge_link(response, link, preserve_existing_link);
    }
    (dep_set, sun_set, link_set, skipped)
}
