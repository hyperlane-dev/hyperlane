use super::*;

/// Returns the current UNIX epoch timestamp in whole seconds.
///
/// # Returns
///
/// - `u64` - Whole seconds elapsed since `1970-01-01T00:00:00Z`.
#[inline(always)]
pub(crate) fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |dur: Duration| dur.as_secs())
}

/// Returns the worker-local stripe index into [`TusEngineInner::telemetry`].
///
/// # Returns
///
/// - `usize` - Stripe index in `0..TELEMETRY_STRIPE_COUNT`.
#[inline(always)]
pub(crate) fn current_telemetry_stripe() -> usize {
    TELEMETRY_STRIPE_IDX
        .try_with(|idx: &usize| *idx)
        .unwrap_or(0)
}

/// Computes the 32-way shard index for an upload session identifier using `XxHash64`.
///
/// # Arguments
///
/// - `&str` - Upload session identifier.
///
/// # Returns
///
/// - `usize` - Shard index in `0..SESSION_SHARD_COUNT`.
#[inline(always)]
pub(crate) fn upload_shard_index(upload_id: &str) -> usize {
    let mut hasher: XxHash64 = XxHash64::with_seed(0);
    hasher.write(upload_id.as_bytes());
    (hasher.finish() as usize) & (SESSION_SHARD_COUNT - 1)
}

/// Generates a compact 24-character lowercase hex upload identifier from timestamp and atomic sequence.
///
/// # Arguments
///
/// - `u64` - Monotonic upload sequence number.
/// - `u64` - Creation UNIX timestamp in seconds.
///
/// # Returns
///
/// - `String` - Unique 24-character ASCII hex upload identifier.
#[inline]
pub(crate) fn generate_upload_id(seq: u64, now_secs: u64) -> String {
    let mut hasher: XxHash64 = XxHash64::with_seed(now_secs);
    hasher.write(&seq.to_le_bytes());
    let mix: u64 = hasher.finish();
    let raw: [u8; 12] = [
        (now_secs >> 24) as u8,
        (now_secs >> 16) as u8,
        (now_secs >> 8) as u8,
        now_secs as u8,
        (seq >> 24) as u8,
        (seq >> 16) as u8,
        (seq >> 8) as u8,
        seq as u8,
        (mix >> 24) as u8,
        (mix >> 16) as u8,
        (mix >> 8) as u8,
        mix as u8,
    ];
    let mut stack: [MaybeUninit<u8>; 24] = [MaybeUninit::uninit(); 24];
    let dst: *mut u8 = stack.as_mut_ptr().cast::<u8>();
    let lut: *const u8 = HEX_PAIR_LUT.as_ptr();
    unsafe {
        let mut idx: usize = 0;
        while idx < 12 {
            let pair_off: usize = usize::from(raw[idx]) * 2;
            copy_nonoverlapping(lut.add(pair_off), dst.add(idx * 2), 2);
            idx += 1;
        }
        from_utf8_unchecked(from_raw_parts(dst.cast_const(), 24)).to_owned()
    }
}

/// Validates that an HTTP header value contains no forbidden ASCII control bytes (except HTAB).
///
/// Uses 16-byte NEON on `aarch64`, 16-byte SSE2 on `x86_64`, and 8-byte SWAR fallback elsewhere.
///
/// # Arguments
///
/// - `&[u8]` - Candidate header value bytes.
///
/// # Returns
///
/// - `bool` - `true` when all bytes are valid HTTP field-value octets.
#[inline]
pub(crate) fn is_valid_header_value(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    let mut idx: usize = 0;
    #[cfg(target_arch = "aarch64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let vspace: uint8x16_t = vdupq_n_u8(0x20);
            let vtab: uint8x16_t = vdupq_n_u8(b'\t');
            let vdel: uint8x16_t = vdupq_n_u8(0x7F);
            while idx + 16 <= len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let lt_space: uint8x16_t = vcltq_u8(chunk, vspace);
                let is_tab: uint8x16_t = vceqq_u8(chunk, vtab);
                let non_tab_ctl: uint8x16_t = vbicq_u8(lt_space, is_tab);
                let is_del: uint8x16_t = vceqq_u8(chunk, vdel);
                let bad: uint8x16_t = vorrq_u8(non_tab_ctl, is_del);
                if vmaxvq_u8(bad) != 0 {
                    return false;
                }
                idx += 16;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let vspace: __m128i = _mm_set1_epi8(0x20);
            let vneg1: __m128i = _mm_set1_epi8(-1);
            let vtab: __m128i = _mm_set1_epi8(b'\t' as i8);
            let vdel: __m128i = _mm_set1_epi8(0x7F);
            while idx + 16 <= len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let lt_space: __m128i = _mm_cmplt_epi8(chunk, vspace);
                let ge_zero: __m128i = _mm_cmpgt_epi8(chunk, vneg1);
                let ctl: __m128i = _mm_and_si128(lt_space, ge_zero);
                let is_tab: __m128i = _mm_cmpeq_epi8(chunk, vtab);
                let non_tab_ctl: __m128i = _mm_andnot_si128(is_tab, ctl);
                let is_del: __m128i = _mm_cmpeq_epi8(chunk, vdel);
                let bad: __m128i = _mm_or_si128(non_tab_ctl, is_del);
                if _mm_movemask_epi8(bad) != 0 {
                    return false;
                }
                idx += 16;
            }
        }
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        while idx + 8 <= len {
            let word: u64 = u64::from_ne_bytes([
                bytes[idx],
                bytes[idx + 1],
                bytes[idx + 2],
                bytes[idx + 3],
                bytes[idx + 4],
                bytes[idx + 5],
                bytes[idx + 6],
                bytes[idx + 7],
            ]);
            let mut bad: u64 = word & SWAR_HIGH_BITS;
            bad |= word.wrapping_sub(SWAR_SPACES) & !word & SWAR_HIGH_BITS;
            let del_xor: u64 = word ^ SWAR_DEL;
            bad |= del_xor.wrapping_sub(SWAR_LO_ONES) & !del_xor & SWAR_HIGH_BITS;
            if bad != 0 {
                break;
            }
            idx += 8;
        }
    }
    while idx < len {
        let byte: u8 = bytes[idx];
        if (byte < 0x20 && byte != b'\t') || byte == 0x7F {
            return false;
        }
        idx += 1;
    }
    true
}

/// Normalizes and validates a TUS endpoint prefix, stripping any trailing slash (except `"/"`).
///
/// # Arguments
///
/// - `&str` - Raw configured endpoint prefix.
///
/// # Returns
///
/// - `Result<String, TusError>` - Normalized prefix or [`TusError::InvalidPrefix`].
pub(crate) fn normalize_endpoint_prefix(raw: &str) -> Result<String, TusError> {
    let has_forbidden: bool = raw
        .bytes()
        .any(|b: u8| b <= 0x20 || b == 0x7F || b == b'?' || b == b'#');
    if !raw.starts_with('/') || raw.len() < 2 || has_forbidden {
        return Err(TusError::InvalidPrefix(raw.to_owned()));
    }
    let trimmed: &str = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(TusError::InvalidPrefix(raw.to_owned()));
    }
    Ok(trimmed.to_owned())
}

/// Constructs an empty stack-allocated header array for [`TusPendingResponse`].
///
/// # Returns
///
/// - `[(&'static str, Cow<'static, str>); TUS_PENDING_MAX_HEADERS]` - Zeroed static header slots.
#[inline(always)]
pub(crate) fn empty_pending_headers() -> [(&'static str, Cow<'static, str>); TUS_PENDING_MAX_HEADERS]
{
    [
        ("", Cow::Borrowed("")),
        ("", Cow::Borrowed("")),
        ("", Cow::Borrowed("")),
        ("", Cow::Borrowed("")),
        ("", Cow::Borrowed("")),
        ("", Cow::Borrowed("")),
    ]
}

/// Borrows a mutable attribute entry from `attrs`, bypassing SipHash on compact maps.
///
/// # Arguments
///
/// - `&'a mut HashMap<String, ArcAnySendSync>` - Context attributes map.
/// - `&str` - Preformatted attribute map key.
///
/// # Returns
///
/// - `Option<&'a mut ArcAnySendSync>` - Mutable attribute slot, if present.
#[inline(always)]
pub(crate) fn find_attr_mut<'a>(
    attrs: &'a mut HashMap<String, ArcAnySendSync>,
    map_key: &str,
) -> Option<&'a mut ArcAnySendSync> {
    if attrs.is_empty() {
        return None;
    }
    if attrs.capacity() <= SMALL_ATTR_MAP_CAP {
        let kb: &[u8] = map_key.as_bytes();
        let klen: usize = kb.len();
        for (k, v) in attrs.iter_mut() {
            if k.len() == klen && k.as_bytes() == kb {
                return Some(v);
            }
        }
        return None;
    }
    attrs.get_mut(map_key)
}

/// Checks whether `path` targets the configured TUS endpoint (`endpoint_prefix` or `endpoint_prefix/<id>`).
///
/// Performs a zero-allocation `O(1)` segment-bounded prefix check.
///
/// # Arguments
///
/// - `&'a str` - Incoming request path.
/// - `&str` - Normalized endpoint prefix without trailing slash.
///
/// # Returns
///
/// - `Option<Option<&'a str>>` - `None` if non-TUS route; `Some(None)` for collection endpoint; `Some(Some(id))` for single-segment item URL.
#[inline(always)]
pub(crate) fn match_tus_route<'a>(path: &'a str, prefix: &str) -> Option<Option<&'a str>> {
    let pb: &[u8] = path.as_bytes();
    let pre: &[u8] = prefix.as_bytes();
    if pb.len() < pre.len() || (pre.len() >= 2 && pb[1] != pre[1]) {
        return None;
    }
    let rest: &'a str = path.strip_prefix(prefix)?;
    if rest.is_empty() || rest == "/" {
        return Some(None);
    }
    let item: &'a str = rest.strip_prefix('/')?;
    if item.contains('/') {
        return None;
    }
    Some(Some(item))
}

/// Looks up the first value of an ASCII case-insensitive HTTP request header.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Request header map.
/// - `&str` - Lowercase header name to search for.
///
/// # Returns
///
/// - `Option<&'a str>` - Trimmed header value if present and non-empty.
#[inline(always)]
pub(crate) fn get_request_header<'a>(headers: &'a RequestHeaders, target: &str) -> Option<&'a str> {
    if headers.is_empty() {
        return None;
    }
    if headers.capacity() <= SMALL_HEADER_MAP_CAP {
        let tlen: usize = target.len();
        for (name, vals) in headers {
            if name.len() == tlen && name.eq_ignore_ascii_case(target) {
                return vals.front().map(|s: &String| s.trim());
            }
        }
        return None;
    }
    if let Some(vals) = headers.get(target) {
        return vals.front().map(|s: &String| s.trim());
    }
    let tlen: usize = target.len();
    for (name, vals) in headers {
        if name.len() == tlen && name.eq_ignore_ascii_case(target) {
            return vals.front().map(|s: &String| s.trim());
        }
    }
    None
}

/// Extracts all TUS `POST` creation headers in a single length-dispatched pass over `headers`.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Incoming request header map.
///
/// # Returns
///
/// - `TusPostHeaders<'a>` - Borrowed trimmed TUS `POST` header values.
#[inline]
pub(crate) fn extract_post_headers<'a>(headers: &'a RequestHeaders) -> TusPostHeaders<'a> {
    let mut out: TusPostHeaders<'a> = TusPostHeaders::default();
    if headers.is_empty() {
        return out;
    }
    for (name, vals) in headers {
        let Some(val) = vals.front().map(|s: &String| s.trim()) else {
            continue;
        };
        match name.len() {
            12 if name.eq_ignore_ascii_case(CONTENT_TYPE) => out.content_type = Some(val),
            13 if name.eq_ignore_ascii_case(HEADER_TUS_RESUMABLE) => out.tus_resumable = Some(val),
            13 if name.eq_ignore_ascii_case(HEADER_UPLOAD_LENGTH) => out.upload_length = Some(val),
            15 if name.eq_ignore_ascii_case(HEADER_UPLOAD_METADATA) => {
                out.upload_metadata = Some(val);
            }
            15 if name.eq_ignore_ascii_case(HEADER_UPLOAD_CHECKSUM) => {
                out.upload_checksum = Some(val);
            }
            19 if name.eq_ignore_ascii_case(HEADER_UPLOAD_DEFER_LENGTH) => {
                out.upload_defer_length = Some(val);
            }
            _ => {}
        }
    }
    out
}

/// Extracts all TUS `PATCH` chunk headers in a single length-dispatched pass over `headers`.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Incoming request header map.
///
/// # Returns
///
/// - `TusPatchHeaders<'a>` - Borrowed trimmed TUS `PATCH` header values.
#[inline]
pub(crate) fn extract_patch_headers<'a>(headers: &'a RequestHeaders) -> TusPatchHeaders<'a> {
    let mut out: TusPatchHeaders<'a> = TusPatchHeaders::default();
    if headers.is_empty() {
        return out;
    }
    for (name, vals) in headers {
        let Some(val) = vals.front().map(|s: &String| s.trim()) else {
            continue;
        };
        match name.len() {
            12 if name.eq_ignore_ascii_case(CONTENT_TYPE) => out.content_type = Some(val),
            13 if name.eq_ignore_ascii_case(HEADER_TUS_RESUMABLE) => out.tus_resumable = Some(val),
            13 if name.eq_ignore_ascii_case(HEADER_UPLOAD_OFFSET) => out.upload_offset = Some(val),
            13 if name.eq_ignore_ascii_case(HEADER_UPLOAD_LENGTH) => out.upload_length = Some(val),
            15 if name.eq_ignore_ascii_case(HEADER_UPLOAD_CHECKSUM) => {
                out.upload_checksum = Some(val);
            }
            _ => {}
        }
    }
    out
}

/// Parses a strictly non-negative ASCII decimal `usize` header value (no sign or whitespace).
///
/// # Arguments
///
/// - `&str` - Trimmed ASCII decimal string.
///
/// # Returns
///
/// - `Option<usize>` - Parsed integer, or `None` on empty, non-digit, or overflow.
#[inline(always)]
pub(crate) fn parse_ascii_usize(raw: &str) -> Option<usize> {
    let bytes: &[u8] = raw.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    let mut acc: usize = 0;
    for &byte in bytes {
        if !byte.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add((byte - b'0') as usize)?;
    }
    Some(acc)
}

/// Decodes a standard RFC 4648 base64 string (with `=` padding) into raw bytes.
///
/// # Arguments
///
/// - `&str` - Base64-encoded ASCII string.
///
/// # Returns
///
/// - `Option<Vec<u8>>` - Decoded bytes, or `None` on malformed length, alphabet, or padding.
pub(crate) fn decode_base64(input: &str) -> Option<Vec<u8>> {
    let bytes: &[u8] = input.as_bytes();
    let len: usize = bytes.len();
    if len == 0 {
        return Some(Vec::new());
    }
    if !len.is_multiple_of(4) {
        return None;
    }
    let pad: usize = if bytes[len - 1] == b'=' {
        if bytes[len - 2] == b'=' { 2 } else { 1 }
    } else {
        0
    };
    let out_len: usize = (len / 4) * 3 - pad;
    let mut out: Vec<u8> = Vec::with_capacity(out_len);
    let full_end: usize = if pad == 0 { len } else { len - 4 };
    let dst: *mut u8 = out.as_mut_ptr();
    let mut out_off: usize = 0;
    let mut idx: usize = 0;
    while idx < full_end {
        let a: u8 = BASE64_DECODE_TABLE[usize::from(bytes[idx])];
        let b: u8 = BASE64_DECODE_TABLE[usize::from(bytes[idx + 1])];
        let c: u8 = BASE64_DECODE_TABLE[usize::from(bytes[idx + 2])];
        let d: u8 = BASE64_DECODE_TABLE[usize::from(bytes[idx + 3])];
        if ((a | b) | (c | d)) & 0x80 != 0 {
            return None;
        }
        unsafe {
            dst.add(out_off).write((a << 2) | (b >> 4));
            dst.add(out_off + 1).write((b << 4) | (c >> 2));
            dst.add(out_off + 2).write((c << 6) | d);
        }
        out_off += 3;
        idx += 4;
    }
    if pad > 0 {
        let a: u8 = BASE64_DECODE_TABLE[usize::from(bytes[idx])];
        let b: u8 = BASE64_DECODE_TABLE[usize::from(bytes[idx + 1])];
        if (a | b) & 0x80 != 0 {
            return None;
        }
        if pad == 2 {
            if (b & 0x0F) != 0 {
                return None;
            }
            unsafe {
                dst.add(out_off).write((a << 2) | (b >> 4));
            }
            out_off += 1;
        } else {
            let c: u8 = BASE64_DECODE_TABLE[usize::from(bytes[idx + 2])];
            if c == 0xFF || (c & 0x03) != 0 {
                return None;
            }
            unsafe {
                dst.add(out_off).write((a << 2) | (b >> 4));
                dst.add(out_off + 1).write((b << 4) | (c >> 2));
            }
            out_off += 2;
        }
    }
    unsafe {
        out.set_len(out_off);
    }
    Some(out)
}

/// Validates and parses a TUS 1.0.0 `Upload-Metadata` header (`key [base64-val], ...`).
///
/// # Arguments
///
/// - `&str` - Raw `Upload-Metadata` header value.
/// - `usize` - Maximum allowed header byte length.
///
/// # Returns
///
/// - `Option<MetadataPairs>` - Decoded `(key, raw_value)` list, or `None` if malformed or oversized.
pub(crate) fn parse_upload_metadata(raw: &str, max_bytes: usize) -> Option<MetadataPairs> {
    if raw.len() > max_bytes || !is_valid_header_value(raw.as_bytes()) {
        return None;
    }
    let mut pairs: MetadataPairs = Vec::new();
    for entry in raw.split(',') {
        let trimmed: &str = entry.trim_start_matches(' ');
        if trimmed.is_empty() {
            return None;
        }
        let (key, val_opt): (&str, Option<&str>) = match trimmed.split_once(' ') {
            Some((k, v)) => (k, Some(v)),
            None => (trimmed, None),
        };
        if key.bytes().any(|b: u8| b <= 0x20 || b >= 0x7F) {
            return None;
        }
        let decoded: Vec<u8> = match val_opt {
            Some(b64) if !b64.is_empty() => decode_base64(b64)?,
            Some(_) => return None,
            None => Vec::new(),
        };
        pairs.push((key.to_owned(), decoded));
    }
    Some(pairs)
}

/// Parses a TUS `Upload-Checksum` header (`"<algorithm> <base64-digest>"`).
///
/// # Arguments
///
/// - `&str` - Raw `Upload-Checksum` header value.
///
/// # Returns
///
/// - `Option<ParsedChecksum>` - `(algorithm, expected_digest_bytes)` or `None` if unsupported/malformed.
pub(crate) fn parse_upload_checksum(raw: &str) -> Option<ParsedChecksum> {
    let (algo_str, b64_str): (&str, &str) = raw.trim().split_once(' ')?;
    let algo: TusChecksumAlgorithm = match algo_str {
        ALGO_SHA256 => TusChecksumAlgorithm::Sha256,
        ALGO_CRC32 => TusChecksumAlgorithm::Crc32,
        _ => return None,
    };
    let expected: Vec<u8> = decode_base64(b64_str.trim())?;
    let expected_len: usize = match algo {
        TusChecksumAlgorithm::Sha256 => 32,
        TusChecksumAlgorithm::Crc32 => 4,
    };
    if expected.len() != expected_len {
        return None;
    }
    Some((algo, expected))
}

/// Computes the IEEE 802.3 CRC-32 digest of `data` using slicing-by-8 table acceleration.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
///
/// # Returns
///
/// - `u32` - Final IEEE 802.3 CRC-32 checksum.
#[inline]
pub(crate) fn compute_crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    let (chunks, tail): (&[[u8; 8]], &[u8]) = data.as_chunks::<8>();
    for block in chunks {
        let low: u32 = crc ^ u32::from_le_bytes([block[0], block[1], block[2], block[3]]);
        let high: u32 = u32::from_le_bytes([block[4], block[5], block[6], block[7]]);
        crc = CRC32_SLICE8_TABLES[7][(low & 0xFF) as usize]
            ^ CRC32_SLICE8_TABLES[6][((low >> 8) & 0xFF) as usize]
            ^ CRC32_SLICE8_TABLES[5][((low >> 16) & 0xFF) as usize]
            ^ CRC32_SLICE8_TABLES[4][(low >> 24) as usize]
            ^ CRC32_SLICE8_TABLES[3][(high & 0xFF) as usize]
            ^ CRC32_SLICE8_TABLES[2][((high >> 8) & 0xFF) as usize]
            ^ CRC32_SLICE8_TABLES[1][((high >> 16) & 0xFF) as usize]
            ^ CRC32_SLICE8_TABLES[0][(high >> 24) as usize];
    }
    for &byte in tail {
        let idx: usize = ((crc as u8) ^ byte) as usize;
        crc = (crc >> 8) ^ CRC32_SLICE8_TABLES[0][idx];
    }
    !crc
}

/// Compares two byte slices in constant time with respect to byte values.
///
/// # Arguments
///
/// - `&[u8]` - First byte slice.
/// - `&[u8]` - Second byte slice.
///
/// # Returns
///
/// - `bool` - `true` when lengths and all bytes match.
#[inline]
pub(crate) fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&a, &b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

/// Verifies a chunk payload against a parsed `Upload-Checksum` digest.
///
/// # Arguments
///
/// - `TusChecksumAlgorithm` - Requested checksum algorithm.
/// - `&[u8]` - Expected raw digest bytes.
/// - `&[u8]` - Incoming chunk payload bytes.
///
/// # Returns
///
/// - `bool` - `true` when the computed digest matches `expected`.
pub(crate) fn verify_chunk_checksum(
    algo: TusChecksumAlgorithm,
    expected: &[u8],
    payload: &[u8],
) -> bool {
    match algo {
        TusChecksumAlgorithm::Sha256 => {
            let actual: Digest = digest(&SHA256, payload);
            constant_time_eq(actual.as_ref(), expected)
        }
        TusChecksumAlgorithm::Crc32 => {
            let actual: [u8; 4] = compute_crc32(payload).to_be_bytes();
            constant_time_eq(&actual, expected)
        }
    }
}

/// Formats a UNIX epoch timestamp in seconds as an RFC 9110 IMF-fixdate string (`"Sun, 06 Nov 1994 08:49:37 GMT"`).
///
/// Uses Howard Hinnant's civil-from-days algorithm with zero external dependencies.
///
/// # Arguments
///
/// - `u64` - UNIX epoch timestamp in whole seconds.
///
/// # Returns
///
/// - `String` - 29-byte RFC 9110 IMF-fixdate string.
pub(crate) fn format_imf_fixdate(unix_secs: u64) -> String {
    let days_since_epoch: i64 = (unix_secs / 86_400) as i64;
    let secs_of_day: u64 = unix_secs % 86_400;
    let hour: u64 = secs_of_day / 3600;
    let minute: u64 = (secs_of_day % 3600) / 60;
    let second: u64 = secs_of_day % 60;
    let weekday: usize = ((days_since_epoch + 4).rem_euclid(7)) as usize;
    let z: i64 = days_since_epoch + 719_468;
    let era: i64 = z.div_euclid(146_097);
    let doe: u64 = (z - era * 146_097) as u64;
    let yoe: u64 = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year: i64 = (yoe as i64) + era * 400;
    let doy: u64 = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp: u64 = (5 * doy + 2) / 153;
    let day: u64 = doy - (153 * mp + 2) / 5 + 1;
    let month: usize = if mp < 10 {
        (mp + 3) as usize
    } else {
        (mp - 9) as usize
    };
    if month <= 2 {
        year += 1;
    }
    let day_name: &[u8] = IMF_DAYS[weekday].as_bytes();
    let month_name: &[u8] = IMF_MONTHS[month - 1].as_bytes();
    let year_u: usize = (year as usize).min(9999);
    let year_hi: usize = (year_u / 100) * 2;
    let year_lo: usize = (year_u % 100) * 2;
    let day_pair: usize = (day as usize) * 2;
    let hour_pair: usize = (hour as usize) * 2;
    let min_pair: usize = (minute as usize) * 2;
    let sec_pair: usize = (second as usize) * 2;
    let mut buf: [MaybeUninit<u8>; IMF_FIXDATE_LEN] = [MaybeUninit::uninit(); IMF_FIXDATE_LEN];
    let dst: *mut u8 = buf.as_mut_ptr().cast::<u8>();
    unsafe {
        copy_nonoverlapping(day_name.as_ptr(), dst, 3);
        dst.add(3).write(b',');
        dst.add(4).write(b' ');
        copy_nonoverlapping(DEC_PAIR_LUT.as_ptr().add(day_pair), dst.add(5), 2);
        dst.add(7).write(b' ');
        copy_nonoverlapping(month_name.as_ptr(), dst.add(8), 3);
        dst.add(11).write(b' ');
        copy_nonoverlapping(DEC_PAIR_LUT.as_ptr().add(year_hi), dst.add(12), 2);
        copy_nonoverlapping(DEC_PAIR_LUT.as_ptr().add(year_lo), dst.add(14), 2);
        dst.add(16).write(b' ');
        copy_nonoverlapping(DEC_PAIR_LUT.as_ptr().add(hour_pair), dst.add(17), 2);
        dst.add(19).write(b':');
        copy_nonoverlapping(DEC_PAIR_LUT.as_ptr().add(min_pair), dst.add(20), 2);
        dst.add(22).write(b':');
        copy_nonoverlapping(DEC_PAIR_LUT.as_ptr().add(sec_pair), dst.add(23), 2);
        copy_nonoverlapping(IMF_GMT_SUFFIX.as_ptr(), dst.add(25), 4);
        from_utf8_unchecked(from_raw_parts(dst.cast_const(), IMF_FIXDATE_LEN)).to_owned()
    }
}

/// Formats a `usize` integer into a stack buffer as ASCII decimal bytes using `DEC_PAIR_LUT` and reciprocal `/100`.
///
/// # Arguments
///
/// - `usize` - Value to format.
/// - `&mut [u8; INT_STACK_BUF_LEN]` - Stack scratch buffer.
///
/// # Returns
///
/// - `&str` - ASCII decimal subslice.
#[inline(always)]
pub(crate) fn format_usize_stack(mut val: usize, buf: &mut [u8; INT_STACK_BUF_LEN]) -> &str {
    let mut pos: usize = INT_STACK_BUF_LEN;
    while val > FAST_DIV100_MAX {
        let pair: usize = (val % 100) * 2;
        val /= 100;
        pos -= 2;
        buf[pos] = DEC_PAIR_LUT[pair];
        buf[pos + 1] = DEC_PAIR_LUT[pair + 1];
    }
    let mut v32: u64 = val as u64;
    while v32 >= 100 {
        let q: u64 = (v32 * RECIP_DIV100_MUL) >> RECIP_DIV100_SHIFT;
        let pair: usize = ((v32 - q * 100) as usize) * 2;
        v32 = q;
        pos -= 2;
        buf[pos] = DEC_PAIR_LUT[pair];
        buf[pos + 1] = DEC_PAIR_LUT[pair + 1];
    }
    if v32 >= 10 {
        let pair: usize = (v32 as usize) * 2;
        pos -= 2;
        buf[pos] = DEC_PAIR_LUT[pair];
        buf[pos + 1] = DEC_PAIR_LUT[pair + 1];
    } else {
        pos -= 1;
        buf[pos] = b'0' + v32 as u8;
    }
    // SAFETY: Every byte written into `buf[pos..]` is an ASCII digit (`b'0'..=b'9'`).
    unsafe { from_utf8_unchecked(&buf[pos..]) }
}

/// Formats a `usize` integer into an owned `String` via [`format_usize_stack`].
///
/// # Arguments
///
/// - `usize` - Non-negative integer value.
///
/// # Returns
///
/// - `String` - Decimal ASCII string representation.
#[inline]
pub(crate) fn format_usize_string(val: usize) -> String {
    let mut buf: [u8; INT_STACK_BUF_LEN] = [0; INT_STACK_BUF_LEN];
    format_usize_stack(val, &mut buf).to_owned()
}

/// Builds a frozen HTTP/1.1 wire response buffer from status, reason, headers, and static body.
///
/// # Arguments
///
/// - `usize` - HTTP status code.
/// - `&str` - HTTP status reason phrase.
/// - `&[(&str, &str)]` - Ordered response headers.
/// - `&[u8]` - Response body bytes.
///
/// # Returns
///
/// - `Arc<[u8]>` - Immutable prebuilt HTTP/1.1 wire buffer.
pub(crate) fn build_frozen_wire(
    status: usize,
    reason: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Arc<[u8]> {
    let mut len_buf: [u8; INT_STACK_BUF_LEN] = [0; INT_STACK_BUF_LEN];
    let mut status_buf: [u8; INT_STACK_BUF_LEN] = [0; INT_STACK_BUF_LEN];
    let status_str: &str = format_usize_stack(status, &mut status_buf);
    let body_len_str: &str = format_usize_stack(body.len(), &mut len_buf);
    let mut out: Vec<u8> = Vec::with_capacity(256 + body.len());
    out.extend_from_slice(WIRE_HTTP11_PREFIX.as_bytes());
    out.extend_from_slice(status_str.as_bytes());
    out.push(b' ');
    out.extend_from_slice(reason.as_bytes());
    out.extend_from_slice(WIRE_CRLF.as_bytes());
    for &(name, value) in headers {
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(WIRE_COLON_SPACE.as_bytes());
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(WIRE_CRLF.as_bytes());
    }
    out.extend_from_slice(CONTENT_LENGTH.as_bytes());
    out.extend_from_slice(WIRE_COLON_SPACE.as_bytes());
    out.extend_from_slice(body_len_str.as_bytes());
    out.extend_from_slice(WIRE_CRLF.as_bytes());
    out.extend_from_slice(WIRE_CRLF.as_bytes());
    out.extend_from_slice(body);
    Arc::from(out.into_boxed_slice())
}

/// Formats the advertised `Tus-Extension` comma-separated header value from active extension flags.
///
/// # Arguments
///
/// - `bool` - Whether `creation-with-upload` is enabled.
/// - `bool` - Whether `termination` is enabled.
/// - `bool` - Whether `checksum` is enabled.
/// - `bool` - Whether `expiration` is enabled (`upload_ttl_secs > 0`).
///
/// # Returns
///
/// - `String` - Comma-separated TUS extension token list.
pub(crate) fn build_extensions_header(
    creation_with_upload: bool,
    termination: bool,
    checksum: bool,
    expiration: bool,
) -> String {
    let mut parts: Vec<&str> = Vec::with_capacity(5);
    parts.push(EXT_CREATION);
    if creation_with_upload {
        parts.push(EXT_CREATION_WITH_UPLOAD);
    }
    if termination {
        parts.push(EXT_TERMINATION);
    }
    if checksum {
        parts.push(EXT_CHECKSUM);
    }
    if expiration {
        parts.push(EXT_EXPIRATION);
    }
    parts.join(",")
}

/// Copies `src` bytes into raw pointer `dst` at `*off` and advances `*off`.
///
/// # Arguments
///
/// - `*mut u8` - Destination base pointer.
/// - `&mut usize` - Running write cursor.
/// - `&[u8]` - Source byte slice.
#[inline(always)]
pub(crate) unsafe fn write_tus_wire_ptr(dst: *mut u8, off: &mut usize, src: &[u8]) {
    let len: usize = src.len();
    unsafe {
        copy_nonoverlapping(src.as_ptr(), dst.add(*off), len);
    }
    *off += len;
}

/// Serializes a dynamic HTTP/1.1 TUS response directly into an uninitialized stack buffer when it fits.
///
/// # Arguments
///
/// - `&TusPendingResponse` - Pending TUS response metadata and headers.
/// - `bool` - Whether the incoming request was `HEAD` (suppressing response body).
/// - `&'a mut [MaybeUninit<u8>; TUS_WIRE_STACK_CAP]` - Uninitialized stack output buffer.
///
/// # Returns
///
/// - `Option<&'a [u8]>` - Complete HTTP/1.1 wire slice when it fits within [`TUS_WIRE_STACK_CAP`].
#[inline]
pub(crate) fn format_tus_h11_wire_stack<'a>(
    pending: &TusPendingResponse,
    is_head: bool,
    buf: &'a mut [MaybeUninit<u8>; TUS_WIRE_STACK_CAP],
) -> Option<&'a [u8]> {
    let mut status_buf: [u8; INT_STACK_BUF_LEN] = [0; INT_STACK_BUF_LEN];
    let mut len_buf: [u8; INT_STACK_BUF_LEN] = [0; INT_STACK_BUF_LEN];
    let status_str: &str = format_usize_stack(pending.status_code, &mut status_buf);
    let reason: &str = pending
        .reason_phrase
        .unwrap_or_else(|| HttpStatus::phrase_ref(pending.status_code));
    let body_bytes: &[u8] = if is_head { &[] } else { pending.body };
    let body_len_str: &str = format_usize_stack(pending.body.len(), &mut len_buf);
    let mut needed: usize = WIRE_HTTP11_PREFIX.len()
        + status_str.len()
        + 1
        + reason.len()
        + WIRE_CRLF.len()
        + CONTENT_LENGTH.len()
        + 1
        + body_len_str.len()
        + WIRE_CRLF.len()
        + WIRE_CRLF.len()
        + body_bytes.len();
    for (name, value) in &pending.headers[..pending.headers_len] {
        needed += name.len() + 1 + value.len() + WIRE_CRLF.len();
    }
    if needed > TUS_WIRE_STACK_CAP {
        return None;
    }
    let dst: *mut u8 = buf.as_mut_ptr().cast::<u8>();
    let mut off: usize = 0;
    unsafe {
        write_tus_wire_ptr(dst, &mut off, WIRE_HTTP11_PREFIX.as_bytes());
        write_tus_wire_ptr(dst, &mut off, status_str.as_bytes());
        dst.add(off).write(WIRE_BYTE_SPACE);
        off += 1;
        write_tus_wire_ptr(dst, &mut off, reason.as_bytes());
        write_tus_wire_ptr(dst, &mut off, WIRE_CRLF.as_bytes());
        for (name, value) in &pending.headers[..pending.headers_len] {
            write_tus_wire_ptr(dst, &mut off, name.as_bytes());
            dst.add(off).write(WIRE_BYTE_COLON);
            off += 1;
            write_tus_wire_ptr(dst, &mut off, value.as_bytes());
            write_tus_wire_ptr(dst, &mut off, WIRE_CRLF.as_bytes());
        }
        write_tus_wire_ptr(dst, &mut off, CONTENT_LENGTH.as_bytes());
        dst.add(off).write(WIRE_BYTE_COLON);
        off += 1;
        write_tus_wire_ptr(dst, &mut off, body_len_str.as_bytes());
        write_tus_wire_ptr(dst, &mut off, WIRE_CRLF.as_bytes());
        write_tus_wire_ptr(dst, &mut off, WIRE_CRLF.as_bytes());
        if !body_bytes.is_empty() {
            write_tus_wire_ptr(dst, &mut off, body_bytes);
        }
        Some(from_raw_parts(dst.cast_const(), off))
    }
}

/// Stores `record` under [`ATTR_TUS_DECISION`], reusing any existing unique slot in place on keep-alive.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `TusDecisionRecord` - Evaluated TUS decision metadata.
#[inline(always)]
pub(crate) fn store_tus_decision(ctx: &mut Context, record: TusDecisionRecord) {
    if let Some(slot) = find_attr_mut(ctx.get_mut_attributes(), ATTR_TUS_DECISION_MAP_KEY)
        && let Some(any_mut) = Arc::get_mut(slot)
        && let Some(existing) = any_mut.downcast_mut::<TusDecisionRecord>()
    {
        *existing = record;
        return;
    }
    ctx.set_attribute(ATTR_TUS_DECISION, record);
}

/// Stores `pending` inside a keep-alive reusable [`TusPendingSlot`] without reallocating the attribute entry.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `TusPendingResponse` - Queued TUS response.
#[inline(always)]
pub(crate) fn store_tus_pending(ctx: &mut Context, pending: TusPendingResponse) {
    if let Some(slot) = find_attr_mut(ctx.get_mut_attributes(), ATTR_TUS_PENDING_MAP_KEY)
        && let Some(any_mut) = Arc::get_mut(slot)
        && let Some(existing) = any_mut.downcast_mut::<TusPendingSlot>()
    {
        existing.pending = Some(pending);
        return;
    }
    ctx.set_attribute(
        ATTR_TUS_PENDING_RESPONSE,
        TusPendingSlot {
            pending: Some(pending),
        },
    );
}

/// Takes any queued [`TusPendingResponse`] from `ctx` without cloning, retaining the slot for keep-alive reuse.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
///
/// # Returns
///
/// - `Option<TusPendingResponse>` - Owned pending TUS response when present, or `None`.
#[inline(always)]
pub(crate) fn take_tus_pending(ctx: &mut Context) -> Option<TusPendingResponse> {
    let slot: &mut ArcAnySendSync =
        find_attr_mut(ctx.get_mut_attributes(), ATTR_TUS_PENDING_MAP_KEY)?;
    if let Some(any_mut) = Arc::get_mut(slot)
        && let Some(existing) = any_mut.downcast_mut::<TusPendingSlot>()
    {
        return existing.pending.take();
    }
    None
}

/// Checks whether a request `Content-Type` header matches `application/offset+octet-stream` (ignoring parameters).
///
/// # Arguments
///
/// - `&str` - Trimmed `Content-Type` header value.
///
/// # Returns
///
/// - `bool` - `true` when the media type equals `application/offset+octet-stream`.
#[inline(always)]
pub(crate) fn is_tus_offset_content_type(raw: &str) -> bool {
    let media_type: &str = raw.split(';').next().unwrap_or(raw).trim();
    media_type.eq_ignore_ascii_case(TUS_OFFSET_CONTENT_TYPE)
}
