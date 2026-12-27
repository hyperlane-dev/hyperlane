use super::*;

/// Reads a little-endian `u32` from `slice` at `offset` via unaligned load.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
/// - `usize` - Starting byte offset.
///
/// # Returns
///
/// - `u32` - Decoded little-endian 32-bit word.
#[inline(always)]
fn read_le_u32(slice: &[u8], offset: usize) -> u32 {
    debug_assert!(offset + 4 <= slice.len());
    // SAFETY: Every call site guarantees `offset + 4 <= slice.len()`.
    u32::from_le(unsafe { slice.as_ptr().add(offset).cast::<u32>().read_unaligned() })
}

/// Reads a little-endian `u64` from `slice` at `offset` via unaligned load.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
/// - `usize` - Starting byte offset.
///
/// # Returns
///
/// - `u64` - Decoded little-endian 64-bit word.
#[inline(always)]
fn read_le_u64(slice: &[u8], offset: usize) -> u64 {
    debug_assert!(offset + 8 <= slice.len());
    // SAFETY: Every call site guarantees `offset + 8 <= slice.len()`.
    u64::from_le(unsafe { slice.as_ptr().add(offset).cast::<u64>().read_unaligned() })
}

/// Computes the 128-bit product of `lhs` and `rhs` folded by XOR into 64 bits.
///
/// # Arguments
///
/// - `u64` - First 64-bit factor.
/// - `u64` - Second 64-bit factor.
///
/// # Returns
///
/// - `u64` - Folded 64-bit product.
#[inline(always)]
fn xxh3_mul128_fold64(lhs: u64, rhs: u64) -> u64 {
    let prod: u128 = u128::from(lhs).wrapping_mul(u128::from(rhs));
    (prod as u64) ^ ((prod >> 64) as u64)
}

/// Applies the XXH3 64-bit primary avalanche finalizer.
///
/// # Arguments
///
/// - `u64` - Input 64-bit accumulator.
///
/// # Returns
///
/// - `u64` - Avalanched 64-bit digest.
#[inline(always)]
fn xxh3_avalanche(mut h: u64) -> u64 {
    h ^= h >> 37;
    h = h.wrapping_mul(XXH3_PRIME_MX1);
    h ^ (h >> 32)
}

/// Applies the XXH3 `rrmxmx` finalizer used for 4..=8 byte inputs.
///
/// # Arguments
///
/// - `u64` - Input 64-bit word.
/// - `u64` - Input byte length.
///
/// # Returns
///
/// - `u64` - Finalized 64-bit digest.
#[inline(always)]
fn xxh3_rrmxmx(mut h: u64, len: u64) -> u64 {
    h ^= h.rotate_left(49) ^ h.rotate_left(24);
    h = h.wrapping_mul(XXH3_PRIME_MX2);
    h ^= (h >> 35).wrapping_add(len);
    h = h.wrapping_mul(XXH3_PRIME_MX2);
    h ^ (h >> 28)
}

/// Mixes a 16-byte input window against a 16-byte secret window per XXH3.
///
/// # Arguments
///
/// - `&[u8]` - Input slice of at least 16 bytes.
/// - `&[u8]` - Secret slice of at least 16 bytes.
///
/// # Returns
///
/// - `u64` - Folded 64-bit mix value.
#[inline(always)]
fn xxh3_mix16b(input: &[u8], secret: &[u8]) -> u64 {
    let lo: u64 = read_le_u64(input, 0) ^ read_le_u64(secret, 0);
    let hi: u64 = read_le_u64(input, 8) ^ read_le_u64(secret, 8);
    xxh3_mul128_fold64(lo, hi)
}

/// Computes the exact 64-bit XXH3 digest (seed `0`) for `data.len() <= 128` without initializing a streaming hasher.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice (`len <= 128`).
///
/// # Returns
///
/// - `u64` - Bit-exact 64-bit XXH3 digest matching `XxHash3_64::default()`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn xxh3_64_short_oneshot(data: &[u8]) -> u64 {
    let len: usize = data.len();
    if len <= 16 {
        if len > 8 {
            let input_lo: u64 = read_le_u64(data, 0) ^ XXH3_BITFLIP_9_16_LO;
            let input_hi: u64 = read_le_u64(data, len - 8) ^ XXH3_BITFLIP_9_16_HI;
            let acc: u64 = (len as u64)
                .wrapping_add(input_lo.swap_bytes())
                .wrapping_add(input_hi)
                .wrapping_add(xxh3_mul128_fold64(input_lo, input_hi));
            return xxh3_avalanche(acc);
        }
        if len >= 4 {
            let input1: u32 = read_le_u32(data, 0);
            let input2: u32 = read_le_u32(data, len - 4);
            let input64: u64 = u64::from(input2).wrapping_add(u64::from(input1) << 32);
            return xxh3_rrmxmx(input64 ^ XXH3_BITFLIP_4_8, len as u64);
        }
        let c1: u32 = u32::from(data[0]);
        let c2: u32 = u32::from(data[len >> 1]);
        let c3: u32 = u32::from(data[len - 1]);
        let combined: u32 = (c1 << 16) | (c2 << 24) | c3 | ((len as u32) << 8);
        let mut h: u64 = u64::from(combined) ^ XXH3_BITFLIP_1_3;
        h ^= h >> 33;
        h = h.wrapping_mul(XXH3_PRIME64_2);
        h ^= h >> 29;
        h = h.wrapping_mul(XXH3_PRIME64_3);
        return h ^ (h >> 32);
    }
    let mut acc: u64 = (len as u64).wrapping_mul(XXH3_PRIME64_1);
    if len > 32 {
        if len > 64 {
            if len > 96 {
                acc = acc.wrapping_add(xxh3_mix16b(&data[48..], &XXH3_DEFAULT_SECRET[96..]));
                acc = acc.wrapping_add(xxh3_mix16b(&data[len - 64..], &XXH3_DEFAULT_SECRET[112..]));
            }
            acc = acc.wrapping_add(xxh3_mix16b(&data[32..], &XXH3_DEFAULT_SECRET[64..]));
            acc = acc.wrapping_add(xxh3_mix16b(&data[len - 48..], &XXH3_DEFAULT_SECRET[80..]));
        }
        acc = acc.wrapping_add(xxh3_mix16b(&data[16..], &XXH3_DEFAULT_SECRET[32..]));
        acc = acc.wrapping_add(xxh3_mix16b(&data[len - 32..], &XXH3_DEFAULT_SECRET[48..]));
    }
    acc = acc.wrapping_add(xxh3_mix16b(data, &XXH3_DEFAULT_SECRET));
    acc = acc.wrapping_add(xxh3_mix16b(&data[len - 16..], &XXH3_DEFAULT_SECRET[16..]));
    xxh3_avalanche(acc)
}

/// Computes a deterministic basis-point bucket using a pre-concatenated `experiment || 0xff` prefix.
///
/// # Arguments
///
/// - `&[u8]` - Precomputed `experiment.as_bytes()` followed by [`BUCKET_HASH_SEP`].
/// - `&str` - Sticky bucketing subject key.
///
/// # Returns
///
/// - `u16` - Bucket value in `0..10_000`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn bucket_basis_points_prefixed(hash_prefix: &[u8], subject: &str) -> u16 {
    let subj: &[u8] = subject.as_bytes();
    let total: usize = hash_prefix.len() + subj.len();
    let digest: u64 = if total <= 128 {
        let mut stack: [MaybeUninit<u8>; 128] = [const { MaybeUninit::uninit() }; 128];
        let dst: *mut u8 = stack.as_mut_ptr().cast::<u8>();
        // SAFETY: `total <= 128` guarantees non-overlapping in-bounds stack writes.
        unsafe {
            copy_nonoverlapping(hash_prefix.as_ptr(), dst, hash_prefix.len());
            copy_nonoverlapping(subj.as_ptr(), dst.add(hash_prefix.len()), subj.len());
            xxh3_64_short_oneshot(slice::from_raw_parts(dst, total))
        }
    } else {
        let mut hasher: XxHash3_64 = XxHash3_64::default();
        hasher.write(hash_prefix);
        hasher.write(subj);
        hasher.finish()
    };
    (digest % u64::from(BASIS_POINTS_MAX)) as u16
}

/// Finds the first occurrence of `needle` inside `bytes` using 16-byte NEON/SSE2 or 8-byte SWAR scanning.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
/// - `u8` - Target delimiter byte.
///
/// # Returns
///
/// - `Option<usize>` - Byte offset of first match, or `None`.
#[inline(always)]
pub(crate) fn find_byte_simd(bytes: &[u8], needle: u8) -> Option<usize> {
    let len: usize = bytes.len();
    let mut idx: usize = 0;
    #[cfg(target_arch = "aarch64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        unsafe {
            let vneedle: uint8x16_t = vdupq_n_u8(needle);
            while idx + 16 <= len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let eq: uint8x16_t = vceqq_u8(chunk, vneedle);
                if vmaxvq_u8(eq) != 0 {
                    let nibbles: u64 = vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(eq), 4)),
                        0,
                    );
                    return Some(idx + ((nibbles.trailing_zeros() as usize) >> 2));
                }
                idx += 16;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        unsafe {
            let vneedle: __m128i = _mm_set1_epi8(needle as i8);
            while idx + 16 <= len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let mask: i32 = _mm_movemask_epi8(_mm_cmpeq_epi8(chunk, vneedle));
                if mask != 0 {
                    return Some(idx + (mask.trailing_zeros() as usize));
                }
                idx += 16;
            }
        }
    }
    let spread: u64 = SWAR_LO_ONES * u64::from(needle);
    while idx + 8 <= len {
        // SAFETY: `idx + 8 <= len` guarantees an 8-byte unaligned load stays inside `bytes`.
        let word: u64 = unsafe { bytes.as_ptr().add(idx).cast::<u64>().read_unaligned() };
        let xored: u64 = word ^ spread;
        let hit: u64 = xored.wrapping_sub(SWAR_LO_ONES) & !xored & SWAR_HI_BITS;
        if hit != 0 {
            return Some(idx + ((hit.trailing_zeros() as usize) >> 3));
        }
        idx += 8;
    }
    while idx < len {
        if bytes[idx] == needle {
            return Some(idx);
        }
        idx += 1;
    }
    None
}

/// Extracts a cookie value by `cookie_name` from a raw `Cookie` header using SIMD delimiter scanning without allocating.
///
/// # Arguments
///
/// - `&'a str` - Raw `Cookie` header string.
/// - `&str` - Cookie name to look up.
///
/// # Returns
///
/// - `Option<&'a str>` - Cookie value slice when present.
#[inline]
pub(crate) fn find_cookie_slice<'a>(raw_cookie: &'a str, cookie_name: &str) -> Option<&'a str> {
    let target: &[u8] = cookie_name.as_bytes();
    let tlen: usize = target.len();
    let mut rest: &'a [u8] = raw_cookie.as_bytes();
    while !rest.is_empty() {
        let (pair, next_rest): (&'a [u8], &'a [u8]) = match find_byte_simd(rest, BYTE_SEMICOLON) {
            Some(pos) => (&rest[..pos], &rest[pos + 1..]),
            None => (rest, &[]),
        };
        if let Some(eq_pos) = find_byte_simd(pair, BYTE_EQ) {
            let key: &[u8] = pair[..eq_pos].trim_ascii();
            if key.len() == tlen && key == target {
                let val: &'a [u8] = pair[eq_pos + 1..].trim_ascii();
                // SAFETY: `val` is a subslice of valid UTF-8 `raw_cookie` bounded by ASCII bytes.
                return Some(unsafe { from_utf8_unchecked(val) });
            }
        }
        rest = next_rest;
    }
    None
}

/// Computes a 256-bit mixed prefilter byte for a non-root `/`-anchored path (`len >= min_len`).
///
/// # Arguments
///
/// - `&[u8]` - Path bytes starting with `'/'`.
/// - `usize` - Minimum byte length across configured prefixes (`>= 2`).
///
/// # Returns
///
/// - `u8` - Mixed prefilter byte index in `0..=255`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn prefix_mix_byte(bytes: &[u8], min_len: usize) -> u8 {
    if min_len >= 3 {
        bytes[1].wrapping_mul(31).wrapping_add(bytes[2])
    } else {
        bytes[1]
    }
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
    if attrs.len() <= SMALL_MAP_CAP_LIMIT {
        let key_len: usize = map_key.len();
        for (k, v) in attrs.iter_mut() {
            if k.len() == key_len && k.as_str() == map_key {
                return Some(v);
            }
        }
        return None;
    }
    attrs.get_mut(map_key)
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
    if attrs.len() <= SMALL_MAP_CAP_LIMIT {
        let key_len: usize = map_key.len();
        for (k, v) in attrs.iter() {
            if k.len() == key_len && k.as_str() == map_key {
                return Some(v);
            }
        }
        return None;
    }
    attrs.get(map_key)
}

/// Resolves either a forced override variant or the sticky bucketing subject from `request` in one pass.
///
/// Bypasses `XxHash3_64` map hashing on small header maps (`capacity <= SMALL_MAP_CAP_LIMIT`).
///
/// # Arguments
///
/// - `&'a Request` - Incoming HTTP request.
/// - `&'a str` - Pre-fetched request path used as fallback subject.
/// - `Option<&str>` - Optional lowercased override header name.
/// - `&str` - Optional lowercased sticky bucketing header name.
/// - `Option<&str>` - Optional sticky bucketing cookie name.
///
/// # Returns
///
/// - `(&'a str, bool)` - Tuple `(value, is_override)` where `is_override` is `true` for a forced override.
#[inline(always)]
pub(crate) fn resolve_canary_subject<'a>(
    request: &'a Request,
    path: &'a str,
    override_header_lower: Option<&str>,
    sticky_header_lower: &str,
    sticky_cookie_name: Option<&str>,
) -> (&'a str, bool) {
    let headers: &RequestHeaders = request.get_headers();
    if headers.is_empty() {
        return (path, false);
    }
    if headers.len() <= SMALL_HEADER_SCAN_LIMIT {
        if override_header_lower.is_none() && sticky_cookie_name.is_none() {
            if sticky_header_lower.is_empty() {
                return (path, false);
            }
            for (key, vals) in headers.iter() {
                if key.as_str() == sticky_header_lower
                    && let Some(val) = vals.back()
                {
                    return (val.trim_ascii(), false);
                }
            }
            return (path, false);
        }
        let ov_len: usize = override_header_lower.map_or(usize::MAX, str::len);
        let sticky_len: usize = if sticky_header_lower.is_empty() {
            usize::MAX
        } else {
            sticky_header_lower.len()
        };
        let cookie_len: usize = if sticky_cookie_name.is_some() {
            COOKIE.len()
        } else {
            usize::MAX
        };
        let mut sticky_found: Option<&'a str> = None;
        let mut cookie_raw: Option<&'a str> = None;
        for (key, vals) in headers.iter() {
            let klen: usize = key.len();
            if klen == ov_len
                && override_header_lower == Some(key.as_str())
                && let Some(val) = vals.back()
            {
                let trimmed: &'a str = val.trim_ascii();
                if !trimmed.is_empty() {
                    return (trimmed, true);
                }
            }
            if klen == sticky_len
                && key.as_str() == sticky_header_lower
                && let Some(val) = vals.back()
            {
                sticky_found = Some(val.trim_ascii());
            }
            if klen == cookie_len
                && key.as_str() == COOKIE
                && let Some(val) = vals.back()
            {
                cookie_raw = Some(val.as_str());
            }
        }
        if let Some(found) = sticky_found {
            return (found, false);
        }
        if let (Some(cookie_name), Some(raw_cookie)) = (sticky_cookie_name, cookie_raw)
            && let Some(found) = find_cookie_slice(raw_cookie, cookie_name)
        {
            return (found, false);
        }
        return (path, false);
    }
    if let Some(ov_header) = override_header_lower
        && let Some(ov_val) = headers
            .get(ov_header)
            .and_then(|vals: &VecDeque<String>| vals.back())
    {
        let trimmed: &'a str = ov_val.trim_ascii();
        if !trimmed.is_empty() {
            return (trimmed, true);
        }
    }
    if !sticky_header_lower.is_empty()
        && let Some(val) = headers
            .get(sticky_header_lower)
            .and_then(|vals: &VecDeque<String>| vals.back())
    {
        return (val.trim_ascii(), false);
    }
    if let Some(cookie_name) = sticky_cookie_name
        && let Some(raw_cookie) = headers
            .get(COOKIE)
            .and_then(|vals: &VecDeque<String>| vals.back())
        && let Some(found) = find_cookie_slice(raw_cookie, cookie_name)
    {
        return (found, false);
    }
    (path, false)
}

/// Normalizes a path prefix by ensuring a leading `/` and trimming trailing `/`.
///
/// # Arguments
///
/// - `&str` - Raw path prefix.
///
/// # Returns
///
/// - `String` - Normalized prefix.
pub(crate) fn normalize_prefix(raw: &str) -> String {
    let trimmed: &str = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return ROOT_SLASH.to_owned();
    }
    if trimmed.starts_with('/') {
        trimmed.to_owned()
    } else {
        format!("/{trimmed}")
    }
}

/// Reports whether `path` matches `prefix` on a segment boundary.
///
/// # Arguments
///
/// - `&str` - Incoming request path.
/// - `&str` - Normalized path prefix.
///
/// # Returns
///
/// - `bool` - `true` when matched.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    let p_bytes: &[u8] = prefix.as_bytes();
    let plen: usize = p_bytes.len();
    if plen == 1 && p_bytes[0] == ASCII_SLASH {
        return true;
    }
    let path_bytes: &[u8] = path.as_bytes();
    if path_bytes.len() < plen {
        return false;
    }
    if path_bytes.len() > plen && path_bytes[plen] != ASCII_SLASH {
        return false;
    }
    if path_bytes[plen - 1] != p_bytes[plen - 1] {
        return false;
    }
    &path_bytes[..plen] == p_bytes
}

/// Sets a single-value response header in place when already present to avoid keep-alive allocations.
///
/// # Arguments
///
/// - `&mut Response` - Outgoing HTTP response.
/// - `&str` - Lowercase header name.
/// - `&str` - Header value.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_response_header_reused(response: &mut Response, key: &str, value: &str) {
    let headers: &mut ResponseHeaders = response.get_mut_headers();
    let existing_opt: Option<&mut VecDeque<String>> = if headers.is_empty() {
        None
    } else if headers.len() <= SMALL_HEADER_SCAN_LIMIT {
        let mut found: Option<&mut VecDeque<String>> = None;
        for (k, v) in headers.iter_mut() {
            if k.as_str() == key {
                found = Some(v);
                break;
            }
        }
        found
    } else {
        headers.get_mut(key)
    };
    if let Some(existing) = existing_opt {
        if existing.len() == 1 {
            let slot: &mut String = &mut existing[0];
            if slot.as_str() != value {
                slot.clear();
                slot.push_str(value);
            }
            return;
        }
        existing.clear();
        existing.push_back(value.to_owned());
        return;
    }
    response.set_header(key, value);
}

/// Sets the variant header and merges `Vary` in a single pass on small non-empty response maps.
///
/// # Arguments
///
/// - `&mut Response` - Outgoing HTTP response.
/// - `&str` - Lowercased variant response header name.
/// - `&str` - Selected variant value.
/// - `&str` - Non-empty lowercased sticky header name to ensure in `Vary`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn apply_variant_and_vary_reused(
    response: &mut Response,
    variant_key: &str,
    variant_val: &str,
    sticky_key: &str,
) {
    let headers: &mut ResponseHeaders = response.get_mut_headers();
    if headers.capacity() <= SMALL_HEADER_SCAN_LIMIT {
        let mut updated_variant: bool = false;
        let mut found_vary: bool = false;
        for (k, v) in headers.iter_mut() {
            if k.as_str() == variant_key {
                if v.len() == 1 {
                    let slot: &mut String = &mut v[0];
                    if slot.as_str() != variant_val {
                        slot.clear();
                        slot.push_str(variant_val);
                    }
                } else {
                    v.clear();
                    v.push_back(variant_val.to_owned());
                }
                updated_variant = true;
            } else if k.as_str() == VARY {
                found_vary = true;
                let already_exact: bool = v.len() == 1
                    && (v[0].as_str() == sticky_key || v[0].eq_ignore_ascii_case(sticky_key));
                if !already_exact {
                    let present: bool = v.iter().any(|item: &String| {
                        item.split(',').any(|tok: &str| {
                            let t: &str = tok.trim_ascii();
                            t == "*" || t.eq_ignore_ascii_case(sticky_key)
                        })
                    });
                    if !present {
                        v.push_back(sticky_key.to_owned());
                    }
                }
            }
        }
        if !updated_variant {
            response.set_header(variant_key, variant_val);
        }
        if !found_vary {
            response.set_header(VARY, sticky_key);
        }
        return;
    }
    set_response_header_reused(response, variant_key, variant_val);
    merge_vary_header(response, sticky_key);
}

/// Ensures `header_name` is listed in the `Vary` response header using the pooled header path.
///
/// # Arguments
///
/// - `&mut Response` - Outgoing HTTP response.
/// - `&str` - Header token to add to `Vary`.
#[inline]
pub(crate) fn merge_vary_header(response: &mut Response, header_name: &str) {
    if header_name.is_empty() {
        return;
    }
    let headers: &ResponseHeaders = response.get_headers();
    let slot_opt: Option<&VecDeque<String>> = if headers.is_empty() {
        None
    } else if headers.len() <= SMALL_HEADER_SCAN_LIMIT {
        let mut found: Option<&VecDeque<String>> = None;
        for (k, v) in headers.iter() {
            if k.as_str() == VARY {
                found = Some(v);
                break;
            }
        }
        found
    } else {
        headers.get(VARY)
    };
    if let Some(slot) = slot_opt {
        if slot.len() == 1 && slot[0].eq_ignore_ascii_case(header_name) {
            return;
        }
        let present: bool = slot.iter().any(|v: &String| {
            v.split(',').any(|tok: &str| {
                let t: &str = tok.trim_ascii();
                t == "*" || t.eq_ignore_ascii_case(header_name)
            })
        });
        if !present {
            response.add_header(VARY, header_name);
        }
    } else {
        response.set_header(VARY, header_name);
    }
}
