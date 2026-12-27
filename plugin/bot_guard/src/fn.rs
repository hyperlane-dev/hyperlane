use super::*;

/// Returns monotonic milliseconds elapsed since the process-wide [`CLOCK_ANCHOR`].
///
/// # Returns
///
/// - `u64` - Monotonic elapsed milliseconds (never calls `SystemTime::now()`).
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn monotonic_millis() -> u64 {
    let anchor: &Instant = CLOCK_ANCHOR.get_or_init(Instant::now);
    let elapsed: Duration = anchor.elapsed();
    elapsed
        .as_secs()
        .saturating_mul(1_000)
        .saturating_add(u64::from(elapsed.subsec_millis()))
}

/// Returns the worker-local cache-line-aligned telemetry stripe.
///
/// # Arguments
///
/// - `&[BotTelemetryStripe; TELEMETRY_STRIPE_COUNT]` - Engine telemetry stripes.
///
/// # Returns
///
/// - `&BotTelemetryStripe` - Active worker telemetry stripe.
#[inline(always)]
pub(crate) fn current_telemetry_stripe(
    stripes: &[BotTelemetryStripe; TELEMETRY_STRIPE_COUNT],
) -> &BotTelemetryStripe {
    let idx: usize = TELEMETRY_STRIPE_IDX.with(|slot: &usize| *slot);
    &stripes[idx]
}

/// Validates an RFC 9110 HTTP header token name (non-empty, printable token characters only).
///
/// # Arguments
///
/// - `&str` - Candidate HTTP header name.
///
/// # Returns
///
/// - `bool` - `true` when every byte is a valid RFC 9110 token byte.
pub(crate) fn is_valid_header_name(name: &str) -> bool {
    let bytes: &[u8] = name.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    bytes
        .iter()
        .all(|&b: &u8| b.is_ascii_alphanumeric() || HTTP_TOKEN_EXTRA_BYTES.contains(&b))
}

/// Validates an HTTP header value slice, rejecting empty values and control characters (`CR`/`LF`/`NUL`).
///
/// # Arguments
///
/// - `&[u8]` - Candidate HTTP header value bytes.
///
/// # Returns
///
/// - `bool` - `true` when non-empty and free of control bytes.
pub(crate) fn is_valid_header_value_bytes(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    bytes
        .iter()
        .all(|&b: &u8| b == BYTE_TAB || (0x20..=0x7e).contains(&b))
}

/// Validates and normalizes a configured route path or prefix (strips trailing `/` except root).
///
/// # Arguments
///
/// - `&str` - Raw path or prefix string.
///
/// # Returns
///
/// - `Result<String, BotGuardError>` - Normalized path, or [`BotGuardError::InvalidPath`].
pub(crate) fn normalize_route_path(raw: &str) -> Result<String, BotGuardError> {
    let bytes: &[u8] = raw.as_bytes();
    let has_ctl: bool = bytes.iter().any(|&b: &u8| b < 0x20 || b == 0x7f);
    if bytes.is_empty() || bytes[0] != BYTE_SLASH || has_ctl {
        return Err(BotGuardError::InvalidPath(raw.to_owned()));
    }
    let trimmed: &str = raw.trim_end_matches(ROOT_PATH);
    if trimmed.is_empty() {
        Ok(ROOT_PATH.to_owned())
    } else {
        Ok(trimmed.to_owned())
    }
}

/// Reports whether `path` matches `prefix` on a path-segment boundary.
///
/// # Arguments
///
/// - `&str` - Normalized incoming request path.
/// - `&str` - Normalized prefix (without trailing `/` except `"/"`).
///
/// # Returns
///
/// - `bool` - `true` when `path` equals `prefix` or begins with `prefix/` (or `prefix == "/"`).
#[inline(always)]
pub(crate) fn matches_segment_prefix(path: &str, prefix: &str) -> bool {
    if prefix == ROOT_PATH {
        return true;
    }
    if !path.starts_with(prefix) {
        return false;
    }
    let rem: &[u8] = &path.as_bytes()[prefix.len()..];
    rem.is_empty() || rem[0] == BYTE_SLASH
}

/// Maps an HTTP [`Method`] to its [`METHOD_MASK_*`](crate) bit.
///
/// # Arguments
///
/// - `&Method` - Incoming HTTP request method.
///
/// # Returns
///
/// - `u16` - Single-bit method mask.
#[inline(always)]
pub(crate) fn method_to_mask(method: &Method) -> u16 {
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

/// Decodes the highest-priority [`BotCategory`] from an OR-accumulated one-hot DFA transition word.
///
/// # Arguments
///
/// - `u32` - OR-accumulated packed DFA transition word.
///
/// # Returns
///
/// - `BotCategory` - Highest-priority matched classification (`MaliciousBot > HeadlessAutomation > VerifiedCrawler > Standard`).
#[inline(always)]
pub(crate) fn dfa_acc_to_category(acc: u32) -> BotCategory {
    if (acc & DFA_FLAG_MALICIOUS) != 0 {
        BotCategory::MaliciousBot
    } else if (acc & DFA_FLAG_HEADLESS) != 0 {
        BotCategory::HeadlessAutomation
    } else if (acc & DFA_FLAG_VERIFIED) != 0 {
        BotCategory::VerifiedCrawler
    } else {
        BotCategory::Standard
    }
}

/// Maps a [`DFA_CLASS_*`](crate) byte code to its one-hot packed transition flag bit.
///
/// # Arguments
///
/// - `u8` - Priority-ordered DFA classification code.
///
/// # Returns
///
/// - `u32` - One-hot bitmask flag (`0` for `DFA_CLASS_NONE`).
#[inline(always)]
pub(crate) fn dfa_class_to_flag(code: u8) -> u32 {
    match code {
        DFA_CLASS_MALICIOUS => DFA_FLAG_MALICIOUS,
        DFA_CLASS_HEADLESS => DFA_FLAG_HEADLESS,
        DFA_CLASS_VERIFIED => DFA_FLAG_VERIFIED,
        _ => 0,
    }
}

/// Maps printable ASCII bytes (`0x20..=0x7F`) into a case-folded 64-entry Teddy LUT index (`0..=63`).
///
/// # Arguments
///
/// - `u8` - Printable ASCII byte (`0x20..=0x7F`).
///
/// # Returns
///
/// - `usize` - Case-folded index in `0..64`.
#[cfg(target_arch = "aarch64")]
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn teddy_fold_ascii_idx(byte: u8) -> usize {
    let v: u8 = byte.wrapping_sub(0x20);
    if v >= 0x40 {
        usize::from(v - 0x20)
    } else {
        usize::from(v)
    }
}

/// Folds 16 raw bytes into case-folded `0..=63` Teddy LUT indices (non-printable bytes stay `>= 64`).
///
/// # Arguments
///
/// - `uint8x16_t` - Raw 16-byte input vector.
/// - `uint8x16_t` - Broadcast `0x20` vector.
/// - `uint8x16_t` - Broadcast `0x40` vector.
///
/// # Returns
///
/// - `uint8x16_t` - Vector of indices ready for `vqtbl4q_u8`.
#[cfg(target_arch = "aarch64")]
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) unsafe fn neon_fold_ascii(
    chunk: uint8x16_t,
    v20: uint8x16_t,
    v40: uint8x16_t,
) -> uint8x16_t {
    unsafe {
        let v: uint8x16_t = vsubq_u8(chunk, v20);
        let in_lower: uint8x16_t = vcltq_u8(vsubq_u8(v, v40), v20);
        vsubq_u8(v, vandq_u8(in_lower, v20))
    }
}

/// Sets a bucket bit in `lo`/`hi` 16-byte SSSE3 nibble tables for both ASCII cases of `byte`.
///
/// # Arguments
///
/// - `&mut [u8; 16]` - Low-nibble table.
/// - `&mut [u8; 16]` - High-nibble table.
/// - `u8` - Pattern byte.
/// - `u8` - Single-bit bucket mask.
#[cfg(all(target_arch = "x86_64", target_feature = "ssse3"))]
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_teddy_nibble_ci(lo_tbl: &mut [u8; 16], hi_tbl: &mut [u8; 16], byte: u8, bit: u8) {
    let lower: u8 = byte.to_ascii_lowercase();
    let upper: u8 = byte.to_ascii_uppercase();
    lo_tbl[usize::from(lower & 0x0F)] |= bit;
    hi_tbl[usize::from(lower >> 4)] |= bit;
    lo_tbl[usize::from(upper & 0x0F)] |= bit;
    hi_tbl[usize::from(upper >> 4)] |= bit;
}

/// Compiles case-insensitive `(pattern, dfa_class)` pairs into an alphabet-compressed flat-table Aho-Corasick DFA.
///
/// # Arguments
///
/// - `&[(String, u8)]` - Non-empty ASCII-lowercased patterns paired with priority [`DFA_CLASS_*`](crate) codes.
///
/// # Returns
///
/// - `UaDfa` - Immutable flat-table DFA executing `O(n)` scans with zero heap allocation.
pub(crate) fn compile_ua_dfa(patterns: &[(String, u8)]) -> UaDfa {
    let hint_tokens: [(&[u8], u8); 4] = [
        (TOKEN_MOZILLA5, UA_HINT_MOZILLA5),
        (TOKEN_CHROME, UA_HINT_CHROME_EDGE),
        (TOKEN_EDGE, UA_HINT_CHROME_EDGE),
        (TOKEN_FIREFOX, UA_HINT_FIREFOX),
    ];
    let mut class_map: [u8; 256] = [0; 256];
    let mut next_class: u8 = 1;
    for (pat, _) in patterns {
        for &raw in pat.as_bytes() {
            let lower: u8 = raw.to_ascii_lowercase();
            if class_map[lower as usize] == 0 {
                class_map[lower as usize] = next_class;
                class_map[lower.to_ascii_uppercase() as usize] = next_class;
                next_class += 1;
            }
        }
    }
    for &(tok, _) in &hint_tokens {
        for &raw in tok {
            let lower: u8 = raw.to_ascii_lowercase();
            if class_map[lower as usize] == 0 {
                class_map[lower as usize] = next_class;
                class_map[lower.to_ascii_uppercase() as usize] = next_class;
                next_class += 1;
            }
        }
    }
    let stride: usize = next_class as usize;
    let mut trie_next: Vec<Vec<u32>> = vec![vec![0; stride]];
    let mut outputs: Vec<u8> = vec![DFA_CLASS_NONE];
    let mut hints: Vec<u8> = vec![0u8];
    for (pat, class_code) in patterns {
        let mut state: usize = 0;
        for &raw in pat.as_bytes() {
            let sym: usize = class_map[raw as usize] as usize;
            let existing: u32 = trie_next[state][sym];
            if existing == 0 {
                let new_state: u32 = trie_next.len() as u32;
                trie_next.push(vec![0; stride]);
                outputs.push(DFA_CLASS_NONE);
                hints.push(0u8);
                trie_next[state][sym] = new_state;
                state = new_state as usize;
            } else {
                state = existing as usize;
            }
        }
        if *class_code > outputs[state] {
            outputs[state] = *class_code;
        }
    }
    for &(tok, hint_bit) in &hint_tokens {
        let mut state: usize = 0;
        for &raw in tok {
            let sym: usize = class_map[raw as usize] as usize;
            let existing: u32 = trie_next[state][sym];
            if existing == 0 {
                let new_state: u32 = trie_next.len() as u32;
                trie_next.push(vec![0; stride]);
                outputs.push(DFA_CLASS_NONE);
                hints.push(0u8);
                trie_next[state][sym] = new_state;
                state = new_state as usize;
            } else {
                state = existing as usize;
            }
        }
        hints[state] |= hint_bit;
    }
    let state_count: usize = trie_next.len();
    let mut fail: Vec<usize> = vec![0; state_count];
    let mut queue: VecDeque<usize> = VecDeque::new();
    for &child_raw in trie_next[0].iter().take(stride).skip(1) {
        let child: usize = child_raw as usize;
        if child != 0 {
            queue.push_back(child);
        }
    }
    while let Some(curr) = queue.pop_front() {
        let curr_fail: usize = fail[curr];
        if outputs[curr_fail] > outputs[curr] {
            outputs[curr] = outputs[curr_fail];
        }
        hints[curr] |= hints[curr_fail];
        let mut sym: usize = 0;
        while sym < stride {
            let target: u32 = trie_next[curr][sym];
            if target != 0 {
                let child: usize = target as usize;
                fail[child] = trie_next[curr_fail][sym] as usize;
                queue.push_back(child);
            } else {
                trie_next[curr][sym] = trie_next[curr_fail][sym];
            }
            sym += 1;
        }
    }
    let mut transitions: Vec<u32> = Vec::with_capacity(state_count * stride);
    for row in &trie_next {
        for &next_raw in row {
            let next_state: usize = next_raw as usize;
            let out_bits: u32 = dfa_class_to_flag(outputs[next_state]);
            let hint_bits: u32 = u32::from(hints[next_state]) << DFA_HINT_SHIFT;
            let row_offset: u32 = (next_state * stride) as u32;
            transitions.push((row_offset | hint_bits) | out_bits);
        }
    }
    let mut root_start_lo: [u8; 16] = [0u8; 16];
    let mut root_start_hi: [u8; 16] = [1, 2, 4, 8, 16, 32, 64, 128, 0, 0, 0, 0, 0, 0, 0, 0];
    for (byte_val, &cls_u8) in class_map.iter().enumerate() {
        let cls: usize = usize::from(cls_u8);
        if transitions[cls] != 0 {
            let lo: usize = byte_val & 0x0F;
            let hi: usize = byte_val >> 4;
            if hi < 8 {
                root_start_lo[lo] |= 1u8 << hi;
            } else {
                root_start_lo[lo] = 0xFF;
                root_start_hi[hi] = 0xFF;
            }
        }
    }
    #[cfg(target_arch = "aarch64")]
    let use_teddy3: bool = {
        let mut flag: bool = true;
        for (pat, _) in patterns {
            let pb: &[u8] = pat.as_bytes();
            if pb.len() < 3 || !pb[..3].iter().all(|b: &u8| (*b).wrapping_sub(0x20) < 0x60) {
                flag = false;
                break;
            }
        }
        flag
    };
    #[cfg(all(target_arch = "x86_64", target_feature = "ssse3"))]
    let use_teddy3: bool = {
        let mut flag: bool = true;
        for (pat, _) in patterns {
            let pb: &[u8] = pat.as_bytes();
            if pb.len() < 3 || !pb[..3].iter().all(|b: &u8| (*b).wrapping_sub(0x20) < 0x60) {
                flag = false;
                break;
            }
        }
        flag
    };
    #[cfg(target_arch = "aarch64")]
    let (teddy_t0, teddy_t1, teddy_t2): ([u8; 64], [u8; 64], [u8; 64]) = {
        let mut t0: [u8; 64] = [0u8; 64];
        let mut t1: [u8; 64] = [0u8; 64];
        let mut t2: [u8; 64] = [0u8; 64];
        if use_teddy3 {
            let mut bucket: usize = 0;
            for (pat, _) in patterns {
                let pb: &[u8] = pat.as_bytes();
                let bit: u8 = 1u8 << (bucket & 7);
                t0[teddy_fold_ascii_idx(pb[0])] |= bit;
                t1[teddy_fold_ascii_idx(pb[1])] |= bit;
                t2[teddy_fold_ascii_idx(pb[2])] |= bit;
                bucket += 1;
            }
            for &(tok, _) in &hint_tokens {
                let bit: u8 = 1u8 << (bucket & 7);
                t0[teddy_fold_ascii_idx(tok[0])] |= bit;
                t1[teddy_fold_ascii_idx(tok[1])] |= bit;
                t2[teddy_fold_ascii_idx(tok[2])] |= bit;
                bucket += 1;
            }
        }
        (t0, t1, t2)
    };
    #[cfg(all(target_arch = "x86_64", target_feature = "ssse3"))]
    let [
        teddy_lo0,
        teddy_hi0,
        teddy_lo1,
        teddy_hi1,
        teddy_lo2,
        teddy_hi2,
    ]: [[u8; 16]; 6] = {
        let mut lo0: [u8; 16] = [0u8; 16];
        let mut hi0: [u8; 16] = [0u8; 16];
        let mut lo1: [u8; 16] = [0u8; 16];
        let mut hi1: [u8; 16] = [0u8; 16];
        let mut lo2: [u8; 16] = [0u8; 16];
        let mut hi2: [u8; 16] = [0u8; 16];
        if use_teddy3 {
            let mut bucket: usize = 0;
            for (pat, _) in patterns {
                let pb: &[u8] = pat.as_bytes();
                let bit: u8 = 1u8 << (bucket & 7);
                set_teddy_nibble_ci(&mut lo0, &mut hi0, pb[0], bit);
                set_teddy_nibble_ci(&mut lo1, &mut hi1, pb[1], bit);
                set_teddy_nibble_ci(&mut lo2, &mut hi2, pb[2], bit);
                bucket += 1;
            }
            for &(tok, _) in &hint_tokens {
                let bit: u8 = 1u8 << (bucket & 7);
                set_teddy_nibble_ci(&mut lo0, &mut hi0, tok[0], bit);
                set_teddy_nibble_ci(&mut lo1, &mut hi1, tok[1], bit);
                set_teddy_nibble_ci(&mut lo2, &mut hi2, tok[2], bit);
                bucket += 1;
            }
        }
        [lo0, hi0, lo1, hi1, lo2, hi2]
    };
    UaDfa {
        class_map,
        transitions: transitions.into_boxed_slice(),
        root_start_lo,
        root_start_hi,
        #[cfg(target_arch = "aarch64")]
        use_teddy3,
        #[cfg(all(target_arch = "x86_64", target_feature = "ssse3"))]
        use_teddy3,
        #[cfg(target_arch = "aarch64")]
        teddy_t0,
        #[cfg(target_arch = "aarch64")]
        teddy_t1,
        #[cfg(target_arch = "aarch64")]
        teddy_t2,
        #[cfg(all(target_arch = "x86_64", target_feature = "ssse3"))]
        teddy_lo0,
        #[cfg(all(target_arch = "x86_64", target_feature = "ssse3"))]
        teddy_hi0,
        #[cfg(all(target_arch = "x86_64", target_feature = "ssse3"))]
        teddy_lo1,
        #[cfg(all(target_arch = "x86_64", target_feature = "ssse3"))]
        teddy_hi1,
        #[cfg(all(target_arch = "x86_64", target_feature = "ssse3"))]
        teddy_lo2,
        #[cfg(all(target_arch = "x86_64", target_feature = "ssse3"))]
        teddy_hi2,
    }
}

/// Checks whether `haystack` contains ASCII-lowercase `needle` ignoring ASCII case without allocating.
///
/// # Arguments
///
/// - `&[u8]` - Raw header byte slice.
/// - `&[u8]` - Lowercase ASCII needle slice.
///
/// # Returns
///
/// - `bool` - `true` when `needle` occurs inside `haystack` case-insensitively.
#[cfg(test)]
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn contains_ascii_case_insensitive(haystack: &[u8], needle: &[u8]) -> bool {
    let n_len: usize = needle.len();
    if haystack.len() < n_len {
        return false;
    }
    let first: u8 = needle[0];
    let first_upper: u8 = first.to_ascii_uppercase();
    let limit: usize = haystack.len() - n_len;
    let mut idx: usize = 0;
    #[cfg(target_arch = "aarch64")]
    unsafe {
        let ptr: *const u8 = haystack.as_ptr();
        let v_lo: uint8x16_t = vdupq_n_u8(first);
        let v_hi: uint8x16_t = vdupq_n_u8(first_upper);
        while idx + 16 <= limit + 1 {
            let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
            let eq: uint8x16_t = vorrq_u8(vceqq_u8(chunk, v_lo), vceqq_u8(chunk, v_hi));
            if vmaxvq_u8(eq) == 0 {
                idx += 16;
                continue;
            }
            let mut nibbles: u64 = vget_lane_u64(
                vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(eq), 4)),
                0,
            );
            while nibbles != 0 {
                let lane: usize = (nibbles.trailing_zeros() as usize) >> 2;
                let pos: usize = idx + lane;
                if haystack[pos + 1..pos + n_len].eq_ignore_ascii_case(&needle[1..]) {
                    return true;
                }
                nibbles &= !(0xFu64 << (lane * 4));
            }
            idx += 16;
        }
    }
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let ptr: *const u8 = haystack.as_ptr();
        let v_lo: __m128i = _mm_set1_epi8(first as i8);
        let v_hi: __m128i = _mm_set1_epi8(first_upper as i8);
        while idx + 16 <= limit + 1 {
            let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
            let eq: __m128i =
                _mm_or_si128(_mm_cmpeq_epi8(chunk, v_lo), _mm_cmpeq_epi8(chunk, v_hi));
            let mut mask: u32 = _mm_movemask_epi8(eq) as u32;
            while mask != 0 {
                let lane: usize = mask.trailing_zeros() as usize;
                let pos: usize = idx + lane;
                if haystack[pos + 1..pos + n_len].eq_ignore_ascii_case(&needle[1..]) {
                    return true;
                }
                mask &= mask - 1;
            }
            idx += 16;
        }
    }
    while idx <= limit {
        let b: u8 = haystack[idx];
        if (b == first || b == first_upper)
            && haystack[idx + 1..idx + n_len].eq_ignore_ascii_case(&needle[1..])
        {
            return true;
        }
        idx += 1;
    }
    false
}

/// Sets the bit for `byte` inside a 256-bit prefilter mask.
///
/// # Arguments
///
/// - `&mut [u64; 4]` - Target 256-bit mask.
/// - `u8` - Byte value to set.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn mask256_set(mask: &mut [u64; 4], byte: u8) {
    mask[(byte >> 6) as usize] |= 1u64 << (byte & 63);
}

/// Tests whether the bit for `byte` is set inside a 256-bit prefilter mask.
///
/// # Arguments
///
/// - `&[u64; 4]` - 256-bit prefilter mask.
/// - `u8` - Byte value to test.
///
/// # Returns
///
/// - `bool` - `true` when the bit is set.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn mask256_has(mask: &[u64; 4], byte: u8) -> bool {
    (mask[(byte >> 6) as usize] & (1u64 << (byte & 63))) != 0
}

/// Looks up the first value of lowercase header `name` inside `headers` without allocating.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Parsed request header map (lowercase keys).
/// - `&str` - Lowercase header name.
///
/// # Returns
///
/// - `Option<&'a str>` - First value slice, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn first_header_value<'a>(headers: &'a RequestHeaders, name: &str) -> Option<&'a str> {
    headers
        .get(name)
        .and_then(|values: &VecDeque<String>| values.front())
        .map(String::as_str)
}

/// Extracts all bot-detection and optional proxy headers in a single pass on small maps.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Parsed request header map.
/// - `bool` - Whether `X-Forwarded-For` and `X-Real-IP` should also be captured.
///
/// # Returns
///
/// - `ScannedBotHeaders<'a>` - Extracted header presence flags and borrowed slices.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn scan_bot_headers<'a>(
    headers: &'a RequestHeaders,
    need_proxy: bool,
) -> ScannedBotHeaders<'a> {
    let mut out: ScannedBotHeaders<'a> = ScannedBotHeaders::default();
    if headers.is_empty() {
        return out;
    }
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        out.scanned_sec_headers = true;
        for (key, values) in headers.iter() {
            let Some(first) = values.front() else {
                continue;
            };
            match key.len() {
                6 if key.as_str() == ACCEPT => {
                    out.has_accept = true;
                }
                9 => {
                    if key.as_str() == HEADER_SEC_CH_UA {
                        out.has_sec_ch_ua = true;
                    } else if need_proxy && key.as_str() == X_REAL_IP {
                        out.x_real_ip = Some(first.as_str());
                    }
                }
                10 if key.as_str() == USER_AGENT => {
                    out.user_agent = Some(first.as_str());
                }
                14 if key.as_str() == HEADER_SEC_FETCH_MODE
                    || key.as_str() == HEADER_SEC_FETCH_SITE =>
                {
                    out.has_sec_fetch = true;
                }
                15 => {
                    if key.as_str() == ACCEPT_LANGUAGE {
                        out.has_accept_language = true;
                    } else if need_proxy && key.as_str() == X_FORWARDED_FOR {
                        out.x_forwarded_for = Some(first.as_str());
                    }
                }
                _ => {}
            }
        }
        return out;
    }
    out.user_agent = first_header_value(headers, USER_AGENT);
    out.has_accept = first_header_value(headers, ACCEPT).is_some();
    out.has_accept_language = first_header_value(headers, ACCEPT_LANGUAGE).is_some();
    if need_proxy {
        out.x_forwarded_for = first_header_value(headers, X_FORWARDED_FOR);
        out.x_real_ip = first_header_value(headers, X_REAL_IP);
    }
    out
}

/// Evaluates header-anomaly and browser-fingerprint signals in `O(1)` using scanned headers and lazy modern-browser lookups.
///
/// # Arguments
///
/// - `&Request` - Incoming HTTP request.
/// - `&ScannedBotHeaders<'_>` - Pre-scanned request header presence flags and `User-Agent`.
/// - `usize` - Maximum accepted `User-Agent` byte length.
/// - `u8` - Browser-hint bitmask collected during the single-pass `UaDfa` scan.
///
/// # Returns
///
/// - `u16` - Bitmask of triggered [`ANOMALY_*`](crate) flags.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn compute_header_anomalies_from_scan(
    request: &Request,
    scanned: &ScannedBotHeaders<'_>,
    max_ua_len: usize,
    ua_hints: u8,
) -> u16 {
    let headers: &RequestHeaders = request.get_headers();
    let mut mask: u16 = ANOMALY_NONE;
    let has_ua: bool = match scanned.user_agent {
        Some(value) if !value.trim_ascii().is_empty() => {
            if value.len() > max_ua_len {
                mask |= ANOMALY_OVERSIZED_UA;
            }
            true
        }
        _ => {
            mask |= ANOMALY_MISSING_UA;
            false
        }
    };
    if !scanned.has_accept {
        mask |= ANOMALY_MISSING_ACCEPT;
    }
    if !scanned.has_accept_language {
        mask |= ANOMALY_MISSING_ACCEPT_LANGUAGE;
    }
    if has_ua && (ua_hints & UA_HINT_MOZILLA5) != 0 {
        let is_chrome_like: bool = (ua_hints & UA_HINT_CHROME_EDGE) != 0;
        let is_modern_browser: bool = is_chrome_like || (ua_hints & UA_HINT_FIREFOX) != 0;
        if is_modern_browser {
            let has_sec_fetch: bool = if scanned.scanned_sec_headers {
                scanned.has_sec_fetch
            } else {
                first_header_value(headers, HEADER_SEC_FETCH_MODE).is_some()
                    || first_header_value(headers, HEADER_SEC_FETCH_SITE).is_some()
            };
            if !has_sec_fetch {
                mask |= ANOMALY_MISSING_SEC_FETCH;
            }
            let has_sec_ch_ua: bool = if scanned.scanned_sec_headers {
                scanned.has_sec_ch_ua
            } else {
                first_header_value(headers, HEADER_SEC_CH_UA).is_some()
            };
            if is_chrome_like && !has_sec_ch_ua {
                mask |= ANOMALY_MISSING_SEC_CH_UA;
            }
            if request.get_version().is_http1_0() {
                mask |= ANOMALY_HTTP10_MODERN_BROWSER;
            }
        }
    }
    mask
}

/// Mixes a 64-bit integer into a non-zero uniform hash via SplitMix64 avalanche.
///
/// # Arguments
///
/// - `u64` - Input word.
///
/// # Returns
///
/// - `u64` - Non-zero mixed 64-bit digest.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn mix_u64_nonzero(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(IP_MIX_MUL1);
    z = (z ^ (z >> 27)).wrapping_mul(IP_MIX_MUL2);
    (z ^ (z >> 31)).max(1)
}

/// Computes a non-zero 64-bit behavioral rate key from pre-scanned proxy headers or peer IP.
///
/// # Arguments
///
/// - `Option<SocketAddr>` - Direct TCP/QUIC peer socket address, if available.
/// - `Option<&str>` - Pre-scanned `X-Forwarded-For` header slice.
/// - `Option<&str>` - Pre-scanned `X-Real-IP` header slice.
///
/// # Returns
///
/// - `u64` - Non-zero 64-bit key digest identifying the client for rate-anomaly tracking.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn compute_client_key_hash_from_scan(
    peer_addr: Option<SocketAddr>,
    xff_opt: Option<&str>,
    real_ip_opt: Option<&str>,
) -> u64 {
    if let Some(xff) = xff_opt {
        let first: &str = match xff.find(BYTE_COMMA as char) {
            Some(idx) => xff[..idx].trim_ascii(),
            None => xff.trim_ascii(),
        };
        if !first.is_empty() {
            return XxHash3_64::oneshot(first.as_bytes()).max(1);
        }
    }
    if let Some(real_ip) = real_ip_opt {
        let trimmed: &str = real_ip.trim_ascii();
        if !trimmed.is_empty() {
            return XxHash3_64::oneshot(trimmed.as_bytes()).max(1);
        }
    }
    match peer_addr.map(|addr: SocketAddr| addr.ip()) {
        Some(IpAddr::V4(v4)) => mix_u64_nonzero(u64::from(u32::from(v4)) | (1u64 << 32)),
        Some(IpAddr::V6(v6)) => {
            let raw: u128 = u128::from(v6);
            mix_u64_nonzero((raw as u64) ^ ((raw >> 64) as u64).rotate_left(17))
        }
        None => 1,
    }
}

/// Computes a non-zero 64-bit behavioral rate key from request headers or peer IP.
///
/// # Arguments
///
/// - `Option<SocketAddr>` - Direct TCP/QUIC peer socket address, if available.
/// - `&RequestHeaders` - Request headers inspected when `trust_proxy_headers` is `true`.
/// - `bool` - Whether `X-Forwarded-For` and `X-Real-IP` may override the peer IP.
///
/// # Returns
///
/// - `u64` - Non-zero 64-bit key digest identifying the client for rate-anomaly tracking.
#[cfg(test)]
pub(crate) fn compute_client_key_hash(
    peer_addr: Option<SocketAddr>,
    headers: &RequestHeaders,
    trust_proxy_headers: bool,
) -> u64 {
    let scanned: ScannedBotHeaders<'_> = scan_bot_headers(headers, trust_proxy_headers);
    compute_client_key_hash_from_scan(peer_addr, scanned.x_forwarded_for, scanned.x_real_ip)
}

/// Finds a mutable attribute slot by `map_key`, avoiding SipHash on small attribute maps.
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
        for (k, slot) in attrs.iter_mut() {
            if k.as_str() == map_key {
                return Some(slot);
            }
        }
        return None;
    }
    attrs.get_mut(map_key)
}

/// Finds an immutable attribute reference by `map_key`, avoiding SipHash on small attribute maps.
///
/// # Arguments
///
/// - `&'a HashMap<String, ArcAnySendSync>` - Context attribute map.
/// - `&str` - Preformatted attribute map key.
///
/// # Returns
///
/// - `Option<&'a ArcAnySendSync>` - Attribute reference, if present.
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
        for (k, slot) in attrs.iter() {
            if k.as_str() == map_key {
                return Some(slot);
            }
        }
        return None;
    }
    attrs.get(map_key)
}

/// Writes a single header value into `request` under pre-lowercased `lower_name`, reusing existing slot capacity in place.
///
/// # Arguments
///
/// - `&mut Request` - Mutable Hyperlane request.
/// - `&str` - Pre-lowercased header name.
/// - `&str` - Header value.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_request_header_lower_reused(
    request: &mut Request,
    lower_name: &str,
    value: &str,
) {
    let headers: &mut RequestHeaders = request.get_mut_headers();
    if let Some(existing) = headers.get_mut(lower_name) {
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
    let mut values: VecDeque<String> = VecDeque::with_capacity(1);
    values.push_back(value.to_owned());
    headers.insert(lower_name.to_owned(), values);
}

/// Writes a single header value into `request` under lowercase `name`.
///
/// # Arguments
///
/// - `&mut Request` - Mutable Hyperlane request.
/// - `&str` - Header name (lowercased in place).
/// - `&str` - Header value.
#[cfg(test)]
pub(crate) fn set_request_header(request: &mut Request, name: &str, value: &str) {
    set_request_header_lower_reused(request, &name.to_ascii_lowercase(), value);
}

/// Returns the static decimal ASCII label for a clamped risk score (`0..=100`).
///
/// # Arguments
///
/// - `u16` - Risk score value.
///
/// # Returns
///
/// - `&'static str` - Precomputed decimal ASCII label.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn score_label(value: u16) -> &'static str {
    SCORE_LABELS[usize::from(value.min(MAX_RISK_SCORE))]
}

/// Formats a `u16` score (`0..=100`) into a caller stack buffer without heap allocation.
///
/// # Arguments
///
/// - `u16` - Risk score value.
/// - `&mut [u8; 8]` - Destination stack byte buffer.
///
/// # Returns
///
/// - `&str` - Borrowed decimal ASCII slice.
#[cfg(test)]
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn format_score_stack(mut value: u16, buf: &mut [u8; 8]) -> &str {
    if value == 0 {
        buf[0] = BYTE_ZERO;
        // SAFETY: `BYTE_ZERO` is valid ASCII UTF-8.
        return unsafe { from_utf8_unchecked(&buf[..1]) };
    }
    let mut pos: usize = buf.len();
    while value > 0 {
        pos -= 1;
        buf[pos] = BYTE_ZERO + (value % 10) as u8;
        value /= 10;
    }
    // SAFETY: Every written byte in `pos..buf.len()` is an ASCII digit (`'0'..='9'`).
    unsafe { from_utf8_unchecked(&buf[pos..]) }
}

/// Formats a `u16` anomaly bitmask as `0xNNNN` into a caller stack buffer without heap allocation.
///
/// # Arguments
///
/// - `u16` - Anomaly bitmask value.
/// - `&mut [u8; 6]` - Destination stack byte buffer.
///
/// # Returns
///
/// - `&str` - Borrowed `0xNNNN` lowercase hexadecimal ASCII slice.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn format_anomalies_stack(mask: u16, buf: &mut [u8; 6]) -> &str {
    buf[0] = HEX_PREFIX_BYTES[0];
    buf[1] = HEX_PREFIX_BYTES[1];
    buf[2] = HEX_DIGITS[((mask >> 12) & 0x0f) as usize];
    buf[3] = HEX_DIGITS[((mask >> 8) & 0x0f) as usize];
    buf[4] = HEX_DIGITS[((mask >> 4) & 0x0f) as usize];
    buf[5] = HEX_DIGITS[(mask & 0x0f) as usize];
    // SAFETY: Prefix `"0x"` and all entries of `HEX_DIGITS` are valid ASCII UTF-8.
    unsafe { from_utf8_unchecked(&buf[..6]) }
}

/// Pre-builds frozen HTTP/1.1 full and `HEAD`-only wire buffers for a rejection response.
///
/// # Arguments
///
/// - `HttpStatus` - Rejection HTTP status code (`403 Forbidden` or `429 Too Many Requests`).
/// - `&str` - Validated `Content-Type` header value.
/// - `&[u8]` - Rejection response body bytes.
/// - `Option<&str>` - Optional `Retry-After` seconds value (emitted on `429`).
///
/// # Returns
///
/// - `FrozenWirePair` - `(full_wire, head_wire)` pre-serialized HTTP/1.1 responses.
pub(crate) fn build_frozen_reject_wires(
    status: HttpStatus,
    content_type: &str,
    body: &[u8],
    retry_after: Option<&str>,
) -> FrozenWirePair {
    let mut full_resp: Response = Response::default();
    full_resp
        .set_status_code(status.code())
        .set_header(CONTENT_TYPE, content_type)
        .set_body(body);
    if let Some(retry) = retry_after {
        full_resp.set_header(RETRY_AFTER, retry);
    }
    let full_wire: Vec<u8> = full_resp.build();
    let head_wire: Vec<u8> = full_resp.build_head();
    (full_wire, head_wire)
}
