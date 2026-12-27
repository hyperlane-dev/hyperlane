use super::*;

/// Returns the calling thread's stable cache-line-isolated telemetry stripe index.
///
/// # Returns
///
/// - `usize` - Stripe index in `0..TELEMETRY_STRIPE_COUNT`.
#[inline(always)]
pub(crate) fn select_telemetry_stripe() -> usize {
    TELEMETRY_STRIPE_INDEX.with(|idx: &usize| *idx)
}

/// Checks whether a byte slice contains any ASCII control byte (`< 0x20` or `0x7F`) using 16-byte SIMD/SWAR.
///
/// Rejects `\r`, `\n`, NUL, and all C0/DEL control bytes to prevent HTTP header injection at compile time.
///
/// # Arguments
///
/// - `&[u8]` - Candidate byte slice to scan.
///
/// # Returns
///
/// - `bool` - `true` when any forbidden control byte is present.
#[inline(always)]
pub(crate) fn contains_ctl_simd(bytes: &[u8]) -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        let mut idx: usize = 0;
        let len: usize = bytes.len();
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let vspace: uint8x16_t = vdupq_n_u8(ASCII_SPACE);
            let vdel: uint8x16_t = vdupq_n_u8(ASCII_DEL);
            while idx + 16 <= len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let bad: uint8x16_t = vorrq_u8(vcltq_u8(chunk, vspace), vceqq_u8(chunk, vdel));
                if vmaxvq_u8(bad) != 0 {
                    return true;
                }
                idx += 16;
            }
        }
        for &byte in &bytes[idx..] {
            if byte < ASCII_SPACE || byte == ASCII_DEL {
                return true;
            }
        }
        false
    }
    #[cfg(target_arch = "x86_64")]
    {
        let mut idx: usize = 0;
        let len: usize = bytes.len();
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let vzero: __m128i = _mm_set1_epi8(0);
            let vspace: __m128i = _mm_set1_epi8(ASCII_SPACE as i8);
            let vdel: __m128i = _mm_set1_epi8(ASCII_DEL as i8);
            while idx + 16 <= len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let is_low_ctl: __m128i =
                    _mm_andnot_si128(_mm_cmplt_epi8(chunk, vzero), _mm_cmplt_epi8(chunk, vspace));
                let is_del: __m128i = _mm_cmpeq_epi8(chunk, vdel);
                let bad: i32 = _mm_movemask_epi8(_mm_or_si128(is_low_ctl, is_del));
                if bad != 0 {
                    return true;
                }
                idx += 16;
            }
        }
        for &byte in &bytes[idx..] {
            if byte < ASCII_SPACE || byte == ASCII_DEL {
                return true;
            }
        }
        false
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
        for &byte in tail {
            if byte < ASCII_SPACE || byte == ASCII_DEL {
                return true;
            }
        }
        false
    }
}

/// Validates an RFC 8288 link target URI against empty values, whitespace, angle brackets, and control bytes.
///
/// # Arguments
///
/// - `&str` - Candidate URI string.
///
/// # Returns
///
/// - `bool` - `true` when safe for embedding inside `<...>`.
#[inline]
pub(crate) fn is_valid_link_uri(uri: &str) -> bool {
    let bytes: &[u8] = uri.as_bytes();
    if bytes.is_empty() || contains_ctl_simd(bytes) {
        return false;
    }
    for &byte in bytes {
        if byte == ASCII_SPACE || byte == BYTE_LT || byte == BYTE_GT {
            return false;
        }
    }
    true
}

/// Validates an RFC 8288 quoted parameter value (`type`, `imagesrcset`, `imagesizes`) against CTL, `"`, and `\`.
///
/// # Arguments
///
/// - `&str` - Candidate parameter string.
///
/// # Returns
///
/// - `bool` - `true` when non-empty and safe for embedding inside `"..."`.
#[inline]
pub(crate) fn is_valid_quoted_param(value: &str) -> bool {
    let bytes: &[u8] = value.as_bytes();
    if bytes.is_empty() || contains_ctl_simd(bytes) {
        return false;
    }
    for &byte in bytes {
        if byte == BYTE_QUOTE || byte == BYTE_BACKSLASH {
            return false;
        }
    }
    true
}

/// Validates and normalizes a route path or prefix (must start with `/`, trimming redundant trailing `/` except root).
///
/// # Arguments
///
/// - `&str` - Raw path configured by the caller.
///
/// # Returns
///
/// - `Result<String, EarlyHintsError>` - Normalized path or [`EarlyHintsError::InvalidPath`].
pub(crate) fn normalize_route_path(raw: &str) -> Result<String, EarlyHintsError> {
    let bytes: &[u8] = raw.as_bytes();
    if bytes.is_empty() || bytes[0] != BYTE_SLASH || contains_ctl_simd(bytes) {
        return Err(EarlyHintsError::InvalidPath);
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

/// Validates and serializes a single [`EarlyHintLink`] into an RFC 8288 `Link` header value string.
///
/// # Arguments
///
/// - `&EarlyHintLink` - Structured link hint definition.
///
/// # Returns
///
/// - `Result<String, EarlyHintsError>` - Serialized RFC 8288 header value or validation error.
pub(crate) fn serialize_link_header(link: &EarlyHintLink) -> Result<String, EarlyHintsError> {
    if !is_valid_link_uri(link.get_uri()) {
        return Err(EarlyHintsError::InvalidUri);
    }
    if let Some(media) = link.try_get_media_type()
        && !is_valid_quoted_param(media)
    {
        return Err(EarlyHintsError::InvalidParameter);
    }
    if let Some(srcset) = link.try_get_imagesrcset()
        && !is_valid_quoted_param(srcset)
    {
        return Err(EarlyHintsError::InvalidParameter);
    }
    if let Some(sizes) = link.try_get_imagesizes()
        && !is_valid_quoted_param(sizes)
    {
        return Err(EarlyHintsError::InvalidParameter);
    }
    let mut out: String = String::with_capacity(link.get_uri().len() + 48);
    out.push_str(OPEN_ANGLE);
    out.push_str(link.get_uri());
    out.push_str(ATTR_REL_PREFIX);
    out.push_str(link.get_rel().as_str());
    if let Some(as_dest) = link.try_get_as_type() {
        out.push_str(ATTR_AS_PREFIX);
        out.push_str(as_dest.as_str());
    }
    if let Some(cors) = link.try_get_crossorigin() {
        out.push_str(cors.as_attr());
    }
    if let Some(priority) = link.try_get_fetchpriority() {
        out.push_str(priority.as_attr());
    }
    if link.get_nopush() {
        out.push_str(ATTR_NOPUSH);
    }
    if let Some(media) = link.try_get_media_type() {
        out.push_str(ATTR_TYPE_PREFIX);
        out.push_str(media);
        out.push_str(QUOTE_STR);
    }
    if let Some(srcset) = link.try_get_imagesrcset() {
        out.push_str(ATTR_IMAGESRCSET_PREFIX);
        out.push_str(srcset);
        out.push_str(QUOTE_STR);
    }
    if let Some(sizes) = link.try_get_imagesizes() {
        out.push_str(ATTR_IMAGESIZES_PREFIX);
        out.push_str(sizes);
        out.push_str(QUOTE_STR);
    }
    Ok(out)
}

/// Compiles one [`EarlyHintsRule`] into frozen HTTP/1.1 `103` wire bytes and structured `Link` values.
///
/// # Arguments
///
/// - `&EarlyHintsRule` - User-configured rule to validate and compile.
/// - `usize` - Maximum number of links allowed per rule.
/// - `usize` - Assigned rule index used to derive its deduplication bit.
///
/// # Returns
///
/// - `Result<CompiledHintRule, EarlyHintsError>` - Compiled immutable hint rule or validation error.
pub(crate) fn compile_hint_rule(
    rule: &EarlyHintsRule,
    max_links: usize,
    rule_idx: usize,
) -> Result<CompiledHintRule, EarlyHintsError> {
    let links: &Vec<EarlyHintLink> = rule.get_links();
    if links.is_empty() {
        return Err(EarlyHintsError::EmptyLinks);
    }
    if links.len() > max_links {
        return Err(EarlyHintsError::TooManyLinks);
    }
    let mut link_headers: Vec<String> = Vec::with_capacity(links.len());
    let mut wire_len: usize = WIRE_103_STATUS_LINE.len() + CRLF.len();
    for link in links {
        let serialized: String = serialize_link_header(link)?;
        wire_len += WIRE_LINK_PREFIX.len() + serialized.len() + CRLF.len();
        link_headers.push(serialized);
    }
    let mut wire_103: Vec<u8> = Vec::with_capacity(wire_len);
    wire_103.extend_from_slice(WIRE_103_STATUS_LINE.as_bytes());
    for header in &link_headers {
        wire_103.extend_from_slice(WIRE_LINK_PREFIX.as_bytes());
        wire_103.extend_from_slice(header.as_bytes());
        wire_103.extend_from_slice(CRLF.as_bytes());
    }
    wire_103.extend_from_slice(CRLF.as_bytes());
    let link_count: u64 = link_headers.len() as u64;
    let rule_bit: u64 = 1u64 << (rule_idx & 63);
    Ok(CompiledHintRule {
        wire_103: Arc::from(wire_103),
        link_headers,
        rule_bit,
        link_count,
        emitted_bit_arc: Arc::new(rule_bit),
        matched_rule_arc: Arc::new(rule_idx),
    })
}

/// Inserts a normalized segment-bounded prefix path into the flat prefix trie.
///
/// # Arguments
///
/// - `&mut Vec<PrefixTrieNode>` - Arena of prefix trie nodes (node `0` is root).
/// - `&str` - Normalized prefix path starting with `/`.
/// - `usize` - Compiled rule index to attach at the terminal segment.
///
/// # Returns
///
/// - `Result<(), EarlyHintsError>` - `Ok(())` or [`EarlyHintsError::DuplicateRoute`].
pub(crate) fn insert_prefix_trie(
    nodes: &mut Vec<PrefixTrieNode>,
    path: &str,
    rule_idx: usize,
) -> Result<(), EarlyHintsError> {
    let mut cursor: usize = 0;
    if path != ROOT_PATH {
        for segment in path[1..].split('/') {
            let existing: Option<usize> = nodes[cursor].children.get(segment).copied();
            cursor = match existing {
                Some(next) => next,
                None => {
                    let next_idx: usize = nodes.len();
                    nodes.push(PrefixTrieNode::default());
                    nodes[cursor].children.insert(segment.to_owned(), next_idx);
                    if nodes[cursor].children.len() <= PREFIX_SMALL_CHILDREN_MAX {
                        nodes[cursor]
                            .small_children
                            .push((Box::from(segment), next_idx));
                    } else {
                        nodes[cursor].small_children.clear();
                    }
                    next_idx
                }
            };
        }
    }
    if nodes[cursor].rule_idx.is_some() {
        return Err(EarlyHintsError::DuplicateRoute);
    }
    nodes[cursor].rule_idx = Some(rule_idx);
    Ok(())
}

/// Finds the longest segment-bounded prefix match for `path` in the compiled trie.
///
/// # Arguments
///
/// - `&[PrefixTrieNode]` - Flat arena of compiled prefix trie nodes.
/// - `&str` - Incoming request path.
///
/// # Returns
///
/// - `Option<usize>` - Matched compiled rule index, if any.
#[inline]
pub(crate) fn match_prefix_trie(nodes: &[PrefixTrieNode], path: &str) -> Option<usize> {
    let mut cursor: usize = 0;
    let mut best: Option<usize> = nodes[0].rule_idx;
    let bytes: &[u8] = path.as_bytes();
    if bytes.is_empty() || bytes[0] != BYTE_SLASH {
        return None;
    }
    if bytes.len() == 1 {
        return best;
    }
    for segment in path[1..].split('/') {
        if segment.is_empty() {
            break;
        }
        let node: &PrefixTrieNode = &nodes[cursor];
        let next_child: Option<usize> = if !node.small_children.is_empty() {
            let sb: &[u8] = segment.as_bytes();
            let slen: usize = sb.len();
            let mut found: Option<usize> = None;
            for (k, child_idx) in &node.small_children {
                let kb: &[u8] = k.as_bytes();
                if kb.len() == slen && kb == sb {
                    found = Some(*child_idx);
                    break;
                }
            }
            found
        } else {
            node.children.get(segment).copied()
        };
        let Some(next) = next_child else {
            break;
        };
        cursor = next;
        if let Some(found) = nodes[cursor].rule_idx {
            best = Some(found);
        }
    }
    best
}

/// Inserts or updates a [`Context`] attribute reusing the existing key slot on keep-alive connections.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `&str` - Preformatted `Context` attributes map key.
/// - `ArcAnySendSync` - Shared attribute payload.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_attr_reusing_slot(ctx: &mut Context, map_key: &str, value: ArcAnySendSync) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let existing_slot: Option<&mut ArcAnySendSync> = if attrs.is_empty() {
        None
    } else if attrs.capacity() <= SMALL_MAP_CAPACITY_LIMIT {
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| k.as_str() == map_key)
            .map(|(_, v): (&String, &mut ArcAnySendSync)| v)
    } else {
        attrs.get_mut(map_key)
    };
    if let Some(slot) = existing_slot {
        *slot = value;
    } else {
        let _: Option<ArcAnySendSync> = attrs.insert(map_key.to_owned(), value);
    }
}

/// Looks up an attribute slot in `ctx` avoiding SipHash on compact attribute maps.
///
/// # Arguments
///
/// - `&'a Context` - Active Hyperlane request context.
/// - `&str` - Preformatted `Context` attribute map key.
///
/// # Returns
///
/// - `Option<&'a ArcAnySendSync>` - Borrowed attribute handle when present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_attr_ref<'a>(ctx: &'a Context, map_key: &str) -> Option<&'a ArcAnySendSync> {
    let attrs: &'a HashMap<String, ArcAnySendSync> = ctx.get_attributes();
    if attrs.is_empty() {
        return None;
    }
    if attrs.capacity() <= SMALL_MAP_CAPACITY_LIMIT {
        for (k, v) in attrs.iter() {
            if k.as_str() == map_key {
                return Some(v);
            }
        }
        return None;
    }
    attrs.get(map_key)
}

/// Finds the first index of `needle` inside `bytes` using overlapping-tail 16-byte NEON/SSE2 or scalar scan.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
/// - `u8` - Target byte.
///
/// # Returns
///
/// - `Option<usize>` - Byte offset of the first match, or `None`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_byte_simd(bytes: &[u8], needle: u8) -> Option<usize> {
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: NEON is mandatory on aarch64 and every 16-byte load lies within `0..len`.
            unsafe {
                let vneedle: uint8x16_t = vdupq_n_u8(needle);
                let mut idx: usize = 0;
                while idx + 16 < len {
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
                let tail_start: usize = len - 16;
                let tail: uint8x16_t = vld1q_u8(ptr.add(tail_start));
                let eq_tail: uint8x16_t = vceqq_u8(tail, vneedle);
                if vmaxvq_u8(eq_tail) != 0 {
                    let nibbles: u64 = vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(eq_tail), 4)),
                        0,
                    );
                    return Some(tail_start + ((nibbles.trailing_zeros() as usize) >> 2));
                }
                return None;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: SSE2 is mandatory on x86_64 and every unaligned 16-byte load lies within `0..len`.
            unsafe {
                let vneedle: __m128i = _mm_set1_epi8(needle as i8);
                let mut idx: usize = 0;
                while idx + 16 < len {
                    let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                    let mask: i32 = _mm_movemask_epi8(_mm_cmpeq_epi8(chunk, vneedle));
                    if mask != 0 {
                        return Some(idx + (mask.trailing_zeros() as usize));
                    }
                    idx += 16;
                }
                let tail_start: usize = len - 16;
                let tail: __m128i = _mm_loadu_si128(ptr.add(tail_start).cast::<__m128i>());
                let mask: i32 = _mm_movemask_epi8(_mm_cmpeq_epi8(tail, vneedle));
                if mask != 0 {
                    return Some(tail_start + (mask.trailing_zeros() as usize));
                }
                return None;
            }
        }
    }
    bytes.iter().position(|&b: &u8| b == needle)
}

/// Finds whether lowercase `needle` occurs inside already-lowercased `haystack` using SIMD first-byte scanning.
///
/// # Arguments
///
/// - `&[u8]` - Already ASCII-lowercased haystack bytes.
/// - `&[u8]` - Non-empty lowercase ASCII needle bytes.
///
/// # Returns
///
/// - `bool` - `true` when `needle` occurs anywhere inside `haystack`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn contains_lower_simd(haystack: &[u8], needle: &[u8]) -> bool {
    let n_len: usize = needle.len();
    if haystack.len() < n_len {
        return false;
    }
    let first: u8 = needle[0];
    let last_offset: usize = n_len - 1;
    let last: u8 = needle[last_offset];
    let limit: usize = haystack.len() - n_len;
    let mut pos: usize = 0;
    while pos <= limit {
        let Some(rel) = find_byte_simd(&haystack[pos..=limit], first) else {
            return false;
        };
        let idx: usize = pos + rel;
        if haystack[idx + last_offset] == last && &haystack[idx..idx + n_len] == needle {
            return true;
        }
        pos = idx + 1;
    }
    false
}

/// Converts ASCII uppercase letters in `src` to lowercase into `dst` using 16-byte NEON/SSE2.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice with `src.len() <= BOT_UA_STACK_CAP`.
/// - `&'a mut [MaybeUninit<u8>; BOT_UA_STACK_CAP]` - Uninitialized stack output buffer.
///
/// # Returns
///
/// - `&'a [u8]` - Borrowed lowercased byte slice backed by `dst`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn lowercase_ascii_into<'a>(
    src: &[u8],
    dst: &'a mut [MaybeUninit<u8>; BOT_UA_STACK_CAP],
) -> &'a [u8] {
    let len: usize = src.len();
    let src_ptr: *const u8 = src.as_ptr();
    let dst_ptr: *mut u8 = dst.as_mut_ptr().cast::<u8>();
    let mut idx: usize = 0;
    #[cfg(target_arch = "aarch64")]
    // SAFETY: NEON is mandatory on aarch64 and every 16-byte load/store lies within `0..len`.
    unsafe {
        let va: uint8x16_t = vdupq_n_u8(BYTE_UPPER_A);
        let vz: uint8x16_t = vdupq_n_u8(BYTE_UPPER_Z);
        let vbit: uint8x16_t = vdupq_n_u8(BYTE_CASE_BIT);
        while idx + 16 <= len {
            let chunk: uint8x16_t = vld1q_u8(src_ptr.add(idx));
            let is_upper: uint8x16_t = vandq_u8(vcgeq_u8(chunk, va), vcleq_u8(chunk, vz));
            let lowered: uint8x16_t = vaddq_u8(chunk, vandq_u8(is_upper, vbit));
            vst1q_u8(dst_ptr.add(idx), lowered);
            idx += 16;
        }
    }
    #[cfg(target_arch = "x86_64")]
    // SAFETY: SSE2 is mandatory on x86_64 and every unaligned 16-byte load/store lies within `0..len`.
    unsafe {
        let va_m1: __m128i = _mm_set1_epi8((BYTE_UPPER_A - 1) as i8);
        let vz_p1: __m128i = _mm_set1_epi8((BYTE_UPPER_Z + 1) as i8);
        let vbit: __m128i = _mm_set1_epi8(BYTE_CASE_BIT as i8);
        while idx + 16 <= len {
            let chunk: __m128i = _mm_loadu_si128(src_ptr.add(idx).cast::<__m128i>());
            let is_upper: __m128i =
                _mm_and_si128(_mm_cmpgt_epi8(chunk, va_m1), _mm_cmplt_epi8(chunk, vz_p1));
            let lowered: __m128i = _mm_add_epi8(chunk, _mm_and_si128(is_upper, vbit));
            _mm_storeu_si128(dst_ptr.add(idx).cast::<__m128i>(), lowered);
            idx += 16;
        }
    }
    // SAFETY: All remaining bytes in `idx..len` are written into `dst` within `0..len <= BOT_UA_STACK_CAP`.
    unsafe {
        while idx < len {
            dst_ptr
                .add(idx)
                .write((*src_ptr.add(idx)).to_ascii_lowercase());
            idx += 1;
        }
        from_raw_parts(dst_ptr.cast_const(), len)
    }
}

/// Performs a zero-allocation ASCII case-insensitive substring search accelerated by 16-byte SIMD.
///
/// # Arguments
///
/// - `&[u8]` - Haystack byte slice.
/// - `&[u8]` - Lowercase ASCII needle byte slice.
///
/// # Returns
///
/// - `bool` - `true` when `needle` appears anywhere inside `haystack` ignoring ASCII case.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn contains_ascii_ignore_case(haystack: &[u8], needle: &[u8]) -> bool {
    let n_len: usize = needle.len();
    if n_len == 0 || haystack.len() < n_len {
        return false;
    }
    if haystack.len() <= BOT_UA_STACK_CAP {
        let mut stack: [MaybeUninit<u8>; BOT_UA_STACK_CAP] =
            [const { MaybeUninit::uninit() }; BOT_UA_STACK_CAP];
        let lowered: &[u8] = lowercase_ascii_into(haystack, &mut stack);
        return contains_lower_simd(lowered, needle);
    }
    let first: u8 = needle[0];
    let limit: usize = haystack.len() - n_len;
    let mut idx: usize = 0;
    while idx <= limit {
        if haystack[idx].to_ascii_lowercase() == first
            && haystack[idx..idx + n_len].eq_ignore_ascii_case(needle)
        {
            return true;
        }
        idx += 1;
    }
    false
}

/// Evaluates `Accept` values slice for `text/html` (or `*/*` when enabled).
///
/// # Arguments
///
/// - `Option<&VecDeque<String>>` - Borrowed `Accept` header values, if present.
/// - `bool` - Whether `*/*` wildcard satisfies HTML acceptance.
///
/// # Returns
///
/// - `bool` - `true` when HTML acceptance is satisfied.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn accepts_html_values(values: Option<&VecDeque<String>>, allow_wildcard: bool) -> bool {
    let Some(values) = values else {
        return false;
    };
    for value in values {
        let bytes: &[u8] = value.as_bytes();
        if bytes.starts_with(MIME_TEXT_HTML) {
            return true;
        }
        if bytes.len() <= BOT_UA_STACK_CAP {
            let mut stack: [MaybeUninit<u8>; BOT_UA_STACK_CAP] =
                [const { MaybeUninit::uninit() }; BOT_UA_STACK_CAP];
            let lowered: &[u8] = lowercase_ascii_into(bytes, &mut stack);
            if contains_lower_simd(lowered, MIME_TEXT_HTML)
                || (allow_wildcard && contains_lower_simd(lowered, MIME_WILDCARD))
            {
                return true;
            }
        } else if contains_ascii_ignore_case(bytes, MIME_TEXT_HTML)
            || (allow_wildcard && contains_ascii_ignore_case(bytes, MIME_WILDCARD))
        {
            return true;
        }
    }
    false
}

/// Stashes a pending HTTP/1.1 `103` wire rule index in `ctx`, reusing any unique keep-alive slot in place.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `usize` - Matched compiled rule index awaiting wire flush.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn stash_pending_wire_rule(ctx: &mut Context, rule_idx: usize) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let existing_slot: Option<&mut ArcAnySendSync> = if attrs.is_empty() {
        None
    } else if attrs.capacity() <= SMALL_MAP_CAPACITY_LIMIT {
        let mut found: Option<&mut ArcAnySendSync> = None;
        for (k, v) in attrs.iter_mut() {
            if k.as_str() == ATTR_MAP_KEY_PENDING_WIRE {
                found = Some(v);
                break;
            }
        }
        found
    } else {
        attrs.get_mut(ATTR_MAP_KEY_PENDING_WIRE)
    };
    if let Some(slot) = existing_slot
        && let Some(any_mut) = Arc::get_mut(slot)
        && let Some(pending) = any_mut.downcast_mut::<PendingWireRule>()
    {
        pending.rule_idx = Some(rule_idx);
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(
        ATTR_MAP_KEY_PENDING_WIRE.to_owned(),
        Arc::new(PendingWireRule {
            rule_idx: Some(rule_idx),
        }),
    );
}

/// Consumes any staged pending HTTP/1.1 `103` wire rule index from `ctx`, retaining the slot for keep-alive reuse.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
///
/// # Returns
///
/// - `Option<usize>` - Staged rule index, if pending.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn take_pending_wire_rule(ctx: &mut Context) -> Option<usize> {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if attrs.is_empty() {
        return None;
    }
    let slot: &mut ArcAnySendSync = if attrs.capacity() <= SMALL_MAP_CAPACITY_LIMIT {
        let mut found: Option<&mut ArcAnySendSync> = None;
        for (k, v) in attrs.iter_mut() {
            if k.as_str() == ATTR_MAP_KEY_PENDING_WIRE {
                found = Some(v);
                break;
            }
        }
        found?
    } else {
        attrs.get_mut(ATTR_MAP_KEY_PENDING_WIRE)?
    };
    if let Some(any_mut) = Arc::get_mut(slot)
        && let Some(pending) = any_mut.downcast_mut::<PendingWireRule>()
    {
        return pending.rule_idx.take();
    }
    None
}

/// Appends all RFC 8288 `Link` header values onto `response` with a single header-map lookup.
///
/// # Arguments
///
/// - `&mut ResponseHeaders` - Mutable HTTP response headers map.
/// - `&[String]` - Pre-formatted `Link` header values to append.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn append_response_links_batch(headers: &mut ResponseHeaders, links: &[String]) {
    if headers.capacity() <= SMALL_MAP_CAPACITY_LIMIT {
        for (k, deque) in headers.iter_mut() {
            if k.as_str() == LINK_HEADER {
                deque.reserve(links.len());
                for link in links {
                    deque.push_back(link.clone());
                }
                return;
            }
        }
    } else if let Some(deque) = headers.get_mut(LINK_HEADER) {
        deque.reserve(links.len());
        for link in links {
            deque.push_back(link.clone());
        }
        return;
    }
    let mut deque: VecDeque<String> = VecDeque::with_capacity(links.len());
    for link in links {
        deque.push_back(link.clone());
    }
    let _: Option<VecDeque<String>> = headers.insert(LINK_HEADER.to_owned(), deque);
}

/// Evaluates `Sec-Fetch-Dest` values slice for document navigation eligibility using O(1) word compare.
///
/// # Arguments
///
/// - `Option<&VecDeque<String>>` - Borrowed `Sec-Fetch-Dest` header values, if present.
///
/// # Returns
///
/// - `bool` - `true` when absent or equal to `document`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn is_document_fetch_dest_values(values: Option<&VecDeque<String>>) -> bool {
    let Some(values) = values else {
        return true;
    };
    for value in values {
        let trimmed: &[u8] = value.as_bytes().trim_ascii();
        if trimmed.len() != 8 {
            return false;
        }
        // SAFETY: `trimmed.len() == 8`, so an unaligned 8-byte load is in bounds.
        let word: u64 =
            unsafe { trimmed.as_ptr().cast::<u64>().read_unaligned() } | ASCII_CASE_MASK_U64;
        if word != WORD_DOCUMENT_U64 {
            return false;
        }
    }
    true
}

/// Evaluates `X-Requested-With` values slice for `XMLHttpRequest` using O(1) word compares.
///
/// # Arguments
///
/// - `Option<&VecDeque<String>>` - Borrowed `X-Requested-With` header values, if present.
///
/// # Returns
///
/// - `bool` - `true` when marked as an XHR subrequest.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn is_xhr_values(values: Option<&VecDeque<String>>) -> bool {
    let Some(values) = values else {
        return false;
    };
    for value in values {
        let trimmed: &[u8] = value.as_bytes().trim_ascii();
        if trimmed.len() == 14 {
            let ptr: *const u8 = trimmed.as_ptr();
            // SAFETY: `trimmed.len() == 14`, so offsets 0..8 and 6..14 are in bounds.
            let w0: u64 = unsafe { ptr.cast::<u64>().read_unaligned() } | ASCII_CASE_MASK_U64;
            let w1: u64 =
                unsafe { ptr.add(6).cast::<u64>().read_unaligned() } | ASCII_CASE_MASK_U64;
            if w0 == WORD_XMLHTTPR_U64 && w1 == WORD_PREQUEST_U64 {
                return true;
            }
        }
    }
    false
}

/// Extracts `(Accept, Sec-Fetch-Dest, X-Requested-With, User-Agent)` in a single length-dispatched pass for compact maps.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Incoming request header map.
///
/// # Returns
///
/// - `GatingHeaders<'a>` - Borrowed gating header queues.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn extract_gating_headers<'a>(headers: &'a RequestHeaders) -> GatingHeaders<'a> {
    if headers.is_empty() {
        return GatingHeaders {
            accept: None,
            dest: None,
            xhr: None,
            ua: None,
        };
    }
    if headers.capacity() <= SMALL_MAP_CAPACITY_LIMIT {
        let mut accept: Option<&'a VecDeque<String>> = None;
        let mut dest: Option<&'a VecDeque<String>> = None;
        let mut xhr: Option<&'a VecDeque<String>> = None;
        let mut ua: Option<&'a VecDeque<String>> = None;
        for (k, v) in headers.iter() {
            match k.len() {
                LEN_ACCEPT_HEADER if k.as_str() == ACCEPT => accept = Some(v),
                LEN_USER_AGENT_HEADER if k.as_str() == USER_AGENT => ua = Some(v),
                LEN_SEC_FETCH_DEST_HEADER if k.as_str() == SEC_FETCH_DEST_HEADER => dest = Some(v),
                LEN_X_REQUESTED_WITH_HEADER if k.as_str() == X_REQUESTED_WITH_HEADER => {
                    xhr = Some(v);
                }
                _ => {}
            }
        }
        return GatingHeaders {
            accept,
            dest,
            xhr,
            ua,
        };
    }
    GatingHeaders {
        accept: headers.get(ACCEPT),
        dest: headers.get(SEC_FETCH_DEST_HEADER),
        xhr: headers.get(X_REQUESTED_WITH_HEADER),
        ua: headers.get(USER_AGENT),
    }
}

/// Builds a 2-byte NEON Teddy prefilter when every bot token has at least 2 bytes.
///
/// # Arguments
///
/// - `&[String]` - Normalized lowercase bot tokens.
///
/// # Returns
///
/// - `Option<BotTeddyFilter>` - Compiled nibble-mask prefilter, or `None` when inapplicable.
#[cfg(target_arch = "aarch64")]
pub(crate) fn compile_bot_teddy(bot_tokens: &[String]) -> Option<BotTeddyFilter> {
    if bot_tokens.is_empty() || bot_tokens.iter().any(|t: &String| t.len() < 2) {
        return None;
    }
    let mut lo0: [u8; 16] = [0u8; 16];
    let mut hi0: [u8; 16] = [0u8; 16];
    let mut lo1: [u8; 16] = [0u8; 16];
    let mut hi1: [u8; 16] = [0u8; 16];
    for (idx, tok) in bot_tokens.iter().enumerate() {
        let bit: u8 = 1u8 << (idx & 7);
        let b: &[u8] = tok.as_bytes();
        lo0[(b[0] & 0x0F) as usize] |= bit;
        hi0[(b[0] >> 4) as usize] |= bit;
        lo1[(b[1] & 0x0F) as usize] |= bit;
        hi1[(b[1] >> 4) as usize] |= bit;
    }
    Some(BotTeddyFilter { lo0, hi0, lo1, hi1 })
}

/// Checks whether already-lowercased `haystack` contains any token in `bot_tokens` using 2-byte NEON Teddy.
///
/// # Arguments
///
/// - `&[u8]` - Already-lowercased User-Agent bytes.
/// - `&[String]` - Normalized lowercase bot tokens (each `len >= 2`).
/// - `&BotTeddyFilter` - Precomputed nibble-mask filter.
///
/// # Returns
///
/// - `bool` - `true` when any bot token matches.
#[cfg(target_arch = "aarch64")]
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
fn contains_any_bot_teddy_neon(
    haystack: &[u8],
    bot_tokens: &[String],
    teddy: &BotTeddyFilter,
) -> bool {
    let len: usize = haystack.len();
    if len < 17 {
        for token in bot_tokens {
            if contains_lower_simd(haystack, token.as_bytes()) {
                return true;
            }
        }
        return false;
    }
    let ptr: *const u8 = haystack.as_ptr();
    // SAFETY: NEON is mandatory on `aarch64`; `idx + 17 <= len` guarantees both `idx..idx+16` and `idx+1..idx+17` are in bounds.
    unsafe {
        let vlo0: uint8x16_t = vld1q_u8(teddy.lo0.as_ptr());
        let vhi0: uint8x16_t = vld1q_u8(teddy.hi0.as_ptr());
        let vlo1: uint8x16_t = vld1q_u8(teddy.lo1.as_ptr());
        let vhi1: uint8x16_t = vld1q_u8(teddy.hi1.as_ptr());
        let vmask_lo: uint8x16_t = vdupq_n_u8(0x0F);
        let mut idx: usize = 0;
        let limit: usize = len - 17;
        loop {
            let c0: uint8x16_t = vld1q_u8(ptr.add(idx));
            let c1: uint8x16_t = vld1q_u8(ptr.add(idx + 1));
            let m0: uint8x16_t = vandq_u8(
                vqtbl1q_u8(vlo0, vandq_u8(c0, vmask_lo)),
                vqtbl1q_u8(vhi0, vshrq_n_u8::<4>(c0)),
            );
            let m1: uint8x16_t = vandq_u8(
                vqtbl1q_u8(vlo1, vandq_u8(c1, vmask_lo)),
                vqtbl1q_u8(vhi1, vshrq_n_u8::<4>(c1)),
            );
            let hit: uint8x16_t = vandq_u8(m0, m1);
            if vmaxvq_u8(hit) != 0 {
                let hit_u64: [u64; 2] = [
                    vgetq_lane_u64(vreinterpretq_u64_u8(hit), 0),
                    vgetq_lane_u64(vreinterpretq_u64_u8(hit), 1),
                ];
                let mut half: usize = 0;
                while half < 2 {
                    let mut word: u64 = hit_u64[half];
                    let base_off: usize = half << 3;
                    while word != 0 {
                        let lane_off: usize = (word.trailing_zeros() as usize) >> 3;
                        let shift: usize = lane_off << 3;
                        let bucket_mask: u8 = (word >> shift) as u8;
                        word &= !(0xFFu64 << shift);
                        let pos: usize = idx + base_off + lane_off;
                        for (t_idx, tok) in bot_tokens.iter().enumerate() {
                            if (bucket_mask & (1u8 << (t_idx & 7))) != 0 {
                                let tb: &[u8] = tok.as_bytes();
                                if pos + tb.len() <= len && haystack[pos..pos + tb.len()] == *tb {
                                    return true;
                                }
                            }
                        }
                    }
                    half += 1;
                }
            }
            if idx == limit {
                break;
            }
            idx = (idx + 16).min(limit);
        }
    }
    false
}

/// Checks whether `User-Agent` values match any configured bot token in a single SIMD lowercase pass.
///
/// # Arguments
///
/// - `Option<&VecDeque<String>>` - Borrowed `User-Agent` header values, if present.
/// - `&[String]` - Lowercase bot token substrings.
/// - `Option<&BotTeddyFilter>` - Optional compiled 2-byte NEON Teddy prefilter (aarch64).
///
/// # Returns
///
/// - `bool` - `true` when any bot token matches the request `User-Agent`.
#[cfg(target_arch = "aarch64")]
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn is_bot_user_agent_values(
    values: Option<&VecDeque<String>>,
    bot_tokens: &[String],
    bot_teddy: Option<&BotTeddyFilter>,
) -> bool {
    let Some(values) = values else {
        return false;
    };
    for value in values {
        let bytes: &[u8] = value.as_bytes();
        if bytes.len() <= BOT_UA_STACK_CAP {
            let mut stack: [MaybeUninit<u8>; BOT_UA_STACK_CAP] =
                [const { MaybeUninit::uninit() }; BOT_UA_STACK_CAP];
            let lowered: &[u8] = lowercase_ascii_into(bytes, &mut stack);
            if let Some(teddy) = bot_teddy {
                if contains_any_bot_teddy_neon(lowered, bot_tokens, teddy) {
                    return true;
                }
            } else {
                for token in bot_tokens {
                    if contains_lower_simd(lowered, token.as_bytes()) {
                        return true;
                    }
                }
            }
        } else {
            for token in bot_tokens {
                if contains_ascii_ignore_case(bytes, token.as_bytes()) {
                    return true;
                }
            }
        }
    }
    false
}

/// Checks whether `User-Agent` values match any configured bot token in a single SIMD lowercase pass.
///
/// # Arguments
///
/// - `Option<&VecDeque<String>>` - Borrowed `User-Agent` header values, if present.
/// - `&[String]` - Lowercase bot token substrings.
///
/// # Returns
///
/// - `bool` - `true` when any bot token matches the request `User-Agent`.
#[cfg(not(target_arch = "aarch64"))]
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn is_bot_user_agent_values(
    values: Option<&VecDeque<String>>,
    bot_tokens: &[String],
) -> bool {
    let Some(values) = values else {
        return false;
    };
    for value in values {
        let bytes: &[u8] = value.as_bytes();
        if bytes.len() <= BOT_UA_STACK_CAP {
            let mut stack: [MaybeUninit<u8>; BOT_UA_STACK_CAP] =
                [const { MaybeUninit::uninit() }; BOT_UA_STACK_CAP];
            let lowered: &[u8] = lowercase_ascii_into(bytes, &mut stack);
            for token in bot_tokens {
                if contains_lower_simd(lowered, token.as_bytes()) {
                    return true;
                }
            }
        } else {
            for token in bot_tokens {
                if contains_ascii_ignore_case(bytes, token.as_bytes()) {
                    return true;
                }
            }
        }
    }
    false
}
