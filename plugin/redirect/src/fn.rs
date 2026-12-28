use super::*;

/// Selects the calling thread's cache-line-isolated telemetry stripe index in `0..TELEMETRY_STRIPE_COUNT`.
///
/// # Returns
///
/// - `usize` - Stripe index.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn select_telemetry_stripe() -> usize {
    THREAD_TELEMETRY_STRIPE.with(|idx: &usize| *idx)
}

/// Checks whether `bytes` contains any ASCII control byte (`< 0x20` or `0x7F`) using 16-byte SIMD/SWAR.
///
/// # Arguments
///
/// - `&[u8]` - Candidate byte slice to scan.
///
/// # Returns
///
/// - `bool` - `true` when any C0 control byte (`\r`, `\n`, NUL, etc.) or `DEL` is present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn contains_ctl_simd(bytes: &[u8]) -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        let len: usize = bytes.len();
        let ptr: *const u8 = bytes.as_ptr();
        if len >= 16 {
            unsafe {
                let vspace: uint8x16_t = vdupq_n_u8(ASCII_SPACE);
                let vdel: uint8x16_t = vdupq_n_u8(ASCII_DEL);
                let mut idx: usize = 0;
                while idx + 16 <= len {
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
        bytes
            .iter()
            .any(|&byte: &u8| byte < ASCII_SPACE || byte == ASCII_DEL)
    }
    #[cfg(target_arch = "x86_64")]
    {
        let len: usize = bytes.len();
        let ptr: *const u8 = bytes.as_ptr();
        if len >= 16 {
            unsafe {
                let vzero: __m128i = _mm_set1_epi8(0);
                let vspace: __m128i = _mm_set1_epi8(ASCII_SPACE as i8);
                let vdel: __m128i = _mm_set1_epi8(ASCII_DEL as i8);
                let mut idx: usize = 0;
                while idx + 16 <= len {
                    let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                    let is_low_ctl: __m128i = _mm_andnot_si128(
                        _mm_cmplt_epi8(chunk, vzero),
                        _mm_cmplt_epi8(chunk, vspace),
                    );
                    let is_del: __m128i = _mm_cmpeq_epi8(chunk, vdel);
                    if _mm_movemask_epi8(_mm_or_si128(is_low_ctl, is_del)) != 0 {
                        return true;
                    }
                    idx += 16;
                }
                let tail: __m128i = _mm_loadu_si128(ptr.add(len - 16).cast::<__m128i>());
                let is_low_ctl: __m128i =
                    _mm_andnot_si128(_mm_cmplt_epi8(tail, vzero), _mm_cmplt_epi8(tail, vspace));
                let is_del: __m128i = _mm_cmpeq_epi8(tail, vdel);
                return _mm_movemask_epi8(_mm_or_si128(is_low_ctl, is_del)) != 0;
            }
        }
        bytes
            .iter()
            .any(|&byte: &u8| byte < ASCII_SPACE || byte == ASCII_DEL)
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
        tail.iter()
            .any(|&byte: &u8| byte < ASCII_SPACE || byte == ASCII_DEL)
    }
}

/// Maps an HTTP [`Method`] to its single-bit exclusion mask flag.
///
/// # Arguments
///
/// - `&Method` - HTTP request method.
///
/// # Returns
///
/// - `u16` - Bitmask flag representing `method`.
#[inline(always)]
pub(crate) fn method_to_bit(method: &Method) -> u16 {
    if method.is_get() {
        METHOD_BIT_GET
    } else if method.is_head() {
        METHOD_BIT_HEAD
    } else if method.is_post() {
        METHOD_BIT_POST
    } else if method.is_put() {
        METHOD_BIT_PUT
    } else if method.is_delete() {
        METHOD_BIT_DELETE
    } else if method.is_patch() {
        METHOD_BIT_PATCH
    } else if method.is_options() {
        METHOD_BIT_OPTIONS
    } else if method.is_connect() {
        METHOD_BIT_CONNECT
    } else if method.is_trace() {
        METHOD_BIT_TRACE
    } else {
        METHOD_BIT_OTHER
    }
}

/// Returns the prebuilt HTTP/1.1 wire prefix corresponding to `status`.
///
/// # Arguments
///
/// - `RedirectStatus` - Redirect status code variant.
///
/// # Returns
///
/// - `&'static [u8]` - Frozen HTTP/1.1 response prefix ending right after `location:`.
#[inline(always)]
pub(crate) const fn status_wire_prefix(status: RedirectStatus) -> &'static [u8] {
    match status {
        RedirectStatus::MovedPermanently301 => WIRE_301_PREFIX,
        RedirectStatus::Found302 => WIRE_302_PREFIX,
        RedirectStatus::Temporary307 => WIRE_307_PREFIX,
        RedirectStatus::Permanent308 => WIRE_308_PREFIX,
    }
}

/// Builds a frozen HTTP/1.1 redirect wire response for a validated `location`.
///
/// # Arguments
///
/// - `RedirectStatus` - Redirect HTTP status code.
/// - `&str` - Validated `Location` value.
///
/// # Returns
///
/// - `Vec<u8>` - Complete HTTP/1.1 redirect wire bytes.
pub(crate) fn build_frozen_wire(status: RedirectStatus, location: &str) -> Vec<u8> {
    let prefix: &[u8] = status_wire_prefix(status);
    let loc_bytes: &[u8] = location.as_bytes();
    let mut wire: Vec<u8> =
        Vec::with_capacity(prefix.len() + loc_bytes.len() + WIRE_CRLF_END.len());
    wire.extend_from_slice(prefix);
    wire.extend_from_slice(loc_bytes);
    wire.extend_from_slice(WIRE_CRLF_END);
    wire
}

/// Normalizes a rule source path or prefix (requires leading `/`, trims trailing `/` except root).
///
/// # Arguments
///
/// - `&str` - Raw source path or prefix.
///
/// # Returns
///
/// - `Result<String, RedirectError>` - Normalized path or [`RedirectError::InvalidPath`].
pub(crate) fn normalize_source_path(raw: &str) -> Result<String, RedirectError> {
    let bytes: &[u8] = raw.as_bytes();
    if bytes.is_empty() || bytes[0] != BYTE_SLASH || contains_ctl_simd(bytes) {
        return Err(RedirectError::InvalidPath);
    }
    let trimmed: &str = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        Ok(ROOT_PATH.to_owned())
    } else {
        Ok(trimmed.to_owned())
    }
}

/// Strips redundant default `:80` or `:443` ports from a trimmed host string.
///
/// # Arguments
///
/// - `&str` - Raw host string.
///
/// # Returns
///
/// - `&str` - Host without redundant default port.
#[inline(always)]
pub(crate) fn strip_default_port(host: &str) -> &str {
    let trimmed: &str = host.trim();
    trimmed
        .strip_suffix(DEFAULT_HTTP_PORT)
        .or_else(|| trimmed.strip_suffix(DEFAULT_HTTPS_PORT))
        .unwrap_or(trimmed)
}

/// Normalizes and validates a configured hostname (lowercase, stripped default port, no CTL/space/slash).
///
/// # Arguments
///
/// - `&str` - Raw host string.
///
/// # Returns
///
/// - `Result<String, RedirectError>` - Normalized lowercase host or validation error.
pub(crate) fn normalize_config_host(raw: &str) -> Result<String, RedirectError> {
    let stripped: &str = strip_default_port(raw);
    let bytes: &[u8] = stripped.as_bytes();
    if bytes.is_empty() {
        return Err(RedirectError::InvalidCanonicalHost);
    }
    if contains_ctl_simd(bytes) {
        return Err(RedirectError::UnsafeHeaderValue);
    }
    for &byte in bytes {
        if byte == ASCII_SPACE || byte == BYTE_SLASH || byte == BYTE_BACKSLASH || byte == BYTE_AT {
            return Err(RedirectError::InvalidCanonicalHost);
        }
    }
    Ok(stripped.to_ascii_lowercase())
}

/// Extracts the lowercased hostname (without port) from an authority string (`host`, `host:port`, `[::1]:port`).
///
/// # Arguments
///
/// - `&str` - Authority component from a URL or `Host` header.
///
/// # Returns
///
/// - `Option<&str>` - Hostname slice without port, or `None` when syntactically invalid.
#[inline]
pub(crate) fn extract_authority_host(authority: &str) -> Option<&str> {
    let bytes: &[u8] = authority.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    if bytes[0] == BYTE_LBRACKET {
        let close: usize = bytes.iter().position(|b: &u8| *b == BYTE_RBRACKET)?;
        let host: &str = &authority[..=close];
        let rest: &str = &authority[close + 1..];
        if rest.is_empty() || (rest.as_bytes()[0] == BYTE_COLON && rest.len() > 1) {
            return Some(host);
        }
        return None;
    }
    let host: &str = match bytes.iter().position(|b: &u8| *b == BYTE_COLON) {
        Some(pos) => &authority[..pos],
        None => authority,
    };
    if host.is_empty() { None } else { Some(host) }
}

/// Checks whether a host matches any entry in `allowed_hosts` (exact or `.suffix` subdomain match).
///
/// # Arguments
///
/// - `&str` - Candidate target host (case-insensitive).
/// - `&[String]` - Lowercased allowlisted hosts or `.domain` suffixes.
///
/// # Returns
///
/// - `bool` - `true` when permitted by the allowlist.
#[inline]
pub(crate) fn is_host_allowlisted(host: &str, allowed_hosts: &[String]) -> bool {
    for allowed in allowed_hosts {
        if let Some(bare) = allowed.strip_prefix('.') {
            if host.eq_ignore_ascii_case(bare)
                || (host.len() > allowed.len()
                    && host.as_bytes()[host.len() - allowed.len()..]
                        .eq_ignore_ascii_case(allowed.as_bytes()))
            {
                return true;
            }
        } else if host.eq_ignore_ascii_case(allowed) {
            return true;
        }
    }
    false
}

/// Validates a redirect target URL against CTL/CRLF injection and open-redirect vectors.
///
/// # Arguments
///
/// - `&str` - Candidate destination URL or relative path.
/// - `bool` - Whether arbitrary external `http(s)://` targets are allowed.
/// - `&[String]` - Lowercased allowlisted target hosts when `allow_external` is `false`.
///
/// # Returns
///
/// - `Result<bool, RedirectError>` - `Ok(is_absolute)` when safe, or a descriptive [`RedirectError`].
pub(crate) fn validate_target_url(
    target: &str,
    allow_external: bool,
    allowed_hosts: &[String],
) -> Result<bool, RedirectError> {
    let bytes: &[u8] = target.as_bytes();
    if bytes.is_empty() {
        return Err(RedirectError::InvalidTarget);
    }
    if contains_ctl_simd(bytes) {
        return Err(RedirectError::UnsafeHeaderValue);
    }
    for &byte in bytes {
        if byte == ASCII_SPACE || byte == BYTE_BACKSLASH {
            return Err(RedirectError::OpenRedirectBlocked);
        }
    }
    if bytes[0] == BYTE_SLASH {
        if bytes.len() >= 2 && bytes[1] == BYTE_SLASH {
            return Err(RedirectError::OpenRedirectBlocked);
        }
        return Ok(false);
    }
    let after_scheme: &str = if target.len() > SCHEME_HTTPS_PREFIX.len()
        && target[..SCHEME_HTTPS_PREFIX.len()].eq_ignore_ascii_case(SCHEME_HTTPS_PREFIX)
    {
        &target[SCHEME_HTTPS_PREFIX.len()..]
    } else if target.len() > SCHEME_HTTP_PREFIX.len()
        && target[..SCHEME_HTTP_PREFIX.len()].eq_ignore_ascii_case(SCHEME_HTTP_PREFIX)
    {
        &target[SCHEME_HTTP_PREFIX.len()..]
    } else {
        return Err(RedirectError::OpenRedirectBlocked);
    };
    let auth_end: usize = after_scheme
        .as_bytes()
        .iter()
        .position(|b: &u8| *b == BYTE_SLASH || *b == BYTE_QUESTION || *b == BYTE_HASH)
        .unwrap_or(after_scheme.len());
    let authority: &str = &after_scheme[..auth_end];
    if authority.as_bytes().contains(&BYTE_AT) {
        return Err(RedirectError::OpenRedirectBlocked);
    }
    let Some(host) = extract_authority_host(authority) else {
        return Err(RedirectError::InvalidTarget);
    };
    if allow_external || is_host_allowlisted(host, allowed_hosts) {
        return Ok(true);
    }
    Err(RedirectError::OpenRedirectBlocked)
}

/// Inserts a normalized segment-bounded prefix rule into the flat prefix trie.
///
/// # Arguments
///
/// - `&mut Vec<PrefixTrieNode>` - Trie arena (node `0` is root).
/// - `&str` - Normalized source prefix starting with `/`.
/// - `Option<&str>` - Optional lowercased host scope.
/// - `usize` - Compiled rule index.
///
/// # Returns
///
/// - `Result<(), RedirectError>` - `Ok(())` or [`RedirectError::DuplicateRule`].
pub(crate) fn insert_prefix_trie(
    nodes: &mut Vec<PrefixTrieNode>,
    path: &str,
    host: Option<&str>,
    rule_idx: usize,
) -> Result<(), RedirectError> {
    let mut cursor: usize = 0;
    if path != ROOT_PATH {
        for segment in path[1..].split('/') {
            let existing: Option<usize> = if nodes[cursor].children.is_empty() {
                nodes[cursor]
                    .small_children
                    .iter()
                    .find(|(k, _): &&(Box<str>, usize)| k.as_ref() == segment)
                    .map(|(_, idx): &(Box<str>, usize)| *idx)
            } else {
                nodes[cursor].children.get(segment).copied()
            };
            cursor = match existing {
                Some(next) => next,
                None => {
                    let next_idx: usize = nodes.len();
                    nodes.push(PrefixTrieNode::default());
                    if nodes[cursor].children.is_empty() && nodes[cursor].small_children.len() < 4 {
                        nodes[cursor]
                            .small_children
                            .push((segment.to_owned().into_boxed_str(), next_idx));
                    } else {
                        if nodes[cursor].children.is_empty() {
                            let drained: Vec<(Box<str>, usize)> =
                                take(&mut nodes[cursor].small_children);
                            for (k, v) in drained {
                                nodes[cursor].children.insert(k.into_string(), v);
                            }
                        }
                        nodes[cursor].children.insert(segment.to_owned(), next_idx);
                    }
                    next_idx
                }
            };
        }
    }
    if let Some(host_str) = host {
        if nodes[cursor]
            .host_rules
            .iter()
            .any(|(h, _): &(String, usize)| h.as_str() == host_str)
        {
            return Err(RedirectError::DuplicateRule);
        }
        nodes[cursor]
            .host_rules
            .push((host_str.to_owned(), rule_idx));
    } else {
        if nodes[cursor].global_rule.is_some() {
            return Err(RedirectError::DuplicateRule);
        }
        nodes[cursor].global_rule = Some(rule_idx);
    }
    Ok(())
}

/// Finds the longest segment-bounded prefix match for `(host, path)` in the prefix trie.
///
/// Host-scoped rules at a node take precedence over a global rule at the same depth;
/// deeper segment matches override shallower matches.
///
/// # Arguments
///
/// - `&[PrefixTrieNode]` - Flat trie arena.
/// - `Option<&str>` - Normalized incoming host (without default port).
/// - `&str` - Incoming request path.
///
/// # Returns
///
/// - `Option<usize>` - Matched compiled rule index, if any.
#[inline]
pub(crate) fn match_prefix_trie(
    nodes: &[PrefixTrieNode],
    host: Option<&str>,
    path: &str,
) -> Option<usize> {
    let mut cursor: usize = 0;
    let mut best: Option<usize> = match_node_rule(&nodes[0], host);
    let bytes: &[u8] = path.as_bytes();
    if bytes.len() <= 1 || bytes[0] != BYTE_SLASH {
        return best;
    }
    for segment in path[1..].split('/') {
        if segment.is_empty() {
            break;
        }
        let node: &PrefixTrieNode = &nodes[cursor];
        let next_opt: Option<usize> = if node.children.is_empty() {
            let sb: &[u8] = segment.as_bytes();
            let slen: usize = sb.len();
            let mut found: Option<usize> = None;
            for (k, idx) in node.small_children.iter() {
                if k.len() == slen && k.as_bytes() == sb {
                    found = Some(*idx);
                    break;
                }
            }
            found
        } else {
            node.children.get(segment).copied()
        };
        let Some(next) = next_opt else {
            break;
        };
        cursor = next;
        if let Some(found) = match_node_rule(&nodes[cursor], host) {
            best = Some(found);
        }
    }
    best
}

/// Resolves the best rule at a single trie node, preferring a host-scoped rule over a global rule.
///
/// # Arguments
///
/// - `&PrefixTrieNode` - Current trie node.
/// - `Option<&str>` - Normalized incoming host.
///
/// # Returns
///
/// - `Option<usize>` - Matched rule index at this node.
#[inline(always)]
pub(crate) fn match_node_rule(node: &PrefixTrieNode, host: Option<&str>) -> Option<usize> {
    if let Some(req_host) = host {
        for (rule_host, idx) in &node.host_rules {
            if rule_host.eq_ignore_ascii_case(req_host) {
                return Some(*idx);
            }
        }
    }
    node.global_rule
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
/// - `bool` - `true` when `path` equals `prefix` or starts with `prefix/`.
#[inline(always)]
pub(crate) fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    if prefix == ROOT_PATH {
        return path.starts_with(ROOT_PATH);
    }
    let Some(rest) = path.strip_prefix(prefix) else {
        return false;
    };
    rest.is_empty() || rest.as_bytes()[0] == BYTE_SLASH
}

/// Borrows a [`Context`] attribute by preformatted map key avoiding SipHash on small maps.
///
/// # Arguments
///
/// - `&'a HashMap<String, ArcAnySendSync>` - Context attribute map.
/// - `&str` - Preformatted external attribute map key.
///
/// # Returns
///
/// - `Option<&'a ArcAnySendSync>` - Matching attribute value, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_attr_ref<'a>(
    attrs: &'a HashMap<String, ArcAnySendSync>,
    map_key: &str,
) -> Option<&'a ArcAnySendSync> {
    if attrs.is_empty() {
        return None;
    }
    if attrs.len() <= SMALL_MAP_CAP_LIMIT {
        let key_len: usize = map_key.len();
        for (k, v) in attrs.iter() {
            if k.len() == key_len && k == map_key {
                return Some(v);
            }
        }
        return None;
    }
    attrs.get(map_key)
}

/// Inserts or updates a [`Context`] attribute in place, reusing the existing key on keep-alive connections.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `&str` - Preformatted external attribute map key.
/// - `ArcAnySendSync` - Attribute value to store.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_attr_reuse(ctx: &mut Context, map_key: &str, value: ArcAnySendSync) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if attrs.len() <= SMALL_MAP_CAP_LIMIT {
        let key_len: usize = map_key.len();
        for (k, slot) in attrs.iter_mut() {
            if k.len() == key_len && k == map_key {
                *slot = value;
                return;
            }
        }
    } else if let Some(slot) = attrs.get_mut(map_key) {
        *slot = value;
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(map_key.to_owned(), value);
}

/// Stores `decision` in `ctx` under [`ATTR_REDIRECT_DECISION_MAP_KEY`], using static markers for non-redirect outcomes and in-place keep-alive reuse for active redirects.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `RedirectDecision` - Evaluated redirect decision.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn store_decision_attr(ctx: &mut Context, decision: RedirectDecision) {
    let static_arc: Option<ArcAnySendSync> = match decision.reason {
        RedirectReason::None => Some(Arc::clone(
            DECISION_NONE_MARKER.get_or_init(|| Arc::new(RedirectDecision::default())),
        )),
        RedirectReason::Skipped => Some(Arc::clone(DECISION_SKIPPED_MARKER.get_or_init(|| {
            Arc::new(RedirectDecision {
                reason: RedirectReason::Skipped,
                status: None,
                location: None,
                enforced: false,
            })
        }))),
        RedirectReason::LoopPrevented => Some(Arc::clone(
            DECISION_LOOP_PREVENTED_MARKER.get_or_init(|| {
                Arc::new(RedirectDecision {
                    reason: RedirectReason::LoopPrevented,
                    status: None,
                    location: None,
                    enforced: false,
                })
            }),
        )),
        _ => None,
    };
    if let Some(arc) = static_arc {
        set_attr_reuse(ctx, ATTR_REDIRECT_DECISION_MAP_KEY, arc);
        return;
    }
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let slot_opt: Option<&mut ArcAnySendSync> = if attrs.is_empty() {
        None
    } else if attrs.len() <= SMALL_MAP_CAP_LIMIT {
        let key_len: usize = ATTR_REDIRECT_DECISION_MAP_KEY.len();
        let mut found: Option<&mut ArcAnySendSync> = None;
        for (k, slot) in attrs.iter_mut() {
            if k.len() == key_len && k == ATTR_REDIRECT_DECISION_MAP_KEY {
                found = Some(slot);
                break;
            }
        }
        found
    } else {
        attrs.get_mut(ATTR_REDIRECT_DECISION_MAP_KEY)
    };
    if let Some(slot) = slot_opt {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<RedirectDecision>()
        {
            *existing = decision;
            return;
        }
        *slot = Arc::new(decision);
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(
        ATTR_REDIRECT_DECISION_MAP_KEY.to_owned(),
        Arc::new(decision),
    );
}

/// Borrows the last value of a lowercased request header without heap allocation or small-map SipHash.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Incoming request header map.
/// - `&str` - Lowercased header key.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed last value, if present.
#[cfg(test)]
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn header_back_ref<'a>(headers: &'a RequestHeaders, key: &str) -> Option<&'a str> {
    if headers.is_empty() {
        return None;
    }
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, vals) in headers.iter() {
            if k == key {
                return vals.back().map(String::as_str);
            }
        }
        return None;
    }
    headers
        .get(key)
        .and_then(|vals: &VecDeque<String>| vals.back())
        .map(String::as_str)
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

/// Builds a 256-bit first-byte prefilter mask and root flag over normalized paths.
///
/// # Arguments
///
/// - `&[String]` - Normalized path entries.
///
/// # Returns
///
/// - `([u64; 4], bool)` - `(first_byte_mask, has_root_entry)`.
pub(crate) fn build_prefix_filter_meta(paths: &[String]) -> ([u64; 4], bool) {
    let mut mask: [u64; 4] = [0u64; 4];
    let mut has_root: bool = false;
    for path in paths {
        let pb: &[u8] = path.as_bytes();
        if pb.len() == 1 {
            has_root = true;
        } else {
            mask256_set(&mut mask, pb[1]);
        }
    }
    (mask, has_root)
}

/// Extracts `Host`, `X-Redirect-Hops`, `X-Forwarded-Proto`, and `Forwarded` in a single small-map pass.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Incoming request header map.
/// - `bool` - Whether forwarding headers should be captured.
///
/// # Returns
///
/// - `ScannedRedirectHeaders<'a>` - Borrowed last values for redirect evaluation.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn scan_redirect_headers<'a>(
    headers: &'a RequestHeaders,
    trust_forwarded: bool,
) -> ScannedRedirectHeaders<'a> {
    let mut out: ScannedRedirectHeaders<'a> = ScannedRedirectHeaders::default();
    if headers.is_empty() {
        return out;
    }
    if headers.len() <= SMALL_MAP_CAP_LIMIT {
        for (k, vals) in headers.iter() {
            let kb: &[u8] = k.as_bytes();
            match kb.len() {
                4 if kb == HOST.as_bytes() => {
                    out.host = vals.back().map(String::as_str);
                }
                9 if trust_forwarded && kb == FORWARDED.as_bytes() => {
                    out.forwarded = vals.back().map(String::as_str);
                }
                15 if kb == HEADER_REDIRECT_HOPS.as_bytes() => {
                    out.hops = vals.back().map(String::as_str);
                }
                17 if trust_forwarded && kb == X_FORWARDED_PROTO.as_bytes() => {
                    out.x_forwarded_proto = vals.back().map(String::as_str);
                }
                _ => {}
            }
        }
        return out;
    }
    out.host = headers
        .get(HOST)
        .and_then(|vals: &VecDeque<String>| vals.back())
        .map(String::as_str);
    out.hops = headers
        .get(HEADER_REDIRECT_HOPS)
        .and_then(|vals: &VecDeque<String>| vals.back())
        .map(String::as_str);
    if trust_forwarded {
        out.x_forwarded_proto = headers
            .get(X_FORWARDED_PROTO)
            .and_then(|vals: &VecDeque<String>| vals.back())
            .map(String::as_str);
        if out.x_forwarded_proto.is_none() {
            out.forwarded = headers
                .get(FORWARDED)
                .and_then(|vals: &VecDeque<String>| vals.back())
                .map(String::as_str);
        }
    }
    out
}

/// Detects whether a request arrived over HTTPS from pre-scanned forwarding headers.
///
/// # Arguments
///
/// - `&ScannedRedirectHeaders<'_>` - Single-pass extracted headers.
/// - `bool` - Whether forwarding headers are trusted.
///
/// # Returns
///
/// - `bool` - `true` when trusted headers report `https`.
#[inline(always)]
pub(crate) fn is_https_from_scanned(
    scanned: &ScannedRedirectHeaders<'_>,
    trust_forwarded: bool,
) -> bool {
    if !trust_forwarded {
        return false;
    }
    if let Some(proto) = scanned.x_forwarded_proto {
        let first: &str = proto.split(',').next().unwrap_or(proto).trim();
        return first.eq_ignore_ascii_case(SCHEME_HTTPS);
    }
    if let Some(fwd) = scanned.forwarded {
        for element in fwd.split(',') {
            for param in element.split(';') {
                let trimmed: &str = param.trim();
                if trimmed.len() > FORWARDED_PROTO_PREFIX.len()
                    && trimmed[..FORWARDED_PROTO_PREFIX.len()]
                        .eq_ignore_ascii_case(FORWARDED_PROTO_PREFIX)
                {
                    let val: &str = trimmed[FORWARDED_PROTO_PREFIX.len()..]
                        .trim()
                        .trim_matches('"');
                    return val.eq_ignore_ascii_case(SCHEME_HTTPS);
                }
            }
        }
    }
    false
}

/// Parses an optional raw `X-Redirect-Hops` header value into a hop count.
///
/// # Arguments
///
/// - `Option<&str>` - Raw `X-Redirect-Hops` header value.
///
/// # Returns
///
/// - `usize` - Parsed hop count, or `0` when absent or non-numeric.
#[inline(always)]
pub(crate) fn parse_hops_str(raw_opt: Option<&str>) -> usize {
    let Some(raw) = raw_opt else {
        return 0;
    };
    let bytes: &[u8] = raw.trim().as_bytes();
    if bytes.is_empty() {
        return 0;
    }
    let mut acc: usize = 0;
    for &b in bytes {
        let d: u8 = b.wrapping_sub(b'0');
        if d > 9 {
            return 0;
        }
        let Some(next) = acc
            .checked_mul(10)
            .and_then(|v: usize| v.checked_add(usize::from(d)))
        else {
            return 0;
        };
        acc = next;
    }
    acc
}

/// Parses the runtime `X-Redirect-Hops` header as a `usize` counter when present.
///
/// # Arguments
///
/// - `&RequestHeaders` - Incoming request headers.
///
/// # Returns
///
/// - `usize` - Parsed hop count, or `0` when absent or non-numeric.
#[cfg(test)]
#[inline]
pub(crate) fn parse_redirect_hops(headers: &RequestHeaders) -> usize {
    parse_hops_str(header_back_ref(headers, HEADER_REDIRECT_HOPS))
}

/// Checks whether a host string is an IPv4/IPv6 literal or `localhost` (exempt from `ForceWww`).
///
/// # Arguments
///
/// - `&str` - Hostname without port.
///
/// # Returns
///
/// - `bool` - `true` when `ForceWww` must leave the host unchanged.
#[inline]
pub(crate) fn is_ip_or_localhost(hostname: &str) -> bool {
    if hostname.eq_ignore_ascii_case(HOST_LOCALHOST) || hostname.starts_with('[') {
        return true;
    }
    let bytes: &[u8] = hostname.as_bytes();
    let mut has_dot: bool = false;
    for &byte in bytes {
        if byte == BYTE_DOT {
            has_dot = true;
        } else if !byte.is_ascii_digit() {
            return false;
        }
    }
    has_dot
}

/// Computes the canonicalized host for `raw_host` under `policy`, returning `Some(new_host)` when changed.
///
/// # Arguments
///
/// - `&str` - Raw trimmed incoming `Host` header value.
/// - `&HostCanonicalization` - Active host canonicalization strategy.
///
/// # Returns
///
/// - `Option<String>` - New canonical host when a redirect is needed, or `None` when already canonical.
#[inline]
pub(crate) fn canonicalize_host(raw_host: &str, policy: &HostCanonicalization) -> Option<String> {
    let stripped: &str = strip_default_port(raw_host);
    if stripped.is_empty() {
        return None;
    }
    match policy {
        HostCanonicalization::None => None,
        HostCanonicalization::ForceWww => {
            let host_only: &str = extract_authority_host(stripped)?;
            if is_ip_or_localhost(host_only) {
                return None;
            }
            if stripped.len() >= WWW_PREFIX.len()
                && stripped[..WWW_PREFIX.len()].eq_ignore_ascii_case(WWW_PREFIX)
            {
                return None;
            }
            let mut out: String = String::with_capacity(WWW_PREFIX.len() + stripped.len());
            out.push_str(WWW_PREFIX);
            out.push_str(&stripped.to_ascii_lowercase());
            Some(out)
        }
        HostCanonicalization::ForceApex => {
            if stripped.len() > WWW_PREFIX.len()
                && stripped[..WWW_PREFIX.len()].eq_ignore_ascii_case(WWW_PREFIX)
            {
                return Some(stripped[WWW_PREFIX.len()..].to_ascii_lowercase());
            }
            None
        }
        HostCanonicalization::Fixed(target) => {
            if stripped.eq_ignore_ascii_case(target) {
                None
            } else {
                Some(target.clone())
            }
        }
    }
}

/// Computes the normalized trailing-slash path if `policy` alters `path`.
///
/// # Arguments
///
/// - `&str` - Incoming request path.
/// - `TrailingSlashPolicy` - Configured trailing-slash policy.
///
/// # Returns
///
/// - `Option<String>` - Modified path when normalization changed `path`, or `None`.
#[inline]
pub(crate) fn normalize_trailing_slash(path: &str, policy: TrailingSlashPolicy) -> Option<String> {
    if path.len() <= 1 {
        return None;
    }
    match policy {
        TrailingSlashPolicy::Preserve => None,
        TrailingSlashPolicy::Strip => {
            if path.ends_with('/') {
                let stripped: &str = path.trim_end_matches('/');
                if stripped.is_empty() {
                    Some(ROOT_PATH.to_owned())
                } else {
                    Some(stripped.to_owned())
                }
            } else {
                None
            }
        }
        TrailingSlashPolicy::Enforce => {
            if path.ends_with('/') {
                None
            } else {
                let mut out: String = String::with_capacity(path.len() + 1);
                out.push_str(path);
                out.push('/');
                Some(out)
            }
        }
    }
}

/// Computes the exact byte length required to serialize `querys` with leading `?` and `&` separators.
///
/// # Arguments
///
/// - `&RequestQuerys` - Incoming request query map.
///
/// # Returns
///
/// - `usize` - Total encoded query bytes (`0` when empty).
#[inline]
pub(crate) fn encoded_query_len(querys: &RequestQuerys) -> usize {
    let mut total: usize = 0;
    for (key, values) in querys {
        for val in values {
            total += 1 + key.len();
            if !val.is_empty() {
                total += 1 + val.len();
            }
        }
    }
    total
}

/// Appends serialized query parameters (`?k=v&...`) onto `out` in a single pass with zero intermediate strings.
///
/// # Arguments
///
/// - `&mut String` - Destination location buffer (already pre-sized).
/// - `&RequestQuerys` - Incoming request query map.
#[inline]
pub(crate) fn append_query_single_pass(out: &mut String, querys: &RequestQuerys) {
    let mut first: bool = true;
    for (key, values) in querys {
        for val in values {
            out.push(if first { '?' } else { '&' });
            first = false;
            out.push_str(key);
            if !val.is_empty() {
                out.push('=');
                out.push_str(val);
            }
        }
    }
}

/// Builds a prefix-matched redirect location (`target + suffix + optional query`) in one exact allocation.
///
/// # Arguments
///
/// - `&CompiledRedirectRule` - Matched prefix rule.
/// - `&str` - Incoming request path.
/// - `&RequestQuerys` - Incoming request query map.
///
/// # Returns
///
/// - `String` - Assembled destination `Location`.
#[inline]
pub(crate) fn build_prefix_location(
    rule: &CompiledRedirectRule,
    path: &str,
    querys: &RequestQuerys,
) -> String {
    let suffix: &str = if rule.source == ROOT_PATH {
        path
    } else {
        path.strip_prefix(rule.source.as_str()).unwrap_or("")
    };
    let clean_target: &str = if suffix.starts_with('/') && rule.target.ends_with('/') {
        rule.target.trim_end_matches('/')
    } else {
        rule.target.as_str()
    };
    let need_query: bool = rule.preserve_query && !rule.target_has_query && !querys.is_empty();
    let q_len: usize = if need_query {
        encoded_query_len(querys)
    } else {
        0
    };
    let mut out: String = String::with_capacity(clean_target.len() + suffix.len() + q_len);
    out.push_str(clean_target);
    out.push_str(suffix);
    if need_query {
        append_query_single_pass(&mut out, querys);
    }
    out
}

/// Builds an exact-rule redirect location preserving query parameters in a single allocation.
///
/// # Arguments
///
/// - `&CompiledRedirectRule` - Matched exact rule.
/// - `&RequestQuerys` - Incoming request query map.
///
/// # Returns
///
/// - `String` - Assembled destination `Location`.
#[inline]
pub(crate) fn build_exact_location(rule: &CompiledRedirectRule, querys: &RequestQuerys) -> String {
    let need_query: bool = rule.preserve_query && !rule.target_has_query && !querys.is_empty();
    if !need_query {
        return rule.target.clone();
    }
    let q_len: usize = encoded_query_len(querys);
    let mut out: String = String::with_capacity(rule.target.len() + q_len);
    out.push_str(&rule.target);
    append_query_single_pass(&mut out, querys);
    out
}

/// Validates compile-time redirect chains across exact rules to reject cycles and depths exceeding `max_chain`.
///
/// # Arguments
///
/// - `&[CompiledRedirectRule]` - Compiled rules slice.
/// - `&HashMapXxHash3_64<String, usize>` - Global exact rule table.
/// - `&HashMapXxHash3_64<String, HashMapXxHash3_64<String, usize>>` - Host-scoped exact rule table.
/// - `usize` - Maximum permitted redirect chain hops.
///
/// # Returns
///
/// - `Result<(), RedirectError>` - `Ok(())` when acyclic and within `max_chain`, or [`RedirectError::RedirectLoop`].
pub(crate) fn verify_exact_chains(
    rules: &[CompiledRedirectRule],
    exact_global: &HashMapXxHash3_64<String, usize>,
    exact_by_host: &HashMapXxHash3_64<String, HashMapXxHash3_64<String, usize>>,
    max_chain: usize,
) -> Result<(), RedirectError> {
    for (start_path, &start_idx) in exact_global {
        verify_single_chain(rules, exact_global, None, start_path, start_idx, max_chain)?;
    }
    for (host, host_map) in exact_by_host {
        for (start_path, &start_idx) in host_map {
            verify_single_chain(
                rules,
                exact_global,
                Some((host.as_str(), host_map)),
                start_path,
                start_idx,
                max_chain,
            )?;
        }
    }
    Ok(())
}

/// Walks exact redirect hops from one starting rule to reject cycles or excessive depth.
///
/// # Arguments
///
/// - `&[CompiledRedirectRule]` - Compiled rule table.
/// - `&HashMapXxHash3_64<String, usize>` - Global exact map.
/// - `Option<(&str, &HashMapXxHash3_64<String, usize>)>` - Optional host-scoped exact map.
/// - `&str` - Starting normalized path.
/// - `usize` - Starting rule index.
/// - `usize` - Maximum permitted chain depth.
///
/// # Returns
///
/// - `Result<(), RedirectError>` - `Ok(())` when safe, or [`RedirectError::RedirectLoop`].
pub(crate) fn verify_single_chain(
    rules: &[CompiledRedirectRule],
    exact_global: &HashMapXxHash3_64<String, usize>,
    host_scope: Option<(&str, &HashMapXxHash3_64<String, usize>)>,
    start_path: &str,
    start_idx: usize,
    max_chain: usize,
) -> Result<(), RedirectError> {
    let mut cur_idx: usize = start_idx;
    let mut hops: usize = 0;
    loop {
        hops += 1;
        let rule: &CompiledRedirectRule = &rules[cur_idx];
        if rule.target_is_absolute {
            return Ok(());
        }
        let target_path: &str = match rule.target.split_once('?') {
            Some((head, _)) => head,
            None => rule.target.as_str(),
        };
        let norm_target: &str = if target_path.len() > 1 {
            target_path.trim_end_matches('/')
        } else {
            target_path
        };
        if norm_target == start_path || hops > max_chain {
            return Err(RedirectError::RedirectLoop);
        }
        let next_idx: Option<usize> = host_scope
            .and_then(|(_, map): (&str, &HashMapXxHash3_64<String, usize>)| {
                map.get(norm_target).copied()
            })
            .or_else(|| exact_global.get(norm_target).copied());
        match next_idx {
            Some(next) => cur_idx = next,
            None => return Ok(()),
        }
    }
}

/// Writes an HTTP/1.1 dynamic redirect response into a `MaybeUninit` stack buffer with zero `memset` or heap allocation.
///
/// # Arguments
///
/// - `&mut Stream` - Active HTTP/1.1 transport stream.
/// - `RedirectStatus` - Redirect HTTP status code.
/// - `&str` - Validated `Location` value.
pub(crate) async fn send_dynamic_h1_redirect(
    stream: &mut Stream,
    status: RedirectStatus,
    location: &str,
) {
    let prefix: &[u8] = status_wire_prefix(status);
    let loc_bytes: &[u8] = location.as_bytes();
    let total: usize = prefix.len() + loc_bytes.len() + WIRE_CRLF_END.len();
    if total <= WIRE_STACK_CAP {
        let mut stack: [MaybeUninit<u8>; WIRE_STACK_CAP] = [MaybeUninit::uninit(); WIRE_STACK_CAP];
        let base: *mut u8 = stack.as_mut_ptr().cast::<u8>();
        let wire: &[u8] = unsafe {
            copy_nonoverlapping(prefix.as_ptr(), base, prefix.len());
            copy_nonoverlapping(loc_bytes.as_ptr(), base.add(prefix.len()), loc_bytes.len());
            copy_nonoverlapping(
                WIRE_CRLF_END.as_ptr(),
                base.add(prefix.len() + loc_bytes.len()),
                WIRE_CRLF_END.len(),
            );
            from_raw_parts(base, total)
        };
        let _: Result<(), ResponseError> = stream.try_send(wire).await;
        return;
    }
    let wire: Vec<u8> = build_frozen_wire(status, location);
    let _: Result<(), ResponseError> = stream.try_send(wire.as_slice()).await;
}

/// Checks whether a dynamically constructed location is safe for HTTP headers (no CTL/CRLF).
///
/// # Arguments
///
/// - `&str` - Candidate `Location` string.
///
/// # Returns
///
/// - `bool` - `true` when free of ASCII control bytes.
#[inline(always)]
pub(crate) fn is_safe_location_value(location: &str) -> bool {
    !contains_ctl_simd(location.as_bytes())
}

/// Serializes query parameters directly into a stack slice when building canonical HTTP/1.1 redirects.
///
/// # Arguments
///
/// - `&Request` - Incoming HTTP request.
/// - `&str` - Target scheme (`http` or `https`).
/// - `&str` - Target host.
/// - `&str` - Target path.
/// - `bool` - Whether incoming query parameters should be preserved.
///
/// # Returns
///
/// - `String` - Single-pass assembled canonical URL or relative path.
#[inline]
pub(crate) fn build_canonical_location(
    request: &Request,
    scheme_opt: Option<&str>,
    host_opt: Option<&str>,
    path: &str,
    preserve_query: bool,
) -> String {
    let querys: &RequestQuerys = request.get_querys();
    let q_len: usize = if preserve_query && !querys.is_empty() {
        encoded_query_len(querys)
    } else {
        0
    };
    let origin_len: usize = match (scheme_opt, host_opt) {
        (Some(scheme), Some(host)) => scheme.len() + SCHEME_SEPARATOR.len() + host.len(),
        _ => 0,
    };
    let mut out: String = String::with_capacity(origin_len + path.len() + q_len);
    if let (Some(scheme), Some(host)) = (scheme_opt, host_opt) {
        out.push_str(scheme);
        out.push_str(SCHEME_SEPARATOR);
        out.push_str(host);
    }
    out.push_str(path);
    if q_len > 0 {
        append_query_single_pass(&mut out, querys);
    }
    out
}

/// Checks whether a single-hop relative or absolute target equals the current request URL (self-loop).
///
/// # Arguments
///
/// - `&Request` - Incoming HTTP request.
/// - `&str` - Candidate `Location` string.
/// - `bool` - Whether the current request is HTTPS.
/// - `Option<&str>` - Current normalized request host.
///
/// # Returns
///
/// - `bool` - `true` when redirecting to `location` would immediately loop back to the same URL.
#[inline]
pub(crate) fn is_self_redirect(
    request: &Request,
    location: &str,
    is_https: bool,
    req_host: Option<&str>,
) -> bool {
    let cur_path: &str = request.get_path().as_str();
    let querys: &RequestQuerys = request.get_querys();
    if location.starts_with(ROOT_PATH) {
        if querys.is_empty() {
            return location == cur_path;
        }
        let mut cur_full: String =
            String::with_capacity(cur_path.len() + encoded_query_len(querys));
        cur_full.push_str(cur_path);
        append_query_single_pass(&mut cur_full, querys);
        return location == cur_full;
    }
    let Some(host) = req_host else {
        return false;
    };
    let cur_scheme: &str = if is_https { SCHEME_HTTPS } else { SCHEME_HTTP };
    let scheme_len: usize = cur_scheme.len();
    let sep_len: usize = SCHEME_SEPARATOR.len();
    let host_len: usize = host.len();
    let prefix_len: usize = scheme_len + sep_len + host_len;
    if location.len() < prefix_len + cur_path.len() {
        return false;
    }
    if !location[..scheme_len].eq_ignore_ascii_case(cur_scheme)
        || &location[scheme_len..scheme_len + sep_len] != SCHEME_SEPARATOR
        || !location[scheme_len + sep_len..prefix_len].eq_ignore_ascii_case(host)
    {
        return false;
    }
    let rest: &str = &location[prefix_len..];
    if querys.is_empty() {
        return rest.eq_ignore_ascii_case(cur_path);
    }
    let cur_url: String =
        build_canonical_location(request, Some(cur_scheme), Some(host), cur_path, true);
    location.eq_ignore_ascii_case(&cur_url)
}
