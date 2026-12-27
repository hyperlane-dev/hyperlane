use super::*;

/// Pushes one reusable protocol header/query entry into `local_pool` when within capacity bounds.
///
/// # Arguments
///
/// - `&mut Vec<(String, VecDeque<String>)>` - Connection-local entry pool.
/// - `(String, VecDeque<String>)` - Entry to recycle.
#[inline(always)]
pub(crate) fn push_protocol_entry_to_pool(
    local_pool: &mut Vec<(String, VecDeque<String>)>,
    entry: (String, VecDeque<String>),
) {
    if local_pool.len() < MAX_POOLED_PROTOCOL_HEADERS
        && entry.0.capacity() <= MAX_POOLED_STRING_CAPACITY
        && entry.1.capacity() <= B_4
        && entry
            .1
            .iter()
            .all(|value: &String| value.capacity() <= MAX_POOLED_STRING_CAPACITY)
    {
        local_pool.push(entry);
    }
}

/// Drains all entries from a protocol header or query map into `local_pool`.
///
/// # Arguments
///
/// - `&mut RequestHeaders` - Map to drain.
/// - `&mut Vec<(String, VecDeque<String>)>` - Connection-local entry pool.
#[inline(always)]
pub(crate) fn drain_protocol_headers_to_pool(
    map: &mut RequestHeaders,
    local_pool: &mut Vec<(String, VecDeque<String>)>,
) {
    if !map.is_empty() {
        for entry in map.drain() {
            push_protocol_entry_to_pool(local_pool, entry);
        }
    }
}

/// Replaces `values` with a single string value, skipping mutation when already identical.
///
/// # Arguments
///
/// - `&mut VecDeque<String>` - Reusable header value list.
/// - `&str` - Incoming header value.
#[inline(always)]
fn write_single_protocol_value(values: &mut VecDeque<String>, value: &str) {
    if values.len() == 1 {
        if values[0].as_str() != value {
            values[0].clear();
            values[0].push_str(value);
        }
        return;
    }
    while values.len() > 1 {
        values.pop_back();
    }
    if let Some(slot) = values.front_mut() {
        slot.clear();
        slot.push_str(value);
    } else {
        values.push_back(value.to_owned());
    }
}

/// Attempts to update an already-present protocol header entry in place without hashing or copying unchanged values.
///
/// # Arguments
///
/// - `&mut RequestHeaders` - Existing header map from the previous request.
/// - `&mut u32` - Bitmask of entries already matched in the current request.
/// - `&str` - Lowercase incoming header name.
/// - `&str` - Incoming header value.
///
/// # Returns
///
/// - `bool` - `true` when `key` matched an existing entry and was updated in place.
#[inline(always)]
pub(crate) fn try_update_reused_protocol_header(
    headers: &mut RequestHeaders,
    touched_mask: &mut u32,
    key: &str,
    value: &str,
) -> bool {
    let key_bytes: &[u8] = key.as_bytes();
    for (idx, (existing_key, existing_vals)) in headers.iter_mut().enumerate() {
        if existing_key.as_bytes() == key_bytes {
            let bit: u32 = 1u32 << idx;
            if (*touched_mask & bit) == 0 {
                *touched_mask |= bit;
                write_single_protocol_value(existing_vals, value);
            } else {
                existing_vals.push_back(value.to_owned());
            }
            return true;
        }
    }
    false
}

/// Stages a newly seen protocol header entry for insertion after in-place header matching completes.
///
/// # Arguments
///
/// - `&mut StackBuf<(String, VecDeque<String>), 4>` - Inline stack staging buffer.
/// - `&mut Option<Vec<(String, VecDeque<String>)>>` - Overflow staging vector beyond four new headers.
/// - `&mut Vec<(String, VecDeque<String>)>` - Connection-local entry pool.
/// - `&str` - Incoming header name.
/// - `&str` - Incoming header value.
#[inline(always)]
pub(crate) fn stage_new_protocol_header(
    new_stack: &mut StackBuf<(String, VecDeque<String>), 4>,
    new_overflow: &mut Option<Vec<(String, VecDeque<String>)>>,
    local_pool: &mut Vec<(String, VecDeque<String>)>,
    key: &str,
    value: &str,
) {
    let key_bytes: &[u8] = key.as_bytes();
    let mut matched_key: bool = false;
    let (mut pooled_key, mut pooled_values): (String, VecDeque<String>) = if let Some(pos) =
        local_pool
            .iter()
            .rposition(|entry: &(String, VecDeque<String>)| entry.0.as_bytes() == key_bytes)
    {
        matched_key = true;
        local_pool.swap_remove(pos)
    } else {
        local_pool
            .pop()
            .unwrap_or_else(|| (String::new(), VecDeque::with_capacity(1)))
    };
    if !matched_key {
        pooled_key.clear();
        pooled_key.push_str(key);
    }
    write_single_protocol_value(&mut pooled_values, value);
    if let Err(entry) = new_stack.try_push((pooled_key, pooled_values)) {
        new_overflow.get_or_insert_with(Vec::new).push(entry);
    }
}

/// Inserts one staged protocol header into `headers`, appending values if the key already exists.
///
/// # Arguments
///
/// - `&mut RequestHeaders` - Destination header map.
/// - `String` - Normalized lowercase header name.
/// - `VecDeque<String>` - Single-value header deque.
/// - `&mut Vec<(String, VecDeque<String>)>` - Connection-local entry pool.
#[inline(never)]
fn insert_staged_protocol_header(
    headers: &mut RequestHeaders,
    name: String,
    mut values: VecDeque<String>,
    local_pool: &mut Vec<(String, VecDeque<String>)>,
) {
    match headers.entry(name) {
        Entry::Occupied(mut occupied) => {
            occupied.get_mut().append(&mut values);
            push_protocol_entry_to_pool(local_pool, (String::new(), values));
        }
        Entry::Vacant(vacant) => {
            vacant.insert(values);
        }
    }
}

/// Removes untouched previous headers into `local_pool` and inserts any newly staged protocol headers.
///
/// # Arguments
///
/// - `&mut RequestHeaders` - Reused header map.
/// - `u32` - Bitmask of previous entries matched in the current request.
/// - `usize` - Entry count before parsing the current request.
/// - `&mut StackBuf<(String, VecDeque<String>), 4>` - Inline staged new entries.
/// - `Option<Vec<(String, VecDeque<String>)>>` - Overflow staged new entries.
/// - `&mut Vec<(String, VecDeque<String>)>` - Connection-local entry pool.
#[inline(always)]
pub(crate) fn finalize_reused_protocol_headers(
    headers: &mut RequestHeaders,
    touched_mask: u32,
    prev_len: usize,
    new_stack: &mut StackBuf<(String, VecDeque<String>), 4>,
    new_overflow: Option<Vec<(String, VecDeque<String>)>>,
    local_pool: &mut Vec<(String, VecDeque<String>)>,
) {
    let all_mask: u32 = (1u32 << prev_len) - 1;
    if touched_mask == 0 {
        drain_protocol_headers_to_pool(headers, local_pool);
    } else if touched_mask != all_mask {
        let mut scan_idx: usize = 0;
        for stale in headers.extract_if(|_: &String, _: &mut VecDeque<String>| {
            let keep: bool = (touched_mask & (1u32 << scan_idx)) != 0;
            scan_idx += 1;
            !keep
        }) {
            push_protocol_entry_to_pool(local_pool, stale);
        }
    }
    let new_len: usize = new_stack.len();
    if new_len == 0 {
        return;
    }
    if new_len == 1 {
        for slot in new_stack.as_mut_slice() {
            let (name, values): (String, VecDeque<String>) = mem::take(slot);
            let _: Option<VecDeque<String>> = headers.insert(name, values);
        }
        return;
    }
    for slot in new_stack.as_mut_slice() {
        let (name, values): (String, VecDeque<String>) = mem::take(slot);
        insert_staged_protocol_header(headers, name, values, local_pool);
    }
    if let Some(extra) = new_overflow {
        for (name, values) in extra {
            insert_staged_protocol_header(headers, name, values, local_pool);
        }
    }
}

/// Scans a non-root HTTP/2 or HTTP/3 request target in a single pass, rejecting fragment `#`
/// bytes and splitting `(clean_path, query_str)` at the first `?`.
///
/// # Arguments
///
/// - `&str` - Raw non-root request target.
///
/// # Returns
///
/// - `Option<(&str, &str)>` - `Some((clean_path, query_str))` when valid, or `None` if `#` is present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn split_validated_protocol_target(target: &str) -> Option<(&str, &str)> {
    let bytes: &[u8] = target.as_bytes();
    let mut query_idx: Option<usize> = None;
    for (idx, &byte) in bytes.iter().enumerate() {
        if byte == HASH_U8 {
            return None;
        }
        if byte == QUERY_U8 && query_idx.is_none() {
            query_idx = Some(idx);
        }
    }
    match query_idx {
        Some(q) => Some((&target[..q], &target[q + 1..])),
        None => Some((target, EMPTY_STR)),
    }
}

/// Computes a fast 64-bit bloom bit for a protocol header or query key.
///
/// # Arguments
///
/// - `&[u8]` - Key bytes.
///
/// # Returns
///
/// - `u64` - Single-bit mask in `1u64 << (0..64)`.
#[inline(always)]
pub(crate) fn protocol_key_bloom_bit(key: &[u8]) -> u64 {
    let len: usize = key.len();
    let first: usize = key.first().copied().unwrap_or(0) as usize;
    let last: usize = key.last().copied().unwrap_or(0) as usize;
    let mix: usize = len.wrapping_mul(31) ^ first.wrapping_mul(17) ^ last;
    1u64 << (mix & 63)
}

/// Inserts a key/value entry into a pooled request header or query map using an active pool borrow.
///
/// # Arguments
///
/// - `&mut RequestHeaders` - Destination map (headers or query parameters).
/// - `&mut Vec<(String, VecDeque<String>)>` - Borrowed worker-local entry pool.
/// - `&mut u64` - Per-map 64-bit bloom mask skipping redundant lookup hashing for unique keys.
/// - `&str` - Key string to store.
/// - `&str` - Value string to append.
#[inline(always)]
pub(crate) fn insert_pooled_map_entry(
    map: &mut RequestHeaders,
    pool: &mut Vec<(String, VecDeque<String>)>,
    seen_mask: &mut u64,
    key: &str,
    value: &str,
) {
    let key_bytes: &[u8] = key.as_bytes();
    let bit: u64 = protocol_key_bloom_bit(key_bytes);
    if (*seen_mask & bit) != 0
        && let Some(existing) = map.get_mut(key)
    {
        existing.push_back(value.to_owned());
        return;
    }
    *seen_mask |= bit;
    let mut matched_key: bool = false;
    let (mut pooled_key, mut pooled_values): (String, VecDeque<String>) = if let Some(pos) = pool
        .iter()
        .rposition(|entry: &(String, VecDeque<String>)| entry.0.as_bytes() == key_bytes)
    {
        matched_key = true;
        pool.swap_remove(pos)
    } else {
        pool.pop()
            .unwrap_or_else(|| (String::new(), VecDeque::with_capacity(1)))
    };
    if !matched_key {
        pooled_key.clear();
        pooled_key.push_str(key);
    }
    write_single_protocol_value(&mut pooled_values, value);
    let _: Option<VecDeque<String>> = map.insert(pooled_key, pooled_values);
}

/// Inserts a valueless key entry into a pooled request query map using an active pool borrow.
///
/// # Arguments
///
/// - `&mut RequestQuerys` - Destination query map.
/// - `&mut Vec<(String, VecDeque<String>)>` - Borrowed worker-local entry pool.
/// - `&str` - Key string to store with an empty value list.
#[inline(always)]
pub(crate) fn insert_pooled_empty_query_entry(
    map: &mut RequestQuerys,
    pool: &mut Vec<(String, VecDeque<String>)>,
    key: &str,
) {
    if map.contains_key(key) {
        return;
    }
    let (mut pooled_key, mut pooled_values): (String, VecDeque<String>) = pool
        .pop()
        .unwrap_or_else(|| (String::new(), VecDeque::new()));
    pooled_key.clear();
    pooled_key.push_str(key);
    pooled_values.clear();
    map.insert(pooled_key, pooled_values);
}

/// Reports whether `port_bytes` is a non-empty decimal `u16` port.
///
/// # Arguments
///
/// - `&[u8]` - Candidate ASCII port bytes after `:`.
///
/// # Returns
///
/// - `bool` - `true` when every byte is an ASCII digit and the numeric value fits in `u16`.
#[inline(always)]
fn is_valid_authority_port(port_bytes: &[u8]) -> bool {
    if port_bytes.is_empty() {
        return false;
    }
    let mut port_value: u32 = 0;
    for &byte in port_bytes {
        if AUTHORITY_BYTE_CLASS[byte as usize] != AUTHORITY_CLASS_DIGIT {
            return false;
        }
        port_value = port_value * 10 + (byte - AUTHORITY_ZERO_DIGIT) as u32;
        if port_value > u16::MAX as u32 {
            return false;
        }
    }
    true
}

/// Reports whether a raw `:authority` or `host` header value has valid RFC 9110 authority syntax.
///
/// # Arguments
///
/// - `&str` - The candidate authority or host header value.
///
/// # Returns
///
/// - `bool` - `true` when the value is syntactically valid and contains no userinfo or control bytes.
pub(crate) fn is_valid_authority_value(value: &str) -> bool {
    let bytes: &[u8] = value.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    if bytes[0] == AUTHORITY_OPEN_BRACKET {
        let mut close_idx: usize = 0;
        let mut idx: usize = 1;
        while idx < bytes.len() {
            let byte: u8 = bytes[idx];
            if byte == AUTHORITY_CLOSE_BRACKET {
                close_idx = idx;
                break;
            }
            if !byte.is_ascii_hexdigit() && byte != COLON_U8 && byte != POINT_U8 {
                return false;
            }
            idx += 1;
        }
        if close_idx <= 1 {
            return false;
        }
        let rest: &[u8] = &bytes[close_idx + 1..];
        if rest.is_empty() {
            return true;
        }
        return rest[0] == COLON_U8 && is_valid_authority_port(&rest[1..]);
    }
    let mut idx: usize = 0;
    while idx < bytes.len() {
        let byte: u8 = bytes[idx];
        let class: u8 = AUTHORITY_BYTE_CLASS[byte as usize];
        if class == AUTHORITY_CLASS_INVALID {
            return false;
        }
        if class == AUTHORITY_CLASS_SPECIAL {
            if byte != COLON_U8 || idx == 0 {
                return false;
            }
            return is_valid_authority_port(&bytes[idx + 1..]);
        }
        idx += 1;
    }
    true
}

/// Checks that the request authority and the host header name the same host.
///
/// HTTP/2 and HTTP/3 carry the authority in a pseudo header, and a client may
/// also send a `host` header beside it. RFC 9113 Section 8.3.1 makes a request
/// that names two different entities malformed, because a proxy that trusts
/// one value and an origin that trusts the other would route the same bytes
/// to different hosts. The pseudo header wins when only one of the two is
/// present.
///
/// The userinfo form is refused in both places, because RFC 9113 Section 8.3.1
/// forbids it in `:authority` and RFC 9110 Section 7.2 forbids it in `host`, and
/// a value that carries it names an entity other than the one it appears to.
///
/// # Arguments
///
/// - `&HeaderMap` - The protocol request headers.
/// - `&Uri` - The request target, carrying the authority.
///
/// # Returns
///
/// - `Result<(), RequestError>` - `Ok(())` when the authority is unambiguous, or
///   `RequestError::InvalidUrlHost` when it is not.
#[cfg(test)]
pub(crate) fn check_request_authority(headers: &HeaderMap, uri: &Uri) -> Result<(), RequestError> {
    let host_count: usize = headers.get_all(HOST).iter().count();
    if host_count > 1 {
        return Err(RequestError::InvalidUrlHost(HttpStatus::BadRequest));
    }
    let authority: Option<&str> = uri
        .authority()
        .map(|authority: &Authority| authority.as_str());
    let host: Option<&str> = match headers.get(HOST) {
        Some(value) => match value.to_str() {
            Ok(value) => Some(value),
            Err(_) => return Err(RequestError::InvalidUrlHost(HttpStatus::BadRequest)),
        },
        None => None,
    };
    if let Some(authority) = authority
        && !is_valid_authority_value(authority)
    {
        return Err(RequestError::InvalidUrlHost(HttpStatus::BadRequest));
    }
    if let Some(host) = host
        && !is_valid_authority_value(host)
    {
        return Err(RequestError::InvalidUrlHost(HttpStatus::BadRequest));
    }
    let (Some(authority), Some(host)) = (authority, host) else {
        return Ok(());
    };
    let scheme: Option<&str> = uri.scheme_str();
    if !same_authority(authority, host, scheme) {
        return Err(RequestError::InvalidUrlHost(HttpStatus::BadRequest));
    }
    Ok(())
}

/// Reports whether two authority values name the same host.
///
/// RFC 9113 Section 8.3.1 asks for the two values to be normalized before they
/// are compared, and RFC 3986 Section 6.2.3 defines the scheme based
/// normalization that a server must apply: the host is compared without regard
/// to case, and a port that is the default for the scheme is the same as no
/// port at all.
///
/// The `http` crate accepts authority values it cannot interpret, such as a
/// port that is not a number, so the values are split here instead of being
/// compared through the crate's parser.
///
/// # Arguments
///
/// - `&str` - The authority from the pseudo header.
/// - `&str` - The authority from the host header.
/// - `Option<&str>` - The scheme of the request, used to resolve the default port.
///
/// # Returns
///
/// - `bool` - `true` when both values name the same host.
pub(crate) fn same_authority(authority: &str, host: &str, scheme: Option<&str>) -> bool {
    if authority.eq_ignore_ascii_case(host) {
        return true;
    }
    let (auth_host, auth_port): (&str, Option<&str>) = split_authority_port(authority);
    let (host_host, host_port): (&str, Option<&str>) = split_authority_port(host);
    if !auth_host.eq_ignore_ascii_case(host_host) {
        return false;
    }
    let default_port: Option<&str> = match scheme {
        Some(HTTP_SCHEME) => Some(DEFAULT_HTTP_PORT_STR),
        Some(HTTPS_SCHEME) => Some(DEFAULT_HTTPS_PORT_STR),
        _ => None,
    };
    let effective_auth_port: Option<&str> = match (auth_port, default_port) {
        (Some(port), Some(default_port)) if port == default_port => None,
        (port, _) => port,
    };
    let effective_host_port: Option<&str> = match (host_port, default_port) {
        (Some(port), Some(default_port)) if port == default_port => None,
        (port, _) => port,
    };
    effective_auth_port == effective_host_port
}

/// Normalizes an authority value for comparison.
///
/// The host is lowercased and a port that is the default for the scheme is
/// dropped, so `EXAMPLE.com` and `example.com:443` name the same host for an
/// `https` request.
///
/// # Arguments
///
/// - `&str` - The authority value.
/// - `Option<&str>` - The scheme of the request, used to resolve the default port.
///
/// # Returns
///
/// - `(String, Option<String>)` - The normalized host, and the normalized port.
#[cfg(test)]
pub(crate) fn normalize_authority(
    authority: &str,
    scheme: Option<&str>,
) -> (String, Option<String>) {
    let (host, port): (&str, Option<&str>) = split_authority_port(authority);
    let host: String = host.to_ascii_lowercase();
    let port: Option<String> = port.map(|port: &str| port.to_owned());
    let default_port: Option<&str> = match scheme {
        Some(HTTP_SCHEME) => Some(DEFAULT_HTTP_PORT_STR),
        Some(HTTPS_SCHEME) => Some(DEFAULT_HTTPS_PORT_STR),
        _ => None,
    };
    match (port, default_port) {
        (Some(port), Some(default_port)) if port == default_port => (host, None),
        (port, _) => (host, port),
    }
}

/// Splits an authority value into its host and its optional port.
///
/// # Arguments
///
/// - `&str` - The authority value.
///
/// # Returns
///
/// - `(&str, Option<&str>)` - The host, and the port when the value carries one.
pub(crate) fn split_authority_port(authority: &str) -> (&str, Option<&str>) {
    let authority: &str = authority.trim();
    if authority.starts_with('[') {
        return match authority.find(']') {
            Some(end) => match authority[end + 1..].strip_prefix(':') {
                Some(port) => (&authority[..end + 1], Some(port)),
                None => (authority, None),
            },
            None => (authority, None),
        };
    }
    match authority.rsplit_once(':') {
        Some((host, port)) if !host.is_empty() && !host.contains(':') => (host, Some(port)),
        _ => (authority, None),
    }
}

/// Parses a query string into `querys` using a caller-owned entry pool.
///
/// # Arguments
///
/// - `&str` - The query string.
/// - `&mut RequestQuerys` - The map to fill.
/// - `&mut Vec<(String, VecDeque<String>)>` - Reusable entry pool.
#[inline(never)]
pub(crate) fn fill_request_querys_from_pool(
    query: &str,
    querys: &mut RequestQuerys,
    pool: &mut Vec<(String, VecDeque<String>)>,
) {
    if querys.capacity() == 0 {
        querys.reserve(4);
    }
    let mut seen_mask: u64 = if querys.is_empty() { 0 } else { u64::MAX };
    let mut param_count: usize = 0;
    let bytes: &[u8] = query.as_bytes();
    let len: usize = bytes.len();
    let mut pos: usize = 0;
    while pos < len {
        if param_count >= PROTOCOL_MAX_QUERY_PARAM_COUNT {
            break;
        }
        let mut eq_pos: Option<usize> = None;
        let mut end: usize = pos;
        while end < len {
            let b: u8 = bytes[end];
            if b == AND_U8 {
                break;
            }
            if b == EQUAL_U8 && eq_pos.is_none() {
                eq_pos = Some(end);
            }
            end += 1;
        }
        if let Some(eq) = eq_pos {
            if eq > pos {
                param_count += 1;
                insert_pooled_map_entry(
                    querys,
                    pool,
                    &mut seen_mask,
                    &query[pos..eq],
                    &query[eq + 1..end],
                );
            }
        } else if end > pos {
            param_count += 1;
            insert_pooled_empty_query_entry(querys, pool, &query[pos..end]);
        }
        pos = if end < len { end + 1 } else { len };
    }
}

/// Parses a query string into the request's query map.
///
/// A key that repeats keeps every value, because a single valued map would
/// discard all but the last occurrence without reporting anything.
///
/// # Arguments
///
/// - `&str` - The query string.
/// - `&mut RequestQuerys` - The map to fill.
#[cfg(test)]
pub(crate) fn fill_request_querys(query: &str, querys: &mut RequestQuerys) {
    if query.is_empty() {
        return;
    }
    PROTOCOL_HEADER_POOL.with(|pool: &RefCell<Vec<(String, VecDeque<String>)>>| {
        let mut pool_guard: RefMut<'_, Vec<(String, VecDeque<String>)>> = pool.borrow_mut();
        fill_request_querys_from_pool(query, querys, &mut pool_guard);
    });
}

/// Matches a bare list member without splitting quoted extension values.
///
/// # Arguments
///
/// - `&[u8]` - One Expect field value.
///
/// # Returns
///
/// - `bool` - Whether the field contains the continue token.
pub(crate) fn contains_continue_member(value: &[u8]) -> bool {
    let token: &[u8] = CONTINUE_EXPECT.as_bytes();
    let mut start: usize = 0;
    let mut quoted: bool = false;
    let mut escaped: bool = false;
    for (offset, byte) in value.iter().copied().enumerate() {
        match byte {
            _ if escaped => escaped = false,
            HTTP_QUOTED_FIELD_ESCAPE if quoted => escaped = true,
            HTTP_QUOTED_FIELD_QUOTE => quoted = !quoted,
            COMMA_U8 if !quoted => {
                if value[start..offset]
                    .trim_ascii()
                    .eq_ignore_ascii_case(token)
                {
                    return true;
                }
                start = offset + 1;
            }
            _ => {}
        }
    }
    value[start..].trim_ascii().eq_ignore_ascii_case(token)
}

/// Parses a declared body length from one header field value.
///
/// The length is a run of ASCII digits and nothing else. `str::parse` accepts
/// a leading `+`, so a header announcing `+1` would otherwise be read as `1` —
/// a value the sender could not have meant, and one that makes the declared
/// length disagree with the bytes that follow. An empty value is refused for
/// the same reason: it is not a length at all, and treating it as zero would
/// turn a malformed head into a truncated-but-successful request.
///
/// # Arguments
///
/// - `&str` - The raw header field value.
///
/// # Returns
///
/// - `Result<usize, RequestError>` - The declared length, or the refusal.
pub(crate) fn parse_ascii_length(value: &str) -> Result<usize, RequestError> {
    let bytes: &[u8] = value.trim().as_bytes();
    if bytes.is_empty() {
        return Err(RequestError::InvalidContentLength(HttpStatus::BadRequest));
    }
    let mut acc: usize = 0;
    for &byte in bytes {
        if !byte.is_ascii_digit() {
            return Err(RequestError::InvalidContentLength(HttpStatus::BadRequest));
        }
        let digit: usize = (byte - ZERO_STR_U8) as usize;
        let Some(next) = acc
            .checked_mul(10)
            .and_then(|v: usize| v.checked_add(digit))
        else {
            return Err(RequestError::InvalidContentLength(HttpStatus::BadRequest));
        };
        acc = next;
    }
    Ok(acc)
}

/// Reports whether a status code forbids a response body.
///
/// A `HEAD` response carries the length the matching `GET` would have but no
/// bytes, and the no-content statuses carry none either.
///
/// # Arguments
///
/// - `usize` - The response status code.
/// - `bool` - Whether the request method was `HEAD`.
///
/// # Returns
///
/// - `bool` - `true` when no body bytes may be emitted.
pub(crate) fn is_bodyless_status(status_code: usize, is_head: bool) -> bool {
    is_head
        || status_code < 200
        || status_code == HttpStatus::NoContent.code()
        || status_code == HttpStatus::ResetContent.code()
        || status_code == HttpStatus::NotModified.code()
}

/// Joins a request path and its query into the target carried on the wire.
///
/// # Arguments
///
/// - `&str` - The request path.
/// - `Option<&str>` - The request query string, when one is present.
///
/// # Returns
///
/// - `String` - The target including its query string and query separator.
#[cfg(test)]
pub(crate) fn request_target(path: &str, query: Option<&str>) -> String {
    match query {
        Some(query) => {
            let mut target: String = String::with_capacity(path.len() + query.len() + 1);
            target.push_str(path);
            target.push(QUESTION_MARK);
            target.push_str(query);
            target
        }
        None => path.to_owned(),
    }
}
