use super::*;

/// Returns the current Unix timestamp in milliseconds via a monotonic 64-bit clock anchor.
///
/// # Returns
///
/// - `u64` - Milliseconds since Unix epoch.
#[inline(always)]
pub(crate) fn gateway_now_ms() -> u64 {
    let anchor: &GatewayClockAnchor = GATEWAY_CLOCK_ANCHOR.get_or_init(|| {
        let unix_ms: u64 = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|dur: Duration| {
                dur.as_secs()
                    .wrapping_mul(MILLIS_PER_SECOND)
                    .wrapping_add(u64::from(dur.subsec_millis()))
            })
            .unwrap_or(0);
        GatewayClockAnchor {
            instant: Instant::now(),
            unix_ms,
        }
    });
    let elapsed: Duration = anchor.instant.elapsed();
    anchor
        .unix_ms
        .wrapping_add(elapsed.as_secs().wrapping_mul(MILLIS_PER_SECOND))
        .wrapping_add(u64::from(elapsed.subsec_millis()))
}

/// Borrows the last value of a lowercased HTTP request header without heap allocation.
///
/// # Arguments
///
/// - `&'a Request` - Incoming HTTP request.
/// - `&str` - Lowercased header key name.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed last header value, if present.
#[inline(always)]
pub(crate) fn request_header_back<'a>(req: &'a Request, lower_key: &str) -> Option<&'a str> {
    if req.get_headers().is_empty() {
        return None;
    }
    req.get_headers()
        .get(lower_key)
        .and_then(|values: &VecDeque<String>| values.back())
        .map(String::as_str)
}

/// Extracts the first non-empty path segment after a leading `/` without allocating.
///
/// # Arguments
///
/// - `&str` - Incoming request path or normalized prefix.
///
/// # Returns
///
/// - `&str` - Leading segment slice, or `""` for root `"/"`.
#[inline(always)]
pub(crate) fn first_path_segment(path: &str) -> &str {
    let bytes: &[u8] = path.as_bytes();
    let start: usize = usize::from(!bytes.is_empty() && bytes[0] == ASCII_SLASH);
    let rest: &[u8] = &bytes[start..];
    if rest.is_empty() {
        return "";
    }
    let end: usize = match rest.iter().position(|b: &u8| *b == ASCII_SLASH) {
        Some(pos) => pos,
        None => rest.len(),
    };
    &path[start..start + end]
}

/// Normalizes a route prefix so segment-boundary matching is canonical.
///
/// # Arguments
///
/// - `&str` - Raw route prefix.
///
/// # Returns
///
/// - `String` - Prefix beginning with `/` and without trailing `/` (except `"/"`).
pub(crate) fn normalize_prefix(prefix: &str) -> String {
    let trimmed: &str = prefix.trim();
    if trimmed.is_empty() || trimmed == "/" {
        return "/".to_owned();
    }
    let with_slash: String = if trimmed.starts_with('/') {
        trimmed.to_owned()
    } else {
        format!("/{trimmed}")
    };
    with_slash.trim_end_matches('/').to_owned()
}

/// Rewrites an incoming request path and query parameters directly onto `base_url` in one allocation.
///
/// # Arguments
///
/// - `&str` - Normalized upstream base URL (no trailing slash).
/// - `&Request` - Incoming HTTP request.
/// - `&str` - Normalized matched prefix.
/// - `bool` - Whether to strip `prefix` from the forwarded path.
///
/// # Returns
///
/// - `String` - Complete upstream URL ready for `http-request`.
#[inline]
pub(crate) fn build_upstream_url_from_request(
    base_url: &str,
    req: &Request,
    prefix: &str,
    strip_prefix: bool,
) -> String {
    let path: &str = req.get_path();
    let forward_path: &str = if strip_prefix && prefix != "/" {
        let stripped: &str = path.strip_prefix(prefix).unwrap_or(path);
        if stripped.is_empty() { "/" } else { stripped }
    } else if path.is_empty() {
        "/"
    } else {
        path
    };
    let querys: &RequestQuerys = req.get_querys();
    if querys.is_empty() {
        let mut url: String = String::with_capacity(base_url.len() + forward_path.len());
        url.push_str(base_url);
        url.push_str(forward_path);
        return url;
    }
    let mut query_len: usize = 0;
    for (k, vals) in querys {
        for v in vals {
            query_len += 1 + k.len() + if v.is_empty() { 0 } else { 1 + v.len() };
        }
    }
    let mut url: String = String::with_capacity(base_url.len() + forward_path.len() + query_len);
    url.push_str(base_url);
    url.push_str(forward_path);
    let mut first: bool = true;
    for (k, vals) in querys {
        for v in vals {
            url.push(if first { '?' } else { '&' });
            first = false;
            url.push_str(k);
            if !v.is_empty() {
                url.push('=');
                url.push_str(v);
            }
        }
    }
    url
}

/// Inserts non-trivial lowercased `Connection` header tokens into `tokens` lazily.
///
/// # Arguments
///
/// - `&str` - Raw `Connection` header value.
/// - `&mut HashSet<String>` - Destination set receiving custom nominated header names.
#[inline]
pub(crate) fn collect_custom_connection_tokens(val: &str, tokens: &mut HashSet<String>) {
    let whole: &str = val.trim();
    if whole.is_empty()
        || whole.eq_ignore_ascii_case(KEEP_ALIVE)
        || whole.eq_ignore_ascii_case(HEADER_VALUE_CLOSE)
    {
        return;
    }
    for part in whole.split(',') {
        let trimmed: &str = part.trim();
        if trimmed.is_empty()
            || trimmed.eq_ignore_ascii_case(KEEP_ALIVE)
            || trimmed.eq_ignore_ascii_case(HEADER_VALUE_CLOSE)
        {
            continue;
        }
        tokens.insert(trimmed.to_ascii_lowercase());
    }
}

/// Appends one IPv4 octet (`0..=255`) as ASCII decimal digits into `dst`, returning the updated cursor.
///
/// # Arguments
///
/// - `*mut u8` - Destination stack buffer pointer with at least 3 writable bytes from `pos`.
/// - `usize` - Current write offset.
/// - `u8` - Octet value.
///
/// # Returns
///
/// - `usize` - Updated write offset.
#[inline(always)]
pub(crate) unsafe fn write_ipv4_octet(dst: *mut u8, mut pos: usize, octet: u8) -> usize {
    unsafe {
        if octet >= 100 {
            dst.add(pos).write(ASCII_ZERO + (octet / 100));
            dst.add(pos + 1).write(ASCII_ZERO + ((octet / 10) % 10));
            dst.add(pos + 2).write(ASCII_ZERO + (octet % 10));
            pos += 3;
        } else if octet >= 10 {
            dst.add(pos).write(ASCII_ZERO + (octet / 10));
            dst.add(pos + 1).write(ASCII_ZERO + (octet % 10));
            pos += 2;
        } else {
            dst.add(pos).write(ASCII_ZERO + octet);
            pos += 1;
        }
    }
    pos
}

/// Extracts custom lowercased header names listed in incoming request `Connection` headers.
///
/// # Arguments
///
/// - `&Request` - Incoming HTTP request.
///
/// # Returns
///
/// - `HashSet<String>` - Custom nominated header names (empty without allocation on standard `keep-alive`/`close`).
#[inline]
pub(crate) fn extract_request_connection_tokens(req: &Request) -> HashSet<String> {
    let mut tokens: HashSet<String> = HashSet::new();
    if let Some(values) = req.get_headers().get(CONNECTION) {
        for val in values {
            collect_custom_connection_tokens(val, &mut tokens);
        }
    }
    tokens
}

/// Extracts custom lowercased header names listed in upstream response `Connection` headers in `O(1)`.
///
/// # Arguments
///
/// - `&HashMapXxHash3_64<String, String>` - Upstream response headers (stored lowercased by `http-request`).
///
/// # Returns
///
/// - `HashSet<String>` - Custom nominated header names (empty without allocation on standard `keep-alive`/`close`).
#[inline]
pub(crate) fn extract_response_connection_tokens(
    headers: &HashMapXxHash3_64<String, String>,
) -> HashSet<String> {
    let mut tokens: HashSet<String> = HashSet::new();
    if let Some(val) = headers.get(CONNECTION) {
        collect_custom_connection_tokens(val, &mut tokens);
    }
    tokens
}
