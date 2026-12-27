use super::*;

/// Returns the current thread's cache-line-isolated telemetry stripe index in `0..32`.
///
/// # Returns
///
/// - `usize` - Stripe index.
#[inline]
pub(crate) fn current_telemetry_stripe_index() -> usize {
    TELEMETRY_STRIPE_INDEX.with(|idx: &usize| *idx)
}

/// Returns the current Unix timestamp in seconds.
///
/// # Returns
///
/// - `u64` - Whole seconds elapsed since the Unix epoch (`0` if system clock precedes epoch).
#[inline]
pub(crate) fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Validates an RFC 9110 HTTP header token name and returns its normalized lowercase form.
///
/// # Arguments
///
/// - `&str` - Candidate header name.
///
/// # Returns
///
/// - `Result<String, OriginShieldError>` - Lowercase header name or [`OriginShieldError::InvalidHeaderName`].
pub(crate) fn normalize_header_name(raw: &str) -> Result<String, OriginShieldError> {
    const TCHAR_PUNCT: &[u8] = b"!#$%&'*+-.^_`|~";
    let trimmed: &str = raw.trim();
    if trimmed.is_empty() {
        return Err(OriginShieldError::InvalidHeaderName(raw.to_owned()));
    }
    for &byte in trimmed.as_bytes() {
        if !byte.is_ascii_alphanumeric() && !TCHAR_PUNCT.contains(&byte) {
            return Err(OriginShieldError::InvalidHeaderName(raw.to_owned()));
        }
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Validates an HTTP header field value rejecting control characters and CRLF injection.
///
/// # Arguments
///
/// - `&str` - Candidate header value.
///
/// # Returns
///
/// - `Result<String, OriginShieldError>` - Validated header value or [`OriginShieldError::InvalidHeaderValue`].
pub(crate) fn validate_header_value(raw: &str) -> Result<String, OriginShieldError> {
    if raw.is_empty() {
        return Err(OriginShieldError::InvalidHeaderValue(raw.to_owned()));
    }
    for &byte in raw.as_bytes() {
        let invalid_ctl: bool = byte < 0x20 && byte != b'\t';
        if invalid_ctl || byte == 0x7F {
            return Err(OriginShieldError::InvalidHeaderValue(raw.to_owned()));
        }
    }
    Ok(raw.to_owned())
}

/// Normalizes a route path rule, enforcing a leading `/` and trimming trailing `/` except on root `"/"`.
///
/// # Arguments
///
/// - `&str` - Candidate route path or prefix rule.
///
/// # Returns
///
/// - `Result<String, OriginShieldError>` - Normalized path string or [`OriginShieldError::InvalidPathRule`].
pub(crate) fn normalize_route_path(raw: &str) -> Result<String, OriginShieldError> {
    let trimmed: &str = raw.trim();
    if trimmed.is_empty() || !trimmed.starts_with('/') {
        return Err(OriginShieldError::InvalidPathRule(raw.to_owned()));
    }
    if trimmed == ROOT_PATH {
        return Ok(ROOT_PATH.to_owned());
    }
    let stripped: &str = trimmed.trim_end_matches('/');
    if stripped.is_empty() {
        return Ok(ROOT_PATH.to_owned());
    }
    Ok(stripped.to_owned())
}

/// Parses an IPv4 or IPv6 CIDR string (or bare IP host address) into a normalized inclusive interval.
///
/// # Arguments
///
/// - `&str` - CIDR specification (e.g. `"173.245.48.0/20"`, `"10.0.0.1"`, `"2400:cb00::/32"`).
///
/// # Returns
///
/// - `Result<ParsedCidrEntry, OriginShieldError>` - Parsed IPv4 `(start, end, prefix_len)` or IPv6 `(start, end)` range.
pub(crate) fn parse_cidr_entry(raw: &str) -> Result<ParsedCidrEntry, OriginShieldError> {
    let trimmed: &str = raw.trim();
    if trimmed.is_empty() {
        return Err(OriginShieldError::InvalidCidr(raw.to_owned()));
    }
    let (addr_str, prefix_opt): (&str, Option<&str>) = match trimmed.split_once('/') {
        Some((addr, prefix)) => (addr, Some(prefix)),
        None => (trimmed, None),
    };
    let ip: IpAddr = addr_str
        .parse::<IpAddr>()
        .map_err(|_: AddrParseError| OriginShieldError::InvalidCidr(raw.to_owned()))?;
    match ip {
        IpAddr::V4(v4) => {
            let prefix_len: u8 = match prefix_opt {
                Some(p) => p
                    .parse::<u8>()
                    .map_err(|_: ParseIntError| OriginShieldError::InvalidCidr(raw.to_owned()))?,
                None => 32,
            };
            if prefix_len > 32 {
                return Err(OriginShieldError::InvalidCidr(raw.to_owned()));
            }
            let addr_u32: u32 = u32::from(v4);
            let (start, end): (u32, u32) = if prefix_len == 0 {
                (0u32, u32::MAX)
            } else {
                let mask: u32 = u32::MAX << (32 - prefix_len);
                let start_ip: u32 = addr_u32 & mask;
                let end_ip: u32 = start_ip | !mask;
                (start_ip, end_ip)
            };
            Ok((Some((start, end, prefix_len)), None))
        }
        IpAddr::V6(v6) => {
            let prefix_len: u8 = match prefix_opt {
                Some(p) => p
                    .parse::<u8>()
                    .map_err(|_: ParseIntError| OriginShieldError::InvalidCidr(raw.to_owned()))?,
                None => 128,
            };
            if prefix_len > 128 {
                return Err(OriginShieldError::InvalidCidr(raw.to_owned()));
            }
            let addr_u128: u128 = u128::from(v6);
            let (start, end): (u128, u128) = if prefix_len == 0 {
                (0u128, u128::MAX)
            } else {
                let mask: u128 = u128::MAX << (128 - prefix_len);
                let start_ip: u128 = addr_u128 & mask;
                let end_ip: u128 = start_ip | !mask;
                (start_ip, end_ip)
            };
            Ok((None, Some((start, end))))
        }
    }
}

/// Merges overlapping or adjacent IPv4 inclusive intervals into sorted disjoint ranges.
///
/// # Arguments
///
/// - `Vec<V4Interval>` - Raw IPv4 intervals.
///
/// # Returns
///
/// - `Box<[V4Interval]>` - Sorted disjoint merged intervals.
pub(crate) fn merge_v4_intervals(mut raw: Vec<V4Interval>) -> Box<[V4Interval]> {
    raw.sort_unstable();
    let mut merged: Vec<V4Interval> = Vec::with_capacity(raw.len());
    for (start, end) in raw {
        if let Some(last) = merged.last_mut()
            && u64::from(start) <= u64::from(last.1) + 1
        {
            if end > last.1 {
                last.1 = end;
            }
        } else {
            merged.push((start, end));
        }
    }
    merged.into_boxed_slice()
}

/// Compiles IPv4 CIDR intervals into an `O(1)` DIR-16 lookup table with `/17`–`/32` disjoint buckets.
///
/// # Arguments
///
/// - `&[(u32, u32, u8)]` - Parsed `(start, end, prefix_len)` IPv4 entries.
///
/// # Returns
///
/// - `V4Dir16AllowTable` - Compiled DIR-16 IPv4 allowlist table.
pub(crate) fn compile_v4_dir16_table(raw: &[(u32, u32, u8)]) -> V4Dir16AllowTable {
    let mut tbl16: Box<[u32; DIR16_TABLE_LEN]> = Box::new([0u32; DIR16_TABLE_LEN]);
    if raw.is_empty() {
        return V4Dir16AllowTable {
            has_entries: false,
            tbl16,
            long_buckets: Box::from([]),
        };
    }
    let mut long_by_p16: HashMap<usize, Vec<V4Interval>> = HashMap::new();
    for &(start, end, prefix_len) in raw {
        if prefix_len <= 16 {
            let p_start: usize = (start >> 16) as usize;
            let p_end: usize = (end >> 16) as usize;
            for slot in &mut tbl16[p_start..=p_end] {
                *slot = DIR16_DIRECT_HIT;
            }
        } else {
            let p16: usize = (start >> 16) as usize;
            long_by_p16.entry(p16).or_default().push((start, end));
        }
    }
    let mut long_keys: Vec<usize> = long_by_p16.keys().copied().collect();
    long_keys.sort_unstable();
    let mut long_buckets: Vec<Box<[V4Interval]>> = Vec::with_capacity(long_keys.len());
    for p16 in long_keys {
        if tbl16[p16] == DIR16_DIRECT_HIT {
            continue;
        }
        let entries: Vec<V4Interval> = long_by_p16.remove(&p16).unwrap_or_default();
        let merged: Box<[V4Interval]> = merge_v4_intervals(entries);
        let bucket_idx: usize = long_buckets.len();
        long_buckets.push(merged);
        tbl16[p16] = DIR16_INDIRECT_BIT | (bucket_idx as u32);
    }
    V4Dir16AllowTable {
        has_entries: true,
        tbl16,
        long_buckets: long_buckets.into_boxed_slice(),
    }
}

/// Performs an `O(1)` DIR-16 IPv4 membership lookup.
///
/// # Arguments
///
/// - `&V4Dir16AllowTable` - Compiled DIR-16 table.
/// - `u32` - Host-order IPv4 address.
///
/// # Returns
///
/// - `bool` - `true` when `ip` matches a trusted IPv4 CIDR.
#[inline]
pub(crate) fn lookup_v4_dir16(table: &V4Dir16AllowTable, ip: u32) -> bool {
    if !table.has_entries {
        return false;
    }
    let entry: u32 = table.tbl16[(ip >> 16) as usize];
    if entry == 0 {
        return false;
    }
    if entry == DIR16_DIRECT_HIT {
        return true;
    }
    let bucket: &[V4Interval] = &table.long_buckets[(entry & !DIR16_INDIRECT_BIT) as usize];
    let idx: usize = bucket.partition_point(|&(start, _): &V4Interval| start <= ip);
    if idx > 0 {
        let (_, end): V4Interval = bucket[idx - 1];
        return ip <= end;
    }
    false
}

/// Compiles IPv6 CIDR ranges into a sorted disjoint binary-search table.
///
/// # Arguments
///
/// - `Vec<V6Interval>` - Raw IPv6 inclusive intervals.
///
/// # Returns
///
/// - `V6AllowTable` - Compiled binary-search IPv6 table.
pub(crate) fn compile_v6_table(mut raw: Vec<V6Interval>) -> V6AllowTable {
    raw.sort_unstable();
    let mut merged: Vec<V6Interval> = Vec::with_capacity(raw.len());
    for (start, end) in raw {
        if let Some(last) = merged.last_mut()
            && start <= last.1.saturating_add(1)
        {
            if end > last.1 {
                last.1 = end;
            }
        } else {
            merged.push((start, end));
        }
    }
    V6AllowTable {
        intervals: merged.into_boxed_slice(),
    }
}

/// Performs a binary-search IPv6 membership lookup.
///
/// # Arguments
///
/// - `&V6AllowTable` - Compiled sorted disjoint IPv6 table.
/// - `u128` - Host-order IPv6 address.
///
/// # Returns
///
/// - `bool` - `true` when `ip` matches a trusted IPv6 CIDR.
#[inline]
pub(crate) fn lookup_v6(table: &V6AllowTable, ip: u128) -> bool {
    let intervals: &[V6Interval] = &table.intervals;
    if intervals.is_empty() {
        return false;
    }
    let idx: usize = intervals.partition_point(|&(start, _): &V6Interval| start <= ip);
    if idx > 0 {
        let (_, end): V6Interval = intervals[idx - 1];
        return ip <= end;
    }
    false
}

/// Normalizes IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to plain IPv4.
///
/// # Arguments
///
/// - `IpAddr` - Candidate peer IP address.
///
/// # Returns
///
/// - `IpAddr` - Normalized IPv4 or native IPv6 address.
#[inline]
pub(crate) fn normalize_peer_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

/// Performs constant-time byte-slice equality using a 64-bit length-check and full-length XOR fold.
///
/// # Arguments
///
/// - `&[u8]` - First byte slice.
/// - `&[u8]` - Second byte slice.
///
/// # Returns
///
/// - `bool` - `true` iff both slices have identical length and contents.
#[inline]
pub(crate) fn constant_time_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    let max_len: usize = a.len().max(b.len());
    let mut diff: u64 = (a.len() as u64) ^ (b.len() as u64);
    let mut idx: usize = 0;
    while idx < max_len {
        let lhs: u8 = if idx < a.len() { a[idx] } else { 0 };
        let rhs: u8 = if idx < b.len() { b[idx] } else { 0 };
        diff |= u64::from(lhs ^ rhs);
        idx += 1;
    }
    diff == 0
}

/// Decodes one lowercase or uppercase ASCII hexadecimal nibble.
///
/// # Arguments
///
/// - `u8` - Candidate ASCII hex character.
///
/// # Returns
///
/// - `Option<u8>` - Decoded 4-bit value (`0..=15`) or `None` for non-hex bytes.
#[inline]
pub(crate) fn decode_hex_nibble(byte: u8) -> Option<u8> {
    if byte.is_ascii_digit() {
        return Some(byte - b'0');
    }
    if (b'a'..=b'f').contains(&byte) {
        return Some(byte - b'a' + 10);
    }
    if (b'A'..=b'F').contains(&byte) {
        return Some(byte - b'A' + 10);
    }
    None
}

/// Decodes a 64-character hex string into a fixed 32-byte HMAC-SHA256 digest.
///
/// # Arguments
///
/// - `&str` - Candidate 64-character hexadecimal string.
///
/// # Returns
///
/// - `Option<[u8; 32]>` - Decoded 32-byte digest or `None` on invalid length/characters.
pub(crate) fn decode_hex_32(hex_str: &str) -> Option<[u8; 32]> {
    let bytes: &[u8] = hex_str.as_bytes();
    if bytes.len() != HMAC_SHA256_HEX_LEN {
        return None;
    }
    let mut out: [u8; 32] = [0u8; 32];
    let mut idx: usize = 0;
    while idx < 32 {
        let hi: u8 = decode_hex_nibble(bytes[idx * 2])?;
        let lo: u8 = decode_hex_nibble(bytes[idx * 2 + 1])?;
        out[idx] = (hi << 4) | lo;
        idx += 1;
    }
    Some(out)
}

/// Encodes a 32-byte digest into a 64-character lowercase hexadecimal string.
///
/// # Arguments
///
/// - `&[u8; 32]` - 32-byte digest to encode.
///
/// # Returns
///
/// - `String` - 64-character lowercase hex string.
pub(crate) fn encode_hex_32(digest: &[u8; 32]) -> String {
    const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out: Vec<u8> = Vec::with_capacity(HMAC_SHA256_HEX_LEN);
    for &byte in digest {
        out.push(HEX_DIGITS[(byte >> 4) as usize]);
        out.push(HEX_DIGITS[(byte & 0x0F) as usize]);
    }
    String::from_utf8(out).unwrap_or_default()
}

/// Computes an HMAC-SHA256 digest using a precompiled [`ring::hmac::Key`].
///
/// # Arguments
///
/// - `&Key` - Precompiled HMAC-SHA256 key.
/// - `&[u8]` - Input message bytes.
///
/// # Returns
///
/// - `[u8; 32]` - 32-byte HMAC-SHA256 authentication tag.
#[inline]
pub(crate) fn compute_hmac_with_key(key: &Key, message: &[u8]) -> [u8; 32] {
    let tag: Tag = hmac::sign(key, message);
    let mut out: [u8; 32] = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

/// Parses a `t=<unix_secs>,v1=<64-hex>` signature header value.
///
/// # Arguments
///
/// - `&str` - Raw signature header value.
///
/// # Returns
///
/// - `Option<(u64, [u8; 32])>` - `(timestamp_secs, digest)` when syntactically valid.
pub(crate) fn parse_hmac_sig_header(raw: &str) -> Option<(u64, [u8; 32])> {
    let mut ts_opt: Option<u64> = None;
    let mut sig_opt: Option<[u8; 32]> = None;
    for part in raw.split(',') {
        let token: &str = part.trim();
        if let Some(ts_str) = token.strip_prefix(SIG_TIMESTAMP_PREFIX) {
            let parsed: u64 = ts_str.parse::<u64>().ok()?;
            ts_opt = Some(parsed);
        } else if let Some(hex_str) = token.strip_prefix(SIG_V1_PREFIX) {
            let digest: [u8; 32] = decode_hex_32(hex_str)?;
            sig_opt = Some(digest);
        }
    }
    let ts: u64 = ts_opt?;
    let sig: [u8; 32] = sig_opt?;
    Some((ts, sig))
}

/// Formats the canonical signing payload `"<timestamp_secs>.<METHOD>.<PATH>"`.
///
/// # Arguments
///
/// - `u64` - Unix timestamp in seconds.
/// - `&Method` - HTTP request method.
/// - `&str` - Request path.
///
/// # Returns
///
/// - `String` - Canonical signing payload string.
pub(crate) fn format_canonical_signing_payload(
    timestamp_secs: u64,
    method: &Method,
    path: &str,
) -> String {
    let method_str: String = method.to_string();
    format!("{timestamp_secs}.{method_str}.{path}")
}

/// Reports whether `path` matches `prefix` on a segment boundary (`path == prefix` or `path` starts with `prefix/`).
///
/// # Arguments
///
/// - `&str` - Incoming request path.
/// - `&str` - Normalized prefix rule.
///
/// # Returns
///
/// - `bool` - `true` on segment-bounded match.
#[inline]
pub(crate) fn matches_segment_prefix(path: &str, prefix: &str) -> bool {
    if prefix == ROOT_PATH {
        return path.starts_with('/');
    }
    if !path.starts_with(prefix) {
        return false;
    }
    let rest: &[u8] = &path.as_bytes()[prefix.len()..];
    rest.is_empty() || rest[0] == b'/'
}

/// Resolves the HTTP reason phrase for a rejection status code.
///
/// # Arguments
///
/// - `usize` - HTTP rejection status code (`400..=599`).
///
/// # Returns
///
/// - `&'static str` - Canonical reason phrase.
#[inline]
pub(crate) fn reject_reason_phrase(status_code: usize) -> &'static str {
    match status_code {
        STATUS_FORBIDDEN => REASON_FORBIDDEN,
        STATUS_NOT_FOUND => REASON_NOT_FOUND,
        STATUS_NO_RESPONSE => REASON_NO_RESPONSE,
        _ => REASON_ORIGIN_BLOCKED,
    }
}

/// Pre-builds frozen HTTP/1.1 full and `HEAD` wire frames for blocked requests.
///
/// # Arguments
///
/// - `usize` - HTTP rejection status code.
/// - `&str` - Validated `Content-Type` header value.
/// - `&[u8]` - Rejection body payload bytes.
/// - `bool` - Whether to include `x-origin-shield: rejected` in the frozen frame.
///
/// # Returns
///
/// - `(Box<[u8]>, Box<[u8]>)` - `(frozen_h1_full, frozen_h1_head)`.
pub(crate) fn build_frozen_reject_frames(
    status_code: usize,
    content_type: &str,
    body: &[u8],
    emit_shield_header: bool,
) -> (Box<[u8]>, Box<[u8]>) {
    let reason: &'static str = reject_reason_phrase(status_code);
    let body_len_str: String = body.len().to_string();
    let mut head: Vec<u8> = Vec::with_capacity(128 + content_type.len());
    head.extend_from_slice(WIRE_HTTP11_PREFIX.as_bytes());
    head.extend_from_slice(status_code.to_string().as_bytes());
    head.push(b' ');
    head.extend_from_slice(reason.as_bytes());
    head.extend_from_slice(WIRE_CONTENT_TYPE_PREFIX.as_bytes());
    head.extend_from_slice(content_type.as_bytes());
    head.extend_from_slice(WIRE_CONTENT_LENGTH_PREFIX.as_bytes());
    head.extend_from_slice(body_len_str.as_bytes());
    if emit_shield_header {
        head.extend_from_slice(WIRE_SHIELD_REJECTED_HEADER.as_bytes());
    }
    head.extend_from_slice(WIRE_CRLF_END.as_bytes());
    let mut full: Vec<u8> = Vec::with_capacity(head.len() + body.len());
    full.extend_from_slice(&head);
    full.extend_from_slice(body);
    (full.into_boxed_slice(), head.into_boxed_slice())
}

/// Inserts or updates the per-request [`OriginShieldSummary`] in `ctx`, reusing any existing keep-alive slot.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `OriginShieldSummary` - Summary value to record.
#[inline]
pub(crate) fn stash_summary_reusing_slot(ctx: &mut Context, summary: OriginShieldSummary) {
    let _: &mut Context = ctx.set_attribute(ORIGIN_SHIELD_ATTR, summary);
}

/// Looks up the first header value matching `lower_name` case-insensitively in `headers`.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Incoming request header map.
/// - `&str` - Normalized lowercase header name.
///
/// # Returns
///
/// - `Option<&'a str>` - First header value slice, if present.
#[inline]
pub(crate) fn find_request_header_value<'a>(
    headers: &'a RequestHeaders,
    lower_name: &str,
) -> Option<&'a str> {
    if let Some(vals) = headers.get(lower_name) {
        return vals.front().map(String::as_str);
    }
    for (name, vals) in headers.iter() {
        if name.len() == lower_name.len() && name.eq_ignore_ascii_case(lower_name) {
            return vals.front().map(String::as_str);
        }
    }
    None
}

/// Removes all headers matching `lower_name` case-insensitively from `headers` and returns the removed entry count.
///
/// # Arguments
///
/// - `&mut RequestHeaders` - Mutable incoming request header map.
/// - `&str` - Normalized lowercase header name to strip.
///
/// # Returns
///
/// - `usize` - Number of matching header entries removed.
pub(crate) fn strip_request_header_case_insensitive(
    headers: &mut RequestHeaders,
    lower_name: &str,
) -> usize {
    let before: usize = headers.len();
    headers.retain(|name: &String, _: &mut VecDeque<String>| {
        !(name.len() == lower_name.len() && name.eq_ignore_ascii_case(lower_name))
    });
    before.saturating_sub(headers.len())
}

/// Removes all response headers matching any name in `strip_list` case-insensitively and returns removed count.
///
/// # Arguments
///
/// - `&mut ResponseHeaders` - Mutable outgoing response header map.
/// - `&[String]` - Normalized lowercase header names to scrub.
///
/// # Returns
///
/// - `usize` - Number of response header entries removed.
pub(crate) fn strip_response_headers_case_insensitive(
    headers: &mut ResponseHeaders,
    strip_list: &[String],
) -> usize {
    if strip_list.is_empty() || headers.is_empty() {
        return 0;
    }
    let before: usize = headers.len();
    headers.retain(|name: &String, _: &mut VecDeque<String>| {
        !strip_list
            .iter()
            .any(|target: &String| name.len() == target.len() && name.eq_ignore_ascii_case(target))
    });
    before.saturating_sub(headers.len())
}

/// Reports whether `outcome` represents a verified secret or HMAC signature.
///
/// # Arguments
///
/// - `SecretCheckOutcome` - Secret verification outcome.
///
/// # Returns
///
/// - `bool` - `true` for primary static, secondary static, or valid HMAC outcomes.
#[inline]
pub(crate) fn is_secret_outcome_valid(outcome: SecretCheckOutcome) -> bool {
    const VALID_OUTCOMES: [SecretCheckOutcome; 3] = [
        SecretCheckOutcome::PrimaryStatic,
        SecretCheckOutcome::SecondaryStatic,
        SecretCheckOutcome::ValidHmac,
    ];
    VALID_OUTCOMES.contains(&outcome)
}

/// Reports whether `mode` requires a valid secret (either mandatory or as part of `CidrOrSecret`).
///
/// # Arguments
///
/// - `OriginShieldMode` - Verification mode to inspect.
///
/// # Returns
///
/// - `bool` - `true` when secret verification is needed.
#[inline]
pub(crate) fn mode_requires_secret(mode: OriginShieldMode) -> bool {
    const SECRET_MODES: [OriginShieldMode; 3] = [
        OriginShieldMode::SecretOnly,
        OriginShieldMode::CidrAndSecret,
        OriginShieldMode::CidrOrSecret,
    ];
    SECRET_MODES.contains(&mode)
}

/// Reports whether `mode` requires a trusted CIDR (either mandatory or as part of `CidrOrSecret`).
///
/// # Arguments
///
/// - `OriginShieldMode` - Verification mode to inspect.
///
/// # Returns
///
/// - `bool` - `true` when CIDR verification is needed.
#[inline]
pub(crate) fn mode_requires_cidr(mode: OriginShieldMode) -> bool {
    const CIDR_MODES: [OriginShieldMode; 3] = [
        OriginShieldMode::CidrOnly,
        OriginShieldMode::CidrAndSecret,
        OriginShieldMode::CidrOrSecret,
    ];
    CIDR_MODES.contains(&mode)
}
