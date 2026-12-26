use super::*;

/// Returns the calling thread's stable telemetry stripe index in `0..TELEMETRY_STRIPES`.
///
/// # Returns
///
/// - `usize` - Cache-line-isolated stripe index.
#[inline(always)]
pub(crate) fn current_stripe_idx() -> usize {
    THREAD_STRIPE_IDX.with(|idx: &usize| *idx)
}

/// Compares two byte slices in constant time with respect to their contents.
///
/// # Arguments
///
/// - `&[u8]` - First byte slice.
/// - `&[u8]` - Second byte slice.
///
/// # Returns
///
/// - `bool` - `true` when lengths and every byte match identically.
#[inline]
pub(crate) fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff: u8 = 0;
    let mut idx: usize = 0;
    let len: usize = left.len();
    while idx < len {
        diff |= left[idx] ^ right[idx];
        idx += 1;
    }
    diff == 0
}

/// Encodes a 32-byte SHA-256 digest into a 44-byte padded standard Base64 stack buffer.
///
/// # Arguments
///
/// - `&[u8; SHA256_RAW_LEN]` - Raw 32-byte SHA-256 digest.
/// - `&'a mut [MaybeUninit<u8>; SHA256_B64_LEN]` - Uninitialized 44-byte stack destination.
///
/// # Returns
///
/// - `&'a str` - Borrowed 44-byte ASCII Base64 string slice backed by `dst`.
#[inline]
pub(crate) fn base64_encode_32_into<'a>(
    input: &[u8; SHA256_RAW_LEN],
    dst: &'a mut [MaybeUninit<u8>; SHA256_B64_LEN],
) -> &'a str {
    let mut in_idx: usize = 0;
    let mut out_idx: usize = 0;
    while in_idx < 30 {
        let b0: usize = usize::from(input[in_idx]);
        let b1: usize = usize::from(input[in_idx + 1]);
        let b2: usize = usize::from(input[in_idx + 2]);
        dst[out_idx].write(BASE64_ALPHABET[b0 >> 2]);
        dst[out_idx + 1].write(BASE64_ALPHABET[((b0 & 0x03) << 4) | (b1 >> 4)]);
        dst[out_idx + 2].write(BASE64_ALPHABET[((b1 & 0x0f) << 2) | (b2 >> 6)]);
        dst[out_idx + 3].write(BASE64_ALPHABET[b2 & 0x3f]);
        in_idx += 3;
        out_idx += 4;
    }
    let b30: usize = usize::from(input[30]);
    let b31: usize = usize::from(input[31]);
    dst[40].write(BASE64_ALPHABET[b30 >> 2]);
    dst[41].write(BASE64_ALPHABET[((b30 & 0x03) << 4) | (b31 >> 4)]);
    dst[42].write(BASE64_ALPHABET[(b31 & 0x0f) << 2]);
    dst[43].write(BYTE_BASE64_PAD);
    // SAFETY: All 44 bytes of `dst` were initialized with ASCII Base64 characters above.
    unsafe {
        let bytes: &[u8] = slice::from_raw_parts(dst.as_ptr().cast::<u8>(), SHA256_B64_LEN);
        from_utf8_unchecked(bytes)
    }
}

/// Encodes a 64-byte SHA-512 digest into an 88-byte padded standard Base64 stack buffer.
///
/// # Arguments
///
/// - `&[u8; SHA512_RAW_LEN]` - Raw 64-byte SHA-512 digest.
/// - `&'a mut [MaybeUninit<u8>; SHA512_B64_LEN]` - Uninitialized 88-byte stack destination.
///
/// # Returns
///
/// - `&'a str` - Borrowed 88-byte ASCII Base64 string slice backed by `dst`.
#[inline]
pub(crate) fn base64_encode_64_into<'a>(
    input: &[u8; SHA512_RAW_LEN],
    dst: &'a mut [MaybeUninit<u8>; SHA512_B64_LEN],
) -> &'a str {
    let mut in_idx: usize = 0;
    let mut out_idx: usize = 0;
    while in_idx < 63 {
        let b0: usize = usize::from(input[in_idx]);
        let b1: usize = usize::from(input[in_idx + 1]);
        let b2: usize = usize::from(input[in_idx + 2]);
        dst[out_idx].write(BASE64_ALPHABET[b0 >> 2]);
        dst[out_idx + 1].write(BASE64_ALPHABET[((b0 & 0x03) << 4) | (b1 >> 4)]);
        dst[out_idx + 2].write(BASE64_ALPHABET[((b1 & 0x0f) << 2) | (b2 >> 6)]);
        dst[out_idx + 3].write(BASE64_ALPHABET[b2 & 0x3f]);
        in_idx += 3;
        out_idx += 4;
    }
    let b63: usize = usize::from(input[63]);
    dst[84].write(BASE64_ALPHABET[b63 >> 2]);
    dst[85].write(BASE64_ALPHABET[(b63 & 0x03) << 4]);
    dst[86].write(BYTE_BASE64_PAD);
    dst[87].write(BYTE_BASE64_PAD);
    // SAFETY: All 88 bytes of `dst` were initialized with ASCII Base64 characters above.
    unsafe {
        let bytes: &[u8] = slice::from_raw_parts(dst.as_ptr().cast::<u8>(), SHA512_B64_LEN);
        from_utf8_unchecked(bytes)
    }
}

/// Computes SHA-256 over `body` and encodes its Base64 representation directly into `dst`.
///
/// # Arguments
///
/// - `&[u8]` - Payload bytes to hash.
/// - `&'a mut [MaybeUninit<u8>; SHA256_B64_LEN]` - Stack output buffer.
///
/// # Returns
///
/// - `&'a str` - 44-byte padded standard Base64 SHA-256 digest.
#[inline]
pub(crate) fn compute_sha256_b64_into<'a>(
    body: &[u8],
    dst: &'a mut [MaybeUninit<u8>; SHA256_B64_LEN],
) -> &'a str {
    let computed: Digest = digest(&SHA256, body);
    let mut raw: [u8; SHA256_RAW_LEN] = [0u8; SHA256_RAW_LEN];
    raw.copy_from_slice(computed.as_ref());
    base64_encode_32_into(&raw, dst)
}

/// Computes SHA-512 over `body` and encodes its Base64 representation directly into `dst`.
///
/// # Arguments
///
/// - `&[u8]` - Payload bytes to hash.
/// - `&'a mut [MaybeUninit<u8>; SHA512_B64_LEN]` - Stack output buffer.
///
/// # Returns
///
/// - `&'a str` - 88-byte padded standard Base64 SHA-512 digest.
#[inline]
pub(crate) fn compute_sha512_b64_into<'a>(
    body: &[u8],
    dst: &'a mut [MaybeUninit<u8>; SHA512_B64_LEN],
) -> &'a str {
    let computed: Digest = digest(&SHA512, body);
    let mut raw: [u8; SHA512_RAW_LEN] = [0u8; SHA512_RAW_LEN];
    raw.copy_from_slice(computed.as_ref());
    base64_encode_64_into(&raw, dst)
}

/// Formats an RFC 9530 `Content-Digest` / `Repr-Digest` dictionary value for `body`.
///
/// # Arguments
///
/// - `&[u8]` - Payload bytes to digest.
/// - `bool` - Whether to include a `sha-256` member.
/// - `bool` - Whether to include a `sha-512` member.
///
/// # Returns
///
/// - `String` - Formatted RFC 8941 byte-sequence dictionary header value.
pub(crate) fn format_digest_header(
    body: &[u8],
    include_sha256: bool,
    include_sha512: bool,
) -> String {
    let cap: usize = (if include_sha256 {
        MEMBER_SHA256_PREFIX.len() + SHA256_B64_LEN + 1
    } else {
        0
    }) + (if include_sha512 {
        MEMBER_SHA512_PREFIX.len() + SHA512_B64_LEN + 1
    } else {
        0
    }) + (if include_sha256 && include_sha512 {
        MEMBER_SEPARATOR.len()
    } else {
        0
    });
    let mut out: String = String::with_capacity(cap);
    if include_sha256 {
        let mut buf: [MaybeUninit<u8>; SHA256_B64_LEN] =
            [const { MaybeUninit::uninit() }; SHA256_B64_LEN];
        let b64: &str = compute_sha256_b64_into(body, &mut buf);
        out.push_str(MEMBER_SHA256_PREFIX);
        out.push_str(b64);
        out.push(':');
    }
    if include_sha512 {
        if include_sha256 {
            out.push_str(MEMBER_SEPARATOR);
        }
        let mut buf: [MaybeUninit<u8>; SHA512_B64_LEN] =
            [const { MaybeUninit::uninit() }; SHA512_B64_LEN];
        let b64: &str = compute_sha512_b64_into(body, &mut buf);
        out.push_str(MEMBER_SHA512_PREFIX);
        out.push_str(b64);
        out.push(':');
    }
    out
}

/// Validates whether `key` conforms to RFC 8941 Section 3.1.2 dictionary key grammar.
///
/// # Arguments
///
/// - `&str` - Candidate dictionary key token.
///
/// # Returns
///
/// - `bool` - `true` when `key` is a syntactically valid RFC 8941 key.
#[inline]
pub(crate) fn is_valid_sf_key(key: &str) -> bool {
    let bytes: &[u8] = key.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    let first: u8 = bytes[0];
    if !(first.is_ascii_lowercase() || first == BYTE_SF_KEY_STAR) {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b: &u8| SF_KEY_CHAR_LUT[usize::from(*b)])
}

/// Validates whether every byte in `bytes` is an ASCII standard Base64 character.
///
/// # Arguments
///
/// - `&[u8]` - Candidate Base64 byte slice.
///
/// # Returns
///
/// - `bool` - `true` when non-empty and all bytes lie in `[A-Za-z0-9+/=]`.
#[inline]
pub(crate) fn is_valid_base64_bytes(bytes: &[u8]) -> bool {
    !bytes.is_empty() && bytes.iter().all(|b: &u8| BASE64_CHAR_LUT[usize::from(*b)])
}

/// Parses an RFC 9530 `Content-Digest` or `Repr-Digest` structured dictionary header.
///
/// Unknown valid algorithm tokens are skipped cleanly while malformed RFC 8941 syntax
/// or wrong Base64 lengths for `sha-256`/`sha-512` return [`HttpDigestError::MalformedDigest`].
///
/// # Arguments
///
/// - `&str` - Raw `Content-Digest` or `Repr-Digest` header value.
///
/// # Returns
///
/// - `HttpDigestResult<Vec<DigestEntry>>` - Parsed supported digest entries or syntax error.
pub(crate) fn parse_digest_dictionary(header_value: &str) -> HttpDigestResult<Vec<DigestEntry>> {
    let trimmed_all: &str = header_value.trim();
    if trimmed_all.is_empty() {
        return Err(HttpDigestError::MalformedDigest);
    }
    let mut entries: Vec<DigestEntry> = Vec::new();
    let mut member_count: usize = 0;
    for raw_member in trimmed_all.split(',') {
        member_count += 1;
        if member_count > MAX_DICTIONARY_MEMBERS {
            return Err(HttpDigestError::MalformedDigest);
        }
        let member: &str = raw_member.trim();
        let (key_val, _params): (&str, &str) = match member.split_once(';') {
            Some(pair) => pair,
            None => (member, ""),
        };
        let Some((raw_key, raw_val)) = key_val.split_once('=') else {
            return Err(HttpDigestError::MalformedDigest);
        };
        let key: &str = raw_key.trim();
        if !is_valid_sf_key(key) {
            return Err(HttpDigestError::MalformedDigest);
        }
        let val: &str = raw_val.trim();
        let Some(inner_b64) = val
            .strip_prefix(':')
            .and_then(|s: &str| s.strip_suffix(':'))
        else {
            return Err(HttpDigestError::MalformedDigest);
        };
        if !is_valid_base64_bytes(inner_b64.as_bytes()) {
            return Err(HttpDigestError::MalformedDigest);
        }
        if let Some(alg) = DigestAlgorithm::from_token(key) {
            if inner_b64.len() != alg.base64_len() {
                return Err(HttpDigestError::MalformedDigest);
            }
            entries.push(DigestEntry {
                algorithm: alg,
                base64: inner_b64.to_owned(),
            });
        }
    }
    Ok(entries)
}

/// Parses an RFC 9530 `Want-Content-Digest` or `Want-Repr-Digest` preference header (`0..=10`).
///
/// # Arguments
///
/// - `&str` - Raw `Want-Content-Digest` or `Want-Repr-Digest` header value.
///
/// # Returns
///
/// - `WantDigestPreferences` - Parsed algorithm weights for `sha-256` and `sha-512`.
pub(crate) fn parse_want_digest_header(header_value: &str) -> WantDigestPreferences {
    let mut prefs: WantDigestPreferences = WantDigestPreferences::default();
    let mut member_count: usize = 0;
    for raw_member in header_value.split(',') {
        member_count += 1;
        if member_count > MAX_DICTIONARY_MEMBERS {
            break;
        }
        let member: &str = raw_member.trim();
        let key_val: &str = match member.split_once(';') {
            Some((head, _)) => head,
            None => member,
        };
        let Some((raw_key, raw_weight)) = key_val.split_once('=') else {
            continue;
        };
        let key: &str = raw_key.trim();
        let Some(alg) = DigestAlgorithm::from_token(key) else {
            continue;
        };
        let Ok(weight) = raw_weight.trim().parse::<u8>() else {
            continue;
        };
        if weight > MAX_DIGEST_PREFERENCE {
            continue;
        }
        match alg {
            DigestAlgorithm::Sha256 => prefs.sha256 = Some(weight),
            DigestAlgorithm::Sha512 => prefs.sha512 = Some(weight),
        }
    }
    prefs
}

/// Merges a parsed [`WantDigestPreferences`] header into `acc` using RFC 8941 last-member-wins semantics.
///
/// # Arguments
///
/// - `&mut WantDigestPreferences` - Accumulated preference weights.
/// - `WantDigestPreferences` - Newly parsed header preference weights.
#[inline]
pub(crate) fn merge_want_preferences(acc: &mut WantDigestPreferences, next: WantDigestPreferences) {
    if next.sha256.is_some() {
        acc.sha256 = next.sha256;
    }
    if next.sha512.is_some() {
        acc.sha512 = next.sha512;
    }
}

/// Validates and normalizes a route prefix (requiring leading `/` and trimming trailing `/` except `"/"`).
///
/// # Arguments
///
/// - `&str` - Raw configured route prefix.
///
/// # Returns
///
/// - `HttpDigestResult<String>` - Normalized segment-bounded route prefix.
pub(crate) fn normalize_route_prefix(raw: &str) -> HttpDigestResult<String> {
    if !raw.starts_with('/') {
        return Err(HttpDigestError::InvalidPath(raw.to_owned()));
    }
    let trimmed: &str = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        return Ok("/".to_owned());
    }
    Ok(trimmed.to_owned())
}

/// Reports whether `path` matches a normalized segment-bounded `prefix`.
///
/// # Arguments
///
/// - `&str` - Incoming HTTP request path.
/// - `&str` - Normalized prefix (either `"/"` or `"/a/b"` without trailing slash).
///
/// # Returns
///
/// - `bool` - `true` when `path` equals `prefix` or begins with `prefix/` (or `prefix == "/"`).
#[inline]
pub(crate) fn matches_segment_prefix(path: &str, prefix: &str) -> bool {
    if prefix == "/" {
        return true;
    }
    if let Some(rest) = path.strip_prefix(prefix) {
        return rest.is_empty() || rest.starts_with('/');
    }
    false
}

/// Reports whether `method` is a state-mutating HTTP method (`POST`, `PUT`, `PATCH`, `DELETE`).
///
/// # Arguments
///
/// - `&Method` - Incoming HTTP request method.
///
/// # Returns
///
/// - `bool` - `true` for `POST`, `PUT`, `PATCH`, or `DELETE`.
#[inline(always)]
pub(crate) fn is_mutating_method(method: &Method) -> bool {
    matches!(
        method,
        Method::Post | Method::Put | Method::Patch | Method::Delete
    )
}
