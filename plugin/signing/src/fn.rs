use super::*;

/// Executes one register-rotating scalar SHA-256 compression round.
///
/// # Arguments
///
/// - `(u32, u32, u32, &mut u32)` - Registers `(a, b, c, &mut d)`.
/// - `(u32, u32, u32, &mut u32)` - Registers `(e, f, g, &mut h)`.
/// - `u32` - Message schedule word `w[i]`.
/// - `u32` - Round constant `k[i]`.
#[inline(always)]
pub(crate) fn sha256_step(
    abcd: (u32, u32, u32, &mut u32),
    efgh: (u32, u32, u32, &mut u32),
    w: u32,
    k: u32,
) {
    let (a, b, c, d): (u32, u32, u32, &mut u32) = abcd;
    let (e, f, g, h): (u32, u32, u32, &mut u32) = efgh;
    let s1: u32 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
    let ch: u32 = (e & f) ^ ((!e) & g);
    let t1: u32 = (*h)
        .wrapping_add(s1)
        .wrapping_add(ch)
        .wrapping_add(k)
        .wrapping_add(w);
    let s0: u32 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
    let maj: u32 = (a & b) ^ (a & c) ^ (b & c);
    *d = (*d).wrapping_add(t1);
    *h = t1.wrapping_add(s0.wrapping_add(maj));
}

/// Computes one next SHA-256 message schedule word from its four predecessors.
///
/// # Arguments
///
/// - `u32` - Word `w[t - 16]`.
/// - `u32` - Word `w[t - 15]`.
/// - `u32` - Word `w[t - 7]`.
/// - `u32` - Word `w[t - 2]`.
///
/// # Returns
///
/// - `u32` - Expanded schedule word `w[t]`.
#[inline(always)]
pub(crate) fn sha256_w_next(w0: u32, w1: u32, w9: u32, w14: u32) -> u32 {
    let s0: u32 = w1.rotate_right(7) ^ w1.rotate_right(18) ^ (w1 >> 3);
    let s1: u32 = w14.rotate_right(17) ^ w14.rotate_right(19) ^ (w14 >> 10);
    w0.wrapping_add(s0).wrapping_add(w9).wrapping_add(s1)
}

/// Expands the rolling 16-word SHA-256 message schedule in place.
///
/// # Arguments
///
/// - `&mut [u32; 16]` - Rolling 16-word message schedule window.
#[inline(always)]
pub(crate) fn sha256_expand_16(w: &mut [u32; 16]) {
    w[0] = sha256_w_next(w[0], w[1], w[9], w[14]);
    w[1] = sha256_w_next(w[1], w[2], w[10], w[15]);
    w[2] = sha256_w_next(w[2], w[3], w[11], w[0]);
    w[3] = sha256_w_next(w[3], w[4], w[12], w[1]);
    w[4] = sha256_w_next(w[4], w[5], w[13], w[2]);
    w[5] = sha256_w_next(w[5], w[6], w[14], w[3]);
    w[6] = sha256_w_next(w[6], w[7], w[15], w[4]);
    w[7] = sha256_w_next(w[7], w[8], w[0], w[5]);
    w[8] = sha256_w_next(w[8], w[9], w[1], w[6]);
    w[9] = sha256_w_next(w[9], w[10], w[2], w[7]);
    w[10] = sha256_w_next(w[10], w[11], w[3], w[8]);
    w[11] = sha256_w_next(w[11], w[12], w[4], w[9]);
    w[12] = sha256_w_next(w[12], w[13], w[5], w[10]);
    w[13] = sha256_w_next(w[13], w[14], w[6], w[11]);
    w[14] = sha256_w_next(w[14], w[15], w[7], w[12]);
    w[15] = sha256_w_next(w[15], w[0], w[8], w[13]);
}

/// Executes 16 fully unrolled register-rotating scalar SHA-256 rounds.
///
/// # Arguments
///
/// - `&mut [u32; 8]` - Working registers `[a, b, c, d, e, f, g, h]`.
/// - `&[u32; 16]` - Current 16-word message schedule window.
/// - `&[u32; 16]` - 16 round constants for this block.
#[inline(always)]
pub(crate) fn sha256_rounds_16(regs: &mut [u32; 8], w: &[u32; 16], k: &[u32; 16]) {
    let mut a: u32 = regs[0];
    let mut b: u32 = regs[1];
    let mut c: u32 = regs[2];
    let mut d: u32 = regs[3];
    let mut e: u32 = regs[4];
    let mut f: u32 = regs[5];
    let mut g: u32 = regs[6];
    let mut h: u32 = regs[7];
    sha256_step((a, b, c, &mut d), (e, f, g, &mut h), w[0], k[0]);
    sha256_step((h, a, b, &mut c), (d, e, f, &mut g), w[1], k[1]);
    sha256_step((g, h, a, &mut b), (c, d, e, &mut f), w[2], k[2]);
    sha256_step((f, g, h, &mut a), (b, c, d, &mut e), w[3], k[3]);
    sha256_step((e, f, g, &mut h), (a, b, c, &mut d), w[4], k[4]);
    sha256_step((d, e, f, &mut g), (h, a, b, &mut c), w[5], k[5]);
    sha256_step((c, d, e, &mut f), (g, h, a, &mut b), w[6], k[6]);
    sha256_step((b, c, d, &mut e), (f, g, h, &mut a), w[7], k[7]);
    sha256_step((a, b, c, &mut d), (e, f, g, &mut h), w[8], k[8]);
    sha256_step((h, a, b, &mut c), (d, e, f, &mut g), w[9], k[9]);
    sha256_step((g, h, a, &mut b), (c, d, e, &mut f), w[10], k[10]);
    sha256_step((f, g, h, &mut a), (b, c, d, &mut e), w[11], k[11]);
    sha256_step((e, f, g, &mut h), (a, b, c, &mut d), w[12], k[12]);
    sha256_step((d, e, f, &mut g), (h, a, b, &mut c), w[13], k[13]);
    sha256_step((c, d, e, &mut f), (g, h, a, &mut b), w[14], k[14]);
    sha256_step((b, c, d, &mut e), (f, g, h, &mut a), w[15], k[15]);
    regs[0] = a;
    regs[1] = b;
    regs[2] = c;
    regs[3] = d;
    regs[4] = e;
    regs[5] = f;
    regs[6] = g;
    regs[7] = h;
}

/// Compresses one 64-byte FIPS 180-4 SHA-256 block into `state`.
///
/// # Arguments
///
/// - `&mut [u32; 8]` - Running SHA-256 hash state.
/// - `&[u8; 64]` - 512-bit input block.
#[inline]
pub(crate) fn sha256_compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w: [u32; 16] = [
        u32::from_be_bytes([block[0], block[1], block[2], block[3]]),
        u32::from_be_bytes([block[4], block[5], block[6], block[7]]),
        u32::from_be_bytes([block[8], block[9], block[10], block[11]]),
        u32::from_be_bytes([block[12], block[13], block[14], block[15]]),
        u32::from_be_bytes([block[16], block[17], block[18], block[19]]),
        u32::from_be_bytes([block[20], block[21], block[22], block[23]]),
        u32::from_be_bytes([block[24], block[25], block[26], block[27]]),
        u32::from_be_bytes([block[28], block[29], block[30], block[31]]),
        u32::from_be_bytes([block[32], block[33], block[34], block[35]]),
        u32::from_be_bytes([block[36], block[37], block[38], block[39]]),
        u32::from_be_bytes([block[40], block[41], block[42], block[43]]),
        u32::from_be_bytes([block[44], block[45], block[46], block[47]]),
        u32::from_be_bytes([block[48], block[49], block[50], block[51]]),
        u32::from_be_bytes([block[52], block[53], block[54], block[55]]),
        u32::from_be_bytes([block[56], block[57], block[58], block[59]]),
        u32::from_be_bytes([block[60], block[61], block[62], block[63]]),
    ];
    let mut regs: [u32; 8] = *state;
    sha256_rounds_16(&mut regs, &w, &SHA256_K_BLOCKS[0]);
    sha256_expand_16(&mut w);
    sha256_rounds_16(&mut regs, &w, &SHA256_K_BLOCKS[1]);
    sha256_expand_16(&mut w);
    sha256_rounds_16(&mut regs, &w, &SHA256_K_BLOCKS[2]);
    sha256_expand_16(&mut w);
    sha256_rounds_16(&mut regs, &w, &SHA256_K_BLOCKS[3]);
    state[0] = state[0].wrapping_add(regs[0]);
    state[1] = state[1].wrapping_add(regs[1]);
    state[2] = state[2].wrapping_add(regs[2]);
    state[3] = state[3].wrapping_add(regs[3]);
    state[4] = state[4].wrapping_add(regs[4]);
    state[5] = state[5].wrapping_add(regs[5]);
    state[6] = state[6].wrapping_add(regs[6]);
    state[7] = state[7].wrapping_add(regs[7]);
}

/// Converts eight big-endian SHA-256 state words into a 32-byte digest.
///
/// # Arguments
///
/// - `&[u32; 8]` - Final SHA-256 state words.
///
/// # Returns
///
/// - `[u8; 32]` - 256-bit digest.
#[inline(always)]
pub(crate) fn sha256_state_to_bytes(state: &[u32; 8]) -> [u8; 32] {
    let mut out: [u8; 32] = [0u8; 32];
    out[0..4].copy_from_slice(&state[0].to_be_bytes());
    out[4..8].copy_from_slice(&state[1].to_be_bytes());
    out[8..12].copy_from_slice(&state[2].to_be_bytes());
    out[12..16].copy_from_slice(&state[3].to_be_bytes());
    out[16..20].copy_from_slice(&state[4].to_be_bytes());
    out[20..24].copy_from_slice(&state[5].to_be_bytes());
    out[24..28].copy_from_slice(&state[6].to_be_bytes());
    out[28..32].copy_from_slice(&state[7].to_be_bytes());
    out
}

/// Computes the FIPS 180-4 SHA-256 digest of `data`.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
///
/// # Returns
///
/// - `[u8; 32]` - 256-bit SHA-256 digest.
#[inline]
pub(crate) fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher: Sha256State = Sha256State::new();
    hasher.update(data);
    hasher.finalize()
}

/// Precomputes the ipad and opad SHA-256 midstates for an HMAC-SHA256 secret key.
///
/// # Arguments
///
/// - `&[u8]` - Secret key bytes.
/// - `Option<u64>` - Optional Unix epoch expiration timestamp in seconds.
///
/// # Returns
///
/// - `CompiledKey` - Precomputed midstate pair ready for zero-key-hash verification.
pub(crate) fn compile_hmac_key(secret: &[u8], expires_at: Option<u64>) -> CompiledKey {
    let mut key_block: [u8; 64] = [0u8; 64];
    if secret.len() > 64 {
        let hashed: [u8; 32] = sha256_bytes(secret);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..secret.len()].copy_from_slice(secret);
    }
    let mut ipad: [u8; 64] = [0x36; 64];
    let mut opad: [u8; 64] = [0x5c; 64];
    let mut i: usize = 0;
    while i < 64 {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
        i += 1;
    }
    let mut ipad_state: [u32; 8] = SHA256_INIT;
    let mut opad_state: [u32; 8] = SHA256_INIT;
    sha256_compress(&mut ipad_state, &ipad);
    sha256_compress(&mut opad_state, &opad);
    CompiledKey {
        ipad_state,
        opad_state,
        expires_at,
    }
}

/// Finalizes the single-block outer HMAC-SHA256 compression from `opad_state` and `inner_digest`.
///
/// # Arguments
///
/// - `[u32; 8]` - Precomputed opad SHA-256 midstate (64 bytes absorbed).
/// - `&[u8; 32]` - 32-byte inner SHA-256 digest.
///
/// # Returns
///
/// - `[u8; 32]` - Final 256-bit HMAC-SHA256 tag.
#[inline(always)]
pub(crate) fn hmac_finish_outer(mut opad_state: [u32; 8], inner_digest: &[u8; 32]) -> [u8; 32] {
    let mut block: [u8; 64] = [0u8; 64];
    block[..32].copy_from_slice(inner_digest);
    block[32] = 0x80;
    block[56..64].copy_from_slice(&HMAC_OUTER_BIT_LEN_BE);
    sha256_compress(&mut opad_state, &block);
    sha256_state_to_bytes(&opad_state)
}

/// Encodes a 32-byte digest into 64 lowercase ASCII hexadecimal bytes on the stack.
///
/// # Arguments
///
/// - `&[u8; 32]` - 32-byte digest.
///
/// # Returns
///
/// - `[u8; 64]` - Lowercase ASCII hexadecimal encoding.
#[inline(always)]
pub(crate) fn encode_hex_32(digest: &[u8; 32]) -> [u8; 64] {
    let mut out: [u8; 64] = [0u8; 64];
    let mut i: usize = 0;
    while i < 32 {
        let pair: [u8; 2] = HEX_LOWER_PAIRS[digest[i] as usize];
        out[i * 2] = pair[0];
        out[i * 2 + 1] = pair[1];
        i += 1;
    }
    out
}

/// Decodes a 64-character hex signature (optionally prefixed with `sha256=`) into a 32-byte array.
///
/// # Arguments
///
/// - `&str` - Raw signature header value.
///
/// # Returns
///
/// - `Option<[u8; 32]>` - Decoded 32-byte tag, or `None` when malformed.
#[inline]
pub(crate) fn decode_signature_hex(raw: &str) -> Option<[u8; 32]> {
    let trimmed: &str = raw.trim();
    let hex_part: &str = trimmed.strip_prefix(SIG_PREFIX_SHA256).unwrap_or(trimmed);
    let bytes: &[u8] = hex_part.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out: [u8; 32] = [0u8; 32];
    let mut i: usize = 0;
    while i < 32 {
        let hi: u8 = HEX_DECODE_LUT[bytes[i * 2] as usize];
        let lo: u8 = HEX_DECODE_LUT[bytes[i * 2 + 1] as usize];
        if (hi | lo) >= 16 {
            return None;
        }
        out[i] = (hi << 4) | lo;
        i += 1;
    }
    Some(out)
}

/// Compares two byte slices in constant time without early exit on differing bytes.
///
/// # Arguments
///
/// - `&[u8]` - First byte slice.
/// - `&[u8]` - Second byte slice.
///
/// # Returns
///
/// - `bool` - `true` when lengths and every byte match identically.
#[inline(never)]
pub(crate) fn constant_time_eq_bytes(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff: u8 = 0;
    let mut i: usize = 0;
    while i < left.len() {
        diff |= left[i] ^ right[i];
        i += 1;
    }
    diff == 0
}

/// Returns current Unix epoch seconds using a process-wide monotonic anchor.
///
/// # Returns
///
/// - `u64` - Seconds since Unix epoch without per-request `SystemTime::now()` syscalls.
#[inline]
pub(crate) fn current_unix_secs() -> u64 {
    let anchor: &SigningClockAnchor = SIGNING_CLOCK_ANCHOR.get_or_init(|| {
        let unix_secs: u64 = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|dur: Duration| dur.as_secs())
            .unwrap_or(0);
        SigningClockAnchor {
            instant: Instant::now(),
            unix_secs,
        }
    });
    anchor
        .unix_secs
        .saturating_add(anchor.instant.elapsed().as_secs())
}

/// Maps an HTTP [`Method`] to its bitmask flag in `SIGNING_METHOD_*`.
///
/// # Arguments
///
/// - `&Method` - Request HTTP method.
///
/// # Returns
///
/// - `u16` - Bitmask flag representing the method.
#[inline(always)]
pub(crate) fn method_to_mask(method: &Method) -> u16 {
    match method {
        Method::Get => SIGNING_METHOD_GET,
        Method::Post => SIGNING_METHOD_POST,
        Method::Put => SIGNING_METHOD_PUT,
        Method::Delete => SIGNING_METHOD_DELETE,
        Method::Patch => SIGNING_METHOD_PATCH,
        Method::Head => SIGNING_METHOD_HEAD,
        Method::Options => SIGNING_METHOD_OPTIONS,
        Method::Connect => SIGNING_METHOD_CONNECT,
        Method::Trace => SIGNING_METHOD_TRACE,
        Method::Unknown(_) => SIGNING_METHOD_ANY,
    }
}

/// Normalizes a path prefix by stripping trailing slashes while preserving `"/"`.
///
/// # Arguments
///
/// - `&str` - Raw path prefix.
///
/// # Returns
///
/// - `String` - Normalized path prefix.
pub(crate) fn normalize_prefix(prefix: &str) -> String {
    let trimmed: &str = prefix.trim();
    if trimmed == ROOT_PREFIX {
        return ROOT_PREFIX.to_owned();
    }
    let stripped: &str = trimmed.trim_end_matches('/');
    if stripped.is_empty() {
        ROOT_PREFIX.to_owned()
    } else {
        stripped.to_owned()
    }
}

/// Reports whether `path` matches normalized `prefix` on a segment boundary.
///
/// # Arguments
///
/// - `&str` - Incoming request path.
/// - `&str` - Normalized path prefix.
///
/// # Returns
///
/// - `bool` - `true` when matched.
#[inline]
pub(crate) fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    if prefix == ROOT_PREFIX {
        return true;
    }
    let Some(rest) = path.strip_prefix(prefix) else {
        return false;
    };
    rest.is_empty() || rest.as_bytes()[0] == BYTE_SLASH
}

/// Looks up a canonical lowercase header value in `O(1)` time without allocations.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Request header map.
/// - `&str` - Canonical lowercase header name.
///
/// # Returns
///
/// - `Option<&'a str>` - Last value slice if present.
#[inline(always)]
pub(crate) fn find_header_back_ref<'a>(
    headers: &'a RequestHeaders,
    lower_name: &str,
) -> Option<&'a str> {
    if headers.is_empty() {
        return None;
    }
    headers
        .get(lower_name)
        .and_then(|vals: &VecDeque<String>| vals.back())
        .map(String::as_str)
}

/// Computes a 64-bit `XxHash3_64` replay fingerprint for `(key_id, nonce)`.
///
/// # Arguments
///
/// - `&str` - Key identifier.
/// - `&str` - Request nonce string.
///
/// # Returns
///
/// - `u64` - 64-bit fingerprint used for shard routing and replay lookup.
#[inline(always)]
pub(crate) fn nonce_fingerprint(key_id: &str, nonce: &str) -> u64 {
    let mut hasher: XxHash3_64 = XxHash3_64::with_seed(0);
    hasher.write(key_id.as_bytes());
    hasher.write(&[0u8]);
    hasher.write(nonce.as_bytes());
    hasher.finish()
}

/// Builds a pre-serialized HTTP/1.1 `401 Unauthorized` wire buffer with `WWW-Authenticate: Signature`.
///
/// # Arguments
///
/// - `&[u8]` - Plain-text rejection body bytes.
///
/// # Returns
///
/// - `Vec<u8>` - Complete prebuilt HTTP/1.1 response wire bytes.
pub(crate) fn build_reject_wire(body: &[u8]) -> Vec<u8> {
    let mut resp: Response = Response::default();
    resp.set_status_code(HttpStatus::Unauthorized.code())
        .set_header(HEADER_WWW_AUTHENTICATE, VALUE_WWW_AUTHENTICATE)
        .set_header(CONTENT_TYPE, REJECT_CONTENT_TYPE)
        .set_body(body);
    resp.build()
}

/// Feeds sorted query entries from `request` directly into `hasher` without building a canonical string.
///
/// # Arguments
///
/// - `&Request` - Incoming Hyperlane request.
/// - `&mut Sha256State` - Active streaming HMAC inner SHA-256 state.
pub(crate) fn feed_request_query_sorted(request: &Request, hasher: &mut Sha256State) {
    let querys: &HashMapXxHash3_64<String, VecDeque<String>> = request.get_querys();
    if querys.is_empty() {
        return;
    }
    let mut pairs: Vec<(&str, &str)> = Vec::with_capacity(querys.len());
    for (k, vals) in querys {
        for v in vals {
            pairs.push((k.as_str(), v.as_str()));
        }
    }
    pairs.sort_unstable();
    let mut first: bool = true;
    for (k, v) in pairs {
        if !first {
            hasher.update(BYTE_AMP);
        }
        first = false;
        hasher.update(k.as_bytes());
        hasher.update(BYTE_EQ);
        hasher.update(v.as_bytes());
    }
}
