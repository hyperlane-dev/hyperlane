use super::*;

/// Returns the calling worker thread's cache-line-isolated telemetry stripe index (`0..TELEMETRY_STRIPE_COUNT`).
///
/// # Returns
///
/// - `usize` - Thread-local stripe index.
#[inline(always)]
pub(crate) fn current_telemetry_stripe() -> usize {
    THREAD_TELEMETRY_STRIPE.with(|idx: &usize| *idx)
}

/// Returns the current UNIX epoch timestamp in whole seconds.
///
/// # Returns
///
/// - `u64` - Whole seconds elapsed since `1970-01-01T00:00:00Z`.
#[inline(always)]
pub(crate) fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d: Duration| d.as_secs())
}

/// Computes a 64-bit `XxHash3_64` digest over `bytes` for sharded keyset and token-cache lookup.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
///
/// # Returns
///
/// - `u64` - Deterministic 64-bit `XxHash3_64` hash.
#[inline(always)]
pub(crate) fn xxhash3_bytes(bytes: &[u8]) -> u64 {
    let mut hasher: XxHash3_64 = XxHash3_64::new();
    hasher.write(bytes);
    hasher.finish()
}

/// Maps a 64-bit hash to a shard index in `0..CACHE_SHARD_COUNT`.
///
/// # Arguments
///
/// - `u64` - 64-bit hash digest.
///
/// # Returns
///
/// - `usize` - Shard slot index.
#[inline(always)]
pub(crate) fn shard_index_for_hash(hash: u64) -> usize {
    (hash as usize) & CACHE_SHARD_MASK
}

/// Sets the bit for `byte` inside a 256-bit prefilter mask.
///
/// # Arguments
///
/// - `&mut ByteMask256` - Target 256-bit byte mask.
/// - `u8` - Byte value to record.
#[inline(always)]
pub(crate) fn mask256_set(mask: &mut ByteMask256, byte: u8) {
    mask[(byte >> 6) as usize] |= 1u64 << (byte & 63);
}

/// Tests whether `byte` is present in a 256-bit prefilter mask.
///
/// # Arguments
///
/// - `&ByteMask256` - Compiled 256-bit byte mask.
/// - `u8` - Candidate byte value.
///
/// # Returns
///
/// - `bool` - `true` when the bit for `byte` is set.
#[inline(always)]
pub(crate) fn mask256_contains(mask: &ByteMask256, byte: u8) -> bool {
    (mask[(byte >> 6) as usize] & (1u64 << (byte & 63))) != 0
}

/// Converts an HTTP [`Method`] into its bypass bitmask flag.
///
/// # Arguments
///
/// - `&Method` - Incoming HTTP request method.
///
/// # Returns
///
/// - `u16` - Single-bit method flag (`METHOD_BIT_*`).
#[inline(always)]
pub(crate) fn method_to_bit(method: &Method) -> u16 {
    match method {
        Method::Get => METHOD_BIT_GET,
        Method::Head => METHOD_BIT_HEAD,
        Method::Post => METHOD_BIT_POST,
        Method::Put => METHOD_BIT_PUT,
        Method::Patch => METHOD_BIT_PATCH,
        Method::Delete => METHOD_BIT_DELETE,
        Method::Options => METHOD_BIT_OPTIONS,
        _ => METHOD_BIT_OTHER,
    }
}

/// Checks whether a header/cookie/realm string contains forbidden control, quote, or whitespace bytes.
///
/// # Arguments
///
/// - `&[u8]` - Candidate byte slice.
/// - `bool` - When `true`, rejects ASCII space and double-quote characters as well.
///
/// # Returns
///
/// - `bool` - `true` when an unsafe byte is present.
#[inline]
pub(crate) fn has_invalid_header_bytes(bytes: &[u8], forbid_space_and_quote: bool) -> bool {
    for &b in bytes {
        if b < BYTE_SPACE || b == BYTE_DEL {
            return true;
        }
        if forbid_space_and_quote && (b == BYTE_SPACE || b == b'"' || b == b'\\') {
            return true;
        }
    }
    false
}

/// Validates and normalizes a configured bypass path or prefix (starts with `/`, no trailing `/` except `"/"`).
///
/// # Arguments
///
/// - `&str` - Raw configured bypass path or prefix.
///
/// # Returns
///
/// - `JwksVerifierResult<Box<str>>` - Normalized path or [`JwksVerifierError::InvalidBypassPath`].
pub(crate) fn normalize_bypass_path(raw: &str) -> JwksVerifierResult<Box<str>> {
    let bytes: &[u8] = raw.as_bytes();
    if bytes.is_empty() || bytes[0] != BYTE_SLASH || has_invalid_header_bytes(bytes, true) {
        return Err(JwksVerifierError::InvalidBypassPath(raw.to_owned()));
    }
    let trimmed: &str = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        Ok(Box::from(ROOT_PATH))
    } else {
        Ok(Box::from(trimmed))
    }
}

/// Reports whether `path` matches normalized `prefix` at a clean `/` segment boundary.
///
/// # Arguments
///
/// - `&str` - Incoming request path.
/// - `&str` - Normalized prefix without trailing slash (except `"/"`).
///
/// # Returns
///
/// - `bool` - `true` when `path` equals `prefix` or starts with `prefix/`.
#[inline(always)]
pub(crate) fn matches_segment_prefix(path: &str, prefix: &str) -> bool {
    let pb: &[u8] = path.as_bytes();
    let pre: &[u8] = prefix.as_bytes();
    pb.len() >= pre.len()
        && pb[..pre.len()] == *pre
        && (pb.len() == pre.len() || pb[pre.len()] == BYTE_SLASH)
}

/// Finds the first ASCII `'.'` byte in `bytes[start..]` using 16-byte NEON (`aarch64`),
/// 16-byte SSE2 (`x86_64`), or 8-byte SWAR fallback.
///
/// # Arguments
///
/// - `&[u8]` - Raw JWT byte slice.
/// - `usize` - Starting byte offset.
///
/// # Returns
///
/// - `Option<usize>` - Absolute index of the first `'.'` byte, or `None`.
#[inline]
pub(crate) fn find_dot_simd(bytes: &[u8], start: usize) -> Option<usize> {
    let len: usize = bytes.len();
    let mut idx: usize = start;
    #[cfg(target_arch = "aarch64")]
    unsafe {
        let ptr: *const u8 = bytes.as_ptr();
        let vdot: uint8x16_t = vdupq_n_u8(BYTE_DOT);
        while idx + 16 <= len {
            let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
            let eq: uint8x16_t = vceqq_u8(chunk, vdot);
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
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let ptr: *const u8 = bytes.as_ptr();
        let vdot: __m128i = _mm_set1_epi8(BYTE_DOT as i8);
        while idx + 16 <= len {
            let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
            let mask: i32 = _mm_movemask_epi8(_mm_cmpeq_epi8(chunk, vdot));
            if mask != 0 {
                return Some(idx + (mask.trailing_zeros() as usize));
            }
            idx += 16;
        }
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        while idx + 8 <= len {
            let word: u64 = u64::from_le_bytes([
                bytes[idx],
                bytes[idx + 1],
                bytes[idx + 2],
                bytes[idx + 3],
                bytes[idx + 4],
                bytes[idx + 5],
                bytes[idx + 6],
                bytes[idx + 7],
            ]);
            let xored: u64 = word ^ SWAR_DOT_MASK;
            let hit: u64 = xored.wrapping_sub(SWAR_LO_ONES) & !xored & SWAR_HI_BITS;
            if hit != 0 {
                return Some(idx + ((hit.trailing_zeros() as usize) >> 3));
            }
            idx += 8;
        }
    }
    while idx < len {
        if bytes[idx] == BYTE_DOT {
            return Some(idx);
        }
        idx += 1;
    }
    None
}

/// Splits a compact JWS/JWT byte slice into `(signing_input, header_b64, payload_b64, sig_b64)` in zero allocations.
///
/// Rejects tokens with missing dots, empty segments, or more than two dots.
///
/// # Arguments
///
/// - `&'a [u8]` - Raw compact JWT bytes.
///
/// # Returns
///
/// - `Option<JwtParts<'a>>` - Zero-copy JWT segments, or `None` if malformed.
#[inline]
pub(crate) fn split_jwt_three_parts<'a>(token: &'a [u8]) -> Option<JwtParts<'a>> {
    let dot1: usize = find_dot_simd(token, 0)?;
    if dot1 == 0 {
        return None;
    }
    let dot2: usize = find_dot_simd(token, dot1 + 1)?;
    if dot2 == dot1 + 1 || dot2 + 1 >= token.len() {
        return None;
    }
    if find_dot_simd(token, dot2 + 1).is_some() {
        return None;
    }
    Some((
        &token[..dot2],
        &token[..dot1],
        &token[dot1 + 1..dot2],
        &token[dot2 + 1..],
    ))
}

/// Computes the exact decoded byte length of an unpadded RFC 4648 §5 Base64URL slice.
///
/// # Arguments
///
/// - `usize` - Encoded Base64URL input length (after stripping optional trailing `'='`).
///
/// # Returns
///
/// - `Option<usize>` - Decoded byte count, or `None` when `len % 4 == 1`.
#[inline(always)]
pub(crate) fn base64url_decoded_len(encoded_len: usize) -> Option<usize> {
    let rem: usize = encoded_len & 3;
    if rem == 1 {
        return None;
    }
    let full_groups: usize = encoded_len >> 2;
    let tail_bytes: usize = match rem {
        0 => 0,
        2 => 1,
        _ => 2,
    };
    Some(full_groups * 3 + tail_bytes)
}

/// Decodes an RFC 4648 §5 Base64URL byte slice into `dst`, returning the number of decoded bytes written.
///
/// Accepts unpadded JWT segments and rejects invalid characters or non-zero canonical trailing bits.
///
/// # Arguments
///
/// - `&[u8]` - Base64URL encoded input bytes.
/// - `&mut [MaybeUninit<u8>]` - Destination buffer with length `>= base64url_decoded_len(input.len())`.
///
/// # Returns
///
/// - `Option<usize>` - Number of bytes written into `dst`, or `None` on invalid Base64URL encoding.
pub(crate) fn decode_base64url_into(input: &[u8], dst: &mut [MaybeUninit<u8>]) -> Option<usize> {
    let len: usize = input.len();
    let expected: usize = base64url_decoded_len(len)?;
    if expected > dst.len() {
        return None;
    }
    let full_end: usize = len & !3;
    let mut in_idx: usize = 0;
    let mut out_idx: usize = 0;
    while in_idx < full_end {
        let a: u8 = BASE64URL_DECODE_LUT[usize::from(input[in_idx])];
        let b: u8 = BASE64URL_DECODE_LUT[usize::from(input[in_idx + 1])];
        let c: u8 = BASE64URL_DECODE_LUT[usize::from(input[in_idx + 2])];
        let d: u8 = BASE64URL_DECODE_LUT[usize::from(input[in_idx + 3])];
        if ((a | b) | (c | d)) & 0x80 != 0 {
            return None;
        }
        dst[out_idx].write((a << 2) | (b >> 4));
        dst[out_idx + 1].write((b << 4) | (c >> 2));
        dst[out_idx + 2].write((c << 6) | d);
        in_idx += 4;
        out_idx += 3;
    }
    let rem: usize = len - full_end;
    if rem == 2 {
        let a: u8 = BASE64URL_DECODE_LUT[usize::from(input[in_idx])];
        let b: u8 = BASE64URL_DECODE_LUT[usize::from(input[in_idx + 1])];
        if ((a | b) & 0x80) != 0 || (b & 0x0F) != 0 {
            return None;
        }
        dst[out_idx].write((a << 2) | (b >> 4));
        out_idx += 1;
    } else if rem == 3 {
        let a: u8 = BASE64URL_DECODE_LUT[usize::from(input[in_idx])];
        let b: u8 = BASE64URL_DECODE_LUT[usize::from(input[in_idx + 1])];
        let c: u8 = BASE64URL_DECODE_LUT[usize::from(input[in_idx + 2])];
        if (((a | b) | c) & 0x80) != 0 || (c & 0x03) != 0 {
            return None;
        }
        dst[out_idx].write((a << 2) | (b >> 4));
        dst[out_idx + 1].write((b << 4) | (c >> 2));
        out_idx += 2;
    }
    Some(out_idx)
}

/// Decodes a Base64URL string into a newly allocated `Vec<u8>` (used during JWK compilation or stack overflow).
///
/// # Arguments
///
/// - `&[u8]` - Base64URL encoded input bytes (optional trailing `=` stripped).
///
/// # Returns
///
/// - `Option<Vec<u8>>` - Decoded bytes, or `None` on malformed Base64URL.
pub(crate) fn decode_base64url_vec(raw: &[u8]) -> Option<Vec<u8>> {
    let mut trimmed: &[u8] = raw;
    while let Some(&b'=') = trimmed.last() {
        trimmed = &trimmed[..trimmed.len() - 1];
    }
    let out_len: usize = base64url_decoded_len(trimmed.len())?;
    let mut out: Vec<u8> = Vec::with_capacity(out_len);
    let spare: &mut [MaybeUninit<u8>] = out.spare_capacity_mut();
    let written: usize = decode_base64url_into(trimmed, spare)?;
    // SAFETY: `decode_base64url_into` initialized exactly `written <= out.capacity()` bytes.
    unsafe {
        out.set_len(written);
    }
    Some(out)
}

/// Decodes a Base64URL JWT segment onto a 2048-byte stack buffer (falling back to heap if larger).
///
/// # Arguments
///
/// - `&[u8]` - Raw unpadded Base64URL segment bytes.
///
/// # Returns
///
/// - `Option<DecodedStackOrHeap>` - Decoded byte storage or `None` on invalid Base64URL.
#[inline]
pub(crate) fn decode_base64url_auto(input: &[u8]) -> Option<DecodedStackOrHeap> {
    let expected: usize = base64url_decoded_len(input.len())?;
    let mut stack: [MaybeUninit<u8>; STACK_JSON_B64_CAP] =
        [const { MaybeUninit::uninit() }; STACK_JSON_B64_CAP];
    if expected <= STACK_JSON_B64_CAP {
        let written: usize = decode_base64url_into(input, &mut stack)?;
        return Some(DecodedStackOrHeap {
            stack,
            stack_len: written,
            heap: Vec::new(),
        });
    }
    let heap: Vec<u8> = decode_base64url_vec(input)?;
    Some(DecodedStackOrHeap {
        stack,
        stack_len: 0,
        heap,
    })
}

/// Appends a DER length field into `out` at `*pos`.
///
/// # Arguments
///
/// - `*mut u8` - Destination DER buffer pointer.
/// - `&mut usize` - Mutable byte offset.
/// - `usize` - Length value to encode (`<= 65535`).
#[inline]
unsafe fn write_der_len(dst: *mut u8, pos: &mut usize, len: usize) {
    unsafe {
        if len < 0x80 {
            dst.add(*pos).write(len as u8);
            *pos += 1;
        } else if len <= 0xFF {
            dst.add(*pos).write(0x81);
            dst.add(*pos + 1).write(len as u8);
            *pos += 2;
        } else {
            dst.add(*pos).write(0x82);
            dst.add(*pos + 1).write((len >> 8) as u8);
            dst.add(*pos + 2).write((len & 0xFF) as u8);
            *pos += 3;
        }
    }
}

/// Computes the DER byte length required to encode `len`.
///
/// # Arguments
///
/// - `usize` - Payload length value.
///
/// # Returns
///
/// - `usize` - Number of DER length bytes (`1`, `2`, or `3`).
#[inline(always)]
fn der_len_size(len: usize) -> usize {
    if len < 0x80 {
        1
    } else if len <= 0xFF {
        2
    } else {
        3
    }
}

/// Encodes raw big-endian RSA modulus `n` and public exponent `e` into ASN.1 DER `RSAPublicKey`.
///
/// # Arguments
///
/// - `&[u8]` - Unsigned big-endian RSA modulus `n`.
/// - `&[u8]` - Unsigned big-endian RSA public exponent `e`.
///
/// # Returns
///
/// - `Option<Box<[u8]>>` - DER-encoded `RSAPublicKey` accepted by `ring`, or `None` if invalid.
pub(crate) fn encode_rsa_public_key_der(raw_n: &[u8], raw_e: &[u8]) -> Option<Box<[u8]>> {
    let mut n: &[u8] = raw_n;
    while n.len() > 1 && n[0] == 0 {
        n = &n[1..];
    }
    let mut e: &[u8] = raw_e;
    while e.len() > 1 && e[0] == 0 {
        e = &e[1..];
    }
    if n.len() < RSA_MIN_MODULUS_BYTES || n.len() > RSA_MAX_MODULUS_BYTES || e.is_empty() {
        return None;
    }
    let n_pad: usize = usize::from((n[0] & 0x80) != 0);
    let e_pad: usize = usize::from((e[0] & 0x80) != 0);
    let n_val_len: usize = n.len() + n_pad;
    let e_val_len: usize = e.len() + e_pad;
    let seq_payload_len: usize =
        1 + der_len_size(n_val_len) + n_val_len + 1 + der_len_size(e_val_len) + e_val_len;
    let total: usize = 1 + der_len_size(seq_payload_len) + seq_payload_len;
    if total > STACK_RSA_DER_CAP {
        return None;
    }
    let mut stack: [MaybeUninit<u8>; STACK_RSA_DER_CAP] =
        [const { MaybeUninit::uninit() }; STACK_RSA_DER_CAP];
    let dst: *mut u8 = stack.as_mut_ptr().cast::<u8>();
    let mut pos: usize = 0;
    // SAFETY: `total <= STACK_RSA_DER_CAP` ensures all writes remain inside `stack`.
    unsafe {
        dst.add(pos).write(0x30);
        pos += 1;
        write_der_len(dst, &mut pos, seq_payload_len);
        dst.add(pos).write(0x02);
        pos += 1;
        write_der_len(dst, &mut pos, n_val_len);
        if n_pad == 1 {
            dst.add(pos).write(0x00);
            pos += 1;
        }
        copy_nonoverlapping(n.as_ptr(), dst.add(pos), n.len());
        pos += n.len();
        dst.add(pos).write(0x02);
        pos += 1;
        write_der_len(dst, &mut pos, e_val_len);
        if e_pad == 1 {
            dst.add(pos).write(0x00);
            pos += 1;
        }
        copy_nonoverlapping(e.as_ptr(), dst.add(pos), e.len());
        pos += e.len();
        Some(Box::from(from_raw_parts(dst.cast_const(), pos)))
    }
}

/// Parses a single JWK JSON object into a [`CompiledJwkEntry`].
///
/// # Arguments
///
/// - `&Map<String, Value>` - JSON object representing one JWK.
///
/// # Returns
///
/// - `JwksVerifierResult<Option<CompiledJwkEntry>>` - Compiled key entry, `Ok(None)` for non-signature (`use != "sig"`) keys, or error.
pub(crate) fn parse_jwk_object(
    obj: &Map<String, Value>,
) -> JwksVerifierResult<Option<CompiledJwkEntry>> {
    if let Some(use_val) = obj.get(FIELD_USE).and_then(Value::as_str)
        && use_val != JWK_USE_SIG
    {
        return Ok(None);
    }
    let kty: &str = obj
        .get(FIELD_KTY)
        .and_then(Value::as_str)
        .ok_or_else(|| JwksVerifierError::InvalidJwksJson(FIELD_KTY.to_owned()))?;
    let kid_raw: &str = obj.get(FIELD_KID).and_then(Value::as_str).unwrap_or("");
    let explicit_alg: Option<JwksAlgorithm> = match obj.get(FIELD_ALG).and_then(Value::as_str) {
        Some(raw_alg) => Some(
            JwksAlgorithm::parse(raw_alg)
                .ok_or_else(|| JwksVerifierError::InvalidJwkMaterial(raw_alg.to_owned()))?,
        ),
        None => None,
    };
    let material: CompiledJwkMaterial = match kty {
        KTY_OCT => {
            let k_b64: &str = obj
                .get(FIELD_K)
                .and_then(Value::as_str)
                .ok_or_else(|| JwksVerifierError::InvalidJwkMaterial(FIELD_K.to_owned()))?;
            let secret: Vec<u8> = decode_base64url_vec(k_b64.as_bytes())
                .filter(|s: &Vec<u8>| !s.is_empty())
                .ok_or_else(|| JwksVerifierError::InvalidJwkMaterial(FIELD_K.to_owned()))?;
            if let Some(alg) = explicit_alg
                && alg != JwksAlgorithm::Hs256
            {
                return Err(JwksVerifierError::InvalidJwkMaterial(kty.to_owned()));
            }
            CompiledJwkMaterial::HmacSha256(Key::new(HMAC_SHA256, &secret))
        }
        KTY_RSA => {
            let n_b64: &str = obj
                .get(FIELD_N)
                .and_then(Value::as_str)
                .ok_or_else(|| JwksVerifierError::InvalidJwkMaterial(FIELD_N.to_owned()))?;
            let e_b64: &str = obj
                .get(FIELD_E)
                .and_then(Value::as_str)
                .ok_or_else(|| JwksVerifierError::InvalidJwkMaterial(FIELD_E.to_owned()))?;
            let n_bytes: Vec<u8> = decode_base64url_vec(n_b64.as_bytes())
                .ok_or_else(|| JwksVerifierError::InvalidJwkMaterial(FIELD_N.to_owned()))?;
            let e_bytes: Vec<u8> = decode_base64url_vec(e_b64.as_bytes())
                .ok_or_else(|| JwksVerifierError::InvalidJwkMaterial(FIELD_E.to_owned()))?;
            let der: Box<[u8]> = encode_rsa_public_key_der(&n_bytes, &e_bytes)
                .ok_or_else(|| JwksVerifierError::InvalidJwkMaterial(KTY_RSA.to_owned()))?;
            if let Some(alg) = explicit_alg
                && !matches!(alg, JwksAlgorithm::Rs256 | JwksAlgorithm::Ps256)
            {
                return Err(JwksVerifierError::InvalidJwkMaterial(kty.to_owned()));
            }
            CompiledJwkMaterial::RsaPkcs1Der(der)
        }
        KTY_EC => {
            let crv: &str = obj
                .get(FIELD_CRV)
                .and_then(Value::as_str)
                .ok_or_else(|| JwksVerifierError::InvalidJwkMaterial(FIELD_CRV.to_owned()))?;
            if crv != CRV_P256 {
                return Err(JwksVerifierError::InvalidJwkMaterial(crv.to_owned()));
            }
            let x_b64: &str = obj
                .get(FIELD_X)
                .and_then(Value::as_str)
                .ok_or_else(|| JwksVerifierError::InvalidJwkMaterial(FIELD_X.to_owned()))?;
            let y_b64: &str = obj
                .get(FIELD_Y)
                .and_then(Value::as_str)
                .ok_or_else(|| JwksVerifierError::InvalidJwkMaterial(FIELD_Y.to_owned()))?;
            let x_bytes: Vec<u8> = decode_base64url_vec(x_b64.as_bytes())
                .filter(|b: &Vec<u8>| b.len() == P256_COORD_LEN)
                .ok_or_else(|| JwksVerifierError::InvalidJwkMaterial(FIELD_X.to_owned()))?;
            let y_bytes: Vec<u8> = decode_base64url_vec(y_b64.as_bytes())
                .filter(|b: &Vec<u8>| b.len() == P256_COORD_LEN)
                .ok_or_else(|| JwksVerifierError::InvalidJwkMaterial(FIELD_Y.to_owned()))?;
            if let Some(alg) = explicit_alg
                && alg != JwksAlgorithm::Es256
            {
                return Err(JwksVerifierError::InvalidJwkMaterial(kty.to_owned()));
            }
            let mut sec1: [u8; 65] = [0u8; 65];
            sec1[0] = SEC1_UNCOMPRESSED_PREFIX;
            sec1[1..33].copy_from_slice(&x_bytes);
            sec1[33..65].copy_from_slice(&y_bytes);
            CompiledJwkMaterial::EcP256Uncompressed(sec1)
        }
        KTY_OKP => {
            let crv: &str = obj
                .get(FIELD_CRV)
                .and_then(Value::as_str)
                .ok_or_else(|| JwksVerifierError::InvalidJwkMaterial(FIELD_CRV.to_owned()))?;
            if crv != CRV_ED25519 {
                return Err(JwksVerifierError::InvalidJwkMaterial(crv.to_owned()));
            }
            let x_b64: &str = obj
                .get(FIELD_X)
                .and_then(Value::as_str)
                .ok_or_else(|| JwksVerifierError::InvalidJwkMaterial(FIELD_X.to_owned()))?;
            let x_bytes: Vec<u8> = decode_base64url_vec(x_b64.as_bytes())
                .filter(|b: &Vec<u8>| b.len() == ED25519_PUBKEY_LEN)
                .ok_or_else(|| JwksVerifierError::InvalidJwkMaterial(FIELD_X.to_owned()))?;
            if let Some(alg) = explicit_alg
                && alg != JwksAlgorithm::EdDsa
            {
                return Err(JwksVerifierError::InvalidJwkMaterial(kty.to_owned()));
            }
            let mut key_bytes: [u8; 32] = [0u8; 32];
            key_bytes.copy_from_slice(&x_bytes);
            CompiledJwkMaterial::Ed25519(key_bytes)
        }
        _ => return Err(JwksVerifierError::InvalidJwkMaterial(kty.to_owned())),
    };
    Ok(Some(CompiledJwkEntry {
        kid: Box::from(kid_raw),
        explicit_alg,
        material,
        retired_at_secs: None,
    }))
}

/// Parses a JWKS JSON document (`{"keys":[...]}`) into compiled verification key entries.
///
/// # Arguments
///
/// - `&str` - Raw JWKS JSON document.
///
/// # Returns
///
/// - `JwksVerifierResult<Vec<CompiledJwkEntry>>` - Parsed signature verification keys or error.
pub(crate) fn parse_jwks_json(jwks_json: &str) -> JwksVerifierResult<Vec<CompiledJwkEntry>> {
    let root: Value = from_slice(jwks_json.as_bytes())
        .map_err(|e: serde_json::Error| JwksVerifierError::InvalidJwksJson(e.to_string()))?;
    let keys_arr: &Vec<Value> = root
        .get(FIELD_KEYS)
        .and_then(Value::as_array)
        .ok_or_else(|| JwksVerifierError::InvalidJwksJson(FIELD_KEYS.to_owned()))?;
    let mut entries: Vec<CompiledJwkEntry> = Vec::with_capacity(keys_arr.len());
    for item in keys_arr {
        let obj: &Map<String, Value> = item
            .as_object()
            .ok_or_else(|| JwksVerifierError::InvalidJwksJson(FIELD_KEYS.to_owned()))?;
        if let Some(entry) = parse_jwk_object(obj)? {
            entries.push(entry);
        }
    }
    Ok(entries)
}

/// Verifies a JWS signature over `signing_input` against `entry` while enforcing key-type/algorithm binding.
///
/// # Arguments
///
/// - `&CompiledJwkEntry` - Resolved JWK entry.
/// - `JwksAlgorithm` - Token header algorithm.
/// - `&[u8]` - Raw ASCII signing input (`header_b64.payload_b64`).
/// - `&[u8]` - Base64URL-decoded raw signature bytes.
///
/// # Returns
///
/// - `Result<(), JwksRejectReason>` - `Ok(())` on valid signature, or `AlgorithmConfusion` / `InvalidSignature`.
pub(crate) fn verify_signature_with_key(
    entry: &CompiledJwkEntry,
    alg: JwksAlgorithm,
    signing_input: &[u8],
    signature: &[u8],
) -> Result<(), JwksRejectReason> {
    if let Some(expected) = entry.explicit_alg
        && expected != alg
    {
        return Err(JwksRejectReason::AlgorithmConfusion);
    }
    match (&entry.material, alg) {
        (CompiledJwkMaterial::HmacSha256(key), JwksAlgorithm::Hs256) => {
            verify(key, signing_input, signature)
                .map_err(|_: Unspecified| JwksRejectReason::InvalidSignature)
        }
        (CompiledJwkMaterial::RsaPkcs1Der(der), JwksAlgorithm::Rs256) => {
            let pk: UnparsedPublicKey<&[u8]> =
                UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, der.as_ref());
            pk.verify(signing_input, signature)
                .map_err(|_: Unspecified| JwksRejectReason::InvalidSignature)
        }
        (CompiledJwkMaterial::RsaPkcs1Der(der), JwksAlgorithm::Ps256) => {
            let pk: UnparsedPublicKey<&[u8]> =
                UnparsedPublicKey::new(&RSA_PSS_2048_8192_SHA256, der.as_ref());
            pk.verify(signing_input, signature)
                .map_err(|_: Unspecified| JwksRejectReason::InvalidSignature)
        }
        (CompiledJwkMaterial::EcP256Uncompressed(sec1), JwksAlgorithm::Es256) => {
            let pk: UnparsedPublicKey<&[u8]> =
                UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, sec1.as_slice());
            pk.verify(signing_input, signature)
                .map_err(|_: Unspecified| JwksRejectReason::InvalidSignature)
        }
        (CompiledJwkMaterial::Ed25519(raw), JwksAlgorithm::EdDsa) => {
            let pk: UnparsedPublicKey<&[u8]> = UnparsedPublicKey::new(&ED25519, raw.as_slice());
            pk.verify(signing_input, signature)
                .map_err(|_: Unspecified| JwksRejectReason::InvalidSignature)
        }
        _ => Err(JwksRejectReason::AlgorithmConfusion),
    }
}

/// Borrows the first value of an ASCII case-insensitive request header without SipHash on compact maps.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Request headers map.
/// - `&str` - Lowercase target header name.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed first header value, if present.
#[inline]
pub(crate) fn find_request_header_first<'a>(
    headers: &'a RequestHeaders,
    lower_name: &str,
) -> Option<&'a str> {
    if headers.is_empty() {
        return None;
    }
    let tlen: usize = lower_name.len();
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (key, vals) in headers.iter() {
            if key.len() == tlen && key.eq_ignore_ascii_case(lower_name) {
                return vals.front().map(String::as_str);
            }
        }
        return None;
    }
    if let Some(vals) = headers.get(lower_name) {
        return vals.front().map(String::as_str);
    }
    for (key, vals) in headers.iter() {
        if key.len() == tlen && key.eq_ignore_ascii_case(lower_name) {
            return vals.front().map(String::as_str);
        }
    }
    None
}

/// Extracts a cookie value matching `cookie_name` from all `Cookie` request headers in zero allocations.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Incoming request headers map.
/// - `&str` - Exact cookie name.
///
/// # Returns
///
/// - `Option<&'a str>` - Trimmed non-empty cookie value, if found.
pub(crate) fn extract_cookie_token<'a>(
    headers: &'a RequestHeaders,
    cookie_name: &str,
) -> Option<&'a str> {
    if headers.is_empty() {
        return None;
    }
    let cname_bytes: &[u8] = cookie_name.as_bytes();
    for (key, vals) in headers.iter() {
        if key.len() != COOKIE.len() || !key.eq_ignore_ascii_case(COOKIE) {
            continue;
        }
        for header_val in vals.iter() {
            let mut rest: &str = header_val.as_str();
            while !rest.is_empty() {
                let (pair, next): (&str, &str) = match rest
                    .as_bytes()
                    .iter()
                    .position(|&b: &u8| b == BYTE_SEMICOLON)
                {
                    Some(idx) => (&rest[..idx], &rest[idx + 1..]),
                    None => (rest, ""),
                };
                rest = next;
                let trimmed: &str = pair.trim();
                if let Some(eq_idx) = trimmed
                    .as_bytes()
                    .iter()
                    .position(|&b: &u8| b == BYTE_EQUALS)
                {
                    let name: &str = trimmed[..eq_idx].trim();
                    if name.as_bytes() == cname_bytes {
                        let val: &str = trimmed[eq_idx + 1..].trim();
                        if !val.is_empty() {
                            return Some(val);
                        }
                    }
                }
            }
        }
    }
    None
}

/// Extracts a raw JWT token from `request` checking `Authorization: Bearer`, optional custom header, and optional cookie.
///
/// # Arguments
///
/// - `&'a Request` - Incoming HTTP request.
/// - `&JwksVerifierEngineInner` - Compiled engine configuration.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed raw token slice, or `None` when absent.
#[inline]
pub(crate) fn extract_request_token<'a>(
    request: &'a Request,
    inner: &JwksVerifierEngineInner,
) -> Option<&'a str> {
    let headers: &'a RequestHeaders = request.get_headers();
    if inner.extract_bearer_header
        && let Some(auth_val) = find_request_header_first(headers, AUTHORIZATION)
    {
        let trimmed: &'a str = auth_val.trim();
        if trimmed.len() > BEARER_SCHEME_LOWER.len() + 1 {
            let prefix: &str = &trimmed[..BEARER_SCHEME_LOWER.len()];
            let sep: u8 = trimmed.as_bytes()[BEARER_SCHEME_LOWER.len()];
            if prefix.eq_ignore_ascii_case(BEARER_SCHEME_LOWER) && sep == BYTE_SPACE {
                return Some(trimmed[BEARER_SCHEME_LOWER.len() + 1..].trim());
            }
        }
    }
    if let Some(custom_hdr) = inner.custom_token_header.as_deref()
        && let Some(raw_val) = find_request_header_first(headers, custom_hdr)
    {
        let tok: &'a str = raw_val.trim();
        if !tok.is_empty() {
            return Some(tok);
        }
    }
    if let Some(cookie_name) = inner.token_cookie_name.as_deref() {
        return extract_cookie_token(headers, cookie_name);
    }
    None
}

/// Converts a JSON claim value into a compact canonical string representation for custom claim checks.
///
/// # Arguments
///
/// - `&Value` - Parsed JSON claim value.
///
/// # Returns
///
/// - `String` - Unquoted string for JSON strings, or compact JSON representation for primitives/containers.
fn json_value_to_claim_string(val: &Value) -> String {
    match val {
        Value::String(s) => s.clone(),
        _ => val.to_string(),
    }
}

/// Validates parsed JWT payload claims against all configured temporal, issuer, audience, subject, scope, and custom-claim rules.
///
/// # Arguments
///
/// - `&Map<String, Value>` - Decoded JWT payload JSON object.
/// - `&JwksVerifierEngineInner` - Compiled policy rules.
/// - `u64` - Current UNIX epoch timestamp in seconds.
/// - `&str` - Matched JWK `kid`.
/// - `JwksAlgorithm` - Verified JWS algorithm.
/// - `bool` - Whether a retired grace-window key verified the signature.
///
/// # Returns
///
/// - `Result<JwksVerifiedClaims, JwksRejectReason>` - Validated claims struct or specific rejection reason.
pub(crate) fn validate_jwt_claims(
    payload: &Map<String, Value>,
    inner: &JwksVerifierEngineInner,
    now_secs: u64,
    kid: &str,
    alg: JwksAlgorithm,
    grace_key_used: bool,
) -> Result<JwksVerifiedClaims, JwksRejectReason> {
    let exp: Option<u64> = match payload.get(CLAIM_EXP) {
        Some(v) => Some(v.as_u64().ok_or(JwksRejectReason::MalformedToken)?),
        None => None,
    };
    if inner.require_exp && exp.is_none() {
        return Err(JwksRejectReason::TokenExpired);
    }
    if let Some(exp_ts) = exp
        && now_secs > exp_ts.saturating_add(inner.clock_skew_secs)
    {
        return Err(JwksRejectReason::TokenExpired);
    }
    let nbf: Option<u64> = match payload.get(CLAIM_NBF) {
        Some(v) => Some(v.as_u64().ok_or(JwksRejectReason::MalformedToken)?),
        None => None,
    };
    if let Some(nbf_ts) = nbf
        && now_secs.saturating_add(inner.clock_skew_secs) < nbf_ts
    {
        return Err(JwksRejectReason::TokenNotYetValid);
    }
    let iat: Option<u64> = match payload.get(CLAIM_IAT) {
        Some(v) => Some(v.as_u64().ok_or(JwksRejectReason::MalformedToken)?),
        None => None,
    };
    if let Some(iat_ts) = iat {
        if now_secs.saturating_add(inner.clock_skew_secs) < iat_ts {
            return Err(JwksRejectReason::TokenNotYetValid);
        }
        if inner.max_token_age_secs > 0
            && now_secs
                > iat_ts
                    .saturating_add(inner.max_token_age_secs)
                    .saturating_add(inner.clock_skew_secs)
        {
            return Err(JwksRejectReason::TokenExpired);
        }
    }
    let issuer: Option<String> = payload
        .get(CLAIM_ISS)
        .and_then(Value::as_str)
        .map(str::to_owned);
    if !inner.allowed_issuers.is_empty() {
        let Some(ref iss_val) = issuer else {
            return Err(JwksRejectReason::InvalidIssuer);
        };
        if !inner
            .allowed_issuers
            .iter()
            .map(Box::as_ref)
            .any(|allowed: &str| allowed == iss_val.as_str())
        {
            return Err(JwksRejectReason::InvalidIssuer);
        }
    }
    let mut audiences: Vec<String> = Vec::new();
    if let Some(aud_val) = payload.get(CLAIM_AUD) {
        match aud_val {
            Value::String(s) => audiences.push(s.clone()),
            Value::Array(arr) => {
                for item in arr {
                    if let Some(s) = item.as_str() {
                        audiences.push(s.to_owned());
                    }
                }
            }
            _ => return Err(JwksRejectReason::MalformedToken),
        }
    }
    if !inner.allowed_audiences.is_empty() {
        let matched_aud: bool = audiences.iter().any(|tok_aud: &String| {
            inner
                .allowed_audiences
                .iter()
                .map(Box::as_ref)
                .any(|allowed: &str| allowed == tok_aud.as_str())
        });
        if !matched_aud {
            return Err(JwksRejectReason::InvalidAudience);
        }
    }
    let subject: Option<String> = payload
        .get(CLAIM_SUB)
        .and_then(Value::as_str)
        .map(str::to_owned);
    if inner.require_subject && subject.as_deref().is_none_or(|s: &str| s.trim().is_empty()) {
        return Err(JwksRejectReason::MissingSubject);
    }
    let jwt_id: Option<String> = payload
        .get(CLAIM_JTI)
        .and_then(Value::as_str)
        .map(str::to_owned);
    let mut scopes: Vec<String> = Vec::new();
    if let Some(scope_str) = payload.get(CLAIM_SCOPE).and_then(Value::as_str) {
        for tok in scope_str.split_ascii_whitespace() {
            if !scopes.iter().any(|s: &String| s.as_str() == tok) {
                scopes.push(tok.to_owned());
            }
        }
    }
    if let Some(scp_arr) = payload.get(CLAIM_SCP).and_then(Value::as_array) {
        for item in scp_arr {
            if let Some(tok) = item.as_str()
                && !tok.is_empty()
                && !scopes.iter().any(|s: &String| s.as_str() == tok)
            {
                scopes.push(tok.to_owned());
            }
        }
    }
    for req_scope in inner.required_scopes.iter() {
        if !scopes
            .iter()
            .any(|s: &String| s.as_str() == req_scope.as_ref())
        {
            return Err(JwksRejectReason::MissingScope);
        }
    }
    for (req_key, req_val) in inner.required_claims.iter() {
        let Some(actual) = payload.get(req_key.as_ref()) else {
            return Err(JwksRejectReason::MissingRequiredClaim);
        };
        if json_value_to_claim_string(actual).as_str() != req_val.as_ref() {
            return Err(JwksRejectReason::MissingRequiredClaim);
        }
    }
    let mut custom_claims: Vec<(String, String)> = Vec::new();
    for (k, v) in payload.iter() {
        if !matches!(
            k.as_str(),
            CLAIM_ISS
                | CLAIM_AUD
                | CLAIM_SUB
                | CLAIM_EXP
                | CLAIM_NBF
                | CLAIM_IAT
                | CLAIM_JTI
                | CLAIM_SCOPE
                | CLAIM_SCP
        ) {
            custom_claims.push((k.clone(), json_value_to_claim_string(v)));
        }
    }
    Ok(JwksVerifiedClaims {
        kid: kid.to_owned(),
        algorithm: Some(alg),
        subject,
        issuer,
        audiences,
        jwt_id,
        exp,
        nbf,
        iat,
        scopes,
        custom_claims,
        grace_key_used,
        cached_hit: false,
    })
}

/// Formats a `WWW-Authenticate: Bearer ...` header value for a configured realm and optional error code.
///
/// # Arguments
///
/// - `&str` - Validated realm string.
/// - `Option<&str>` - Optional RFC 6750 error token (`invalid_token` or `insufficient_scope`).
///
/// # Returns
///
/// - `Box<str>` - Prebuilt header value string.
pub(crate) fn build_www_authenticate_value(realm: &str, error_code: Option<&str>) -> Box<str> {
    let mut out: String = String::with_capacity(realm.len() + 48);
    out.push_str(WWW_BEARER_REALM_PREFIX);
    out.push_str(realm);
    match error_code {
        Some(err) => {
            out.push_str(WWW_ERROR_PREFIX);
            out.push_str(err);
            out.push('"');
        }
        None => {
            out.push('"');
        }
    }
    out.into_boxed_str()
}

/// Prebuilds a frozen HTTP/1.1 `401` or `403` full or `HEAD` wire response frame.
///
/// # Arguments
///
/// - `&str` - HTTP/1.1 status line including CRLF.
/// - `Option<&str>` - Optional `WWW-Authenticate` header value.
/// - `&[u8]` - Frozen JSON response body.
/// - `bool` - `true` for `HEAD` (omit body, preserve `Content-Length`).
///
/// # Returns
///
/// - `Arc<[u8]>` - Immutable pre-serialized HTTP/1.1 wire frame.
pub(crate) fn build_frozen_reject_wire(
    status_line: &str,
    www_auth: Option<&str>,
    body: &[u8],
    is_head: bool,
) -> Arc<[u8]> {
    let body_len_str: String = body.len().to_string();
    let mut out: Vec<u8> = Vec::with_capacity(256 + body.len());
    out.extend_from_slice(status_line.as_bytes());
    out.extend_from_slice(CONTENT_TYPE.as_bytes());
    out.extend_from_slice(WIRE_COLON_SPACE.as_bytes());
    out.extend_from_slice(ERROR_CONTENT_TYPE_JSON.as_bytes());
    out.extend_from_slice(WIRE_CRLF.as_bytes());
    if let Some(auth_val) = www_auth {
        out.extend_from_slice(HEADER_WWW_AUTHENTICATE.as_bytes());
        out.extend_from_slice(WIRE_COLON_SPACE.as_bytes());
        out.extend_from_slice(auth_val.as_bytes());
        out.extend_from_slice(WIRE_CRLF.as_bytes());
    }
    out.extend_from_slice(CONTENT_LENGTH.as_bytes());
    out.extend_from_slice(WIRE_COLON_SPACE.as_bytes());
    out.extend_from_slice(body_len_str.as_bytes());
    out.extend_from_slice(WIRE_CRLF.as_bytes());
    out.extend_from_slice(WIRE_CRLF.as_bytes());
    if !is_head {
        out.extend_from_slice(body);
    }
    Arc::from(out.into_boxed_slice())
}

/// Borrows an immutable attribute entry from `attrs`, bypassing SipHash on compact maps.
///
/// # Arguments
///
/// - `&'a HashMap<String, ArcAnySendSync>` - Context attributes map.
/// - `&str` - Preformatted attribute map key.
///
/// # Returns
///
/// - `Option<&'a ArcAnySendSync>` - Matching attribute slot, if present.
#[inline]
pub(crate) fn find_attr_ref<'a>(
    attrs: &'a HashMap<String, ArcAnySendSync>,
    map_key: &str,
) -> Option<&'a ArcAnySendSync> {
    if attrs.is_empty() {
        return None;
    }
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        let kb: &[u8] = map_key.as_bytes();
        let klen: usize = kb.len();
        for (k, v) in attrs.iter() {
            if k.len() == klen && k.as_bytes() == kb {
                return Some(v);
            }
        }
        return None;
    }
    attrs.get(map_key)
}

/// Borrows a mutable attribute entry from `attrs`, bypassing SipHash on compact maps.
///
/// # Arguments
///
/// - `&'a mut HashMap<String, ArcAnySendSync>` - Mutable context attributes map.
/// - `&str` - Preformatted attribute map key.
///
/// # Returns
///
/// - `Option<&'a mut ArcAnySendSync>` - Mutable attribute slot, if present.
#[inline]
pub(crate) fn find_attr_mut<'a>(
    attrs: &'a mut HashMap<String, ArcAnySendSync>,
    map_key: &str,
) -> Option<&'a mut ArcAnySendSync> {
    if attrs.is_empty() {
        return None;
    }
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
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

/// Stores an [`ArcAnySendSync`] attribute in `ctx`, reusing any existing keep-alive key slot and skipping identical `Arc` writes.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `&str` - Preformatted attribute map key.
/// - `ArcAnySendSync` - Attribute value handle.
#[inline]
pub(crate) fn set_attr_reuse_arc(ctx: &mut Context, map_key: &str, value: ArcAnySendSync) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if let Some(slot) = find_attr_mut(attrs, map_key) {
        if !Arc::ptr_eq(slot, &value) {
            *slot = value;
        }
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(map_key.to_owned(), value);
}

/// Stores a typed attribute value in `ctx`, reusing any unique keep-alive `Arc` allocation in place.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `&str` - Preformatted attribute map key.
/// - `T` - Attribute value to store.
#[inline]
pub(crate) fn set_attr_reuse_typed<T>(ctx: &mut Context, map_key: &str, value: T)
where
    T: Send + Sync + 'static,
{
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if let Some(slot) = find_attr_mut(attrs, map_key) {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<T>()
        {
            *existing = value;
            return;
        }
        *slot = Arc::new(value);
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(map_key.to_owned(), Arc::new(value));
}

/// Stashes a deferred HTTP/1.1 rejection wire frame in `ctx`, reusing any keep-alive slot in place.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `Arc<[u8]>` - Frozen HTTP/1.1 wire bytes.
#[inline]
pub(crate) fn stash_pending_wire(ctx: &mut Context, wire: Arc<[u8]>) {
    set_attr_reuse_arc(
        ctx,
        ATTR_MAP_KEY_PENDING_WIRE,
        Arc::new(PendingWireSlot { wire: Some(wire) }),
    );
}

/// Consumes any staged deferred HTTP/1.1 rejection wire frame from `ctx`.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
///
/// # Returns
///
/// - `Option<Arc<[u8]>>` - Staged wire bytes, if present.
#[inline]
pub(crate) fn take_pending_wire(ctx: &mut Context) -> Option<Arc<[u8]>> {
    let removed: ArcAnySendSync = ctx.get_mut_attributes().remove(ATTR_MAP_KEY_PENDING_WIRE)?;
    removed
        .downcast_ref::<PendingWireSlot>()
        .and_then(|slot: &PendingWireSlot| slot.wire.clone())
}

/// Writes or replaces a single response header while reusing existing keep-alive slot capacity.
///
/// # Arguments
///
/// - `&mut ResponseHeaders` - Target response header map.
/// - `&str` - Lowercase static header name.
/// - `&str` - Header value to write.
#[inline]
pub(crate) fn write_response_header_reuse(headers: &mut ResponseHeaders, name: &str, value: &str) {
    let slot_opt: Option<&mut VecDeque<String>> = if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        let nb: &[u8] = name.as_bytes();
        let nlen: usize = nb.len();
        let mut found: Option<&mut VecDeque<String>> = None;
        for (k, vals) in headers.iter_mut() {
            if k.len() == nlen && k.as_bytes() == nb {
                found = Some(vals);
                break;
            }
        }
        found
    } else {
        headers.get_mut(name)
    };
    if let Some(existing) = slot_opt {
        if let Some(first) = existing.front_mut() {
            if first.as_str() != value {
                first.clear();
                first.push_str(value);
            }
            existing.truncate(1);
        } else {
            existing.push_back(value.to_owned());
        }
        return;
    }
    let mut values: VecDeque<String> = VecDeque::with_capacity(1);
    values.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = headers.insert(name.to_owned(), values);
}
