use super::*;

/// Returns the current Unix epoch timestamp in whole seconds.
///
/// # Returns
///
/// - `u64` - Seconds since Unix epoch.
#[inline]
pub fn webhook_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|dur: Duration| dur.as_secs())
        .unwrap_or(0)
}

/// Computes the FIPS 180-4 SHA-256 digest of `data` with zero heap allocations.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
///
/// # Returns
///
/// - `[u8; 32]` - 256-bit SHA-256 digest.
#[inline]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    sha256_finish_from(SHA256_INIT, 0, data)
}

/// Computes the RFC 4231 HMAC-SHA256 authentication tag of `data` under `key` with zero heap allocations.
///
/// # Arguments
///
/// - `&[u8]` - Secret key bytes.
/// - `&[u8]` - Message payload bytes.
///
/// # Returns
///
/// - `[u8; 32]` - 256-bit HMAC-SHA256 digest.
#[inline]
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    if key.len() <= 64 {
        let pre: HmacSha256Key = THREAD_HMAC_KEY_CACHE.with(|cell: &RefCell<CachedHmacKey>| {
            let mut cache: RefMut<'_, CachedHmacKey> = cell.borrow_mut();
            if usize::from(cache.key_len) == key.len() && cache.key_bytes[..key.len()] == *key {
                return cache.pre;
            }
            let computed: HmacSha256Key = HmacSha256Key::new(key);
            cache.key_bytes[..key.len()].copy_from_slice(key);
            cache.key_len = key.len() as u8;
            cache.pre = computed;
            computed
        });
        return pre.sign(data);
    }
    HmacSha256Key::new(key).sign(data)
}

/// Compares two byte slices in constant time with respect to their contents using 8-byte word XORs.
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
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let (a_chunks, a_rem): (&[[u8; 8]], &[u8]) = a.as_chunks::<8>();
    let (b_chunks, b_rem): (&[[u8; 8]], &[u8]) = b.as_chunks::<8>();
    let mut diff64: u64 = 0;
    for i in 0..a_chunks.len() {
        diff64 |= u64::from_ne_bytes(a_chunks[i]) ^ u64::from_ne_bytes(b_chunks[i]);
    }
    let mut diff8: u8 = 0;
    for i in 0..a_rem.len() {
        diff8 |= a_rem[i] ^ b_rem[i];
    }
    diff64 == 0 && diff8 == 0
}

/// Encodes a 32-byte digest into a 64-character lowercase hexadecimal string using a 2-byte pair LUT.
///
/// # Arguments
///
/// - `&[u8; 32]` - 256-bit digest.
///
/// # Returns
///
/// - `String` - 64-character lowercase hex string.
#[inline]
pub fn encode_hex_32(bytes: &[u8; 32]) -> String {
    let mut buf: Vec<u8> = vec![0u8; 64];
    for i in 0..32usize {
        let pair: [u8; 2] = HEX_ENCODE_PAIRS[bytes[i] as usize];
        buf[i * 2] = pair[0];
        buf[i * 2 + 1] = pair[1];
    }
    String::from_utf8(buf).unwrap_or_default()
}

/// Decodes a 64-character ASCII hex digest directly onto the stack using a branchless 256-entry LUT.
///
/// # Arguments
///
/// - `&str` - 64-character hex string.
///
/// # Returns
///
/// - `Option<[u8; 32]>` - Decoded 32-byte digest.
#[inline]
pub fn decode_hex_32(hex_str: &str) -> Option<[u8; 32]> {
    let raw: &[u8; 64] = hex_str.trim().as_bytes().try_into().ok()?;
    let mut out: [u8; 32] = [0u8; 32];
    let mut err: u8 = 0;
    for i in 0..32usize {
        let hi: u8 = HEX_DECODE_LUT[raw[i * 2] as usize];
        let lo: u8 = HEX_DECODE_LUT[raw[i * 2 + 1] as usize];
        err |= hi | lo;
        out[i] = (hi << 4) | lo;
    }
    if (err & 0xF0) != 0 {
        return None;
    }
    Some(out)
}

/// Encodes a 32-byte digest into standard padded RFC 4648 base64 (44 characters).
///
/// # Arguments
///
/// - `&[u8; 32]` - 256-bit digest.
///
/// # Returns
///
/// - `String` - Standard padded base64 string.
#[inline]
pub fn encode_base64_32(bytes: &[u8; 32]) -> String {
    let mut out: Vec<u8> = vec![0u8; 44];
    let mut src: usize = 0;
    let mut dst: usize = 0;
    while src < 30 {
        let triple: u32 =
            ((bytes[src] as u32) << 16) | ((bytes[src + 1] as u32) << 8) | (bytes[src + 2] as u32);
        out[dst] = BASE64_ALPHABET[((triple >> 18) & 0x3F) as usize];
        out[dst + 1] = BASE64_ALPHABET[((triple >> 12) & 0x3F) as usize];
        out[dst + 2] = BASE64_ALPHABET[((triple >> 6) & 0x3F) as usize];
        out[dst + 3] = BASE64_ALPHABET[(triple & 0x3F) as usize];
        src += 3;
        dst += 4;
    }
    let pair: u32 = ((bytes[30] as u32) << 16) | ((bytes[31] as u32) << 8);
    out[40] = BASE64_ALPHABET[((pair >> 18) & 0x3F) as usize];
    out[41] = BASE64_ALPHABET[((pair >> 12) & 0x3F) as usize];
    out[42] = BASE64_ALPHABET[((pair >> 6) & 0x3F) as usize];
    out[43] = BYTE_EQ;
    String::from_utf8(out).unwrap_or_default()
}

/// Decodes a 32-byte RFC 4648 base64 digest (44-char padded or 43-char unpadded) using a branchless LUT.
///
/// # Arguments
///
/// - `&str` - Base64-encoded 32-byte digest.
///
/// # Returns
///
/// - `Option<[u8; 32]>` - Decoded 32-byte digest.
#[inline]
pub fn decode_base64_32(encoded: &str) -> Option<[u8; 32]> {
    let trimmed: &[u8] = encoded.trim().as_bytes();
    let unpadded: &[u8] = match trimmed.len() {
        44 if trimmed[43] == BYTE_EQ => &trimmed[..43],
        43 => trimmed,
        _ => return None,
    };
    let mut out: [u8; 32] = [0u8; 32];
    let mut err: u8 = 0;
    let mut out_idx: usize = 0;
    let mut i: usize = 0;
    while i < 40 {
        let a: u8 = BASE64_DECODE_LUT[unpadded[i] as usize];
        let b: u8 = BASE64_DECODE_LUT[unpadded[i + 1] as usize];
        let c: u8 = BASE64_DECODE_LUT[unpadded[i + 2] as usize];
        let d: u8 = BASE64_DECODE_LUT[unpadded[i + 3] as usize];
        err |= a;
        err |= b;
        err |= c;
        err |= d;
        let hi_part: u32 = (u32::from(a) << 18) | (u32::from(b) << 12);
        let lo_part: u32 = (u32::from(c) << 6) | u32::from(d);
        let triple: u32 = hi_part | lo_part;
        out[out_idx] = (triple >> 16) as u8;
        out[out_idx + 1] = ((triple >> 8) & 0xFF) as u8;
        out[out_idx + 2] = (triple & 0xFF) as u8;
        out_idx += 3;
        i += 4;
    }
    let a: u8 = BASE64_DECODE_LUT[unpadded[40] as usize];
    let b: u8 = BASE64_DECODE_LUT[unpadded[41] as usize];
    let c: u8 = BASE64_DECODE_LUT[unpadded[42] as usize];
    err |= a;
    err |= b;
    err |= c;
    if (err & 0xC0) != 0 || (c & 0x03) != 0 {
        return None;
    }
    let pair_hi: u32 = (u32::from(a) << 18) | (u32::from(b) << 12);
    let pair: u32 = pair_hi | (u32::from(c) << 6);
    out[30] = (pair >> 16) as u8;
    out[31] = ((pair >> 8) & 0xFF) as u8;
    Some(out)
}

/// Executes 16 ARMv8 `sha2` compression rounds and schedules the next 16 message words.
///
/// # Arguments
///
/// - `&mut uint32x4_t` - Working state vector `(a, b, c, d)`.
/// - `&mut uint32x4_t` - Working state vector `(e, f, g, h)`.
/// - `&mut [uint32x4_t; 4]` - Rolling 16-word message schedule vectors `(m0, m1, m2, m3)`.
/// - `*const u32` - Pointer to the 16 round constants for this group.
#[cfg(target_arch = "aarch64")]
#[cfg(target_feature = "sha2")]
#[cfg(target_endian = "little")]
#[inline(always)]
pub(crate) unsafe fn sha256_aarch64_rounds_16(
    abcd: &mut uint32x4_t,
    efgh: &mut uint32x4_t,
    msg: &mut [uint32x4_t; 4],
    k: *const u32,
) {
    unsafe {
        let t0: uint32x4_t = vaddq_u32(msg[0], vld1q_u32(k));
        let prev0: uint32x4_t = *abcd;
        *abcd = vsha256hq_u32(*abcd, *efgh, t0);
        *efgh = vsha256h2q_u32(*efgh, prev0, t0);
        msg[0] = vsha256su1q_u32(vsha256su0q_u32(msg[0], msg[1]), msg[2], msg[3]);
        let t1: uint32x4_t = vaddq_u32(msg[1], vld1q_u32(k.add(4)));
        let prev1: uint32x4_t = *abcd;
        *abcd = vsha256hq_u32(*abcd, *efgh, t1);
        *efgh = vsha256h2q_u32(*efgh, prev1, t1);
        msg[1] = vsha256su1q_u32(vsha256su0q_u32(msg[1], msg[2]), msg[3], msg[0]);
        let t2: uint32x4_t = vaddq_u32(msg[2], vld1q_u32(k.add(8)));
        let prev2: uint32x4_t = *abcd;
        *abcd = vsha256hq_u32(*abcd, *efgh, t2);
        *efgh = vsha256h2q_u32(*efgh, prev2, t2);
        msg[2] = vsha256su1q_u32(vsha256su0q_u32(msg[2], msg[3]), msg[0], msg[1]);
        let t3: uint32x4_t = vaddq_u32(msg[3], vld1q_u32(k.add(12)));
        let prev3: uint32x4_t = *abcd;
        *abcd = vsha256hq_u32(*abcd, *efgh, t3);
        *efgh = vsha256h2q_u32(*efgh, prev3, t3);
        msg[3] = vsha256su1q_u32(vsha256su0q_u32(msg[3], msg[0]), msg[1], msg[2]);
    }
}

/// Compresses one 64-byte FIPS 180-4 SHA-256 block into `state` using fully unrolled ARMv8 `sha2` SIMD instructions.
///
/// # Arguments
///
/// - `&mut [u32; 8]` - Running SHA-256 hash state.
/// - `&[u8; 64]` - 512-bit input block.
#[cfg(target_arch = "aarch64")]
#[cfg(target_feature = "sha2")]
#[cfg(target_endian = "little")]
#[inline]
pub(crate) fn sha256_compress_aarch64(state: &mut [u32; 8], block: &[u8; 64]) {
    unsafe {
        let abcd0: uint32x4_t = vld1q_u32(state.as_ptr());
        let efgh0: uint32x4_t = vld1q_u32(state.as_ptr().add(4));
        let mut abcd: uint32x4_t = abcd0;
        let mut efgh: uint32x4_t = efgh0;
        let ptr: *const u8 = block.as_ptr();
        let mut msg: [uint32x4_t; 4] = [
            vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(ptr))),
            vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(ptr.add(16)))),
            vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(ptr.add(32)))),
            vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(ptr.add(48)))),
        ];
        let k: *const u32 = SHA256_K.as_ptr();
        sha256_aarch64_rounds_16(&mut abcd, &mut efgh, &mut msg, k);
        sha256_aarch64_rounds_16(&mut abcd, &mut efgh, &mut msg, k.add(16));
        sha256_aarch64_rounds_16(&mut abcd, &mut efgh, &mut msg, k.add(32));
        let t12: uint32x4_t = vaddq_u32(msg[0], vld1q_u32(k.add(48)));
        let prev12: uint32x4_t = abcd;
        abcd = vsha256hq_u32(abcd, efgh, t12);
        efgh = vsha256h2q_u32(efgh, prev12, t12);
        let t13: uint32x4_t = vaddq_u32(msg[1], vld1q_u32(k.add(52)));
        let prev13: uint32x4_t = abcd;
        abcd = vsha256hq_u32(abcd, efgh, t13);
        efgh = vsha256h2q_u32(efgh, prev13, t13);
        let t14: uint32x4_t = vaddq_u32(msg[2], vld1q_u32(k.add(56)));
        let prev14: uint32x4_t = abcd;
        abcd = vsha256hq_u32(abcd, efgh, t14);
        efgh = vsha256h2q_u32(efgh, prev14, t14);
        let t15: uint32x4_t = vaddq_u32(msg[3], vld1q_u32(k.add(60)));
        let prev15: uint32x4_t = abcd;
        abcd = vsha256hq_u32(abcd, efgh, t15);
        efgh = vsha256h2q_u32(efgh, prev15, t15);
        vst1q_u32(state.as_mut_ptr(), vaddq_u32(abcd, abcd0));
        vst1q_u32(state.as_mut_ptr().add(4), vaddq_u32(efgh, efgh0));
    }
}

/// Executes one register-rotating scalar SHA-256 compression round.
///
/// # Arguments
///
/// - `(u32, u32, u32, &mut u32)` - Registers `(a, b, c, &mut d)` where `d` receives next `e`.
/// - `(u32, u32, u32, &mut u32)` - Registers `(e, f, g, &mut h)` where `h` receives next `a`.
/// - `u32` - Message schedule word `w[i]`.
/// - `u32` - Round constant `SHA256_K[i]`.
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

/// Computes one next SHA-256 message schedule word from its four predecessor words.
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

/// Executes 16 fully unrolled register-rotating scalar SHA-256 rounds with compile-time constants.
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

/// Compresses one 64-byte FIPS 180-4 SHA-256 block using a fully unrolled 64-round scalar schedule.
///
/// # Arguments
///
/// - `&mut [u32; 8]` - Running SHA-256 hash state.
/// - `&[u8; 64]` - 512-bit input block.
#[inline]
pub(crate) fn sha256_compress_scalar(state: &mut [u32; 8], block: &[u8; 64]) {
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

/// Compresses one 64-byte FIPS 180-4 SHA-256 block into `state`, dispatching to ARMv8 `sha2` SIMD when available.
///
/// # Arguments
///
/// - `&mut [u32; 8]` - Running SHA-256 hash state.
/// - `&[u8; 64]` - 512-bit input block.
#[inline]
pub(crate) fn sha256_compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let _: fn(&mut [u32; 8], &[u8; 64]) = sha256_compress_scalar;
    #[cfg(target_arch = "aarch64")]
    #[cfg(target_feature = "sha2")]
    #[cfg(target_endian = "little")]
    sha256_compress_aarch64(state, block);
    #[cfg(not(target_arch = "aarch64"))]
    sha256_compress_scalar(state, block);
    #[cfg(target_arch = "aarch64")]
    #[cfg(not(target_feature = "sha2"))]
    sha256_compress_scalar(state, block);
    #[cfg(target_arch = "aarch64")]
    #[cfg(target_feature = "sha2")]
    #[cfg(not(target_endian = "little"))]
    sha256_compress_scalar(state, block);
}

/// Converts eight big-endian SHA-256 state words into a 32-byte digest array.
///
/// # Arguments
///
/// - `&[u32; 8]` - Final SHA-256 state words.
///
/// # Returns
///
/// - `[u8; 32]` - 256-bit SHA-256 digest.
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

/// Compresses the single padded outer HMAC-SHA256 block directly from 8 native-endian inner state words.
///
/// # Arguments
///
/// - `&mut [u32; 8]` - Running outer SHA-256 hash state initialized to `opad_state`.
/// - `&[u32; 8]` - Eight native-endian inner SHA-256 digest words.
#[cfg(target_arch = "aarch64")]
#[cfg(target_feature = "sha2")]
#[cfg(target_endian = "little")]
#[inline(always)]
pub(crate) fn sha256_compress_outer_words_aarch64(state: &mut [u32; 8], inner_words: &[u32; 8]) {
    unsafe {
        let abcd0: uint32x4_t = vld1q_u32(state.as_ptr());
        let efgh0: uint32x4_t = vld1q_u32(state.as_ptr().add(4));
        let mut abcd: uint32x4_t = abcd0;
        let mut efgh: uint32x4_t = efgh0;
        let m2_arr: [u32; 4] = [0x8000_0000, 0, 0, 0];
        let m3_arr: [u32; 4] = [0, 0, 0, 768];
        let mut msg: [uint32x4_t; 4] = [
            vld1q_u32(inner_words.as_ptr()),
            vld1q_u32(inner_words.as_ptr().add(4)),
            vld1q_u32(m2_arr.as_ptr()),
            vld1q_u32(m3_arr.as_ptr()),
        ];
        let k: *const u32 = SHA256_K.as_ptr();
        sha256_aarch64_rounds_16(&mut abcd, &mut efgh, &mut msg, k);
        sha256_aarch64_rounds_16(&mut abcd, &mut efgh, &mut msg, k.add(16));
        sha256_aarch64_rounds_16(&mut abcd, &mut efgh, &mut msg, k.add(32));
        let t12: uint32x4_t = vaddq_u32(msg[0], vld1q_u32(k.add(48)));
        let prev12: uint32x4_t = abcd;
        abcd = vsha256hq_u32(abcd, efgh, t12);
        efgh = vsha256h2q_u32(efgh, prev12, t12);
        let t13: uint32x4_t = vaddq_u32(msg[1], vld1q_u32(k.add(52)));
        let prev13: uint32x4_t = abcd;
        abcd = vsha256hq_u32(abcd, efgh, t13);
        efgh = vsha256h2q_u32(efgh, prev13, t13);
        let t14: uint32x4_t = vaddq_u32(msg[2], vld1q_u32(k.add(56)));
        let prev14: uint32x4_t = abcd;
        abcd = vsha256hq_u32(abcd, efgh, t14);
        efgh = vsha256h2q_u32(efgh, prev14, t14);
        let t15: uint32x4_t = vaddq_u32(msg[3], vld1q_u32(k.add(60)));
        let prev15: uint32x4_t = abcd;
        abcd = vsha256hq_u32(abcd, efgh, t15);
        efgh = vsha256h2q_u32(efgh, prev15, t15);
        vst1q_u32(state.as_mut_ptr(), vaddq_u32(abcd, abcd0));
        vst1q_u32(state.as_mut_ptr().add(4), vaddq_u32(efgh, efgh0));
    }
}

/// Compresses all 64-byte chunks of `data` followed by FIPS 180-4 padding from `init_state` into 8 state words.
///
/// # Arguments
///
/// - `[u32; 8]` - Initial or precomputed SHA-256 state.
/// - `u64` - Message bytes already absorbed into `init_state`.
/// - `&[u8]` - Remaining message bytes to hash.
///
/// # Returns
///
/// - `[u32; 8]` - Final SHA-256 state words.
#[inline]
pub(crate) fn sha256_finish_words_from(
    mut state: [u32; 8],
    prefix_bytes: u64,
    data: &[u8],
) -> [u32; 8] {
    let total_bytes: u64 = prefix_bytes.wrapping_add(data.len() as u64);
    let bit_len: u64 = total_bytes.wrapping_mul(8);
    if data.len() < 56 {
        let mut tail0: [u8; 64] = [0u8; 64];
        tail0[..data.len()].copy_from_slice(data);
        tail0[data.len()] = 0x80;
        tail0[56..64].copy_from_slice(&bit_len.to_be_bytes());
        sha256_compress(&mut state, &tail0);
        return state;
    }
    let (blocks, rem_slice): (&[[u8; 64]], &[u8]) = data.as_chunks::<64>();
    for block in blocks {
        sha256_compress(&mut state, block);
    }
    let rem: usize = rem_slice.len();
    let mut tail0: [u8; 64] = [0u8; 64];
    tail0[..rem].copy_from_slice(rem_slice);
    tail0[rem] = 0x80;
    if rem < 56 {
        tail0[56..64].copy_from_slice(&bit_len.to_be_bytes());
        sha256_compress(&mut state, &tail0);
    } else {
        sha256_compress(&mut state, &tail0);
        let mut tail1: [u8; 64] = [0u8; 64];
        tail1[56..64].copy_from_slice(&bit_len.to_be_bytes());
        sha256_compress(&mut state, &tail1);
    }
    state
}

/// Compresses all 64-byte chunks of `data` followed by FIPS 180-4 padding from `init_state`.
///
/// # Arguments
///
/// - `[u32; 8]` - Initial or precomputed SHA-256 state.
/// - `u64` - Message bytes already absorbed into `init_state`.
/// - `&[u8]` - Remaining message bytes to hash.
///
/// # Returns
///
/// - `[u8; 32]` - Final 256-bit SHA-256 digest.
#[inline]
pub(crate) fn sha256_finish_from(state: [u32; 8], prefix_bytes: u64, data: &[u8]) -> [u8; 32] {
    let final_words: [u32; 8] = sha256_finish_words_from(state, prefix_bytes, data);
    sha256_state_to_bytes(&final_words)
}

/// Finalizes the single-block outer HMAC-SHA256 compression directly from `opad_state` and 8 inner words.
///
/// # Arguments
///
/// - `[u32; 8]` - Precomputed opad SHA-256 midstate (64 bytes absorbed).
/// - `&[u32; 8]` - Eight native-endian inner SHA-256 digest words.
///
/// # Returns
///
/// - `[u8; 32]` - Final 256-bit HMAC-SHA256 tag.
#[inline(always)]
pub(crate) fn hmac_finish_outer_words(opad_state: [u32; 8], inner_words: &[u32; 8]) -> [u8; 32] {
    #[cfg(target_arch = "aarch64")]
    #[cfg(target_feature = "sha2")]
    #[cfg(target_endian = "little")]
    {
        let mut state: [u32; 8] = opad_state;
        sha256_compress_outer_words_aarch64(&mut state, inner_words);
        sha256_state_to_bytes(&state)
    }
    #[cfg(not(all(
        target_arch = "aarch64",
        target_feature = "sha2",
        target_endian = "little"
    )))]
    {
        let inner_digest: [u8; 32] = sha256_state_to_bytes(inner_words);
        hmac_finish_outer(opad_state, &inner_digest)
    }
}

/// Finalizes the single-block outer HMAC-SHA256 compression directly from `opad_state` and `inner_digest`.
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

/// Checks whether `timestamp` lies within `±tolerance_secs` of `now_secs`.
///
/// # Arguments
///
/// - `u64` - Candidate Unix timestamp in seconds.
/// - `u64` - Current Unix timestamp in seconds.
/// - `u64` - Maximum allowed skew in seconds.
///
/// # Returns
///
/// - `bool` - `true` when within tolerance.
#[inline(always)]
pub(crate) fn is_timestamp_within_skew(timestamp: u64, now_secs: u64, tolerance_secs: u64) -> bool {
    timestamp.abs_diff(now_secs) <= tolerance_secs
}

/// Looks up a canonical lowercase header value in `O(1)` time without linear fallback scans.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Request header map.
/// - `&str` - Canonical lowercase header name.
///
/// # Returns
///
/// - `Option<&'a str>` - Last header value slice if present.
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

/// Normalizes a path prefix by stripping trailing slashes while preserving `"/"`.
///
/// # Arguments
///
/// - `&str` - Raw path prefix.
///
/// # Returns
///
/// - `String` - Normalized prefix.
pub(crate) fn normalize_prefix(prefix: &str) -> String {
    let trimmed: &str = prefix.trim();
    if trimmed == "/" {
        return "/".to_owned();
    }
    let stripped: &str = trimmed.trim_end_matches('/');
    if stripped.is_empty() {
        "/".to_owned()
    } else {
        stripped.to_owned()
    }
}

/// Reports whether `path` matches normalized `prefix` on a segment boundary.
///
/// # Arguments
///
/// - `&str` - Incoming request path.
/// - `&str` - Normalized prefix.
///
/// # Returns
///
/// - `bool` - `true` when matched.
#[inline]
pub(crate) fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    if prefix == "/" {
        return true;
    }
    if path.len() < prefix.len() {
        return false;
    }
    let Some(rest) = path.strip_prefix(prefix) else {
        return false;
    };
    rest.is_empty() || rest.as_bytes()[0] == BYTE_SLASH
}

/// Stores `event` in `ctx` under [`ATTR_WEBHOOK_EVENT`] reusing existing slots or pooled key buffers.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `WebhookEvent` - Verified webhook delivery metadata.
#[inline]
pub(crate) fn store_webhook_event_attr(ctx: &mut Context, event: WebhookEvent) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if !attrs.is_empty()
        && let Some(slot) = attrs.get_mut(ATTR_WEBHOOK_EVENT_MAP_KEY)
    {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<WebhookEvent>()
        {
            *existing = event;
            return;
        }
        *slot = Arc::new(event);
        return;
    }
    ctx.set_attribute(ATTR_WEBHOOK_EVENT, event);
}

/// Borrows the verified [`WebhookEvent`] from `ctx` avoiding SipHash on small attribute maps.
///
/// # Arguments
///
/// - `&Context` - Active Hyperlane request context.
///
/// # Returns
///
/// - `Option<&WebhookEvent>` - Borrowed verified event metadata when present.
#[inline(always)]
pub(crate) fn find_webhook_event_ref(ctx: &Context) -> Option<&WebhookEvent> {
    let attrs: &HashMap<String, ArcAnySendSync> = ctx.get_attributes();
    if attrs.is_empty() {
        return None;
    }
    if attrs.len() <= 2 && attrs.capacity() <= 16 {
        for (k, v) in attrs.iter() {
            if k == ATTR_WEBHOOK_EVENT_MAP_KEY {
                return v.downcast_ref::<WebhookEvent>();
            }
        }
        return None;
    }
    attrs
        .get(ATTR_WEBHOOK_EVENT_MAP_KEY)
        .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<WebhookEvent>())
}

/// Stashes a zero-allocation static reject marker in `ctx` so async `handle` skips re-running HMAC-SHA256.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `WebhookRejectReason` - Rejection classification determined synchronously.
#[inline(always)]
pub(crate) fn store_webhook_reject_reason(ctx: &mut Context, reason: WebhookRejectReason) {
    let marker: &'static ArcAnySendSync = match reason {
        WebhookRejectReason::BodyTooLarge => {
            WEBHOOK_REJECT_TOO_LARGE.get_or_init(|| Arc::new(WebhookRejectReason::BodyTooLarge))
        }
        WebhookRejectReason::ReplayDetected => {
            WEBHOOK_REJECT_REPLAY.get_or_init(|| Arc::new(WebhookRejectReason::ReplayDetected))
        }
        WebhookRejectReason::MissingSignature
        | WebhookRejectReason::MalformedSignature
        | WebhookRejectReason::MissingTimestamp
        | WebhookRejectReason::TimestampOutOfRange
        | WebhookRejectReason::InvalidSignature => {
            WEBHOOK_REJECT_UNAUTH.get_or_init(|| Arc::new(WebhookRejectReason::InvalidSignature))
        }
    };
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if !attrs.is_empty()
        && let Some(slot) = attrs.get_mut(ATTR_WEBHOOK_REJECT_MAP_KEY)
    {
        *slot = Arc::clone(marker);
        return;
    }
    attrs.insert(ATTR_WEBHOOK_REJECT_MAP_KEY.to_owned(), Arc::clone(marker));
}

/// Removes and returns any synchronous webhook rejection reason stashed in `ctx`.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
///
/// # Returns
///
/// - `Option<WebhookRejectReason>` - Stashed rejection reason, if present.
#[inline(always)]
pub(crate) fn take_webhook_reject_reason(ctx: &mut Context) -> Option<WebhookRejectReason> {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if attrs.is_empty() {
        return None;
    }
    attrs
        .remove(ATTR_WEBHOOK_REJECT_MAP_KEY)
        .and_then(|arc: ArcAnySendSync| arc.downcast_ref::<WebhookRejectReason>().copied())
}

/// Builds a pre-serialized static rejection HTTP wire buffer.
///
/// # Arguments
///
/// - `HttpStatus` - Rejection HTTP status code.
/// - `&[u8]` - Static plain-text body bytes.
///
/// # Returns
///
/// - `Vec<u8>` - Pre-serialized wire bytes.
pub(crate) fn build_reject_wire(status: HttpStatus, body: &[u8]) -> Vec<u8> {
    let mut resp: Response = Response::default();
    resp.set_status_code(status.code())
        .set_header(CONTENT_TYPE, REJECT_CONTENT_TYPE)
        .set_body(body);
    resp.build()
}
