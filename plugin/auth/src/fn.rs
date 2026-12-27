use super::*;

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
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn request_header_back<'a>(req: &'a Request, lower_key: &str) -> Option<&'a str> {
    let headers: &'a HashMapXxHash3_64<String, VecDeque<String>> = req.get_headers();
    if headers.is_empty() {
        return None;
    }
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (key, vals) in headers.iter() {
            if key.as_str() == lower_key {
                return vals.back().map(String::as_str);
            }
        }
        return None;
    }
    headers
        .get(lower_key)
        .and_then(|values: &VecDeque<String>| values.back())
        .map(String::as_str)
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

/// Builds a 256-bit first-segment byte prefilter mask and root flag over exempt path strings.
///
/// # Arguments
///
/// - `&[String]` - Configured exempt paths.
///
/// # Returns
///
/// - `([u64; 4], bool)` - `(first_byte_mask, has_root_exempt)`.
pub(crate) fn build_exempt_mask(paths: &[String]) -> ([u64; 4], bool) {
    let mut mask: [u64; 4] = [0u64; 4];
    let mut has_root: bool = false;
    for path in paths {
        let bytes: &[u8] = path.as_bytes();
        if bytes.len() <= 1 {
            has_root = true;
        } else {
            let b: u8 = bytes[1];
            mask[(b >> 6) as usize] |= 1u64 << (b & 63);
        }
    }
    (mask, has_root)
}

/// Reports whether `path` passes the 256-bit exempt-path first-segment prefilter mask.
///
/// # Arguments
///
/// - `&str` - Incoming request path.
/// - `&[u64; 4]` - 256-bit prefilter mask over byte 1.
/// - `bool` - Whether a root `"/"` entry is configured.
///
/// # Returns
///
/// - `bool` - `true` when `path` may match a configured exempt path.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn exempt_mask_may_match(path: &str, mask: &[u64; 4], has_root: bool) -> bool {
    if has_root {
        return true;
    }
    let bytes: &[u8] = path.as_bytes();
    bytes.len() >= 2 && (mask[(bytes[1] >> 6) as usize] & (1u64 << (bytes[1] & 63))) != 0
}

/// Converts eight 32-bit big-endian SHA-256 state words into a 32-byte digest.
///
/// # Arguments
///
/// - `[u32; 8]` - Final SHA-256 hash state words.
///
/// # Returns
///
/// - `[u8; 32]` - 256-bit digest in big-endian byte order.
#[inline(always)]
pub(crate) fn sha256_words_to_bytes(state: [u32; 8]) -> [u8; 32] {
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

/// Reports whether the running `aarch64` CPU supports ARMv8 SHA-256 crypto extensions.
///
/// # Returns
///
/// - `bool` - `true` when hardware `sha2` instructions are available.
#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
#[inline(always)]
pub(crate) fn has_aarch64_sha2() -> bool {
    is_aarch64_feature_detected!("sha2")
}

/// Executes 4 ARMv8 hardware SHA-256 rounds for message vector `m` and round constants at `k_off`.
///
/// # Arguments
///
/// - `&mut uint32x4_t` - Working state words `[a, b, c, d]`.
/// - `&mut uint32x4_t` - Working state words `[e, f, g, h]`.
/// - `uint32x4_t` - Four scheduled message words.
/// - `usize` - Starting index into [`SHA256_K`].
#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
#[target_feature(enable = "sha2")]
#[inline]
pub(crate) unsafe fn sha256_round4_aarch64(
    abcd: &mut uint32x4_t,
    efgh: &mut uint32x4_t,
    m: uint32x4_t,
    k_off: usize,
) {
    unsafe {
        let k: uint32x4_t = vld1q_u32(SHA256_K.as_ptr().add(k_off));
        let wk: uint32x4_t = vaddq_u32(m, k);
        let old_abcd: uint32x4_t = *abcd;
        *abcd = vsha256hq_u32(*abcd, *efgh, wk);
        *efgh = vsha256h2q_u32(*efgh, old_abcd, wk);
    }
}

/// Compresses one pre-loaded 16-word message block in NEON registers using ARMv8 SHA-256 instructions.
///
/// # Arguments
///
/// - `&mut uint32x4_t` - Running hash state `[H0, H1, H2, H3]`.
/// - `&mut uint32x4_t` - Running hash state `[H4, H5, H6, H7]`.
/// - `uint32x4_t` - Message words `w[0..4]`.
/// - `uint32x4_t` - Message words `w[4..8]`.
/// - `uint32x4_t` - Message words `w[8..12]`.
/// - `uint32x4_t` - Message words `w[12..16]`.
#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
#[target_feature(enable = "sha2")]
#[inline]
pub(crate) unsafe fn sha256_compress_regs_aarch64(
    abcd: &mut uint32x4_t,
    efgh: &mut uint32x4_t,
    mut m0: uint32x4_t,
    mut m1: uint32x4_t,
    mut m2: uint32x4_t,
    mut m3: uint32x4_t,
) {
    let abcd_save: uint32x4_t = *abcd;
    let efgh_save: uint32x4_t = *efgh;
    unsafe {
        sha256_round4_aarch64(abcd, efgh, m0, 0);
        m0 = vsha256su1q_u32(vsha256su0q_u32(m0, m1), m2, m3);
        sha256_round4_aarch64(abcd, efgh, m1, 4);
        m1 = vsha256su1q_u32(vsha256su0q_u32(m1, m2), m3, m0);
        sha256_round4_aarch64(abcd, efgh, m2, 8);
        m2 = vsha256su1q_u32(vsha256su0q_u32(m2, m3), m0, m1);
        sha256_round4_aarch64(abcd, efgh, m3, 12);
        m3 = vsha256su1q_u32(vsha256su0q_u32(m3, m0), m1, m2);
        sha256_round4_aarch64(abcd, efgh, m0, 16);
        m0 = vsha256su1q_u32(vsha256su0q_u32(m0, m1), m2, m3);
        sha256_round4_aarch64(abcd, efgh, m1, 20);
        m1 = vsha256su1q_u32(vsha256su0q_u32(m1, m2), m3, m0);
        sha256_round4_aarch64(abcd, efgh, m2, 24);
        m2 = vsha256su1q_u32(vsha256su0q_u32(m2, m3), m0, m1);
        sha256_round4_aarch64(abcd, efgh, m3, 28);
        m3 = vsha256su1q_u32(vsha256su0q_u32(m3, m0), m1, m2);
        sha256_round4_aarch64(abcd, efgh, m0, 32);
        m0 = vsha256su1q_u32(vsha256su0q_u32(m0, m1), m2, m3);
        sha256_round4_aarch64(abcd, efgh, m1, 36);
        m1 = vsha256su1q_u32(vsha256su0q_u32(m1, m2), m3, m0);
        sha256_round4_aarch64(abcd, efgh, m2, 40);
        m2 = vsha256su1q_u32(vsha256su0q_u32(m2, m3), m0, m1);
        sha256_round4_aarch64(abcd, efgh, m3, 44);
        m3 = vsha256su1q_u32(vsha256su0q_u32(m3, m0), m1, m2);
        sha256_round4_aarch64(abcd, efgh, m0, 48);
        sha256_round4_aarch64(abcd, efgh, m1, 52);
        sha256_round4_aarch64(abcd, efgh, m2, 56);
        sha256_round4_aarch64(abcd, efgh, m3, 60);
        *abcd = vaddq_u32(*abcd, abcd_save);
        *efgh = vaddq_u32(*efgh, efgh_save);
    }
}

/// Loads one 64-byte big-endian block and compresses it into NEON state registers.
///
/// # Arguments
///
/// - `&mut uint32x4_t` - Running hash state `[H0, H1, H2, H3]`.
/// - `&mut uint32x4_t` - Running hash state `[H4, H5, H6, H7]`.
/// - `&[u8; 64]` - Input 64-byte message block.
#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
#[target_feature(enable = "sha2")]
#[inline]
pub(crate) unsafe fn sha256_compress_block_regs_aarch64(
    abcd: &mut uint32x4_t,
    efgh: &mut uint32x4_t,
    block: &[u8; 64],
) {
    unsafe {
        let ptr: *const u8 = block.as_ptr();
        let m0: uint32x4_t = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(ptr)));
        let m1: uint32x4_t = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(ptr.add(16))));
        let m2: uint32x4_t = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(ptr.add(32))));
        let m3: uint32x4_t = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(ptr.add(48))));
        sha256_compress_regs_aarch64(abcd, efgh, m0, m1, m2, m3);
    }
}

/// Compresses one 64-byte block into `state` using ARMv8 SHA-256 hardware instructions.
///
/// # Arguments
///
/// - `&mut [u32; 8]` - Running SHA-256 state.
/// - `&[u8; 64]` - Input 64-byte message block.
#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
#[target_feature(enable = "sha2")]
pub(crate) unsafe fn sha256_compress_aarch64(state: &mut [u32; 8], block: &[u8; 64]) {
    unsafe {
        let mut abcd: uint32x4_t = vld1q_u32(state.as_ptr());
        let mut efgh: uint32x4_t = vld1q_u32(state.as_ptr().add(4));
        sha256_compress_block_regs_aarch64(&mut abcd, &mut efgh, block);
        vst1q_u32(state.as_mut_ptr(), abcd);
        vst1q_u32(state.as_mut_ptr().add(4), efgh);
    }
}

/// Finishes SHA-256 hashing over `data` into NEON state registers using ARMv8 hardware instructions.
///
/// # Arguments
///
/// - `&mut uint32x4_t` - Running hash state `[H0, H1, H2, H3]`.
/// - `&mut uint32x4_t` - Running hash state `[H4, H5, H6, H7]`.
/// - `u64` - Number of message bytes already compressed into the initial state.
/// - `&[u8]` - Remaining message bytes.
#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
#[target_feature(enable = "sha2")]
#[inline]
pub(crate) unsafe fn sha256_finish_regs_aarch64(
    abcd: &mut uint32x4_t,
    efgh: &mut uint32x4_t,
    prefix_bytes: u64,
    data: &[u8],
) {
    let total_bytes: u64 = prefix_bytes.wrapping_add(data.len() as u64);
    let bit_len: u64 = total_bytes.wrapping_mul(8);
    let (blocks, rem_slice): (&[[u8; 64]], &[u8]) = data.as_chunks::<64>();
    unsafe {
        for block in blocks {
            sha256_compress_block_regs_aarch64(abcd, efgh, block);
        }
        let rem: usize = rem_slice.len();
        let mut tail0: [u8; 64] = [0u8; 64];
        tail0[..rem].copy_from_slice(rem_slice);
        tail0[rem] = 0x80;
        if rem < 56 {
            tail0[56..64].copy_from_slice(&bit_len.to_be_bytes());
            sha256_compress_block_regs_aarch64(abcd, efgh, &tail0);
        } else {
            sha256_compress_block_regs_aarch64(abcd, efgh, &tail0);
            let mut tail1: [u8; 64] = [0u8; 64];
            tail1[56..64].copy_from_slice(&bit_len.to_be_bytes());
            sha256_compress_block_regs_aarch64(abcd, efgh, &tail1);
        }
    }
}

/// Computes a finalized SHA-256 digest from `init_state` using ARMv8 hardware instructions.
///
/// # Arguments
///
/// - `[u32; 8]` - Initial or precomputed SHA-256 state.
/// - `u64` - Number of message bytes already compressed into `init_state`.
/// - `&[u8]` - Remaining message bytes.
///
/// # Returns
///
/// - `[u8; 32]` - Final 256-bit SHA-256 digest.
#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
#[target_feature(enable = "sha2")]
pub(crate) unsafe fn sha256_finish_from_aarch64(
    init_state: [u32; 8],
    prefix_bytes: u64,
    data: &[u8],
) -> [u8; 32] {
    unsafe {
        let mut abcd: uint32x4_t = vld1q_u32(init_state.as_ptr());
        let mut efgh: uint32x4_t = vld1q_u32(init_state.as_ptr().add(4));
        sha256_finish_regs_aarch64(&mut abcd, &mut efgh, prefix_bytes, data);
        let mut out: [u8; 32] = [0u8; 32];
        vst1q_u8(out.as_mut_ptr(), vrev32q_u8(vreinterpretq_u8_u32(abcd)));
        vst1q_u8(
            out.as_mut_ptr().add(16),
            vrev32q_u8(vreinterpretq_u8_u32(efgh)),
        );
        out
    }
}

/// Computes an HMAC-SHA256 tag from precomputed inner/outer midstates using ARMv8 SHA-256 instructions.
///
/// # Arguments
///
/// - `&[u32; 8]` - Precomputed SHA-256 state after compressing `ipad`.
/// - `&[u32; 8]` - Precomputed SHA-256 state after compressing `opad`.
/// - `&[u8]` - Input message bytes.
///
/// # Returns
///
/// - `[u8; 32]` - 256-bit HMAC-SHA256 tag.
#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
#[target_feature(enable = "sha2")]
pub(crate) unsafe fn hmac_sha256_mac_aarch64(
    inner_state: &[u32; 8],
    outer_state: &[u32; 8],
    data: &[u8],
) -> [u8; 32] {
    unsafe {
        let mut inner_abcd: uint32x4_t = vld1q_u32(inner_state.as_ptr());
        let mut inner_efgh: uint32x4_t = vld1q_u32(inner_state.as_ptr().add(4));
        sha256_finish_regs_aarch64(&mut inner_abcd, &mut inner_efgh, 64, data);
        let mut outer_abcd: uint32x4_t = vld1q_u32(outer_state.as_ptr());
        let mut outer_efgh: uint32x4_t = vld1q_u32(outer_state.as_ptr().add(4));
        let pad_m2: uint32x4_t = vld1q_u32(HMAC_OUTER_PAD_M2.as_ptr());
        let pad_m3: uint32x4_t = vld1q_u32(HMAC_OUTER_PAD_M3.as_ptr());
        sha256_compress_regs_aarch64(
            &mut outer_abcd,
            &mut outer_efgh,
            inner_abcd,
            inner_efgh,
            pad_m2,
            pad_m3,
        );
        let mut out: [u8; 32] = [0u8; 32];
        vst1q_u8(
            out.as_mut_ptr(),
            vrev32q_u8(vreinterpretq_u8_u32(outer_abcd)),
        );
        vst1q_u8(
            out.as_mut_ptr().add(16),
            vrev32q_u8(vreinterpretq_u8_u32(outer_efgh)),
        );
        out
    }
}

/// Computes a one-shot HMAC-SHA256 tag keeping inner and outer states in NEON registers.
///
/// # Arguments
///
/// - `&[u8]` - Secret key bytes.
/// - `&[u8]` - Input message bytes.
///
/// # Returns
///
/// - `[u8; 32]` - 256-bit HMAC-SHA256 tag.
#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
#[target_feature(enable = "sha2")]
pub(crate) unsafe fn hmac_sha256_oneshot_aarch64(key: &[u8], data: &[u8]) -> [u8; 32] {
    unsafe {
        let mut key_block: [u8; 64] = [0u8; 64];
        if key.len() > 64 {
            let hashed: [u8; 32] = sha256_finish_from_aarch64(SHA256_INIT, 0, key);
            key_block[..32].copy_from_slice(&hashed);
        } else {
            key_block[..key.len()].copy_from_slice(key);
        }
        let kptr: *const u8 = key_block.as_ptr();
        let k0: uint8x16_t = vld1q_u8(kptr);
        let k1: uint8x16_t = vld1q_u8(kptr.add(16));
        let k2: uint8x16_t = vld1q_u8(kptr.add(32));
        let k3: uint8x16_t = vld1q_u8(kptr.add(48));
        let ipad_mask: uint8x16_t = vdupq_n_u8(0x36);
        let opad_mask: uint8x16_t = vdupq_n_u8(0x5c);
        let init_abcd: uint32x4_t = vld1q_u32(SHA256_INIT.as_ptr());
        let init_efgh: uint32x4_t = vld1q_u32(SHA256_INIT.as_ptr().add(4));
        let mut inner_abcd: uint32x4_t = init_abcd;
        let mut inner_efgh: uint32x4_t = init_efgh;
        sha256_compress_regs_aarch64(
            &mut inner_abcd,
            &mut inner_efgh,
            vreinterpretq_u32_u8(vrev32q_u8(veorq_u8(k0, ipad_mask))),
            vreinterpretq_u32_u8(vrev32q_u8(veorq_u8(k1, ipad_mask))),
            vreinterpretq_u32_u8(vrev32q_u8(veorq_u8(k2, ipad_mask))),
            vreinterpretq_u32_u8(vrev32q_u8(veorq_u8(k3, ipad_mask))),
        );
        sha256_finish_regs_aarch64(&mut inner_abcd, &mut inner_efgh, 64, data);
        let mut outer_abcd: uint32x4_t = init_abcd;
        let mut outer_efgh: uint32x4_t = init_efgh;
        sha256_compress_regs_aarch64(
            &mut outer_abcd,
            &mut outer_efgh,
            vreinterpretq_u32_u8(vrev32q_u8(veorq_u8(k0, opad_mask))),
            vreinterpretq_u32_u8(vrev32q_u8(veorq_u8(k1, opad_mask))),
            vreinterpretq_u32_u8(vrev32q_u8(veorq_u8(k2, opad_mask))),
            vreinterpretq_u32_u8(vrev32q_u8(veorq_u8(k3, opad_mask))),
        );
        let pad_m2: uint32x4_t = vld1q_u32(HMAC_OUTER_PAD_M2.as_ptr());
        let pad_m3: uint32x4_t = vld1q_u32(HMAC_OUTER_PAD_M3.as_ptr());
        sha256_compress_regs_aarch64(
            &mut outer_abcd,
            &mut outer_efgh,
            inner_abcd,
            inner_efgh,
            pad_m2,
            pad_m3,
        );
        let mut out: [u8; 32] = [0u8; 32];
        vst1q_u8(
            out.as_mut_ptr(),
            vrev32q_u8(vreinterpretq_u8_u32(outer_abcd)),
        );
        vst1q_u8(
            out.as_mut_ptr().add(16),
            vrev32q_u8(vreinterpretq_u8_u32(outer_efgh)),
        );
        out
    }
}

/// Software fallback finalizing SHA-256 into eight big-endian state words.
///
/// # Arguments
///
/// - `[u32; 8]` - Initial or precomputed SHA-256 state.
/// - `u64` - Number of message bytes already compressed into `state`.
/// - `&[u8]` - Remaining message bytes to hash.
///
/// # Returns
///
/// - `[u32; 8]` - Final SHA-256 hash state words.
#[inline]
pub(crate) fn sha256_finish_words_sw(
    mut state: [u32; 8],
    prefix_bytes: u64,
    data: &[u8],
) -> [u32; 8] {
    let total_bytes: u64 = prefix_bytes.wrapping_add(data.len() as u64);
    let bit_len: u64 = total_bytes.wrapping_mul(8);
    let (blocks, rem_slice): (&[[u8; 64]], &[u8]) = data.as_chunks::<64>();
    for block in blocks {
        sha256_compress_sw(&mut state, block);
    }
    let rem: usize = rem_slice.len();
    let mut tail0: [u8; 64] = [0u8; 64];
    tail0[..rem].copy_from_slice(rem_slice);
    tail0[rem] = 0x80;
    if rem < 56 {
        tail0[56..64].copy_from_slice(&bit_len.to_be_bytes());
        sha256_compress_sw(&mut state, &tail0);
    } else {
        sha256_compress_sw(&mut state, &tail0);
        let mut tail1: [u8; 64] = [0u8; 64];
        tail1[56..64].copy_from_slice(&bit_len.to_be_bytes());
        sha256_compress_sw(&mut state, &tail1);
    }
    state
}

/// Compresses all 64-byte chunks of `data` using hardware or software SHA-256 according to `use_hw`.
///
/// # Arguments
///
/// - `[u32; 8]` - Initial or precomputed SHA-256 state.
/// - `u64` - Number of message bytes already compressed into `init_state`.
/// - `&[u8]` - Remaining message bytes to hash.
/// - `bool` - Whether ARMv8 hardware SHA-256 instructions are available.
///
/// # Returns
///
/// - `[u8; 32]` - Final 256-bit SHA-256 digest.
#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
#[inline(always)]
pub(crate) fn sha256_finish_from_dispatch(
    init_state: [u32; 8],
    prefix_bytes: u64,
    data: &[u8],
    use_hw: bool,
) -> [u8; 32] {
    if use_hw {
        unsafe { sha256_finish_from_aarch64(init_state, prefix_bytes, data) }
    } else {
        sha256_words_to_bytes(sha256_finish_words_sw(init_state, prefix_bytes, data))
    }
}

/// Compresses all 64-byte chunks of `data` followed by FIPS 180-4 padding from `init_state` and `prefix_bytes`.
///
/// # Arguments
///
/// - `[u32; 8]` - Initial or precomputed SHA-256 state.
/// - `u64` - Number of message bytes already compressed into `init_state`.
/// - `&[u8]` - Remaining message bytes to hash.
///
/// # Returns
///
/// - `[u8; 32]` - Final 256-bit SHA-256 digest.
#[inline]
pub(crate) fn sha256_finish_from(init_state: [u32; 8], prefix_bytes: u64, data: &[u8]) -> [u8; 32] {
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    {
        sha256_finish_from_dispatch(init_state, prefix_bytes, data, has_aarch64_sha2())
    }
    #[cfg(not(all(target_arch = "aarch64", target_endian = "little")))]
    {
        sha256_words_to_bytes(sha256_finish_words_sw(init_state, prefix_bytes, data))
    }
}

/// Executes one register-rotating SHA-256 compression step without shifting all 8 state words.
///
/// # Arguments
///
/// - `(u32, u32, u32, &mut u32)` - Registers `(a, b, c, &mut d)` where `d` is updated to the next `e`.
/// - `(u32, u32, u32, &mut u32)` - Registers `(e, f, g, &mut h)` where `h` is updated to the next `a`.
/// - `u32` - Message schedule word `w[i]`.
/// - `u32` - Round constant `K[i]`.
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

/// Expands the rolling 16-word SHA-256 message schedule in place using compile-time indices.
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

/// Executes 16 unrolled SHA-256 rounds against the current 16-word schedule window.
///
/// # Arguments
///
/// - `&mut [u32; 8]` - Working registers `[a, b, c, d, e, f, g, h]`.
/// - `&[u32; 16]` - Current 16-word message schedule window.
/// - `usize` - Starting index into [`SHA256_K`] (`0`, `16`, `32`, or `48`).
#[inline(always)]
pub(crate) fn sha256_rounds_16(v: &mut [u32; 8], w: &[u32; 16], k_base: usize) {
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h]: [u32; 8] = *v;
    sha256_step((a, b, c, &mut d), (e, f, g, &mut h), w[0], SHA256_K[k_base]);
    sha256_step(
        (h, a, b, &mut c),
        (d, e, f, &mut g),
        w[1],
        SHA256_K[k_base + 1],
    );
    sha256_step(
        (g, h, a, &mut b),
        (c, d, e, &mut f),
        w[2],
        SHA256_K[k_base + 2],
    );
    sha256_step(
        (f, g, h, &mut a),
        (b, c, d, &mut e),
        w[3],
        SHA256_K[k_base + 3],
    );
    sha256_step(
        (e, f, g, &mut h),
        (a, b, c, &mut d),
        w[4],
        SHA256_K[k_base + 4],
    );
    sha256_step(
        (d, e, f, &mut g),
        (h, a, b, &mut c),
        w[5],
        SHA256_K[k_base + 5],
    );
    sha256_step(
        (c, d, e, &mut f),
        (g, h, a, &mut b),
        w[6],
        SHA256_K[k_base + 6],
    );
    sha256_step(
        (b, c, d, &mut e),
        (f, g, h, &mut a),
        w[7],
        SHA256_K[k_base + 7],
    );
    sha256_step(
        (a, b, c, &mut d),
        (e, f, g, &mut h),
        w[8],
        SHA256_K[k_base + 8],
    );
    sha256_step(
        (h, a, b, &mut c),
        (d, e, f, &mut g),
        w[9],
        SHA256_K[k_base + 9],
    );
    sha256_step(
        (g, h, a, &mut b),
        (c, d, e, &mut f),
        w[10],
        SHA256_K[k_base + 10],
    );
    sha256_step(
        (f, g, h, &mut a),
        (b, c, d, &mut e),
        w[11],
        SHA256_K[k_base + 11],
    );
    sha256_step(
        (e, f, g, &mut h),
        (a, b, c, &mut d),
        w[12],
        SHA256_K[k_base + 12],
    );
    sha256_step(
        (d, e, f, &mut g),
        (h, a, b, &mut c),
        w[13],
        SHA256_K[k_base + 13],
    );
    sha256_step(
        (c, d, e, &mut f),
        (g, h, a, &mut b),
        w[14],
        SHA256_K[k_base + 14],
    );
    sha256_step(
        (b, c, d, &mut e),
        (f, g, h, &mut a),
        w[15],
        SHA256_K[k_base + 15],
    );
    *v = [a, b, c, d, e, f, g, h];
}

/// Compresses 16 message schedule words into `state` using the portable software SHA-256 kernel.
///
/// # Arguments
///
/// - `&mut [u32; 8]` - Running hash state.
/// - `[u32; 16]` - Input 16 big-endian 32-bit message words.
#[inline]
pub(crate) fn sha256_compress_words_sw(state: &mut [u32; 8], mut w: [u32; 16]) {
    let mut v: [u32; 8] = *state;
    sha256_rounds_16(&mut v, &w, 0);
    sha256_expand_16(&mut w);
    sha256_rounds_16(&mut v, &w, 16);
    sha256_expand_16(&mut w);
    sha256_rounds_16(&mut v, &w, 32);
    sha256_expand_16(&mut w);
    sha256_rounds_16(&mut v, &w, 48);
    state[0] = state[0].wrapping_add(v[0]);
    state[1] = state[1].wrapping_add(v[1]);
    state[2] = state[2].wrapping_add(v[2]);
    state[3] = state[3].wrapping_add(v[3]);
    state[4] = state[4].wrapping_add(v[4]);
    state[5] = state[5].wrapping_add(v[5]);
    state[6] = state[6].wrapping_add(v[6]);
    state[7] = state[7].wrapping_add(v[7]);
}

/// Compresses one 64-byte SHA-256 block into `state` using the portable software implementation.
///
/// # Arguments
///
/// - `&mut [u32; 8]` - Running hash state.
/// - `&[u8; 64]` - Input block.
pub(crate) fn sha256_compress_sw(state: &mut [u32; 8], block: &[u8; 64]) {
    let w: [u32; 16] = [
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
    sha256_compress_words_sw(state, w);
}

/// Compresses one 64-byte SHA-256 block into `state` using hardware or software according to `use_hw`.
///
/// # Arguments
///
/// - `&mut [u32; 8]` - Running hash state.
/// - `&[u8; 64]` - Input block.
/// - `bool` - Whether ARMv8 hardware SHA-256 instructions are available.
#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
#[inline(always)]
pub(crate) fn sha256_compress_dispatch(state: &mut [u32; 8], block: &[u8; 64], use_hw: bool) {
    if use_hw {
        unsafe { sha256_compress_aarch64(state, block) };
    } else {
        sha256_compress_sw(state, block);
    }
}

/// Compresses one 64-byte SHA-256 block into `state`, dispatching to hardware crypto when available.
///
/// # Arguments
///
/// - `&mut [u32; 8]` - Running hash state.
/// - `&[u8; 64]` - Input block.
#[inline]
pub(crate) fn sha256_compress(state: &mut [u32; 8], block: &[u8; 64]) {
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    {
        sha256_compress_dispatch(state, block, has_aarch64_sha2());
    }
    #[cfg(not(all(target_arch = "aarch64", target_endian = "little")))]
    {
        sha256_compress_sw(state, block);
    }
}

/// Computes the RFC 4231 HMAC-SHA256 tag using hardware or software according to `use_hw`.
///
/// # Arguments
///
/// - `&[u8]` - Secret key bytes.
/// - `&[u8]` - Input message bytes.
/// - `bool` - Whether ARMv8 hardware SHA-256 instructions are available.
///
/// # Returns
///
/// - `[u8; 32]` - 256-bit HMAC-SHA256 tag.
#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
#[inline(always)]
pub(crate) fn hmac_sha256_dispatch(key: &[u8], data: &[u8], use_hw: bool) -> [u8; 32] {
    if use_hw {
        unsafe { hmac_sha256_oneshot_aarch64(key, data) }
    } else {
        HmacSha256Key::new(key).mac_sw(data)
    }
}

/// Constant-time equality comparison specialized for 32-byte MAC digests using 64-bit words.
///
/// # Arguments
///
/// - `&[u8; 32]` - First 32-byte digest.
/// - `&[u8; 32]` - Second 32-byte digest.
///
/// # Returns
///
/// - `bool` - `true` when all 32 bytes are identical.
#[inline(always)]
pub(crate) fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let d0: u64 = u64::from_ne_bytes([a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7]])
        ^ u64::from_ne_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
    let d1: u64 = u64::from_ne_bytes([a[8], a[9], a[10], a[11], a[12], a[13], a[14], a[15]])
        ^ u64::from_ne_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]);
    let d2: u64 = u64::from_ne_bytes([a[16], a[17], a[18], a[19], a[20], a[21], a[22], a[23]])
        ^ u64::from_ne_bytes([b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23]]);
    let d3: u64 = u64::from_ne_bytes([a[24], a[25], a[26], a[27], a[28], a[29], a[30], a[31]])
        ^ u64::from_ne_bytes([b[24], b[25], b[26], b[27], b[28], b[29], b[30], b[31]]);
    ((d0 | d1) | (d2 | d3)) == 0
}

/// Decodes 16 ASCII base64/base64url bytes into 12 raw bytes at `dst` using ARM64 NEON `vqtbl4q_u8`.
///
/// # Arguments
///
/// - `*const u8` - Source pointer with at least 16 readable ASCII bytes.
/// - `*mut u8` - Destination pointer with capacity for at least 12 bytes.
/// - `uint8x16x4_t` - 64-byte primary NEON lookup table (`val | 0x80` for valid entries).
/// - `uint8x16_t` - 16-byte upper NEON lookup table (`val | 0x80` for valid entries).
/// - `u8` - Primary ASCII table base offset (`0x2D` for base64url, `0x2B` for standard base64).
/// - `uint8x16_t` - Compaction shuffle indices.
///
/// # Returns
///
/// - `bool` - `true` when all 16 input bytes were valid and 12 bytes were written.
#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) unsafe fn decode_base64_16_neon(
    src: *const u8,
    dst: *mut u8,
    lo64: uint8x16x4_t,
    hi16: uint8x16_t,
    base_off: u8,
    compact_idx: uint8x16_t,
) -> bool {
    unsafe {
        let v: uint8x16_t = vld1q_u8(src);
        let lo_part: uint8x16_t = vqtbl4q_u8(lo64, vsubq_u8(v, vdupq_n_u8(base_off)));
        let hi_part: uint8x16_t = vqtbl1q_u8(hi16, vsubq_u8(v, vdupq_n_u8(base_off + 64)));
        let mapped: uint8x16_t = vorrq_u8(lo_part, hi_part);
        if vminvq_u8(mapped) < 0x80 {
            return false;
        }
        let w: uint32x4_t = vreinterpretq_u32_u8(vandq_u8(mapped, vdupq_n_u8(0x3F)));
        let ab: uint32x4_t = vorrq_u32(
            vshlq_n_u32::<2>(vandq_u32(w, vdupq_n_u32(0x0000_003F))),
            vshrq_n_u32::<12>(vandq_u32(w, vdupq_n_u32(0x0000_3000))),
        );
        let bc: uint32x4_t = vorrq_u32(
            vshlq_n_u32::<4>(vandq_u32(w, vdupq_n_u32(0x0000_0F00))),
            vshrq_n_u32::<10>(vandq_u32(w, vdupq_n_u32(0x003C_0000))),
        );
        let cd: uint32x4_t = vorrq_u32(
            vshlq_n_u32::<6>(vandq_u32(w, vdupq_n_u32(0x0003_0000))),
            vshrq_n_u32::<8>(vandq_u32(w, vdupq_n_u32(0x3F00_0000))),
        );
        let packed: uint8x16_t = vreinterpretq_u8_u32(vorrq_u32(vorrq_u32(ab, bc), cd));
        let out_vec: uint8x16_t = vqtbl1q_u8(packed, compact_idx);
        vst1_u8(dst, vget_low_u8(out_vec));
        let tail4: u32 = vgetq_lane_u32::<2>(vreinterpretq_u32_u8(out_vec));
        dst.add(8).cast::<u32>().write_unaligned(tail4);
        true
    }
}

/// Appends unpadded RFC 4648 base64url bytes of `input` directly into `out`.
///
/// # Arguments
///
/// - `&[u8]` - Raw bytes to encode.
/// - `&mut Vec<u8>` - Destination ASCII byte buffer.
#[inline]
pub(crate) fn base64url_encode_into(input: &[u8], out: &mut Vec<u8>) {
    let encoded_len: usize = (input.len() * 4).div_ceil(3);
    let start: usize = out.len();
    out.reserve(encoded_len);
    // SAFETY: We reserved `encoded_len` spare bytes and initialize every byte in `0..encoded_len`.
    unsafe {
        let dst_base: *mut u8 = out.as_mut_ptr().add(start);
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        let (in_pos, mut out_pos): (usize, usize) = {
            let mut ip: usize = 0;
            let mut op: usize = 0;
            let in_len: usize = input.len();
            if in_len >= 16 {
                let src_base: *const u8 = input.as_ptr();
                let alpha_ptr: *const u8 = BASE64URL_ALPHABET.as_ptr();
                let alpha64: uint8x16x4_t = uint8x16x4_t(
                    vld1q_u8(alpha_ptr),
                    vld1q_u8(alpha_ptr.add(16)),
                    vld1q_u8(alpha_ptr.add(32)),
                    vld1q_u8(alpha_ptr.add(48)),
                );
                let shuf: uint8x16_t = vld1q_u8(B64_ENC_SHUFFLE.as_ptr());
                let v_m1: uint32x4_t = vdupq_n_u32(0x0000_3F00);
                let v_m2: uint32x4_t = vdupq_n_u32(0x003F_0000);
                let v_m3: uint32x4_t = vdupq_n_u32(0x3F00_0000);
                while ip + 16 <= in_len {
                    let raw: uint8x16_t = vld1q_u8(src_base.add(ip));
                    let t: uint32x4_t = vreinterpretq_u32_u8(vqtbl1q_u8(raw, shuf));
                    let i0: uint32x4_t = vshrq_n_u32::<18>(t);
                    let i1: uint32x4_t = vandq_u32(vshrq_n_u32::<4>(t), v_m1);
                    let i2: uint32x4_t = vandq_u32(vshlq_n_u32::<10>(t), v_m2);
                    let i3: uint32x4_t = vandq_u32(vshlq_n_u32::<24>(t), v_m3);
                    let idx6: uint8x16_t =
                        vreinterpretq_u8_u32(vorrq_u32(vorrq_u32(i0, i1), vorrq_u32(i2, i3)));
                    let ascii: uint8x16_t = vqtbl4q_u8(alpha64, idx6);
                    vst1q_u8(dst_base.add(op), ascii);
                    ip += 12;
                    op += 16;
                }
            }
            (ip, op)
        };
        #[cfg(not(all(target_arch = "aarch64", target_endian = "little")))]
        let (in_pos, mut out_pos): (usize, usize) = (0, 0);
        let (triples, rem): (&[[u8; 3]], &[u8]) = input[in_pos..].as_chunks::<3>();
        for chunk in triples {
            let triple: u32 =
                ((chunk[0] as u32) << 16) | ((chunk[1] as u32) << 8) | (chunk[2] as u32);
            dst_base
                .add(out_pos)
                .write(BASE64URL_ALPHABET[((triple >> 18) & 0x3F) as usize]);
            dst_base
                .add(out_pos + 1)
                .write(BASE64URL_ALPHABET[((triple >> 12) & 0x3F) as usize]);
            dst_base
                .add(out_pos + 2)
                .write(BASE64URL_ALPHABET[((triple >> 6) & 0x3F) as usize]);
            dst_base
                .add(out_pos + 3)
                .write(BASE64URL_ALPHABET[(triple & 0x3F) as usize]);
            out_pos += 4;
        }
        if rem.len() == 1 {
            let val: u32 = (rem[0] as u32) << 16;
            dst_base
                .add(out_pos)
                .write(BASE64URL_ALPHABET[((val >> 18) & 0x3F) as usize]);
            dst_base
                .add(out_pos + 1)
                .write(BASE64URL_ALPHABET[((val >> 12) & 0x3F) as usize]);
        } else if rem.len() == 2 {
            let val: u32 = ((rem[0] as u32) << 16) | ((rem[1] as u32) << 8);
            dst_base
                .add(out_pos)
                .write(BASE64URL_ALPHABET[((val >> 18) & 0x3F) as usize]);
            dst_base
                .add(out_pos + 1)
                .write(BASE64URL_ALPHABET[((val >> 12) & 0x3F) as usize]);
            dst_base
                .add(out_pos + 2)
                .write(BASE64URL_ALPHABET[((val >> 6) & 0x3F) as usize]);
        }
        out.set_len(start + encoded_len);
    }
}

/// Decodes base64 or base64url bytes into an uninitialized slice using NEON SIMD and a 256-byte LUT fallback.
///
/// # Arguments
///
/// - `&[u8]` - Trimmed input ASCII bytes without trailing `=`.
/// - `&[u8; 256]` - Lookup table mapping ASCII bytes to 6-bit values or [`B64_INVALID`].
/// - `&mut [MaybeUninit<u8>]` - Destination uninitialized slice with capacity at least `(bytes.len() * 3) / 4`.
///
/// # Returns
///
/// - `Option<usize>` - Number of initialized bytes written, or `None` when input is malformed.
#[inline]
pub(crate) fn decode_base64_into_uninit(
    bytes: &[u8],
    table: &[u8; 256],
    out: &mut [MaybeUninit<u8>],
) -> Option<usize> {
    if bytes.len() % 4 == 1 {
        return None;
    }
    let decoded_len: usize = (bytes.len() * 3) / 4;
    if out.len() < decoded_len {
        return None;
    }
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    let (in_pos, out_pos): (usize, usize) = if bytes.len() >= 16 {
        let mut ip: usize = 0;
        let mut op: usize = 0;
        let is_url: bool = table.as_ptr() == BASE64URL_DECODE_TABLE.as_ptr();
        let (lo_arr, hi_arr, base_off): (&[u8; 64], &[u8; 16], u8) = if is_url {
            (&B64URL_NEON_LO64, &B64URL_NEON_HI16, 0x2D)
        } else {
            (&B64STD_NEON_LO64, &B64STD_NEON_HI16, 0x2B)
        };
        unsafe {
            let lp: *const u8 = lo_arr.as_ptr();
            let lo64: uint8x16x4_t = uint8x16x4_t(
                vld1q_u8(lp),
                vld1q_u8(lp.add(16)),
                vld1q_u8(lp.add(32)),
                vld1q_u8(lp.add(48)),
            );
            let hi16: uint8x16_t = vld1q_u8(hi_arr.as_ptr());
            let compact: uint8x16_t = vld1q_u8(B64_DEC_COMPACT.as_ptr());
            let src_ptr: *const u8 = bytes.as_ptr();
            let dst_ptr: *mut u8 = out.as_mut_ptr().cast::<u8>();
            while ip + 16 <= bytes.len() {
                if !decode_base64_16_neon(
                    src_ptr.add(ip),
                    dst_ptr.add(op),
                    lo64,
                    hi16,
                    base_off,
                    compact,
                ) {
                    return None;
                }
                ip += 16;
                op += 12;
            }
        }
        (ip, op)
    } else {
        (0, 0)
    };
    #[cfg(not(all(target_arch = "aarch64", target_endian = "little")))]
    let (in_pos, out_pos): (usize, usize) = (0, 0);
    let (quads, rem): (&[[u8; 4]], &[u8]) = bytes[in_pos..].as_chunks::<4>();
    let quad_bytes: usize = quads.len() * 3;
    let mut invalid: u8 = 0;
    let (dst_triples, _): (&mut [[MaybeUninit<u8>; 3]], &mut [MaybeUninit<u8>]) =
        out[out_pos..out_pos + quad_bytes].as_chunks_mut::<3>();
    for (chunk, dst) in quads.iter().zip(dst_triples.iter_mut()) {
        let a: u8 = table[chunk[0] as usize];
        let b: u8 = table[chunk[1] as usize];
        let c: u8 = table[chunk[2] as usize];
        let d: u8 = table[chunk[3] as usize];
        invalid |= (a | b) | (c | d);
        let quad: u32 = ((a as u32) << 18) | ((b as u32) << 12) | ((c as u32) << 6) | (d as u32);
        dst[0].write(((quad >> 16) & 0xFF) as u8);
        dst[1].write(((quad >> 8) & 0xFF) as u8);
        dst[2].write((quad & 0xFF) as u8);
    }
    if (invalid & 0x80) != 0 {
        return None;
    }
    let mut pos: usize = out_pos + quad_bytes;
    if rem.len() == 2 {
        let a: u8 = table[rem[0] as usize];
        let b: u8 = table[rem[1] as usize];
        if ((a | b) & 0x80) != 0 {
            return None;
        }
        let val: u32 = ((a as u32) << 18) | ((b as u32) << 12);
        out[pos].write(((val >> 16) & 0xFF) as u8);
        pos += 1;
    } else if rem.len() == 3 {
        let a: u8 = table[rem[0] as usize];
        let b: u8 = table[rem[1] as usize];
        let c: u8 = table[rem[2] as usize];
        let ab: u8 = a | b;
        if ((ab | c) & 0x80) != 0 {
            return None;
        }
        let val: u32 = ((a as u32) << 18) | ((b as u32) << 12) | ((c as u32) << 6);
        out[pos].write(((val >> 16) & 0xFF) as u8);
        out[pos + 1].write(((val >> 8) & 0xFF) as u8);
        pos += 2;
    }
    Some(pos)
}

/// Decodes base64 or base64url bytes into a caller-supplied slice using a 256-byte lookup table.
///
/// # Arguments
///
/// - `&[u8]` - Trimmed input ASCII bytes without trailing `=`.
/// - `&[u8; 256]` - Lookup table mapping ASCII bytes to 6-bit values or [`B64_INVALID`].
/// - `&mut [u8]` - Destination slice with capacity at least `(bytes.len() * 3) / 4`.
///
/// # Returns
///
/// - `Option<usize>` - Number of bytes written, or `None` when input is malformed.
#[inline]
pub(crate) fn decode_base64_into(bytes: &[u8], table: &[u8; 256], out: &mut [u8]) -> Option<usize> {
    // SAFETY: `decode_base64_into_uninit` only writes initialized `u8` values into `uninit_out`.
    let uninit_out: &mut [MaybeUninit<u8>] = unsafe { RawCast::slice_as_uninit_mut(out) };
    decode_base64_into_uninit(bytes, table, uninit_out)
}

/// Decodes a 32-byte HS256 base64url signature directly onto the stack with zero heap allocations.
///
/// # Arguments
///
/// - `&str` - Base64url signature segment.
///
/// # Returns
///
/// - `Option<[u8; 32]>` - Decoded 32-byte MAC, or `None` when length or encoding is invalid.
#[inline]
pub(crate) fn decode_base64url_32(input: &str) -> Option<[u8; 32]> {
    let trimmed: &[u8] = input.trim_end_matches('=').as_bytes();
    if trimmed.len() != HMAC_SIG_B64_LEN {
        return None;
    }
    let mut out: [MaybeUninit<u8>; 32] = [MaybeUninit::uninit(); 32];
    let _: usize = decode_base64_into_uninit(trimmed, &BASE64URL_DECODE_TABLE, &mut out)?;
    // SAFETY: `decode_base64_into_uninit` decoded all 43 base64url bytes into exactly 32 initialized bytes.
    Some(unsafe { out.map(|b: MaybeUninit<u8>| b.assume_init()) })
}

/// Decodes unpadded (or padded) base64 / base64url text into raw bytes.
///
/// # Arguments
///
/// - `&str` - Encoded string.
/// - `bool` - `true` for base64url, `false` for standard base64.
///
/// # Returns
///
/// - `Option<Vec<u8>>` - Decoded bytes, or `None` on malformed input.
#[inline]
pub(crate) fn decode_base64_inner(input: &str, url_safe: bool) -> Option<Vec<u8>> {
    let bytes: &[u8] = input.trim_end_matches('=').as_bytes();
    if bytes.len() % 4 == 1 {
        return None;
    }
    let table: &[u8; 256] = if url_safe {
        &BASE64URL_DECODE_TABLE
    } else {
        &BASE64_STD_DECODE_TABLE
    };
    let decoded_len: usize = (bytes.len() * 3) / 4;
    let mut out: Vec<u8> = vec![0u8; decoded_len];
    let written: usize = decode_base64_into(bytes, table, &mut out)?;
    out.truncate(written);
    Some(out)
}

/// Returns a cloned preallocated rejection marker token for `kind` without heap allocation.
///
/// # Arguments
///
/// - `AuthRejectKind` - Rejection HTTP category (`401` or `403`).
///
/// # Returns
///
/// - `ArcAnySendSync` - Shared static marker token.
#[cfg(test)]
#[inline(always)]
pub(crate) fn auth_reject_token(kind: AuthRejectKind) -> ArcAnySendSync {
    match kind {
        AuthRejectKind::Unauthorized => Arc::clone(
            AUTH_REJECT_401_TOKEN
                .get_or_init(|| Arc::new(AuthRejectKind::Unauthorized) as ArcAnySendSync),
        ),
        AuthRejectKind::Forbidden => Arc::clone(
            AUTH_REJECT_403_TOKEN
                .get_or_init(|| Arc::new(AuthRejectKind::Forbidden) as ArcAnySendSync),
        ),
    }
}

/// Advances `pos` past any RFC 8259 JSON ASCII whitespace bytes.
///
/// # Arguments
///
/// - `&[u8]` - JSON input slice.
/// - `usize` - Starting byte offset.
///
/// # Returns
///
/// - `usize` - First non-whitespace offset (or `bytes.len()`).
#[inline(always)]
pub(crate) fn skip_json_ws(bytes: &[u8], mut pos: usize) -> usize {
    let len: usize = bytes.len();
    if pos < len && bytes[pos] > ASCII_SPACE {
        return pos;
    }
    while pos < len {
        let b: u8 = bytes[pos];
        if b == ASCII_SPACE || b == ASCII_TAB || b == ASCII_LF || b == ASCII_CR {
            pos += 1;
        } else {
            break;
        }
    }
    pos
}

/// Parses an unescaped printable-ASCII JSON string literal starting at `pos`.
///
/// Returns `None` if an escape sequence, non-ASCII byte, or invalid syntax is encountered so the
/// caller falls back to full `serde_json` parsing.
///
/// # Arguments
///
/// - `&[u8]` - JSON input slice.
/// - `usize` - Starting byte offset expected to point at `"`.
///
/// # Returns
///
/// - `Option<(&[u8], usize)>` - Borrowed raw ASCII slice and next offset past closing `"`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn parse_json_plain_ascii(bytes: &[u8], pos: usize) -> Option<(&[u8], usize)> {
    if *bytes.get(pos)? != ASCII_QUOTE {
        return None;
    }
    let start: usize = pos + 1;
    let mut cur: usize = start;
    let len: usize = bytes.len();
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    unsafe {
        let ptr: *const u8 = bytes.as_ptr();
        let vquote: uint8x16_t = vdupq_n_u8(ASCII_QUOTE);
        let vbs: uint8x16_t = vdupq_n_u8(ASCII_BACKSLASH);
        let vspace: uint8x16_t = vdupq_n_u8(ASCII_SPACE);
        let vdel: uint8x16_t = vdupq_n_u8(ASCII_DEL);
        while cur + 16 <= len {
            let chunk: uint8x16_t = vld1q_u8(ptr.add(cur));
            let stop_qb: uint8x16_t = vorrq_u8(vceqq_u8(chunk, vquote), vceqq_u8(chunk, vbs));
            let stop_ctl: uint8x16_t = vorrq_u8(vcltq_u8(chunk, vspace), vcgeq_u8(chunk, vdel));
            let stop: uint8x16_t = vorrq_u8(stop_qb, stop_ctl);
            if vmaxvq_u8(stop) == 0 {
                cur += 16;
                continue;
            }
            let nibbles: u64 = vget_lane_u64(
                vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(stop), 4)),
                0,
            );
            let hit: usize = cur + ((nibbles.trailing_zeros() as usize) >> 2);
            if *ptr.add(hit) == ASCII_QUOTE {
                return Some((&bytes[start..hit], hit + 1));
            }
            return None;
        }
    }
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let ptr: *const u8 = bytes.as_ptr();
        let vquote: __m128i = _mm_set1_epi8(ASCII_QUOTE as i8);
        let vbs: __m128i = _mm_set1_epi8(ASCII_BACKSLASH as i8);
        let vspace: __m128i = _mm_set1_epi8(ASCII_SPACE as i8);
        let vdel: __m128i = _mm_set1_epi8(ASCII_DEL as i8);
        while cur + 16 <= len {
            let chunk: __m128i = _mm_loadu_si128(ptr.add(cur).cast::<__m128i>());
            let stop_qb: __m128i =
                _mm_or_si128(_mm_cmpeq_epi8(chunk, vquote), _mm_cmpeq_epi8(chunk, vbs));
            let stop_ctl: __m128i =
                _mm_or_si128(_mm_cmplt_epi8(chunk, vspace), _mm_cmpeq_epi8(chunk, vdel));
            let mask: i32 = _mm_movemask_epi8(_mm_or_si128(stop_qb, stop_ctl));
            if mask == 0 {
                cur += 16;
                continue;
            }
            let hit: usize = cur + (mask.trailing_zeros() as usize);
            if *ptr.add(hit) == ASCII_QUOTE {
                return Some((&bytes[start..hit], hit + 1));
            }
            return None;
        }
    }
    while cur < len {
        let b: u8 = bytes[cur];
        if b == ASCII_QUOTE {
            return Some((&bytes[start..cur], cur + 1));
        }
        if !(ASCII_SPACE..ASCII_DEL).contains(&b) || b == ASCII_BACKSLASH {
            return None;
        }
        cur += 1;
    }
    None
}

/// Parses an unsigned RFC 8259 JSON integer (`0` or `[1-9][0-9]*`) into `u64`.
///
/// # Arguments
///
/// - `&[u8]` - JSON input slice.
/// - `usize` - Starting byte offset.
///
/// # Returns
///
/// - `Option<(u64, usize)>` - Parsed integer value and next byte offset, or `None` to fall back.
#[inline(always)]
pub(crate) fn parse_json_u64(bytes: &[u8], pos: usize) -> Option<(u64, usize)> {
    let first: u8 = *bytes.get(pos)?;
    if !(ASCII_ZERO..=ASCII_NINE).contains(&first) {
        return None;
    }
    let mut cur: usize = pos + 1;
    if first == ASCII_ZERO {
        if let Some(&next) = bytes.get(cur)
            && (ASCII_ZERO..=ASCII_NINE).contains(&next)
        {
            return None;
        }
        return Some((0, cur));
    }
    let mut acc: u64 = u64::from(first - ASCII_ZERO);
    let len: usize = bytes.len();
    let fast_end: usize = len.min(pos + 19);
    while cur < fast_end {
        let digit: u8 = bytes[cur].wrapping_sub(ASCII_ZERO);
        if digit > 9 {
            return Some((acc, cur));
        }
        acc = acc * 10 + u64::from(digit);
        cur += 1;
    }
    while cur < len {
        let digit: u8 = bytes[cur].wrapping_sub(ASCII_ZERO);
        if digit > 9 {
            break;
        }
        acc = acc.checked_mul(10)?.checked_add(u64::from(digit))?;
        cur += 1;
    }
    Some((acc, cur))
}

/// Parses a JSON array of unescaped ASCII role strings starting at `[`.
///
/// # Arguments
///
/// - `&[u8]` - JSON input slice.
/// - `usize` - Starting byte offset expected to point at `[`.
///
/// # Returns
///
/// - `Option<(Vec<String>, usize)>` - Parsed role vector and next offset past `]`.
#[inline]
pub(crate) fn parse_json_ascii_roles(bytes: &[u8], pos: usize) -> Option<(Vec<String>, usize)> {
    if *bytes.get(pos)? != ASCII_LBRACKET {
        return None;
    }
    let mut cur: usize = skip_json_ws(bytes, pos + 1);
    if *bytes.get(cur)? == ASCII_RBRACKET {
        return Some((Vec::new(), cur + 1));
    }
    let mut roles: Vec<String> = Vec::with_capacity(2);
    loop {
        let (role_bytes, next): (&[u8], usize) = parse_json_plain_ascii(bytes, cur)?;
        roles.push(unsafe { String::from_utf8_unchecked(role_bytes.to_vec()) });
        cur = skip_json_ws(bytes, next);
        let delim: u8 = *bytes.get(cur)?;
        if delim == ASCII_COMMA {
            cur = skip_json_ws(bytes, cur + 1);
        } else if delim == ASCII_RBRACKET {
            return Some((roles, cur + 1));
        } else {
            return None;
        }
    }
}

/// Fast single-pass parser for standard unescaped ASCII [`JwtClaims`] JSON payloads.
///
/// Returns `None` on custom `extra` claims, escapes, `null` values, non-ASCII text, or malformed
/// JSON so the caller falls back seamlessly to `serde_json::from_slice`.
///
/// # Arguments
///
/// - `&[u8]` - Decoded JWT payload JSON bytes.
///
/// # Returns
///
/// - `Option<JwtClaims>` - Parsed claims on fast-path hit, or `None` to use `serde_json`.
#[inline]
pub(crate) fn try_parse_jwt_claims_fast(bytes: &[u8]) -> Option<JwtClaims> {
    let mut pos: usize = skip_json_ws(bytes, 0);
    if *bytes.get(pos)? != ASCII_LBRACE {
        return None;
    }
    pos = skip_json_ws(bytes, pos + 1);
    if *bytes.get(pos)? == ASCII_RBRACE {
        return None;
    }
    let mut seen: u8 = 0;
    let mut sub: Option<String> = None;
    let mut iss: Option<String> = None;
    let mut aud: Option<String> = None;
    let mut exp: Option<u64> = None;
    let mut nbf: Option<u64> = None;
    let mut iat: Option<u64> = None;
    let mut jti: Option<String> = None;
    let mut roles: Vec<String> = Vec::new();
    loop {
        let (key_bytes, after_key): (&[u8], usize) = parse_json_plain_ascii(bytes, pos)?;
        pos = skip_json_ws(bytes, after_key);
        if *bytes.get(pos)? != ASCII_COLON {
            return None;
        }
        pos = skip_json_ws(bytes, pos + 1);
        match key_bytes {
            CLAIM_BYTES_SUB => {
                if (seen & CLAIM_BIT_SUB) != 0 {
                    return None;
                }
                seen |= CLAIM_BIT_SUB;
                let (val_bytes, next): (&[u8], usize) = parse_json_plain_ascii(bytes, pos)?;
                sub = Some(unsafe { String::from_utf8_unchecked(val_bytes.to_vec()) });
                pos = next;
            }
            CLAIM_BYTES_ISS => {
                if (seen & CLAIM_BIT_ISS) != 0 {
                    return None;
                }
                seen |= CLAIM_BIT_ISS;
                let (val_bytes, next): (&[u8], usize) = parse_json_plain_ascii(bytes, pos)?;
                iss = Some(unsafe { String::from_utf8_unchecked(val_bytes.to_vec()) });
                pos = next;
            }
            CLAIM_BYTES_AUD => {
                if (seen & CLAIM_BIT_AUD) != 0 {
                    return None;
                }
                seen |= CLAIM_BIT_AUD;
                let (val_bytes, next): (&[u8], usize) = parse_json_plain_ascii(bytes, pos)?;
                aud = Some(unsafe { String::from_utf8_unchecked(val_bytes.to_vec()) });
                pos = next;
            }
            CLAIM_BYTES_JTI => {
                if (seen & CLAIM_BIT_JTI) != 0 {
                    return None;
                }
                seen |= CLAIM_BIT_JTI;
                let (val_bytes, next): (&[u8], usize) = parse_json_plain_ascii(bytes, pos)?;
                jti = Some(unsafe { String::from_utf8_unchecked(val_bytes.to_vec()) });
                pos = next;
            }
            CLAIM_BYTES_EXP => {
                if (seen & CLAIM_BIT_EXP) != 0 {
                    return None;
                }
                seen |= CLAIM_BIT_EXP;
                let (val, next): (u64, usize) = parse_json_u64(bytes, pos)?;
                exp = Some(val);
                pos = next;
            }
            CLAIM_BYTES_NBF => {
                if (seen & CLAIM_BIT_NBF) != 0 {
                    return None;
                }
                seen |= CLAIM_BIT_NBF;
                let (val, next): (u64, usize) = parse_json_u64(bytes, pos)?;
                nbf = Some(val);
                pos = next;
            }
            CLAIM_BYTES_IAT => {
                if (seen & CLAIM_BIT_IAT) != 0 {
                    return None;
                }
                seen |= CLAIM_BIT_IAT;
                let (val, next): (u64, usize) = parse_json_u64(bytes, pos)?;
                iat = Some(val);
                pos = next;
            }
            CLAIM_BYTES_ROLES => {
                if (seen & CLAIM_BIT_ROLES) != 0 {
                    return None;
                }
                seen |= CLAIM_BIT_ROLES;
                let (parsed_roles, next): (Vec<String>, usize) =
                    parse_json_ascii_roles(bytes, pos)?;
                roles = parsed_roles;
                pos = next;
            }
            _ => return None,
        }
        pos = skip_json_ws(bytes, pos);
        let delim: u8 = *bytes.get(pos)?;
        if delim == ASCII_COMMA {
            pos = skip_json_ws(bytes, pos + 1);
        } else if delim == ASCII_RBRACE {
            pos = skip_json_ws(bytes, pos + 1);
            break;
        } else {
            return None;
        }
    }
    if pos != bytes.len() {
        return None;
    }
    let sub_val: String = sub?;
    Some(JwtClaims {
        sub: sub_val,
        iss,
        aud,
        exp,
        nbf,
        iat,
        jti,
        roles,
        extra: HashMap::new(),
    })
}

/// Parses decoded JWT payload JSON using the fast standard-claim parser with `serde_json` fallback.
///
/// # Arguments
///
/// - `&[u8]` - Decoded JWT payload JSON bytes.
///
/// # Returns
///
/// - `Result<JwtClaims, AuthError>` - Parsed claims or [`AuthError::InvalidCredentials`].
#[inline]
pub(crate) fn parse_jwt_claims_slice(bytes: &[u8]) -> Result<JwtClaims, AuthError> {
    if let Some(claims) = try_parse_jwt_claims_fast(bytes) {
        return Ok(claims);
    }
    from_slice(bytes).map_err(|_| AuthError::InvalidCredentials)
}

/// Extracts a case-insensitive prefix-stripped token from an `Authorization` header.
///
/// # Arguments
///
/// - `&'a str` - Raw `Authorization` header value.
/// - `&str` - Expected lowercase scheme prefix ending with space (for example `"bearer "`).
///
/// # Returns
///
/// - `Option<&'a str>` - Trimmed credential payload, or `None` when the scheme does not match.
#[inline(always)]
pub(crate) fn strip_auth_scheme<'a>(header: &'a str, lowercase_prefix: &str) -> Option<&'a str> {
    let trimmed: &'a str = header.trim_ascii();
    if trimmed.len() < lowercase_prefix.len() {
        return None;
    }
    let (head, tail): (&'a str, &'a str) = trimmed.split_at(lowercase_prefix.len());
    if head.eq_ignore_ascii_case(lowercase_prefix) {
        let token: &'a str = tail.trim_ascii();
        if token.is_empty() { None } else { Some(token) }
    } else {
        None
    }
}

/// Pre-encodes a compact base64url HS256 JWT header for an optional `kid`.
///
/// # Arguments
///
/// - `Option<&str>` - Optional default `kid`.
///
/// # Returns
///
/// - `String` - Base64url-encoded JWT header segment.
pub(crate) fn encode_hs256_header_b64(default_kid: Option<&str>) -> String {
    let Some(kid) = default_kid else {
        return DEFAULT_HS256_HEADER_B64.to_owned();
    };
    let header: JwtHeader = JwtHeader {
        alg: JWT_ALG_HS256.to_owned(),
        typ: Some(JWT_TYP_JWT.to_owned()),
        kid: Some(kid.to_owned()),
    };
    let json_bytes: Vec<u8> = to_vec(&header).unwrap_or_default();
    JwtCodec::base64url_encode(&json_bytes)
}

/// Appends a JSON-quoted string to `buf`, avoiding `serde_json` overhead when no escaping is needed.
///
/// # Arguments
///
/// - `&mut StackJsonBuf` - Destination JSON byte buffer.
/// - `&str` - String value to serialize.
///
/// # Returns
///
/// - `Result<(), AuthError>` - `Ok(())` on success or [`AuthError::InvalidCredentials`] on write error.
#[inline]
pub(crate) fn write_json_str_fast(buf: &mut StackJsonBuf, s: &str) -> Result<(), AuthError> {
    let bytes: &[u8] = s.as_bytes();
    let len: usize = bytes.len();
    let mut idx: usize = 0;
    let mut needs_escape: bool = false;
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    unsafe {
        let ptr: *const u8 = bytes.as_ptr();
        let vspace: uint8x16_t = vdupq_n_u8(ASCII_SPACE);
        let vquote: uint8x16_t = vdupq_n_u8(ASCII_QUOTE);
        let vbs: uint8x16_t = vdupq_n_u8(ASCII_BACKSLASH);
        while idx + 16 <= len {
            let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
            let bad: uint8x16_t = vorrq_u8(
                vcltq_u8(chunk, vspace),
                vorrq_u8(vceqq_u8(chunk, vquote), vceqq_u8(chunk, vbs)),
            );
            if vmaxvq_u8(bad) != 0 {
                needs_escape = true;
                break;
            }
            idx += 16;
        }
    }
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let ptr: *const u8 = bytes.as_ptr();
        let vzero: __m128i = _mm_set1_epi8(0);
        let vspace: __m128i = _mm_set1_epi8(ASCII_SPACE as i8);
        let vquote: __m128i = _mm_set1_epi8(ASCII_QUOTE as i8);
        let vbs: __m128i = _mm_set1_epi8(ASCII_BACKSLASH as i8);
        while idx + 16 <= len {
            let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
            let low_ctl: __m128i =
                _mm_andnot_si128(_mm_cmplt_epi8(chunk, vzero), _mm_cmplt_epi8(chunk, vspace));
            let bad: __m128i = _mm_or_si128(
                low_ctl,
                _mm_or_si128(_mm_cmpeq_epi8(chunk, vquote), _mm_cmpeq_epi8(chunk, vbs)),
            );
            if _mm_movemask_epi8(bad) != 0 {
                needs_escape = true;
                break;
            }
            idx += 16;
        }
    }
    while !needs_escape && idx < len {
        let b: u8 = bytes[idx];
        if b < ASCII_SPACE || b == ASCII_QUOTE || b == ASCII_BACKSLASH {
            needs_escape = true;
            break;
        }
        idx += 1;
    }
    if !needs_escape {
        buf.push_byte(ASCII_QUOTE);
        buf.push_slice(bytes);
        buf.push_byte(ASCII_QUOTE);
        return Ok(());
    }
    to_writer(buf, s).map_err(|_| AuthError::InvalidCredentials)
}

/// Appends an unsigned 64-bit decimal integer to `buf` using a 2-digit lookup table.
///
/// # Arguments
///
/// - `&mut StackJsonBuf` - Destination JSON byte buffer.
/// - `u64` - Unsigned integer to format.
#[inline]
pub(crate) fn write_u64_fast(buf: &mut StackJsonBuf, mut val: u64) {
    let mut digits: [u8; 20] = [0u8; 20];
    let mut pos: usize = 20;
    while val >= 100 {
        let pair: usize = ((val % 100) as usize) * 2;
        val /= 100;
        pos -= 2;
        digits[pos] = DEC_DIGITS_LUT[pair];
        digits[pos + 1] = DEC_DIGITS_LUT[pair + 1];
    }
    if val < 10 {
        pos -= 1;
        digits[pos] = ASCII_ZERO + (val as u8);
    } else {
        let pair: usize = (val as usize) * 2;
        pos -= 2;
        digits[pos] = DEC_DIGITS_LUT[pair];
        digits[pos + 1] = DEC_DIGITS_LUT[pair + 1];
    }
    buf.push_slice(&digits[pos..]);
}

/// Serializes [`JwtClaims`] directly into `buf` without `serde` serializer dispatch for standard claims.
///
/// # Arguments
///
/// - `&JwtClaims` - Claims payload to encode.
/// - `&mut StackJsonBuf` - Destination JSON byte buffer.
///
/// # Returns
///
/// - `Result<(), AuthError>` - `Ok(())` on success or [`AuthError::InvalidCredentials`] on failure.
#[inline]
pub(crate) fn write_jwt_claims_json(
    claims: &JwtClaims,
    buf: &mut StackJsonBuf,
) -> Result<(), AuthError> {
    let JwtClaims {
        sub,
        iss,
        aud,
        exp,
        nbf,
        iat,
        jti,
        roles,
        extra,
    } = claims;
    buf.push_slice(JSON_SUB_PREFIX);
    write_json_str_fast(buf, sub)?;
    if let Some(val) = iss {
        buf.push_slice(JSON_ISS_PREFIX);
        write_json_str_fast(buf, val)?;
    }
    if let Some(val) = aud {
        buf.push_slice(JSON_AUD_PREFIX);
        write_json_str_fast(buf, val)?;
    }
    if let Some(val) = *exp {
        buf.push_slice(JSON_EXP_PREFIX);
        write_u64_fast(buf, val);
    }
    if let Some(val) = *nbf {
        buf.push_slice(JSON_NBF_PREFIX);
        write_u64_fast(buf, val);
    }
    if let Some(val) = *iat {
        buf.push_slice(JSON_IAT_PREFIX);
        write_u64_fast(buf, val);
    }
    if let Some(val) = jti {
        buf.push_slice(JSON_JTI_PREFIX);
        write_json_str_fast(buf, val)?;
    }
    if !roles.is_empty() {
        buf.push_slice(JSON_ROLES_PREFIX);
        for (idx, role) in roles.iter().enumerate() {
            if idx > 0 {
                buf.push_byte(ASCII_COMMA);
            }
            write_json_str_fast(buf, role)?;
        }
        buf.push_byte(ASCII_RBRACKET);
    }
    for (k, v) in extra {
        buf.push_byte(ASCII_COMMA);
        write_json_str_fast(buf, k)?;
        buf.push_byte(ASCII_COLON);
        to_writer(&mut *buf, v).map_err(|_| AuthError::InvalidCredentials)?;
    }
    buf.push_byte(ASCII_RBRACE);
    Ok(())
}
