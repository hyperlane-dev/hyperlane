/// Context attribute key storing the per-request [`crate::SessionHandle`].
pub const ATTR_SESSION_HANDLE: &str = "hyperlane_plugin_session_handle";

/// Default HTTP session cookie name.
pub const DEFAULT_SESSION_COOKIE_NAME: &str = "hyperlane_sid";

/// Default cookie `Path` attribute.
pub const DEFAULT_SESSION_COOKIE_PATH: &str = "/";

/// Default cookie `SameSite` policy.
pub const DEFAULT_SESSION_SAME_SITE: &str = "Lax";

/// Default session idle TTL in seconds (1 hour).
pub const DEFAULT_SESSION_TTL_SECS: u64 = 3_600;

/// Default maximum active sessions stored in memory.
pub const DEFAULT_MAX_SESSIONS: usize = 65_536;

/// Preformatted internal map key for zero-allocation borrowed lookup of [`crate::SessionHandle`].
pub(crate) const ATTR_SESSION_HANDLE_MAP_KEY: &str =
    "External(\"hyperlane_plugin_session_handle\")";

/// Preformatted internal map key storing a verified session ID staged for custom async store loading.
pub(crate) const ATTR_SESSION_PENDING_SID_MAP_KEY: &str =
    "External(\"hyperlane_plugin_session_pending_sid\")";

/// ASCII semicolon byte separating cookie pairs in a `Cookie` header.
pub(crate) const BYTE_SEMICOLON: u8 = b';';

/// ASCII equals byte separating cookie name and value.
pub(crate) const BYTE_EQUALS: u8 = b'=';

/// Number of independent session shards (`64`, power of two).
pub(crate) const SESSION_SHARD_COUNT: usize = 64;

/// FxHash 64-bit mixing constant for zero-allocation shard and map hashing.
pub(crate) const FX_HASH_K: u64 = 0x517c_c1b7_2722_0a95;

/// Stack buffer capacity in bytes for temporarily copying a verified session ID across borrows.
pub(crate) const SID_STACK_CAP: usize = 128;

/// ASCII dot byte separating session ID from HMAC signature.
pub(crate) const BYTE_DOT: u8 = b'.';

/// Semicolon delimiter separating cookie pairs in a `Cookie` header.
pub(crate) const COOKIE_PAIR_DELIMITER: char = ';';

/// Equals delimiter separating cookie name and value.
pub(crate) const COOKIE_KV_DELIMITER: char = '=';

/// Dot delimiter separating signed cookie payload and signature.
pub(crate) const COOKIE_SIG_DELIMITER: char = '.';

/// Placeholder value used once during initialization to extract the validated `Set-Cookie` suffix.
pub(crate) const COOKIE_TEMPLATE_VALUE: &str = "x";

/// Stack buffer capacity in bytes for formatting outgoing `Set-Cookie` headers without heap allocation.
pub(crate) const SET_COOKIE_STACK_CAP: usize = 512;

/// Maximum map capacity eligible for zero-hash linear scan fast paths.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// 16-byte lowercase ASCII hex alphabet loaded directly into NEON table registers.
#[cfg(target_arch = "aarch64")]
pub(crate) const HEX_LOWER_ALPHABET: [u8; 16] = *b"0123456789abcdef";

/// 128-bit ASCII bitset (16 bytes) marking forbidden RFC 6265 `Set-Cookie` value bytes for 6-instruction NEON `vqtbl1q_u8`.
#[cfg(target_arch = "aarch64")]
pub(crate) const SET_COOKIE_BAD_BITSET_128: [u8; 16] = {
    let mut table: [u8; 16] = [0u8; 16];
    let mut b: usize = 0;
    while b < 128 {
        if SET_COOKIE_VALUE_BAD_LUT[b] {
            table[b >> 3] |= 1u8 << (b & 7);
        }
        b += 1;
    }
    table
};

/// 8-bit single-bit selection table `[1, 2, 4, 8, 16, 32, 64, 128, ...]` for NEON `vqtbl1q_u8` bitset lookup.
#[cfg(target_arch = "aarch64")]
pub(crate) const NEON_BIT_MASK_LUT: [u8; 16] = [
    0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0, 0, 0, 0, 0, 0, 0, 0,
];

/// 256-entry 2-byte lowercase hexadecimal lookup table for branchless hex encoding.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const HEX_ENCODE_PAIRS: [[u8; 2]; 256] = {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut table: [[u8; 2]; 256] = [[0u8; 2]; 256];
    let mut i: usize = 0;
    while i < 256 {
        table[i] = [DIGITS[i >> 4], DIGITS[i & 0x0F]];
        i += 1;
    }
    table
};

/// 256-entry lookup table marking valid RFC 6265 / RFC 2616 cookie token bytes.
pub(crate) const COOKIE_TOKEN_LUT: [bool; 256] = {
    let mut table: [bool; 256] = [false; 256];
    let mut b: usize = 0;
    while b < 256 {
        let byte: u8 = b as u8;
        table[b] = byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'|'
                    | b'~'
            );
        b += 1;
    }
    table
};

/// 256-entry lookup table marking bytes forbidden inside an RFC 6265 `Set-Cookie` value.
pub(crate) const SET_COOKIE_VALUE_BAD_LUT: [bool; 256] = {
    let mut table: [bool; 256] = [false; 256];
    let mut b: usize = 0;
    while b < 256 {
        let byte: u8 = b as u8;
        table[b] = byte <= 0x1F
            || byte == 0x7F
            || byte == b'"'
            || byte == b','
            || byte == b';'
            || byte == b'\\';
        b += 1;
    }
    table
};

/// SplitMix64 Weyl increment constant.
pub(crate) const SPLITMIX_GAMMA: u64 = 0x9E37_79B9_7F4A_7C15;

/// SplitMix64 first avalanche multiplier.
pub(crate) const SPLITMIX_MUL1: u64 = 0xBF58_476D_1CE4_E5B9;

/// SplitMix64 second avalanche multiplier.
pub(crate) const SPLITMIX_MUL2: u64 = 0x94D0_49BB_1331_11EB;

/// SHA-256 initial hash values `H0..H7` per FIPS 180-4.
pub(crate) const SHA256_INIT: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

/// SHA-256 round constants `K[0..64]` per FIPS 180-4.
pub(crate) const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];
