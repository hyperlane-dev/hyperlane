/// Context attribute key where [`crate::AuthHook`] stores the authenticated [`crate::AuthPrincipal`].
pub const ATTR_AUTH_PRINCIPAL: &str = "hyperlane_plugin_auth_principal";

/// Default `WWW-Authenticate` challenge header emitted on `401 Unauthorized`.
pub const DEFAULT_WWW_AUTHENTICATE: &str = "Bearer realm=\"hyperlane\"";

/// Default JWT clock-skew leeway in seconds.
pub const DEFAULT_JWT_LEEWAY_SECS: u64 = 60;

/// Supported JWT algorithm identifier (`HMAC-SHA256`).
pub const JWT_ALG_HS256: &str = "HS256";

/// Standard JWT `typ` header value.
pub const JWT_TYP_JWT: &str = "JWT";

/// Prefix for HTTP `Authorization: Bearer <token>` headers.
pub(crate) const PREFIX_BEARER: &str = "bearer ";

/// Preformatted internal map key for zero-allocation storage of [`crate::AuthPrincipal`].
pub(crate) const ATTR_AUTH_PRINCIPAL_MAP_KEY: &str =
    "External(\"hyperlane_plugin_auth_principal\")";

/// Private context map key stashing a synchronous auth rejection across `try_handle_sync -> handle`.
pub(crate) const ATTR_AUTH_REJECT_MAP_KEY: &str = "__hyperlane_plugin_auth_reject";

/// ASCII opening brace byte (`{`).
pub(crate) const ASCII_LBRACE: u8 = b'{';

/// ASCII opening bracket byte (`[`).
pub(crate) const ASCII_LBRACKET: u8 = b'[';

/// ASCII space byte (`0x20`).
pub(crate) const ASCII_SPACE: u8 = b' ';

/// ASCII horizontal tab byte (`\t`).
pub(crate) const ASCII_TAB: u8 = b'\t';

/// ASCII line feed byte (`\n`).
pub(crate) const ASCII_LF: u8 = b'\n';

/// ASCII carriage return byte (`\r`).
pub(crate) const ASCII_CR: u8 = b'\r';

/// ASCII digit nine byte (`9`).
pub(crate) const ASCII_NINE: u8 = b'9';

/// ASCII DEL control byte (`0x7F`).
pub(crate) const ASCII_DEL: u8 = 0x7F;

/// Prefix for HTTP `Authorization: Basic <base64>` headers.
pub(crate) const PREFIX_BASIC: &str = "basic ";

/// Pre-encoded base64url representation of `{"alg":"HS256","typ":"JWT"}`.
pub(crate) const DEFAULT_HS256_HEADER_B64: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9";

/// Stack decode buffer capacity for JWT headers.
pub(crate) const JWT_STACK_HEADER_CAP: usize = 256;

/// Fast-path stack decode buffer capacity for typical compact JWT payloads.
pub(crate) const JWT_STACK_FAST_PAYLOAD_CAP: usize = 256;

/// Stack decode/serialize buffer capacity for larger JWT payloads.
pub(crate) const JWT_STACK_PAYLOAD_CAP: usize = 1024;

/// Stack serialization buffer capacity for outgoing JWT claims JSON.
pub(crate) const JWT_STACK_ENCODE_CAP: usize = 384;

/// JSON field name for JWT subject claim (`sub`).
pub(crate) const CLAIM_SUB: &str = "sub";

/// JSON field name for JWT issuer claim (`iss`).
pub(crate) const CLAIM_ISS: &str = "iss";

/// JSON field name for JWT audience claim (`aud`).
pub(crate) const CLAIM_AUD: &str = "aud";

/// JSON field name for JWT expiration claim (`exp`).
pub(crate) const CLAIM_EXP: &str = "exp";

/// JSON field name for JWT not-before claim (`nbf`).
pub(crate) const CLAIM_NBF: &str = "nbf";

/// JSON field name for JWT issued-at claim (`iat`).
pub(crate) const CLAIM_IAT: &str = "iat";

/// JSON field name for JWT identifier claim (`jti`).
pub(crate) const CLAIM_JTI: &str = "jti";

/// JSON field name for JWT RBAC roles claim (`roles`).
pub(crate) const CLAIM_ROLES: &str = "roles";

/// Byte slice for JWT `sub` claim key.
pub(crate) const CLAIM_BYTES_SUB: &[u8] = b"sub";

/// Byte slice for JWT `iss` claim key.
pub(crate) const CLAIM_BYTES_ISS: &[u8] = b"iss";

/// Byte slice for JWT `aud` claim key.
pub(crate) const CLAIM_BYTES_AUD: &[u8] = b"aud";

/// Byte slice for JWT `jti` claim key.
pub(crate) const CLAIM_BYTES_JTI: &[u8] = b"jti";

/// Byte slice for JWT `exp` claim key.
pub(crate) const CLAIM_BYTES_EXP: &[u8] = b"exp";

/// Byte slice for JWT `nbf` claim key.
pub(crate) const CLAIM_BYTES_NBF: &[u8] = b"nbf";

/// Byte slice for JWT `iat` claim key.
pub(crate) const CLAIM_BYTES_IAT: &[u8] = b"iat";

/// Byte slice for JWT `roles` claim key.
pub(crate) const CLAIM_BYTES_ROLES: &[u8] = b"roles";

/// Serde visitor expectation message for [`crate::JwtClaims`].
pub(crate) const EXPECTING_JWT_CLAIMS: &str = "a JWT claims JSON object";

/// Serde visitor expectation message for JWT claim object field names.
pub(crate) const EXPECTING_JWT_FIELD: &str = "a JWT claim field name";

/// Prebuilt JSON prefix for the leading `"sub"` claim.
pub(crate) const JSON_SUB_PREFIX: &[u8] = br#"{"sub":"#;

/// Prebuilt JSON key prefix for the `"iss"` claim.
pub(crate) const JSON_ISS_PREFIX: &[u8] = br#","iss":"#;

/// Prebuilt JSON key prefix for the `"aud"` claim.
pub(crate) const JSON_AUD_PREFIX: &[u8] = br#","aud":"#;

/// Prebuilt JSON key prefix for the `"exp"` claim.
pub(crate) const JSON_EXP_PREFIX: &[u8] = br#","exp":"#;

/// Prebuilt JSON key prefix for the `"nbf"` claim.
pub(crate) const JSON_NBF_PREFIX: &[u8] = br#","nbf":"#;

/// Prebuilt JSON key prefix for the `"iat"` claim.
pub(crate) const JSON_IAT_PREFIX: &[u8] = br#","iat":"#;

/// Prebuilt JSON key prefix for the `"jti"` claim.
pub(crate) const JSON_JTI_PREFIX: &[u8] = br#","jti":"#;

/// Prebuilt JSON key prefix for the `"roles"` claim array.
pub(crate) const JSON_ROLES_PREFIX: &[u8] = br#","roles":["#;

/// Two-digit ASCII decimal lookup table for branch-light `u64` serialization.
pub(crate) const DEC_DIGITS_LUT: &[u8; 200] = b"00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899";

/// SHA-256 HMAC outer-block padding words (`0x80` followed by 768-bit total length).
pub(crate) const HMAC_OUTER_PAD_M2: [u32; 4] = [0x8000_0000, 0, 0, 0];

/// SHA-256 HMAC outer-block length trailer words (`(64 + 32) * 8 = 768` bits).
pub(crate) const HMAC_OUTER_PAD_M3: [u32; 4] = [0, 0, 0, 0x0000_0300];

/// Stack decode buffer capacity for HTTP Basic credentials.
pub(crate) const BASIC_STACK_CAP: usize = 256;

/// Unpadded base64url encoded length of a 32-byte HMAC-SHA256 signature.
pub(crate) const HMAC_SIG_B64_LEN: usize = 43;

/// Threshold above which exempt path lookups use a hash set instead of linear scan.
pub(crate) const EXEMPT_SET_THRESHOLD: usize = 4;

/// Maximum map capacity scanned linearly to avoid hashing on small header and attribute tables.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Threshold above which API-key lookups use a SHA-256 indexed hash map instead of linear scan.
pub(crate) const API_KEY_INDEX_THRESHOLD: usize = 8;

/// Invalid-character sentinel stored in 256-byte base64 decoding tables.
pub(crate) const B64_INVALID: u8 = 0xFF;

/// Base64URL alphabet (RFC 4648 Section 5, unpadded).
pub(crate) const BASE64URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Constant-time 256-byte lookup table for RFC 4648 base64url decoding.
pub(crate) const BASE64URL_DECODE_TABLE: [u8; 256] = {
    let mut table: [u8; 256] = [B64_INVALID; 256];
    let mut i: usize = 0;
    while i < 26 {
        table[(b'A' as usize) + i] = i as u8;
        table[(b'a' as usize) + i] = (i + 26) as u8;
        i += 1;
    }
    let mut d: usize = 0;
    while d < 10 {
        table[(b'0' as usize) + d] = (d + 52) as u8;
        d += 1;
    }
    table[b'-' as usize] = 62;
    table[b'_' as usize] = 63;
    table
};

/// Constant-time 256-byte lookup table for standard RFC 4648 base64 decoding.
pub(crate) const BASE64_STD_DECODE_TABLE: [u8; 256] = {
    let mut table: [u8; 256] = [B64_INVALID; 256];
    let mut i: usize = 0;
    while i < 26 {
        table[(b'A' as usize) + i] = i as u8;
        table[(b'a' as usize) + i] = (i + 26) as u8;
        i += 1;
    }
    let mut d: usize = 0;
    while d < 10 {
        table[(b'0' as usize) + d] = (d + 52) as u8;
        d += 1;
    }
    table[b'+' as usize] = 62;
    table[b'/' as usize] = 63;
    table
};

/// Error description when credentials are absent from the request.
pub(crate) const MSG_AUTH_MISSING: &str = "missing authentication credentials";

/// Error description when token or credentials are malformed or fail signature verification.
pub(crate) const MSG_AUTH_INVALID: &str = "invalid authentication credentials";

/// Error description when JWT `exp` claim is in the past.
pub(crate) const MSG_AUTH_EXPIRED: &str = "authentication token expired";

/// Error description when JWT `nbf` claim is in the future.
pub(crate) const MSG_AUTH_NOT_YET_VALID: &str = "authentication token not yet valid";

/// Error description when JWT `alg` does not match `HS256`.
pub(crate) const MSG_AUTH_UNSUPPORTED_ALG: &str = "unsupported JWT algorithm";

/// Error description when JWT `iss` or `aud` does not match expected policy.
pub(crate) const MSG_AUTH_CLAIM_MISMATCH: &str = "JWT issuer or audience mismatch";

/// Error description when principal lacks required roles.
pub(crate) const MSG_AUTH_FORBIDDEN: &str = "insufficient permissions";

/// ASCII double quote byte (`"`).
pub(crate) const ASCII_QUOTE: u8 = b'"';

/// ASCII backslash byte (`\`).
pub(crate) const ASCII_BACKSLASH: u8 = b'\\';

/// ASCII digit zero byte (`0`).
pub(crate) const ASCII_ZERO: u8 = b'0';

/// ASCII comma byte (`,`).
pub(crate) const ASCII_COMMA: u8 = b',';

/// ASCII closing bracket byte (`]`).
pub(crate) const ASCII_RBRACKET: u8 = b']';

/// ASCII colon byte (`:`).
pub(crate) const ASCII_COLON: u8 = b':';

/// ASCII closing brace byte (`}`).
pub(crate) const ASCII_RBRACE: u8 = b'}';

/// ASCII dot byte (`.`).
pub(crate) const ASCII_DOT: u8 = b'.';

/// Bitmask bit tracking presence of standard `sub` JWT claim during deserialization.
pub(crate) const CLAIM_BIT_SUB: u8 = 1 << 0;

/// Bitmask bit tracking presence of standard `iss` JWT claim during deserialization.
pub(crate) const CLAIM_BIT_ISS: u8 = 1 << 1;

/// Bitmask bit tracking presence of standard `aud` JWT claim during deserialization.
pub(crate) const CLAIM_BIT_AUD: u8 = 1 << 2;

/// Bitmask bit tracking presence of standard `exp` JWT claim during deserialization.
pub(crate) const CLAIM_BIT_EXP: u8 = 1 << 3;

/// Bitmask bit tracking presence of standard `nbf` JWT claim during deserialization.
pub(crate) const CLAIM_BIT_NBF: u8 = 1 << 4;

/// Bitmask bit tracking presence of standard `iat` JWT claim during deserialization.
pub(crate) const CLAIM_BIT_IAT: u8 = 1 << 5;

/// Bitmask bit tracking presence of standard `jti` JWT claim during deserialization.
pub(crate) const CLAIM_BIT_JTI: u8 = 1 << 6;

/// Bitmask bit tracking presence of standard `roles` JWT claim during deserialization.
pub(crate) const CLAIM_BIT_ROLES: u8 = 1 << 7;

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

/// NEON `vqtbl1q_u8` index shuffle expanding 12 raw input bytes into 4 big-endian 24-bit triples.
#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
pub(crate) const B64_ENC_SHUFFLE: [u8; 16] =
    [2, 1, 0, 255, 5, 4, 3, 255, 8, 7, 6, 255, 11, 10, 9, 255];

/// NEON `vqtbl1q_u8` index shuffle compacting 4 unpacked 3-byte triples into 12 contiguous bytes.
#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
pub(crate) const B64_DEC_COMPACT: [u8; 16] = [0, 1, 2, 4, 5, 6, 8, 9, 10, 12, 13, 14, 0, 0, 0, 0];

/// NEON 64-byte base64url decode table for ASCII `0x2D..=0x6C` (`val | 0x80` when valid, `0` when invalid).
#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
pub(crate) const B64URL_NEON_LO64: [u8; 64] = {
    let mut t: [u8; 64] = [0u8; 64];
    let mut i: usize = 0;
    while i < 64 {
        let v: u8 = BASE64URL_DECODE_TABLE[0x2D + i];
        if v < 64 {
            t[i] = v | 0x80;
        }
        i += 1;
    }
    t
};

/// NEON 16-byte base64url decode table for ASCII `0x6D..=0x7C` (`val | 0x80` when valid, `0` when invalid).
#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
pub(crate) const B64URL_NEON_HI16: [u8; 16] = {
    let mut t: [u8; 16] = [0u8; 16];
    let mut i: usize = 0;
    while i < 16 {
        let v: u8 = BASE64URL_DECODE_TABLE[0x6D + i];
        if v < 64 {
            t[i] = v | 0x80;
        }
        i += 1;
    }
    t
};

/// NEON 64-byte standard base64 decode table for ASCII `0x2B..=0x6A` (`val | 0x80` when valid, `0` when invalid).
#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
pub(crate) const B64STD_NEON_LO64: [u8; 64] = {
    let mut t: [u8; 64] = [0u8; 64];
    let mut i: usize = 0;
    while i < 64 {
        let v: u8 = BASE64_STD_DECODE_TABLE[0x2B + i];
        if v < 64 {
            t[i] = v | 0x80;
        }
        i += 1;
    }
    t
};

/// Pending synchronous rejection marker value meaning no rejection is staged.
pub(crate) const PENDING_AUTH_REJECT_NONE: u8 = 0;

/// Pending synchronous rejection marker value for `401 Unauthorized`.
pub(crate) const PENDING_AUTH_REJECT_401: u8 = 1;

/// Pending synchronous rejection marker value for `403 Forbidden`.
pub(crate) const PENDING_AUTH_REJECT_403: u8 = 2;

/// NEON 16-byte standard base64 decode table for ASCII `0x6B..=0x7A` (`val | 0x80` when valid, `0` when invalid).
#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
pub(crate) const B64STD_NEON_HI16: [u8; 16] = {
    let mut t: [u8; 16] = [0u8; 16];
    let mut i: usize = 0;
    while i < 16 {
        let v: u8 = BASE64_STD_DECODE_TABLE[0x6B + i];
        if v < 64 {
            t[i] = v | 0x80;
        }
        i += 1;
    }
    t
};
