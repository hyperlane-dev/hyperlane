/// Context attribute key storing request entry timestamp for audit latency measurement.
pub const ATTR_AUDIT_START: &str = "hyperlane_plugin_audit.start";

/// Context attribute key storing optional actor/subject identity attached by handlers or auth middleware.
pub const ATTR_AUDIT_ACTOR: &str = "hyperlane_plugin_audit.actor";

/// Context attribute key storing optional custom action label attached by handlers.
pub const ATTR_AUDIT_ACTION: &str = "hyperlane_plugin_audit.action";

/// Default maximum records retained by [`InMemoryAuditSink`].
pub const DEFAULT_AUDIT_CAPACITY: usize = 4096;

/// Genesis chain hash preceding the first audit event (64 zero hex digits).
pub const AUDIT_GENESIS_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Placeholder emitted when a sensitive header value is redacted.
pub const REDACTED_VALUE: &str = "[REDACTED]";

/// Fallback actor string when no actor attribute was set on `Context`.
pub const ANONYMOUS_ACTOR: &str = "anonymous";

/// Default header name checked for request correlation IDs.
pub const DEFAULT_REQUEST_ID_HEADER: &str = "x-request-id";

/// Two-character lowercase hexadecimal lookup table for fast digest formatting.
#[cfg(not(any(
    all(target_arch = "aarch64", target_endian = "little"),
    target_arch = "x86_64"
)))]
pub(crate) const HEX_PAIR_LUT: &[u8; 512] = b"\
000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\
202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f\
404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f\
606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f\
808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f\
a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf\
c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf\
e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff";

/// Stack buffer capacity for single-pass contiguous SHA-256 record hashing.
#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
pub(crate) const AUDIT_FAST_MSG_STACK_CAP: usize = 256;

/// Preformatted internal map key for zero-allocation lookup of request entry timestamp.
pub(crate) const ATTR_AUDIT_START_MAP_KEY: &str = "External(\"hyperlane_plugin_audit.start\")";

/// Preformatted internal map key for zero-allocation lookup of audit actor attribute.
pub(crate) const ATTR_AUDIT_ACTOR_MAP_KEY: &str = "External(\"hyperlane_plugin_audit.actor\")";

/// Preformatted internal map key for zero-allocation lookup of audit action attribute.
pub(crate) const ATTR_AUDIT_ACTION_MAP_KEY: &str = "External(\"hyperlane_plugin_audit.action\")";

/// Two-digit ASCII decimal lookup table for branch-light unsigned integer formatting.
pub(crate) const DEC_DIGITS_LUT: &[u8; 200] = b"00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899";

/// Microseconds per second for fast 64-bit latency computation.
pub(crate) const MICROS_PER_SECOND: u64 = 1_000_000;

/// Milliseconds per second for fast 64-bit monotonic wall-clock offset computation.
pub(crate) const MILLIS_PER_SECOND: u64 = 1_000;

/// Stack buffer capacity for pre-assembling lock-free audit hash suffix fields.
pub(crate) const AUDIT_SUFFIX_STACK_CAP: usize = 512;

/// ASCII forward-slash byte (`/`).
pub(crate) const ASCII_SLASH: u8 = b'/';

/// Initial SHA-256 hash values (FIPS 180-4).
pub(crate) const SHA256_H0: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

/// SHA-256 round constants (FIPS 180-4).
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

/// Root slash path constant.
pub(crate) const ROOT_SLASH: &str = "/";

/// Empty string slice constant.
pub(crate) const EMPTY_STR: &str = "";

/// Genesis chain hash bytes (64 ASCII `'0'` digits).
pub(crate) const AUDIT_GENESIS_BYTES: [u8; 64] = [b'0'; 64];

/// Canonical field delimiter byte separating hashed audit record fields.
pub(crate) const AUDIT_FIELD_SEP: u8 = b'|';

/// Stack buffer capacity for base-10 formatting of 64-bit unsigned integers.
pub(crate) const U64_STACK_BUF_LEN: usize = 20;

/// Maximum hash map capacity eligible for linear scan fast paths.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// ASCII `'0'` byte for fast decimal conversion.
pub(crate) const ASCII_ZERO: u8 = b'0';

/// Lowercase ASCII hexadecimal lookup table for 16-byte SIMD nibble conversion.
#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
pub(crate) const HEX_NIBBLE_LUT: [u8; 16] = *b"0123456789abcdef";
