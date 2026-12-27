/// Context attribute key storing the resolved [`CanaryDecision`].
pub const ATTR_CANARY_DECISION: &str = "hyperlane_plugin_canary.decision";

/// Basis-point denominator (`10_000` = 100.00%).
pub const BASIS_POINTS_MAX: u16 = 10_000;

/// Default sticky bucketing header (`x-user-id`).
pub const DEFAULT_STICKY_HEADER: &str = "x-user-id";

/// Default forced override header (`x-canary-override`).
pub const DEFAULT_OVERRIDE_HEADER: &str = "x-canary-override";

/// Default response header advertising selected experiment variant (`x-variant`).
pub const DEFAULT_VARIANT_HEADER: &str = "x-variant";

/// Root slash constant.
pub(crate) const ROOT_SLASH: &str = "/";

/// Preformatted internal map key for zero-allocation lookup/update of [`CanaryDecision`].
pub(crate) const ATTR_CANARY_DECISION_MAP_KEY: &str =
    "External(\"hyperlane_plugin_canary.decision\")";

/// Stack copy buffer capacity for emitting `X-Variant` response header without heap allocation.
pub(crate) const VARIANT_STACK_CAP: usize = 64;

/// ASCII forward-slash byte (`/`).
pub(crate) const ASCII_SLASH: u8 = b'/';

/// Maximum hash map capacity eligible for linear scan fast paths.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Maximum header map length eligible for single-pass linear scan fast paths.
pub(crate) const SMALL_HEADER_SCAN_LIMIT: usize = 16;

/// ASCII semicolon byte (`;`) separating cookie name-value pairs.
pub(crate) const BYTE_SEMICOLON: u8 = b';';

/// ASCII equals byte (`=`) separating a cookie name from its value.
pub(crate) const BYTE_EQ: u8 = b'=';

/// SWAR broadcast constant with the lowest bit set in every byte lane.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_LO_ONES: u64 = 0x0101_0101_0101_0101;

/// SWAR broadcast constant with the highest bit set in every byte lane.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_HI_BITS: u64 = 0x8080_8080_8080_8080;

/// Domain separator byte written between experiment name and sticky subject when bucketing.
pub(crate) const BUCKET_HASH_SEP: u8 = 0xffu8;

/// XXH3 64-bit prime 1.
pub(crate) const XXH3_PRIME64_1: u64 = 0x9E37_79B1_85EB_CA87;

/// XXH3 64-bit prime 2.
pub(crate) const XXH3_PRIME64_2: u64 = 0xC2B2_AE3D_27D4_EB4F;

/// XXH3 64-bit prime 3.
pub(crate) const XXH3_PRIME64_3: u64 = 0x1656_67B1_9E37_79F9;

/// XXH3 primary avalanche mixing multiplier.
pub(crate) const XXH3_PRIME_MX1: u64 = 0x1656_6791_9E37_79F9;

/// XXH3 rrmxmx avalanche mixing multiplier.
pub(crate) const XXH3_PRIME_MX2: u64 = 0x9FB2_1C65_1E98_DF25;

/// First 136 bytes of the official XXH3 default secret required for `0..=128` byte oneshot hashing.
pub(crate) const XXH3_DEFAULT_SECRET: [u8; 136] = [
    0xb8, 0xfe, 0x6c, 0x39, 0x23, 0xa4, 0x4b, 0xbe, 0x7c, 0x01, 0x81, 0x2c, 0xf7, 0x21, 0xad, 0x1c,
    0xde, 0xd4, 0x6d, 0xe9, 0x83, 0x90, 0x97, 0xdb, 0x72, 0x40, 0xa4, 0xa4, 0xb7, 0xb3, 0x67, 0x1f,
    0xcb, 0x79, 0xe6, 0x4e, 0xcc, 0xc0, 0xe5, 0x78, 0x82, 0x5a, 0xd0, 0x7d, 0xcc, 0xff, 0x72, 0x21,
    0xb8, 0x08, 0x46, 0x74, 0xf7, 0x43, 0x24, 0x8e, 0xe0, 0x35, 0x90, 0xe6, 0x81, 0x3a, 0x26, 0x4c,
    0x3c, 0x28, 0x52, 0xbb, 0x91, 0xc3, 0x00, 0xcb, 0x88, 0xd0, 0x65, 0x8b, 0x1b, 0x53, 0x2e, 0xa3,
    0x71, 0x64, 0x48, 0x97, 0xa2, 0x0d, 0xf9, 0x4e, 0x38, 0x19, 0xef, 0x46, 0xa9, 0xde, 0xac, 0xd8,
    0xa8, 0xfa, 0x76, 0x3f, 0xe3, 0x9c, 0x34, 0x3f, 0xf9, 0xdc, 0xbb, 0xc7, 0xc7, 0x0b, 0x4f, 0x1d,
    0x8a, 0x51, 0xe0, 0x4b, 0xcd, 0xb4, 0x59, 0x31, 0xc8, 0x9f, 0x7e, 0xc9, 0xd9, 0x78, 0x73, 0x64,
    0xea, 0xc5, 0xac, 0x83, 0x34, 0xd3, 0xeb, 0xc3,
];
