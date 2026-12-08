/// XXH64 avalanche multiplier prime 2.
pub(crate) const XXH3_PRIME64_2: u64 = 0xC2B2_AE3D_27D4_EB4F;

/// XXH64 avalanche multiplier prime 3.
pub(crate) const XXH3_PRIME64_3: u64 = 0x1656_67B1_9E37_79F9;

/// XXH3 avalanche multiplier prime MX1.
pub(crate) const XXH3_PRIME_MX1: u64 = 0x1656_6791_9E37_79F9;

/// XXH3 short-key multiplier prime MX2.
pub(crate) const XXH3_PRIME_MX2: u64 = 0x9FB2_1C65_1E98_DF25;

/// Precomputed XXH3-64 hash of the empty slice with the default seed and secret.
pub(crate) const XXH3_EMPTY_HASH: u64 = 0x2D06_8005_38D3_94C2;

/// Pre-XORed default-secret word for 1..=3 byte XXH3-64 inputs.
pub(crate) const XXH3_SECRET_1_3: u64 = 0x0000_0000_8727_5A9B;

/// Pre-XORed default-secret word for 4..=8 byte XXH3-64 inputs.
pub(crate) const XXH3_SECRET_4_8: u64 = 0xC73A_B174_C5EC_D5A2;

/// Maximum input length handled directly by the inline short-key XXH3-64 path.
pub(crate) const XXH3_SHORT_LIMIT: usize = 16;

/// Pre-XORed default-secret high word for 9..=16 byte XXH3-64 inputs.
pub(crate) const XXH3_SECRET_9_16_HI: u64 = 0xAF56_BC3B_0996_523A;

/// Pre-XORed default-secret low word for 9..=16 byte XXH3-64 inputs.
pub(crate) const XXH3_SECRET_9_16_LO: u64 = 0x6782_737B_EA42_39B9;

/// The maximum input length handled by the buffered short- and mid-key path without heap allocation.
pub(crate) const HASH_PREFIX_CAPACITY: usize = 240;

/// Sentinel value stored in `prefix_len` once the inline streaming `RawHasher` has been initialized.
pub(crate) const HASH_STREAMING_STATE: usize = usize::MAX;
