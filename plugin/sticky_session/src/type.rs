use super::*;

/// 32-byte SHA-256 / HMAC-SHA256 digest array.
pub(crate) type Sha256Digest = [u8; 32];

/// 43-byte unpadded Base64URL-encoded HMAC-SHA256 signature array.
pub(crate) type HmacB64UrlBuf = [u8; HMAC_B64URL_LEN];

/// Compiled exact-path exclusion storage (linear small slice + optional overflow hash set).
pub(crate) type CompiledExcludedPaths = (Box<[Box<str>]>, Option<HashSetXxHash3_64<String>>);

/// Steady-state 256-slot consistent bucket table paired with eligibility flag.
pub(crate) type SteadyBucketTable = (Box<[u16; CONSISTENT_BUCKET_COUNT]>, bool);

/// Precomputed exact-path exclusion metadata `(first_byte_mask, min_len, max_len)`.
pub(crate) type ExactExclusionMeta = ([u64; 4], usize, usize);

/// Precomputed prefix-path exclusion metadata `(first_byte_mask, has_root, min_len)`.
pub(crate) type PrefixExclusionMeta = ([u64; 4], bool, usize);
