use super::*;

/// Replay shard hash table keyed by uniform 32-byte SHA-256 digests with identity hashing.
pub(crate) type ReplayShardMap = HashMap<[u8; 32], u64, BuildHasherDefault<DigestIdentityHasher>>;
