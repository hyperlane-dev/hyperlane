use super::*;

/// Replay shard hash table keyed by uniform 32-byte SHA-256 digests with identity hashing.
pub(crate) type ReplayShardMap = HashMap<[u8; 32], u64, BuildHasherDefault<DigestIdentityHasher>>;

/// 64-way cache-aligned sharded replay-nonce map storing `SHA-256(endpoint || nonce) -> expires_at_secs`.
pub(crate) type ReplayShardArray = Box<[ReplayShard; REPLAY_SHARD_COUNT]>;
