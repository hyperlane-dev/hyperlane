use super::*;

/// 64-way sharded bounded replay-nonce map storing `SHA-256(endpoint || nonce) -> expires_at_secs`.
pub(crate) type ReplayShardArray =
    Box<[RwLock<HashMapXxHash3_64<[u8; 32], u64>>; REPLAY_SHARD_COUNT]>;
