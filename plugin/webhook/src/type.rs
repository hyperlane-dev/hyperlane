use super::*;

/// Replay shard hash table keyed by uniform 32-byte SHA-256 digests with identity hashing.
pub(crate) type ReplayShardMap = HashMap<[u8; 32], u64, BuildHasherDefault<DigestIdentityHasher>>;

/// Borrowed verified webhook metadata tuple `(endpoint_prefix, secret_id, timestamp, delivery_id)`.
pub(crate) type VerifiedWebhookParts<'e, 'h> = (&'e str, &'e str, Option<u64>, Option<&'h str>);
