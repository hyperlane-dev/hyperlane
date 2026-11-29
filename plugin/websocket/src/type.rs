use super::*;

/// Zero-allocation hash map storing sparse WebSocket rooms inside one shard.
pub(crate) type WsShardMap = HashMap<Arc<str>, Arc<WsRoom>, BuildHasherDefault<WsKeyHasher>>;
