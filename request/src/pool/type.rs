use super::*;

/// Process-wide idle HTTP/1.1 asynchronous connection pool bucketed by target port for zero-allocation lookup.
pub(crate) type AsyncH1PoolMap = HashMap<u16, Vec<(PoolKey, VecDeque<PooledAsyncConn>)>>;

/// Process-wide idle HTTP/1.1 synchronous connection pool bucketed by target port for zero-allocation lookup.
pub(crate) type SyncH1PoolMap = HashMap<u16, Vec<(PoolKey, VecDeque<PooledSyncConn>)>>;
