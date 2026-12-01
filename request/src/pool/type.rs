use super::*;

/// One origin bucket inside a striped HTTP/1.1 connection pool.
pub(crate) type H1StripeEntry<T> = (PoolKey, VecDeque<PooledConn<T>>);

/// List of active multiplexed HTTP/2 client senders stored in [`ASYNC_H2_POOL`].
pub(crate) type H2PoolList = Vec<(PoolKey, SendRequest<Bytes>)>;

/// Type alias for a pooled asynchronous HTTP/1.1 connection entry.
#[cfg(test)]
pub(crate) type PooledAsyncConn = PooledConn<AsyncClientTransport>;

/// Type alias for a pooled synchronous HTTP/1.1 connection entry.
#[cfg(test)]
pub(crate) type PooledSyncConn = PooledConn<SyncClientTransport>;
