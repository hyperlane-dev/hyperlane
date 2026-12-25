use super::*;

/// Process-wide striped pool of idle asynchronous HTTP/1.1 keep-alive connections.
pub(crate) static ASYNC_H1_POOL: OnceLock<StripedH1Pool<AsyncClientTransport>> = OnceLock::new();

/// Process-wide striped pool of idle synchronous HTTP/1.1 keep-alive connections.
pub(crate) static SYNC_H1_POOL: OnceLock<StripedH1Pool<SyncClientTransport>> = OnceLock::new();

/// Process-wide 16-shard cache-line-aligned pool of multiplexed asynchronous HTTP/2 connection senders.
pub(crate) static ASYNC_H2_POOL: OnceLock<ShardedH2Pool> = OnceLock::new();

/// Global counter assigning each worker thread a stable initial stripe index.
pub(crate) static NEXT_H1_STRIPE_ID: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Worker-local preferred stripe index (`0..H1_POOL_STRIPES`).
    pub(crate) static WORKER_H1_STRIPE: usize =
        NEXT_H1_STRIPE_ID.fetch_add(1, Ordering::Relaxed) & (H1_POOL_STRIPES - 1);

    /// Thread-local pool of reusable byte buffers avoiding per-request response allocations.
    pub(crate) static CLIENT_BUFFER_POOL: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };

    /// Pre-zeroed thread-local scratch buffer eliminating per-request zero-fill in synchronous reads.
    pub(crate) static SYNC_READ_SCRATCH: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };

    /// Per-shard generation-stamped worker-local L1 cache of multiplexed HTTP/2 senders.
    pub(crate) static H2_LOCAL_CACHE: RefCell<([u64; H2_POOL_SHARDS], H2PoolList)> =
        const { RefCell::new(([0; H2_POOL_SHARDS], Vec::new())) };
}
