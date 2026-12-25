/// Number of independent lock stripes in the HTTP/1.1 connection pool (must be a power of two <= 64).
pub(crate) const H1_POOL_STRIPES: usize = 16;

/// Number of cache-line-aligned shards in the HTTP/2 connection pool (must be a power of two).
pub(crate) const H2_POOL_SHARDS: usize = 16;

/// Maximum idle HTTP/2 senders retained per shard (`16 * 64 = 1024` total).
pub(crate) const H2_POOL_MAX_PER_SHARD: usize = POOL_MAX_IDLE_TOTAL / H2_POOL_SHARDS;

/// FNV-1a 64-bit offset basis used to hash origin keys onto HTTP/2 pool shards.
pub(crate) const H2_POOL_HASH_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;

/// FNV-1a 64-bit prime multiplier used to hash origin keys onto HTTP/2 pool shards.
pub(crate) const H2_POOL_HASH_PRIME: u64 = 0x0000_0100_0000_01b3;

/// Idle keep-alive timeout before a pooled connection is discarded (seconds).
pub(crate) const POOL_IDLE_TTL_SECS: u64 = 60;

/// Maximum total idle HTTP/2 senders retained across all origins.
pub(crate) const POOL_MAX_IDLE_TOTAL: usize = 1024;

/// Size of the uninitialized stack buffer used for single-read async HTTP/1.1 responses.
pub(crate) const ASYNC_READ_STACK_CAP: usize = 4 * 1024;

/// Number of alternate stripes probed via `try_lock` before blocking on the preferred stripe.
pub(crate) const H1_POOL_PROBE_ATTEMPTS: usize = 4;

/// Maximum idle HTTP/1.1 connections cached per stripe across all origins (`16 * 64 = 1024` total).
pub(crate) const POOL_MAX_IDLE_PER_STRIPE: usize = 64;

/// Maximum number of reusable byte buffers kept in each worker's thread-local pool.
pub(crate) const CLIENT_MAX_POOLED_BUFFERS: usize = 32;

/// Maximum number of HTTP/2 senders cached in each worker thread's lock-free L1 cache.
pub(crate) const H2_LOCAL_CACHE_MAX_ENTRIES: usize = 32;

/// Largest byte buffer capacity retained in the worker-local buffer pool.
pub(crate) const CLIENT_MAX_POOLED_BUFFER_CAP: usize = 64 * 1024;

/// Maximum idle HTTP/1.1 connections cached per `(origin, proxy)` inside one pool stripe.
pub(crate) const POOL_MAX_IDLE_PER_STRIPE_HOST: usize = 16;
