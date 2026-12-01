/// Number of independent lock stripes in the HTTP/1.1 connection pool (must be a power of two <= 64).
pub(crate) const H1_POOL_STRIPES: usize = 16;

/// Maximum idle HTTP/1.1 connections cached per `(origin, proxy)` inside one pool stripe.
pub(crate) const POOL_MAX_IDLE_PER_STRIPE_HOST: usize = 16;

/// Maximum idle HTTP/1.1 connections cached per stripe across all origins (`16 * 64 = 1024` total).
pub(crate) const POOL_MAX_IDLE_PER_STRIPE: usize = 64;

/// Maximum total idle HTTP/2 senders retained across all origins.
pub(crate) const POOL_MAX_IDLE_TOTAL: usize = 1024;

/// Number of alternate stripes probed via `try_lock` before blocking on the preferred stripe.
pub(crate) const H1_POOL_PROBE_ATTEMPTS: usize = 4;

/// Idle keep-alive timeout before a pooled connection is discarded (seconds).
pub(crate) const POOL_IDLE_TTL_SECS: u64 = 60;

/// Maximum number of reusable byte buffers kept in each worker's thread-local pool.
pub(crate) const CLIENT_MAX_POOLED_BUFFERS: usize = 32;

/// Largest byte buffer capacity retained in the worker-local buffer pool.
pub(crate) const CLIENT_MAX_POOLED_BUFFER_CAP: usize = 64 * 1024;
