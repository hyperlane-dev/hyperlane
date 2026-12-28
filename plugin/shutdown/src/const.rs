/// Default maximum graceful drain window in milliseconds (30 seconds).
pub const DEFAULT_SHUTDOWN_DRAIN_TIMEOUT_MS: u64 = 30_000;

/// Default per-callback shutdown hook timeout in milliseconds (5 seconds).
pub const DEFAULT_SHUTDOWN_CALLBACK_TIMEOUT_MS: u64 = 5_000;

/// High bit of each shard's packed atomic state word indicating shutdown has been triggered.
pub(crate) const SHUTDOWN_BIT: usize = 1usize << (usize::BITS - 1);

/// Second-highest bit indicating the owning [`ShutdownCoordinatorInner`] is still alive.
pub(crate) const COORDINATOR_ALIVE_BIT: usize = 1usize << (usize::BITS - 2);

/// Third-highest bit pinning the shard arena while a post-shutdown guard notifies drain waiters.
pub(crate) const DRAIN_OWNER_BIT: usize = 1usize << (usize::BITS - 3);

/// Mask extracting the active in-flight guard count from a shard's packed atomic state word.
pub(crate) const IN_FLIGHT_MASK: usize =
    !((SHUTDOWN_BIT | COORDINATOR_ALIVE_BIT) | DRAIN_OWNER_BIT);

/// Number of cache-line-isolated lock-free in-flight shards (power of two).
pub(crate) const SHUTDOWN_SHARD_COUNT: usize = 32;
