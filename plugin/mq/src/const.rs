/// Default maximum pending messages allowed per topic consumer group.
pub const DEFAULT_MQ_MAX_QUEUE_LEN: usize = 10_000;

/// Default unacknowledged delivery visibility timeout in milliseconds.
pub const DEFAULT_MQ_VISIBILITY_TIMEOUT_MS: u64 = 30_000;

/// Default maximum delivery attempts before routing a message to the dead-letter queue.
pub const DEFAULT_MQ_MAX_RETRIES: u32 = 3;

/// Default consumer group name used when no explicit groups are subscribed.
pub const DEFAULT_MQ_GROUP: &str = "default";

/// Default suffix appended to a topic name for its dead-letter queue.
pub const DEFAULT_MQ_DLQ_SUFFIX: &str = ".dlq";

/// Number of lock-striped shards for topic lookup tables in [`crate::InMemoryBroker`].
pub(crate) const MQ_SHARD_COUNT: usize = 64;

/// Sentinel slot index indicating the default consumer group has not been created yet.
pub(crate) const MQ_GROUP_UNSET: usize = usize::MAX;

/// Lock-free direct topic lookup table capacity before spilling to overflow vector.
pub(crate) const MQ_FAST_TOPIC_SLOTS: usize = 1024;

/// Number of lower bits reserved for per-receipt sequence inside `receipt_id`.
pub(crate) const MQ_RECEIPT_SEQ_BITS: u32 = 40;

/// Bitmask extracting the 40-bit sequence component of a `receipt_id`.
pub(crate) const MQ_RECEIPT_SEQ_MASK: u64 = (1u64 << MQ_RECEIPT_SEQ_BITS) - 1;

/// 64-bit FNV-1a offset basis used for zero-dependency hashing.
pub(crate) const FNV1A_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;

/// 64-bit FNV-1a prime multiplier.
pub(crate) const FNV1A_PRIME: u64 = 0x0000_0100_0000_01b3;

/// Error text returned when a consumer group queue reaches capacity.
pub(crate) const ERR_MQ_QUEUE_FULL: &str = "Message queue capacity exceeded";

/// Error text returned when an ack/nack references an unknown receipt id.
pub(crate) const ERR_MQ_UNKNOWN_DELIVERY: &str = "Unknown message delivery receipt";

/// Error text returned when the broker mutex is poisoned or closed.
pub(crate) const ERR_MQ_BROKER_CLOSED: &str = "Message broker is unavailable";

/// Error text returned when publishing an already-expired message.
pub(crate) const ERR_MQ_EXPIRED: &str = "Message already expired";
