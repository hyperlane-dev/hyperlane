use super::*;

/// 256-bit first-byte prefix prefilter bitset.
pub(crate) type ByteBitset256 = [u64; 4];

/// Stack buffer for zero-allocation client key / IP address formatting.
pub(crate) type KeyStackBuf = [MaybeUninit<u8>; KEY_STACK_CAP];

/// Stack buffer for zero-allocation unsigned integer formatting.
pub(crate) type DecimalStackBuf = [MaybeUninit<u8>; DECIMAL_STACK_CAP];

/// Fixed array of 32 atomic slots inside one cache-line-aligned WebSocket shard.
pub(crate) type WsShardSlotArray = [WsKeySlot; WS_SLOTS_PER_SHARD];

/// Fixed array of 64 cache-line-aligned WebSocket rate-limiter shards.
pub(crate) type WsShardArray = [WsRateShard; WS_SHARD_COUNT];

/// Fixed array of 32 cache-line-aligned atomic telemetry stripes.
pub(crate) type TelemetryStripeArray = [WsTelemetryStripe; TELEMETRY_STRIPE_COUNT];

/// Active resolved WebSocket quota policy tuple for a request path.
pub(crate) type ActiveWsPolicy = (usize, usize, u64, u64, u64, u64, u64, u64, u64, usize);
