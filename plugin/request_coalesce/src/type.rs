use super::*;

/// Fixed-size array of 32 cache-line-aligned atomic telemetry stripes.
pub(crate) type TelemetryStripeArray = [RequestCoalesceTelemetryStripe; TELEMETRY_STRIPE_COUNT];

/// Fixed-size array of 64 cache-line-aligned singleflight table shards.
pub(crate) type SingleflightShardArray = [SingleflightShard; SINGLEFLIGHT_SHARD_COUNT];

/// Captured response headers stored inside a shared [`CoalescedResponse`] snapshot.
pub(crate) type SharedHeaderPairs = Vec<(String, VecDeque<String>)>;

/// Per-shard map of active in-flight singleflight entries keyed by 64-bit `XxHash3_64` digest.
pub(crate) type InflightShardMap = HashMap<u64, Vec<Arc<InflightEntry>>>;

/// Per-shard map of micro-TTL shared response entries keyed by 64-bit `XxHash3_64` digest.
pub(crate) type SharedWindowMap = HashMap<u64, SharedWindowEntry>;
