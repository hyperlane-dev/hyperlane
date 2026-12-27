use super::*;

/// Fixed-size array of 32 cache-line-aligned atomic telemetry stripes.
pub(crate) type TelemetryStripeArray = [SseBackpressureTelemetryStripe; TELEMETRY_STRIPE_COUNT];

/// Fixed-size array of 64 cache-line-aligned stream partition shards.
pub(crate) type StreamShardArray = [StreamPartitionShard; STREAM_SHARD_COUNT];

/// Fixed-size stack buffer for decimal integer header formatting.
pub(crate) type DecimalStackBuf = [MaybeUninit<u8>; DECIMAL_STACK_CAP];

/// Fixed-size stack buffer for IPv4/IPv6 text formatting without heap allocation.
pub(crate) type IpStackBuf = [MaybeUninit<u8>; IP_STACK_BUF_LEN];

/// Fixed-size stack buffer for composite partition key hashing.
pub(crate) type KeyStackBuf = [MaybeUninit<u8>; KEY_STACK_BUF_LEN];

/// Per-shard active stream count map keyed by `XxHash3_64` partition digest.
pub(crate) type ShardCountMap = HashMap<u64, Vec<(Vec<u8>, usize)>>;

/// Merged non-overlapping IPv4 CIDR range `(start, end)` inclusive.
pub(crate) type Ipv4CidrRange = (u32, u32);

/// Table of fine-grained IPv4 `/17..=/32` ranges grouped per `/16` DIR-16 bucket.
pub(crate) type Ipv4SubRangesTable = Box<[Box<[Ipv4CidrRange]>]>;

/// Merged non-overlapping IPv6 CIDR range `(start, end)` inclusive.
pub(crate) type Ipv6CidrRange = (u128, u128);

/// Tuple returned by single-pass SSE request header scanning `(accept_vals, last_event_id, tenant_val)`.
pub(crate) type ScannedSseHeaders<'a> = (
    Option<&'a VecDeque<String>>,
    Option<&'a str>,
    Option<&'a str>,
);
