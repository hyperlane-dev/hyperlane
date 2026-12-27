use super::*;

/// Fixed-size array of 32 cache-line-aligned atomic telemetry stripes.
pub(crate) type TelemetryStripeArray = [BandwidthLimitTelemetryStripe; STRIPE_COUNT];

/// Fixed-size array of 32 cache-line-aligned atomic client token-bucket stripes.
pub(crate) type BucketStripeArray = [BucketStripe; STRIPE_COUNT];

/// Fixed-size array of 64 lock-free client token-bucket slots inside one stripe.
pub(crate) type BucketSlotArray = [BucketSlot; BUCKET_SLOTS_PER_STRIPE];

/// Stack buffer used to format decimal `u64` numbers without heap allocation.
pub(crate) type DecimalStackBuf = [MaybeUninit<u8>; DECIMAL_STACK_CAP];

/// Stack buffer used to extract or normalize a client key slice without heap allocation.
pub(crate) type ClientKeyStackBuf = [MaybeUninit<u8>; CLIENT_KEY_STACK_CAP];

/// Resolved active bandwidth policy tuple `(rule_index, bytes_per_sec, burst_bytes, burst_ns, max_request_bytes, action)`.
pub(crate) type ActiveBandwidthPolicy = (usize, u64, u64, u64, Option<u64>, BandwidthAction);
