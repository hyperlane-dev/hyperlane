use super::*;

/// Inclusive IPv4 address interval `(start, end)` in host byte order.
pub(crate) type V4Interval = (u32, u32);

/// Inclusive IPv6 address interval `(start, end)` in host byte order.
pub(crate) type V6Interval = (u128, u128);

/// Parsed IPv4 or IPv6 inclusive CIDR interval.
pub(crate) type ParsedCidrRange = Result<V4Interval, V6Interval>;

/// 256-bit prefilter bitset indexed by byte value (`0..=255`).
pub(crate) type ByteBitset256 = [u64; 4];

/// Fixed-size 32-stripe cache-line-aligned telemetry array.
pub(crate) type TelemetryStripeArray = [BlueGreenTelemetryStripe; TELEMETRY_STRIPE_COUNT];

/// Stack buffer for zero-allocation IP address formatting.
pub(crate) type IpStackBuf = [MaybeUninit<u8>; IP_STACK_CAP];

/// Stack buffer for zero-allocation `Vary` header merging.
pub(crate) type VaryStackBuf = [MaybeUninit<u8>; VARY_STACK_CAP];

/// Extracted request headers collected in a single compact pass: `(override_hdr, preview_token, cookie_hdr, cohort_hdr)`.
pub(crate) type ScannedBlueGreenHeaders<'a> = (
    Option<&'a str>,
    Option<&'a str>,
    Option<&'a str>,
    Option<&'a str>,
);
