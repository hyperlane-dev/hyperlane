use super::*;

/// Inclusive IPv4 address interval `(start, end)` in host byte order.
pub(crate) type V4Interval = (u32, u32);

/// Inclusive IPv6 address interval `(start, end)` in host byte order.
pub(crate) type V6Interval = (u128, u128);

/// Parsed CIDR entry returning either an IPv4 `(start, end, prefix_len)` triple or an IPv6 interval.
pub(crate) type ParsedCidrEntry = (Option<(u32, u32, u8)>, Option<V6Interval>);

/// Fixed 32-stripe array of cache-line-aligned atomic telemetry counters.
pub(crate) type TelemetryStripeArray = [OriginShieldTelemetryStripe; TELEMETRY_STRIPE_COUNT];
