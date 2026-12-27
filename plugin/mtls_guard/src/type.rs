use super::*;

/// Convenience result alias for `hyperlane-plugin-mtls-guard` operations.
pub type MtlsGuardResult<T> = Result<T, MtlsGuardError>;

/// Fixed-size array of 32 cache-line-aligned atomic telemetry stripes.
pub(crate) type MtlsTelemetryStripeArray = [MtlsTelemetryStripe; TELEMETRY_STRIPES];

/// DIR-16 IPv4 `/16` prefix lookup table (`65536` bytes).
pub(crate) type Ipv4Dir16Table = Box<[u8; DIR16_TABLE_LEN]>;

/// Inclusive IPv4 address range `(start, end)`.
pub(crate) type Ipv4Range = (u32, u32);

/// Inclusive IPv6 address range `(start, end)`.
pub(crate) type Ipv6Range = (u128, u128);

/// Small-slice / hash-set partition for exact excluded paths.
pub(crate) type ExactPathPartition = (Box<[Box<str>]>, Option<HashSetXxHash3_64<Box<str>>>);
