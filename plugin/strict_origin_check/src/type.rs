use super::*;

/// Fixed-size array of 32 cache-line-aligned atomic telemetry stripes.
pub(crate) type TelemetryStripeArray = [StrictOriginCheckTelemetryStripe; TELEMETRY_STRIPES];

/// Stack buffer used to normalize an origin string (`scheme://host[:port]`) without heap allocation.
pub(crate) type OriginStackBuf = [MaybeUninit<u8>; ORIGIN_STACK_CAP];

/// Stack buffer used to assemble merged `Vary` header tokens without heap allocation.
pub(crate) type VaryMergeStack = [MaybeUninit<u8>; VARY_MERGE_STACK_CAP];

/// Stack buffer holding a parsed origin slice reference paired with its normalized scheme, host, and optional non-default port.
pub(crate) type ParsedOriginParts<'a> = (OriginScheme, &'a str, Option<u16>);

/// Small-slice / hash-set partition for exact string sets.
pub(crate) type ExactStrPartition = (Box<[Box<str>]>, Option<HashSetXxHash3_64<Box<str>>>);
