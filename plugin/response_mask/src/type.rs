use super::*;

/// Fixed-size array of 32 cache-line-aligned atomic telemetry stripes.
pub(crate) type TelemetryStripeArray = [ResponseMaskTelemetryStripe; STRIPE_COUNT];

/// Stack buffer used to format decimal integers without heap allocation.
pub(crate) type DecimalStackBuf = [MaybeUninit<u8>; DECIMAL_STACK_CAP];

/// Stack buffer holding up to 19 extracted credit card digits for Luhn verification.
pub(crate) type PanDigitBuf = [u8; PAN_MAX_DIGITS];

/// Small-slice / hash-set partition for exact path exclusions.
pub(crate) type ExactPathPartition = (Box<[Box<str>]>, Option<HashSetXxHash3_64<Box<str>>>);
