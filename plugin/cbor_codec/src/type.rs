use super::*;

/// Fixed-size array of 32 cache-line-aligned atomic telemetry stripes.
pub(crate) type TelemetryStripeArray = [CborCodecTelemetryStripe; TELEMETRY_STRIPE_COUNT];

/// Resolved per-route effective policy tuple `(mode, require_deterministic, max_body_bytes)`.
pub(crate) type ResolvedRoutePolicy = (CborCodecMode, bool, usize);

/// Decoded CBOR head tuple `(major_type, additional_info, argument_value, is_minimal, next_offset)`.
pub(crate) type DecodedCborHead = (u8, u8, u64, bool, usize);

/// Encoded CBOR map entry pair `(encoded_key_bytes, encoded_value_bytes)` used for RFC 8949 §4.2.1 canonical sorting.
pub(crate) type EncodedMapEntry = (Vec<u8>, Vec<u8>);
