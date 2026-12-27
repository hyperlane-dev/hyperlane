use super::*;

/// Fixed 32-stripe array of cache-line-aligned atomic telemetry counters.
pub(crate) type TelemetryStripeArray = [MsgPackTelemetryStripe; TELEMETRY_STRIPE_COUNT];

/// Resolved effective per-request policy tuple `(mode, max_payload, max_depth, ext_policy, exempt)`.
pub(crate) type EffectivePolicy = (MsgPackCodecMode, usize, usize, CompiledExtPolicy, bool);
