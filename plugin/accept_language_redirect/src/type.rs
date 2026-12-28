use super::*;

/// Fixed-size array of 32 cache-line-aligned atomic telemetry stripes.
pub(crate) type TelemetryStripeArray =
    [AcceptLanguageRedirectTelemetryStripe; TELEMETRY_STRIPE_COUNT];

/// Resolved negotiation tuple `(locale_index, match_source, quality_milli)`.
pub(crate) type NegotiatedLocaleMatch = (usize, AcceptLanguageMatchSource, u16);
