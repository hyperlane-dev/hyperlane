/// Operating mode governing how unnegotiable requests are handled.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum NegotiationMode {
    /// Rejects unnegotiable requests with HTTP `406 Not Acceptable`.
    #[default]
    Enforce,
    /// Falls back to the profile's first offered variant on mismatch.
    FallbackDefault,
    /// Records mismatch telemetry without rejecting or mutating the request.
    Monitor,
}

/// Identifies one of the four RFC 9110 proactive content negotiation dimensions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NegotiationDimension {
    /// Media type negotiation via `Accept`.
    MediaType,
    /// Natural language negotiation via `Accept-Language`.
    Language,
    /// Content coding negotiation via `Accept-Encoding`.
    Encoding,
    /// Character set negotiation via `Accept-Charset`.
    Charset,
}

/// Configuration and initialization errors returned by [`ContentNegotiationEngine::compile`] and [`ContentNegotiationPlugin::init`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NegotiationError {
    /// A profile configured zero offers across all four negotiation dimensions.
    EmptyProfile,
    /// A route path did not start with `/` or contained control characters.
    InvalidPath(String),
    /// Two exact or two prefix profiles registered the same normalized path.
    DuplicatePath(String),
    /// An offered media type, language, encoding, or charset failed syntax validation.
    InvalidOffer {
        /// Dimension that rejected the offer.
        dimension: NegotiationDimension,
        /// Rejected offer string.
        value: String,
    },
    /// A dimension exceeded [`MAX_OFFERS_PER_DIMENSION`].
    TooManyOffers(usize),
    /// [`ContentNegotiationPlugin::init`] was invoked after the global engine was already installed.
    AlreadyInitialized,
}
