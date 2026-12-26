use super::*;

/// Operating mode governing how [`RangeEngine`] handles range requests.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum RangeMode {
    /// Actively serves `206 Partial Content` slices and `416 Range Not Satisfiable` responses.
    #[default]
    Enabled,
    /// Evaluates range parsing, `If-Range`, and metrics without mutating responses or emitting `416`.
    Monitor,
}

/// Configuration and initialization errors returned by [`RangeEngine::compile`] and [`RangePlugin::init`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RangeError {
    /// Configured `max_ranges` was zero or exceeded [`MAX_CONFIGURED_RANGES`].
    InvalidMaxRanges(usize),
    /// Configured `max_header_bytes` was zero.
    InvalidMaxHeaderBytes,
    /// Configured multipart boundary was empty, longer than 70 bytes, or contained non-token/CTL characters.
    InvalidBoundary(String),
    /// A configured exact or prefix path did not start with `/` or contained control characters.
    InvalidPath(String),
    /// Two exact or two prefix paths normalized to the same route string.
    DuplicatePath(String),
    /// [`RangePlugin::init`] was invoked after the global engine was already installed.
    AlreadyInitialized,
}

/// Result of parsing a client `Range` header against a known representation byte length.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ParsedRangeHeader {
    /// No `bytes=` range specifier applied or the header syntax was syntactically ignored (serve full `200 OK`).
    Ignore,
    /// A valid `bytes=` range header was present, but no requested byte range overlapped `0..total_len` (serve `416`).
    Unsatisfiable,
    /// One or more satisfiable inclusive byte ranges were resolved (serve `206 Partial Content`).
    Satisfiable(Vec<ByteRange>),
}

/// Zero-allocation internal result of parsing a `Range` header, avoiding `Vec` heap allocation for single ranges.
pub(crate) enum ParsedRangeFast {
    /// Header ignored (serve full `200 OK`).
    Ignore,
    /// No range overlapped `0..total_len` (serve `416`).
    Unsatisfiable,
    /// Single satisfiable inclusive byte range (zero heap allocation).
    Single(ByteRange),
    /// Two or more satisfiable inclusive byte ranges (`multipart/byteranges`).
    Multi(Vec<ByteRange>),
}
