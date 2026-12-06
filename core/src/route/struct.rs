use super::*;

/// Precompiled 128-bit ASCII character-class bitmask accelerating common route regex segments.
#[derive(Clone, Copy, Debug)]
pub(crate) struct FastAsciiClass {
    /// Lower ASCII `0..64` membership bitmask.
    pub(super) lo: u64,
    /// Upper ASCII `64..128` membership bitmask.
    pub(super) hi: u64,
    /// Whether an empty slice is accepted (`*` vs `+`).
    pub(super) allow_empty: bool,
}

/// Represents a parsed and structured route pattern.
///
/// This struct wraps a vector of `RouteSegment`s, which are the individual components
/// of a URL path. It is used internally by the `RouteMatcher` to perform efficient
/// route matching against incoming requests.
#[derive(Clone, Debug, DisplayDebug, Getter)]
pub struct RoutePattern(
    /// The collection of segments that make up the route pattern.
    pub(super) Vec<RouteSegment>,
    /// Optional compiled ASCII fast-matchers aligned 1:1 with `self.0`.
    #[get(skip)]
    pub(super) Vec<Option<FastAsciiClass>>,
);

/// The core routing engine responsible for matching request paths to their corresponding handlers.
///
/// The matcher categorizes route into three types for optimized performance:
/// 1.  `static_route` - For exact path matches, offering the fastest lookups.
/// 2.  `dynamic_route` - For paths with variable segments.
/// 3.  `regex_route` - For complex matching based on regular expressions.
///
/// When a request comes in, the matcher checks these categories in order to find the appropriate hook.
#[derive(Clone, CustomDebug, Data, DisplayDebug)]
pub struct RouteMatcher {
    /// A hash map for storing and quickly retrieving handlers for static route.
    /// These are route without any variable path segments.
    #[set(skip)]
    #[debug(skip)]
    pub(crate) static_route: HashMapXxHash3_64<String, ServerHookHandler>,
    /// A layered map of dynamic routes grouped by segment count.
    /// Routes are organized by path segment count for efficient filtering during matching.
    #[set(skip)]
    #[debug(skip)]
    pub(crate) dynamic_route: ServerHookPatternRoute,
    /// A layered map of regex routes grouped by segment count.
    /// Routes with tail regex patterns can match paths with more segments.
    #[set(skip)]
    #[debug(skip)]
    pub(crate) regex_route: ServerHookPatternRoute,
}
