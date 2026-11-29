use super::*;

/// Type-erased poll entry point for an inline stack-allocated hook future.
pub(crate) type InlinePollFn = unsafe fn(*mut u8, &mut task::Context<'_>) -> Poll<Status>;

/// Type-erased destructor for an inline stack-allocated hook future.
pub(crate) type InlineDropFn = unsafe fn(*mut u8);

/// Initializer that constructs a concrete [`ServerHook`] future in place or falls back to boxing.
pub(crate) type InlineInitFn = fn(usize, usize, *mut u8, usize) -> InlinePollState;

/// Map of static route paths to compiled hook entries.
pub(crate) type CompiledHookMap = HashMapXxHash3_64<String, CompiledHook>;

/// Flat segment-count indexed table of compiled pattern route entries.
pub(crate) type CompiledPatternBuckets = Vec<Vec<(RoutePattern, CompiledHook)>>;

/// List of compiled tail-regex route entries keyed by minimum segment count.
pub(crate) type CompiledTailRegexRoutes = Vec<(usize, RoutePattern, CompiledHook)>;
