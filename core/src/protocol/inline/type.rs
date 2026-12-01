use super::*;

/// Function pointer that polls a type-erased inline hook state stored in an inline slot.
pub(crate) type InlinePollFn = unsafe fn(*mut u8, &mut task::Context<'_>) -> Poll<Status>;

/// Factory function that constructs and performs the first poll of a type-erased inline hook future.
pub(crate) type InlineStartFn =
    fn(usize, usize, *mut u8, usize, &mut task::Context<'_>) -> InlineStartOutcome;

/// Flat vector of static `(path, hook)` pairs scanned linearly when static route count is small.
pub(crate) type SmallStaticRoutes = Vec<(String, CompiledHook)>;

/// Flat vector indexed by route segment count holding `(pattern, hook)` buckets for fixed-length dynamic routes.
pub(crate) type CompiledPatternBuckets = Vec<Vec<(RoutePattern, CompiledHook)>>;

/// Flat vector holding `(min_segment_count, pattern, hook)` entries for tail-regex routes.
pub(crate) type CompiledTailRegexRoutes = Vec<(usize, RoutePattern, CompiledHook)>;
