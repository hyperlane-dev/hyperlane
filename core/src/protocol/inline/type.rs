use super::*;

/// Function pointer that polls a type-erased inline hook state stored in an inline slot.
pub(crate) type InlinePollFn = unsafe fn(*mut u8, &mut task::Context<'_>) -> Poll<Status>;

/// Function-pointer pair resuming and dropping an active suspended inline hook future.
pub(crate) type PendingInlineEntry = (InlinePollFn, unsafe fn(*mut u8));

/// Factory function that constructs and performs the first poll of a type-erased inline hook future.
pub(crate) type InlineStartFn =
    fn(usize, usize, *mut u8, usize, &mut task::Context<'_>) -> InlineStartOutcome;

/// Synchronous zero-future fast-path entrypoint registered alongside [`InlineStartFn`].
pub(crate) type InlineSyncFn = fn(&mut Stream, &mut Context) -> Option<Status>;

/// Registry entry pairing an inline hook starter with its synchronous zero-future fast path.
pub(crate) type InlineHookEntry = (InlineStartFn, InlineSyncFn);

/// Flat vector of static `(path, hook)` pairs scanned linearly when static route count is small.
pub(crate) type SmallStaticRoutes = Vec<(String, CompiledHook)>;

/// Flat vector indexed by route segment count holding compiled segment tries.
pub(crate) type CompiledRouteTries = Vec<RouteTrie>;

/// Flat vector holding `(min_segment_count, pattern, hook)` entries for tail-regex routes.
pub(crate) type CompiledTailRegexRoutes = Vec<(usize, RoutePattern, CompiledHook)>;
