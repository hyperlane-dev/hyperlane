use super::*;

/// Global mapping from [`Hook::factory`] handler pointers to their inline start functions.
pub(crate) static INLINE_HOOK_REGISTRY: OnceLock<sync::RwLock<HashMap<usize, InlineStartFn>>> =
    OnceLock::new();
