use super::*;

/// Global mapping from [`Hook::factory`] handler pointers to their inline dispatch entries.
pub(crate) static INLINE_HOOK_REGISTRY: OnceLock<sync::RwLock<HashMap<usize, InlineHookEntry>>> =
    OnceLock::new();
