use super::*;

/// Factory for creating `Arc<RwLock<T>>` wrappers.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ArcRwLockFactory;
