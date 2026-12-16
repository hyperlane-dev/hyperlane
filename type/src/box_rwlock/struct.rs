use super::*;

/// Factory for creating `Box<RwLock<T>>` wrappers.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BoxRwLockFactory;
