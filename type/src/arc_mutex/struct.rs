use super::*;

/// Factory for creating `Arc<Mutex<T>>` wrappers.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ArcMutexFactory;
