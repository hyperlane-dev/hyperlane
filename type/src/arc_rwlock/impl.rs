use super::*;

/// Static methods for [`ArcRwLockFactory`].
impl ArcRwLockFactory {
    /// Creates a new thread-safe reference-counted read-write lock.
    ///
    /// # Arguments
    ///
    /// - `T` - The data type to be wrapped.
    ///
    /// # Returns
    ///
    /// - `Arc<RwLock<T>>` - A new atomic reference-counted read-write lock.
    #[inline(always)]
    pub fn arc_rwlock<T>(data: T) -> Arc<RwLock<T>> {
        Arc::new(RwLock::new(data))
    }
}
