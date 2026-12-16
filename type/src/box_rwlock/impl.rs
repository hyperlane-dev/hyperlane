use super::*;

/// Static methods for [`BoxRwLockFactory`].
impl BoxRwLockFactory {
    /// Creates a new boxed read-write lock.
    ///
    /// # Arguments
    ///
    /// - `T` - The data type to be wrapped.
    ///
    /// # Returns
    ///
    /// - `Box<RwLock<T>>` - A new boxed read-write lock.
    #[inline(always)]
    pub fn box_rwlock<T>(data: T) -> Box<RwLock<T>> {
        Box::new(RwLock::new(data))
    }
}
