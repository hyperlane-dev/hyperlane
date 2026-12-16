use super::*;

/// Static methods for [`ArcMutexFactory`].
impl ArcMutexFactory {
    /// Creates a new `Arc<Mutex<T>>` from the given data.
    ///
    /// # Arguments
    ///
    /// - `T` - The data to be wrapped in an `Arc<Mutex<T>>`.
    ///
    /// # Returns
    ///
    /// - `Arc<Mutex<T>>` - An `Arc<Mutex<T>>` containing the provided data.
    #[inline(always)]
    pub fn arc_mutex<T>(data: T) -> Arc<Mutex<T>> {
        Arc::new(Mutex::new(data))
    }
}
