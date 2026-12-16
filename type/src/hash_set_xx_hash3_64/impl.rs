use super::*;

/// Static methods for [`HashSetXxHash3_64Factory`].
impl HashSetXxHash3_64Factory {
    /// Creates a new `HashSetXxHash3_64` with the default hasher.
    ///
    /// The element type is fixed by the return type and must satisfy the `Eq`
    /// and `Hash` bounds.
    ///
    /// # Returns
    ///
    /// - `HashSetXxHash3_64<K>` - A new `HashSetXxHash3_64` instance.
    #[inline(always)]
    pub fn hash_set_xx_hash3_64<K>() -> HashSetXxHash3_64<K>
    where
        K: Eq + Hash,
    {
        HashSet::with_hasher(BuildHasherDefault::default())
    }
}
