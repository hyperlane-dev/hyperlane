use super::*;

/// A trait for types that can be used as broadcast identifiers.
///
/// Types implementing this trait must be convertible to a string,
/// be partially orderable, and be cloneable.
pub trait BroadcastTypeTrait: ToString + PartialOrd + Clone {
    /// Returns a direct borrowed string view when this identifier is already UTF-8 text.
    ///
    /// # Returns
    ///
    /// - `Option<&str>` - Direct borrowed slice, or `None` for non-string identifier types.
    #[doc(hidden)]
    #[inline(always)]
    fn as_broadcast_str(&self) -> Option<&str> {
        None
    }

    /// Writes UTF-8 identifier bytes directly into `buf` without `fmt::Write` dispatch or allocation.
    ///
    /// # Arguments
    ///
    /// - `&mut [u8]` - Destination UTF-8 byte buffer.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Number of valid UTF-8 bytes written, or `None` to fall back to [`Self::write_broadcast_key`].
    #[doc(hidden)]
    #[inline(always)]
    fn write_broadcast_bytes(&self, _buf: &mut [u8]) -> Option<usize> {
        None
    }

    /// Writes this identifier directly into `f` without intermediate `String` allocation.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[doc(hidden)]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        f.write_str(&self.to_string())
    }
}
