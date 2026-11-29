use super::*;

/// Implements `fmt::Write` for [`StackKeyWriter`].
impl Write for StackKeyWriter<'_> {
    /// Copies `s` into the underlying stack byte buffer when capacity permits.
    ///
    /// # Arguments
    ///
    /// - `&str` - UTF-8 chunk to append.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - `Ok(())` on success or `Err(fmt::Error)` on overflow.
    #[inline]
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let Self { buf, len } = self;
        let bytes: &[u8] = s.as_bytes();
        let next: usize = *len + bytes.len();
        if next > buf.len() {
            return Err(fmt::Error);
        }
        buf[*len..next].copy_from_slice(bytes);
        *len = next;
        Ok(())
    }
}

/// Allows `String` to be used as a broadcast identifier.
impl BroadcastTypeTrait for String {
    /// Returns the underlying string slice without formatting or allocation.
    ///
    /// # Returns
    ///
    /// - `Option<&str>` - Always `Some(self.as_str())`.
    #[inline(always)]
    fn as_broadcast_str(&self) -> Option<&str> {
        Some(self.as_str())
    }

    /// Writes the string slice directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        f.write_str(self)
    }
}

/// Allows string slices to be used as broadcast identifiers.
impl BroadcastTypeTrait for &str {
    /// Returns this string slice directly without formatting or allocation.
    ///
    /// # Returns
    ///
    /// - `Option<&str>` - Always `Some(self)`.
    #[inline(always)]
    fn as_broadcast_str(&self) -> Option<&str> {
        Some(self)
    }

    /// Writes the string slice directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        f.write_str(self)
    }
}

/// Allows `char` to be used as a broadcast identifier.
impl BroadcastTypeTrait for char {
    /// Encodes this `char` directly into `buf` without `fmt::Write`.
    ///
    /// # Arguments
    ///
    /// - `&mut [u8]` - Destination UTF-8 byte buffer.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Written byte count if it fits.
    #[inline(always)]
    fn write_broadcast_bytes(&self, buf: &mut [u8]) -> Option<usize> {
        write_char_utf8_bytes(*self, buf)
    }

    /// Writes this `char` directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        f.write_char(*self)
    }
}

/// Allows `bool` to be used as a broadcast identifier.
impl BroadcastTypeTrait for bool {
    /// Encodes this `bool` directly into `buf` without `fmt::Write`.
    ///
    /// # Arguments
    ///
    /// - `&mut [u8]` - Destination UTF-8 byte buffer.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Written byte count if it fits.
    #[inline(always)]
    fn write_broadcast_bytes(&self, buf: &mut [u8]) -> Option<usize> {
        write_bool_bytes(*self, buf)
    }

    /// Writes this `bool` directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        write!(f, "{self}")
    }
}

/// Allows `i8` to be used as a broadcast identifier.
impl BroadcastTypeTrait for i8 {
    /// Formats this integer directly into `buf` without `fmt::Write`.
    ///
    /// # Arguments
    ///
    /// - `&mut [u8]` - Destination UTF-8 byte buffer.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Written byte count if it fits.
    #[inline(always)]
    fn write_broadcast_bytes(&self, buf: &mut [u8]) -> Option<usize> {
        write_i64_decimal_bytes(i64::from(*self), buf)
    }

    /// Writes this integer directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        write!(f, "{self}")
    }
}

/// Allows `i16` to be used as a broadcast identifier.
impl BroadcastTypeTrait for i16 {
    /// Formats this integer directly into `buf` without `fmt::Write`.
    ///
    /// # Arguments
    ///
    /// - `&mut [u8]` - Destination UTF-8 byte buffer.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Written byte count if it fits.
    #[inline(always)]
    fn write_broadcast_bytes(&self, buf: &mut [u8]) -> Option<usize> {
        write_i64_decimal_bytes(i64::from(*self), buf)
    }

    /// Writes this integer directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        write!(f, "{self}")
    }
}

/// Allows `i32` to be used as a broadcast identifier.
impl BroadcastTypeTrait for i32 {
    /// Formats this integer directly into `buf` without `fmt::Write`.
    ///
    /// # Arguments
    ///
    /// - `&mut [u8]` - Destination UTF-8 byte buffer.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Written byte count if it fits.
    #[inline(always)]
    fn write_broadcast_bytes(&self, buf: &mut [u8]) -> Option<usize> {
        write_i64_decimal_bytes(i64::from(*self), buf)
    }

    /// Writes this integer directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        write!(f, "{self}")
    }
}

/// Allows `i64` to be used as a broadcast identifier.
impl BroadcastTypeTrait for i64 {
    /// Formats this integer directly into `buf` without `fmt::Write`.
    ///
    /// # Arguments
    ///
    /// - `&mut [u8]` - Destination UTF-8 byte buffer.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Written byte count if it fits.
    #[inline(always)]
    fn write_broadcast_bytes(&self, buf: &mut [u8]) -> Option<usize> {
        write_i64_decimal_bytes(*self, buf)
    }

    /// Writes this integer directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        write!(f, "{self}")
    }
}

/// Allows `i128` to be used as a broadcast identifier.
impl BroadcastTypeTrait for i128 {
    /// Formats this integer directly into `buf` without `fmt::Write`.
    ///
    /// # Arguments
    ///
    /// - `&mut [u8]` - Destination UTF-8 byte buffer.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Written byte count if it fits.
    #[inline(always)]
    fn write_broadcast_bytes(&self, buf: &mut [u8]) -> Option<usize> {
        write_i128_decimal_bytes(*self, buf)
    }

    /// Writes this integer directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        write!(f, "{self}")
    }
}

/// Allows `isize` to be used as a broadcast identifier.
impl BroadcastTypeTrait for isize {
    /// Formats this integer directly into `buf` without `fmt::Write`.
    ///
    /// # Arguments
    ///
    /// - `&mut [u8]` - Destination UTF-8 byte buffer.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Written byte count if it fits.
    #[inline(always)]
    fn write_broadcast_bytes(&self, buf: &mut [u8]) -> Option<usize> {
        write_i64_decimal_bytes(*self as i64, buf)
    }

    /// Writes this integer directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        write!(f, "{self}")
    }
}

/// Allows `u8` to be used as a broadcast identifier.
impl BroadcastTypeTrait for u8 {
    /// Formats this integer directly into `buf` without `fmt::Write`.
    ///
    /// # Arguments
    ///
    /// - `&mut [u8]` - Destination UTF-8 byte buffer.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Written byte count if it fits.
    #[inline(always)]
    fn write_broadcast_bytes(&self, buf: &mut [u8]) -> Option<usize> {
        write_u64_decimal_bytes(u64::from(*self), buf)
    }

    /// Writes this integer directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        write!(f, "{self}")
    }
}

/// Allows `u16` to be used as a broadcast identifier.
impl BroadcastTypeTrait for u16 {
    /// Formats this integer directly into `buf` without `fmt::Write`.
    ///
    /// # Arguments
    ///
    /// - `&mut [u8]` - Destination UTF-8 byte buffer.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Written byte count if it fits.
    #[inline(always)]
    fn write_broadcast_bytes(&self, buf: &mut [u8]) -> Option<usize> {
        write_u64_decimal_bytes(u64::from(*self), buf)
    }

    /// Writes this integer directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        write!(f, "{self}")
    }
}

/// Allows `u32` to be used as a broadcast identifier.
impl BroadcastTypeTrait for u32 {
    /// Formats this integer directly into `buf` without `fmt::Write`.
    ///
    /// # Arguments
    ///
    /// - `&mut [u8]` - Destination UTF-8 byte buffer.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Written byte count if it fits.
    #[inline(always)]
    fn write_broadcast_bytes(&self, buf: &mut [u8]) -> Option<usize> {
        write_u64_decimal_bytes(u64::from(*self), buf)
    }

    /// Writes this integer directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        write!(f, "{self}")
    }
}

/// Allows `u64` to be used as a broadcast identifier.
impl BroadcastTypeTrait for u64 {
    /// Formats this integer directly into `buf` without `fmt::Write`.
    ///
    /// # Arguments
    ///
    /// - `&mut [u8]` - Destination UTF-8 byte buffer.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Written byte count if it fits.
    #[inline(always)]
    fn write_broadcast_bytes(&self, buf: &mut [u8]) -> Option<usize> {
        write_u64_decimal_bytes(*self, buf)
    }

    /// Writes this integer directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        write!(f, "{self}")
    }
}

/// Allows `u128` to be used as a broadcast identifier.
impl BroadcastTypeTrait for u128 {
    /// Formats this integer directly into `buf` without `fmt::Write`.
    ///
    /// # Arguments
    ///
    /// - `&mut [u8]` - Destination UTF-8 byte buffer.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Written byte count if it fits.
    #[inline(always)]
    fn write_broadcast_bytes(&self, buf: &mut [u8]) -> Option<usize> {
        write_u128_decimal_bytes(*self, buf)
    }

    /// Writes this integer directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        write!(f, "{self}")
    }
}

/// Allows `usize` to be used as a broadcast identifier.
impl BroadcastTypeTrait for usize {
    /// Formats this integer directly into `buf` without `fmt::Write`.
    ///
    /// # Arguments
    ///
    /// - `&mut [u8]` - Destination UTF-8 byte buffer.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Written byte count if it fits.
    #[inline(always)]
    fn write_broadcast_bytes(&self, buf: &mut [u8]) -> Option<usize> {
        write_u64_decimal_bytes(*self as u64, buf)
    }

    /// Writes this integer directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        write!(f, "{self}")
    }
}

/// Allows `f32` to be used as a broadcast identifier.
impl BroadcastTypeTrait for f32 {
    /// Writes this float directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        write!(f, "{self}")
    }
}

/// Allows `f64` to be used as a broadcast identifier.
impl BroadcastTypeTrait for f64 {
    /// Writes this float directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        write!(f, "{self}")
    }
}

/// Allows `IpAddr` to be used as a broadcast identifier.
impl BroadcastTypeTrait for IpAddr {
    /// Writes this IP address directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        write!(f, "{self}")
    }
}

/// Allows `Ipv4Addr` to be used as a broadcast identifier.
impl BroadcastTypeTrait for Ipv4Addr {
    /// Writes this IPv4 address directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        write!(f, "{self}")
    }
}

/// Allows `Ipv6Addr` to be used as a broadcast identifier.
impl BroadcastTypeTrait for Ipv6Addr {
    /// Writes this IPv6 address directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        write!(f, "{self}")
    }
}

/// Allows `SocketAddr` to be used as a broadcast identifier.
impl BroadcastTypeTrait for SocketAddr {
    /// Writes this socket address directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        write!(f, "{self}")
    }
}

/// Allows `NonZeroU8` to be used as a broadcast identifier.
impl BroadcastTypeTrait for NonZeroU8 {
    /// Formats this non-zero integer directly into `buf` without `fmt::Write`.
    ///
    /// # Arguments
    ///
    /// - `&mut [u8]` - Destination UTF-8 byte buffer.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Written byte count if it fits.
    #[inline(always)]
    fn write_broadcast_bytes(&self, buf: &mut [u8]) -> Option<usize> {
        write_u64_decimal_bytes(u64::from(self.get()), buf)
    }

    /// Writes this non-zero integer directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        write!(f, "{self}")
    }
}

/// Allows `NonZeroU16` to be used as a broadcast identifier.
impl BroadcastTypeTrait for NonZeroU16 {
    /// Formats this non-zero integer directly into `buf` without `fmt::Write`.
    ///
    /// # Arguments
    ///
    /// - `&mut [u8]` - Destination UTF-8 byte buffer.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Written byte count if it fits.
    #[inline(always)]
    fn write_broadcast_bytes(&self, buf: &mut [u8]) -> Option<usize> {
        write_u64_decimal_bytes(u64::from(self.get()), buf)
    }

    /// Writes this non-zero integer directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        write!(f, "{self}")
    }
}

/// Allows `NonZeroU32` to be used as a broadcast identifier.
impl BroadcastTypeTrait for NonZeroU32 {
    /// Formats this non-zero integer directly into `buf` without `fmt::Write`.
    ///
    /// # Arguments
    ///
    /// - `&mut [u8]` - Destination UTF-8 byte buffer.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Written byte count if it fits.
    #[inline(always)]
    fn write_broadcast_bytes(&self, buf: &mut [u8]) -> Option<usize> {
        write_u64_decimal_bytes(u64::from(self.get()), buf)
    }

    /// Writes this non-zero integer directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        write!(f, "{self}")
    }
}

/// Allows `NonZeroU64` to be used as a broadcast identifier.
impl BroadcastTypeTrait for NonZeroU64 {
    /// Formats this non-zero integer directly into `buf` without `fmt::Write`.
    ///
    /// # Arguments
    ///
    /// - `&mut [u8]` - Destination UTF-8 byte buffer.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Written byte count if it fits.
    #[inline(always)]
    fn write_broadcast_bytes(&self, buf: &mut [u8]) -> Option<usize> {
        write_u64_decimal_bytes(self.get(), buf)
    }

    /// Writes this non-zero integer directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        write!(f, "{self}")
    }
}

/// Allows `NonZeroU128` to be used as a broadcast identifier.
impl BroadcastTypeTrait for NonZeroU128 {
    /// Formats this non-zero integer directly into `buf` without `fmt::Write`.
    ///
    /// # Arguments
    ///
    /// - `&mut [u8]` - Destination UTF-8 byte buffer.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Written byte count if it fits.
    #[inline(always)]
    fn write_broadcast_bytes(&self, buf: &mut [u8]) -> Option<usize> {
        write_u128_decimal_bytes(self.get(), buf)
    }

    /// Writes this non-zero integer directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        write!(f, "{self}")
    }
}

/// Allows `NonZeroUsize` to be used as a broadcast identifier.
impl BroadcastTypeTrait for NonZeroUsize {
    /// Formats this non-zero integer directly into `buf` without `fmt::Write`.
    ///
    /// # Arguments
    ///
    /// - `&mut [u8]` - Destination UTF-8 byte buffer.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Written byte count if it fits.
    #[inline(always)]
    fn write_broadcast_bytes(&self, buf: &mut [u8]) -> Option<usize> {
        write_u64_decimal_bytes(self.get() as u64, buf)
    }

    /// Writes this non-zero integer directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        write!(f, "{self}")
    }
}

/// Allows `NonZeroI8` to be used as a broadcast identifier.
impl BroadcastTypeTrait for NonZeroI8 {
    /// Formats this non-zero integer directly into `buf` without `fmt::Write`.
    ///
    /// # Arguments
    ///
    /// - `&mut [u8]` - Destination UTF-8 byte buffer.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Written byte count if it fits.
    #[inline(always)]
    fn write_broadcast_bytes(&self, buf: &mut [u8]) -> Option<usize> {
        write_i64_decimal_bytes(i64::from(self.get()), buf)
    }

    /// Writes this non-zero integer directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        write!(f, "{self}")
    }
}

/// Allows `NonZeroI16` to be used as a broadcast identifier.
impl BroadcastTypeTrait for NonZeroI16 {
    /// Formats this non-zero integer directly into `buf` without `fmt::Write`.
    ///
    /// # Arguments
    ///
    /// - `&mut [u8]` - Destination UTF-8 byte buffer.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Written byte count if it fits.
    #[inline(always)]
    fn write_broadcast_bytes(&self, buf: &mut [u8]) -> Option<usize> {
        write_i64_decimal_bytes(i64::from(self.get()), buf)
    }

    /// Writes this non-zero integer directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        write!(f, "{self}")
    }
}

/// Allows `NonZeroI32` to be used as a broadcast identifier.
impl BroadcastTypeTrait for NonZeroI32 {
    /// Formats this non-zero integer directly into `buf` without `fmt::Write`.
    ///
    /// # Arguments
    ///
    /// - `&mut [u8]` - Destination UTF-8 byte buffer.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Written byte count if it fits.
    #[inline(always)]
    fn write_broadcast_bytes(&self, buf: &mut [u8]) -> Option<usize> {
        write_i64_decimal_bytes(i64::from(self.get()), buf)
    }

    /// Writes this non-zero integer directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        write!(f, "{self}")
    }
}

/// Allows `NonZeroI64` to be used as a broadcast identifier.
impl BroadcastTypeTrait for NonZeroI64 {
    /// Formats this non-zero integer directly into `buf` without `fmt::Write`.
    ///
    /// # Arguments
    ///
    /// - `&mut [u8]` - Destination UTF-8 byte buffer.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Written byte count if it fits.
    #[inline(always)]
    fn write_broadcast_bytes(&self, buf: &mut [u8]) -> Option<usize> {
        write_i64_decimal_bytes(self.get(), buf)
    }

    /// Writes this non-zero integer directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        write!(f, "{self}")
    }
}

/// Allows `NonZeroI128` to be used as a broadcast identifier.
impl BroadcastTypeTrait for NonZeroI128 {
    /// Formats this non-zero integer directly into `buf` without `fmt::Write`.
    ///
    /// # Arguments
    ///
    /// - `&mut [u8]` - Destination UTF-8 byte buffer.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Written byte count if it fits.
    #[inline(always)]
    fn write_broadcast_bytes(&self, buf: &mut [u8]) -> Option<usize> {
        write_i128_decimal_bytes(self.get(), buf)
    }

    /// Writes this non-zero integer directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        write!(f, "{self}")
    }
}

/// Allows `NonZeroIsize` to be used as a broadcast identifier.
impl BroadcastTypeTrait for NonZeroIsize {
    /// Formats this non-zero integer directly into `buf` without `fmt::Write`.
    ///
    /// # Arguments
    ///
    /// - `&mut [u8]` - Destination UTF-8 byte buffer.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Written byte count if it fits.
    #[inline(always)]
    fn write_broadcast_bytes(&self, buf: &mut [u8]) -> Option<usize> {
        write_i64_decimal_bytes(self.get() as i64, buf)
    }

    /// Writes this non-zero integer directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        write!(f, "{self}")
    }
}

/// Allows `Infallible` to be used as a broadcast identifier.
impl BroadcastTypeTrait for Infallible {}

/// Allows references to `String` to be used as broadcast identifiers.
impl BroadcastTypeTrait for &String {
    /// Returns the referenced string slice directly without formatting or allocation.
    ///
    /// # Returns
    ///
    /// - `Option<&str>` - Always `Some(self.as_str())`.
    #[inline(always)]
    fn as_broadcast_str(&self) -> Option<&str> {
        Some(self.as_str())
    }

    /// Writes the referenced string directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        f.write_str(self)
    }
}

/// Allows double references to string slices to be used as broadcast identifiers.
impl BroadcastTypeTrait for &&str {
    /// Returns the referenced string slice directly without formatting or allocation.
    ///
    /// # Returns
    ///
    /// - `Option<&str>` - Always `Some(self)`.
    #[inline(always)]
    fn as_broadcast_str(&self) -> Option<&str> {
        Some(self)
    }

    /// Writes the referenced string slice directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        f.write_str(self)
    }
}

/// Allows references to `char` to be used as broadcast identifiers.
impl BroadcastTypeTrait for &char {
    /// Encodes the referenced `char` directly into `buf` without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut [u8]` - Destination UTF-8 byte buffer.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Written byte count if it fits.
    #[inline(always)]
    fn write_broadcast_bytes(&self, buf: &mut [u8]) -> Option<usize> {
        (**self).write_broadcast_bytes(buf)
    }

    /// Writes the referenced `char` directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        (**self).write_broadcast_key(f)
    }
}

/// Allows references to `bool` to be used as broadcast identifiers.
impl BroadcastTypeTrait for &bool {
    /// Encodes the referenced `bool` directly into `buf` without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut [u8]` - Destination UTF-8 byte buffer.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Written byte count if it fits.
    #[inline(always)]
    fn write_broadcast_bytes(&self, buf: &mut [u8]) -> Option<usize> {
        (**self).write_broadcast_bytes(buf)
    }

    /// Writes the referenced `bool` directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        (**self).write_broadcast_key(f)
    }
}

/// Allows references to `i8` to be used as broadcast identifiers.
impl BroadcastTypeTrait for &i8 {
    /// Formats the referenced integer directly into `buf` without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut [u8]` - Destination UTF-8 byte buffer.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Written byte count if it fits.
    #[inline(always)]
    fn write_broadcast_bytes(&self, buf: &mut [u8]) -> Option<usize> {
        (**self).write_broadcast_bytes(buf)
    }

    /// Writes the referenced integer directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        (**self).write_broadcast_key(f)
    }
}

/// Allows references to `i16` to be used as broadcast identifiers.
impl BroadcastTypeTrait for &i16 {
    /// Formats the referenced integer directly into `buf` without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut [u8]` - Destination UTF-8 byte buffer.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Written byte count if it fits.
    #[inline(always)]
    fn write_broadcast_bytes(&self, buf: &mut [u8]) -> Option<usize> {
        (**self).write_broadcast_bytes(buf)
    }

    /// Writes the referenced integer directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        (**self).write_broadcast_key(f)
    }
}

/// Allows references to `i32` to be used as broadcast identifiers.
impl BroadcastTypeTrait for &i32 {
    /// Formats the referenced integer directly into `buf` without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut [u8]` - Destination UTF-8 byte buffer.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Written byte count if it fits.
    #[inline(always)]
    fn write_broadcast_bytes(&self, buf: &mut [u8]) -> Option<usize> {
        (**self).write_broadcast_bytes(buf)
    }

    /// Writes the referenced integer directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        (**self).write_broadcast_key(f)
    }
}

/// Allows references to `i64` to be used as broadcast identifiers.
impl BroadcastTypeTrait for &i64 {
    /// Formats the referenced integer directly into `buf` without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut [u8]` - Destination UTF-8 byte buffer.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Written byte count if it fits.
    #[inline(always)]
    fn write_broadcast_bytes(&self, buf: &mut [u8]) -> Option<usize> {
        (**self).write_broadcast_bytes(buf)
    }

    /// Writes the referenced integer directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        (**self).write_broadcast_key(f)
    }
}

/// Allows references to `i128` to be used as broadcast identifiers.
impl BroadcastTypeTrait for &i128 {
    /// Formats the referenced integer directly into `buf` without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut [u8]` - Destination UTF-8 byte buffer.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Written byte count if it fits.
    #[inline(always)]
    fn write_broadcast_bytes(&self, buf: &mut [u8]) -> Option<usize> {
        (**self).write_broadcast_bytes(buf)
    }

    /// Writes the referenced integer directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        (**self).write_broadcast_key(f)
    }
}

/// Allows references to `isize` to be used as broadcast identifiers.
impl BroadcastTypeTrait for &isize {
    /// Formats the referenced integer directly into `buf` without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut [u8]` - Destination UTF-8 byte buffer.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Written byte count if it fits.
    #[inline(always)]
    fn write_broadcast_bytes(&self, buf: &mut [u8]) -> Option<usize> {
        (**self).write_broadcast_bytes(buf)
    }

    /// Writes the referenced integer directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        (**self).write_broadcast_key(f)
    }
}

/// Allows references to `u8` to be used as broadcast identifiers.
impl BroadcastTypeTrait for &u8 {
    /// Formats the referenced integer directly into `buf` without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut [u8]` - Destination UTF-8 byte buffer.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Written byte count if it fits.
    #[inline(always)]
    fn write_broadcast_bytes(&self, buf: &mut [u8]) -> Option<usize> {
        (**self).write_broadcast_bytes(buf)
    }

    /// Writes the referenced integer directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        (**self).write_broadcast_key(f)
    }
}

/// Allows references to `u16` to be used as broadcast identifiers.
impl BroadcastTypeTrait for &u16 {
    /// Formats the referenced integer directly into `buf` without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut [u8]` - Destination UTF-8 byte buffer.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Written byte count if it fits.
    #[inline(always)]
    fn write_broadcast_bytes(&self, buf: &mut [u8]) -> Option<usize> {
        (**self).write_broadcast_bytes(buf)
    }

    /// Writes the referenced integer directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        (**self).write_broadcast_key(f)
    }
}

/// Allows references to `u32` to be used as broadcast identifiers.
impl BroadcastTypeTrait for &u32 {
    /// Formats the referenced integer directly into `buf` without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut [u8]` - Destination UTF-8 byte buffer.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Written byte count if it fits.
    #[inline(always)]
    fn write_broadcast_bytes(&self, buf: &mut [u8]) -> Option<usize> {
        (**self).write_broadcast_bytes(buf)
    }

    /// Writes the referenced integer directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        (**self).write_broadcast_key(f)
    }
}

/// Implements `BroadcastTypeTrait` for `&u64`.
impl BroadcastTypeTrait for &u64 {
    /// Formats the referenced integer directly into `buf` without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut [u8]` - Destination UTF-8 byte buffer.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Written byte count if it fits.
    #[inline(always)]
    fn write_broadcast_bytes(&self, buf: &mut [u8]) -> Option<usize> {
        (**self).write_broadcast_bytes(buf)
    }

    /// Writes the referenced integer directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        (**self).write_broadcast_key(f)
    }
}

/// Implements `BroadcastTypeTrait` for `&u128`.
impl BroadcastTypeTrait for &u128 {
    /// Formats the referenced integer directly into `buf` without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut [u8]` - Destination UTF-8 byte buffer.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Written byte count if it fits.
    #[inline(always)]
    fn write_broadcast_bytes(&self, buf: &mut [u8]) -> Option<usize> {
        (**self).write_broadcast_bytes(buf)
    }

    /// Writes the referenced integer directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        (**self).write_broadcast_key(f)
    }
}

/// Implements `BroadcastTypeTrait` for `&usize`.
impl BroadcastTypeTrait for &usize {
    /// Formats the referenced integer directly into `buf` without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut [u8]` - Destination UTF-8 byte buffer.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Written byte count if it fits.
    #[inline(always)]
    fn write_broadcast_bytes(&self, buf: &mut [u8]) -> Option<usize> {
        (**self).write_broadcast_bytes(buf)
    }

    /// Writes the referenced integer directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        (**self).write_broadcast_key(f)
    }
}

/// Implements `BroadcastTypeTrait` for `&f32`.
impl BroadcastTypeTrait for &f32 {
    /// Writes the referenced float directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        (**self).write_broadcast_key(f)
    }
}

/// Implements `BroadcastTypeTrait` for `&f64`.
impl BroadcastTypeTrait for &f64 {
    /// Writes the referenced float directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        (**self).write_broadcast_key(f)
    }
}

/// Implements `BroadcastTypeTrait` for `&IpAddr`.
impl BroadcastTypeTrait for &IpAddr {
    /// Writes the referenced IP address directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        (**self).write_broadcast_key(f)
    }
}

/// Implements `BroadcastTypeTrait` for `&Ipv4Addr`.
impl BroadcastTypeTrait for &Ipv4Addr {
    /// Writes the referenced IPv4 address directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        (**self).write_broadcast_key(f)
    }
}

/// Implements `BroadcastTypeTrait` for `&Ipv6Addr`.
impl BroadcastTypeTrait for &Ipv6Addr {
    /// Writes the referenced IPv6 address directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        (**self).write_broadcast_key(f)
    }
}

/// Implements `BroadcastTypeTrait` for `&SocketAddr`.
impl BroadcastTypeTrait for &SocketAddr {
    /// Writes the referenced socket address directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        (**self).write_broadcast_key(f)
    }
}

/// Implements `BroadcastTypeTrait` for `&NonZeroU8`.
impl BroadcastTypeTrait for &NonZeroU8 {
    /// Formats the referenced non-zero integer directly into `buf` without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut [u8]` - Destination UTF-8 byte buffer.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Written byte count if it fits.
    #[inline(always)]
    fn write_broadcast_bytes(&self, buf: &mut [u8]) -> Option<usize> {
        (**self).write_broadcast_bytes(buf)
    }

    /// Writes the referenced non-zero integer directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        (**self).write_broadcast_key(f)
    }
}

/// Implements `BroadcastTypeTrait` for `&NonZeroU16`.
impl BroadcastTypeTrait for &NonZeroU16 {
    /// Formats the referenced non-zero integer directly into `buf` without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut [u8]` - Destination UTF-8 byte buffer.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Written byte count if it fits.
    #[inline(always)]
    fn write_broadcast_bytes(&self, buf: &mut [u8]) -> Option<usize> {
        (**self).write_broadcast_bytes(buf)
    }

    /// Writes the referenced non-zero integer directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        (**self).write_broadcast_key(f)
    }
}

/// Implements `BroadcastTypeTrait` for `&NonZeroU32`.
impl BroadcastTypeTrait for &NonZeroU32 {
    /// Formats the referenced non-zero integer directly into `buf` without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut [u8]` - Destination UTF-8 byte buffer.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Written byte count if it fits.
    #[inline(always)]
    fn write_broadcast_bytes(&self, buf: &mut [u8]) -> Option<usize> {
        (**self).write_broadcast_bytes(buf)
    }

    /// Writes the referenced non-zero integer directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        (**self).write_broadcast_key(f)
    }
}

/// Implements `BroadcastTypeTrait` for `&NonZeroU64`.
impl BroadcastTypeTrait for &NonZeroU64 {
    /// Formats the referenced non-zero integer directly into `buf` without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut [u8]` - Destination UTF-8 byte buffer.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Written byte count if it fits.
    #[inline(always)]
    fn write_broadcast_bytes(&self, buf: &mut [u8]) -> Option<usize> {
        (**self).write_broadcast_bytes(buf)
    }

    /// Writes the referenced non-zero integer directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        (**self).write_broadcast_key(f)
    }
}

/// Implements `BroadcastTypeTrait` for `&NonZeroU128`.
impl BroadcastTypeTrait for &NonZeroU128 {
    /// Formats the referenced non-zero integer directly into `buf` without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut [u8]` - Destination UTF-8 byte buffer.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Written byte count if it fits.
    #[inline(always)]
    fn write_broadcast_bytes(&self, buf: &mut [u8]) -> Option<usize> {
        (**self).write_broadcast_bytes(buf)
    }

    /// Writes the referenced non-zero integer directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        (**self).write_broadcast_key(f)
    }
}

/// Implements `BroadcastTypeTrait` for `&NonZeroUsize`.
impl BroadcastTypeTrait for &NonZeroUsize {
    /// Formats the referenced non-zero integer directly into `buf` without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut [u8]` - Destination UTF-8 byte buffer.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Written byte count if it fits.
    #[inline(always)]
    fn write_broadcast_bytes(&self, buf: &mut [u8]) -> Option<usize> {
        (**self).write_broadcast_bytes(buf)
    }

    /// Writes the referenced non-zero integer directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        (**self).write_broadcast_key(f)
    }
}

/// Implements `BroadcastTypeTrait` for `&NonZeroI8`.
impl BroadcastTypeTrait for &NonZeroI8 {
    /// Formats the referenced non-zero integer directly into `buf` without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut [u8]` - Destination UTF-8 byte buffer.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Written byte count if it fits.
    #[inline(always)]
    fn write_broadcast_bytes(&self, buf: &mut [u8]) -> Option<usize> {
        (**self).write_broadcast_bytes(buf)
    }

    /// Writes the referenced non-zero integer directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        (**self).write_broadcast_key(f)
    }
}

/// Implements `BroadcastTypeTrait` for `&NonZeroI16`.
impl BroadcastTypeTrait for &NonZeroI16 {
    /// Formats the referenced non-zero integer directly into `buf` without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut [u8]` - Destination UTF-8 byte buffer.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Written byte count if it fits.
    #[inline(always)]
    fn write_broadcast_bytes(&self, buf: &mut [u8]) -> Option<usize> {
        (**self).write_broadcast_bytes(buf)
    }

    /// Writes the referenced non-zero integer directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        (**self).write_broadcast_key(f)
    }
}

/// Implements `BroadcastTypeTrait` for `&NonZeroI32`.
impl BroadcastTypeTrait for &NonZeroI32 {
    /// Formats the referenced non-zero integer directly into `buf` without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut [u8]` - Destination UTF-8 byte buffer.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Written byte count if it fits.
    #[inline(always)]
    fn write_broadcast_bytes(&self, buf: &mut [u8]) -> Option<usize> {
        (**self).write_broadcast_bytes(buf)
    }

    /// Writes the referenced non-zero integer directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        (**self).write_broadcast_key(f)
    }
}

/// Implements `BroadcastTypeTrait` for `&NonZeroI64`.
impl BroadcastTypeTrait for &NonZeroI64 {
    /// Formats the referenced non-zero integer directly into `buf` without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut [u8]` - Destination UTF-8 byte buffer.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Written byte count if it fits.
    #[inline(always)]
    fn write_broadcast_bytes(&self, buf: &mut [u8]) -> Option<usize> {
        (**self).write_broadcast_bytes(buf)
    }

    /// Writes the referenced non-zero integer directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        (**self).write_broadcast_key(f)
    }
}

/// Implements `BroadcastTypeTrait` for `&NonZeroI128`.
impl BroadcastTypeTrait for &NonZeroI128 {
    /// Formats the referenced non-zero integer directly into `buf` without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut [u8]` - Destination UTF-8 byte buffer.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Written byte count if it fits.
    #[inline(always)]
    fn write_broadcast_bytes(&self, buf: &mut [u8]) -> Option<usize> {
        (**self).write_broadcast_bytes(buf)
    }

    /// Writes the referenced non-zero integer directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        (**self).write_broadcast_key(f)
    }
}

/// Implements `BroadcastTypeTrait` for `&NonZeroIsize`.
impl BroadcastTypeTrait for &NonZeroIsize {
    /// Formats the referenced non-zero integer directly into `buf` without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut [u8]` - Destination UTF-8 byte buffer.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Written byte count if it fits.
    #[inline(always)]
    fn write_broadcast_bytes(&self, buf: &mut [u8]) -> Option<usize> {
        (**self).write_broadcast_bytes(buf)
    }

    /// Writes the referenced non-zero integer directly without allocating.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn Write` - Destination formatting writer.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    #[inline]
    fn write_broadcast_key(&self, f: &mut dyn Write) -> fmt::Result {
        (**self).write_broadcast_key(f)
    }
}

/// Implements `BroadcastTypeTrait` for `&Infallible`.
impl BroadcastTypeTrait for &Infallible {}

/// Implements the `Default` trait for `BroadcastType`.
///
/// The default value is `BroadcastType::Unknown`.
///
/// # Type Parameters
///
/// - `BroadcastTypeTrait`: The type parameter for `BroadcastType`, which must implement `BroadcastTypeTrait`.
impl<B> Default for BroadcastType<B>
where
    B: BroadcastTypeTrait,
{
    /// Returns the default `BroadcastType`, which is `BroadcastType::Unknown`.
    #[inline(always)]
    fn default() -> Self {
        BroadcastType::Unknown
    }
}

impl<B> BroadcastType<B>
where
    B: BroadcastTypeTrait,
{
    /// Slow-path formatter handling non-string identifiers or keys exceeding [`STACK_KEY_BUF_LEN`].
    ///
    /// # Arguments
    ///
    /// - `F` - Closure receiving the formatted room key.
    ///
    /// # Returns
    ///
    /// - `R` - Value returned by `op`.
    #[cold]
    #[inline(never)]
    fn with_key_slow<R, F>(&self, op: F) -> R
    where
        F: FnOnce(&str) -> R,
    {
        match self {
            BroadcastType::PointToPoint(key1, key2) => {
                let (first_key, second_key): (&B, &B) = if key1 <= key2 {
                    (key1, key2)
                } else {
                    (key2, key1)
                };
                let mut stack: [u8; STACK_KEY_BUF_LEN] = [0u8; STACK_KEY_BUF_LEN];
                let mut writer: StackKeyWriter<'_> = StackKeyWriter {
                    buf: &mut stack,
                    len: 0,
                };
                let fits: bool = writer.write_str(POINT_TO_POINT_PREFIX).is_ok()
                    && first_key.write_broadcast_key(&mut writer).is_ok()
                    && writer.write_char('-').is_ok()
                    && second_key.write_broadcast_key(&mut writer).is_ok();
                if fits {
                    let written: usize = writer.len;
                    if let Ok(key) = from_utf8(&stack[..written]) {
                        return op(key);
                    }
                }
                let mut key: String = String::with_capacity(STACK_KEY_BUF_LEN * 2);
                key.push_str(POINT_TO_POINT_PREFIX);
                let _: fmt::Result = first_key.write_broadcast_key(&mut key);
                key.push('-');
                let _: fmt::Result = second_key.write_broadcast_key(&mut key);
                op(&key)
            }
            BroadcastType::PointToGroup(group_key) => {
                let mut stack: [u8; STACK_KEY_BUF_LEN] = [0u8; STACK_KEY_BUF_LEN];
                let mut writer: StackKeyWriter<'_> = StackKeyWriter {
                    buf: &mut stack,
                    len: 0,
                };
                let fits: bool = writer.write_str(POINT_TO_GROUP_PREFIX).is_ok()
                    && group_key.write_broadcast_key(&mut writer).is_ok();
                if fits {
                    let written: usize = writer.len;
                    if let Ok(key) = from_utf8(&stack[..written]) {
                        return op(key);
                    }
                }
                let mut key: String = String::with_capacity(STACK_KEY_BUF_LEN * 2);
                key.push_str(POINT_TO_GROUP_PREFIX);
                let _: fmt::Result = group_key.write_broadcast_key(&mut key);
                op(&key)
            }
            BroadcastType::Unknown => op(EMPTY_STR),
        }
    }

    /// Formats this broadcast type's key into a stack buffer when it fits and passes the `&str` to `op`.
    ///
    /// # Arguments
    ///
    /// - `F` - Closure receiving the borrowed formatted room key.
    ///
    /// # Returns
    ///
    /// - `R` - Value returned by `op`.
    #[inline(always)]
    pub(crate) fn with_key<R, F>(&self, op: F) -> R
    where
        F: FnOnce(&str) -> R,
    {
        match self {
            BroadcastType::PointToGroup(group_key) => {
                let prefix: &[u8] = POINT_TO_GROUP_PREFIX.as_bytes();
                let p_len: usize = prefix.len();
                let mut stack: [u8; STACK_KEY_BUF_LEN] = [0u8; STACK_KEY_BUF_LEN];
                if let Some(group_str) = group_key.as_broadcast_str() {
                    let group_bytes: &[u8] = group_str.as_bytes();
                    let total: usize = p_len + group_bytes.len();
                    if total <= STACK_KEY_BUF_LEN {
                        stack[..p_len].copy_from_slice(prefix);
                        stack[p_len..total].copy_from_slice(group_bytes);
                        if let Ok(key) = from_utf8(&stack[..total]) {
                            return op(key);
                        }
                    }
                } else if let Some(written) = group_key.write_broadcast_bytes(&mut stack[p_len..]) {
                    stack[..p_len].copy_from_slice(prefix);
                    if let Ok(key) = from_utf8(&stack[..p_len + written]) {
                        return op(key);
                    }
                }
                self.with_key_slow(op)
            }
            BroadcastType::PointToPoint(key1, key2) => {
                let (first_key, second_key): (&B, &B) = if key1 <= key2 {
                    (key1, key2)
                } else {
                    (key2, key1)
                };
                let prefix: &[u8] = POINT_TO_POINT_PREFIX.as_bytes();
                let p1: usize = prefix.len();
                let mut stack: [u8; STACK_KEY_BUF_LEN] = [0u8; STACK_KEY_BUF_LEN];
                if let (Some(first_str), Some(second_str)) =
                    (first_key.as_broadcast_str(), second_key.as_broadcast_str())
                {
                    let a: &[u8] = first_str.as_bytes();
                    let b: &[u8] = second_str.as_bytes();
                    let total: usize = p1 + a.len() + 1 + b.len();
                    if total <= STACK_KEY_BUF_LEN {
                        let p2: usize = p1 + a.len();
                        stack[..p1].copy_from_slice(prefix);
                        stack[p1..p2].copy_from_slice(a);
                        stack[p2] = BYTE_DASH;
                        stack[p2 + 1..total].copy_from_slice(b);
                        if let Ok(key) = from_utf8(&stack[..total]) {
                            return op(key);
                        }
                    }
                } else if let Some(w1) = first_key.write_broadcast_bytes(&mut stack[p1..]) {
                    let p2: usize = p1 + w1;
                    if p2 + 1 < STACK_KEY_BUF_LEN
                        && let Some(w2) = second_key.write_broadcast_bytes(&mut stack[p2 + 1..])
                    {
                        stack[..p1].copy_from_slice(prefix);
                        stack[p2] = BYTE_DASH;
                        if let Ok(key) = from_utf8(&stack[..p2 + 1 + w2]) {
                            return op(key);
                        }
                    }
                }
                self.with_key_slow(op)
            }
            BroadcastType::Unknown => op(EMPTY_STR),
        }
    }

    /// Generates a unique key string for a given broadcast type.
    ///
    /// For point-to-point types, the keys are sorted to ensure consistent key generation
    /// regardless of the order of the input keys.
    ///
    /// # Arguments
    ///
    /// - `BroadcastType<B>` - The broadcast type for which to generate the key.
    ///
    /// # Returns
    ///
    /// - `String` - The unique key string for the broadcast type.
    #[inline(always)]
    pub fn get_key(broadcast_type: BroadcastType<B>) -> String {
        broadcast_type.with_key(str::to_owned)
    }
}

impl<'a, B> WebSocketConfig<'a, B>
where
    B: BroadcastTypeTrait,
{
    /// Creates a new WebSocket configuration with the given context.
    ///
    /// # Arguments
    ///
    /// - `&'a mut Stream` - The stream object serving this WebSocket.
    /// - `&'a mut Context` - The context object to associate with the WebSocket.
    ///
    /// # Returns
    ///
    /// - `WebSocketConfig<B>` - A new WebSocket configuration instance.
    #[inline(always)]
    pub fn new(stream: &'a mut Stream, context: &'a mut Context) -> Self {
        Self {
            stream,
            context,
            capacity: DEFAULT_BROADCAST_SENDER_CAPACITY,
            broadcast_type: BroadcastType::default(),
            connected_hook: Hook::default_handler(),
            request_hook: Hook::default_handler(),
            sended_hook: Hook::default_handler(),
            closed_hook: Hook::default_handler(),
        }
    }

    /// Hands out the stream and the context together.
    ///
    /// The two borrows live in the same configuration, so they have to be
    /// taken together: a caller that wants to run a hook needs both, and the
    /// borrow checker will not let it take them one at a time.
    ///
    /// # Returns
    ///
    /// - `(&'a mut Stream, &'a mut Context)` - The stream and the context.
    #[inline(always)]
    pub fn take_parts(self) -> (&'a mut Stream, &'a mut Context) {
        // The destructuring pattern is the §17.13 escape hatch: it is not
        // `self.field` access, and it hands out the two borrows together
        // with the lifetime the struct holds them under.
        let Self {
            stream, context, ..
        } = self;
        (stream, context)
    }
}

impl<'a, B> WebSocketConfig<'a, B>
where
    B: BroadcastTypeTrait,
{
    /// Sets the capacity for the broadcast sender.
    ///
    /// # Arguments
    ///
    /// - `Capacity` - The desired capacity.
    ///
    /// # Returns
    ///
    /// - `WebSocketConfig<B>` - The modified WebSocket configuration instance.
    #[inline(always)]
    pub fn set_capacity(mut self, capacity: Capacity) -> Self {
        self.capacity = capacity;
        self
    }

    /// Sets the context for the WebSocket connection.
    ///
    /// # Arguments
    ///
    /// - `&'a mut Context` - The context object to associate with the WebSocket.
    ///
    /// # Returns
    ///
    /// - `WebSocketConfig<B>` - The modified WebSocket configuration instance.
    #[inline(always)]
    pub fn set_context(mut self, context: &'a mut Context) -> Self {
        self.context = context;
        self
    }

    /// Sets the broadcast type for the WebSocket connection.
    ///
    /// # Arguments
    ///
    /// - `BroadcastType<B>` - The broadcast type to use for this WebSocket.
    ///
    /// # Returns
    ///
    /// - `WebSocketConfig<B>` - The modified WebSocket configuration instance.
    #[inline(always)]
    pub fn set_broadcast_type(mut self, broadcast_type: BroadcastType<B>) -> Self {
        self.broadcast_type = broadcast_type;
        self
    }

    /// Sets the connected hook handler.
    ///
    /// This hook is executed when the WebSocket connection is established.
    ///
    /// # Type Parameters
    ///
    /// - `S`: The hook type, which must implement `ServerHook`.
    ///
    /// # Returns
    ///
    /// The modified `WebSocketConfig` instance.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use hyperlane::{Context, ServerHook, Status, Stream};
    /// use hyperlane_plugin_websocket::WebSocketConfig;
    /// # use hyperlane::{RequestConfig, Transport, tokio};
    /// # use std::{io, net::SocketAddr, pin::Pin, task::{Context as TaskContext, Poll}};
    /// # use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};
    /// #
    /// # #[derive(Debug)]
    /// # struct MemoryTransport(DuplexStream);
    /// #
    /// # impl Transport for MemoryTransport {
    /// #     fn peer_addr(&self) -> io::Result<SocketAddr> {
    /// #         Err(io::ErrorKind::AddrNotAvailable.into())
    /// #     }
    /// #     fn local_addr(&self) -> io::Result<SocketAddr> {
    /// #         Err(io::ErrorKind::AddrNotAvailable.into())
    /// #     }
    /// # }
    /// #
    /// # impl AsyncRead for MemoryTransport {
    /// #     fn poll_read(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
    /// #         Pin::new(&mut self.0).poll_read(cx, buf)
    /// #     }
    /// # }
    /// #
    /// # impl AsyncWrite for MemoryTransport {
    /// #     fn poll_write(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
    /// #         Pin::new(&mut self.0).poll_write(cx, buf)
    /// #     }
    /// #     fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
    /// #         Pin::new(&mut self.0).poll_flush(cx)
    /// #     }
    /// #     fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
    /// #         Pin::new(&mut self.0).poll_shutdown(cx)
    /// #     }
    /// # }
    ///
    /// struct MyConnectedHook;
    ///
    /// impl ServerHook for MyConnectedHook {
    ///     async fn new(_stream: &mut Stream, _ctx: &mut Context) -> Self {
    ///         Self
    ///     }
    ///
    ///     async fn handle(self, _stream: &mut Stream, ctx: &mut Context) -> Status {
    ///         ctx.set_attribute("connected", true);
    ///         Status::Continue
    ///     }
    /// }
    ///
    /// # let (transport, _peer): (DuplexStream, DuplexStream) = tokio::io::duplex(64);
    /// # let mut stream: Stream = Stream::from_transport(MemoryTransport(transport), RequestConfig::default(), false);
    /// # let mut ctx: Context = Context::default();
    /// // Register the hook with the stream and context for this connection.
    /// let mut config: WebSocketConfig<'_, String> = WebSocketConfig::new(&mut stream, &mut ctx)
    ///     .set_connected_hook::<MyConnectedHook>();
    /// # let runtime: tokio::runtime::Runtime = tokio::runtime::Builder::new_current_thread().build().unwrap();
    /// # runtime.block_on(async {
    /// #     let hook = config.get_connected_hook().clone();
    /// #     let (stream, context) = config.take_parts();
    /// #     let status: Status = hook(stream, context).await;
    /// #     assert!(matches!(status, Status::Continue));
    /// #     assert!(context.get_attribute::<bool, _>("connected"));
    /// # });
    /// ```
    #[inline(always)]
    pub fn set_connected_hook<S>(mut self) -> Self
    where
        S: ServerHook,
    {
        self.connected_hook = Hook::factory::<S>();
        self
    }

    /// Sets the request hook handler.
    ///
    /// This hook is executed when a new request is received on the WebSocket.
    ///
    /// # Type Parameters
    ///
    /// - `S`: The hook type, which must implement `ServerHook`.
    ///
    /// # Returns
    ///
    /// The modified `WebSocketConfig` instance.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use hyperlane::{Context, ServerHook, Status, Stream};
    /// use hyperlane_plugin_websocket::WebSocketConfig;
    /// # use hyperlane::{RequestConfig, Transport, tokio};
    /// # use std::{io, net::SocketAddr, pin::Pin, task::{Context as TaskContext, Poll}};
    /// # use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};
    /// #
    /// # #[derive(Debug)]
    /// # struct MemoryTransport(DuplexStream);
    /// #
    /// # impl Transport for MemoryTransport {
    /// #     fn peer_addr(&self) -> io::Result<SocketAddr> {
    /// #         Err(io::ErrorKind::AddrNotAvailable.into())
    /// #     }
    /// #     fn local_addr(&self) -> io::Result<SocketAddr> {
    /// #         Err(io::ErrorKind::AddrNotAvailable.into())
    /// #     }
    /// # }
    /// #
    /// # impl AsyncRead for MemoryTransport {
    /// #     fn poll_read(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
    /// #         Pin::new(&mut self.0).poll_read(cx, buf)
    /// #     }
    /// # }
    /// #
    /// # impl AsyncWrite for MemoryTransport {
    /// #     fn poll_write(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
    /// #         Pin::new(&mut self.0).poll_write(cx, buf)
    /// #     }
    /// #     fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
    /// #         Pin::new(&mut self.0).poll_flush(cx)
    /// #     }
    /// #     fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
    /// #         Pin::new(&mut self.0).poll_shutdown(cx)
    /// #     }
    /// # }
    ///
    /// struct MyRequestHook;
    ///
    /// impl ServerHook for MyRequestHook {
    ///     async fn new(_stream: &mut Stream, _ctx: &mut Context) -> Self {
    ///         Self
    ///     }
    ///
    ///     async fn handle(self, _stream: &mut Stream, ctx: &mut Context) -> Status {
    ///         ctx.set_attribute("request_received", true);
    ///         Status::Continue
    ///     }
    /// }
    ///
    /// # let (transport, _peer): (DuplexStream, DuplexStream) = tokio::io::duplex(64);
    /// # let mut stream: Stream = Stream::from_transport(MemoryTransport(transport), RequestConfig::default(), false);
    /// # let mut ctx: Context = Context::default();
    /// // Register the hook with the stream and context for this connection.
    /// let mut config: WebSocketConfig<'_, String> = WebSocketConfig::new(&mut stream, &mut ctx)
    ///     .set_request_hook::<MyRequestHook>();
    /// # let runtime: tokio::runtime::Runtime = tokio::runtime::Builder::new_current_thread().build().unwrap();
    /// # runtime.block_on(async {
    /// #     let hook = config.get_request_hook().clone();
    /// #     let (stream, context) = config.take_parts();
    /// #     let status: Status = hook(stream, context).await;
    /// #     assert!(matches!(status, Status::Continue));
    /// #     assert!(context.get_attribute::<bool, _>("request_received"));
    /// # });
    /// ```
    #[inline(always)]
    pub fn set_request_hook<S>(mut self) -> Self
    where
        S: ServerHook,
    {
        self.request_hook = Hook::factory::<S>();
        self
    }

    /// Sets the sended hook handler.
    ///
    /// This hook is executed after a message has been successfully sent over the WebSocket.
    ///
    /// # Type Parameters
    ///
    /// - `S`: The hook type, which must implement `ServerHook`.
    ///
    /// # Returns
    ///
    /// The modified `WebSocketConfig` instance.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use hyperlane::{Context, ServerHook, Status, Stream};
    /// use hyperlane_plugin_websocket::WebSocketConfig;
    /// # use hyperlane::{RequestConfig, Transport, tokio};
    /// # use std::{io, net::SocketAddr, pin::Pin, task::{Context as TaskContext, Poll}};
    /// # use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};
    /// #
    /// # #[derive(Debug)]
    /// # struct MemoryTransport(DuplexStream);
    /// #
    /// # impl Transport for MemoryTransport {
    /// #     fn peer_addr(&self) -> io::Result<SocketAddr> {
    /// #         Err(io::ErrorKind::AddrNotAvailable.into())
    /// #     }
    /// #     fn local_addr(&self) -> io::Result<SocketAddr> {
    /// #         Err(io::ErrorKind::AddrNotAvailable.into())
    /// #     }
    /// # }
    /// #
    /// # impl AsyncRead for MemoryTransport {
    /// #     fn poll_read(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
    /// #         Pin::new(&mut self.0).poll_read(cx, buf)
    /// #     }
    /// # }
    /// #
    /// # impl AsyncWrite for MemoryTransport {
    /// #     fn poll_write(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
    /// #         Pin::new(&mut self.0).poll_write(cx, buf)
    /// #     }
    /// #     fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
    /// #         Pin::new(&mut self.0).poll_flush(cx)
    /// #     }
    /// #     fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
    /// #         Pin::new(&mut self.0).poll_shutdown(cx)
    /// #     }
    /// # }
    ///
    /// struct MySendedHook;
    ///
    /// impl ServerHook for MySendedHook {
    ///     async fn new(_stream: &mut Stream, _ctx: &mut Context) -> Self {
    ///         Self
    ///     }
    ///
    ///     async fn handle(self, _stream: &mut Stream, ctx: &mut Context) -> Status {
    ///         ctx.set_attribute("message_sent", true);
    ///         Status::Continue
    ///     }
    /// }
    ///
    /// # let (transport, _peer): (DuplexStream, DuplexStream) = tokio::io::duplex(64);
    /// # let mut stream: Stream = Stream::from_transport(MemoryTransport(transport), RequestConfig::default(), false);
    /// # let mut ctx: Context = Context::default();
    /// // Register the hook with the stream and context for this connection.
    /// let mut config: WebSocketConfig<'_, String> = WebSocketConfig::new(&mut stream, &mut ctx)
    ///     .set_sended_hook::<MySendedHook>();
    /// # let runtime: tokio::runtime::Runtime = tokio::runtime::Builder::new_current_thread().build().unwrap();
    /// # runtime.block_on(async {
    /// #     let hook = config.get_sended_hook().clone();
    /// #     let (stream, context) = config.take_parts();
    /// #     let status: Status = hook(stream, context).await;
    /// #     assert!(matches!(status, Status::Continue));
    /// #     assert!(context.get_attribute::<bool, _>("message_sent"));
    /// # });
    /// ```
    #[inline(always)]
    pub fn set_sended_hook<S>(mut self) -> Self
    where
        S: ServerHook,
    {
        self.sended_hook = Hook::factory::<S>();
        self
    }

    /// Sets the closed hook handler.
    ///
    /// This hook is executed when the WebSocket connection is closed.
    ///
    /// # Type Parameters
    ///
    /// - `S`: The hook type, which must implement `ServerHook`.
    ///
    /// # Returns
    ///
    /// The modified `WebSocketConfig` instance.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use hyperlane::{Context, ServerHook, Status, Stream};
    /// use hyperlane_plugin_websocket::WebSocketConfig;
    /// # use hyperlane::{RequestConfig, Transport, tokio};
    /// # use std::{io, net::SocketAddr, pin::Pin, task::{Context as TaskContext, Poll}};
    /// # use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};
    /// #
    /// # #[derive(Debug)]
    /// # struct MemoryTransport(DuplexStream);
    /// #
    /// # impl Transport for MemoryTransport {
    /// #     fn peer_addr(&self) -> io::Result<SocketAddr> {
    /// #         Err(io::ErrorKind::AddrNotAvailable.into())
    /// #     }
    /// #     fn local_addr(&self) -> io::Result<SocketAddr> {
    /// #         Err(io::ErrorKind::AddrNotAvailable.into())
    /// #     }
    /// # }
    /// #
    /// # impl AsyncRead for MemoryTransport {
    /// #     fn poll_read(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
    /// #         Pin::new(&mut self.0).poll_read(cx, buf)
    /// #     }
    /// # }
    /// #
    /// # impl AsyncWrite for MemoryTransport {
    /// #     fn poll_write(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
    /// #         Pin::new(&mut self.0).poll_write(cx, buf)
    /// #     }
    /// #     fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
    /// #         Pin::new(&mut self.0).poll_flush(cx)
    /// #     }
    /// #     fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
    /// #         Pin::new(&mut self.0).poll_shutdown(cx)
    /// #     }
    /// # }
    ///
    /// struct MyClosedHook;
    ///
    /// impl ServerHook for MyClosedHook {
    ///     async fn new(_stream: &mut Stream, _ctx: &mut Context) -> Self {
    ///         Self
    ///     }
    ///
    ///     async fn handle(self, _stream: &mut Stream, ctx: &mut Context) -> Status {
    ///         ctx.set_attribute("closed", true);
    ///         Status::Continue
    ///     }
    /// }
    ///
    /// # let (transport, _peer): (DuplexStream, DuplexStream) = tokio::io::duplex(64);
    /// # let mut stream: Stream = Stream::from_transport(MemoryTransport(transport), RequestConfig::default(), false);
    /// # let mut ctx: Context = Context::default();
    /// // Register the hook with the stream and context for this connection.
    /// let mut config: WebSocketConfig<'_, String> = WebSocketConfig::new(&mut stream, &mut ctx)
    ///     .set_closed_hook::<MyClosedHook>();
    /// # let runtime: tokio::runtime::Runtime = tokio::runtime::Builder::new_current_thread().build().unwrap();
    /// # runtime.block_on(async {
    /// #     let hook = config.get_closed_hook().clone();
    /// #     let (stream, context) = config.take_parts();
    /// #     let status: Status = hook(stream, context).await;
    /// #     assert!(matches!(status, Status::Continue));
    /// #     assert!(context.get_attribute::<bool, _>("closed"));
    /// # });
    /// ```
    #[inline(always)]
    pub fn set_closed_hook<S>(mut self) -> Self
    where
        S: ServerHook,
    {
        self.closed_hook = Hook::factory::<S>();
        self
    }
}

/// Inherent implementation of [`WebSocket`].
impl WebSocket {
    /// Creates a new WebSocket instance.
    ///
    /// Initializes with a default broadcast map.
    ///
    /// # Returns
    ///
    /// - `WebSocket` - A new WebSocket instance.
    #[inline(always)]
    pub fn new() -> Self {
        Self::default()
    }

    /// Retrieves the current receiver count for a given broadcast type.
    ///
    /// # Type Parameters
    ///
    /// - `BroadcastTypeTrait`: The type implementing `BroadcastTypeTrait`.
    ///
    /// # Arguments
    ///
    /// - `BroadcastType<B>` - The broadcast type for which to get the receiver count.
    ///
    /// # Returns
    ///
    /// - `ReceiverCount` - The number of active receivers for the broadcast type, or 0 if not found.
    #[inline(always)]
    pub fn receiver_count<B>(&self, broadcast_type: BroadcastType<B>) -> ReceiverCount
    where
        B: BroadcastTypeTrait,
    {
        broadcast_type
            .with_key(|key: &str| self.get_broadcast_map().receiver_count(key).unwrap_or(0))
    }

    /// Calculates the receiver count before a connection is established.
    ///
    /// Ensures the count does not exceed the maximum allowed value minus one.
    ///
    /// # Type Parameters
    ///
    /// - `BroadcastTypeTrait`: The type implementing `BroadcastTypeTrait`.
    ///
    /// # Arguments
    ///
    /// - `BroadcastType<B>` - The broadcast type for which to get the receiver count.
    ///
    /// # Returns
    ///
    /// - `ReceiverCount` - The receiver count after the connection is established.
    #[inline(always)]
    pub fn receiver_count_before_connected<B>(
        &self,
        broadcast_type: BroadcastType<B>,
    ) -> ReceiverCount
    where
        B: BroadcastTypeTrait,
    {
        let count: ReceiverCount = self.receiver_count(broadcast_type);
        count.clamp(0, ReceiverCount::MAX - 1) + 1
    }

    /// Calculates the receiver count after a connection is closed.
    ///
    /// Ensures the count does not go below 0.
    ///
    /// # Type Parameters
    ///
    /// - `BroadcastTypeTrait`: The type implementing `BroadcastTypeTrait`.
    ///
    /// # Arguments
    ///
    /// - `BroadcastType<B>` - The broadcast type for which to get the receiver count.
    ///
    /// # Returns
    ///
    /// - `ReceiverCount` - The receiver count after the connection is closed.
    #[inline(always)]
    pub fn receiver_count_after_closed<B>(&self, broadcast_type: BroadcastType<B>) -> ReceiverCount
    where
        B: BroadcastTypeTrait,
    {
        let count: ReceiverCount = self.receiver_count(broadcast_type);
        count.clamp(1, ReceiverCount::MAX) - 1
    }

    /// Sends data to all active receivers for a given broadcast type.
    ///
    /// # Type Parameters
    ///
    /// - `Into<Vec<u8>>`: The type of data to send, which must be convertible to `Vec<u8>`.
    /// - `BroadcastTypeTrait`: The type implementing `BroadcastTypeTrait`.
    ///
    /// # Arguments
    ///
    /// - `BroadcastType<B>` - The broadcast type to which to send the data.
    /// - `T` - The data to send.
    ///
    /// # Returns
    ///
    /// - `Result<Option<ReceiverCount>, SendError<Vec<u8>>>` - A result indicating the success or failure of the send operation.
    #[inline(always)]
    pub fn try_send<T, B>(
        &self,
        broadcast_type: BroadcastType<B>,
        data: T,
    ) -> Result<Option<ReceiverCount>, SendError<Vec<u8>>>
    where
        T: Into<Vec<u8>>,
        B: BroadcastTypeTrait,
    {
        broadcast_type.with_key(|key: &str| self.get_broadcast_map().try_send(key, data.into()))
    }

    /// Sends data to all active receivers for a given broadcast type.
    ///
    /// This method panics if the send operation fails.
    ///
    /// # Type Parameters
    ///
    /// - `Into<Vec<u8>>`: The type of data to send, which must be convertible to `Vec<u8>`.
    /// - `BroadcastTypeTrait`: The type implementing `BroadcastTypeTrait`.
    ///
    /// # Arguments
    ///
    /// - `BroadcastType<B>` - The broadcast type to which to send the data.
    /// - `T` - The data to send.
    ///
    /// # Returns
    ///
    /// - `Option<ReceiverCount>` - The receiver count if the send operation succeeds.
    ///
    /// # Panics
    ///
    /// Panics if the send operation fails.
    #[inline(always)]
    pub fn send<T, B>(&self, broadcast_type: BroadcastType<B>, data: T) -> Option<ReceiverCount>
    where
        T: Into<Vec<u8>>,
        B: BroadcastTypeTrait,
    {
        self.try_send(broadcast_type, data).unwrap()
    }

    /// Runs the WebSocket connection, handling incoming requests and outgoing messages.
    ///
    /// This asynchronous function continuously monitors for new WebSocket requests
    /// and incoming broadcast messages, processing them according to the configured hooks.
    /// When the broadcast type is `BroadcastType::Unknown`, the stream is closed and
    /// the function returns without panicking.
    ///
    /// # Type Parameters
    ///
    /// - `BroadcastTypeTrait`: The type implementing `BroadcastTypeTrait`.
    ///
    /// # Arguments
    ///
    /// - `WebSocketConfig<'_, B>` - The WebSocket configuration containing the configuration for this WebSocket instance.
    pub async fn run<B>(&self, websocket_config: WebSocketConfig<'_, B>)
    where
        B: BroadcastTypeTrait,
    {
        let WebSocketConfig {
            stream,
            context: ctx,
            capacity,
            broadcast_type,
            connected_hook,
            request_hook,
            sended_hook,
            closed_hook,
        }: WebSocketConfig<'_, B> = websocket_config;
        if matches!(broadcast_type, BroadcastType::Unknown) {
            stream.set_closed(true);
            return;
        }
        let key: String = BroadcastType::get_key(broadcast_type);
        let mut receiver: Receiver<Vec<u8>> =
            self.get_broadcast_map().subscribe_or_insert(&key, capacity);
        let mut closed_called: bool = false;
        let mut frame_buf: Vec<u8> = Vec::new();
        if connected_hook(stream, ctx).await.is_continue() {
            loop {
                tokio::select! {
                    request_res = stream.try_get_websocket_request() => {
                        if let Ok(body) = request_res {
                            ctx.get_mut_request().set_body(body);
                            let is_reject: bool = request_hook(stream, ctx).await.is_reject();
                            let body: ResponseBody = ctx.get_response().get_body().clone();
                            let is_err: bool = self.get_broadcast_map().try_send(&key, body).is_err();
                            if is_err || sended_hook(stream, ctx).await.is_reject() || is_reject {
                                break;
                            }
                        } else {
                            closed_called = true;
                            ctx.get_mut_response().get_mut_body().clear();
                            closed_hook(stream, ctx).await;
                            if !ctx.get_response().get_body().is_empty() {
                                let body: ResponseBody = ctx.get_response().get_body().clone();
                                let _: Result<Option<ReceiverCount>, SendError<Vec<u8>>> =
                                    self.get_broadcast_map().try_send(&key, body);
                                let _: Status = sended_hook(stream, ctx).await;
                            }
                            break;
                        }
                    },
                    msg_res = receiver.recv() => {
                        match msg_res {
                            Ok(msg) => {
                                frame_buf.clear();
                                let queued: usize = receiver.len().min(WS_COALESCE_EST_MAX_MSGS);
                                let est: usize = msg
                                    .len()
                                    .saturating_add(4)
                                    .saturating_mul(queued + 1)
                                    .min(WS_COALESCE_MAX_BYTES);
                                if frame_buf.capacity() < est {
                                    frame_buf.reserve_exact(est);
                                }
                                append_ws_server_frames(&msg, &mut frame_buf);
                                let mut closed_after_send: bool = false;
                                while frame_buf.len() < WS_COALESCE_MAX_BYTES {
                                    match receiver.try_recv() {
                                        Ok(next_msg) => {
                                            append_ws_server_frames(&next_msg, &mut frame_buf);
                                        }
                                        Err(TryRecvError::Lagged(_)) => continue,
                                        Err(TryRecvError::Empty) => break,
                                        Err(TryRecvError::Closed) => {
                                            closed_after_send = true;
                                            break;
                                        }
                                    }
                                }
                                let send_ok: bool = stream.try_send(&frame_buf).await.is_ok();
                                if frame_buf.capacity() > WS_FRAME_BUF_MAX_RETAIN {
                                    frame_buf = Vec::new();
                                }
                                if send_ok && !closed_after_send {
                                    continue;
                                }
                                break;
                            }
                            Err(RecvError::Lagged(_)) => continue,
                            Err(RecvError::Closed) => break,
                        }
                    }
                }
            }
        }
        if !closed_called {
            ctx.get_mut_response().get_mut_body().clear();
            closed_hook(stream, ctx).await;
            if !ctx.get_response().get_body().is_empty() {
                let body: ResponseBody = take(ctx.get_mut_response().get_mut_body());
                let _: Result<Option<ReceiverCount>, SendError<Vec<u8>>> =
                    self.get_broadcast_map().try_send(&key, body);
            }
        }
        drop(receiver);
        if self.get_broadcast_map().receiver_count(&key) == Some(0) {
            let _: Option<Broadcast<Vec<u8>>> = self.get_broadcast_map().unsubscribe(&key);
        }
        stream.set_closed(true);
    }
}

/// Inherent implementation of [`WebSocketPlugin`].
impl WebSocketPlugin {
    /// Initializes the global [`WebSocketPlugin`] once with `websocket`.
    ///
    /// # Arguments
    ///
    /// - `WebSocket` - Shared WebSocket broadcast hub.
    ///
    /// # Returns
    ///
    /// - `&'static Self` - Reference to the initialized global plugin.
    pub fn init(websocket: WebSocket) -> &'static Self {
        WEBSOCKET_PLUGIN.get_or_init(|| Self { websocket })
    }

    /// Initializes the global [`WebSocketPlugin`] once with a default [`WebSocket`] hub.
    ///
    /// # Returns
    ///
    /// - `&'static Self` - Reference to the initialized global plugin.
    pub fn init_default() -> &'static Self {
        WEBSOCKET_PLUGIN.get_or_init(Self::default)
    }

    /// Returns the initialized global [`WebSocketPlugin`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<&'static Self>` - Reference to the global plugin, or `None`.
    pub fn get() -> Option<&'static Self> {
        WEBSOCKET_PLUGIN.get()
    }

    /// Returns the shared [`WebSocket`] broadcast hub.
    ///
    /// # Returns
    ///
    /// - `&WebSocket` - Shared WebSocket hub.
    pub fn get_websocket(&self) -> &WebSocket {
        &self.websocket
    }
}
