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
    /// Slow-path formatter for point-to-point keys exceeding [`STACK_KEY_BUF_LEN`] or non-byte-fast identifiers.
    ///
    /// # Arguments
    ///
    /// - `&B` - Ordered smaller identifier.
    /// - `&B` - Ordered larger identifier.
    /// - `F` - Closure receiving the formatted room key.
    ///
    /// # Returns
    ///
    /// - `R` - Value returned by `op`.
    #[cold]
    #[inline(never)]
    fn with_pair_key_slow<R, F>(first_key: &B, second_key: &B, op: F) -> R
    where
        F: FnOnce(&str) -> R,
    {
        let mut stack: [u8; STACK_KEY_BUF_LEN] = [0u8; STACK_KEY_BUF_LEN];
        let prefix: &[u8] = POINT_TO_POINT_PREFIX.as_bytes();
        stack[..prefix.len()].copy_from_slice(prefix);
        let mut writer: StackKeyWriter<'_> = StackKeyWriter {
            buf: &mut stack,
            len: prefix.len(),
        };
        let fits: bool = first_key.write_broadcast_key(&mut writer).is_ok()
            && writer.write_char('-').is_ok()
            && second_key.write_broadcast_key(&mut writer).is_ok();
        if fits {
            let written: usize = writer.len;
            return op(from_utf8(&stack[..written]).unwrap_or_default());
        }
        let mut key: String = String::with_capacity(STACK_KEY_BUF_LEN * 2);
        key.push_str(POINT_TO_POINT_PREFIX);
        let _: fmt::Result = first_key.write_broadcast_key(&mut key);
        key.push('-');
        let _: fmt::Result = second_key.write_broadcast_key(&mut key);
        op(&key)
    }

    /// Slow-path formatter for point-to-group keys exceeding [`STACK_KEY_BUF_LEN`] or non-byte-fast identifiers.
    ///
    /// # Arguments
    ///
    /// - `&B` - Group identifier.
    /// - `F` - Closure receiving the formatted room key.
    ///
    /// # Returns
    ///
    /// - `R` - Value returned by `op`.
    #[cold]
    #[inline(never)]
    fn with_group_key_slow<R, F>(group_key: &B, op: F) -> R
    where
        F: FnOnce(&str) -> R,
    {
        let mut stack: [u8; STACK_KEY_BUF_LEN] = [0u8; STACK_KEY_BUF_LEN];
        let prefix: &[u8] = POINT_TO_GROUP_PREFIX.as_bytes();
        stack[..prefix.len()].copy_from_slice(prefix);
        let mut writer: StackKeyWriter<'_> = StackKeyWriter {
            buf: &mut stack,
            len: prefix.len(),
        };
        if group_key.write_broadcast_key(&mut writer).is_ok() {
            let written: usize = writer.len;
            return op(from_utf8(&stack[..written]).unwrap_or_default());
        }
        let mut key: String = String::with_capacity(STACK_KEY_BUF_LEN * 2);
        key.push_str(POINT_TO_GROUP_PREFIX);
        let _: fmt::Result = group_key.write_broadcast_key(&mut key);
        op(&key)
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
                if let Some(group_str) = group_key.as_broadcast_str() {
                    let group_bytes: &[u8] = group_str.as_bytes();
                    let total: usize = p_len + group_bytes.len();
                    if total <= STACK_KEY_BUF_LEN {
                        let mut stack: [MaybeUninit<u8>; STACK_KEY_BUF_LEN] =
                            [MaybeUninit::uninit(); STACK_KEY_BUF_LEN];
                        let dst: *mut u8 = stack.as_mut_ptr().cast::<u8>();
                        let key: &str = unsafe {
                            ptr::copy_nonoverlapping(prefix.as_ptr(), dst, p_len);
                            ptr::copy_nonoverlapping(
                                group_bytes.as_ptr(),
                                dst.add(p_len),
                                group_bytes.len(),
                            );
                            from_utf8_unchecked(from_raw_parts(dst.cast_const(), total))
                        };
                        return op(key);
                    }
                } else {
                    let mut stack: [u8; STACK_KEY_BUF_LEN] = [0u8; STACK_KEY_BUF_LEN];
                    if let Some(written) = group_key.write_broadcast_bytes(&mut stack[p_len..]) {
                        stack[..p_len].copy_from_slice(prefix);
                        if let Ok(key) = from_utf8(&stack[..p_len + written]) {
                            return op(key);
                        }
                    }
                }
                Self::with_group_key_slow(group_key, op)
            }
            BroadcastType::PointToPoint(key1, key2) => {
                let (first_key, second_key): (&B, &B) = if key1 <= key2 {
                    (key1, key2)
                } else {
                    (key2, key1)
                };
                let prefix: &[u8] = POINT_TO_POINT_PREFIX.as_bytes();
                let p1: usize = prefix.len();
                if let (Some(first_str), Some(second_str)) =
                    (first_key.as_broadcast_str(), second_key.as_broadcast_str())
                {
                    let a: &[u8] = first_str.as_bytes();
                    let b: &[u8] = second_str.as_bytes();
                    let total: usize = p1 + a.len() + 1 + b.len();
                    if total <= STACK_KEY_BUF_LEN {
                        let p2: usize = p1 + a.len();
                        let mut stack: [MaybeUninit<u8>; STACK_KEY_BUF_LEN] =
                            [MaybeUninit::uninit(); STACK_KEY_BUF_LEN];
                        let dst: *mut u8 = stack.as_mut_ptr().cast::<u8>();
                        let key: &str = unsafe {
                            ptr::copy_nonoverlapping(prefix.as_ptr(), dst, p1);
                            ptr::copy_nonoverlapping(a.as_ptr(), dst.add(p1), a.len());
                            dst.add(p2).write(BYTE_DASH);
                            ptr::copy_nonoverlapping(b.as_ptr(), dst.add(p2 + 1), b.len());
                            from_utf8_unchecked(from_raw_parts(dst.cast_const(), total))
                        };
                        return op(key);
                    }
                } else {
                    let mut stack: [u8; STACK_KEY_BUF_LEN] = [0u8; STACK_KEY_BUF_LEN];
                    if let Some(w1) = first_key.write_broadcast_bytes(&mut stack[p1..]) {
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
                }
                Self::with_pair_key_slow(first_key, second_key, op)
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
        match broadcast_type {
            BroadcastType::PointToGroup(ref group_key) => {
                if let Some(group_str) = group_key.as_broadcast_str() {
                    let mut out: String =
                        String::with_capacity(POINT_TO_GROUP_PREFIX.len() + group_str.len());
                    out.push_str(POINT_TO_GROUP_PREFIX);
                    out.push_str(group_str);
                    return out;
                }
                broadcast_type.with_key(str::to_owned)
            }
            BroadcastType::PointToPoint(ref key1, ref key2) => {
                if let (Some(a), Some(b)) = (key1.as_broadcast_str(), key2.as_broadcast_str()) {
                    let (first, second): (&str, &str) = if key1 <= key2 { (a, b) } else { (b, a) };
                    let mut out: String = String::with_capacity(
                        POINT_TO_POINT_PREFIX.len() + first.len() + 1 + second.len(),
                    );
                    out.push_str(POINT_TO_POINT_PREFIX);
                    out.push_str(first);
                    out.push('-');
                    out.push_str(second);
                    return out;
                }
                broadcast_type.with_key(str::to_owned)
            }
            BroadcastType::Unknown => String::new(),
        }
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
    /// - `usize` - The desired capacity.
    ///
    /// # Returns
    ///
    /// - `WebSocketConfig<B>` - The modified WebSocket configuration instance.
    #[inline(always)]
    pub fn set_capacity(mut self, capacity: usize) -> Self {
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

/// Implements [`Hasher`] for [`WsKeyHasher`] with zero allocations and 8-byte word mixing.
impl Hasher for WsKeyHasher {
    /// Finalizes the 64-bit hash digest.
    ///
    /// # Returns
    ///
    /// - `u64` - Finalized 64-bit hash value.
    #[inline(always)]
    fn finish(&self) -> u64 {
        let Self { state } = *self;
        state
    }

    /// Mixes `bytes` into the hash state 8 bytes at a time without allocating.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Input room key bytes.
    #[inline(always)]
    fn write(&mut self, bytes: &[u8]) {
        let Self { state } = self;
        let mut h: u64 = *state;
        let (chunks, rem): (&[[u8; 8]], &[u8]) = bytes.as_chunks::<8>();
        for chunk in chunks {
            h = (h.rotate_left(5) ^ u64::from_ne_bytes(*chunk)).wrapping_mul(WS_FX_HASH_K);
        }
        let mut tail: &[u8] = rem;
        if tail.len() >= 4 {
            let word: u32 = u32::from_ne_bytes([tail[0], tail[1], tail[2], tail[3]]);
            h = (h.rotate_left(5) ^ u64::from(word)).wrapping_mul(WS_FX_HASH_K);
            tail = &tail[4..];
        }
        if tail.len() >= 2 {
            let half: u16 = u16::from_ne_bytes([tail[0], tail[1]]);
            h = (h.rotate_left(5) ^ u64::from(half)).wrapping_mul(WS_FX_HASH_K);
            tail = &tail[2..];
        }
        if let Some(&b) = tail.first() {
            h = (h.rotate_left(5) ^ u64::from(b)).wrapping_mul(WS_FX_HASH_K);
        }
        *state = h;
    }

    /// Mixes a single byte directly into the hash state.
    ///
    /// # Arguments
    ///
    /// - `u8` - Input byte.
    #[inline(always)]
    fn write_u8(&mut self, i: u8) {
        let Self { state } = self;
        *state = (state.rotate_left(5) ^ u64::from(i)).wrapping_mul(WS_FX_HASH_K);
    }
}

/// Recycles the borrowed WebSocket coalesce buffer back to the worker pool on drop.
impl Drop for WsScratchBuf {
    /// Returns the owned scratch buffer to the worker-local pool.
    fn drop(&mut self) {
        let Self { buf } = self;
        return_ws_coalesce_buf(take(buf));
    }
}

/// Inherent implementation of [`WsRoomRing`].
impl WsRoomRing {
    /// Creates an empty, zero-allocation bounded frame ring capped at `capacity`.
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum unread frames retained before evicting oldest entries.
    ///
    /// # Returns
    ///
    /// - `Self` - Empty room ring retaining zero heap bytes while idle.
    #[inline]
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            entries: VecDeque::new(),
            head_seq: 0,
            next_seq: 0,
            subscribers: 0,
            capacity: capacity.max(1),
            closed: false,
        }
    }

    /// Reclaims leading frames consumed by every subscriber while retaining bounded ring capacity.
    #[inline]
    fn reclaim_consumed_front(&mut self) {
        let Self {
            entries,
            head_seq,
            next_seq,
            ..
        } = self;
        while entries
            .front()
            .is_some_and(|entry: &WsRoomEntry| entry.unread == 0)
        {
            let _: Option<WsRoomEntry> = entries.pop_front();
        }
        *head_seq = entries
            .front()
            .map_or(*next_seq, |entry: &WsRoomEntry| entry.seq);
        if entries.is_empty() && entries.capacity() > WS_RING_MAX_RETAIN_CAP {
            entries.shrink_to(WS_RING_MAX_RETAIN_CAP);
        }
    }

    /// Registers a new connection positioned at the current room tail.
    ///
    /// # Returns
    ///
    /// - `u64` - Initial delivery cursor for future room broadcasts.
    #[inline]
    pub(crate) fn subscribe(&mut self) -> u64 {
        let Self {
            subscribers,
            next_seq,
            ..
        } = self;
        *subscribers += 1;
        *next_seq
    }

    /// Appends one pre-framed RFC 6455 message when active subscribers exist, returning `(receiver_count, evicted_entry)`.
    ///
    /// # Arguments
    ///
    /// - `Arc<[u8]>` - Shared pre-framed RFC 6455 wire message.
    ///
    /// # Returns
    ///
    /// - `(usize, Option<WsRoomEntry>)` - Active subscriber count and any evicted entry to drop outside locks.
    #[inline]
    pub(crate) fn push_returning_evicted(
        &mut self,
        frame: Arc<[u8]>,
    ) -> (usize, Option<WsRoomEntry>) {
        let Self {
            entries,
            head_seq,
            next_seq,
            subscribers,
            capacity,
            closed,
        } = self;
        if *subscribers == 0 || *closed {
            return (0, None);
        }
        let evicted: Option<WsRoomEntry> = if entries.len() >= *capacity {
            let old: Option<WsRoomEntry> = entries.pop_front();
            *head_seq = entries
                .front()
                .map_or(*next_seq, |entry: &WsRoomEntry| entry.seq);
            old
        } else {
            None
        };
        let seq: u64 = *next_seq;
        if entries.is_empty() {
            *head_seq = seq;
        }
        let receiver_count: usize = *subscribers;
        entries.push_back(WsRoomEntry {
            seq,
            frame,
            unread: receiver_count,
        });
        *next_seq = seq + 1;
        (receiver_count, evicted)
    }

    /// Appends one pre-framed RFC 6455 message when active subscribers exist and returns receiver count.
    ///
    /// # Arguments
    ///
    /// - `Arc<[u8]>` - Shared pre-framed RFC 6455 wire message.
    ///
    /// # Returns
    ///
    /// - `usize` - Number of active subscribers enqueued for delivery (`0` when closed or empty).
    #[cfg(test)]
    #[inline]
    pub(crate) fn push(&mut self, frame: Arc<[u8]>) -> usize {
        self.push_returning_evicted(frame).0
    }

    /// Pops the next pre-framed message for `cursor`, reporting lag or closure when applicable.
    ///
    /// # Arguments
    ///
    /// - `&mut u64` - Subscriber delivery cursor advanced on read or lag recovery.
    ///
    /// # Returns
    ///
    /// - `Option<WsRoomRecv>` - Ready frame/event, or `None` when caught up.
    #[inline]
    pub(crate) fn try_pop(&mut self, cursor: &mut u64) -> Option<WsRoomRecv> {
        let Self {
            entries,
            head_seq,
            next_seq,
            closed,
            ..
        } = self;
        if *cursor < *head_seq {
            *cursor = *head_seq;
            return Some(WsRoomRecv::Lagged);
        }
        if *cursor >= *next_seq {
            if *closed {
                return Some(WsRoomRecv::Closed);
            }
            return None;
        }
        let offset: usize = (*cursor - *head_seq) as usize;
        let frame: Arc<[u8]> = Arc::clone(&entries[offset].frame);
        entries[offset].unread = entries[offset].unread.saturating_sub(1);
        *cursor += 1;
        if offset == 0 && entries[0].unread == 0 {
            self.reclaim_consumed_front();
        }
        Some(WsRoomRecv::Frame(frame))
    }

    /// Unregisters a disconnecting subscriber and releases unread references it will never read.
    ///
    /// # Arguments
    ///
    /// - `u64` - Subscriber's last unconsumed delivery cursor.
    #[inline]
    pub(crate) fn unsubscribe(&mut self, cursor: u64) {
        let Self {
            entries,
            head_seq,
            next_seq,
            subscribers,
            ..
        } = self;
        *subscribers = subscribers.saturating_sub(1);
        let start_seq: u64 = cursor.max(*head_seq);
        if start_seq < *next_seq {
            let start_idx: usize = (start_seq - *head_seq) as usize;
            for entry in entries.iter_mut().skip(start_idx) {
                entry.unread = entry.unread.saturating_sub(1);
            }
            self.reclaim_consumed_front();
        }
        let Self {
            entries: post_entries,
            subscribers: post_subscribers,
            ..
        } = self;
        if *post_subscribers == 0 && post_entries.capacity() > 0 {
            *post_entries = VecDeque::new();
        }
    }
}

/// Inherent implementation of [`SparseWsHubInner`].
impl SparseWsHubInner {
    /// Creates an empty 64-shard sparse WebSocket room registry.
    ///
    /// # Returns
    ///
    /// - `Self` - Ready sharded sparse room registry.
    pub(crate) fn new() -> Self {
        let shards: Box<[WsShard; WS_SHARD_COUNT]> = Box::new(from_fn(|_: usize| WsShard {
            map: RwLock::new(HashMap::default()),
        }));
        Self { shards }
    }

    /// Clones a point-in-time snapshot of existing room handles matching [`BroadcastMap`] clone semantics.
    ///
    /// # Returns
    ///
    /// - `Self` - Independent shard map sharing existing rooms but isolating later insertions.
    pub(crate) fn clone_snapshot(&self) -> Self {
        let Self { shards } = self;
        let cloned: Box<[WsShard; WS_SHARD_COUNT]> = Box::new(from_fn(|idx: usize| {
            let entries: WsShardMap = shards[idx]
                .map
                .read()
                .map(|guard: RwLockReadGuard<'_, WsShardMap>| guard.clone())
                .unwrap_or_default();
            WsShard {
                map: RwLock::new(entries),
            }
        }));
        Self { shards: cloned }
    }

    /// Returns an existing room from `write_map` or inserts a newly created zero-ring room.
    ///
    /// # Arguments
    ///
    /// - `&mut WsShardMap` - Locked writable shard room map.
    /// - `&str` - Room key.
    /// - `usize` - Maximum unread message capacity for newly created rooms.
    ///
    /// # Returns
    ///
    /// - `(Arc<str>, Arc<WsRoom>)` - Existing or newly inserted room key and room handle.
    pub(crate) fn subscribe_or_insert_in_map(
        write_map: &mut WsShardMap,
        key: &str,
        capacity: usize,
    ) -> (Arc<str>, Arc<WsRoom>) {
        if let Some((existing_key, existing_room)) = write_map.get_key_value(key) {
            return (Arc::clone(existing_key), Arc::clone(existing_room));
        }
        let created_key: Arc<str> = Arc::from(key);
        let created_room: Arc<WsRoom> = Arc::new(WsRoom {
            subscribers: AtomicUsize::new(0),
            next_seq: AtomicU64::new(0),
            closed: AtomicBool::new(false),
            notify: Notify::new(),
            ring: Mutex::new(WsRoomRing::new(capacity)),
        });
        let _: Option<Arc<WsRoom>> =
            write_map.insert(Arc::clone(&created_key), Arc::clone(&created_room));
        (created_key, created_room)
    }

    /// Subscribes a connection to `key`, creating a zero-ring room on demand.
    ///
    /// # Arguments
    ///
    /// - `&Arc<Self>` - Shared sparse hub interior.
    /// - `&str` - Room key.
    /// - `usize` - Maximum unread message capacity for newly created rooms.
    ///
    /// # Returns
    ///
    /// - `SparseWsSubscription` - Active subscription handle.
    pub(crate) fn subscribe(self: &Arc<Self>, key: &str, capacity: usize) -> SparseWsSubscription {
        let Self { shards } = self.as_ref();
        let shard_idx: usize = ws_shard_index(key);
        let shard: &RwLock<WsShardMap> = &shards[shard_idx].map;
        let (room_key, room): (Arc<str>, Arc<WsRoom>) = if let Ok(read_map) = shard.read()
            && let Some((existing_key, existing_room)) = read_map.get_key_value(key)
        {
            (Arc::clone(existing_key), Arc::clone(existing_room))
        } else if let Ok(mut write_map) = shard.write() {
            Self::subscribe_or_insert_in_map(&mut write_map, key, capacity)
        } else {
            let created_key: Arc<str> = Arc::from(key);
            let created_room: Arc<WsRoom> = Arc::new(WsRoom {
                subscribers: AtomicUsize::new(0),
                next_seq: AtomicU64::new(0),
                closed: AtomicBool::new(false),
                notify: Notify::new(),
                ring: Mutex::new(WsRoomRing::new(capacity)),
            });
            (created_key, created_room)
        };
        let cursor: u64 = room
            .ring
            .lock()
            .map(|mut ring: MutexGuard<'_, WsRoomRing>| ring.subscribe())
            .unwrap_or(0);
        room.subscribers.fetch_add(1, Ordering::Release);
        SparseWsSubscription {
            key: room_key,
            room,
            hub: Arc::clone(self),
            cursor,
        }
    }

    /// Returns the number of active sparse-hub connections in `key`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Room key to inspect.
    ///
    /// # Returns
    ///
    /// - `usize` - Active connection count (`0` when room does not exist).
    #[inline]
    pub(crate) fn receiver_count(&self, key: &str) -> usize {
        let Self { shards } = self;
        let shard_idx: usize = ws_shard_index(key);
        shards[shard_idx]
            .map
            .read()
            .ok()
            .and_then(|map: RwLockReadGuard<'_, WsShardMap>| {
                map.get(key)
                    .map(|room: &Arc<WsRoom>| room.subscribers.load(Ordering::Acquire))
            })
            .unwrap_or(0)
    }

    /// Encodes `payload` once into RFC 6455 wire frames and fans out zero-copy to `key` if present.
    ///
    /// # Arguments
    ///
    /// - `&str` - Target room key.
    /// - `&[u8]` - Raw payload bytes to frame once and broadcast.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - `Some(receiver_count)` when delivered, or `None` if no active room exists.
    #[inline]
    pub(crate) fn try_send_payload(&self, key: &str, payload: &[u8]) -> Option<usize> {
        let Self { shards } = self;
        let shard_idx: usize = ws_shard_index(key);
        let guard: RwLockReadGuard<'_, WsShardMap> = shards[shard_idx].map.read().ok()?;
        let room: &Arc<WsRoom> = guard.get(key)?;
        if room.subscribers.load(Ordering::Acquire) == 0 {
            return None;
        }
        let frame: Arc<[u8]> = build_ws_server_frames(payload);
        let (delivered, evicted): (usize, Option<WsRoomEntry>) = room
            .ring
            .lock()
            .map(|mut ring: MutexGuard<'_, WsRoomRing>| {
                let (count, old): (usize, Option<WsRoomEntry>) = ring.push_returning_evicted(frame);
                if count > 0 {
                    room.next_seq.store(ring.next_seq, Ordering::Release);
                }
                (count, old)
            })
            .unwrap_or((0, None));
        if delivered > 0 {
            room.notify.notify_waiters();
            drop(guard);
            drop(evicted);
            return Some(delivered);
        }
        drop(guard);
        drop(evicted);
        None
    }

    /// Evicts `key` from its shard map when `room` is still registered and has zero active subscribers.
    ///
    /// # Arguments
    ///
    /// - `&str` - Room key to check for eviction.
    /// - `&Arc<WsRoom>` - Expected room handle to verify pointer identity before removal.
    pub(crate) fn evict_room_if_idle(&self, key: &str, room: &Arc<WsRoom>) {
        let Self { shards } = self;
        let shard_idx: usize = ws_shard_index(key);
        if let Ok(mut write_map) = shards[shard_idx].map.write()
            && let Some(current) = write_map.get(key)
            && Arc::ptr_eq(current, room)
            && current.subscribers.load(Ordering::Acquire) == 0
        {
            let _: Option<Arc<WsRoom>> = write_map.remove(key);
        }
    }

    /// Counts total active rooms across all shards for diagnostics.
    ///
    /// # Returns
    ///
    /// - `usize` - Number of active sparse rooms.
    pub(crate) fn room_count(&self) -> usize {
        let Self { shards } = self;
        let mut total: usize = 0;
        for shard in shards.iter() {
            if let Ok(map) = shard.map.read() {
                total += map.len();
            }
        }
        total
    }
}

/// Snapshot-cloning implementation for [`SparseWsHub`].
impl Clone for SparseWsHub {
    /// Clones existing room entries while keeping future insertions independent.
    ///
    /// # Returns
    ///
    /// - `Self` - Snapshot clone of this sparse hub.
    fn clone(&self) -> Self {
        let Self { inner } = self;
        let next: OnceLock<Arc<SparseWsHubInner>> = OnceLock::new();
        if let Some(existing) = inner.get() {
            let _: Result<(), Arc<SparseWsHubInner>> =
                next.set(Arc::new(existing.clone_snapshot()));
        }
        Self { inner: next }
    }
}

/// Inherent implementation of [`SparseWsHub`].
impl SparseWsHub {
    /// Subscribes to `key`, lazily initializing the 64-shard hub on first use.
    ///
    /// # Arguments
    ///
    /// - `&str` - Room key.
    /// - `usize` - Bounded unread capacity for newly created rooms.
    ///
    /// # Returns
    ///
    /// - `SparseWsSubscription` - Active sparse subscription handle.
    #[inline]
    pub(crate) fn subscribe(&self, key: &str, capacity: usize) -> SparseWsSubscription {
        let Self { inner } = self;
        let hub: &Arc<SparseWsHubInner> = inner.get_or_init(|| Arc::new(SparseWsHubInner::new()));
        hub.subscribe(key, capacity)
    }

    /// Returns active connection count in `key` without initializing the hub if unused.
    ///
    /// # Arguments
    ///
    /// - `&str` - Room key.
    ///
    /// # Returns
    ///
    /// - `usize` - Active connection count.
    #[inline]
    pub(crate) fn receiver_count(&self, key: &str) -> usize {
        let Self { inner } = self;
        inner
            .get()
            .map_or(0, |hub: &Arc<SparseWsHubInner>| hub.receiver_count(key))
    }

    /// Broadcasts `payload` to `key` if the sparse hub has active subscribers for that room.
    ///
    /// # Arguments
    ///
    /// - `&str` - Target room key.
    /// - `&[u8]` - Raw payload bytes.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Delivered receiver count, or `None` when absent.
    #[inline]
    pub(crate) fn try_send_payload(&self, key: &str, payload: &[u8]) -> Option<usize> {
        let Self { inner } = self;
        inner
            .get()
            .and_then(|hub: &Arc<SparseWsHubInner>| hub.try_send_payload(key, payload))
    }

    /// Returns total active sparse rooms for debug formatting.
    ///
    /// # Returns
    ///
    /// - `usize` - Active sparse room count.
    pub(crate) fn room_count(&self) -> usize {
        let Self { inner } = self;
        inner
            .get()
            .map_or(0, |hub: &Arc<SparseWsHubInner>| hub.room_count())
    }
}

/// Inherent implementation of [`SparseWsSubscription`].
impl SparseWsSubscription {
    /// Attempts to receive one ready pre-framed message without awaiting.
    ///
    /// # Returns
    ///
    /// - `Option<WsRoomRecv>` - Next frame/event, or `None` when caught up.
    #[inline]
    pub(crate) fn try_recv(&mut self) -> Option<WsRoomRecv> {
        let Self { room, cursor, .. } = self;
        if *cursor >= room.next_seq.load(Ordering::Acquire) && !room.closed.load(Ordering::Acquire)
        {
            return None;
        }
        match room.ring.lock() {
            Ok(mut ring) => ring.try_pop(cursor),
            Err(_) => Some(WsRoomRecv::Closed),
        }
    }

    /// Awaits the next pre-framed message using zero-lost-wakeup notification.
    ///
    /// # Returns
    ///
    /// - `WsRoomRecv` - Next pre-framed message, lag marker, or closure.
    pub(crate) async fn recv(&mut self) -> WsRoomRecv {
        loop {
            if let Some(item) = self.try_recv() {
                return item;
            }
            let Self { room, cursor, .. } = self;
            let notified: Notified<'_> = room.notify.notified();
            let mut pinned: Pin<&mut Notified<'_>> = pin!(notified);
            pinned.as_mut().enable();
            if let Some(item) = match room.ring.lock() {
                Ok(mut ring) => ring.try_pop(cursor),
                Err(_) => Some(WsRoomRecv::Closed),
            } {
                return item;
            }
            pinned.await;
        }
    }

    /// Drains additional ready pre-framed messages into `out` under one ring lock up to `max_bytes`.
    ///
    /// # Arguments
    ///
    /// - `&mut Vec<u8>` - Destination coalesced wire buffer.
    /// - `usize` - Maximum total bytes to accumulate in `out`.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` if the room closed after draining, `false` otherwise.
    #[inline]
    pub(crate) fn drain_queued_into(&mut self, out: &mut Vec<u8>, max_bytes: usize) -> bool {
        let Self { room, cursor, .. } = self;
        let Ok(mut ring) = room.ring.lock() else {
            return true;
        };
        while out.len() < max_bytes {
            match ring.try_pop(cursor) {
                Some(WsRoomRecv::Frame(frame)) => out.extend_from_slice(&frame),
                Some(WsRoomRecv::Lagged) => continue,
                Some(WsRoomRecv::Closed) => return true,
                None => break,
            }
        }
        false
    }
}

/// Releases unread ring entries and evicts empty rooms when the last subscriber disconnects.
impl Drop for SparseWsSubscription {
    /// Decrements room occupancy and removes empty rooms from the shard map.
    fn drop(&mut self) {
        let Self {
            key,
            room,
            hub,
            cursor,
        } = self;
        if let Ok(mut ring) = room.ring.lock() {
            ring.unsubscribe(*cursor);
        }
        if room.subscribers.fetch_sub(1, Ordering::AcqRel) > 1 {
            return;
        }
        hub.evict_room_if_idle(key.as_ref(), room);
    }
}

/// Snapshot-cloning implementation for [`WebSocket`].
impl Clone for WebSocket {
    /// Clones both the legacy broadcast map and sparse room hub snapshots.
    ///
    /// # Returns
    ///
    /// - `Self` - Snapshot clone preserving existing rooms while isolating future insertions.
    fn clone(&self) -> Self {
        let Self {
            broadcast_map,
            sparse_hub,
            has_legacy_rooms,
        } = self;
        let legacy: bool = has_legacy_rooms.load(Ordering::Acquire);
        Self {
            broadcast_map: if legacy {
                broadcast_map.clone()
            } else {
                BroadcastMap::default()
            },
            sparse_hub: sparse_hub.clone(),
            has_legacy_rooms: AtomicBool::new(legacy),
        }
    }
}

/// Debug formatting for [`WebSocket`].
impl Debug for WebSocket {
    /// Formats the inner broadcast map and active sparse room count.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Destination formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        let Self {
            broadcast_map,
            sparse_hub,
            ..
        } = self;
        formatter
            .debug_struct(WS_DEBUG_STRUCT_NAME)
            .field(WS_DEBUG_BROADCAST_FIELD, broadcast_map)
            .field(WS_DEBUG_SPARSE_ROOMS_FIELD, &sparse_hub.room_count())
            .finish()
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

    /// Returns a reference to the legacy [`BroadcastMap`], marking legacy room probing active.
    ///
    /// # Returns
    ///
    /// - `&BroadcastMap<Vec<u8>>` - Reference to the internal legacy broadcast map.
    #[inline(always)]
    pub fn get_broadcast_map(&self) -> &BroadcastMap<Vec<u8>> {
        let Self {
            broadcast_map,
            has_legacy_rooms,
            ..
        } = self;
        if !has_legacy_rooms.load(Ordering::Relaxed) {
            has_legacy_rooms.store(true, Ordering::Release);
        }
        broadcast_map
    }

    /// Returns a mutable reference to the legacy [`BroadcastMap`], marking legacy room probing active.
    ///
    /// # Returns
    ///
    /// - `&mut BroadcastMap<Vec<u8>>` - Mutable reference to the internal legacy broadcast map.
    #[inline(always)]
    pub fn get_mut_broadcast_map(&mut self) -> &mut BroadcastMap<Vec<u8>> {
        let Self {
            broadcast_map,
            has_legacy_rooms,
            ..
        } = self;
        *has_legacy_rooms.get_mut() = true;
        broadcast_map
    }

    /// Replaces the internal legacy [`BroadcastMap`], marking legacy room probing active.
    ///
    /// # Arguments
    ///
    /// - `BroadcastMap<Vec<u8>>` - Replacement broadcast map instance.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - Mutable reference to `self` for chaining.
    #[inline(always)]
    pub fn set_broadcast_map(&mut self, val: BroadcastMap<Vec<u8>>) -> &mut Self {
        let Self {
            broadcast_map,
            has_legacy_rooms,
            ..
        } = self;
        *broadcast_map = val;
        *has_legacy_rooms.get_mut() = true;
        self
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
    /// - `usize` - The number of active receivers for the broadcast type, or 0 if not found.
    #[inline(always)]
    pub fn receiver_count<B>(&self, broadcast_type: BroadcastType<B>) -> usize
    where
        B: BroadcastTypeTrait,
    {
        let Self {
            broadcast_map,
            sparse_hub,
            has_legacy_rooms,
        } = self;
        let check_legacy: bool = has_legacy_rooms.load(Ordering::Acquire);
        broadcast_type.with_key(|key: &str| {
            let legacy_count: usize = if check_legacy {
                broadcast_map.receiver_count(key).unwrap_or(0)
            } else {
                0
            };
            sparse_hub.receiver_count(key).saturating_add(legacy_count)
        })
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
    /// - `usize` - The receiver count after the connection is established.
    #[inline(always)]
    pub fn receiver_count_before_connected<B>(&self, broadcast_type: BroadcastType<B>) -> usize
    where
        B: BroadcastTypeTrait,
    {
        let count: usize = self.receiver_count(broadcast_type);
        count.clamp(0, usize::MAX - 1) + 1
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
    /// - `usize` - The receiver count after the connection is closed.
    #[inline(always)]
    pub fn receiver_count_after_closed<B>(&self, broadcast_type: BroadcastType<B>) -> usize
    where
        B: BroadcastTypeTrait,
    {
        let count: usize = self.receiver_count(broadcast_type);
        count.clamp(1, usize::MAX) - 1
    }

    /// Combines sparse-hub and legacy broadcast delivery outcomes into a unified result.
    ///
    /// # Arguments
    ///
    /// - `Option<usize>` - Sparse-hub delivered count if any active sparse subscribers existed.
    /// - `Result<Option<usize>, SendError<Vec<u8>>>` - Legacy broadcast-map delivery result.
    ///
    /// # Returns
    ///
    /// - `Result<Option<usize>, SendError<Vec<u8>>>` - Combined delivered count, `None`, or `SendError`.
    #[inline]
    pub(crate) fn merge_legacy_send_result(
        sparse_sent: Option<usize>,
        legacy_res: Result<Option<usize>, SendError<Vec<u8>>>,
    ) -> Result<Option<usize>, SendError<Vec<u8>>> {
        match legacy_res {
            Ok(Some(legacy_count)) => Ok(Some(sparse_sent.unwrap_or(0) + legacy_count)),
            Ok(None) => Ok(sparse_sent),
            Err(err) => match sparse_sent {
                Some(sparse_count) => Ok(Some(sparse_count)),
                None => Err(err),
            },
        }
    }

    /// Sends raw owned bytes to both the sparse room hub and legacy broadcast map for `key`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Pre-formatted room key.
    /// - `Vec<u8>` - Owned payload bytes.
    ///
    /// # Returns
    ///
    /// - `Result<Option<usize>, SendError<Vec<u8>>>` - Delivered receiver count, `None`, or `SendError`.
    #[inline]
    fn try_send_by_key(
        &self,
        key: &str,
        data: Vec<u8>,
    ) -> Result<Option<usize>, SendError<Vec<u8>>> {
        let Self {
            broadcast_map,
            sparse_hub,
            has_legacy_rooms,
        } = self;
        let sparse_sent: Option<usize> = sparse_hub.try_send_payload(key, &data);
        if !has_legacy_rooms.load(Ordering::Acquire) {
            return Ok(sparse_sent);
        }
        Self::merge_legacy_send_result(sparse_sent, broadcast_map.try_send(key, data))
    }

    /// Sends a borrowed payload slice to `key` without cloning when no legacy broadcast channel exists.
    ///
    /// # Arguments
    ///
    /// - `&str` - Pre-formatted room key.
    /// - `&[u8]` - Borrowed payload bytes.
    ///
    /// # Returns
    ///
    /// - `Result<Option<usize>, SendError<Vec<u8>>>` - Delivered receiver count, `None`, or `SendError`.
    #[inline]
    fn try_send_slice(&self, key: &str, data: &[u8]) -> Result<Option<usize>, SendError<Vec<u8>>> {
        let Self {
            broadcast_map,
            sparse_hub,
            has_legacy_rooms,
        } = self;
        let sparse_sent: Option<usize> = sparse_hub.try_send_payload(key, data);
        if !has_legacy_rooms.load(Ordering::Acquire) || broadcast_map.receiver_count(key).is_none()
        {
            return Ok(sparse_sent);
        }
        Self::merge_legacy_send_result(sparse_sent, broadcast_map.try_send(key, data.to_vec()))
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
    /// - `Result<Option<usize>, SendError<Vec<u8>>>` - A result indicating the success or failure of the send operation.
    #[inline(always)]
    pub fn try_send<T, B>(
        &self,
        broadcast_type: BroadcastType<B>,
        data: T,
    ) -> Result<Option<usize>, SendError<Vec<u8>>>
    where
        T: Into<Vec<u8>>,
        B: BroadcastTypeTrait,
    {
        let Self {
            sparse_hub,
            has_legacy_rooms,
            ..
        } = self;
        if sparse_hub.inner.get().is_none() && !has_legacy_rooms.load(Ordering::Acquire) {
            return Ok(None);
        }
        broadcast_type.with_key(|key: &str| self.try_send_by_key(key, data.into()))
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
    /// - `Option<usize>` - The receiver count if the send operation succeeds.
    ///
    /// # Panics
    ///
    /// Panics if the send operation fails.
    #[inline(always)]
    pub fn send<T, B>(&self, broadcast_type: BroadcastType<B>, data: T) -> Option<usize>
    where
        T: Into<Vec<u8>>,
        B: BroadcastTypeTrait,
    {
        self.try_send(broadcast_type, data).unwrap()
    }

    /// Runs the legacy broadcast-map loop when an external caller pre-created the room in `broadcast_map`.
    ///
    /// Kept cold and boxed out of [`Self::run`] so normal sparse connections never reserve space for
    /// `tokio::sync::broadcast::Receiver` inside their idle task future, and without double-registering
    /// the connection in `sparse_hub`.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active WebSocket client stream.
    /// - `&mut Context` - Active connection context.
    /// - `String` - Room key owned for cleanup after the receiver drops.
    /// - `BroadcastReceiver<Vec<u8>>` - Pre-existing legacy broadcast receiver.
    /// - `ServerHookHandler` - Connected hook handler.
    /// - `(ServerHookHandler, ServerHookHandler, ServerHookHandler)` - Request, sended, and closed hooks.
    #[cold]
    async fn run_legacy_connection(
        &self,
        stream: &mut Stream,
        ctx: &mut Context,
        key: String,
        mut legacy_rx: BroadcastReceiver<Vec<u8>>,
        connected_hook: ServerHookHandler,
        hooks: (ServerHookHandler, ServerHookHandler, ServerHookHandler),
    ) {
        let (request_hook, sended_hook, closed_hook): (
            ServerHookHandler,
            ServerHookHandler,
            ServerHookHandler,
        ) = hooks;
        let Self { broadcast_map, .. } = self;
        let mut closed_called: bool = false;
        let connected: bool = connected_hook(stream, ctx).await.is_continue();
        drop(connected_hook);
        if connected {
            loop {
                tokio::select! {
                    request_res = stream.try_get_websocket_request() => {
                        if let Ok(body) = request_res {
                            ctx.get_mut_request().set_body(body);
                            let is_reject: bool = request_hook(stream, ctx).await.is_reject();
                            let is_err: bool =
                                self.try_send_slice(&key, ctx.get_response().get_body()).is_err();
                            if is_err || sended_hook(stream, ctx).await.is_reject() || is_reject {
                                break;
                            }
                        } else {
                            closed_called = true;
                            ctx.get_mut_response().get_mut_body().clear();
                            closed_hook(stream, ctx).await;
                            if !ctx.get_response().get_body().is_empty() {
                                let _: Result<Option<usize>, SendError<Vec<u8>>> =
                                    self.try_send_slice(&key, ctx.get_response().get_body());
                                let _: Status = sended_hook(stream, ctx).await;
                            }
                            break;
                        }
                    },
                    msg_res = legacy_rx.recv() => {
                        match msg_res {
                            Ok(raw) => {
                                if !send_legacy_ws_frames(stream, &mut legacy_rx, raw).await {
                                    break;
                                }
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
                let body: Vec<u8> = take(ctx.get_mut_response().get_mut_body());
                let _: Result<Option<usize>, SendError<Vec<u8>>> = self.try_send_by_key(&key, body);
            }
        }
        drop(legacy_rx);
        if broadcast_map.receiver_count(&key) == Some(0) {
            let _: Option<Broadcast<Vec<u8>>> = broadcast_map.unsubscribe(&key);
        }
        stream.set_closed(true);
    }

    /// Runs the primary zero-idle-ring WebSocket loop without retaining legacy broadcast channel state.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active WebSocket client stream.
    /// - `&mut Context` - Active connection context.
    /// - `&mut SparseWsSubscription` - Sparse room subscription.
    /// - `(&ServerHookHandler, &ServerHookHandler, &ServerHookHandler)` - Request, sended, and closed hooks.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `closed_hook` was already invoked inside the loop.
    async fn run_sparse_loop(
        &self,
        stream: &mut Stream,
        ctx: &mut Context,
        sub: &mut SparseWsSubscription,
        hooks: (&ServerHookHandler, &ServerHookHandler, &ServerHookHandler),
    ) -> bool {
        let (request_hook, sended_hook, closed_hook): (
            &ServerHookHandler,
            &ServerHookHandler,
            &ServerHookHandler,
        ) = hooks;
        loop {
            tokio::select! {
                request_res = stream.try_get_websocket_request() => {
                    if let Ok(body) = request_res {
                        ctx.get_mut_request().set_body(body);
                        let is_reject: bool = request_hook(stream, ctx).await.is_reject();
                        let is_err: bool = self
                            .try_send_slice(&sub.key, ctx.get_response().get_body())
                            .is_err();
                        if is_err || sended_hook(stream, ctx).await.is_reject() || is_reject {
                            return false;
                        }
                    } else {
                        ctx.get_mut_response().get_mut_body().clear();
                        closed_hook(stream, ctx).await;
                        if !ctx.get_response().get_body().is_empty() {
                            let _: Result<Option<usize>, SendError<Vec<u8>>> =
                                self.try_send_slice(&sub.key, ctx.get_response().get_body());
                            let _: Status = sended_hook(stream, ctx).await;
                        }
                        return true;
                    }
                },
                recv_step = sub.recv() => {
                    match recv_step {
                        WsRoomRecv::Frame(frame) => {
                            if !send_sparse_ws_frame(stream, sub, frame).await {
                                return false;
                            }
                        }
                        WsRoomRecv::Lagged => continue,
                        WsRoomRecv::Closed => return false,
                    }
                }
            }
        }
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
        let Self {
            broadcast_map,
            sparse_hub,
            has_legacy_rooms,
        } = self;
        if has_legacy_rooms.load(Ordering::Acquire)
            && let Some((legacy_key, legacy_rx)) = broadcast_type.with_key(|key: &str| {
                broadcast_map
                    .subscribe(key)
                    .map(|rx: BroadcastReceiver<Vec<u8>>| (key.to_owned(), rx))
            })
        {
            drop(broadcast_type);
            Box::pin(self.run_legacy_connection(
                stream,
                ctx,
                legacy_key,
                legacy_rx,
                connected_hook,
                (request_hook, sended_hook, closed_hook),
            ))
            .await;
            return;
        }
        let mut sub: SparseWsSubscription =
            broadcast_type.with_key(|key: &str| sparse_hub.subscribe(key, capacity));
        drop(broadcast_type);
        let mut closed_called: bool = false;
        let connected: bool = connected_hook(stream, ctx).await.is_continue();
        drop(connected_hook);
        if connected {
            closed_called = self
                .run_sparse_loop(
                    stream,
                    ctx,
                    &mut sub,
                    (&request_hook, &sended_hook, &closed_hook),
                )
                .await;
        }
        if !closed_called {
            ctx.get_mut_response().get_mut_body().clear();
            closed_hook(stream, ctx).await;
            if !ctx.get_response().get_body().is_empty() {
                let body: Vec<u8> = take(ctx.get_mut_response().get_mut_body());
                let _: Result<Option<usize>, SendError<Vec<u8>>> =
                    self.try_send_by_key(&sub.key, body);
            }
        }
        if has_legacy_rooms.load(Ordering::Acquire) {
            let key: Arc<str> = Arc::clone(&sub.key);
            drop(sub);
            if broadcast_map.receiver_count(key.as_ref()) == Some(0) {
                let _: Option<Broadcast<Vec<u8>>> = broadcast_map.unsubscribe(key.as_ref());
            }
        } else {
            drop(sub);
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
    #[inline(always)]
    pub fn get() -> Option<&'static Self> {
        WEBSOCKET_PLUGIN.get()
    }

    /// Returns the shared [`WebSocket`] broadcast hub.
    ///
    /// # Returns
    ///
    /// - `&WebSocket` - Shared WebSocket hub.
    #[inline(always)]
    pub fn get_websocket(&self) -> &WebSocket {
        let Self { websocket } = self;
        websocket
    }
}
