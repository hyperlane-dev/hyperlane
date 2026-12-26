/// Raw IPv4 16-bit prefix interval `(start, end, prefix_len, order, record_idx)`.
pub(crate) type V4RawInterval = (u16, u16, u8, usize, u16);

/// Raw IPv6 128-bit prefix interval `(start, end, prefix_len, order, record_idx)`.
pub(crate) type V6RawInterval = (u128, u128, u8, usize, u16);
