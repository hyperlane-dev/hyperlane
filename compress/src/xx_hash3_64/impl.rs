use super::*;

/// Default construction for [`XxHash3_64`].
impl Default for XxHash3_64 {
    /// Builds a hasher without initializing unused streaming or prefix storage.
    ///
    /// # Returns
    ///
    /// - `Self` - The allocation-free hasher.
    #[inline(always)]
    fn default() -> Self {
        Self {
            prefix_len: 0,
            prefix: [const { MaybeUninit::uninit() }; HASH_PREFIX_CAPACITY],
            raw: MaybeUninit::uninit(),
        }
    }
}

/// Clone implementation for [`XxHash3_64`].
impl Clone for XxHash3_64 {
    /// Clones the hasher while copying only the initialized prefix or streaming state.
    ///
    /// # Returns
    ///
    /// - `Self` - A cloned hasher with identical state.
    #[inline(always)]
    fn clone(&self) -> Self {
        let Self {
            prefix_len,
            prefix: src_prefix,
            raw: src_raw,
        } = self;
        let len: usize = *prefix_len;
        let mut prefix: [MaybeUninit<u8>; HASH_PREFIX_CAPACITY] =
            [const { MaybeUninit::uninit() }; HASH_PREFIX_CAPACITY];
        let mut raw: MaybeUninit<RawHasher<&'static [u8; DEFAULT_SECRET_LENGTH]>> =
            MaybeUninit::uninit();
        if len == HASH_STREAMING_STATE {
            // SAFETY: `len == HASH_STREAMING_STATE` guarantees `src_raw` was initialized in `spill_to_raw`.
            let cloned: RawHasher<&'static [u8; DEFAULT_SECRET_LENGTH]> =
                unsafe { src_raw.assume_init_ref().clone() };
            raw.write(cloned);
        } else if len > 0 {
            // SAFETY: `0..len` was initialized in `src_prefix` and `len <= HASH_PREFIX_CAPACITY`.
            unsafe {
                ptr::copy_nonoverlapping(src_prefix.as_ptr(), prefix.as_mut_ptr(), len);
            }
        }
        Self {
            prefix_len: len,
            prefix,
            raw,
        }
    }
}

/// Inherent cold helpers for [`XxHash3_64`].
impl XxHash3_64 {
    /// Transitions from the inline short-key prefix buffer to the inline streaming hasher without heap allocation.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - The incoming bytes that overflowed `HASH_PREFIX_CAPACITY`.
    #[cold]
    #[inline(never)]
    fn spill_to_raw(&mut self, bytes: &[u8]) {
        let Self {
            prefix_len,
            prefix,
            raw,
        } = self;
        if *prefix_len == HASH_STREAMING_STATE {
            // SAFETY: `*prefix_len == HASH_STREAMING_STATE` guarantees `raw` is already initialized.
            let hasher: &mut RawHasher<&'static [u8; DEFAULT_SECRET_LENGTH]> =
                unsafe { raw.assume_init_mut() };
            hasher.write(bytes);
            return;
        }
        let current_len: usize = *prefix_len;
        let hasher: &mut RawHasher<&'static [u8; DEFAULT_SECRET_LENGTH]> =
            raw.write(RawHasher::new(SecretBuffer::default()));
        if current_len > 0 {
            // SAFETY: `0..current_len` bytes in `prefix` were initialized by prior writes.
            let initialized: &[u8] =
                unsafe { slice::from_raw_parts(prefix.as_ptr().cast::<u8>(), current_len) };
            hasher.write(initialized);
        }
        hasher.write(bytes);
        *prefix_len = HASH_STREAMING_STATE;
    }
}

/// Implements `impl core::hash::Hasher for XxHash3_64`.
impl core::hash::Hasher for XxHash3_64 {
    /// Feeds bytes into the same XXH3 stream while deferring large-state setup.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - The bytes to hash.
    #[inline(always)]
    fn write(&mut self, bytes: &[u8]) {
        let Self {
            prefix_len, prefix, ..
        } = self;
        let current_len: usize = *prefix_len;
        let incoming_len: usize = bytes.len();
        if current_len.saturating_add(incoming_len) <= HASH_PREFIX_CAPACITY {
            // SAFETY: `current_len + incoming_len <= HASH_PREFIX_CAPACITY` and
            // `MaybeUninit<u8>` has identical layout to `u8`.
            unsafe {
                let src: *const u8 = bytes.as_ptr();
                let dst: *mut u8 = prefix.as_mut_ptr().add(current_len).cast::<u8>();
                if incoming_len <= 16 {
                    if incoming_len >= 8 {
                        ptr::write_unaligned(
                            dst.cast::<u64>(),
                            ptr::read_unaligned(src.cast::<u64>()),
                        );
                        ptr::write_unaligned(
                            dst.add(incoming_len - 8).cast::<u64>(),
                            ptr::read_unaligned(src.add(incoming_len - 8).cast::<u64>()),
                        );
                    } else if incoming_len >= 4 {
                        ptr::write_unaligned(
                            dst.cast::<u32>(),
                            ptr::read_unaligned(src.cast::<u32>()),
                        );
                        ptr::write_unaligned(
                            dst.add(incoming_len - 4).cast::<u32>(),
                            ptr::read_unaligned(src.add(incoming_len - 4).cast::<u32>()),
                        );
                    } else if incoming_len >= 2 {
                        ptr::write_unaligned(
                            dst.cast::<u16>(),
                            ptr::read_unaligned(src.cast::<u16>()),
                        );
                        dst.add(incoming_len - 1).write(*src.add(incoming_len - 1));
                    } else if incoming_len == 1 {
                        dst.write(*src);
                    }
                } else {
                    ptr::copy_nonoverlapping(src, dst, incoming_len);
                }
            }
            *prefix_len = current_len + incoming_len;
            return;
        }
        self.spill_to_raw(bytes);
    }

    /// Feeds a single byte into the uninitialized prefix buffer without slice copy overhead.
    ///
    /// # Arguments
    ///
    /// - `u8` - The byte to hash.
    #[inline(always)]
    fn write_u8(&mut self, value: u8) {
        let Self {
            prefix_len, prefix, ..
        } = self;
        let current_len: usize = *prefix_len;
        if current_len < HASH_PREFIX_CAPACITY {
            prefix[current_len].write(value);
            *prefix_len = current_len + 1;
            return;
        }
        self.spill_to_raw(&[value]);
    }

    /// Feeds a `u32` in native byte order into the prefix buffer without branch-ladder overhead.
    ///
    /// # Arguments
    ///
    /// - `u32` - The integer value to hash.
    #[inline(always)]
    fn write_u32(&mut self, value: u32) {
        let Self {
            prefix_len, prefix, ..
        } = self;
        let current_len: usize = *prefix_len;
        if current_len.saturating_add(4) <= HASH_PREFIX_CAPACITY {
            // SAFETY: `current_len + 4 <= HASH_PREFIX_CAPACITY` and `MaybeUninit<u8>` matches `u8`.
            unsafe {
                let dst: *mut u8 = prefix.as_mut_ptr().add(current_len).cast::<u8>();
                ptr::write_unaligned(dst.cast::<u32>(), value);
            }
            *prefix_len = current_len + 4;
            return;
        }
        self.spill_to_raw(&value.to_ne_bytes());
    }

    /// Feeds a `u64` in native byte order into the prefix buffer without branch-ladder overhead.
    ///
    /// # Arguments
    ///
    /// - `u64` - The integer value to hash.
    #[inline(always)]
    fn write_u64(&mut self, value: u64) {
        let Self {
            prefix_len, prefix, ..
        } = self;
        let current_len: usize = *prefix_len;
        if current_len.saturating_add(8) <= HASH_PREFIX_CAPACITY {
            // SAFETY: `current_len + 8 <= HASH_PREFIX_CAPACITY` and `MaybeUninit<u8>` matches `u8`.
            unsafe {
                let dst: *mut u8 = prefix.as_mut_ptr().add(current_len).cast::<u8>();
                ptr::write_unaligned(dst.cast::<u64>(), value);
            }
            *prefix_len = current_len + 8;
            return;
        }
        self.spill_to_raw(&value.to_ne_bytes());
    }

    /// Feeds a `usize` in native byte order into the prefix buffer without branch-ladder overhead.
    ///
    /// # Arguments
    ///
    /// - `usize` - The integer value to hash.
    #[inline(always)]
    fn write_usize(&mut self, value: usize) {
        let Self {
            prefix_len, prefix, ..
        } = self;
        let current_len: usize = *prefix_len;
        let width: usize = size_of::<usize>();
        if current_len.saturating_add(width) <= HASH_PREFIX_CAPACITY {
            // SAFETY: `current_len + size_of::<usize>() <= HASH_PREFIX_CAPACITY` and `MaybeUninit<u8>` matches `u8`.
            unsafe {
                let dst: *mut u8 = prefix.as_mut_ptr().add(current_len).cast::<u8>();
                ptr::write_unaligned(dst.cast::<usize>(), value);
            }
            *prefix_len = current_len + width;
            return;
        }
        self.spill_to_raw(&value.to_ne_bytes());
    }

    /// Reports the same hash irrespective of write boundaries or prefix overflow.
    ///
    /// # Returns
    ///
    /// - `u64` - The hash of all bytes written so far.
    #[inline(always)]
    fn finish(&self) -> u64 {
        let Self {
            prefix_len,
            prefix,
            raw,
        } = self;
        let len: usize = *prefix_len;
        if len <= XXH3_SHORT_LIMIT {
            // SAFETY: `0..len` bytes in `prefix` were initialized by prior writes and `len <= XXH3_SHORT_LIMIT`.
            return unsafe { hash_short_prefix(prefix.as_ptr().cast::<u8>(), len) };
        }
        if len <= HASH_PREFIX_CAPACITY {
            // SAFETY: `0..len` bytes in `prefix` were initialized by prior writes.
            let initialized: &[u8] =
                unsafe { slice::from_raw_parts(prefix.as_ptr().cast::<u8>(), len) };
            return hash_medium_prefix(initialized);
        }
        // SAFETY: `len == HASH_STREAMING_STATE` guarantees `raw` was initialized in `spill_to_raw`.
        unsafe { raw.assume_init_ref().finish() }
    }
}
