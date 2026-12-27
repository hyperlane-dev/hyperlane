/// Base64 encoding character set.
///
/// Contains the 64 characters used in standard base64 encoding:
/// A-Z, a-z, 0-9, '+', and '/'.
pub(crate) const CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Padding byte appended to trailing base64 groups.
pub(crate) const BASE64_PAD: u8 = b'=';

/// Stack buffer capacity for zero-intermediate-allocation `username:password` Basic auth encoding.
pub(crate) const BASIC_AUTH_STACK_CAP: usize = 256;

/// NEON byte-shuffle indices unpacking 12 input bytes into 4 `[b1, b0, b2, b1]` 32-bit lanes.
#[cfg(target_arch = "aarch64")]
pub(crate) const REQ_BASE64_SHUFFLE_NEON: [u8; 16] =
    [1, 0, 2, 1, 4, 3, 5, 4, 7, 6, 8, 7, 10, 9, 11, 10];
