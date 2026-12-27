use super::*;

/// The content type a response announces when the application chose none.
///
/// # Returns
///
/// - `&'static str` - The default content type.
#[inline(always)]
pub(crate) fn default_content_type() -> &'static str {
    DEFAULT_CONTENT_TYPE_VALUE
}

/// Renders a body length into the digits of a caller-owned uninitialized buffer.
///
/// Lengths below 100 slice directly into the static two-digit lookup table without
/// touching stack storage; larger values format into `buffer` without zero-initialization.
///
/// # Arguments
///
/// - `usize` - The length to render.
/// - `&mut [MaybeUninit<u8>; B_20]` - Uninitialized stack buffer used when `length >= 100`.
///
/// # Returns
///
/// - `&str` - The rendered digits.
#[inline(always)]
pub(crate) fn render_length(length: usize, buffer: &mut [MaybeUninit<u8>; B_20]) -> &str {
    if length < 10 {
        let idx: usize = length * 2 + 1;
        // SAFETY: Every byte in `DIGITS_200` is an ASCII digit (`b'0'..=b'9'`).
        return unsafe { from_utf8_unchecked(&DIGITS_200[idx..idx + 1]) };
    }
    if length < 100 {
        let pair: usize = length * 2;
        // SAFETY: Both bytes from `DIGITS_200` are ASCII digits (`b'0'..=b'9'`).
        return unsafe { from_utf8_unchecked(&DIGITS_200[pair..pair + 2]) };
    }
    let mut cursor: usize = B_20;
    let mut remaining: usize = length;
    while remaining >= 100 {
        let pair: usize = (remaining % 100) * 2;
        remaining /= 100;
        cursor -= 2;
        buffer[cursor].write(DIGITS_200[pair]);
        buffer[cursor + 1].write(DIGITS_200[pair + 1]);
    }
    if remaining < 10 {
        cursor -= 1;
        buffer[cursor].write((B_48 + remaining) as u8);
    } else {
        let pair: usize = remaining * 2;
        cursor -= 2;
        buffer[cursor].write(DIGITS_200[pair]);
        buffer[cursor + 1].write(DIGITS_200[pair + 1]);
    }
    // SAFETY: Every byte in `buffer[cursor..B_20]` was initialized with ASCII digits (`b'0'..=b'9'`).
    let digits: &[u8] =
        unsafe { RawCast::uninit_slice_assume_init(&buffer[cursor..], B_20 - cursor) };
    // SAFETY: Every byte in `digits` is an ASCII digit (`b'0'..=b'9'`).
    unsafe { from_utf8_unchecked(digits) }
}
