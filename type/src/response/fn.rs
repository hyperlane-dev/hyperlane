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

/// Renders a body length into the digits of a caller-owned buffer.
///
/// The length is announced on every response, so it is rendered without
/// allocating: the digits are written into the buffer the caller owns and the
/// caller copies them into the header.
///
/// # Arguments
///
/// - `usize` - The length to render.
/// - `&mut [u8]` - The buffer the digits are written into.
///
/// # Returns
///
/// - `&str` - The rendered digits.
#[inline(always)]
pub(crate) fn render_length(length: usize, buffer: &mut [u8]) -> &str {
    let mut cursor: usize = buffer.len();
    let mut remaining: usize = length;
    loop {
        cursor -= 1;
        buffer[cursor] = (B_48 + remaining % B_10) as u8;
        remaining /= B_10;
        if remaining == 0 {
            break;
        }
    }
    // SAFETY: Every byte written into `buffer[cursor..]` is an ASCII digit (`b'0'..=b'9'`).
    unsafe { from_utf8_unchecked(&buffer[cursor..]) }
}
