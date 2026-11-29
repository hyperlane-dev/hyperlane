use super::*;

/// Encodes binary data into a base64 string.
///
/// # Arguments
///
/// - `&[u8]` - The binary data to encode.
///
/// # Returns
///
/// - `String` - The base64 encoded string.
pub(crate) fn base64_encode(input: &[u8]) -> String {
    let out_len: usize = input.len().div_ceil(3) * 4;
    let mut encoded: Vec<u8> = Vec::with_capacity(out_len);
    let (chunks, remainder): (&[[u8; 3]], &[u8]) = input.as_chunks::<3>();
    for &[b0, b1, b2] in chunks {
        encoded.push(CHARS[(b0 >> 2) as usize]);
        encoded.push(CHARS[(((b0 & 0b11) << 4) | (b1 >> 4)) as usize]);
        encoded.push(CHARS[(((b1 & 0b1111) << 2) | (b2 >> 6)) as usize]);
        encoded.push(CHARS[(b2 & 0b11_1111) as usize]);
    }
    match remainder {
        [b0] => {
            encoded.push(CHARS[(*b0 >> 2) as usize]);
            encoded.push(CHARS[((*b0 & 0b11) << 4) as usize]);
            encoded.push(BASE64_PAD);
            encoded.push(BASE64_PAD);
        }
        [b0, b1] => {
            encoded.push(CHARS[(*b0 >> 2) as usize]);
            encoded.push(CHARS[(((*b0 & 0b11) << 4) | (*b1 >> 4)) as usize]);
            encoded.push(CHARS[((*b1 & 0b1111) << 2) as usize]);
            encoded.push(BASE64_PAD);
        }
        _ => {}
    }
    // SAFETY: Every byte pushed comes from `CHARS` or `'='`, all valid ASCII.
    unsafe { String::from_utf8_unchecked(encoded) }
}
