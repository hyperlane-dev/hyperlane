use super::*;

/// Maximum number of bytes in a chunk size or trailer line, including CRLF.
pub(crate) const MAX_CHUNK_LINE_BYTES: usize = 8 * 1024;

/// Maximum total number of extension bytes across all chunk size lines.
pub(crate) const MAX_CHUNK_EXTENSION_BYTES: usize = 64 * 1024;

/// Maximum number of bytes in the trailer section, including its final CRLF.
pub(crate) const MAX_CHUNK_TRAILER_BYTES: usize = 64 * 1024;

/// Error returned when chunk framing is malformed or incomplete.
pub(crate) const INVALID_CHUNK: RequestError = RequestError::HttpRead(HttpStatus::BadRequest);

/// ASCII double-quote delimiter for chunk extension quoted strings.
pub(crate) const CHUNK_QUOTE_U8: u8 = b'"';

/// ASCII `'0'` byte for chunk-size hexadecimal decoding.
pub(crate) const CHUNK_HEX_ZERO: u8 = b'0';

/// ASCII `'9'` byte for chunk-size hexadecimal decoding.
pub(crate) const CHUNK_HEX_NINE: u8 = b'9';

/// ASCII `'a'` byte for chunk-size hexadecimal decoding.
pub(crate) const CHUNK_HEX_LOWER_A: u8 = b'a';

/// ASCII `'f'` byte for chunk-size hexadecimal decoding.
pub(crate) const CHUNK_HEX_LOWER_F: u8 = b'f';

/// ASCII `'A'` byte for chunk-size hexadecimal decoding.
pub(crate) const CHUNK_HEX_UPPER_A: u8 = b'A';

/// ASCII `'F'` byte for chunk-size hexadecimal decoding.
pub(crate) const CHUNK_HEX_UPPER_F: u8 = b'F';

/// Sentinel value in [`CHUNK_HEX_LUT`] marking non-hexadecimal bytes.
pub(crate) const CHUNK_HEX_INVALID: u8 = 0xFF;

/// 256-byte branchless hexadecimal digit lookup table for chunk-size decoding.
pub(crate) const CHUNK_HEX_LUT: [u8; 256] = {
    let mut table: [u8; 256] = [CHUNK_HEX_INVALID; 256];
    let mut b: usize = CHUNK_HEX_ZERO as usize;
    while b <= CHUNK_HEX_NINE as usize {
        table[b] = (b - CHUNK_HEX_ZERO as usize) as u8;
        b += 1;
    }
    let mut b: usize = CHUNK_HEX_LOWER_A as usize;
    while b <= CHUNK_HEX_LOWER_F as usize {
        table[b] = (b - CHUNK_HEX_LOWER_A as usize + 10) as u8;
        b += 1;
    }
    let mut b: usize = CHUNK_HEX_UPPER_A as usize;
    while b <= CHUNK_HEX_UPPER_F as usize {
        table[b] = (b - CHUNK_HEX_UPPER_A as usize + 10) as u8;
        b += 1;
    }
    table
};

/// Error returned when the chunk metadata exceeds its bounds.
pub(crate) const CHUNK_METADATA_TOO_LARGE: RequestError =
    RequestError::HeaderLineTooLong(HttpStatus::RequestHeaderFieldsTooLarge);
