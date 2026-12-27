/// The `Content-Type` value that declares a `multipart/form-data` body.
pub(crate) const MULTIPART_FORM_DATA: &str = "multipart/form-data";

/// The `boundary` parameter name carried by a `multipart/form-data` content type.
pub(crate) const MULTIPART_BOUNDARY_PARAMETER: &str = "boundary";

/// The `name` parameter name carried by a part `Content-Disposition` header.
pub(crate) const MULTIPART_NAME_PARAMETER: &str = "name";

/// The `Content-Disposition` header name carried by every `multipart/form-data` part.
pub(crate) const MULTIPART_CONTENT_DISPOSITION: &str = "content-disposition";

/// The dash pair that opens a boundary line and closes the closing boundary.
pub(crate) const MULTIPART_DELIMITER_DASH: &str = "--";

/// The quote character wrapping a `Content-Disposition` or `boundary` parameter value.
pub(crate) const MULTIPART_PARAMETER_QUOTE: &str = "\"";

/// The maximum number of parts accepted from a single `multipart/form-data` body.
pub(crate) const MULTIPART_MAX_PARTS: usize = 1024;

/// Stack buffer capacity for formatting a multipart `--<boundary>` delimiter without heap allocation.
pub(crate) const MULTIPART_STACK_DELIMITER_CAP: usize = 128;

/// The bare line feed used by lenient parsers that accept `\n` line breaks.
pub(crate) const MULTIPART_LINE_FEED: &[u8] = b"\n";

/// The offset turning a hexadecimal letter digit into its numeric value.
pub(crate) const HEX_LOWER_OFFSET: u8 = 10;

/// The blank-line separator between a part header block and its payload.
pub(crate) const MULTIPART_HEADER_SEPARATOR: &[u8] = b"\n\n";

/// The byte offset consumed by [`MULTIPART_HEADER_SEPARATOR`].
pub(crate) const MULTIPART_HEADER_SEPARATOR_LEN: usize = 2;

/// The byte a `+` in a URL-encoded form stands in for.
pub(crate) const URL_ENCODED_SPACE: u8 = b' ';

/// The byte that opens a percent escape in a URL-encoded form.
pub(crate) const URL_ENCODED_PERCENT: u8 = b'%';

/// The byte that stands in for a space in a URL-encoded form.
pub(crate) const URL_ENCODED_PLUS: u8 = b'+';

/// High-bit mask detecting non-ASCII UTF-8 bytes in a single SIMD form scan.
pub(crate) const URL_ENCODED_ASCII_HIGH_BIT: u8 = 0x80;

/// Bitwise XOR delta converting ASCII `'+'` (`0x2B`) into `' '` (`0x20`) branchlessly in SIMD.
pub(crate) const URL_ENCODED_PLUS_SPACE_XOR: u8 = URL_ENCODED_PLUS ^ URL_ENCODED_SPACE;

/// The first byte of the decimal digit range in a percent escape.
pub(crate) const HEX_DIGIT_ZERO: u8 = b'0';

/// The last byte of the decimal digit range in a percent escape.
pub(crate) const HEX_DIGIT_NINE: u8 = b'9';

/// The first byte of the lowercase hexadecimal range in a percent escape.
pub(crate) const HEX_DIGIT_LOWER_A: u8 = b'a';

/// The last byte of the lowercase hexadecimal range in a percent escape.
pub(crate) const HEX_DIGIT_LOWER_F: u8 = b'f';

/// The first byte of the uppercase hexadecimal range in a percent escape.
pub(crate) const HEX_DIGIT_UPPER_A: u8 = b'A';

/// The last byte of the uppercase hexadecimal range in a percent escape.
pub(crate) const HEX_DIGIT_UPPER_F: u8 = b'F';

/// Double-quote byte toggling quoted-string state in header parameters.
pub(crate) const HEADER_PARAM_QUOTE: u8 = b'"';

/// Backslash byte escaping the next character inside a quoted header parameter.
pub(crate) const HEADER_PARAM_BACKSLASH: u8 = b'\\';

/// Sentinel entry in [`FORM_HEX_LUT`] marking non-hexadecimal bytes.
pub(crate) const FORM_HEX_INVALID: u8 = 0xFF;

/// 256-entry lookup table mapping ASCII hexadecimal digits to `0..=15` (or [`FORM_HEX_INVALID`]).
pub(crate) const FORM_HEX_LUT: [u8; 256] = {
    let mut table: [u8; 256] = [FORM_HEX_INVALID; 256];
    let mut i: usize = 0;
    while i < 256 {
        let byte: u8 = i as u8;
        if byte >= HEX_DIGIT_ZERO && byte <= HEX_DIGIT_NINE {
            table[i] = byte - HEX_DIGIT_ZERO;
        } else if byte >= HEX_DIGIT_LOWER_A && byte <= HEX_DIGIT_LOWER_F {
            table[i] = byte - HEX_DIGIT_LOWER_A + HEX_LOWER_OFFSET;
        } else if byte >= HEX_DIGIT_UPPER_A && byte <= HEX_DIGIT_UPPER_F {
            table[i] = byte - HEX_DIGIT_UPPER_A + HEX_LOWER_OFFSET;
        }
        i += 1;
    }
    table
};
