/// Default replacement token used when redacting a header value completely or when its length is within `preserve_last`.
pub const DEFAULT_REDACT_REPLACEMENT: &str = "[REDACTED]";

/// Default masking character used when preserving a trailing suffix during header redaction.
pub const DEFAULT_MASK_CHAR: char = '*';

/// HTTP method bit for `GET`.
pub const METHOD_MASK_GET: u16 = 1 << 0;

/// HTTP method bit for `POST`.
pub const METHOD_MASK_POST: u16 = 1 << 1;

/// HTTP method bit for `PUT`.
pub const METHOD_MASK_PUT: u16 = 1 << 2;

/// HTTP method bit for `DELETE`.
pub const METHOD_MASK_DELETE: u16 = 1 << 3;

/// HTTP method bit for `PATCH`.
pub const METHOD_MASK_PATCH: u16 = 1 << 4;

/// HTTP method bit for `HEAD`.
pub const METHOD_MASK_HEAD: u16 = 1 << 5;

/// HTTP method bit for `OPTIONS`.
pub const METHOD_MASK_OPTIONS: u16 = 1 << 6;

/// HTTP method bit for `CONNECT`.
pub const METHOD_MASK_CONNECT: u16 = 1 << 7;

/// HTTP method bit for `TRACE`.
pub const METHOD_MASK_TRACE: u16 = 1 << 8;

/// HTTP method bit for custom or unknown HTTP methods.
pub const METHOD_MASK_OTHER: u16 = 1 << 9;

/// HTTP method bitmask matching all HTTP methods.
pub const METHOD_MASK_ALL: u16 = 0x03FF;

/// Response status-class bit matching `1xx` (`100..=199`) informational responses.
pub const STATUS_CLASS_1XX: u8 = 1 << 0;

/// Response status-class bit matching `2xx` (`200..=299`) successful responses.
pub const STATUS_CLASS_2XX: u8 = 1 << 1;

/// Response status-class bit matching `3xx` (`300..=399`) redirection responses.
pub const STATUS_CLASS_3XX: u8 = 1 << 2;

/// Response status-class bit matching `4xx` (`400..=499`) client-error responses.
pub const STATUS_CLASS_4XX: u8 = 1 << 3;

/// Response status-class bit matching `5xx` (`500..=599`) server-error responses.
pub const STATUS_CLASS_5XX: u8 = 1 << 4;

/// Response status-class bitmask matching all HTTP status classes (`1xx`..=`5xx`).
pub const STATUS_CLASS_ALL: u8 = 0x1F;

/// Number of cache-line-aligned atomic telemetry stripes eliminating false sharing across workers.
pub(crate) const TELEMETRY_STRIPE_COUNT: usize = 32;

/// Maximum exact paths stored in a linear slice before upgrading to an `XxHash3_64` hash set.
pub(crate) const EXACT_SET_THRESHOLD: usize = 8;

/// Stack copy capacity in bytes for zero-allocation path slicing during header transformation.
pub(crate) const PATH_STACK_CAP: usize = 256;

/// Minimum valid HTTP status code accepted in exact status filters.
pub(crate) const MIN_HTTP_STATUS: usize = 100;

/// Maximum valid HTTP status code accepted in exact status filters.
pub(crate) const MAX_HTTP_STATUS: usize = 599;

/// Root HTTP path prefix `/`.
pub(crate) const ROOT_PATH: &str = "/";

/// Error message prefix for invalid RFC 9110 header names.
pub(crate) const ERR_INVALID_HEADER_NAME: &str = "invalid RFC 9110 header name: ";

/// Error message prefix for invalid RFC 9110 header values.
pub(crate) const ERR_INVALID_HEADER_VALUE: &str = "invalid RFC 9110 header value: ";

/// Error message prefix for invalid RFC 9110 header prefixes.
pub(crate) const ERR_INVALID_HEADER_PREFIX: &str = "invalid RFC 9110 header prefix: ";

/// Error message prefix for invalid route paths or prefixes.
pub(crate) const ERR_INVALID_PATH: &str = "invalid route path or prefix: ";

/// Error message prefix for invalid HTTP status codes.
pub(crate) const ERR_INVALID_STATUS_CODE: &str = "invalid HTTP status code: ";

/// Error message prefix for invalid redaction mask characters.
pub(crate) const ERR_INVALID_MASK_CHAR: &str = "invalid redaction mask character";

/// Error message when a rename rule targets the same header name case-insensitively.
pub(crate) const ERR_SAME_RENAME_TARGET: &str = "rename source and destination header names match";

/// Error message when compiling a configuration with zero rules.
pub(crate) const ERR_EMPTY_RULES: &str =
    "header transform configuration requires at least one rule";

/// Error message when global plugin initialization is attempted more than once.
pub(crate) const ERR_ALREADY_INITIALIZED: &str = "header transform plugin is already initialized";

/// SWAR constant with the lowest bit set in every byte lane of a `u64`.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_LO_ONES: u64 = 0x0101_0101_0101_0101;

/// SWAR constant with the highest bit set in every byte lane of a `u64`.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_HIGH_BITS: u64 = 0x8080_8080_8080_8080;

/// SWAR constant repeating ASCII space (`0x20`) across all 8 lanes of a `u64`.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_SPACES: u64 = 0x2020_2020_2020_2020;

/// SWAR constant repeating ASCII DEL (`0x7F`) across all 8 lanes of a `u64`.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_DEL: u64 = 0x7F7F_7F7F_7F7F_7F7F;

/// Lookup table classifying RFC 9110 `tchar` header-name token bytes in `O(1)`.
pub(crate) const TCHAR_TABLE: [bool; 256] = {
    let mut table: [bool; 256] = [false; 256];
    let mut idx: usize = 0;
    while idx < 256 {
        let byte: u8 = idx as u8;
        table[idx] = byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'|'
                    | b'~'
            );
        idx += 1;
    }
    table
};
