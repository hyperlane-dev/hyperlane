/// Canonical W3C Baggage HTTP header name (`baggage`).
pub const BAGGAGE_HEADER_NAME: &str = "baggage";

/// Context attribute key storing the per-request [`BaggageContext`].
pub const BAGGAGE_ATTR: &str = "hyperlane_baggage_context";

/// Default W3C Baggage maximum list members per request (`180`, W3C Baggage §3.2.1.3).
pub const DEFAULT_MAX_MEMBERS: usize = 180;

/// Default W3C Baggage maximum total header byte length (`8192`, W3C Baggage §3.2.1.3).
pub const DEFAULT_MAX_BYTES: usize = 8192;

/// Default maximum byte length permitted for a single baggage key (`256`).
pub const DEFAULT_MAX_KEY_LEN: usize = 256;

/// Default maximum byte length permitted for a single baggage value (`4096`).
pub const DEFAULT_MAX_VALUE_LEN: usize = 4096;

/// Default HTTP `400 Bad Request` body returned when `BaggageMode::Enforce` rejects a header.
pub const DEFAULT_REJECT_BODY: &str = "Invalid W3C baggage header";

/// Preformatted `Context` attribute map key for [`BAGGAGE_ATTR`].
pub(crate) const BAGGAGE_ATTR_MAP_KEY: &str = "External(\"hyperlane_baggage_context\")";

/// Preformatted `Context` attribute map key for staged synchronous rejection markers.
pub(crate) const ATTR_BAGGAGE_REJECT_MAP_KEY: &str =
    "External(\"hyperlane_baggage_reject_marker\")";

/// Small-map linear scan threshold avoiding SipHash probing on compact header and attribute maps.
pub(crate) const SMALL_MAP_SCAN_LIMIT: usize = 16;

/// NEON high-nibble class mask for exact RFC 7230 HTTP token (`tchar`) validation.
#[cfg(target_arch = "aarch64")]
pub(crate) const TCHAR_HI_LUT_NEON: [u8; 16] = [
    0x00, 0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// NEON low-nibble class mask for exact RFC 7230 HTTP token (`tchar`) validation.
#[cfg(target_arch = "aarch64")]
pub(crate) const TCHAR_LO_LUT_NEON: [u8; 16] = [
    0x3A, 0x3F, 0x3E, 0x3F, 0x3F, 0x3F, 0x3F, 0x3F, 0x3E, 0x3E, 0x3D, 0x15, 0x34, 0x15, 0x3D, 0x1C,
];

/// NEON high-nibble class mask for exact W3C `baggage-octet` validation.
#[cfg(target_arch = "aarch64")]
pub(crate) const BAGGAGE_OCTET_HI_LUT_NEON: [u8; 16] = [
    0x00, 0x00, 0x01, 0x02, 0x04, 0x08, 0x04, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// NEON low-nibble class mask for exact W3C `baggage-octet` validation.
#[cfg(target_arch = "aarch64")]
pub(crate) const BAGGAGE_OCTET_LO_LUT_NEON: [u8; 16] = [
    0x1E, 0x1F, 0x1E, 0x1F, 0x1F, 0x1F, 0x1F, 0x1F, 0x1F, 0x1F, 0x1F, 0x1D, 0x16, 0x1F, 0x1F, 0x0F,
];

/// Stack serialization buffer capacity (512 bytes) covering standard baggage headers without heap spills.
pub(crate) const STACK_SERIALIZE_CAP: usize = 512;

/// Number of cache-line-aligned atomic telemetry stripes eliminating cross-core false sharing.
pub(crate) const TELEMETRY_STRIPE_COUNT: usize = 32;

/// Bitmask mapping a thread stripe index into `0..TELEMETRY_STRIPE_COUNT`.
pub(crate) const TELEMETRY_STRIPE_MASK: usize = TELEMETRY_STRIPE_COUNT - 1;

/// Maximum permitted length for a configured response header name.
pub(crate) const MAX_HEADER_NAME_LEN: usize = 128;

/// HTTP `400 Bad Request` status line prefix for frozen HTTP/1.1 rejection responses.
pub(crate) const REJECT_H1_PREFIX: &str =
    "HTTP/1.1 400 Bad Request\r\ncontent-type: text/plain; charset=utf-8\r\ncontent-length: ";

/// CRLF separator terminating HTTP/1.1 headers before the rejection body.
pub(crate) const REJECT_H1_HEAD_END: &str = "\r\n\r\n";

/// Plain-text content-type header value used for HTTP/2 and HTTP/3 rejection responses.
pub(crate) const REJECT_CONTENT_TYPE: &str = "text/plain; charset=utf-8";

/// Lowercase ASCII lookup table for RFC 7230 HTTP token bytes (`tchar`).
pub(crate) const TCHAR_TABLE: [bool; 256] = {
    let mut table: [bool; 256] = [false; 256];
    let mut b: usize = 0;
    while b < 256 {
        let byte: u8 = b as u8;
        let is_alnum: bool = byte.is_ascii_alphanumeric();
        let is_sym: bool = matches!(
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
        table[b] = is_alnum || is_sym;
        b += 1;
    }
    table
};

/// Lookup table for W3C Baggage `baggage-octet` bytes (`%x21 / %x23-2B / %x2D-3A / %x3C-5B / %x5D-7E`).
pub(crate) const BAGGAGE_OCTET_TABLE: [bool; 256] = {
    let mut table: [bool; 256] = [false; 256];
    let mut b: usize = 0x21;
    while b <= 0x7E {
        let byte: u8 = b as u8;
        let forbidden: bool = byte == b'"' || byte == b',' || byte == b';' || byte == b'\\';
        table[b] = !forbidden;
        b += 1;
    }
    table
};

/// ASCII space byte (`0x20`).
pub(crate) const ASCII_SPACE_BYTE: u8 = b' ';

/// ASCII horizontal tab byte (`0x09`).
pub(crate) const ASCII_TAB_BYTE: u8 = b'\t';

/// ASCII DEL control byte (`0x7F`).
#[cfg(not(target_arch = "aarch64"))]
pub(crate) const ASCII_DEL_BYTE: u8 = 0x7F;

/// ASCII double-quote byte (`"`), forbidden inside `baggage-octet`.
#[cfg(target_arch = "x86_64")]
pub(crate) const ASCII_QUOTE_BYTE: u8 = b'"';

/// ASCII comma byte (`,`), separating baggage list members.
pub(crate) const ASCII_COMMA_BYTE: u8 = b',';

/// ASCII semicolon byte (`;`), separating baggage properties.
pub(crate) const ASCII_SEMI_BYTE: u8 = b';';

/// ASCII backslash byte (`\`), forbidden inside `baggage-octet`.
#[cfg(target_arch = "x86_64")]
pub(crate) const ASCII_BACKSLASH_BYTE: u8 = b'\\';

/// ASCII percent byte (`%`), introducing `%HH` percent-encoded octets.
pub(crate) const ASCII_PERCENT_BYTE: u8 = b'%';

/// ASCII equals byte (`=`), separating keys and values.
pub(crate) const ASCII_EQUALS_BYTE: u8 = b'=';

/// SWAR high-bit lane mask (`0x80` per byte) for non-ASCII platforms.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_HI_BITS: u64 = 0x8080_8080_8080_8080;

/// SWAR per-byte `0x01` lane mask.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_LO_ONES: u64 = 0x0101_0101_0101_0101;

/// SWAR threshold detecting bytes `<= 0x20`.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_LOW_BOUND: u64 = 0x2121_2121_2121_2121;

/// SWAR mask targeting DEL (`0x7F`).
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_DEL_MASK: u64 = 0x7F7F_7F7F_7F7F_7F7F;

/// SWAR broadcast mask for `"` (`0x22`).
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_QUOTE_MASK: u64 = 0x2222_2222_2222_2222;

/// SWAR broadcast mask for `,` (`0x2C`).
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_COMMA_MASK: u64 = 0x2C2C_2C2C_2C2C_2C2C;

/// SWAR broadcast mask for `;` (`0x3B`).
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_SEMI_MASK: u64 = 0x3B3B_3B3B_3B3B_3B3B;

/// SWAR broadcast mask for `\` (`0x5C`).
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_BACKSLASH_MASK: u64 = 0x5C5C_5C5C_5C5C_5C5C;

/// SWAR broadcast mask for `%` (`0x25`).
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_PERCENT_MASK: u64 = 0x2525_2525_2525_2525;

/// Diagnostic error text for invalid baggage member keys.
pub(crate) const ERR_INVALID_KEY: &str =
    "baggage key must be a valid non-empty RFC 7230 token within length limits";

/// Diagnostic error text for invalid baggage member values.
pub(crate) const ERR_INVALID_VALUE: &str =
    "baggage value must contain valid W3C baggage-octets and percent-encoding within length limits";

/// Diagnostic error text for invalid baggage property keys.
pub(crate) const ERR_INVALID_PROPERTY_KEY: &str =
    "baggage property key must be a valid non-empty RFC 7230 token";

/// Diagnostic error text for invalid baggage property values.
pub(crate) const ERR_INVALID_PROPERTY_VALUE: &str =
    "baggage property value must contain valid W3C baggage-octets and percent-encoding";

/// Diagnostic error text for invalid response header names.
pub(crate) const ERR_INVALID_HEADER_NAME: &str =
    "baggage response header name must be a valid non-empty HTTP header token";

/// Diagnostic error text for zero or invalid numeric limits.
pub(crate) const ERR_INVALID_LIMIT: &str = "baggage limits must be positive non-zero values";

/// Diagnostic error text for duplicate global initialization.
pub(crate) const ERR_ALREADY_INITIALIZED: &str = "baggage plugin is already initialized";

/// Diagnostic error text for malformed incoming W3C Baggage headers.
pub(crate) const ERR_MALFORMED_HEADER: &str = "malformed W3C baggage header";

/// Diagnostic error text for incoming W3C Baggage headers exceeding configured budgets.
pub(crate) const ERR_LIMITS_EXCEEDED: &str = "W3C baggage header exceeded configured limits";

/// Preset strict-enforce maximum member count.
pub(crate) const PRESET_STRICT_MAX_MEMBERS: usize = 64;

/// Preset strict-enforce maximum byte budget.
pub(crate) const PRESET_STRICT_MAX_BYTES: usize = 4096;

/// Preset minimal-allowlist maximum member count.
pub(crate) const PRESET_MINIMAL_MAX_MEMBERS: usize = 32;

/// Preset minimal-allowlist maximum byte budget.
pub(crate) const PRESET_MINIMAL_MAX_BYTES: usize = 2048;

/// Debug display name for [`BaggageEngine`].
pub(crate) const ENGINE_DEBUG_NAME: &str = "BaggageEngine";

/// Debug field label for [`BaggageMode`].
pub(crate) const ENGINE_DEBUG_MODE_FIELD: &str = "mode";

/// Debug field label for `max_members`.
pub(crate) const ENGINE_DEBUG_MAX_MEMBERS_FIELD: &str = "max_members";

/// Debug field label for `max_bytes`.
pub(crate) const ENGINE_DEBUG_MAX_BYTES_FIELD: &str = "max_bytes";

/// Debug field label for `echo_response_header`.
pub(crate) const ENGINE_DEBUG_ECHO_FIELD: &str = "echo_response_header";
