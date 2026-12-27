/// W3C `Cross-Origin-Opener-Policy` HTTP response header name (lowercase).
pub const HEADER_COOP: &str = "cross-origin-opener-policy";

/// W3C `Cross-Origin-Opener-Policy-Report-Only` HTTP response header name (lowercase).
pub const HEADER_COOP_REPORT_ONLY: &str = "cross-origin-opener-policy-report-only";

/// W3C `Cross-Origin-Embedder-Policy` HTTP response header name (lowercase).
pub const HEADER_COEP: &str = "cross-origin-embedder-policy";

/// W3C `Cross-Origin-Embedder-Policy-Report-Only` HTTP response header name (lowercase).
pub const HEADER_COEP_REPORT_ONLY: &str = "cross-origin-embedder-policy-report-only";

/// Fetch `Cross-Origin-Resource-Policy` HTTP response header name (lowercase).
pub const HEADER_CORP: &str = "cross-origin-resource-policy";

/// HTML `Origin-Agent-Cluster` HTTP response header name (lowercase).
pub const HEADER_ORIGIN_AGENT_CLUSTER: &str = "origin-agent-cluster";

/// Context attribute key storing the matched cross-origin isolation decision metadata.
pub const ATTR_COI_DECISION: &str = "hyperlane.cross_origin_isolation.decision";

/// RFC 8941 structured boolean true value emitted for `Origin-Agent-Cluster`.
pub const VALUE_ORIGIN_AGENT_CLUSTER_ENABLED: &str = "?1";

/// Maximum permitted byte length for a `report-to` Reporting API endpoint token.
pub const MAX_REPORT_TO_ENDPOINT_LEN: usize = 128;

/// Number of cache-line-aligned atomic telemetry stripes (`32`).
pub(crate) const TELEMETRY_STRIPES: usize = 32;

/// Maximum bucket capacity for capacity-bounded linear scan avoiding SipHash.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Bit flag indicating `cross-origin-resource-policy` was visited in single-pass response mutation.
pub(crate) const COI_BIT_CORP: u8 = 1 << 0;

/// Bit flag indicating `cross-origin-opener-policy` was visited in single-pass response mutation.
pub(crate) const COI_BIT_COOP: u8 = 1 << 1;

/// Bit flag indicating `cross-origin-embedder-policy` was visited in single-pass response mutation.
pub(crate) const COI_BIT_COEP: u8 = 1 << 2;

/// Bit flag indicating `origin-agent-cluster` was visited in single-pass response mutation.
pub(crate) const COI_BIT_OAC: u8 = 1 << 3;

/// Bit flag indicating `cross-origin-opener-policy-report-only` was visited in single-pass response mutation.
pub(crate) const COI_BIT_COOP_RO: u8 = 1 << 4;

/// Bit flag indicating `cross-origin-embedder-policy-report-only` was visited in single-pass response mutation.
pub(crate) const COI_BIT_COEP_RO: u8 = 1 << 5;

/// Bitmask mapping a monotonic thread counter into `0..TELEMETRY_STRIPES`.
pub(crate) const TELEMETRY_STRIPE_MASK: usize = TELEMETRY_STRIPES - 1;

/// Preformatted `Context` attributes map key for [`ATTR_COI_DECISION`].
pub(crate) const ATTR_MAP_KEY_DECISION: &str =
    "External(\"hyperlane.cross_origin_isolation.decision\")";

/// Root path constant.
pub(crate) const ROOT_PATH: &str = "/";

/// COOP directive token `unsafe-none`.
pub(crate) const COOP_UNSAFE_NONE: &str = "unsafe-none";

/// COOP directive token `same-origin-allow-popups`.
pub(crate) const COOP_SAME_ORIGIN_ALLOW_POPUPS: &str = "same-origin-allow-popups";

/// COOP directive token `same-origin`.
pub(crate) const COOP_SAME_ORIGIN: &str = "same-origin";

/// COOP directive token `noopener-allow-popups`.
pub(crate) const COOP_NOOPENER_ALLOW_POPUPS: &str = "noopener-allow-popups";

/// COEP directive token `unsafe-none`.
pub(crate) const COEP_UNSAFE_NONE: &str = "unsafe-none";

/// COEP directive token `require-corp`.
pub(crate) const COEP_REQUIRE_CORP: &str = "require-corp";

/// COEP directive token `credentialless`.
pub(crate) const COEP_CREDENTIALLESS: &str = "credentialless";

/// CORP directive token `same-site`.
pub(crate) const CORP_SAME_SITE: &str = "same-site";

/// CORP directive token `same-origin`.
pub(crate) const CORP_SAME_ORIGIN: &str = "same-origin";

/// CORP directive token `cross-origin`.
pub(crate) const CORP_CROSS_ORIGIN: &str = "cross-origin";

/// Reporting API parameter prefix appended to COOP and COEP values (`"; report-to=\""`).
pub(crate) const REPORT_TO_PREFIX: &str = "; report-to=\"";

/// Closing quote character terminating the `report-to` parameter.
pub(crate) const REPORT_TO_SUFFIX: &str = "\"";

/// Lowercase HTML media type prefix `text/html`.
pub(crate) const MIME_TEXT_HTML: &[u8] = b"text/html";

/// Lowercase XHTML media type prefix `application/xhtml+xml`.
pub(crate) const MIME_XHTML: &[u8] = b"application/xhtml+xml";

/// ASCII space byte (`0x20`).
pub(crate) const BYTE_SPACE: u8 = 0x20;

/// ASCII horizontal tab byte (`0x09`).
pub(crate) const BYTE_TAB: u8 = 0x09;

/// ASCII DEL byte (`0x7F`).
pub(crate) const BYTE_DEL: u8 = 0x7F;

/// ASCII semicolon byte `;`.
pub(crate) const BYTE_SEMICOLON: u8 = b';';

/// ASCII forward slash byte `/`.
pub(crate) const BYTE_SLASH: u8 = b'/';

/// ASCII case-folding bit (`0x20`).
pub(crate) const BYTE_CASE_BIT: u8 = 0x20;

/// Packed 8-byte ASCII case-folding mask (`0x2020_2020_2020_2020`).
pub(crate) const CASE_FOLD_U64: u64 = 0x2020_2020_2020_2020;

/// Packed little-endian lowercase `"text/htm"` prefix (`b"text/htm"`).
pub(crate) const PACKED_TEXT_HTM: u64 = u64::from_le_bytes(*b"text/htm");

/// Lowercase `'l'` trailing byte of `"text/html"`.
pub(crate) const BYTE_LOWER_L: u8 = b'l';

/// NEON high-nibble bit selector table mapping `0..8` to `1 << h` and `8..16` to `0`.
#[cfg(target_arch = "aarch64")]
pub(crate) const TCHAR_NIBBLE_HI: [u8; 16] = [
    1 << 0,
    1 << 1,
    1 << 2,
    1 << 3,
    1 << 4,
    1 << 5,
    1 << 6,
    1 << 7,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
];

/// NEON low-nibble bitmask table derived at compile time from [`TCHAR_LUT`] for exact 16-byte validation.
#[cfg(target_arch = "aarch64")]
pub(crate) const TCHAR_NIBBLE_LO: [u8; 16] = {
    let mut lut: [u8; 16] = [0u8; 16];
    let mut b: usize = 0;
    while b < 128 {
        if TCHAR_LUT[b] != 0 {
            lut[b & 0x0F] |= 1u8 << (b >> 4);
        }
        b += 1;
    }
    lut
};

/// 256-entry RFC 7230 `tchar` lookup table (`1` = valid token character, `0` = invalid).
pub(crate) const TCHAR_LUT: [u8; 256] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 0x00..0x0F
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 0x10..0x1F
    0, 1, 0, 1, 1, 1, 1, 1, 0, 0, 1, 1, 0, 1, 1, 0, // 0x20..0x2F: ! # $ % & ' * + - .
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, // 0x30..0x3F: 0-9
    0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, // 0x40..0x4F: A-O
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 1, 1, // 0x50..0x5F: P-Z ^ _
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, // 0x60..0x6F: ` a-o
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 1, 0, 1, 0, // 0x70..0x7F: p-z | ~
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 0x80..0x8F
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 0x90..0x9F
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 0xA0..0xAF
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 0xB0..0xBF
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 0xC0..0xCF
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 0xD0..0xDF
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 0xE0..0xEF
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 0xF0..0xFF
];

/// Error display prefix for invalid path patterns.
pub(crate) const ERR_INVALID_PATH: &str = "cross-origin-isolation rule path must start with '/': ";

/// Error display prefix for invalid `report-to` endpoint tokens.
pub(crate) const ERR_INVALID_REPORT_TO: &str = "invalid RFC 7230 report-to endpoint token: ";

/// Error display prefix for duplicate path rules.
pub(crate) const ERR_DUPLICATE_RULE: &str = "duplicate cross-origin-isolation path rule: ";

/// Error display message for repeated global plugin initialization.
pub(crate) const ERR_ALREADY_INITIALIZED: &str =
    "hyperlane-plugin-cross-origin-isolation is already initialized";
