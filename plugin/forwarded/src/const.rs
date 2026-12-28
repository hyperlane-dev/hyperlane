/// [`Context`] attribute key storing the resolved canonical client IP string (`String`).
pub const ATTR_CLIENT_IP: &str = "client_ip";

/// [`Context`] attribute key storing the resolved client protocol scheme (`String`, e.g. `"https"`).
pub const ATTR_CLIENT_PROTO: &str = "client_proto";

/// [`Context`] attribute key storing the resolved client host (`String`, e.g. `"api.example.com"`).
pub const ATTR_CLIENT_HOST: &str = "client_host";

/// [`Context`] attribute key storing the structured [`ForwardedInfo`] resolution summary.
pub const ATTR_FORWARDED_INFO: &str = "forwarded_info";

/// Default maximum trusted proxy hops peeled right-to-left before stopping.
pub const DEFAULT_MAX_TRUSTED_HOPS: usize = 8;

/// Preformatted `Context` attributes map key for [`ATTR_CLIENT_IP`].
pub(crate) const ATTR_MAP_KEY_CLIENT_IP: &str = "External(\"client_ip\")";

/// Preformatted `Context` attributes map key for [`ATTR_CLIENT_PROTO`].
pub(crate) const ATTR_MAP_KEY_CLIENT_PROTO: &str = "External(\"client_proto\")";

/// Preformatted `Context` attributes map key for [`ATTR_CLIENT_HOST`].
pub(crate) const ATTR_MAP_KEY_CLIENT_HOST: &str = "External(\"client_host\")";

/// Preformatted `Context` attributes map key for [`ATTR_FORWARDED_INFO`].
pub(crate) const ATTR_MAP_KEY_FORWARDED_INFO: &str = "External(\"forwarded_info\")";

/// Compact-map threshold below which linear scans beat SipHash lookups.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Inline IPv4 CIDR slot capacity inside [`super::CompiledTrustedProxies`].
pub(crate) const INLINE_CIDR_V4_CAP: usize = 4;

/// Inline IPv6 CIDR slot capacity inside [`super::CompiledTrustedProxies`].
pub(crate) const INLINE_CIDR_V6_CAP: usize = 4;

/// Lowercase RFC 7239 `Forwarded` request header name.
pub(crate) const HEADER_FORWARDED: &str = "forwarded";

/// Lowercase `X-Forwarded-For` request header name.
pub(crate) const HEADER_X_FORWARDED_FOR: &str = "x-forwarded-for";

/// Lowercase `X-Forwarded-Proto` request header name.
pub(crate) const HEADER_X_FORWARDED_PROTO: &str = "x-forwarded-proto";

/// Lowercase `X-Forwarded-Host` request header name.
pub(crate) const HEADER_X_FORWARDED_HOST: &str = "x-forwarded-host";

/// Lowercase `X-Forwarded-Port` request header name.
pub(crate) const HEADER_X_FORWARDED_PORT: &str = "x-forwarded-port";

/// Lowercase `X-Real-IP` request header name.
pub(crate) const HEADER_X_REAL_IP: &str = "x-real-ip";

/// All forwarding header names stripped when spoofing is detected in `Enforce` mode.
pub(crate) const SPOOFABLE_HEADERS: [&str; 6] = [
    HEADER_FORWARDED,
    HEADER_X_FORWARDED_FOR,
    HEADER_X_FORWARDED_PROTO,
    HEADER_X_FORWARDED_HOST,
    HEADER_X_FORWARDED_PORT,
    HEADER_X_REAL_IP,
];

/// Canonical lowercase HTTP scheme token.
pub(crate) const SCHEME_HTTP: &str = "http";

/// Canonical lowercase HTTPS scheme token.
pub(crate) const SCHEME_HTTPS: &str = "https";

/// Canonical lowercase WebSocket scheme token.
pub(crate) const SCHEME_WS: &str = "ws";

/// Canonical lowercase secure WebSocket scheme token.
pub(crate) const SCHEME_WSS: &str = "wss";

/// Maximum accepted byte length for a resolved host value.
pub(crate) const MAX_HOST_BYTES: usize = 255;

/// Maximum accepted byte length for a resolved scheme token.
pub(crate) const MAX_PROTO_BYTES: usize = 16;

/// Number of cache-line-aligned atomic telemetry stripes.
pub(crate) const TELEMETRY_STRIPES: usize = 32;

/// Bitmask mapping stripe cursor to `0..TELEMETRY_STRIPES`.
pub(crate) const TELEMETRY_STRIPE_MASK: usize = TELEMETRY_STRIPES - 1;

/// Maximum IPv4 CIDR prefix length.
pub(crate) const IPV4_MAX_PREFIX: u8 = 32;

/// Maximum IPv6 CIDR prefix length.
pub(crate) const IPV6_MAX_PREFIX: u8 = 128;

/// Built-in loopback IPv4 CIDR rule (`127.0.0.0/8`).
pub(crate) const PRESET_LOOPBACK_V4: (u32, u32) = (0x7F00_0000, 0xFF00_0000);

/// Built-in loopback IPv6 CIDR rule (`::1/128`).
pub(crate) const PRESET_LOOPBACK_V6: (u128, u128) = (1u128, u128::MAX);

/// Built-in RFC 1918 + loopback IPv4 CIDR rules.
pub(crate) const PRESET_PRIVATE_V4: [(u32, u32); 4] = [
    (0x7F00_0000, 0xFF00_0000),
    (0x0A00_0000, 0xFF00_0000),
    (0xAC10_0000, 0xFFF0_0000),
    (0xC0A8_0000, 0xFFFF_0000),
];

/// Built-in loopback + ULA (`fc00::/7`) + link-local (`fe80::/10`) IPv6 CIDR rules.
pub(crate) const PRESET_PRIVATE_V6: [(u128, u128); 3] = [
    (1u128, u128::MAX),
    (0xFC00_u128 << 112, 0xFE00_u128 << 112),
    (0xFE80_u128 << 112, 0xFFC0_u128 << 112),
];

/// Error message formatted for [`ForwardedError::InvalidCidr`].
pub(crate) const ERR_INVALID_CIDR: &str = "invalid CIDR notation";

/// Error message formatted for [`ForwardedError::InvalidPrefixLength`].
pub(crate) const ERR_INVALID_PREFIX_LEN: &str = "CIDR prefix length out of range";

/// Error message formatted for [`ForwardedError::InvalidMaxHops`].
pub(crate) const ERR_INVALID_MAX_HOPS: &str = "max_trusted_hops must be greater than zero";

/// Root path string for prefix normalization.
pub(crate) const PATH_SLASH: &str = "/";

/// ASCII space byte (`0x20`), lower bound of printable ASCII.
pub(crate) const ASCII_SPACE: u8 = 0x20;

/// ASCII horizontal tab byte (`0x09`), allowed inside HTTP header values.
pub(crate) const ASCII_TAB: u8 = b'\t';

/// ASCII DEL byte (`0x7F`), rejected inside HTTP header values.
pub(crate) const ASCII_DEL: u8 = 0x7F;

/// ASCII comma delimiter byte.
pub(crate) const BYTE_COMMA: u8 = b',';

/// ASCII semicolon delimiter byte.
pub(crate) const BYTE_SEMI: u8 = b';';

/// ASCII double-quote byte.
pub(crate) const BYTE_QUOTE: u8 = b'"';

/// ASCII carriage return byte.
pub(crate) const BYTE_CR: u8 = b'\r';

/// ASCII line feed byte.
pub(crate) const BYTE_LF: u8 = b'\n';

/// ASCII plus byte (`+`) allowed in RFC 3986 scheme names.
pub(crate) const BYTE_PLUS: u8 = b'+';

/// ASCII hyphen byte (`-`) allowed in scheme, host, and obfuscated node tokens.
pub(crate) const BYTE_DASH: u8 = b'-';

/// ASCII dot byte (`.`) allowed in scheme, host, and obfuscated node tokens.
pub(crate) const BYTE_DOT: u8 = b'.';

/// ASCII underscore byte (`_`) allowed in host and obfuscated node tokens.
pub(crate) const BYTE_UNDERSCORE: u8 = b'_';

/// ASCII colon byte (`:`) delimiting host and port.
pub(crate) const BYTE_COLON: u8 = b':';

/// Single-byte colon prefix slice for bracketed IPv6 `:port` validation.
pub(crate) const BYTES_COLON_PREFIX: &[u8] = b":";

/// ASCII opening bracket byte (`[`) starting an IPv6 literal.
pub(crate) const BYTE_LBRACKET: u8 = b'[';

/// ASCII closing bracket byte (`]`) ending an IPv6 literal.
pub(crate) const BYTE_RBRACKET: u8 = b']';

/// ASCII digit zero byte (`0`) used for decimal port accumulation.
pub(crate) const BYTE_DIGIT_ZERO: u8 = b'0';

/// ASCII equals byte (`=`) delimiting RFC 7239 parameter key/value pairs.
pub(crate) const BYTE_EQUALS: u8 = b'=';

/// ASCII backslash byte (`\`) escaping characters in RFC 7239 quoted-strings.
pub(crate) const BYTE_BACKSLASH: u8 = b'\\';

/// ASCII slash byte (`/`) separating URI path segments.
pub(crate) const BYTE_SLASH: u8 = b'/';

/// Little-endian 4-byte ASCII constant `"http"` for branchless SWAR protocol validation.
pub(crate) const HTTP_U32_LE: u32 = u32::from_le_bytes(*b"http");

/// ASCII lowercase `'s'` byte for protocol matching.
pub(crate) const BYTE_LOWER_S: u8 = b's';

/// ASCII lowercase `'w'` byte for WebSocket protocol matching.
pub(crate) const BYTE_LOWER_W: u8 = b'w';

/// ASCII lowercase `'o'` byte for RFC 7239 `proto` parameter key matching.
pub(crate) const BYTE_LOWER_O: u8 = b'o';

/// ASCII lowercase `'b'` byte for RFC 7239 `by` parameter key matching.
pub(crate) const BYTE_LOWER_B: u8 = b'b';

/// ASCII lowercase `'y'` byte for RFC 7239 `by` parameter key matching.
pub(crate) const BYTE_LOWER_Y: u8 = b'y';

/// ASCII lowercase `'a'` byte for x86_64 host validation range bounds.
#[cfg(target_arch = "x86_64")]
pub(crate) const BYTE_LOWER_A: u8 = b'a';

/// ASCII lowercase `'z'` byte for x86_64 host validation range bounds.
#[cfg(target_arch = "x86_64")]
pub(crate) const BYTE_LOWER_Z: u8 = b'z';

/// ASCII digit `'9'` byte for x86_64 host validation range bounds.
#[cfg(target_arch = "x86_64")]
pub(crate) const BYTE_DIGIT_NINE: u8 = b'9';

/// ASCII case-folding bit (`0x20`).
#[cfg(target_arch = "x86_64")]
pub(crate) const BYTE_CASE_BIT: u8 = 0x20;

/// NEON high-nibble bit selector table mapping `0..8` to `1 << h` and `8..16` to `0`.
#[cfg(target_arch = "aarch64")]
pub(crate) const HOST_REGNAME_NIBBLE_HI: [u8; 16] = [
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

/// NEON low-nibble bitmask table derived at compile time from [`HOST_REGNAME_LUT`].
#[cfg(target_arch = "aarch64")]
pub(crate) const HOST_REGNAME_NIBBLE_LO: [u8; 16] = {
    let mut lut: [u8; 16] = [0u8; 16];
    let mut b: usize = 0;
    while b < 128 {
        if HOST_REGNAME_LUT[b] != 0 {
            lut[b & 0x0F] |= 1u8 << (b >> 4);
        }
        b += 1;
    }
    lut
};

/// 256-entry IPv4 decimal octet formatting table storing `(digits, len)` for branchless stack formatting.
pub(crate) const OCTET_DEC_LUT: [([u8; 3], u8); 256] = {
    let mut table: [([u8; 3], u8); 256] = [([0u8; 3], 0u8); 256];
    let mut i: usize = 0;
    while i < 256 {
        let v: u8 = i as u8;
        if v >= 100 {
            table[i] = (
                [
                    BYTE_DIGIT_ZERO + (v / 100),
                    BYTE_DIGIT_ZERO + ((v / 10) % 10),
                    BYTE_DIGIT_ZERO + (v % 10),
                ],
                3,
            );
        } else if v >= 10 {
            table[i] = (
                [BYTE_DIGIT_ZERO + (v / 10), BYTE_DIGIT_ZERO + (v % 10), 0],
                2,
            );
        } else {
            table[i] = ([BYTE_DIGIT_ZERO + v, 0, 0], 1);
        }
        i += 1;
    }
    table
};

/// SWAR low-bit lane constant for 8-byte byte-equality checks on non-SIMD targets.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_LO_ONES: u64 = 0x0101_0101_0101_0101;

/// SWAR high-bit lane constant for 8-byte byte-equality checks on non-SIMD targets.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_HI_BITS: u64 = 0x8080_8080_8080_8080;

/// Stack capacity for zero-allocation RFC 7239 element resolution before spilling to heap.
pub(crate) const FORWARDED_STACK_ELEMS: usize = 8;

/// Stack capacity for zero-allocation `X-Forwarded-For` IP resolution before spilling to heap.
pub(crate) const XFF_STACK_IPS: usize = 16;

/// 256-entry lookup table marking valid unbracketed RFC 3986 host `reg-name` bytes (`[A-Za-z0-9._-]`).
pub(crate) const HOST_REGNAME_LUT: [u8; 256] = {
    let mut lut: [u8; 256] = [0u8; 256];
    let mut b: usize = 0;
    while b < 256 {
        let ch: u8 = b as u8;
        if ch.is_ascii_alphanumeric() || ch == BYTE_DASH || ch == BYTE_DOT || ch == BYTE_UNDERSCORE
        {
            lut[b] = 1;
        }
        b += 1;
    }
    lut
};

/// Bit index for excluded `GET` method.
pub(crate) const METHOD_BIT_GET: u16 = 1 << 0;

/// Bit index for excluded `POST` method.
pub(crate) const METHOD_BIT_POST: u16 = 1 << 1;

/// Bit index for excluded `PUT` method.
pub(crate) const METHOD_BIT_PUT: u16 = 1 << 2;

/// Bit index for excluded `DELETE` method.
pub(crate) const METHOD_BIT_DELETE: u16 = 1 << 3;

/// Bit index for excluded `PATCH` method.
pub(crate) const METHOD_BIT_PATCH: u16 = 1 << 4;

/// Bit index for excluded `HEAD` method.
pub(crate) const METHOD_BIT_HEAD: u16 = 1 << 5;

/// Bit index for excluded `OPTIONS` method.
pub(crate) const METHOD_BIT_OPTIONS: u16 = 1 << 6;

/// Bit index for excluded `CONNECT` method.
pub(crate) const METHOD_BIT_CONNECT: u16 = 1 << 7;

/// Bit index for excluded `TRACE` method.
pub(crate) const METHOD_BIT_TRACE: u16 = 1 << 8;
