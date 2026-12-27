/// Canonical lowercase RFC 8942 `Accept-CH` response header name.
pub const HEADER_ACCEPT_CH: &str = "accept-ch";

/// Canonical lowercase RFC 8942 `Critical-CH` response header name.
pub const HEADER_CRITICAL_CH: &str = "critical-ch";

/// Canonical lowercase legacy `Accept-CH-Lifetime` response header name.
pub const HEADER_ACCEPT_CH_LIFETIME: &str = "accept-ch-lifetime";

/// Canonical title-case `Sec-CH-UA` client hint header token.
pub const HINT_SEC_CH_UA: &str = "Sec-CH-UA";

/// Canonical title-case `Sec-CH-UA-Mobile` client hint header token.
pub const HINT_SEC_CH_UA_MOBILE: &str = "Sec-CH-UA-Mobile";

/// Canonical title-case `Sec-CH-UA-Platform` client hint header token.
pub const HINT_SEC_CH_UA_PLATFORM: &str = "Sec-CH-UA-Platform";

/// Canonical title-case `Sec-CH-UA-Platform-Version` client hint header token.
pub const HINT_SEC_CH_UA_PLATFORM_VERSION: &str = "Sec-CH-UA-Platform-Version";

/// Canonical title-case `Sec-CH-UA-Arch` client hint header token.
pub const HINT_SEC_CH_UA_ARCH: &str = "Sec-CH-UA-Arch";

/// Canonical title-case `Sec-CH-UA-Bitness` client hint header token.
pub const HINT_SEC_CH_UA_BITNESS: &str = "Sec-CH-UA-Bitness";

/// Canonical title-case `Sec-CH-UA-Model` client hint header token.
pub const HINT_SEC_CH_UA_MODEL: &str = "Sec-CH-UA-Model";

/// Canonical title-case `Sec-CH-UA-Full-Version-List` client hint header token.
pub const HINT_SEC_CH_UA_FULL_VERSION_LIST: &str = "Sec-CH-UA-Full-Version-List";

/// Canonical title-case `Sec-CH-Prefers-Color-Scheme` client hint header token.
pub const HINT_SEC_CH_PREFERS_COLOR_SCHEME: &str = "Sec-CH-Prefers-Color-Scheme";

/// Canonical title-case `Sec-CH-Prefers-Reduced-Motion` client hint header token.
pub const HINT_SEC_CH_PREFERS_REDUCED_MOTION: &str = "Sec-CH-Prefers-Reduced-Motion";

/// Canonical title-case `DPR` client hint header token.
pub const HINT_DPR: &str = "DPR";

/// Canonical title-case `Width` client hint header token.
pub const HINT_WIDTH: &str = "Width";

/// Canonical title-case `Viewport-Width` client hint header token.
pub const HINT_VIEWPORT_WIDTH: &str = "Viewport-Width";

/// Canonical title-case `Device-Memory` client hint header token.
pub const HINT_DEVICE_MEMORY: &str = "Device-Memory";

/// Canonical title-case `Save-Data` client hint header token.
pub const HINT_SAVE_DATA: &str = "Save-Data";

/// Canonical title-case `RTT` client hint header token.
pub const HINT_RTT: &str = "RTT";

/// Canonical title-case `Downlink` client hint header token.
pub const HINT_DOWNLINK: &str = "Downlink";

/// Canonical title-case `ECT` client hint header token.
pub const HINT_ECT: &str = "ECT";

/// Context attribute key storing the per-request [`crate::ClientHintsSnapshot`].
pub const ATTR_CLIENT_HINTS_SNAPSHOT: &str = "hyperlane_plugin_client_hints_snapshot";

/// Default `Accept-CH-Lifetime` duration in seconds (24 hours) when explicitly requested.
pub const DEFAULT_ACCEPT_CH_LIFETIME_SECS: u64 = 86_400;

/// Maximum bucket capacity for capacity-bounded linear scan avoiding SipHash.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// 64-bit length bitmask covering every recognized RFC 8942 incoming client hint header length (`3..=29`).
pub(crate) const HINT_LEN_MASK: u64 = {
    let lens: [usize; 18] = [
        REQ_SEC_CH_UA.len(),
        REQ_SEC_CH_UA_MOBILE.len(),
        REQ_SEC_CH_UA_PLATFORM.len(),
        REQ_SEC_CH_UA_PLATFORM_VERSION.len(),
        REQ_SEC_CH_UA_ARCH.len(),
        REQ_SEC_CH_UA_BITNESS.len(),
        REQ_SEC_CH_UA_MODEL.len(),
        REQ_SEC_CH_UA_FULL_VERSION_LIST.len(),
        REQ_SEC_CH_PREFERS_COLOR_SCHEME.len(),
        REQ_SEC_CH_PREFERS_REDUCED_MOTION.len(),
        REQ_DPR.len(),
        REQ_WIDTH.len(),
        REQ_VIEWPORT_WIDTH.len(),
        REQ_DEVICE_MEMORY.len(),
        REQ_SAVE_DATA.len(),
        REQ_RTT.len(),
        REQ_DOWNLINK.len(),
        REQ_ECT.len(),
    ];
    let mut mask: u64 = 0;
    let mut i: usize = 0;
    while i < lens.len() {
        mask |= 1u64 << lens[i];
        i += 1;
    }
    mask
};

/// 32-bit first-byte mask over lowercase `'a'..='z'` for recognized client hint headers (`d`, `e`, `r`, `s`, `v`, `w`).
pub(crate) const HINT_FIRST_BYTE_MASK: u32 = {
    let bytes: [u8; 6] = *b"dersvw";
    let mut mask: u32 = 0;
    let mut i: usize = 0;
    while i < bytes.len() {
        mask |= 1u32 << (bytes[i] - b'a');
        i += 1;
    }
    mask
};

/// Bit flag indicating `Accept-CH` was visited during single-pass response header mutation.
pub(crate) const HDR_BIT_ACCEPT_CH: u8 = 1 << 0;

/// Bit flag indicating `Critical-CH` was visited during single-pass response header mutation.
pub(crate) const HDR_BIT_CRITICAL_CH: u8 = 1 << 1;

/// Bit flag indicating `Accept-CH-Lifetime` was visited during single-pass response header mutation.
pub(crate) const HDR_BIT_LIFETIME: u8 = 1 << 2;

/// Bit flag indicating `Vary` was visited during single-pass response header mutation.
pub(crate) const HDR_BIT_VARY: u8 = 1 << 3;

/// Lowercase request header name for `Sec-CH-UA`.
pub(crate) const REQ_SEC_CH_UA: &str = "sec-ch-ua";

/// Lowercase request header name for `Sec-CH-UA-Mobile`.
pub(crate) const REQ_SEC_CH_UA_MOBILE: &str = "sec-ch-ua-mobile";

/// Lowercase request header name for `Sec-CH-UA-Platform`.
pub(crate) const REQ_SEC_CH_UA_PLATFORM: &str = "sec-ch-ua-platform";

/// Lowercase request header name for `Sec-CH-UA-Platform-Version`.
pub(crate) const REQ_SEC_CH_UA_PLATFORM_VERSION: &str = "sec-ch-ua-platform-version";

/// Lowercase request header name for `Sec-CH-UA-Arch`.
pub(crate) const REQ_SEC_CH_UA_ARCH: &str = "sec-ch-ua-arch";

/// Lowercase request header name for `Sec-CH-UA-Bitness`.
pub(crate) const REQ_SEC_CH_UA_BITNESS: &str = "sec-ch-ua-bitness";

/// Lowercase request header name for `Sec-CH-UA-Model`.
pub(crate) const REQ_SEC_CH_UA_MODEL: &str = "sec-ch-ua-model";

/// Lowercase request header name for `Sec-CH-UA-Full-Version-List`.
pub(crate) const REQ_SEC_CH_UA_FULL_VERSION_LIST: &str = "sec-ch-ua-full-version-list";

/// Lowercase request header name for `Sec-CH-Prefers-Color-Scheme`.
pub(crate) const REQ_SEC_CH_PREFERS_COLOR_SCHEME: &str = "sec-ch-prefers-color-scheme";

/// Lowercase request header name for `Sec-CH-Prefers-Reduced-Motion`.
pub(crate) const REQ_SEC_CH_PREFERS_REDUCED_MOTION: &str = "sec-ch-prefers-reduced-motion";

/// Lowercase request header name for `DPR`.
pub(crate) const REQ_DPR: &str = "dpr";

/// Lowercase request header name for `Width`.
pub(crate) const REQ_WIDTH: &str = "width";

/// Lowercase request header name for `Viewport-Width`.
pub(crate) const REQ_VIEWPORT_WIDTH: &str = "viewport-width";

/// Lowercase request header name for `Device-Memory`.
pub(crate) const REQ_DEVICE_MEMORY: &str = "device-memory";

/// Lowercase request header name for `Save-Data`.
pub(crate) const REQ_SAVE_DATA: &str = "save-data";

/// Lowercase request header name for `RTT`.
pub(crate) const REQ_RTT: &str = "rtt";

/// Lowercase request header name for `Downlink`.
pub(crate) const REQ_DOWNLINK: &str = "downlink";

/// Lowercase request header name for `ECT`.
pub(crate) const REQ_ECT: &str = "ect";

/// Lowercase `X-Forwarded-Proto` request header name used for HTTPS detection.
pub(crate) const HEADER_X_FORWARDED_PROTO: &str = "x-forwarded-proto";

/// Lowercase `Forwarded` request header name used for RFC 7239 HTTPS detection.
pub(crate) const HEADER_FORWARDED: &str = "forwarded";

/// Lowercase `Front-End-Https` request header name used for reverse-proxy HTTPS detection.
pub(crate) const HEADER_FRONT_END_HTTPS: &str = "front-end-https";

/// Lowercase `X-Url-Scheme` request header name used for reverse-proxy HTTPS detection.
pub(crate) const HEADER_X_URL_SCHEME: &str = "x-url-scheme";

/// Lowercase `https` scheme token.
pub(crate) const SCHEME_HTTPS: &str = "https";

/// Lowercase `proto=` parameter prefix inside RFC 7239 `Forwarded` headers.
pub(crate) const FORWARDED_PROTO_PREFIX: &str = "proto=";

/// Lowercase `on` value for `Save-Data` and `Front-End-Https`.
pub(crate) const VALUE_ON: &str = "on";

/// Structured-Field boolean true literal (`?1`).
pub(crate) const SF_BOOL_TRUE: &str = "?1";

/// Structured-Field boolean false literal (`?0`).
pub(crate) const SF_BOOL_FALSE: &str = "?0";

/// ASCII boolean `true` literal.
pub(crate) const LITERAL_TRUE: &str = "true";

/// ASCII boolean `false` literal.
pub(crate) const LITERAL_FALSE: &str = "false";

/// Effective connection type token `slow-2g`.
pub(crate) const ECT_SLOW_2G: &str = "slow-2g";

/// Effective connection type token `2g`.
pub(crate) const ECT_2G: &str = "2g";

/// Effective connection type token `3g`.
pub(crate) const ECT_3G: &str = "3g";

/// Effective connection type token `4g`.
pub(crate) const ECT_4G: &str = "4g";

/// Color scheme preference token `light`.
pub(crate) const COLOR_LIGHT: &str = "light";

/// Color scheme preference token `dark`.
pub(crate) const COLOR_DARK: &str = "dark";

/// Preference token `no-preference`.
pub(crate) const PREF_NO_PREFERENCE: &str = "no-preference";

/// Reduced motion preference token `reduce`.
pub(crate) const MOTION_REDUCE: &str = "reduce";

/// Number of cache-line-aligned atomic telemetry stripes eliminating false sharing.
pub(crate) const TELEMETRY_STRIPE_COUNT: usize = 32;

/// Stack buffer capacity in bytes for zero-allocation `Vary` header merging.
pub(crate) const VARY_MERGE_STACK_CAP: usize = 512;

/// Maximum stack buffer capacity for formatting `u64` lifetime seconds.
pub(crate) const U64_STACK_BUF_LEN: usize = 20;

/// Maximum decimal digits accumulated in `f32` fractional parser before ignoring excess precision.
pub(crate) const MAX_FRAC_DIGITS: u32 = 7;

/// Low-memory device threshold in GiB for `is_low_end_or_constrained`.
pub(crate) const LOW_MEMORY_THRESHOLD_GB: f32 = 2.0;

/// High-latency RTT threshold in milliseconds for `is_low_end_or_constrained`.
pub(crate) const HIGH_RTT_THRESHOLD_MS: u32 = 300;

/// Comma-space separator used when joining client hint tokens and merging `Vary`.
pub(crate) const COMMA_SPACE: &str = ", ";

/// Wildcard `Vary` token suppressing redundant merges.
pub(crate) const VARY_WILDCARD: &str = "*";

/// Root path string `"/"`.
pub(crate) const ROOT_PATH: &str = "/";

/// Preformatted internal context attribute map key for [`crate::ClientHintsSnapshot`].
pub(crate) const ATTR_SNAPSHOT_MAP_KEY: &str =
    "External(\"hyperlane_plugin_client_hints_snapshot\")";

/// Error prefix for invalid custom client hint header token names.
pub(crate) const ERR_INVALID_HINT_PREFIX: &str = "invalid client hint header token: ";

/// Error prefix for invalid path prefix rules.
pub(crate) const ERR_INVALID_PATH_PREFIX: &str = "invalid client hints path prefix: ";

/// Error message when [`crate::ClientHintsPlugin::init`] is called more than once.
pub(crate) const ERR_ALREADY_INITIALIZED: &str = "ClientHintsPlugin has already been initialized";

/// ASCII comma byte (`','`).
pub(crate) const BYTE_COMMA: u8 = b',';

/// ASCII semicolon byte (`';'`).
pub(crate) const BYTE_SEMICOLON: u8 = b';';

/// ASCII slash byte (`'/'`).
pub(crate) const BYTE_SLASH: u8 = b'/';

/// ASCII double-quote byte (`'"'`).
pub(crate) const BYTE_QUOTE: u8 = b'"';

/// ASCII dot byte (`'.'`).
pub(crate) const BYTE_DOT: u8 = b'.';

/// ASCII digit zero byte (`'0'`).
pub(crate) const BYTE_ZERO: u8 = b'0';

/// ASCII space byte (`0x20`).
pub(crate) const BYTE_SPACE: u8 = b' ';

/// ASCII DEL byte (`0x7F`).
pub(crate) const BYTE_DEL: u8 = 0x7F;

/// RFC 9110 `tchar` 256-entry lookup table for O(1) HTTP header token validation.
pub(crate) const TCHAR_LUT: [bool; 256] = {
    let mut table: [bool; 256] = [false; 256];
    let mut b: usize = 0;
    while b < 256 {
        let ch: u8 = b as u8;
        table[b] = ch.is_ascii_alphanumeric()
            || matches!(
                ch,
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
        b += 1;
    }
    table
};

/// Two-digit ASCII decimal lookup table for branch-light `u64` stack formatting.
pub(crate) const DEC_DIGITS_LUT: &[u8; 200] = b"00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899";

/// NEON `vqtbl1q_u8` low-nibble lookup table for exact RFC 9110 `tchar` header token validation.
#[cfg(target_arch = "aarch64")]
pub(crate) const NEON_TCHAR_LO_LUT: [u8; 16] = [
    0x3A, 0x3F, 0x3E, 0x3F, 0x3F, 0x3F, 0x3F, 0x3F, 0x3E, 0x3E, 0x3D, 0x15, 0x34, 0x15, 0x3D, 0x1C,
];

/// NEON `vqtbl1q_u8` high-nibble lookup table for exact RFC 9110 `tchar` header token validation.
#[cfg(target_arch = "aarch64")]
pub(crate) const NEON_TCHAR_HI_LUT: [u8; 16] = [
    0x00, 0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];
