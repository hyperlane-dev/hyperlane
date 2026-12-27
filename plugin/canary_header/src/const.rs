/// Default request header injected for upstream canary cohort routing.
pub const DEFAULT_COHORT_HEADER: &str = "x-canary-cohort";

/// Default optional request header carrying the deterministic hash bucket (`0..9999` bps).
pub const DEFAULT_BUCKET_HEADER: &str = "x-canary-bucket";

/// Default incoming request header forcing an explicit canary cohort override.
pub const DEFAULT_OVERRIDE_HEADER: &str = "x-canary-force";

/// Default optional response header echoing diagnostic canary routing metadata.
pub const DEFAULT_TRACE_HEADER: &str = "x-canary-trace";

/// Default cookie name used for sticky canary cohort persistence and lookup.
pub const DEFAULT_COOKIE_NAME: &str = "canary_cohort";

/// Default request header carrying the user or tenant identity hashed for bucketing.
pub const DEFAULT_KEY_HEADER: &str = "x-user-id";

/// Default fallback cohort name representing baseline production traffic.
pub const DEFAULT_STABLE_COHORT: &str = "stable";

/// Default experimental cohort name used by progressive rollout presets.
pub const DEFAULT_CANARY_COHORT: &str = "canary";

/// Default consistent-hash domain separation salt.
pub const DEFAULT_HASH_SALT: &str = "hyperlane-canary-v1";

/// Maximum cumulative cohort weight in basis points (`10_000` = `100.00%`).
pub const CANARY_BASIS_POINTS_MAX: u16 = 10_000;

/// Default sticky canary cookie lifetime in seconds (`24` hours).
pub const DEFAULT_STICKY_COOKIE_MAX_AGE_SECS: u64 = 86_400;

/// Default sticky canary cookie `Path` attribute.
pub const DEFAULT_STICKY_COOKIE_PATH: &str = "/";

/// Context attribute key storing [`CanaryHeaderSummary`](crate::CanaryHeaderSummary).
pub const ATTR_CANARY_HEADER_SUMMARY: &str = "hyperlane.canary_header.summary";

/// Preformatted internal context attribute map key for [`ATTR_CANARY_HEADER_SUMMARY`].
pub(crate) const ATTR_CANARY_SUMMARY_MAP_KEY: &str =
    "External(\"hyperlane.canary_header.summary\")";

/// Preformatted internal context attribute map key storing per-request response handoff state.
pub(crate) const ATTR_CANARY_STATE_MAP_KEY: &str = "External(\"hyperlane.canary_header.state\")";

/// Number of cache-line-aligned atomic telemetry stripes (`32`, power of two).
pub(crate) const CANARY_STATS_STRIPES: usize = 32;

/// Bitmask mapping thread stripe identifiers into `0..CANARY_STATS_STRIPES`.
pub(crate) const CANARY_STATS_STRIPE_MASK: usize = CANARY_STATS_STRIPES - 1;

/// Maximum small map capacity scanned linearly to avoid SipHash overhead.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Maximum exact-path rule count scanned linearly before using a hash set.
pub(crate) const EXACT_PATH_LINEAR_LIMIT: usize = 8;

/// Maximum byte length allowed for a cohort name token.
pub(crate) const MAX_COHORT_TOKEN_LEN: usize = 64;

/// Domain-separation byte placed between salt and routing key during `XxHash3_64` bucketing.
pub(crate) const HASH_DOMAIN_SEP: u8 = 0x1F;

/// ASCII forward-slash byte (`/`).
pub(crate) const BYTE_SLASH: u8 = b'/';

/// ASCII semicolon delimiter separating HTTP `Cookie` pairs.
pub(crate) const BYTE_SEMICOLON: u8 = b';';

/// ASCII comma delimiter separating HTTP `Vary` header tokens.
pub(crate) const BYTE_COMMA: u8 = b',';

/// ASCII equals byte (`=`).
pub(crate) const BYTE_EQUALS: u8 = b'=';

/// ASCII space byte (`' '`).
pub(crate) const BYTE_SPACE: u8 = b' ';

/// ASCII horizontal tab byte (`'\t'`).
pub(crate) const BYTE_TAB: u8 = b'\t';

/// ASCII digit zero byte (`'0'`).
pub(crate) const BYTE_ZERO: u8 = b'0';

/// ASCII asterisk wildcard byte (`'*'`).
pub(crate) const BYTE_STAR: u8 = b'*';

/// Root path string `"/"`.
pub(crate) const ROOT_SLASH: &str = "/";

/// Stack capacity for formatting a `0..=10_000` basis-point decimal bucket header.
pub(crate) const BUCKET_STACK_BUF_LEN: usize = 5;

/// Stack capacity for formatting a zero-allocation `X-Canary-Trace` diagnostic value.
pub(crate) const TRACE_STACK_BUF_LEN: usize = 128;

/// Stack capacity for formatting IPv4/IPv6 peer keys without heap allocation.
pub(crate) const IP_STACK_BUF_LEN: usize = 48;

/// Canonical `Vary: *` wildcard token.
pub(crate) const VARY_WILDCARD: &str = "*";

/// Source label for explicit override-header decisions.
pub(crate) const SOURCE_LABEL_OVERRIDE: &str = "override";

/// Source label for sticky cookie decisions.
pub(crate) const SOURCE_LABEL_COOKIE: &str = "cookie";

/// Source label for deterministic consistent-hash bucketing decisions.
pub(crate) const SOURCE_LABEL_HASH: &str = "hash";

/// Source label for fallback cohort decisions.
pub(crate) const SOURCE_LABEL_FALLBACK: &str = "fallback";

/// Source label for monitor-only dry-run decisions.
pub(crate) const SOURCE_LABEL_MONITOR: &str = "monitor";

/// Source label for path-bypassed decisions.
pub(crate) const SOURCE_LABEL_BYPASSED: &str = "bypassed";

/// `SameSite=Lax` cookie attribute value.
pub(crate) const SAME_SITE_LAX: &str = "Lax";

/// `SameSite=Strict` cookie attribute value.
pub(crate) const SAME_SITE_STRICT: &str = "Strict";

/// `SameSite=None` cookie attribute value.
pub(crate) const SAME_SITE_NONE: &str = "None";

/// Preformatted `"0"`..=`"99"` decimal strings avoiding division on small bucket values.
pub(crate) const DEC_0_99: [&str; 100] = [
    "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16",
    "17", "18", "19", "20", "21", "22", "23", "24", "25", "26", "27", "28", "29", "30", "31", "32",
    "33", "34", "35", "36", "37", "38", "39", "40", "41", "42", "43", "44", "45", "46", "47", "48",
    "49", "50", "51", "52", "53", "54", "55", "56", "57", "58", "59", "60", "61", "62", "63", "64",
    "65", "66", "67", "68", "69", "70", "71", "72", "73", "74", "75", "76", "77", "78", "79", "80",
    "81", "82", "83", "84", "85", "86", "87", "88", "89", "90", "91", "92", "93", "94", "95", "96",
    "97", "98", "99",
];

/// Two-digit ASCII decimal lookup table for branch-light bucket formatting.
pub(crate) const DEC_DIGITS_LUT: &[u8; 200] = b"00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899";

/// Lookup table marking safe cohort token bytes (`[A-Za-z0-9._-]`).
pub(crate) const COHORT_TOKEN_LUT: [bool; 256] = {
    let mut lut: [bool; 256] = [false; 256];
    let mut i: usize = 0;
    while i < 256 {
        let b: u8 = i as u8;
        let is_alnum: bool = b.is_ascii_alphanumeric();
        let is_punct: bool = b == b'.' || b == b'_' || b == b'-';
        lut[i] = is_alnum || is_punct;
        i += 1;
    }
    lut
};

/// Lookup table marking valid RFC 9110 HTTP token (`tchar`) bytes for header and cookie names.
pub(crate) const HTTP_TCHAR_LUT: [bool; 256] = {
    let mut lut: [bool; 256] = [false; 256];
    let mut i: usize = 0;
    while i < 256 {
        let b: u8 = i as u8;
        let is_alnum: bool = b.is_ascii_alphanumeric();
        let is_extra: bool = b == b'!'
            || b == b'#'
            || b == b'$'
            || b == b'%'
            || b == b'&'
            || b == b'\''
            || b == b'*'
            || b == b'+'
            || b == b'-'
            || b == b'.'
            || b == b'^'
            || b == b'_'
            || b == b'`'
            || b == b'|'
            || b == b'~';
        lut[i] = is_alnum || is_extra;
        i += 1;
    }
    lut
};

/// SWAR broadcast low-bit mask across 8 bytes (`0x01` repeated).
pub(crate) const SWAR_LO_ONES: u64 = 0x0101_0101_0101_0101;

/// SWAR broadcast high-bit mask across 8 bytes (`0x80` repeated).
pub(crate) const SWAR_HI_BITS: u64 = 0x8080_8080_8080_8080;

/// XXH3 64-bit prime 1.
pub(crate) const XXH3_PRIME64_1: u64 = 0x9E37_79B1_85EB_CA87;

/// XXH3 64-bit prime 2.
pub(crate) const XXH3_PRIME64_2: u64 = 0xC2B2_AE3D_27D4_EB4F;

/// XXH3 64-bit prime 3.
pub(crate) const XXH3_PRIME64_3: u64 = 0x1656_67B1_9E37_79F9;

/// XXH3 primary avalanche mixing multiplier.
pub(crate) const XXH3_PRIME_MX1: u64 = 0x1656_6791_9E37_79F9;

/// XXH3 rrmxmx avalanche mixing multiplier.
pub(crate) const XXH3_PRIME_MX2: u64 = 0x9FB2_1C65_1E98_DF25;

/// First 136 bytes of the official XXH3 default secret required for `0..=128` byte oneshot hashing.
pub(crate) const XXH3_DEFAULT_SECRET: [u8; 136] = [
    0xb8, 0xfe, 0x6c, 0x39, 0x23, 0xa4, 0x4b, 0xbe, 0x7c, 0x01, 0x81, 0x2c, 0xf7, 0x21, 0xad, 0x1c,
    0xde, 0xd4, 0x6d, 0xe9, 0x83, 0x90, 0x97, 0xdb, 0x72, 0x40, 0xa4, 0xa4, 0xb7, 0xb3, 0x67, 0x1f,
    0xcb, 0x79, 0xe6, 0x4e, 0xcc, 0xc0, 0xe5, 0x78, 0x82, 0x5a, 0xd0, 0x7d, 0xcc, 0xff, 0x72, 0x21,
    0xb8, 0x08, 0x46, 0x74, 0xf7, 0x43, 0x24, 0x8e, 0xe0, 0x35, 0x90, 0xe6, 0x81, 0x3a, 0x26, 0x4c,
    0x3c, 0x28, 0x52, 0xbb, 0x91, 0xc3, 0x00, 0xcb, 0x88, 0xd0, 0x65, 0x8b, 0x1b, 0x53, 0x2e, 0xa3,
    0x71, 0x64, 0x48, 0x97, 0xa2, 0x0d, 0xf9, 0x4e, 0x38, 0x19, 0xef, 0x46, 0xa9, 0xde, 0xac, 0xd8,
    0xa8, 0xfa, 0x76, 0x3f, 0xe3, 0x9c, 0x34, 0x3f, 0xf9, 0xdc, 0xbb, 0xc7, 0xc7, 0x0b, 0x4f, 0x1d,
    0x8a, 0x51, 0xe0, 0x4b, 0xcd, 0xb4, 0x59, 0x31, 0xc8, 0x9f, 0x7e, 0xc9, 0xd9, 0x78, 0x73, 0x64,
    0xea, 0xc5, 0xac, 0x83, 0x34, 0xd3, 0xeb, 0xc3,
];

/// Pre-XORed XXH3 secret constant for `1..=3` byte inputs.
pub(crate) const XXH3_BITFLIP_1_3: u64 = (u32::from_le_bytes([
    XXH3_DEFAULT_SECRET[0],
    XXH3_DEFAULT_SECRET[1],
    XXH3_DEFAULT_SECRET[2],
    XXH3_DEFAULT_SECRET[3],
]) ^ u32::from_le_bytes([
    XXH3_DEFAULT_SECRET[4],
    XXH3_DEFAULT_SECRET[5],
    XXH3_DEFAULT_SECRET[6],
    XXH3_DEFAULT_SECRET[7],
])) as u64;

/// Pre-XORed XXH3 secret constant for `4..=8` byte inputs.
pub(crate) const XXH3_BITFLIP_4_8: u64 = u64::from_le_bytes([
    XXH3_DEFAULT_SECRET[8],
    XXH3_DEFAULT_SECRET[9],
    XXH3_DEFAULT_SECRET[10],
    XXH3_DEFAULT_SECRET[11],
    XXH3_DEFAULT_SECRET[12],
    XXH3_DEFAULT_SECRET[13],
    XXH3_DEFAULT_SECRET[14],
    XXH3_DEFAULT_SECRET[15],
]) ^ u64::from_le_bytes([
    XXH3_DEFAULT_SECRET[16],
    XXH3_DEFAULT_SECRET[17],
    XXH3_DEFAULT_SECRET[18],
    XXH3_DEFAULT_SECRET[19],
    XXH3_DEFAULT_SECRET[20],
    XXH3_DEFAULT_SECRET[21],
    XXH3_DEFAULT_SECRET[22],
    XXH3_DEFAULT_SECRET[23],
]);

/// Pre-XORed XXH3 secret constant 1 for `9..=16` byte inputs.
pub(crate) const XXH3_BITFLIP_9_16_LO: u64 = u64::from_le_bytes([
    XXH3_DEFAULT_SECRET[24],
    XXH3_DEFAULT_SECRET[25],
    XXH3_DEFAULT_SECRET[26],
    XXH3_DEFAULT_SECRET[27],
    XXH3_DEFAULT_SECRET[28],
    XXH3_DEFAULT_SECRET[29],
    XXH3_DEFAULT_SECRET[30],
    XXH3_DEFAULT_SECRET[31],
]) ^ u64::from_le_bytes([
    XXH3_DEFAULT_SECRET[32],
    XXH3_DEFAULT_SECRET[33],
    XXH3_DEFAULT_SECRET[34],
    XXH3_DEFAULT_SECRET[35],
    XXH3_DEFAULT_SECRET[36],
    XXH3_DEFAULT_SECRET[37],
    XXH3_DEFAULT_SECRET[38],
    XXH3_DEFAULT_SECRET[39],
]);

/// Pre-XORed XXH3 secret constant 2 for `9..=16` byte inputs.
pub(crate) const XXH3_BITFLIP_9_16_HI: u64 = u64::from_le_bytes([
    XXH3_DEFAULT_SECRET[40],
    XXH3_DEFAULT_SECRET[41],
    XXH3_DEFAULT_SECRET[42],
    XXH3_DEFAULT_SECRET[43],
    XXH3_DEFAULT_SECRET[44],
    XXH3_DEFAULT_SECRET[45],
    XXH3_DEFAULT_SECRET[46],
    XXH3_DEFAULT_SECRET[47],
]) ^ u64::from_le_bytes([
    XXH3_DEFAULT_SECRET[48],
    XXH3_DEFAULT_SECRET[49],
    XXH3_DEFAULT_SECRET[50],
    XXH3_DEFAULT_SECRET[51],
    XXH3_DEFAULT_SECRET[52],
    XXH3_DEFAULT_SECRET[53],
    XXH3_DEFAULT_SECRET[54],
    XXH3_DEFAULT_SECRET[55],
]);

/// Maximum stack concatenation length for inline `xxh3_64_short_oneshot` bucketing.
pub(crate) const XXH3_SHORT_STACK_CAP: usize = 128;

/// Error message when a cohort name is empty.
pub(crate) const ERR_EMPTY_COHORT: &str = "canary cohort name must not be empty";

/// Error message when a cohort token contains invalid bytes or exceeds length limits.
pub(crate) const ERR_INVALID_COHORT: &str = "invalid canary cohort token";

/// Error message when two cohorts share the same name.
pub(crate) const ERR_DUPLICATE_COHORT: &str = "duplicate canary cohort name";

/// Error message when no cohorts are configured.
pub(crate) const ERR_NO_COHORTS: &str = "at least one canary cohort must be configured";

/// Error message when cumulative cohort weights exceed `10_000` basis points.
pub(crate) const ERR_WEIGHT_OVERFLOW: &str = "cumulative canary cohort weight exceeds 10000 bps";

/// Error message when an HTTP header name is invalid.
pub(crate) const ERR_INVALID_HEADER: &str = "invalid HTTP header name in canary config";

/// Error message when a cookie name is invalid.
pub(crate) const ERR_INVALID_COOKIE_NAME: &str = "invalid cookie name in canary config";

/// Error message when a sticky cookie path is invalid.
pub(crate) const ERR_INVALID_COOKIE_PATH: &str = "invalid sticky cookie path in canary config";

/// Error message when the consistent-hash salt is empty.
pub(crate) const ERR_EMPTY_SALT: &str = "canary hash salt must not be empty";
