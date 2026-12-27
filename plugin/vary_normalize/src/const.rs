/// Canonical `Vary` response header name.
pub const VARY_HEADER_NAME: &str = "Vary";

/// RFC 9110 §12.5.5 wildcard `Vary` token dominating all field names.
pub const VARY_WILDCARD: &str = "*";

/// Lowercase `accept-encoding` request header lookup key.
pub const ACCEPT_ENCODING_HEADER: &str = "accept-encoding";

/// Lowercase `accept-language` request header lookup key.
pub const ACCEPT_LANGUAGE_HEADER: &str = "accept-language";

/// Lowercase `save-data` request header lookup key.
pub const SAVE_DATA_HEADER: &str = "save-data";

/// Lowercase `user-agent` request header lookup key.
pub const USER_AGENT_HEADER: &str = "user-agent";

/// Default canonical request header storing the bucketed device class.
pub const DEFAULT_DEVICE_CLASS_HEADER: &str = "x-device-class";

/// [`Context`] attribute key storing per-request normalization results and overrides.
pub const VARY_NORMALIZE_ATTR: &str = "hyperlane_vary_normalize_context";

/// Canonical device-class token for automated bots, crawlers, and CLI clients.
pub const DEVICE_CLASS_BOT: &str = "bot";

/// Canonical device-class token for mobile handsets.
pub const DEVICE_CLASS_MOBILE: &str = "mobile";

/// Canonical device-class token for tablet devices.
pub const DEVICE_CLASS_TABLET: &str = "tablet";

/// Canonical device-class token for desktop browsers and unknown clients.
pub const DEVICE_CLASS_DESKTOP: &str = "desktop";

/// Canonical `Save-Data` enabled value.
pub const SAVE_DATA_ON: &str = "on";

/// Canonical Brotli content-coding token (`br`).
pub const ENCODING_BR: &str = "br";

/// Canonical Zstandard content-coding token (`zstd`).
pub const ENCODING_ZSTD: &str = "zstd";

/// Canonical Gzip content-coding token (`gzip`).
pub const ENCODING_GZIP: &str = "gzip";

/// Canonical Deflate content-coding token (`deflate`).
pub const ENCODING_DEFLATE: &str = "deflate";

/// Canonical identity content-coding token (`identity`).
pub const ENCODING_IDENTITY: &str = "identity";

/// Legacy alias for `gzip` (`x-gzip`) normalized to `gzip`.
pub(crate) const ENCODING_X_GZIP: &str = "x-gzip";

/// Bit flag for Brotli (`br`) encoding.
pub(crate) const ENC_BIT_BR: u8 = 1 << 0;

/// Bit flag for Zstandard (`zstd`) encoding.
pub(crate) const ENC_BIT_ZSTD: u8 = 1 << 1;

/// Bit flag for Gzip (`gzip`) encoding.
pub(crate) const ENC_BIT_GZIP: u8 = 1 << 2;

/// Bit flag for Deflate (`deflate`) encoding.
pub(crate) const ENC_BIT_DEFLATE: u8 = 1 << 3;

/// Bit flag for Identity (`identity`) encoding.
pub(crate) const ENC_BIT_IDENTITY: u8 = 1 << 4;

/// Bitmask covering all four compressed encodings (`br | zstd | gzip | deflate`).
pub(crate) const ENC_ALL_COMPRESSED: u8 =
    (ENC_BIT_BR | ENC_BIT_ZSTD) | (ENC_BIT_GZIP | ENC_BIT_DEFLATE);

/// Number of canonical encoding priority slots (`br`, `zstd`, `gzip`, `deflate`).
pub(crate) const ENCODING_PRIORITY_SLOTS: usize = 4;

/// Default canonical encoding priority order (`br`, `zstd`, `gzip`, `deflate`).
pub(crate) const DEFAULT_ENCODING_ORDER: [u8; ENCODING_PRIORITY_SLOTS] =
    [ENC_BIT_BR, ENC_BIT_ZSTD, ENC_BIT_GZIP, ENC_BIT_DEFLATE];

/// Frozen static `Accept-Encoding` string for `br, gzip`.
pub(crate) const STATIC_AE_BR_GZIP: &str = "br, gzip";

/// Frozen static `Accept-Encoding` string for `br, zstd, gzip`.
pub(crate) const STATIC_AE_BR_ZSTD_GZIP: &str = "br, zstd, gzip";

/// Frozen static `Accept-Encoding` string for `br, gzip, deflate`.
pub(crate) const STATIC_AE_BR_GZIP_DEFLATE: &str = "br, gzip, deflate";

/// Frozen static `Accept-Encoding` string for `br, zstd, gzip, deflate`.
pub(crate) const STATIC_AE_BR_ZSTD_GZIP_DEFLATE: &str = "br, zstd, gzip, deflate";

/// Frozen static `Accept-Encoding` string for `gzip, deflate`.
pub(crate) const STATIC_AE_GZIP_DEFLATE: &str = "gzip, deflate";

/// Frozen static `Accept-Encoding` string for `zstd, gzip`.
pub(crate) const STATIC_AE_ZSTD_GZIP: &str = "zstd, gzip";

/// Canonical lowercase token for `accept-encoding`.
pub(crate) const TOKEN_ACCEPT_ENCODING: &str = "accept-encoding";

/// Canonical lowercase token for `accept-language`.
pub(crate) const TOKEN_ACCEPT_LANGUAGE: &str = "accept-language";

/// Canonical lowercase token for `origin`.
pub(crate) const TOKEN_ORIGIN: &str = "origin";

/// Canonical lowercase token for `user-agent`.
pub(crate) const TOKEN_USER_AGENT: &str = "user-agent";

/// Canonical lowercase token for `cookie`.
pub(crate) const TOKEN_COOKIE: &str = "cookie";

/// Canonical lowercase token for `authorization`.
pub(crate) const TOKEN_AUTHORIZATION: &str = "authorization";

/// Canonical lowercase token for `accept`.
pub(crate) const TOKEN_ACCEPT: &str = "accept";

/// Canonical lowercase token for `referer`.
pub(crate) const TOKEN_REFERER: &str = "referer";

/// Frozen Title-Case `Vary` string for `Accept-Encoding`.
pub(crate) const STATIC_VARY_TITLE_AE: &str = "Accept-Encoding";

/// Frozen Title-Case `Vary` string for `Accept-Language`.
pub(crate) const STATIC_VARY_TITLE_AL: &str = "Accept-Language";

/// Frozen Title-Case `Vary` string for `Origin`.
pub(crate) const STATIC_VARY_TITLE_ORIGIN: &str = "Origin";

/// Frozen Title-Case `Vary` string for `Accept-Encoding, Accept-Language`.
pub(crate) const STATIC_VARY_TITLE_AE_AL: &str = "Accept-Encoding, Accept-Language";

/// Frozen Title-Case `Vary` string for `Accept-Encoding, Origin`.
pub(crate) const STATIC_VARY_TITLE_AE_ORIGIN: &str = "Accept-Encoding, Origin";

/// Frozen Title-Case `Vary` string for `Accept-Language, Origin`.
pub(crate) const STATIC_VARY_TITLE_AL_ORIGIN: &str = "Accept-Language, Origin";

/// Frozen Title-Case `Vary` string for `Accept-Encoding, Accept-Language, Origin`.
pub(crate) const STATIC_VARY_TITLE_AE_AL_ORIGIN: &str = "Accept-Encoding, Accept-Language, Origin";

/// Frozen lowercase `Vary` string for `accept-encoding, accept-language`.
pub(crate) const STATIC_VARY_LOWER_AE_AL: &str = "accept-encoding, accept-language";

/// Frozen lowercase `Vary` string for `accept-encoding, origin`.
pub(crate) const STATIC_VARY_LOWER_AE_ORIGIN: &str = "accept-encoding, origin";

/// Frozen lowercase `Vary` string for `accept-language, origin`.
pub(crate) const STATIC_VARY_LOWER_AL_ORIGIN: &str = "accept-language, origin";

/// Frozen lowercase `Vary` string for `accept-encoding, accept-language, origin`.
pub(crate) const STATIC_VARY_LOWER_AE_AL_ORIGIN: &str = "accept-encoding, accept-language, origin";

/// Comma-space separator joining multiple normalized header tokens.
pub(crate) const TOKEN_SEP: &str = ", ";

/// Root path literal `"/"`.
pub(crate) const ROOT_PATH: &str = "/";

/// Maximum `Vary` token count deduplicated and sorted on the stack before heap fallback.
pub(crate) const VARY_STACK_TOKENS: usize = 24;

/// Maximum total byte length of normalized `Vary` tokens packed on the stack buffer.
pub(crate) const VARY_STACK_BYTES: usize = 512;

/// Maximum byte length of a single lowercase language tag buffered on the stack.
pub(crate) const LANG_STACK_CAP: usize = 64;

/// Maximum byte length of a `User-Agent` snippet lowercased on the stack for device-class bucketing.
pub(crate) const UA_STACK_CAP: usize = 256;

/// Number of cache-line-aligned atomic telemetry stripes (power of two).
pub(crate) const TELEMETRY_STRIPES: usize = 32;

/// Bitmask indexing [`TELEMETRY_STRIPES`].
pub(crate) const TELEMETRY_STRIPE_MASK: usize = TELEMETRY_STRIPES - 1;

/// Lowest printable non-space ASCII byte (`0x21`, `'!'`).
pub(crate) const ASCII_VCHAR_MIN: u8 = 0x21;

/// ASCII `DEL` byte (`0x7F`).
pub(crate) const ASCII_DEL: u8 = 0x7F;

/// Substrings classifying a lowercased `User-Agent` as [`DeviceClass::Bot`].
pub(crate) const BOT_PATTERNS: &[&[u8]] = &[
    b"bot",
    b"crawler",
    b"spider",
    b"slurp",
    b"bingpreview",
    b"curl/",
    b"wget/",
    b"python-requests",
    b"headlesschrome",
    b"lighthouse",
];

/// Substrings classifying a lowercased `User-Agent` as [`DeviceClass::Tablet`].
pub(crate) const TABLET_PATTERNS: &[&[u8]] =
    &[b"ipad", b"tablet", b"playbook", b"silk/", b"kindle"];

/// Substrings classifying a lowercased `User-Agent` as [`DeviceClass::Mobile`].
pub(crate) const MOBILE_PATTERNS: &[&[u8]] = &[
    b"mobile",
    b"iphone",
    b"ipod",
    b"windows phone",
    b"blackberry",
    b"opera mini",
    b"iemobile",
];

/// Substring matching Android `User-Agent` tokens (classified as `Tablet` without `mobile`).
pub(crate) const ANDROID_PATTERN: &[u8] = b"android";

/// Error message prefix for invalid path rules.
pub(crate) const ERR_INVALID_PATH_RULE: &str = "invalid vary-normalize path rule: ";

/// Error message prefix for invalid HTTP header/token names.
pub(crate) const ERR_INVALID_HEADER_NAME: &str = "invalid vary-normalize header token: ";

/// Error message prefix for invalid language tags.
pub(crate) const ERR_INVALID_LANGUAGE: &str = "invalid vary-normalize language tag: ";

/// Error message prefix for unsupported encoding priority tokens.
pub(crate) const ERR_INVALID_ENCODING: &str = "invalid vary-normalize encoding priority token: ";

/// Error message when `VaryNormalizePlugin::init` is called more than once.
pub(crate) const ERR_ALREADY_INITIALIZED: &str =
    "hyperlane-plugin-vary-normalize is already initialized";

/// Debug struct label for `VaryNormalizeEngine`.
pub(crate) const DEBUG_ENGINE_NAME: &str = "VaryNormalizeEngine";

/// Debug field name for `Accept-Encoding` mode.
pub(crate) const DEBUG_FIELD_ENCODING: &str = "accept_encoding_mode";

/// Debug field name for `Accept-Language` mode.
pub(crate) const DEBUG_FIELD_LANGUAGE: &str = "accept_language_mode";

/// Debug field name for outbound `Vary` normalization enablement.
pub(crate) const DEBUG_FIELD_VARY: &str = "normalize_response_vary";

/// Debug field name for compiled path rules count.
pub(crate) const DEBUG_FIELD_PATH_RULES: &str = "path_rules";

/// SWAR broadcast constant of `0x01` in every byte lane.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_LO_ONES: u64 = 0x0101_0101_0101_0101;

/// SWAR broadcast constant of `0x80` in every byte lane.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_HI_BITS: u64 = 0x8080_8080_8080_8080;

/// SWAR broadcast constant for ASCII `'A'` (`0x41`) offset helper (`0x80 - b'A'`).
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_UPPER_LOW_ADJ: u64 = 0x3F3F_3F3F_3F3F_3F3F;

/// SWAR broadcast constant for ASCII `'Z'` (`0x5A`) offset helper (`0x7F - b'Z'`).
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_UPPER_HIGH_ADJ: u64 = 0x2525_2525_2525_2525;
