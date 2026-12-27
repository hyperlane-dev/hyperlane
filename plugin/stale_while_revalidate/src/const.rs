/// Canonical lowercase `Cache-Control` response header name.
pub const HEADER_CACHE_CONTROL: &str = "cache-control";

/// Optional diagnostic response header reporting the matched rule name (`default`, path rule name, or extension rule name).
pub const HEADER_X_SWR_RULE: &str = "x-swr-rule";

/// Optional diagnostic response header reporting the middleware decision (`stamped`, `merged`, `overwritten`, `monitored`, `skip-method`, `skip-status`, `skip-sensitive`, `skip-existing`, `bypass`).
pub const HEADER_X_SWR_ACTION: &str = "x-swr-action";

/// [`Context`](hyperlane::Context) attribute key storing [`StaleWhileRevalidateSummary`](crate::StaleWhileRevalidateSummary).
pub const ATTR_SWR_SUMMARY: &str = "hyperlane.stale_while_revalidate.summary";

/// Method bitmask matching HTTP `GET`.
pub const SWR_METHOD_GET: u16 = 1 << 0;

/// Method bitmask matching HTTP `HEAD`.
pub const SWR_METHOD_HEAD: u16 = 1 << 1;

/// Method bitmask matching HTTP `OPTIONS`.
pub const SWR_METHOD_OPTIONS: u16 = 1 << 2;

/// Method bitmask matching HTTP `POST`.
pub const SWR_METHOD_POST: u16 = 1 << 3;

/// Method bitmask matching HTTP `PUT`.
pub const SWR_METHOD_PUT: u16 = 1 << 4;

/// Method bitmask matching HTTP `PATCH`.
pub const SWR_METHOD_PATCH: u16 = 1 << 5;

/// Method bitmask matching HTTP `DELETE`.
pub const SWR_METHOD_DELETE: u16 = 1 << 6;

/// Default safe-method bitmask (`GET` and `HEAD`).
pub const SWR_SAFE_METHODS: u16 = SWR_METHOD_GET + SWR_METHOD_HEAD;

/// Default RFC 9111 heuristically cacheable HTTP status codes.
pub const DEFAULT_CACHEABLE_STATUS_CODES: &[usize] =
    &[200, 203, 204, 206, 300, 301, 404, 405, 410, 414, 501];

/// Default rule name emitted when the global default directives match.
pub const DEFAULT_RULE_NAME: &str = "default";

/// Preformatted `Context` attribute map key for [`ATTR_SWR_SUMMARY`].
pub(crate) const ATTR_SUMMARY_MAP_KEY: &str =
    "External(\"hyperlane.stale_while_revalidate.summary\")";

/// Preformatted `Context` attribute map key for keep-alive request-to-response handoff state.
pub(crate) const ATTR_REQUEST_STATE_MAP_KEY: &str =
    "External(\"hyperlane.stale_while_revalidate.request_state\")";

/// Number of cache-line-aligned atomic telemetry stripes (power of two).
pub(crate) const TELEMETRY_STRIPES: usize = 32;

/// Bitmask indexing [`TELEMETRY_STRIPES`].
pub(crate) const TELEMETRY_STRIPE_MASK: usize = TELEMETRY_STRIPES - 1;

/// Maximum exact-path or extension rule count stored in a flat linear array before switching to `HashMapXxHash3_64`.
pub(crate) const SMALL_RULE_LINEAR_THRESHOLD: usize = 8;

/// Small-map linear scan capacity threshold avoiding SipHash probing on compact header and attribute maps.
pub(crate) const SMALL_MAP_SCAN_LIMIT: usize = 16;

/// Stack buffer capacity in bytes for zero-allocation `Cache-Control` directive merging.
#[cfg(test)]
pub(crate) const MERGE_STACK_CAP: usize = 512;

/// Stack buffer capacity in bytes for formatting `u64` directive durations.
pub(crate) const U64_STACK_CAP: usize = 20;

/// Minimum HTTP status code supported in the compact status bitmask (`100`).
pub(crate) const STATUS_CODE_MIN: usize = 100;

/// Maximum HTTP status code supported in the compact status bitmask (`599`).
pub(crate) const STATUS_CODE_MAX: usize = 599;

/// Number of `u64` words storing the status code bitmask (`8 * 64 = 512 >= 500`).
pub(crate) const STATUS_MASK_WORDS: usize = 8;

/// Canonical root path literal `"/"`.
pub(crate) const ROOT_PATH: &str = "/";

/// Comma-space separator joining `Cache-Control` directives.
pub(crate) const COMMA_SPACE: &str = ", ";

/// `public` directive token.
pub(crate) const DIR_PUBLIC: &str = "public";

/// `private` directive token.
pub(crate) const DIR_PRIVATE: &str = "private";

/// `max-age=` directive prefix.
pub(crate) const DIR_MAX_AGE_EQ: &str = "max-age=";

/// `s-maxage=` directive prefix.
pub(crate) const DIR_S_MAXAGE_EQ: &str = "s-maxage=";

/// `stale-while-revalidate=` directive prefix.
pub(crate) const DIR_SWR_EQ: &str = "stale-while-revalidate=";

/// `stale-while-revalidate` directive name.
pub(crate) const DIR_SWR_NAME: &str = "stale-while-revalidate";

/// `stale-if-error=` directive prefix.
pub(crate) const DIR_SIE_EQ: &str = "stale-if-error=";

/// `stale-if-error` directive name.
pub(crate) const DIR_SIE_NAME: &str = "stale-if-error";

/// `immutable` directive token.
pub(crate) const DIR_IMMUTABLE: &str = "immutable";

/// `must-revalidate` directive token.
pub(crate) const DIR_MUST_REVALIDATE: &str = "must-revalidate";

/// `no-transform` directive token.
pub(crate) const DIR_NO_TRANSFORM: &str = "no-transform";

/// `no-store` directive token.
pub(crate) const DIR_NO_STORE: &str = "no-store";

/// `no-cache` directive token.
pub(crate) const DIR_NO_CACHE: &str = "no-cache";

/// Diagnostic action value when full `Cache-Control` was stamped onto an absent header.
pub(crate) const ACTION_STAMPED: &str = "stamped";

/// Diagnostic action value when RFC 5861 directives were merged into an existing `Cache-Control` header.
pub(crate) const ACTION_MERGED: &str = "merged";

/// Diagnostic action value when an existing `Cache-Control` header was overwritten.
pub(crate) const ACTION_OVERWRITTEN: &str = "overwritten";

/// Diagnostic action value when audit-only mode observed an eligible response without mutating `Cache-Control`.
pub(crate) const ACTION_MONITORED: &str = "monitored";

/// Diagnostic action value when the request HTTP method was outside `allowed_methods`.
pub(crate) const ACTION_SKIP_METHOD: &str = "skip-method";

/// Diagnostic action value when the response status code was outside `status_codes`.
pub(crate) const ACTION_SKIP_STATUS: &str = "skip-status";

/// Diagnostic action value when `Authorization`, `Set-Cookie`, `no-store`, `no-cache`, or `private` prevented stamping.
pub(crate) const ACTION_SKIP_SENSITIVE: &str = "skip-sensitive";

/// Diagnostic action value when existing `Cache-Control` already carried the target directives or `SkipIfPresent` applied.
pub(crate) const ACTION_SKIP_EXISTING: &str = "skip-existing";

/// Diagnostic action value when the policy is disabled, path is excluded, or a bypass rule matched.
pub(crate) const ACTION_BYPASS: &str = "bypass";

/// ASCII space byte (`0x20`).
pub(crate) const BYTE_SPACE: u8 = 0x20;

/// ASCII DEL control byte (`0x7F`).
pub(crate) const BYTE_DEL: u8 = 0x7F;

/// ASCII forward-slash byte (`'/'`).
pub(crate) const BYTE_SLASH: u8 = b'/';

/// ASCII dot byte (`'.'`).
pub(crate) const BYTE_DOT: u8 = b'.';

/// ASCII comma byte (`','`).
pub(crate) const BYTE_COMMA: u8 = b',';

/// ASCII equals byte (`'='`).
pub(crate) const BYTE_EQUALS: u8 = b'=';

/// ASCII zero digit byte (`'0'`).
pub(crate) const BYTE_ZERO: u8 = b'0';

/// Static asset extension list used by [`SwrPreset::StaticAssets`](crate::SwrPreset::StaticAssets).
pub(crate) const STATIC_ASSET_EXTENSIONS: &[&str] = &[
    "js", "mjs", "css", "woff", "woff2", "svg", "png", "jpg", "jpeg", "webp", "avif", "ico",
];

/// Preset rule name for static asset extension rules.
pub(crate) const STATIC_ASSET_RULE_NAME: &str = "static-assets";

/// Two-digit ASCII decimal lookup table for branch-light integer formatting.
pub(crate) const DEC_PAIR_LUT: &[u8; 200] = b"00010203040506070809\
10111213141516171819\
20212223242526272829\
30313233343536373839\
40414243444546474849\
50515253545556575859\
60616263646566676869\
70717273747576777879\
80818283848586878889\
90919293949596979899";

/// Reciprocal multiplier for branchless `u32` division by `100` (`ceil(2^37 / 100)`).
pub(crate) const RECIP_DIV100_MUL: u64 = 0x51EB_851F;

/// Right-shift applied after [`RECIP_DIV100_MUL`] multiplication.
pub(crate) const RECIP_DIV100_SHIFT: u32 = 37;

/// Upper bound below which 32-bit reciprocal division by `100` is exact.
pub(crate) const FAST_DIV100_MAX: u64 = u32::MAX as u64;

/// RFC 9110 `tchar` 256-entry lookup table for O(1) rule-name and extension token validation.
pub(crate) const TCHAR_LUT: [bool; 256] = {
    let mut table: [bool; 256] = [false; 256];
    let mut idx: usize = 0;
    while idx < 256 {
        let ch: u8 = idx as u8;
        let is_alnum: bool = ch.is_ascii_alphanumeric();
        let is_sym: bool = ch == b'!'
            || ch == b'#'
            || ch == b'$'
            || ch == b'%'
            || ch == b'&'
            || ch == b'\''
            || ch == b'*'
            || ch == b'+'
            || ch == b'-'
            || ch == b'.'
            || ch == b'^'
            || ch == b'_'
            || ch == b'`'
            || ch == b'|'
            || ch == b'~';
        table[idx] = is_alnum || is_sym;
        idx += 1;
    }
    table
};

/// NEON `vqtbl1q_u8` low-nibble lookup table for exact RFC 9110 `tchar` validation.
#[cfg(target_arch = "aarch64")]
pub(crate) const NEON_TCHAR_LO_LUT: [u8; 16] = [
    0x3A, 0x3F, 0x3E, 0x3F, 0x3F, 0x3F, 0x3F, 0x3F, 0x3E, 0x3E, 0x3D, 0x15, 0x34, 0x15, 0x3D, 0x1C,
];

/// NEON `vqtbl1q_u8` high-nibble lookup table for exact RFC 9110 `tchar` validation.
#[cfg(target_arch = "aarch64")]
pub(crate) const NEON_TCHAR_HI_LUT: [u8; 16] = [
    0x00, 0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// SWAR lane-ones constant for portable 8-byte scanning.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_LO_ONES: u64 = 0x0101_0101_0101_0101;

/// SWAR lane-high-bit constant for portable 8-byte scanning.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_HI_BITS: u64 = 0x8080_8080_8080_8080;

/// Error display prefix for invalid path patterns.
pub(crate) const ERR_INVALID_PATH_PREFIX: &str = "invalid stale-while-revalidate path pattern: ";

/// Error display prefix for invalid file extension patterns.
pub(crate) const ERR_INVALID_EXTENSION_PREFIX: &str = "invalid stale-while-revalidate extension: ";

/// Error display prefix for invalid rule names.
pub(crate) const ERR_INVALID_RULE_NAME_PREFIX: &str = "invalid stale-while-revalidate rule name: ";

/// Error display prefix for invalid HTTP status codes.
pub(crate) const ERR_INVALID_STATUS_PREFIX: &str =
    "invalid stale-while-revalidate HTTP status code: ";

/// Error display message when a directive spec compiles to an empty `Cache-Control` header.
pub(crate) const ERR_EMPTY_DIRECTIVES: &str =
    "stale-while-revalidate directive specification must emit at least one Cache-Control directive";

/// Error display prefix for duplicate path or extension rules.
pub(crate) const ERR_DUPLICATE_RULE_PREFIX: &str = "duplicate stale-while-revalidate rule: ";

/// Error display message when [`StaleWhileRevalidatePlugin::init`](crate::StaleWhileRevalidatePlugin::init) is called more than once.
pub(crate) const ERR_ALREADY_INITIALIZED: &str =
    "hyperlane-plugin-stale-while-revalidate is already initialized";
