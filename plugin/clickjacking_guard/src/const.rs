/// Diagnostic response header reporting the guard outcome (`X-Clickjacking-Guard`).
pub const HEADER_X_CLICKJACKING_GUARD: &str = "x-clickjacking-guard";

/// Response header name for report-only Content Security Policy (`Content-Security-Policy-Report-Only`).
pub const HEADER_CONTENT_SECURITY_POLICY_REPORT_ONLY: &str = "content-security-policy-report-only";

/// [`Context`](hyperlane::Context) attribute key storing the per-request [`crate::ClickjackingGuardSummary`].
pub const ATTR_CLICKJACKING_GUARD_SUMMARY: &str = "hyperlane_clickjacking_guard_summary";

/// Standard `X-Frame-Options` value blocking all framing (`DENY`).
pub const X_FRAME_OPTIONS_DENY: &str = "DENY";

/// Standard `X-Frame-Options` value allowing same-origin framing (`SAMEORIGIN`).
pub const X_FRAME_OPTIONS_SAMEORIGIN: &str = "SAMEORIGIN";

/// Standard CSP `frame-ancestors` directive blocking all framing (`frame-ancestors 'none'`).
pub const FRAME_ANCESTORS_NONE: &str = "frame-ancestors 'none'";

/// Standard CSP `frame-ancestors` directive allowing same-origin framing (`frame-ancestors 'self'`).
pub const FRAME_ANCESTORS_SELF: &str = "frame-ancestors 'self'";

/// Default `Content-Type` header emitted on blocked `403` framing rejection responses.
pub const DEFAULT_REJECT_CONTENT_TYPE: &str = "text/plain; charset=utf-8";

/// Default rejection body emitted for `403 Forbidden` unauthorized framing blocks.
pub const DEFAULT_REJECT_403_BODY: &str =
    "Forbidden: unauthorized frame embedding blocked by clickjacking guard";

/// Preformatted `Context` attribute map key for [`ATTR_CLICKJACKING_GUARD_SUMMARY`].
pub(crate) const ATTR_CLICKJACKING_SUMMARY_MAP_KEY: &str =
    "External(\"hyperlane_clickjacking_guard_summary\")";

/// Preformatted `Context` attribute map key for staged synchronous rejections across `try_handle_sync -> handle`.
pub(crate) const ATTR_CLICKJACKING_REJECT_MAP_KEY: &str =
    "External(\"hyperlane_clickjacking_guard_reject_pending\")";

/// Lowercase `Sec-Fetch-Dest` request header name.
pub(crate) const HEADER_SEC_FETCH_DEST: &str = "sec-fetch-dest";

/// Lowercase `Sec-Fetch-Site` request header name.
pub(crate) const HEADER_SEC_FETCH_SITE: &str = "sec-fetch-site";

/// Lowercase `Origin` request header name.
pub(crate) const HEADER_ORIGIN: &str = "origin";

/// Fetch Metadata `Sec-Fetch-Dest` value for inline frames (`iframe`).
pub(crate) const FETCH_DEST_IFRAME: &str = "iframe";

/// Fetch Metadata `Sec-Fetch-Dest` value for frames (`frame`).
pub(crate) const FETCH_DEST_FRAME: &str = "frame";

/// Fetch Metadata `Sec-Fetch-Dest` value for embeds (`embed`).
pub(crate) const FETCH_DEST_EMBED: &str = "embed";

/// Fetch Metadata `Sec-Fetch-Dest` value for objects (`object`).
pub(crate) const FETCH_DEST_OBJECT: &str = "object";

/// Fetch Metadata `Sec-Fetch-Site` value for same-origin requests (`same-origin`).
pub(crate) const FETCH_SITE_SAME_ORIGIN: &str = "same-origin";

/// Fetch Metadata `Sec-Fetch-Site` value for user-initiated navigation (`none`).
pub(crate) const FETCH_SITE_NONE: &str = "none";

/// Fetch Metadata `Sec-Fetch-Site` value for cross-site requests (`cross-site`).
pub(crate) const FETCH_SITE_CROSS_SITE: &str = "cross-site";

/// Fetch Metadata `Sec-Fetch-Site` value for same-site requests (`same-site`).
pub(crate) const FETCH_SITE_SAME_SITE: &str = "same-site";

/// CSP `frame-ancestors` directive keyword.
pub(crate) const CSP_FRAME_ANCESTORS_KEY: &str = "frame-ancestors";

/// CSP `frame-ancestors` directive prefix with trailing space.
pub(crate) const CSP_FRAME_ANCESTORS_PREFIX: &str = "frame-ancestors ";

/// CSP `'self'` source token.
pub(crate) const CSP_SELF_TOKEN: &str = "'self'";

/// CSP `report-to` directive keyword.
pub(crate) const CSP_REPORT_TO_KEY: &str = "report-to";

/// CSP `report-to` directive suffix prefix (`"; report-to "`).
pub(crate) const CSP_REPORT_TO_PREFIX: &str = "; report-to ";

/// CSP directive separator (`"; "`).
pub(crate) const CSP_DIR_SEP: &str = "; ";

/// Legacy `X-Frame-Options` `ALLOW-FROM ` prefix.
pub(crate) const XFO_ALLOW_FROM_PREFIX: &str = "ALLOW-FROM ";

/// Diagnostic outcome label for allowed requests.
pub(crate) const OUTCOME_LABEL_ALLOW: &str = "allow";

/// Diagnostic outcome label when protective framing headers were applied.
pub(crate) const OUTCOME_LABEL_PROTECTED: &str = "protected";

/// Diagnostic outcome label for blocked framing requests.
pub(crate) const OUTCOME_LABEL_BLOCK: &str = "block";

/// Diagnostic outcome label for monitor-only or report-only audited violations.
pub(crate) const OUTCOME_LABEL_MONITOR: &str = "monitor";

/// Diagnostic outcome label for bypassed requests.
pub(crate) const OUTCOME_LABEL_BYPASS: &str = "bypass";

/// Diagnostic reason separator (`"; reason="`).
pub(crate) const DIAG_REASON_SEP: &str = "; reason=";

/// Diagnostic violation label when framing is unconditionally denied.
pub(crate) const VIOLATION_LABEL_DENIED: &str = "frame-denied";

/// Diagnostic violation label when cross-site framing is blocked.
pub(crate) const VIOLATION_LABEL_CROSS_SITE: &str = "cross-site-frame";

/// Diagnostic violation label when framing origin is not in allowlist.
pub(crate) const VIOLATION_LABEL_UNTRUSTED_ORIGIN: &str = "untrusted-origin";

/// HTTP status code `403 Forbidden`.
pub(crate) const STATUS_403_CODE: usize = 403;

/// Wire HTTP/1.1 `403 Forbidden` status line prefix.
pub(crate) const WIRE_HTTP11_403_PREFIX: &str = "HTTP/1.1 403 Forbidden";

/// Wire `Content-Type` header line prefix.
pub(crate) const WIRE_CONTENT_TYPE_LINE: &str = "\r\nContent-Type: ";

/// Wire `Content-Length` header line prefix.
pub(crate) const WIRE_CONTENT_LENGTH_LINE: &str = "\r\nContent-Length: ";

/// Wire `X-Frame-Options: DENY` header line embedded into frozen `403` frames.
pub(crate) const WIRE_XFO_DENY_LINE: &str = "\r\nX-Frame-Options: DENY";

/// Wire `Content-Security-Policy: frame-ancestors 'none'` header line embedded into frozen `403` frames.
pub(crate) const WIRE_CSP_NONE_LINE: &str = "\r\nContent-Security-Policy: frame-ancestors 'none'";

/// Wire `Connection: keep-alive` terminator.
pub(crate) const WIRE_KEEP_ALIVE_END: &str = "\r\nConnection: keep-alive\r\n\r\n";

/// Number of cache-line-aligned atomic telemetry stripes (power of two).
pub(crate) const TELEMETRY_STRIPE_COUNT: usize = 32;

/// Bitmask indexing [`TELEMETRY_STRIPE_COUNT`].
pub(crate) const TELEMETRY_STRIPE_MASK: usize = TELEMETRY_STRIPE_COUNT - 1;

/// Maximum linear small-set size before upgrading to `HashSetXxHash3_64`.
pub(crate) const LINEAR_SET_THRESHOLD: usize = 8;

/// Maximum hash map capacity eligible for linear scan fast paths.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Stack buffer capacity for zero-allocation CSP header merging (`1024` bytes).
pub(crate) const CSP_MERGE_STACK_CAP: usize = 1_024;

/// Stack buffer capacity for formatting `X-Clickjacking-Guard` diagnostic header values.
pub(crate) const DIAG_HEADER_STACK_CAP: usize = 64;

/// Stack buffer capacity for decimal `usize` formatting.
pub(crate) const USIZE_STACK_BUF_LEN: usize = 20;

/// Maximum configured path or prefix byte length.
pub(crate) const MAX_PATH_LEN: usize = 2_048;

/// Maximum configured origin byte length.
pub(crate) const MAX_ORIGIN_LEN: usize = 255;

/// Maximum configured `report-to` group token byte length.
pub(crate) const MAX_REPORT_GROUP_LEN: usize = 128;

/// Root path literal `"/"`.
pub(crate) const ROOT_PATH: &str = "/";

/// Lowercase `http` scheme prefix (`"http://"`).
pub(crate) const SCHEME_HTTP_PREFIX: &str = concat!("http:", "/", "/");

/// Lowercase `https` scheme prefix (`"https://"`).
pub(crate) const SCHEME_HTTPS_PREFIX: &str = concat!("https:", "/", "/");

/// Wildcard host prefix `"*."`.
pub(crate) const WILDCARD_HOST_PREFIX: &str = "*.";

/// Default port for `http:` (`80`).
pub(crate) const DEFAULT_HTTP_PORT: u16 = 80;

/// Default port for `https:` (`443`).
pub(crate) const DEFAULT_HTTPS_PORT: u16 = 443;

/// Packed 8-byte ASCII lowercase mask (`0x20` per lane).
pub(crate) const PACKED_ASCII_LOWER_MASK: u64 = 0x2020_2020_2020_2020;

/// Packed little-endian `u64` constant for `"text/htm"` (`| 0x20` lowercased).
pub(crate) const PACKED_TEXT_HTM: u64 = u64::from_le_bytes(*b"text/htm") | PACKED_ASCII_LOWER_MASK;

/// Packed little-endian `u64` constant for `"applicat"` (`| 0x20` lowercased).
pub(crate) const PACKED_APPLICAT: u64 = u64::from_le_bytes(*b"applicat") | PACKED_ASCII_LOWER_MASK;

/// Packed little-endian `u64` constant for `"ion/xhtm"` (`| 0x20` lowercased).
pub(crate) const PACKED_ION_XHTM: u64 = u64::from_le_bytes(*b"ion/xhtm") | PACKED_ASCII_LOWER_MASK;

/// Remaining 5-byte tail for `"application/xhtml+xml"` (`"l+xml"`).
pub(crate) const XHTML_TAIL_BYTES: &[u8; 5] = b"l+xml";

/// Byte length of `"text/html"`.
pub(crate) const TEXT_HTML_LEN: usize = 9;

/// Byte length of `"application/xhtml+xml"`.
pub(crate) const APP_XHTML_LEN: usize = 21;

/// ASCII lowercase `'l'` byte.
pub(crate) const BYTE_LOWER_L: u8 = b'l';

/// ASCII case-folding bit (`0x20`).
pub(crate) const ASCII_LOWER_BIT: u8 = 0x20;

/// ASCII slash byte `'/'`.
pub(crate) const BYTE_SLASH: u8 = b'/';

/// ASCII semicolon byte `';'`.
pub(crate) const BYTE_SEMICOLON: u8 = b';';

/// ASCII colon byte `':'`.
pub(crate) const BYTE_COLON: u8 = b':';

/// ASCII space byte (`0x20`).
pub(crate) const BYTE_SPACE: u8 = b' ';

/// ASCII horizontal tab byte (`'\t'`).
pub(crate) const BYTE_TAB: u8 = b'\t';

/// ASCII left bracket `'['`.
pub(crate) const BYTE_LBRACKET: u8 = b'[';

/// ASCII right bracket `']'`.
pub(crate) const BYTE_RBRACKET: u8 = b']';

/// ASCII digit zero byte (`'0'`).
pub(crate) const BYTE_ZERO: u8 = b'0';

/// ASCII DEL byte (`0x7F`).
pub(crate) const BYTE_DEL: u8 = 0x7F;

/// Two-digit ASCII decimal lookup pairs for zero-allocation stack integer formatting.
pub(crate) const DEC_DIGITS_LUT: &[u8; 200] = b"00010203040506070809\
10111213141516171819\
20212223242526272829\
30313233343536373839\
40414243444546474849\
50515253545556575859\
60616263646566676869\
70717273747576777879\
80818283848586878889\
90919293949596979899";

/// RFC 9110 `tchar` 256-entry lookup table for O(1) `report-to` token validation.
pub(crate) const HTTP_TCHAR_LUT: [bool; 256] = {
    let mut lut: [bool; 256] = [false; 256];
    let mut idx: usize = 0;
    while idx < 256 {
        let b: u8 = idx as u8;
        lut[idx] = b.is_ascii_alphanumeric()
            || b == b'!'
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
        idx += 1;
    }
    lut
};

/// Valid DNS/IP host byte lookup table (`ALPHA / DIGIT / "-" / "." / ":" / "[" / "]"`).
pub(crate) const HOST_CHAR_LUT: [bool; 256] = {
    let mut lut: [bool; 256] = [false; 256];
    let mut idx: usize = 0;
    while idx < 256 {
        let b: u8 = idx as u8;
        lut[idx] = b.is_ascii_alphanumeric()
            || b == b'-'
            || b == b'.'
            || b == b':'
            || b == b'['
            || b == b']';
        idx += 1;
    }
    lut
};

/// Error display prefix for invalid configured path patterns.
pub(crate) const ERR_INVALID_PATH: &str = "invalid clickjacking-guard path pattern: ";

/// Error display prefix for invalid configured origin patterns.
pub(crate) const ERR_INVALID_ORIGIN: &str = "invalid clickjacking-guard origin pattern: ";

/// Error display prefix for invalid configured `report-to` group names.
pub(crate) const ERR_INVALID_REPORT_GROUP: &str = "invalid clickjacking-guard report-to group: ";

/// Error display message when `ClickjackingPolicy::AllowOrigins` is configured with no origins.
pub(crate) const ERR_EMPTY_ALLOW_ORIGINS: &str =
    "clickjacking-guard AllowOrigins policy requires at least one valid origin";

/// Error display message when `ClickjackingGuardPlugin::init` is called more than once.
pub(crate) const ERR_ALREADY_INITIALIZED: &str =
    "hyperlane-plugin-clickjacking-guard is already initialized";

/// Debug struct label for [`crate::ClickjackingGuardEngine`].
pub(crate) const DEBUG_ENGINE_NAME: &str = "ClickjackingGuardEngine";

/// Debug field label for `enabled`.
pub(crate) const DEBUG_FIELD_ENABLED: &str = "enabled";

/// Debug field label for `policy`.
pub(crate) const DEBUG_FIELD_POLICY: &str = "policy";

/// Debug field label for `rule_count`.
pub(crate) const DEBUG_FIELD_RULE_COUNT: &str = "rule_count";
