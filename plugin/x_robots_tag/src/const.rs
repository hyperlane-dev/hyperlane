/// Standard HTTP response header name for crawler indexing directives (`X-Robots-Tag`).
pub const HEADER_X_ROBOTS_TAG: &str = "x-robots-tag";

/// Optional diagnostic HTTP response header reporting the matched rule label (`X-Robots-Rule`).
pub const HEADER_X_ROBOTS_RULE: &str = "x-robots-rule";

/// [`Context`](hyperlane::Context) attribute key storing the per-request [`crate::XRobotsTagSummary`].
pub const ATTR_X_ROBOTS_TAG_SUMMARY: &str = "hyperlane_x_robots_tag_summary";

/// Standard `noindex` directive token.
pub const DIRECTIVE_NOINDEX: &str = "noindex";

/// Standard `nofollow` directive token.
pub const DIRECTIVE_NOFOLLOW: &str = "nofollow";

/// Standard `noarchive` directive token.
pub const DIRECTIVE_NOARCHIVE: &str = "noarchive";

/// Standard `nosnippet` directive token.
pub const DIRECTIVE_NOSNIPPET: &str = "nosnippet";

/// Standard `noimageindex` directive token.
pub const DIRECTIVE_NOIMAGEINDEX: &str = "noimageindex";

/// Standard `notranslate` directive token.
pub const DIRECTIVE_NOTRANSLATE: &str = "notranslate";

/// Standard `none` directive token (equivalent to `noindex, nofollow`).
pub const DIRECTIVE_NONE: &str = "none";

/// Standard `all` directive token.
pub const DIRECTIVE_ALL: &str = "all";

/// Canonical OpenAI crawler user-agent token (`gptbot`).
pub const BOT_GPTBOT: &str = "gptbot";

/// Canonical Common Crawl user-agent token (`ccbot`).
pub const BOT_CCBOT: &str = "ccbot";

/// Canonical Google AI training crawler token (`google-extended`).
pub const BOT_GOOGLE_EXTENDED: &str = "google-extended";

/// Canonical Anthropic AI crawler token (`anthropic-ai`).
pub const BOT_ANTHROPIC_AI: &str = "anthropic-ai";

/// Canonical Claude web crawler token (`claudebot`).
pub const BOT_CLAUDEBOT: &str = "claudebot";

/// Canonical ByteDance AI crawler token (`bytespider`).
pub const BOT_BYTESPIDER: &str = "bytespider";

/// Preformatted `Context` attribute map key for [`ATTR_X_ROBOTS_TAG_SUMMARY`].
pub(crate) const ATTR_X_ROBOTS_SUMMARY_MAP_KEY: &str =
    "External(\"hyperlane_x_robots_tag_summary\")";

/// Directive prefix for `max-snippet:`.
pub(crate) const DIRECTIVE_MAX_SNIPPET_PREFIX: &str = "max-snippet:";

/// Directive prefix for `max-image-preview:`.
pub(crate) const DIRECTIVE_MAX_IMAGE_PREVIEW_PREFIX: &str = "max-image-preview:";

/// Directive value `standard` for `max-image-preview:standard`.
pub(crate) const IMAGE_PREVIEW_STANDARD: &str = "standard";

/// Directive value `large` for `max-image-preview:large`.
pub(crate) const IMAGE_PREVIEW_LARGE: &str = "large";

/// Directive prefix for `max-video-preview:`.
pub(crate) const DIRECTIVE_MAX_VIDEO_PREVIEW_PREFIX: &str = "max-video-preview:";

/// Directive prefix for `unavailable_after: `.
pub(crate) const DIRECTIVE_UNAVAILABLE_AFTER_PREFIX: &str = "unavailable_after: ";

/// Comma-space separator between directives in one `X-Robots-Tag` value.
pub(crate) const DIRECTIVE_SEP: &str = ", ";

/// Bot-name separator `": "` in bot-targeted `X-Robots-Tag` headers.
pub(crate) const BOT_NAME_SEP: &str = ": ";

/// Default diagnostic rule label for the default policy.
pub(crate) const RULE_LABEL_DEFAULT: &str = "default";

/// Default diagnostic rule label for automatic staging-host overrides.
pub(crate) const RULE_LABEL_STAGING_HOST: &str = "staging-host";

/// Default diagnostic rule label for bypassed requests.
pub(crate) const RULE_LABEL_BYPASSED: &str = "bypassed";

/// Default diagnostic rule label when an existing `X-Robots-Tag` header was preserved.
pub(crate) const RULE_LABEL_PRESERVED: &str = "preserved";

/// Default diagnostic rule label when response status code was filtered out.
pub(crate) const RULE_LABEL_STATUS_FILTERED: &str = "status-filtered";

/// Default prefix for unnamed path rules (`path`).
pub(crate) const RULE_LABEL_PATH: &str = "path";

/// Default prefix for unnamed extension rules (`ext`).
pub(crate) const RULE_LABEL_EXT: &str = "ext";

/// Root URL path literal `"/"`.
pub(crate) const ROOT_PATH: &str = "/";

/// Number of cache-line-aligned atomic telemetry stripes (power of two).
pub(crate) const TELEMETRY_STRIPE_COUNT: usize = 32;

/// Bitmask indexing [`TELEMETRY_STRIPE_COUNT`].
pub(crate) const TELEMETRY_STRIPE_MASK: usize = TELEMETRY_STRIPE_COUNT - 1;

/// Maximum linear small-set size before upgrading to `HashSetXxHash3_64`.
pub(crate) const LINEAR_SET_THRESHOLD: usize = 8;

/// Maximum hash map capacity eligible for linear scan fast paths.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Stack buffer capacity for decimal integer formatting.
pub(crate) const INT_STACK_BUF_LEN: usize = 20;

/// Maximum configured path or prefix byte length.
pub(crate) const MAX_PATH_LEN: usize = 2_048;

/// Maximum configured extension byte length (including leading `.`).
pub(crate) const MAX_EXTENSION_LEN: usize = 64;

/// Maximum configured bot user-agent token byte length.
pub(crate) const MAX_BOT_NAME_LEN: usize = 128;

/// Maximum configured `unavailable_after` date string byte length.
pub(crate) const MAX_DATE_LEN: usize = 128;

/// Maximum configured host pattern byte length.
pub(crate) const MAX_HOST_PATTERN_LEN: usize = 255;

/// Maximum configured diagnostic rule label byte length.
pub(crate) const MAX_RULE_NAME_LEN: usize = 128;

/// ASCII slash byte `'/'`.
pub(crate) const BYTE_SLASH: u8 = b'/';

/// ASCII dot byte `'.'`.
pub(crate) const BYTE_DOT: u8 = b'.';

/// ASCII colon byte `':'`.
pub(crate) const BYTE_COLON: u8 = b':';

/// ASCII space byte (`0x20`).
pub(crate) const BYTE_SPACE: u8 = b' ';

/// ASCII comma byte `','`.
pub(crate) const BYTE_COMMA: u8 = b',';

/// ASCII semicolon byte `';'`.
pub(crate) const BYTE_SEMICOLON: u8 = b';';

/// ASCII asterisk byte `'*'`.
pub(crate) const BYTE_STAR: u8 = b'*';

/// ASCII left bracket `'['`.
pub(crate) const BYTE_LBRACKET: u8 = b'[';

/// ASCII right bracket `']'`.
pub(crate) const BYTE_RBRACKET: u8 = b']';

/// ASCII digit zero byte `'0'`.
pub(crate) const BYTE_ZERO: u8 = b'0';

/// ASCII minus byte `'-'`.
pub(crate) const BYTE_MINUS: u8 = b'-';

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

/// RFC 9110 `tchar` 256-entry lookup table for O(1) bot name and rule token validation.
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

/// Valid DNS/wildcard host pattern character lookup table (`ALPHA / DIGIT / "-" / "." / "*"`).
pub(crate) const HOST_PATTERN_CHAR_LUT: [bool; 256] = {
    let mut lut: [bool; 256] = [false; 256];
    let mut idx: usize = 0;
    while idx < 256 {
        let b: u8 = idx as u8;
        lut[idx] = b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'*';
        idx += 1;
    }
    lut
};

/// Valid file-extension character lookup table (`ALPHA / DIGIT / "-" / "_" / "+"`).
pub(crate) const EXT_CHAR_LUT: [bool; 256] = {
    let mut lut: [bool; 256] = [false; 256];
    let mut idx: usize = 0;
    while idx < 256 {
        let b: u8 = idx as u8;
        lut[idx] = b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'+';
        idx += 1;
    }
    lut
};

/// Error display prefix for invalid configured path patterns.
pub(crate) const ERR_INVALID_PATH: &str = "invalid x-robots-tag path pattern: ";

/// Error display prefix for invalid configured file-extension patterns.
pub(crate) const ERR_INVALID_EXTENSION: &str = "invalid x-robots-tag file extension: ";

/// Error display prefix for invalid configured bot names.
pub(crate) const ERR_INVALID_BOT_NAME: &str = "invalid x-robots-tag bot name: ";

/// Error display prefix for invalid directive arguments (`max-snippet`, `max-video-preview`, `unavailable_after`).
pub(crate) const ERR_INVALID_DIRECTIVE_VALUE: &str = "invalid x-robots-tag directive value: ";

/// Error display prefix for invalid staging host patterns.
pub(crate) const ERR_INVALID_HOST_PATTERN: &str = "invalid x-robots-tag staging host pattern: ";

/// Error display prefix for invalid diagnostic rule labels.
pub(crate) const ERR_INVALID_RULE_NAME: &str = "invalid x-robots-tag rule name: ";

/// Error display message when an enabled policy has neither global directives nor bot rules.
pub(crate) const ERR_EMPTY_POLICY: &str =
    "x-robots-tag policy requires at least one directive or bot rule";

/// Error display prefix when a bot-targeted rule contains zero directives.
pub(crate) const ERR_EMPTY_BOT_DIRECTIVES: &str =
    "x-robots-tag bot rule requires at least one directive: ";

/// Error display message when `XRobotsTagPlugin::init` is called more than once.
pub(crate) const ERR_ALREADY_INITIALIZED: &str =
    "hyperlane-plugin-x-robots-tag is already initialized";

/// Debug struct label for [`crate::XRobotsTagEngine`].
pub(crate) const DEBUG_ENGINE_NAME: &str = "XRobotsTagEngine";

/// Debug field label for `enabled`.
pub(crate) const DEBUG_FIELD_ENABLED: &str = "enabled";

/// Debug field label for `path_rules`.
pub(crate) const DEBUG_FIELD_PATH_RULES: &str = "path_rules";

/// Debug field label for `extension_rules`.
pub(crate) const DEBUG_FIELD_EXTENSION_RULES: &str = "extension_rules";

/// Debug field label for `staging_hosts`.
pub(crate) const DEBUG_FIELD_STAGING_HOSTS: &str = "staging_hosts";
