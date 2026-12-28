/// Request context attribute key storing the per-request [`ContentSecurityNonce`].
pub const CONTENT_SECURITY_NONCE_ATTR: &str = "csp_nonce";

/// Request context attribute key storing the per-request [`ContentSecurityNonceSummary`].
pub const CONTENT_SECURITY_NONCE_SUMMARY_ATTR: &str = "csp_nonce_summary";

/// Standard lowercase HTTP response header name for enforced CSP.
pub const HEADER_CONTENT_SECURITY_POLICY: &str = "content-security-policy";

/// Standard lowercase HTTP response header name for report-only CSP.
pub const HEADER_CONTENT_SECURITY_POLICY_REPORT_ONLY: &str = "content-security-policy-report-only";

/// Standard lowercase HTTP response header name for W3C Reporting API endpoints.
pub const HEADER_REPORTING_ENDPOINTS: &str = "reporting-endpoints";

/// Default diagnostic response header emitted when `emit_diagnostic_header` is enabled.
pub const DEFAULT_NONCE_DIAGNOSTIC_HEADER: &str = "x-csp-nonce-action";

/// Default HTML placeholder token replaced with the active per-request CSP nonce.
pub const DEFAULT_NONCE_PLACEHOLDER: &str = "{{CSP_NONCE}}";

/// Default maximum HTML response body size (`2 MiB`) eligible for streaming rewrite.
pub const DEFAULT_MAX_HTML_BODY_BYTES: usize = 2 * 1024 * 1024;

/// Encoded RFC 4648 Base64URL byte length for a 128-bit (`16`-byte) nonce.
pub const NONCE_B64_LEN_128: usize = 24;

/// Encoded RFC 4648 Base64URL byte length for a 192-bit (`24`-byte) nonce.
pub const NONCE_B64_LEN_192: usize = 32;

/// Encoded RFC 4648 Base64URL byte length for a 256-bit (`32`-byte) nonce.
pub const NONCE_B64_LEN_256: usize = 44;

/// Maximum stack-allocated Base64URL nonce buffer length in bytes (`256`-bit nonce).
pub const MAX_NONCE_B64_LEN: usize = NONCE_B64_LEN_256;

/// Raw cryptographic byte count for a 128-bit nonce.
pub(crate) const NONCE_RAW_LEN_128: usize = 16;

/// Raw cryptographic byte count for a 192-bit nonce.
pub(crate) const NONCE_RAW_LEN_192: usize = 24;

/// Raw cryptographic byte count for a 256-bit nonce.
pub(crate) const NONCE_RAW_LEN_256: usize = 32;

/// ChaCha20 block output size in bytes (`16` x `u32`).
pub(crate) const CHACHA_BLOCK_BYTES: usize = 64;

/// RFC 8439 ChaCha20 constant words (`"expand 32-byte k"`).
pub(crate) const CHACHA_CONSTANTS: [u32; 4] = [0x6170_7865, 0x3320_646E, 0x7962_2D32, 0x6B20_6574];

/// SplitMix64 golden-ratio increment constant for seed hardening.
pub(crate) const SPLITMIX_GAMMA: u64 = 0x9E37_79B9_7F4A_7C15;

/// SplitMix64 first avalanche multiplier.
pub(crate) const SPLITMIX_MUL1: u64 = 0xBF58_476D_1CE4_E5B9;

/// SplitMix64 second avalanche multiplier.
pub(crate) const SPLITMIX_MUL2: u64 = 0x94D0_49BB_1331_11EB;

/// RFC 4648 §5 Base64URL 64-byte alphabet.
pub(crate) const BASE64URL_ALPHABET: [u8; 64] =
    *b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// RFC 4648 Base64 padding byte (`'='`).
pub(crate) const BASE64_PAD: u8 = b'=';

/// Number of cache-line-aligned atomic telemetry stripes (`32`).
pub(crate) const TELEMETRY_STRIPES: usize = 32;

/// Small-map linear scan threshold avoiding SipHash on compact header/attribute maps.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Linear scan limit for exact excluded paths before promoting to `HashSetXxHash3_64`.
pub(crate) const EXCLUDED_SMALL_MAX: usize = 8;

/// Stack buffer capacity for single-pass CSP header splicing (`1024` bytes).
pub(crate) const CSP_HEADER_STACK_CAP: usize = 1024;

/// Maximum permitted length for a single CSP directive value.
pub(crate) const MAX_DIRECTIVE_VALUE_LEN: usize = 4096;

/// Maximum permitted length for a header name or reporting endpoint group token.
pub(crate) const MAX_TOKEN_LEN: usize = 128;

/// Maximum permitted length for an HTML placeholder token.
pub(crate) const MAX_PLACEHOLDER_LEN: usize = 128;

/// Preformatted internal `Context` map key for [`CONTENT_SECURITY_NONCE_ATTR`].
pub(crate) const ATTR_MAP_KEY_NONCE: &str = "External(\"csp_nonce\")";

/// Preformatted internal `Context` map key for [`CONTENT_SECURITY_NONCE_SUMMARY_ATTR`].
pub(crate) const ATTR_MAP_KEY_SUMMARY: &str = "External(\"csp_nonce_summary\")";

/// Root path constant.
pub(crate) const ROOT_PATH: &str = "/";

/// Default `default-src` directive value.
pub(crate) const DEFAULT_SRC_SELF: &str = "'self'";

/// Default `object-src` directive value (`'none'`).
pub(crate) const DIRECTIVE_NONE: &str = "'none'";

/// Default `img-src` value for SPA / SSR presets.
pub(crate) const DEFAULT_IMG_SRC: &str = "'self' data:";

/// Default `report-to` endpoint group token for rollout preset.
pub(crate) const PRESET_REPORT_GROUP: &str = "csp-endpoint";

/// Default `report-to` collector URL for rollout preset.
pub(crate) const PRESET_REPORT_URL: &str = "/csp-reports";

/// CSP `default-src ` directive prefix.
pub(crate) const DIR_DEFAULT_SRC: &str = "default-src ";

/// CSP `script-src ` directive prefix.
pub(crate) const DIR_SCRIPT_SRC: &str = "script-src ";

/// CSP `style-src ` directive prefix.
pub(crate) const DIR_STYLE_SRC: &str = "style-src ";

/// CSP `base-uri ` directive prefix.
pub(crate) const DIR_BASE_URI: &str = "base-uri ";

/// CSP `object-src ` directive prefix.
pub(crate) const DIR_OBJECT_SRC: &str = "object-src ";

/// CSP `frame-ancestors ` directive prefix.
pub(crate) const DIR_FRAME_ANCESTORS: &str = "frame-ancestors ";

/// CSP `img-src ` directive prefix.
pub(crate) const DIR_IMG_SRC: &str = "img-src ";

/// CSP `font-src ` directive prefix.
pub(crate) const DIR_FONT_SRC: &str = "font-src ";

/// CSP `connect-src ` directive prefix.
pub(crate) const DIR_CONNECT_SRC: &str = "connect-src ";

/// CSP `upgrade-insecure-requests` directive token.
pub(crate) const DIR_UPGRADE_INSECURE_REQUESTS: &str = "upgrade-insecure-requests";

/// CSP `report-to ` directive prefix.
pub(crate) const DIR_REPORT_TO: &str = "report-to ";

/// CSP `report-uri ` directive prefix.
pub(crate) const DIR_REPORT_URI: &str = "report-uri ";

/// CSP `'nonce-` token prefix emitted right before the dynamic nonce value.
pub(crate) const CSP_NONCE_PREFIX: &str = "'nonce-";

/// CSP `'strict-dynamic'` keyword token.
pub(crate) const CSP_STRICT_DYNAMIC: &str = " 'strict-dynamic'";

/// CSP directive separator `"; "`.
pub(crate) const CSP_DIRECTIVE_SEP: &str = "; ";

/// HTML media type prefix (`text/html`).
pub(crate) const MEDIA_TYPE_TEXT_HTML: &[u8] = b"text/html";

/// XHTML media type prefix (`application/xhtml+xml`).
pub(crate) const MEDIA_TYPE_XHTML: &[u8] = b"application/xhtml+xml";

/// Lowercase ASCII `<script` tag name bytes.
pub(crate) const TAG_SCRIPT: &[u8] = b"script";

/// Lowercase ASCII `<style` tag name bytes.
pub(crate) const TAG_STYLE: &[u8] = b"style";

/// HTML comment opening bytes (`<!--`).
pub(crate) const HTML_COMMENT_OPEN: &[u8] = b"<!--";

/// HTML comment closing bytes (`-->`).
pub(crate) const HTML_COMMENT_CLOSE: &[u8] = b"-->";

/// Lowercase ASCII `nonce` attribute name bytes.
pub(crate) const ATTR_NONCE_NAME: &[u8] = b"nonce";

/// Injected HTML attribute prefix (` nonce="`).
pub(crate) const HTML_NONCE_ATTR_PREFIX: &[u8] = b" nonce=\"";

/// Diagnostic header label for enforced responses.
pub(crate) const ACTION_LABEL_ENFORCED: &str = "enforced";

/// Diagnostic header label for report-only responses.
pub(crate) const ACTION_LABEL_REPORT_ONLY: &str = "report-only";

/// Diagnostic header label for monitor-only responses.
pub(crate) const ACTION_LABEL_MONITORED: &str = "monitored";

/// Diagnostic header label for skipped responses.
pub(crate) const ACTION_LABEL_SKIPPED: &str = "skipped";

/// Diagnostic header label for size-cap-bypassed responses.
pub(crate) const ACTION_LABEL_BYPASSED_SIZE_CAP: &str = "bypassed-size-cap";

/// Two-digit ASCII decimal lookup table for stack `Content-Length` formatting.
pub(crate) const DEC_DIGITS_LUT: &[u8; 200] = b"00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899";

/// ASCII `'/'` slash byte.
pub(crate) const BYTE_SLASH: u8 = b'/';

/// ASCII `'<'` open angle bracket byte.
pub(crate) const BYTE_LT: u8 = b'<';

/// ASCII `'>'` close angle bracket byte.
pub(crate) const BYTE_GT: u8 = b'>';

/// ASCII `'='` equals byte.
pub(crate) const BYTE_EQ: u8 = b'=';

/// ASCII `'"'` double-quote byte.
pub(crate) const BYTE_DQUOTE: u8 = b'"';

/// ASCII `'\''` single-quote byte.
pub(crate) const BYTE_SQUOTE: u8 = b'\'';

/// ASCII `'0'` zero digit byte.
pub(crate) const BYTE_ZERO: u8 = b'0';

/// ASCII `';'` semicolon byte.
pub(crate) const BYTE_SEMI: u8 = b';';

/// ASCII `' '` space byte.
pub(crate) const BYTE_SPACE: u8 = b' ';

/// Error message for an invalid or empty HTML placeholder token.
pub(crate) const ERR_INVALID_PLACEHOLDER: &str =
    "csp nonce placeholder must be 1..=128 non-control ASCII bytes";

/// Error message prefix for an invalid CSP directive value.
pub(crate) const ERR_INVALID_DIRECTIVE_VALUE: &str = "invalid csp directive value: ";

/// Error message prefix for an invalid reporting endpoint configuration.
pub(crate) const ERR_INVALID_REPORT_ENDPOINT: &str = "invalid csp reporting endpoint: ";

/// Error message prefix for an invalid path rule or exclusion.
pub(crate) const ERR_INVALID_PATH_RULE: &str = "invalid csp nonce path rule: ";

/// Error message prefix for an invalid HTTP header name.
pub(crate) const ERR_INVALID_HEADER_NAME: &str = "invalid csp nonce header name: ";

/// Error message for a zero `max_html_body_bytes` cap when HTML rewriting is active.
pub(crate) const ERR_INVALID_MAX_BODY_BYTES: &str = "max_html_body_bytes must be greater than zero";

/// Error message when the global plugin singleton is initialized twice.
pub(crate) const ERR_ALREADY_INITIALIZED: &str =
    "hyperlane-plugin-content-security-nonce is already initialized";

/// RFC 9110 HTTP token byte lookup table (`tchar`).
pub(crate) const HTTP_TOKEN_LUT: [bool; 256] = {
    let mut lut: [bool; 256] = [false; 256];
    let mut b: usize = 0;
    while b < 256 {
        let ch: u8 = b as u8;
        lut[b] = ch.is_ascii_alphanumeric()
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
    lut
};
