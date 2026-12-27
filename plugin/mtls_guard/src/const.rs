/// Request middleware priority for [`crate::MtlsGuardRequestHook`].
pub const MTLS_GUARD_REQUEST_MIDDLEWARE_PRIORITY: isize = -170;

/// Response middleware priority for [`crate::MtlsGuardResponseHook`].
pub const MTLS_GUARD_RESPONSE_MIDDLEWARE_PRIORITY: isize = -77;

/// Default `Context` attribute key storing the per-request [`crate::MtlsGuardSummary`].
pub const MTLS_GUARD_SUMMARY_ATTR_KEY: &str = "hyperlane_plugin_mtls_guard_summary";

/// Canonical lowercase Envoy/Istio `X-Forwarded-Client-Cert` header name.
pub const HEADER_X_FORWARDED_CLIENT_CERT: &str = "x-forwarded-client-cert";

/// Canonical lowercase Nginx/HAProxy `X-SSL-Client-Verify` header name.
pub const HEADER_X_SSL_CLIENT_VERIFY: &str = "x-ssl-client-verify";

/// Canonical lowercase Nginx/HAProxy `X-SSL-Client-S-DN` header name.
pub const HEADER_X_SSL_CLIENT_S_DN: &str = "x-ssl-client-s-dn";

/// Canonical lowercase Nginx/HAProxy `X-SSL-Client-I-DN` header name.
pub const HEADER_X_SSL_CLIENT_I_DN: &str = "x-ssl-client-i-dn";

/// Canonical lowercase client certificate SHA-256 fingerprint header name.
pub const HEADER_X_SSL_CLIENT_FINGERPRINT: &str = "x-ssl-client-fingerprint";

/// Canonical lowercase client certificate expiration header name.
pub const HEADER_X_SSL_CLIENT_NOT_AFTER: &str = "x-ssl-client-not-after";

/// Downstream propagated client identity header name (`X-Client-Identity`).
pub const HEADER_X_CLIENT_IDENTITY: &str = "x-client-identity";

/// Downstream propagated SPIFFE workload URI header name (`X-Client-Spiffe-Id`).
pub const HEADER_X_CLIENT_SPIFFE_ID: &str = "x-client-spiffe-id";

/// Downstream and response diagnostic status header name (`X-Mtls-Status`).
pub const HEADER_X_MTLS_STATUS: &str = "x-mtls-status";

/// Default HTTP status code returned when a required client certificate is missing, unverified, expired, or from an untrusted proxy (`401 Unauthorized`).
pub const DEFAULT_UNAUTHENTICATED_STATUS_CODE: usize = 401;

/// Default HTTP status code returned when a verified certificate fails authorization policy or is revoked (`403 Forbidden`).
pub const DEFAULT_FORBIDDEN_STATUS_CODE: usize = 403;

/// Default `Content-Type` header for blocked mTLS responses.
pub const DEFAULT_REJECT_CONTENT_TYPE: &str = "application/json; charset=utf-8";

/// Default response body for blocked mTLS requests.
pub const DEFAULT_REJECT_BODY: &str = r#"{"error":"mtls_client_certificate_rejected"}"#;

/// Internal `Context` attribute map key caching the per-request summary slot.
pub(crate) const ATTR_SUMMARY_MAP_KEY: &str = "hyperlane_plugin_mtls_guard_summary_slot";

/// Internal `Context` attribute map key flagging a pending async rejection (`1 = 401`, `2 = 403`).
pub(crate) const ATTR_REJECT_PENDING_KEY: &str = "hyperlane_plugin_mtls_guard_reject_pending";

/// Number of cache-line-aligned atomic telemetry stripes.
pub(crate) const TELEMETRY_STRIPES: usize = 32;

/// Bitmask indexing [`TELEMETRY_STRIPES`].
pub(crate) const TELEMETRY_STRIPE_MASK: usize = TELEMETRY_STRIPES - 1;

/// Small-map linear scan threshold avoiding SipHash probing on compact header and attribute maps.
pub(crate) const SMALL_MAP_SCAN_LIMIT: usize = 16;

/// Linear scan threshold for exact path exclusions before switching to `HashSetXxHash3_64`.
pub(crate) const EXACT_LINEAR_THRESHOLD: usize = 8;

/// Number of entries in the DIR-16 IPv4 `/16` prefix lookup table (`2^16`).
pub(crate) const DIR16_TABLE_LEN: usize = 65_536;

/// DIR-16 marker indicating no trusted proxy CIDR covers the `/16` block.
pub(crate) const DIR16_NONE: u8 = 0;

/// DIR-16 marker indicating the entire `/16` block is covered by a trusted proxy CIDR.
pub(crate) const DIR16_FULL: u8 = 1;

/// DIR-16 marker indicating fine-grained IPv4 range binary search is required for the `/16` block.
pub(crate) const DIR16_FINE: u8 = 2;

/// SHA-256 fingerprint byte length.
pub(crate) const SHA256_BYTES: usize = 32;

/// SHA-256 hexadecimal string length without delimiters.
pub(crate) const SHA256_HEX_LEN: usize = 64;

/// SHA-256 colon-delimited hexadecimal string length (`32 * 2 + 31`).
pub(crate) const SHA256_COLON_HEX_LEN: usize = 95;

/// Canonical root path literal `"/"`.
pub(crate) const ROOT_PATH: &str = "/";

/// Canonical SPIFFE URI scheme prefix `"spiffe://"`.
pub(crate) const SPIFFE_SCHEME_PREFIX: &str = "spiffe://";

/// Reject pending flag value indicating `unauthenticated_status_code` (`401`).
pub(crate) const REJECT_KIND_UNAUTHENTICATED: u8 = 1;

/// Reject pending flag value indicating `forbidden_status_code` (`403`).
pub(crate) const REJECT_KIND_FORBIDDEN: u8 = 2;

/// Reject pending flag value indicating no rejection is pending.
pub(crate) const REJECT_KIND_NONE: u8 = 0;

/// ASCII slash byte `'/'`.
pub(crate) const BYTE_SLASH: u8 = b'/';

/// ASCII semicolon byte `';'`.
pub(crate) const BYTE_SEMICOLON: u8 = b';';

/// ASCII comma byte `','`.
pub(crate) const BYTE_COMMA: u8 = b',';

/// ASCII equals byte `'='`.
pub(crate) const BYTE_EQUALS: u8 = b'=';

/// ASCII double-quote byte `'"'`.
pub(crate) const BYTE_QUOTE: u8 = b'"';

/// ASCII backslash byte `'\\'`.
pub(crate) const BYTE_BACKSLASH: u8 = b'\\';

/// ASCII colon byte `':'`.
pub(crate) const BYTE_COLON: u8 = b':';

/// ASCII space byte `' '`.
pub(crate) const BYTE_SPACE: u8 = b' ';

/// ASCII horizontal tab byte `'\t'`.
pub(crate) const BYTE_TAB: u8 = b'\t';

/// ASCII digit `'0'` byte.
pub(crate) const BYTE_DIGIT_0: u8 = b'0';

/// ASCII digit `'9'` byte.
pub(crate) const BYTE_DIGIT_9: u8 = b'9';

/// ASCII lowercase `'a'` byte.
pub(crate) const BYTE_LOWER_A: u8 = b'a';

/// ASCII lowercase `'f'` byte.
pub(crate) const BYTE_LOWER_F: u8 = b'f';

/// ASCII DEL control byte (`0x7F`).
pub(crate) const BYTE_DEL: u8 = 0x7F;

/// Status header label when the plugin is disabled.
pub(crate) const STATUS_LABEL_DISABLED: &str = "disabled";

/// Status header label when a path is globally excluded.
pub(crate) const STATUS_LABEL_EXCLUDED: &str = "excluded";

/// Status header label when a route rule is exempt.
pub(crate) const STATUS_LABEL_EXEMPT: &str = "exempt";

/// Status header label when a client certificate is verified.
pub(crate) const STATUS_LABEL_VERIFIED: &str = "verified";

/// Status header label when a client certificate matched a SPIFFE rule.
pub(crate) const STATUS_LABEL_VERIFIED_SPIFFE: &str = "verified-spiffe";

/// Status header label when a client certificate matched a pinned fingerprint.
pub(crate) const STATUS_LABEL_VERIFIED_PINNED: &str = "verified-pinned";

/// Status header label when a client certificate matched Subject/Issuer rules.
pub(crate) const STATUS_LABEL_VERIFIED_SUBJECT: &str = "verified-subject";

/// Status header label when a client certificate matched DNS SAN rules.
pub(crate) const STATUS_LABEL_VERIFIED_SAN: &str = "verified-san";

/// Status header label when a violation is actively blocked.
pub(crate) const STATUS_LABEL_BLOCKED: &str = "blocked";

/// Status header label when a violation is observed in `monitor_only` mode.
pub(crate) const STATUS_LABEL_MONITOR_BLOCKED: &str = "monitor-blocked";

/// Status header label when a violation is observed in `TagOnly` mode.
pub(crate) const STATUS_LABEL_TAGGED_BLOCKED: &str = "tagged-blocked";

/// Lowercase hexadecimal encoding lookup table.
pub(crate) const HEX_LOWER_LUT: [u8; 16] = *b"0123456789abcdef";

/// HTTP/1.1 wire response prefix.
pub(crate) const WIRE_HTTP_1_1_PREFIX: &str = "HTTP/1.1 ";

/// HTTP/1.1 `Content-Type` header prefix.
pub(crate) const WIRE_CONTENT_TYPE_PREFIX: &str = "\r\nContent-Type: ";

/// HTTP/1.1 `Content-Length` header prefix.
pub(crate) const WIRE_CONTENT_LENGTH_PREFIX: &str = "\r\nContent-Length: ";

/// HTTP/1.1 `X-Mtls-Status` header prefix.
pub(crate) const WIRE_STATUS_HEADER_PREFIX: &str = "\r\nX-Mtls-Status: ";

/// HTTP/1.1 header-body separator.
pub(crate) const WIRE_CRLF_CRLF: &str = "\r\n\r\n";

/// SWAR broadcast multiplier (`0x0101_0101_0101_0101`).
pub(crate) const SWAR_ONES: u64 = 0x0101_0101_0101_0101;

/// SWAR high-bit mask (`0x8080_8080_8080_8080`).
pub(crate) const SWAR_HIGHS: u64 = 0x8080_8080_8080_8080;

/// Hex nibble decode lookup table (`0xFF` = invalid hex byte).
pub(crate) const HEX_DECODE_LUT: [u8; 256] = {
    let mut lut: [u8; 256] = [0xFF; 256];
    let mut i: usize = 0;
    while i < 10 {
        lut[(b'0' as usize) + i] = i as u8;
        i += 1;
    }
    let mut j: usize = 0;
    while j < 6 {
        lut[(b'a' as usize) + j] = (10 + j) as u8;
        lut[(b'A' as usize) + j] = (10 + j) as u8;
        j += 1;
    }
    lut
};
