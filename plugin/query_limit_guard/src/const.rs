/// Context attribute key storing the per-request [`QueryLimitSummary`].
pub const ATTR_QUERY_LIMIT_SUMMARY: &str = "hyperlane_plugin_query_limit_guard.summary";

/// Optional response diagnostic header carrying the guard verdict (`allowed`/`monitored`/`rejected`/`bypassed`).
pub const HEADER_X_QUERY_GUARD_STATUS: &str = "x-query-guard-status";

/// Default maximum total query string byte length (`4096` bytes).
pub const DEFAULT_MAX_QUERY_BYTES: usize = 4_096;

/// Default maximum query parameter count (`64` parameters).
pub const DEFAULT_MAX_PARAM_COUNT: usize = 64;

/// Default maximum single parameter key byte length (`128` bytes).
pub const DEFAULT_MAX_KEY_BYTES: usize = 128;

/// Default maximum single parameter value byte length (`1024` bytes).
pub const DEFAULT_MAX_VALUE_BYTES: usize = 1_024;

/// Default maximum bracket nesting depth such as `a[b][c]` (`4` levels).
pub const DEFAULT_MAX_NESTING_DEPTH: usize = 4;

/// Strict API preset maximum total query string byte length (`2048` bytes).
pub(crate) const STRICT_MAX_QUERY_BYTES: usize = 2_048;

/// Strict API preset maximum parameter count (`32` parameters).
pub(crate) const STRICT_MAX_PARAM_COUNT: usize = 32;

/// Strict API preset maximum single parameter key byte length (`64` bytes).
pub(crate) const STRICT_MAX_KEY_BYTES: usize = 64;

/// Strict API preset maximum single parameter value byte length (`512` bytes).
pub(crate) const STRICT_MAX_VALUE_BYTES: usize = 512;

/// Strict API preset maximum bracket nesting depth (`3` levels).
pub(crate) const STRICT_MAX_NESTING_DEPTH: usize = 3;

/// Search-lenient preset maximum total query string byte length (`8192` bytes).
pub(crate) const SEARCH_MAX_QUERY_BYTES: usize = 8_192;

/// Search-lenient preset maximum parameter count (`128` parameters).
pub(crate) const SEARCH_MAX_PARAM_COUNT: usize = 128;

/// Search-lenient preset maximum single parameter value byte length (`2048` bytes).
pub(crate) const SEARCH_MAX_VALUE_BYTES: usize = 2_048;

/// Search-lenient preset maximum bracket nesting depth (`6` levels).
pub(crate) const SEARCH_MAX_NESTING_DEPTH: usize = 6;

/// Gateway edge preset maximum parameter count (`48` parameters).
pub(crate) const GATEWAY_MAX_PARAM_COUNT: usize = 48;

/// Gateway edge preset maximum single parameter key byte length (`96` bytes).
pub(crate) const GATEWAY_MAX_KEY_BYTES: usize = 96;

/// Number of cache-line-aligned atomic telemetry stripes (`32`).
pub(crate) const TELEMETRY_STRIPE_COUNT: usize = 32;

/// Bitmask indexing into [`TELEMETRY_STRIPE_COUNT`] stripes.
pub(crate) const TELEMETRY_STRIPE_MASK: usize = TELEMETRY_STRIPE_COUNT - 1;

/// Number of stack-allocated open-addressed slots in the zero-alloc duplicate-key hash table (`64`).
pub(crate) const DUP_TABLE_SLOTS: usize = 64;

/// Bitmask indexing into [`DUP_TABLE_SLOTS`] slots (`63`).
pub(crate) const DUP_TABLE_MASK: usize = DUP_TABLE_SLOTS - 1;

/// Maximum distinct keys retained in the stack table before spilling to a heap `HashSetXxHash3_64` (`48` = 75% load).
pub(crate) const DUP_TABLE_MAX_INLINE: usize = 48;

/// Maximum number of exact paths or keys scanned linearly before switching to `HashSetXxHash3_64`.
pub(crate) const LINEAR_SET_THRESHOLD: usize = 12;

/// Maximum small map length eligible for zero-hash linear scan on `Context` attributes and `ResponseHeaders`.
pub(crate) const SMALL_MAP_LIMIT: usize = 16;

/// Maximum number of required keys tracked via a single `u64` presence bitmask (`64`).
pub(crate) const REQUIRED_MASK_MAX_KEYS: usize = 64;

/// Internal `Context` attribute key storing [`QueryLimitSummary`] without `format!` allocation.
pub(crate) const ATTR_MAP_KEY_SUMMARY: &str =
    "External(\"hyperlane_plugin_query_limit_guard.summary\")";

/// Internal `Context` attribute key storing staged HTTP/1.1 rejection metadata.
pub(crate) const ATTR_MAP_KEY_REJECT_PENDING: &str =
    "External(\"hyperlane_plugin_query_limit_guard.reject_pending\")";

/// Root path constant (`"/"`).
pub(crate) const ROOT_SLASH: &str = "/";

/// Lowercased status header value when a request passes all checks.
pub(crate) const STATUS_HEADER_ALLOWED: &str = "allowed";

/// Lowercased status header value when a violation is audited in `monitor_only` mode.
pub(crate) const STATUS_HEADER_MONITORED: &str = "monitored";

/// Lowercased status header value when a request is rejected.
pub(crate) const STATUS_HEADER_REJECTED: &str = "rejected";

/// Lowercased status header value when a request bypasses inspection.
pub(crate) const STATUS_HEADER_BYPASSED: &str = "bypassed";

/// Content-Type for structured JSON rejection responses.
pub(crate) const REJECT_CONTENT_TYPE: &str = "application/json; charset=utf-8";

/// Structured JSON body for HTTP `400 Bad Request` query guard rejections.
pub(crate) const BODY_400_JSON: &str =
    r#"{"error":"bad_request","message":"malformed or unsafe query string"}"#;

/// Structured JSON body for HTTP `414 URI Too Long` query guard rejections.
pub(crate) const BODY_414_JSON: &str =
    r#"{"error":"uri_too_long","message":"query string exceeds configured byte budget"}"#;

/// Structured JSON body for HTTP `422 Unprocessable Entity` query guard rejections.
pub(crate) const BODY_422_JSON: &str =
    r#"{"error":"unprocessable_entity","message":"query parameters violate security policy"}"#;

/// HTTP/1.1 `400 Bad Request` status line prefix.
pub(crate) const WIRE_400_STATUS: &str = "HTTP/1.1 400 Bad Request";

/// HTTP/1.1 `414 URI Too Long` status line prefix.
pub(crate) const WIRE_414_STATUS: &str = "HTTP/1.1 414 URI Too Long";

/// HTTP/1.1 `422 Unprocessable Entity` status line prefix.
pub(crate) const WIRE_422_STATUS: &str = "HTTP/1.1 422 Unprocessable Entity";

/// HTTP/1.1 wire header prefix for content type.
pub(crate) const WIRE_HEADER_CONTENT_TYPE: &str = "\r\ncontent-type: ";

/// HTTP/1.1 wire header prefix for content length.
pub(crate) const WIRE_HEADER_CONTENT_LENGTH: &str = "\r\ncontent-length: ";

/// HTTP/1.1 wire header prefix for query guard status.
pub(crate) const WIRE_HEADER_GUARD_STATUS: &str = "\r\nx-query-guard-status: rejected";

/// HTTP/1.1 wire header for persistent connection preservation.
pub(crate) const WIRE_HEADER_KEEP_ALIVE: &str = "\r\nconnection: keep-alive\r\n\r\n";

/// ASCII space byte (`0x20`) boundary above C0 control characters.
pub(crate) const BYTE_SPACE: u8 = b' ';

/// ASCII `DEL` control byte (`0x7F`).
pub(crate) const BYTE_DEL: u8 = 0x7F;

/// ASCII ampersand query parameter separator (`'&'`).
pub(crate) const BYTE_AMP: u8 = b'&';

/// ASCII equals key-value separator (`'='`).
pub(crate) const BYTE_EQ: u8 = b'=';

/// ASCII percent-encoding escape introducer (`'%'`).
pub(crate) const BYTE_PERCENT: u8 = b'%';

/// ASCII opening square bracket (`'['`) for nested parameter notation.
pub(crate) const BYTE_LBRACKET: u8 = b'[';

/// ASCII closing square bracket (`']'`) for nested parameter notation.
pub(crate) const BYTE_RBRACKET: u8 = b']';

/// ASCII forward slash (`'/'`) segment boundary byte.
pub(crate) const BYTE_SLASH: u8 = b'/';

/// ASCII question mark (`'?'`) leading query prefix byte.
pub(crate) const BYTE_QUESTION: u8 = b'?';

/// 256-entry ASCII hex lookup table (`1` for `0-9`, `a-f`, `A-F`, else `0`).
pub(crate) const HEX_DIGIT_LUT: [u8; 256] = {
    let mut lut: [u8; 256] = [0u8; 256];
    let mut i: usize = 0;
    while i < 256 {
        let b: u8 = i as u8;
        if b.is_ascii_hexdigit() {
            lut[i] = 1;
        }
        i += 1;
    }
    lut
};

/// 256-entry query hazard lookup table (`1` for `< 0x20`, `0x7F`, `'%'`, `'['`, `']'`).
pub(crate) const QUERY_HAZARD_LUT: [u8; 256] = {
    let mut lut: [u8; 256] = [0u8; 256];
    let mut i: usize = 0;
    while i < 256 {
        let b: u8 = i as u8;
        if b < BYTE_SPACE
            || b == BYTE_DEL
            || b == BYTE_PERCENT
            || b == BYTE_LBRACKET
            || b == BYTE_RBRACKET
        {
            lut[i] = 1;
        }
        i += 1;
    }
    lut
};

/// 256-entry raw query delimiter and hazard lookup table (`1` for `'&'`, `'='`, `< 0x20`, `0x7F`, `'%'`, `'['`, `']'`).
pub(crate) const QUERY_SPECIAL_LUT: [u8; 256] = {
    let mut lut: [u8; 256] = QUERY_HAZARD_LUT;
    lut[BYTE_AMP as usize] = 1;
    lut[BYTE_EQ as usize] = 1;
    lut
};

/// Error message prefix for invalid path rules or exclusions.
pub(crate) const ERR_INVALID_PATH_PREFIX: &str = "invalid query limit guard path: ";

/// Error message prefix for invalid key patterns (empty or control-bearing).
pub(crate) const ERR_INVALID_KEY_PREFIX: &str = "invalid query limit guard key: ";

/// Error message prefix for duplicate path override rules.
pub(crate) const ERR_DUPLICATE_PATH_RULE_PREFIX: &str = "duplicate query limit guard path rule: ";

/// Error message when `QueryLimitGuardPlugin::init` is called more than once.
pub(crate) const ERR_ALREADY_INITIALIZED: &str = "query limit guard plugin is already initialized";

/// Debug struct label for [`QueryLimitGuardEngine`].
pub(crate) const DEBUG_ENGINE_NAME: &str = "QueryLimitGuardEngine";

/// Debug field label for `enabled`.
pub(crate) const DEBUG_FIELD_ENABLED: &str = "enabled";

/// Debug field label for `monitor_only`.
pub(crate) const DEBUG_FIELD_MONITOR_ONLY: &str = "monitor_only";

/// Debug field label for `path_rules`.
pub(crate) const DEBUG_FIELD_PATH_RULES: &str = "path_rules";
