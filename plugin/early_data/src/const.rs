/// Canonical lowercase RFC 8470 `Early-Data` request header name.
pub const HEADER_EARLY_DATA: &str = "early-data";

/// Canonical title-case `Early-Data` token inserted into `Vary` response headers.
pub const HEADER_EARLY_DATA_VARY_TOKEN: &str = "Early-Data";

/// Optional diagnostic response header reporting early-data evaluation outcome.
pub const HEADER_EARLY_DATA_STATUS: &str = "early-data-status";

/// RFC 8470 §5.1 valid `Early-Data` header value (`"1"`).
pub const EARLY_DATA_VALUE_ONE: &str = "1";

/// Default human-readable message included in `425 Too Early` responses.
pub const DEFAULT_REJECTED_MESSAGE: &str = "Too Early: replay risk on TLS 0-RTT early data";

/// Default `Retry-After` delay in seconds emitted on `425 Too Early` responses.
pub const DEFAULT_RETRY_AFTER_SECS: u64 = 1;

/// Context attribute key storing the per-request [`crate::EarlyDataDecision`].
pub const ATTR_EARLY_DATA_DECISION: &str = "hyperlane_plugin_early_data_decision";

/// Diagnostic `Early-Data-Status` value when no `Early-Data` header was present.
pub const STATUS_NONE: &str = "none";

/// Diagnostic `Early-Data-Status` value when 0-RTT early data was permitted.
pub const STATUS_ALLOWED: &str = "allowed";

/// Diagnostic `Early-Data-Status` value when 0-RTT early data was rejected with `425 Too Early`.
pub const STATUS_REJECTED: &str = "rejected";

/// Diagnostic `Early-Data-Status` value when unsafe 0-RTT early data was allowed in `Monitor` mode.
pub const STATUS_MONITORED: &str = "monitored";

/// Diagnostic `Early-Data-Status` value when a `Bypass` path rule matched.
pub const STATUS_BYPASSED: &str = "bypassed";

/// Number of cache-line-aligned atomic telemetry stripes eliminating cross-core false sharing.
pub(crate) const TELEMETRY_STRIPE_COUNT: usize = 32;

/// Exact path rule count threshold switching from linear scan to `XxHash3_64` map lookup.
pub(crate) const EXACT_RULE_HASH_THRESHOLD: usize = 8;

/// Maximum bucket capacity for capacity-bounded linear scan avoiding SipHash.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Preformatted internal context attribute map key for [`crate::EarlyDataDecision`].
pub(crate) const ATTR_DECISION_MAP_KEY: &str = "External(\"hyperlane_plugin_early_data_decision\")";

/// Preformatted internal context attribute map key stashing a pending `425 Too Early` rejection.
pub(crate) const ATTR_PENDING_REJECT_MAP_KEY: &str =
    "External(\"hyperlane_plugin_early_data_pending_reject\")";

/// `Cache-Control` directive preventing intermediaries from caching `425 Too Early` responses.
pub(crate) const CACHE_CONTROL_NO_STORE: &str = "no-store";

/// JSON `Content-Type` header emitted on JSON `425 Too Early` responses.
pub(crate) const CONTENT_TYPE_JSON: &str = "application/json; charset=utf-8";

/// Plain-text `Content-Type` header emitted on plain-text `425 Too Early` responses.
pub(crate) const CONTENT_TYPE_PLAIN: &str = "text/plain; charset=utf-8";

/// JSON prefix for serialized `425 Too Early` rejection payloads.
pub(crate) const JSON_425_PREFIX: &[u8] = br#"{"error":"too_early","status":425,"message":""#;

/// JSON suffix closing serialized `425 Too Early` rejection payloads.
pub(crate) const JSON_425_SUFFIX: &[u8] = br#""}"#;

/// Comma-space separator appended before `Early-Data` when merging an existing `Vary` header.
pub(crate) const VARY_APPEND_SUFFIX: &str = ", Early-Data";

/// Wildcard `Vary` token byte (`'*'`) suppressing redundant header merges.
pub(crate) const BYTE_WILDCARD: u8 = b'*';

/// Root path constant `"/"`.
pub(crate) const ROOT_PATH: &str = "/";

/// Default safe-method bitmask (`GET | HEAD | OPTIONS | TRACE`).
pub(crate) const DEFAULT_SAFE_METHODS_MASK: u16 = (1 << 0) | (1 << 5) | (1 << 6) | (1 << 8);

/// Error display prefix for invalid path or prefix rules.
pub(crate) const ERR_INVALID_PATH_PREFIX: &str = "invalid Early-Data path rule: ";

/// Error display text for invalid rejection messages containing control characters.
pub(crate) const ERR_INVALID_REJECTED_MESSAGE: &str =
    "invalid Early-Data rejected message: must be non-empty printable ASCII";

/// Error display text when [`crate::EarlyDataPlugin::init`] is called more than once.
pub(crate) const ERR_ALREADY_INITIALIZED: &str = "EarlyDataPlugin has already been initialized";

/// ASCII space byte (`0x20`).
pub(crate) const BYTE_SPACE: u8 = b' ';

/// ASCII horizontal tab byte (`0x09`).
pub(crate) const BYTE_TAB: u8 = b'\t';

/// ASCII DEL byte (`0x7F`).
pub(crate) const BYTE_DEL: u8 = 0x7F;

/// ASCII slash byte (`'/'`).
pub(crate) const BYTE_SLASH: u8 = b'/';

/// ASCII comma byte (`','`).
pub(crate) const BYTE_COMMA: u8 = b',';

/// ASCII double-quote byte (`'"'`).
pub(crate) const BYTE_QUOTE: u8 = b'"';

/// ASCII backslash byte (`'\\'`).
pub(crate) const BYTE_BACKSLASH: u8 = b'\\';

/// JSON escaped double-quote sequence.
pub(crate) const ESC_QUOTE: &[u8] = b"\\\"";

/// JSON escaped backslash sequence.
pub(crate) const ESC_BACKSLASH: &[u8] = b"\\\\";

/// Packed little-endian lowercase `u64` for the 8-byte prefix `"early-da"`.
pub(crate) const PACKED_EARLY_DA_LOWER: u64 = u64::from_le_bytes(*b"early-da");

/// Bitmask toggling ASCII case bits on letters inside `"early-da"` while preserving `'-'`.
pub(crate) const PACKED_EARLY_DA_CASE_MASK: u64 =
    u64::from_le_bytes([0x20, 0x20, 0x20, 0x20, 0x20, 0x00, 0x20, 0x20]);

/// Packed little-endian lowercase `u16` for the trailing 2-byte suffix `"ta"`.
pub(crate) const PACKED_TA_LOWER: u16 = u16::from_le_bytes(*b"ta");

/// Bitmask toggling ASCII case bits on `"ta"`.
pub(crate) const PACKED_TA_CASE_MASK: u16 = u16::from_le_bytes([0x20, 0x20]);
