/// `Context` attribute key storing the per-request [`JsonDepthGuardSummary`](crate::JsonDepthGuardSummary).
pub const JSON_DEPTH_GUARD_ATTR: &str = "hyperlane_json_depth_guard_summary";

/// Response telemetry header reporting the maximum JSON nesting depth observed.
pub const HEADER_X_JSON_GUARD_DEPTH: &str = "x-json-guard-depth";

/// Response telemetry header reporting the final guard decision label.
pub const HEADER_X_JSON_GUARD_DECISION: &str = "x-json-guard-decision";

/// Maximum structural nesting depth supported by the 32-byte fixed bitset stack (`256` levels).
pub const MAX_SUPPORTED_JSON_DEPTH: u16 = 256;

/// Default maximum allowed JSON nesting depth.
pub const DEFAULT_MAX_JSON_DEPTH: u16 = 32;

/// Default maximum allowed keys inside a single JSON object.
pub const DEFAULT_MAX_KEYS_PER_OBJECT: u32 = 256;

/// Default maximum allowed total keys across an entire JSON document.
pub const DEFAULT_MAX_TOTAL_KEYS: u32 = 4_096;

/// Default maximum allowed elements inside a single JSON array.
pub const DEFAULT_MAX_ARRAY_ITEMS: u32 = 4_096;

/// Default maximum allowed byte length of any single JSON string literal (raw content bytes).
pub const DEFAULT_MAX_STRING_BYTES: usize = 65_536;

/// Default maximum allowed JSON request payload byte length (`1 MiB`).
pub const DEFAULT_MAX_PAYLOAD_BYTES: usize = 1_048_576;

/// Preformatted `Context` attributes map key matching `Context::set_attribute(JSON_DEPTH_GUARD_ATTR, _)`.
pub(crate) const ATTR_SUMMARY_MAP_KEY: &str = "External(\"hyperlane_json_depth_guard_summary\")";

/// Number of cache-line-aligned atomic telemetry stripes (`power of 2`).
pub(crate) const TELEMETRY_STRIPES: usize = 32;

/// Bitmask for mapping thread stripe counters into `0..TELEMETRY_STRIPES`.
pub(crate) const TELEMETRY_STRIPE_MASK: usize = TELEMETRY_STRIPES - 1;

/// Maximum `HashMap` capacity treated as compact for linear scans without SipHash overhead.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Exact path set size threshold below which linear scans beat hashing.
pub(crate) const EXACT_SMALL_THRESHOLD: usize = 8;

/// Stack capacity for flat active duplicate-key entries across nested objects before lazy heap spillover.
pub(crate) const DUP_KEY_STACK_CAP: usize = 256;

/// Stack capacity for unescaping a single JSON object key during duplicate-key comparison.
pub(crate) const KEY_UNESCAPE_STACK_CAP: usize = 128;

/// Stack capacity for formatting decimal `u16` depth values without heap allocation.
pub(crate) const DECIMAL_STACK_CAP: usize = 16;

/// Number of [`JsonDepthViolation`](crate::JsonDepthViolation) variants for dense lookup tables.
pub(crate) const VIOLATION_VARIANT_COUNT: usize = 10;

/// Root normalized path sentinel.
pub(crate) const ROOT_PATH: &str = "/";

/// HTTP `400 Bad Request` status code.
pub(crate) const STATUS_BAD_REQUEST: usize = 400;

/// HTTP `413 Payload Too Large` status code.
pub(crate) const STATUS_PAYLOAD_TOO_LARGE: usize = 413;

/// HTTP `422 Unprocessable Entity` status code.
pub(crate) const STATUS_UNPROCESSABLE_ENTITY: usize = 422;

/// Canonical HTTP/1.1 reason phrase for `400`.
pub(crate) const REASON_BAD_REQUEST: &str = "Bad Request";

/// Canonical HTTP/1.1 reason phrase for `413`.
pub(crate) const REASON_PAYLOAD_TOO_LARGE: &str = "Payload Too Large";

/// Canonical HTTP/1.1 reason phrase for `422`.
pub(crate) const REASON_UNPROCESSABLE_ENTITY: &str = "Unprocessable Entity";

/// Canonical JSON error response `Content-Type`.
pub(crate) const CONTENT_TYPE_APPLICATION_JSON: &str = "application/json";

/// Lowercase `+json` structured syntax suffix per RFC 6838 §4.2.8.
pub(crate) const SUFFIX_PLUS_JSON: &[u8] = b"+json";

/// Lowercase `application/json` prefix bytes.
pub(crate) const MIME_APPLICATION_JSON: &[u8] = b"application/json";

/// Lowercase `text/json` prefix bytes.
pub(crate) const MIME_TEXT_JSON: &[u8] = b"text/json";

/// Decision label for allowed requests.
pub(crate) const DECISION_LABEL_ALLOW: &str = "allow";

/// Decision label for skipped non-JSON or disabled requests.
pub(crate) const DECISION_LABEL_SKIP: &str = "skip";

/// Decision label for bypassed or excluded requests.
pub(crate) const DECISION_LABEL_BYPASS: &str = "bypass";

/// Decision label for blocked requests.
pub(crate) const DECISION_LABEL_BLOCK: &str = "block";

/// Decision label for monitor-only recorded violations.
pub(crate) const DECISION_LABEL_MONITOR: &str = "monitor";

/// Error JSON payload for `MaxDepthExceeded`.
pub(crate) const BODY_MAX_DEPTH: &str =
    r#"{"error":"json_depth_exceeded","message":"JSON nesting depth exceeds configured limit"}"#;

/// Error JSON payload for `MaxKeysPerObjectExceeded`.
pub(crate) const BODY_MAX_KEYS_PER_OBJECT: &str = r#"{"error":"json_object_keys_exceeded","message":"JSON object key count exceeds configured limit"}"#;

/// Error JSON payload for `MaxTotalKeysExceeded`.
pub(crate) const BODY_MAX_TOTAL_KEYS: &str = r#"{"error":"json_total_keys_exceeded","message":"JSON total key count exceeds configured limit"}"#;

/// Error JSON payload for `MaxArrayItemsExceeded`.
pub(crate) const BODY_MAX_ARRAY_ITEMS: &str = r#"{"error":"json_array_items_exceeded","message":"JSON array item count exceeds configured limit"}"#;

/// Error JSON payload for `MaxStringBytesExceeded`.
pub(crate) const BODY_MAX_STRING_BYTES: &str = r#"{"error":"json_string_bytes_exceeded","message":"JSON string byte length exceeds configured limit"}"#;

/// Error JSON payload for `MaxPayloadBytesExceeded`.
pub(crate) const BODY_MAX_PAYLOAD_BYTES: &str =
    r#"{"error":"json_payload_too_large","message":"JSON payload size exceeds configured limit"}"#;

/// Error JSON payload for `DuplicateKeyDetected`.
pub(crate) const BODY_DUPLICATE_KEY: &str =
    r#"{"error":"json_duplicate_key","message":"Duplicate key detected in JSON object"}"#;

/// Error JSON payload for `InvalidControlChar`.
pub(crate) const BODY_INVALID_CONTROL_CHAR: &str = r#"{"error":"json_invalid_control_char","message":"Unescaped control character in JSON string"}"#;

/// Error JSON payload for `InvalidEscapeSequence`.
pub(crate) const BODY_INVALID_ESCAPE: &str =
    r#"{"error":"json_invalid_escape","message":"Invalid escape sequence in JSON string"}"#;

/// Error JSON payload for `MalformedSyntax`.
pub(crate) const BODY_MALFORMED_SYNTAX: &str =
    r#"{"error":"json_malformed_syntax","message":"Malformed RFC 8259 JSON payload"}"#;

/// Debug struct name for [`JsonDepthGuardEngine`](crate::JsonDepthGuardEngine).
pub(crate) const DEBUG_ENGINE_NAME: &str = "JsonDepthGuardEngine";

/// Debug field name for `enabled`.
pub(crate) const DEBUG_FIELD_ENABLED: &str = "enabled";

/// Debug field name for `monitor_only`.
pub(crate) const DEBUG_FIELD_MONITOR_ONLY: &str = "monitor_only";

/// Debug field name for `max_depth`.
pub(crate) const DEBUG_FIELD_MAX_DEPTH: &str = "max_depth";

/// Debug field name for `path_rules`.
pub(crate) const DEBUG_FIELD_PATH_RULES: &str = "path_rules";

/// Error display prefix for `InvalidMaxDepth`.
pub(crate) const ERR_INVALID_MAX_DEPTH: &str = "invalid max_depth (must be in 1..=256): ";

/// Error display prefix for `InvalidMaxPayloadBytes`.
pub(crate) const ERR_INVALID_MAX_PAYLOAD_BYTES: &str = "invalid max_payload_bytes (must be >= 2): ";

/// Error display prefix for `InvalidRejectStatus`.
pub(crate) const ERR_INVALID_REJECT_STATUS: &str =
    "invalid reject status code (must be 400, 413, or 422): ";

/// Error display prefix for `InvalidPath`.
pub(crate) const ERR_INVALID_PATH: &str = "invalid path rule or exclusion: ";

/// Error display prefix for `DuplicatePathRule`.
pub(crate) const ERR_DUPLICATE_PATH_RULE: &str = "duplicate path rule: ";

/// Error display message for `AlreadyInitialized`.
pub(crate) const ERR_ALREADY_INITIALIZED: &str = "json depth guard plugin is already initialized";

/// Minimum permitted `max_payload_bytes` (`"{}"` or `"[]"`).
pub(crate) const MIN_PAYLOAD_BYTES: usize = 2;

/// HTTP/1.1 wire header prefix.
pub(crate) const WIRE_HTTP11_PREFIX: &str = "HTTP/1.1 ";

/// HTTP/1.1 wire `content-type` header line.
pub(crate) const WIRE_CT_HEADER: &str = "\r\ncontent-type: application/json\r\ncontent-length: ";

/// HTTP/1.1 wire header terminator.
pub(crate) const WIRE_CRLF_END: &str = "\r\n\r\n";

/// Packed JSON literal `"true"` bytes after `'t'`.
pub(crate) const LITERAL_RUE: &[u8] = b"rue";

/// Packed JSON literal `"false"` bytes after `'f'`.
pub(crate) const LITERAL_ALSE: &[u8] = b"alse";

/// Packed JSON literal `"null"` bytes after `'n'`.
pub(crate) const LITERAL_ULL: &[u8] = b"ull";

/// Packed 8-byte SWAR low-bit-per-byte mask.
#[cfg(any(test, not(any(target_arch = "aarch64", target_arch = "x86_64"))))]
pub(crate) const SWAR_LO_ONES: u64 = 0x0101_0101_0101_0101;

/// Packed 8-byte SWAR high-bit-per-byte mask.
#[cfg(any(test, not(any(target_arch = "aarch64", target_arch = "x86_64"))))]
pub(crate) const SWAR_HI_BITS: u64 = 0x8080_8080_8080_8080;

/// Packed 8-byte SWAR `0x20` broadcast for control-character detection.
#[cfg(any(test, not(any(target_arch = "aarch64", target_arch = "x86_64"))))]
pub(crate) const SWAR_SPACE_20: u64 = 0x2020_2020_2020_2020;

/// Packed 8-byte SWAR `'"'` broadcast.
#[cfg(any(test, not(any(target_arch = "aarch64", target_arch = "x86_64"))))]
pub(crate) const SWAR_QUOTE: u64 = 0x2222_2222_2222_2222;

/// Packed 8-byte SWAR `'\\'` broadcast.
#[cfg(any(test, not(any(target_arch = "aarch64", target_arch = "x86_64"))))]
pub(crate) const SWAR_BACKSLASH: u64 = 0x5C5C_5C5C_5C5C_5C5C;

/// Preset limits: `StrictApi`.
pub(crate) const PRESET_STRICT_MAX_DEPTH: u16 = 16;

/// Preset limits: `StrictApi` max keys per object.
pub(crate) const PRESET_STRICT_KEYS_PER_OBJ: u32 = 128;

/// Preset limits: `StrictApi` max total keys.
pub(crate) const PRESET_STRICT_TOTAL_KEYS: u32 = 1_024;

/// Preset limits: `StrictApi` max array items.
pub(crate) const PRESET_STRICT_ARRAY_ITEMS: u32 = 1_024;

/// Preset limits: `StrictApi` max string bytes.
pub(crate) const PRESET_STRICT_STRING_BYTES: usize = 16_384;

/// Preset limits: `StrictApi` max payload bytes (`256 KiB`).
pub(crate) const PRESET_STRICT_PAYLOAD_BYTES: usize = 262_144;

/// Preset limits: `GraphqlJsonPayload` max depth.
pub(crate) const PRESET_GQL_MAX_DEPTH: u16 = 24;

/// Preset limits: `GraphqlJsonPayload` max keys per object.
pub(crate) const PRESET_GQL_KEYS_PER_OBJ: u32 = 256;

/// Preset limits: `GraphqlJsonPayload` max total keys.
pub(crate) const PRESET_GQL_TOTAL_KEYS: u32 = 2_048;

/// Preset limits: `GraphqlJsonPayload` max array items.
pub(crate) const PRESET_GQL_ARRAY_ITEMS: u32 = 512;

/// Preset limits: `GraphqlJsonPayload` max string bytes.
pub(crate) const PRESET_GQL_STRING_BYTES: usize = 131_072;

/// Preset limits: `GraphqlJsonPayload` max payload bytes (`512 KiB`).
pub(crate) const PRESET_GQL_PAYLOAD_BYTES: usize = 524_288;

/// Preset limits: `WebhookLenient` max depth.
pub(crate) const PRESET_WEBHOOK_MAX_DEPTH: u16 = 64;

/// Preset limits: `WebhookLenient` max keys per object.
pub(crate) const PRESET_WEBHOOK_KEYS_PER_OBJ: u32 = 1_024;

/// Preset limits: `WebhookLenient` max total keys.
pub(crate) const PRESET_WEBHOOK_TOTAL_KEYS: u32 = 16_384;

/// Preset limits: `WebhookLenient` max array items.
pub(crate) const PRESET_WEBHOOK_ARRAY_ITEMS: u32 = 16_384;

/// Preset limits: `WebhookLenient` max string bytes.
pub(crate) const PRESET_WEBHOOK_STRING_BYTES: usize = 262_144;

/// Preset limits: `WebhookLenient` max payload bytes (`4 MiB`).
pub(crate) const PRESET_WEBHOOK_PAYLOAD_BYTES: usize = 4_194_304;

/// Preset limits: `PciZeroDupKeys` max depth.
pub(crate) const PRESET_PCI_MAX_DEPTH: u16 = 12;

/// Preset limits: `PciZeroDupKeys` max keys per object.
pub(crate) const PRESET_PCI_KEYS_PER_OBJ: u32 = 64;

/// Preset limits: `PciZeroDupKeys` max total keys.
pub(crate) const PRESET_PCI_TOTAL_KEYS: u32 = 512;

/// Preset limits: `PciZeroDupKeys` max array items.
pub(crate) const PRESET_PCI_ARRAY_ITEMS: u32 = 256;

/// Preset limits: `PciZeroDupKeys` max string bytes.
pub(crate) const PRESET_PCI_STRING_BYTES: usize = 4_096;

/// Preset limits: `PciZeroDupKeys` max payload bytes (`64 KiB`).
pub(crate) const PRESET_PCI_PAYLOAD_BYTES: usize = 65_536;
