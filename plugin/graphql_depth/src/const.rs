/// Context attribute key storing the per-request [`super::GraphQlDepthSummary`].
pub const GRAPHQL_DEPTH_ATTR: &str = "hyperlane.graphql_depth.summary";

/// Context attribute key opting a request out of GraphQL depth enforcement.
pub const GRAPHQL_DEPTH_BYPASS_ATTR: &str = "hyperlane.graphql_depth.bypass";

/// Default GraphQL HTTP endpoint path.
pub const DEFAULT_GRAPHQL_PATH: &str = "/graphql";

/// Default maximum allowed selection-set nesting depth (`0` disables the limit).
pub const DEFAULT_MAX_DEPTH: u16 = 10;

/// Default maximum allowed weighted query complexity score (`0` disables the limit).
pub const DEFAULT_MAX_COMPLEXITY: u32 = 250;

/// Default maximum allowed field aliases per request (`0` disables the limit).
pub const DEFAULT_MAX_ALIASES: u16 = 25;

/// Default maximum allowed `@directive` usages per request (`0` disables the limit).
pub const DEFAULT_MAX_DIRECTIVES: u16 = 30;

/// Default maximum allowed root-level fields per operation (`0` disables the limit).
pub const DEFAULT_MAX_ROOT_FIELDS: u16 = 15;

/// Default maximum allowed total fields across all operations (`0` disables the limit).
pub const DEFAULT_MAX_TOTAL_FIELDS: u32 = 150;

/// Default maximum allowed operations in a JSON batch array (`1` disallows batching).
pub const DEFAULT_MAX_BATCH_OPERATIONS: u16 = 10;

/// Default maximum allowed GraphQL lexical tokens per request (`0` disables the limit).
pub const DEFAULT_MAX_TOKENS: u32 = 4096;

/// Default maximum allowed raw GraphQL query or payload size in bytes.
pub const DEFAULT_MAX_QUERY_BYTES: usize = 65_536;

/// Default HTTP status code returned for GraphQL depth, alias, complexity, or introspection violations.
pub const DEFAULT_REJECT_STATUS_CODE: usize = 400;

/// Default HTTP status code returned when query bytes exceed `max_query_bytes`.
pub const DEFAULT_TOO_LARGE_STATUS_CODE: usize = 413;

/// Response header reporting the maximum observed GraphQL query nesting depth.
pub const HEADER_X_GRAPHQL_DEPTH: &str = "x-graphql-depth";

/// Response header reporting the computed weighted GraphQL query complexity score.
pub const HEADER_X_GRAPHQL_COMPLEXITY: &str = "x-graphql-complexity";

/// Response header reporting the observed GraphQL alias count.
pub const HEADER_X_GRAPHQL_ALIASES: &str = "x-graphql-aliases";

/// Response header reporting the final GraphQL guard policy decision.
pub const HEADER_X_GRAPHQL_DECISION: &str = "x-graphql-decision";

/// Number of cache-line-isolated atomic telemetry stripes (power of two).
pub(crate) const TELEMETRY_STRIPES: usize = 32;

/// Bitmask mapping a thread stripe counter into `0..TELEMETRY_STRIPES`.
pub(crate) const TELEMETRY_STRIPE_MASK: usize = TELEMETRY_STRIPES - 1;

/// Threshold below which linear `HashMap` scans beat SipHash lookups.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Maximum exact paths stored inline before switching to `HashSetXxHash3_64`.
pub(crate) const SMALL_PATH_LIMIT: usize = 8;

/// Minimum allowed `max_query_bytes` configuration threshold.
pub(crate) const MIN_MAX_QUERY_BYTES: usize = 16;

/// Maximum selection-set nesting stack depth tracked without heap allocation.
pub(crate) const MAX_SELECTION_STACK: usize = 64;

/// Maximum named fragment definitions tracked on the stack without heap allocation.
pub(crate) const MAX_STACK_FRAGMENTS: usize = 32;

/// Maximum named fragment spread references tracked on the stack without heap allocation.
pub(crate) const MAX_STACK_SPREADS: usize = 64;

/// Stack buffer capacity for unescaping JSON query strings or percent-decoding `GET` queries.
pub(crate) const QUERY_DECODE_STACK_CAP: usize = 4096;

/// Stack buffer capacity for formatting `u32` decimal response header values.
pub(crate) const U32_STACK_BUF_LEN: usize = 10;

/// Sentinel `owner_frag` index indicating a fragment spread inside an operation rather than a fragment.
pub(crate) const SPREAD_OWNER_OPERATION: u8 = u8::MAX;

/// Preformatted `Context` attributes map key for [`GRAPHQL_DEPTH_ATTR`].
pub(crate) const ATTR_SUMMARY_MAP_KEY: &str = "External(\"hyperlane.graphql_depth.summary\")";

/// Preformatted `Context` attributes map key for [`GRAPHQL_DEPTH_BYPASS_ATTR`].
pub(crate) const ATTR_BYPASS_MAP_KEY: &str = "External(\"hyperlane.graphql_depth.bypass\")";

/// Preformatted `Context` attributes map key for the keep-alive reusable pending-rejection slot.
pub(crate) const ATTR_REJECT_PENDING_MAP_KEY: &str =
    "External(\"hyperlane.graphql_depth.reject_pending\")";

/// Total number of distinct [`super::GraphQlDepthViolation`] variants indexed into frozen wire arrays.
pub(crate) const VIOLATION_VARIANT_COUNT: usize = 12;

/// Lowercase GraphQL MIME media type for raw query bodies.
pub(crate) const MIME_APPLICATION_GRAPHQL: &str = "application/graphql";

/// Lowercase JSON MIME media type prefix.
pub(crate) const MIME_APPLICATION_JSON: &str = "application/json";

/// Structured `+json` MIME suffix.
pub(crate) const MIME_JSON_SUFFIX: &str = "+json";

/// Lowercase JSON query key name.
pub(crate) const JSON_KEY_QUERY: &[u8] = b"query";

/// Lowercase URL query parameter name for GraphQL `GET` queries.
pub(crate) const URL_PARAM_QUERY: &str = "query";

/// GraphQL introspection root field `__schema`.
pub(crate) const INTROSPECTION_SCHEMA: &[u8] = b"__schema";

/// GraphQL introspection root field `__type`.
pub(crate) const INTROSPECTION_TYPE: &[u8] = b"__type";

/// GraphQL introspection meta-field `__typename`.
pub(crate) const INTROSPECTION_TYPENAME: &[u8] = b"__typename";

/// GraphQL keyword `fragment`.
pub(crate) const KW_FRAGMENT: &[u8] = b"fragment";

/// GraphQL keyword `on`.
pub(crate) const KW_ON: &[u8] = b"on";

/// Decision label for allowed requests.
pub(crate) const DECISION_ALLOWED: &str = "allowed";

/// Decision label for bypassed requests.
pub(crate) const DECISION_BYPASSED: &str = "bypassed";

/// Decision label for skipped requests.
pub(crate) const DECISION_SKIPPED: &str = "skipped";

/// Decision label for blocked requests.
pub(crate) const DECISION_BLOCKED: &str = "blocked";

/// Decision label for tagged-only requests.
pub(crate) const DECISION_TAGGED: &str = "tagged";

/// Decision label for monitor-only requests.
pub(crate) const DECISION_MONITORED: &str = "monitored";

/// Response `Content-Type` header value for GraphQL JSON error envelopes.
pub(crate) const CONTENT_TYPE_GRAPHQL_JSON: &str = "application/json; charset=utf-8";

/// Error message when the plugin singleton has already been initialized.
pub(crate) const ERR_ALREADY_INITIALIZED: &str =
    "hyperlane-plugin-graphql-depth has already been initialized";

/// Error message when `max_query_bytes` is below [`MIN_MAX_QUERY_BYTES`].
pub(crate) const ERR_INVALID_MAX_QUERY_BYTES: &str = "max_query_bytes must be at least 16 bytes";

/// Error message when `max_batch_operations` is zero.
pub(crate) const ERR_INVALID_MAX_BATCH_OPERATIONS: &str = "max_batch_operations must be at least 1";

/// Precomputed GraphQL JSON error response body for depth violations.
pub(crate) const BODY_DEPTH_LIMIT: &str = "{\"errors\":[{\"message\":\"GraphQL query exceeds maximum allowed depth\",\"extensions\":{\"code\":\"GRAPHQL_DEPTH_LIMIT\"}}]}";

/// Precomputed GraphQL JSON error response body for complexity violations.
pub(crate) const BODY_COMPLEXITY_LIMIT: &str = "{\"errors\":[{\"message\":\"GraphQL query exceeds maximum allowed complexity\",\"extensions\":{\"code\":\"GRAPHQL_COMPLEXITY_LIMIT\"}}]}";

/// Precomputed GraphQL JSON error response body for alias violations.
pub(crate) const BODY_ALIAS_LIMIT: &str = "{\"errors\":[{\"message\":\"GraphQL query exceeds maximum allowed aliases\",\"extensions\":{\"code\":\"GRAPHQL_ALIAS_LIMIT\"}}]}";

/// Precomputed GraphQL JSON error response body for directive violations.
pub(crate) const BODY_DIRECTIVE_LIMIT: &str = "{\"errors\":[{\"message\":\"GraphQL query exceeds maximum allowed directives\",\"extensions\":{\"code\":\"GRAPHQL_DIRECTIVE_LIMIT\"}}]}";

/// Precomputed GraphQL JSON error response body for root field violations.
pub(crate) const BODY_ROOT_FIELD_LIMIT: &str = "{\"errors\":[{\"message\":\"GraphQL query exceeds maximum allowed root fields\",\"extensions\":{\"code\":\"GRAPHQL_ROOT_FIELD_LIMIT\"}}]}";

/// Precomputed GraphQL JSON error response body for total field violations.
pub(crate) const BODY_TOTAL_FIELD_LIMIT: &str = "{\"errors\":[{\"message\":\"GraphQL query exceeds maximum allowed total fields\",\"extensions\":{\"code\":\"GRAPHQL_TOTAL_FIELD_LIMIT\"}}]}";

/// Precomputed GraphQL JSON error response body for batch operation violations.
pub(crate) const BODY_BATCH_LIMIT: &str = "{\"errors\":[{\"message\":\"GraphQL batch exceeds maximum allowed operations\",\"extensions\":{\"code\":\"GRAPHQL_BATCH_LIMIT\"}}]}";

/// Precomputed GraphQL JSON error response body for blocked introspection queries.
pub(crate) const BODY_INTROSPECTION_BLOCKED: &str = "{\"errors\":[{\"message\":\"GraphQL introspection is disabled\",\"extensions\":{\"code\":\"GRAPHQL_INTROSPECTION_BLOCKED\"}}]}";

/// Precomputed GraphQL JSON error response body for token count violations.
pub(crate) const BODY_TOKEN_LIMIT: &str = "{\"errors\":[{\"message\":\"GraphQL query exceeds maximum allowed tokens\",\"extensions\":{\"code\":\"GRAPHQL_TOKEN_LIMIT\"}}]}";

/// Precomputed GraphQL JSON error response body for oversized query payloads.
pub(crate) const BODY_QUERY_TOO_LARGE: &str = "{\"errors\":[{\"message\":\"GraphQL query exceeds maximum allowed byte size\",\"extensions\":{\"code\":\"GRAPHQL_QUERY_TOO_LARGE\"}}]}";

/// Precomputed GraphQL JSON error response body for cyclic fragment definitions.
pub(crate) const BODY_CYCLIC_FRAGMENT: &str = "{\"errors\":[{\"message\":\"GraphQL query contains a cyclic fragment spread\",\"extensions\":{\"code\":\"GRAPHQL_CYCLIC_FRAGMENT\"}}]}";

/// Precomputed GraphQL JSON error response body for malformed GraphQL or JSON payloads.
pub(crate) const BODY_MALFORMED_QUERY: &str = "{\"errors\":[{\"message\":\"Malformed GraphQL query payload\",\"extensions\":{\"code\":\"GRAPHQL_MALFORMED_QUERY\"}}]}";

/// HTTP/1.1 reason phrase for 400 Bad Request.
pub(crate) const REASON_BAD_REQUEST: &str = "Bad Request";

/// HTTP/1.1 reason phrase for 413 Payload Too Large.
pub(crate) const REASON_PAYLOAD_TOO_LARGE: &str = "Payload Too Large";

/// HTTP/1.1 reason phrase for 429 Too Many Requests.
pub(crate) const REASON_TOO_MANY_REQUESTS: &str = "Too Many Requests";

/// Default expensive field name `connections` for enterprise presets.
pub(crate) const PRESET_FIELD_CONNECTIONS: &str = "connections";

/// Default expensive field name `edges` for enterprise presets.
pub(crate) const PRESET_FIELD_EDGES: &str = "edges";

/// Default expensive field name `search` for enterprise presets.
pub(crate) const PRESET_FIELD_SEARCH: &str = "search";

/// Default expensive field name `nodes` for enterprise presets.
pub(crate) const PRESET_FIELD_NODES: &str = "nodes";

/// SIMD nibble low-nibble LUT for GraphQL whitespace/comma bytes (`' '`, `'\t'`, `'\r'`, `'\n'`, `','`).
#[cfg(any(
    target_arch = "aarch64",
    all(target_arch = "x86_64", target_feature = "ssse3")
))]
pub(crate) const GQL_WS_LO_LUT: [u8; 16] = [
    0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0x00, 0x02, 0x01, 0x00, 0x00,
];

/// SIMD nibble high-nibble LUT for GraphQL whitespace/comma bytes (`' '`, `'\t'`, `'\r'`, `'\n'`, `','`).
#[cfg(any(
    target_arch = "aarch64",
    all(target_arch = "x86_64", target_feature = "ssse3")
))]
pub(crate) const GQL_WS_HI_LUT: [u8; 16] = [
    0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Packed lowercase `"application/json"` as little-endian `u128` for O(1) exact media-type matching.
pub(crate) const PACKED_APP_JSON_U128: u128 = u128::from_le_bytes(*b"application/json");

/// Case-folding mask for 16 ASCII bytes (`0x20` per lane, preserving `/` at byte 11).
pub(crate) const APP_JSON_CASE_MASK_U128: u128 = u128::from_le_bytes([
    0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x00, 0x20, 0x20, 0x20, 0x20,
]);

/// Two-digit ASCII decimal lookup table for zero-allocation `u32` formatting.
pub(crate) const DEC_DIGITS_LUT: &[u8; 200] = b"00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899";

/// Lookup table marking valid GraphQL identifier start bytes (`[_A-Za-z]`).
pub(crate) const GQL_NAME_START_LUT: [bool; 256] = {
    let mut lut: [bool; 256] = [false; 256];
    let mut i: usize = 0;
    while i < 256 {
        let b: u8 = i as u8;
        lut[i] = b == b'_' || (b >= b'a' && b <= b'z') || (b >= b'A' && b <= b'Z');
        i += 1;
    }
    lut
};

/// Lookup table marking valid GraphQL identifier continuation bytes (`[_0-9A-Za-z]`).
pub(crate) const GQL_NAME_CONT_LUT: [bool; 256] = {
    let mut lut: [bool; 256] = [false; 256];
    let mut i: usize = 0;
    while i < 256 {
        let b: u8 = i as u8;
        lut[i] = b == b'_'
            || (b >= b'a' && b <= b'z')
            || (b >= b'A' && b <= b'Z')
            || (b >= b'0' && b <= b'9');
        i += 1;
    }
    lut
};
