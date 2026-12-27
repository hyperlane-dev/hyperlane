/// Context attribute key storing the per-request [`CborCodecSummary`](crate::CborCodecSummary).
pub const CBOR_CODEC_ATTR: &str = "hyperlane.cbor_codec.summary";

/// Canonical RFC 8949 media type for CBOR payloads (`application/cbor`).
pub const MEDIA_TYPE_CBOR: &str = "application/cbor";

/// Canonical RFC 8259 media type for JSON payloads (`application/json`).
pub const MEDIA_TYPE_JSON: &str = "application/json";

/// Structured media-type suffix identifying CBOR-based formats (`+cbor`).
pub const MEDIA_SUFFIX_CBOR: &str = "+cbor";

/// Structured media-type suffix identifying JSON-based formats (`+json`).
pub const MEDIA_SUFFIX_JSON: &str = "+json";

/// Response diagnostic header reporting the CBOR codec outcome (`X-Cbor-Codec`).
pub const HEADER_CBOR_CODEC: &str = "X-Cbor-Codec";

/// `X-Cbor-Codec` diagnostic token emitted when CBOR was validated in passthrough mode.
pub const CODEC_STATUS_VALIDATED: &str = "validated";

/// `X-Cbor-Codec` diagnostic token emitted when an inbound CBOR body was transcoded to JSON.
pub const CODEC_STATUS_DECODED_TO_JSON: &str = "decoded-to-json";

/// `X-Cbor-Codec` diagnostic token emitted when an outbound JSON response was transcoded to CBOR.
pub const CODEC_STATUS_ENCODED_TO_CBOR: &str = "encoded-to-cbor";

/// `X-Cbor-Codec` diagnostic token emitted when both request and response passed through unchanged.
pub const CODEC_STATUS_PASSTHROUGH: &str = "passthrough";

/// `X-Cbor-Codec` diagnostic token emitted when a request failed CBOR validation or negotiation.
pub const CODEC_STATUS_REJECTED: &str = "rejected";

/// `X-Cbor-Codec` diagnostic token emitted when CBOR codec processing was bypassed or disabled.
pub const CODEC_STATUS_BYPASS: &str = "bypass";

/// Default maximum container nesting depth for CBOR and JSON validation (`32`).
pub const DEFAULT_MAX_DEPTH: usize = 32;

/// Default maximum total data items permitted in one CBOR or JSON payload (`4096`).
pub const DEFAULT_MAX_ITEMS: usize = 4_096;

/// Default maximum payload size in bytes accepted for validation or transcoding (`1 MiB`).
pub const DEFAULT_MAX_BODY_BYTES: usize = 1024 * 1024;

/// HTTP status code emitted on malformed or non-canonical CBOR payloads (`400 Bad Request`).
pub const STATUS_BAD_REQUEST: usize = 400;

/// HTTP status code emitted on unacceptable `Accept` negotiation in strict mode (`406 Not Acceptable`).
pub const STATUS_NOT_ACCEPTABLE: usize = 406;

/// HTTP status code emitted when a payload exceeds `max_body_bytes` (`413 Payload Too Large`).
pub const STATUS_PAYLOAD_TOO_LARGE: usize = 413;

/// HTTP status code emitted when `Content-Type` is not CBOR in strict mode (`415 Unsupported Media Type`).
pub const STATUS_UNSUPPORTED_MEDIA_TYPE: usize = 415;

/// Standard RFC 8949 tags bundled in the `canonical_deterministic` preset (RFC 3339 datetime, epoch, bignums, URI).
pub const CANONICAL_ALLOWED_TAGS: [u64; 5] = [0, 1, 2, 3, 32];

/// Internal context attribute key storing a pending async rejection status code.
pub(crate) const PENDING_REJECT_ATTR: &str = "hyperlane.cbor_codec.pending_reject";

/// Number of cache-line-aligned atomic telemetry stripes (`32`).
pub(crate) const TELEMETRY_STRIPE_COUNT: usize = 32;

/// Bitmask indexing into the 32 telemetry stripes.
pub(crate) const TELEMETRY_STRIPE_MASK: usize = TELEMETRY_STRIPE_COUNT - 1;

/// Maximum permitted `max_depth` limit protecting bounded iterative stack allocations (`256`).
pub(crate) const HARD_MAX_DEPTH: usize = 256;

/// Root path constant (`/`).
pub(crate) const ROOT_PATH: &str = "/";

/// Health-check path exempted by enterprise presets (`/healthz`).
pub(crate) const PRESET_HEALTHZ_PATH: &str = "/healthz";

/// Strict IoT preset maximum nesting depth (`16`).
pub(crate) const IOT_MAX_DEPTH: usize = 16;

/// Strict IoT preset maximum CBOR items (`512`).
pub(crate) const IOT_MAX_ITEMS: usize = 512;

/// Strict IoT preset maximum payload size (`64 KiB`).
pub(crate) const IOT_MAX_BODY_BYTES: usize = 64 * 1024;

/// Quality factor representing `q=1.000` in fixed-point milli-units.
pub(crate) const QUALITY_MAX: u16 = 1_000;

/// Wildcard media range matching any type (`*/*`).
pub(crate) const MEDIA_RANGE_ANY: &str = "*/*";

/// Wildcard application media range (`application/*`).
pub(crate) const MEDIA_RANGE_APP_ANY: &str = "application/*";

/// Canonical `Vary` token stamped when content negotiation is active (`Accept`).
pub(crate) const VARY_TOKEN_ACCEPT: &str = "Accept";

/// Lowercase `Vary` header name (`vary`).
pub(crate) const HEADER_VARY_LOWER: &str = "vary";

/// Lowercase `Content-Type` header name (`content-type`).
pub(crate) const HEADER_CONTENT_TYPE_LOWER: &str = "content-type";

/// Lowercase `Content-Length` header name (`content-length`).
pub(crate) const HEADER_CONTENT_LENGTH_LOWER: &str = "content-length";

/// Lowercase `Content-Encoding` header name (`content-encoding`).
pub(crate) const HEADER_CONTENT_ENCODING_LOWER: &str = "content-encoding";

/// Lowercase `Accept` header name (`accept`).
pub(crate) const HEADER_ACCEPT_LOWER: &str = "accept";

/// Lowercase `X-Cbor-Codec` header name (`x-cbor-codec`).
pub(crate) const HEADER_CBOR_CODEC_LOWER: &str = "x-cbor-codec";

/// Identity content-encoding token (`identity`).
pub(crate) const ENCODING_IDENTITY: &str = "identity";

/// CBOR major type 0: unsigned integer.
pub(crate) const MAJOR_UINT: u8 = 0;

/// CBOR major type 1: negative integer.
pub(crate) const MAJOR_NEGINT: u8 = 1;

/// CBOR major type 2: byte string.
pub(crate) const MAJOR_BYTES: u8 = 2;

/// CBOR major type 3: UTF-8 text string.
pub(crate) const MAJOR_TEXT: u8 = 3;

/// CBOR major type 4: array.
pub(crate) const MAJOR_ARRAY: u8 = 4;

/// CBOR major type 5: map.
pub(crate) const MAJOR_MAP: u8 = 5;

/// CBOR major type 6: semantic tag.
pub(crate) const MAJOR_TAG: u8 = 6;

/// CBOR major type 7: simple values and IEEE 754 floating-point numbers.
pub(crate) const MAJOR_SIMPLE: u8 = 7;

/// CBOR additional info for 1-byte argument (`24`).
pub(crate) const AI_ONE_BYTE: u8 = 24;

/// CBOR additional info for 2-byte argument (`25`).
pub(crate) const AI_TWO_BYTES: u8 = 25;

/// CBOR additional info for 4-byte argument (`26`).
pub(crate) const AI_FOUR_BYTES: u8 = 26;

/// CBOR additional info for 8-byte argument (`27`).
pub(crate) const AI_EIGHT_BYTES: u8 = 27;

/// CBOR additional info for indefinite-length items and break (`31`).
pub(crate) const AI_INDEFINITE: u8 = 31;

/// CBOR simple value `false` (`20`).
pub(crate) const SIMPLE_FALSE: u8 = 20;

/// CBOR simple value `true` (`21`).
pub(crate) const SIMPLE_TRUE: u8 = 21;

/// CBOR simple value `null` (`22`).
pub(crate) const SIMPLE_NULL: u8 = 22;

/// CBOR simple value `undefined` (`23`).
pub(crate) const SIMPLE_UNDEFINED: u8 = 23;

/// CBOR break stop code (`0xff`).
pub(crate) const CBOR_BREAK_BYTE: u8 = 0xFF;

/// JSON literal `null`.
pub(crate) const JSON_NULL: &[u8] = b"null";

/// JSON literal `true`.
pub(crate) const JSON_TRUE: &[u8] = b"true";

/// JSON literal `false`.
pub(crate) const JSON_FALSE: &[u8] = b"false";

/// Standard URL-safe base64 alphabet without padding for encoding CBOR byte strings to JSON.
pub(crate) const BASE64URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Lowercase hexadecimal digit table for JSON Unicode escapes.
pub(crate) const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

/// Default `Content-Type` emitted on frozen rejection responses.
pub(crate) const REJECT_CONTENT_TYPE: &str = "text/plain; charset=utf-8";

/// HTTP/1.1 status line prefix for frozen rejection frames.
pub(crate) const WIRE_HTTP11_PREFIX: &str = "HTTP/1.1 ";

/// Reason phrase for `400 Bad Request`.
pub(crate) const REASON_BAD_REQUEST: &str = "Bad Request";

/// Reason phrase for `406 Not Acceptable`.
pub(crate) const REASON_NOT_ACCEPTABLE: &str = "Not Acceptable";

/// Reason phrase for `413 Payload Too Large`.
pub(crate) const REASON_PAYLOAD_TOO_LARGE: &str = "Payload Too Large";

/// Reason phrase for `415 Unsupported Media Type`.
pub(crate) const REASON_UNSUPPORTED_MEDIA_TYPE: &str = "Unsupported Media Type";

/// Response body for `400 Bad Request`.
pub(crate) const BODY_BAD_REQUEST: &str = "Invalid CBOR Payload";

/// Response body for `406 Not Acceptable`.
pub(crate) const BODY_NOT_ACCEPTABLE: &str = "Not Acceptable: CBOR Required";

/// Response body for `413 Payload Too Large`.
pub(crate) const BODY_PAYLOAD_TOO_LARGE: &str = "CBOR Payload Too Large";

/// Response body for `415 Unsupported Media Type`.
pub(crate) const BODY_UNSUPPORTED_MEDIA_TYPE: &str = "Unsupported Media Type: CBOR Required";

/// Wire header prefix for `content-type: `.
pub(crate) const WIRE_CONTENT_TYPE_PREFIX: &str = "\r\ncontent-type: ";

/// Wire header prefix for `content-length: `.
pub(crate) const WIRE_CONTENT_LENGTH_PREFIX: &str = "\r\ncontent-length: ";

/// Wire header fragment for `vary: Accept`.
pub(crate) const WIRE_VARY_ACCEPT_HEADER: &str = "\r\nvary: Accept";

/// Wire header fragment for `x-cbor-codec: rejected`.
pub(crate) const WIRE_CODEC_REJECTED_HEADER: &str = "\r\nx-cbor-codec: rejected";

/// Wire header terminator `\r\n\r\n`.
pub(crate) const WIRE_CRLF_END: &str = "\r\n\r\n";

/// Error diagnostic for invalid `max_depth` configuration.
pub(crate) const ERR_MSG_INVALID_MAX_DEPTH: &str = "invalid max_depth (must be 1..=256): ";

/// Error diagnostic for invalid `max_items` configuration.
pub(crate) const ERR_MSG_INVALID_MAX_ITEMS: &str = "invalid max_items (must be >= 1)";

/// Error diagnostic for invalid `max_body_bytes` configuration.
pub(crate) const ERR_MSG_INVALID_MAX_BODY_BYTES: &str = "invalid max_body_bytes (must be >= 1)";

/// Error diagnostic for invalid route path rule.
pub(crate) const ERR_MSG_INVALID_PATH_RULE: &str = "invalid route path rule: ";

/// Error diagnostic when global initialization is attempted more than once.
pub(crate) const ERR_MSG_ALREADY_INITIALIZED: &str =
    "hyperlane-plugin-cbor-codec engine is already initialized";

/// Error diagnostic for CBOR codec validation/transcoding errors.
pub(crate) const ERR_MSG_CODEC_VIOLATION: &str = "cbor codec error: ";

/// Violation label for empty or truncated CBOR input.
pub(crate) const VIOLATION_TRUNCATED: &str = "truncated cbor input";

/// Violation label for reserved additional info (`28`, `29`, `30`).
pub(crate) const VIOLATION_RESERVED_AI: &str = "reserved additional info";

/// Violation label for indefinite-length CBOR items when disallowed.
pub(crate) const VIOLATION_INDEFINITE: &str = "indefinite-length item disallowed";

/// Violation label for non-minimal integer or simple-value encoding.
pub(crate) const VIOLATION_NON_CANONICAL: &str = "non-canonical deterministic encoding";

/// Violation label for invalid UTF-8 in CBOR text strings.
pub(crate) const VIOLATION_INVALID_UTF8: &str = "invalid utf-8 text string";

/// Violation label for exceeding `max_depth`.
pub(crate) const VIOLATION_MAX_DEPTH: &str = "maximum nesting depth exceeded";

/// Violation label for exceeding `max_items`.
pub(crate) const VIOLATION_MAX_ITEMS: &str = "maximum item count exceeded";

/// Violation label for exceeding `max_body_bytes`.
pub(crate) const VIOLATION_MAX_BODY: &str = "maximum payload size exceeded";

/// Violation label for duplicate CBOR map keys.
pub(crate) const VIOLATION_DUPLICATE_KEY: &str = "duplicate map key";

/// Violation label for disallowed semantic CBOR tag.
pub(crate) const VIOLATION_DISALLOWED_TAG: &str = "disallowed cbor tag";

/// Violation label for trailing bytes after the root item.
pub(crate) const VIOLATION_TRAILING_BYTES: &str = "trailing bytes after root item";

/// Violation label for malformed JSON input during JSON-to-CBOR encoding.
pub(crate) const VIOLATION_INVALID_JSON: &str = "invalid json input";

/// Violation label for CBOR features unsupported in lossless JSON representation.
pub(crate) const VIOLATION_TRANSCODE_UNSUPPORTED: &str = "unsupported cbor construct for json";
