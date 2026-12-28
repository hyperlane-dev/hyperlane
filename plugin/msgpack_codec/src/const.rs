/// Context attribute key storing the per-request [`MsgPackCodecSummary`](crate::MsgPackCodecSummary).
pub const MSGPACK_CODEC_ATTR: &str = "hyperlane.msgpack_codec.summary";

/// Canonical RFC/IANA MessagePack media type (`application/msgpack`).
pub const MIME_APPLICATION_MSGPACK: &str = "application/msgpack";

/// Legacy MessagePack media type alias (`application/x-msgpack`).
pub const MIME_APPLICATION_X_MSGPACK: &str = "application/x-msgpack";

/// Vendor MessagePack media type alias (`application/vnd.msgpack`).
pub const MIME_APPLICATION_VND_MSGPACK: &str = "application/vnd.msgpack";

/// Canonical JSON media type (`application/json`).
pub const MIME_APPLICATION_JSON: &str = "application/json";

/// Diagnostic response header reporting MessagePack codec evaluation and transcoding status.
pub const HEADER_MSGPACK_CODEC: &str = "x-msgpack-codec";

/// `X-MsgPack-Codec` status token for validated MessagePack passthrough payloads.
pub const CODEC_STATUS_VALIDATED: &str = "validated";

/// `X-MsgPack-Codec` status token when an inbound MessagePack request body was transcoded to JSON.
pub const CODEC_STATUS_TRANSCODED_REQ: &str = "transcoded-req";

/// `X-MsgPack-Codec` status token when an outbound JSON response body was transcoded to MessagePack.
pub const CODEC_STATUS_TRANSCODED_RESP: &str = "transcoded-resp";

/// `X-MsgPack-Codec` status token when both request and response bodies were transcoded.
pub const CODEC_STATUS_TRANSCODED_BOTH: &str = "transcoded-both";

/// `X-MsgPack-Codec` status token when the request/response passed through untouched.
pub const CODEC_STATUS_PASSTHROUGH: &str = "passthrough";

/// `X-MsgPack-Codec` status token when a violation was logged under `monitor_only` audit mode.
pub const CODEC_STATUS_MONITOR_VIOLATION: &str = "monitor-violation";

/// `X-MsgPack-Codec` status token when the request was rejected.
pub const CODEC_STATUS_REJECTED: &str = "rejected";

/// `X-MsgPack-Codec` status token when a route or engine toggle bypassed codec handling.
pub const CODEC_STATUS_BYPASS: &str = "bypass";

/// Default maximum accepted MessagePack or JSON transcoding payload size (`1 MiB`).
pub const DEFAULT_MAX_PAYLOAD_BYTES: usize = 1024 * 1024;

/// Default maximum container nesting depth (`32`).
pub const DEFAULT_MAX_NESTING_DEPTH: usize = 32;

/// Hard compile-time upper bound for `max_nesting_depth` (`128`).
pub const MAX_ALLOWED_NESTING_DEPTH: usize = 128;

/// Default maximum total elements/entries across all arrays and maps in one payload (`16384`).
pub const DEFAULT_MAX_CONTAINER_ELEMENTS: usize = 16_384;

/// Default `Content-Type` header emitted on frozen rejection responses.
pub const DEFAULT_REJECT_CONTENT_TYPE: &str = "application/json; charset=utf-8";

/// Default JSON error payload emitted on `400 Bad Request` malformed MessagePack rejections.
pub const DEFAULT_BODY_400: &str =
    r#"{"error":"invalid_msgpack","message":"Malformed MessagePack payload"}"#;

/// Default JSON error payload emitted on `406 Not Acceptable` negotiation failures.
pub const DEFAULT_BODY_406: &str =
    r#"{"error":"not_acceptable","message":"Client Accept header does not permit MessagePack"}"#;

/// Default JSON error payload emitted on `413 Payload Too Large` size limit rejections.
pub const DEFAULT_BODY_413: &str = r#"{"error":"payload_too_large","message":"MessagePack payload exceeds configured size limit"}"#;

/// Default JSON error payload emitted on `415 Unsupported Media Type` rejections.
pub const DEFAULT_BODY_415: &str =
    r#"{"error":"unsupported_media_type","message":"Expected application/msgpack Content-Type"}"#;

/// Preformatted `Context` attribute map key for [`MSGPACK_CODEC_ATTR`].
pub(crate) const ATTR_MAP_KEY_SUMMARY: &str = "External(\"hyperlane.msgpack_codec.summary\")";

/// Preformatted `Context` attribute map key for a deferred synchronous rejection code.
pub(crate) const ATTR_MAP_KEY_PENDING_REJECT: &str =
    "External(\"hyperlane.msgpack_codec.pending_reject\")";

/// Number of cache-line-aligned atomic telemetry stripes (`32`).
pub(crate) const TELEMETRY_STRIPE_COUNT: usize = 32;

/// Bitmask indexing into the 32 telemetry stripes.
pub(crate) const TELEMETRY_STRIPE_MASK: usize = TELEMETRY_STRIPE_COUNT - 1;

/// Maximum hash-map capacity scanned linearly to avoid SipHash overhead on compact maps.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Root path constant (`"/"`).
pub(crate) const ROOT_PATH: &str = "/";

/// Canonical `Vary` token appended for content negotiation (`"Accept"`).
pub(crate) const VARY_TOKEN_ACCEPT: &str = "Accept";

/// Separator appended before `Accept` when merging into an existing `Vary` header.
pub(crate) const VARY_APPEND_ACCEPT: &str = ", Accept";

/// Header name for `accept` (lowercase).
pub(crate) const HEADER_ACCEPT_LOWER: &str = "accept";

/// Header name for `vary` (lowercase).
pub(crate) const HEADER_VARY_LOWER: &str = "vary";

/// Wildcard media range `*/*`.
pub(crate) const MEDIA_WILDCARD_ALL: &str = "*/*";

/// Application wildcard media range `application/*`.
pub(crate) const MEDIA_WILDCARD_APP: &str = "application/*";

/// Fixed-point maximum quality value (`1.000` -> `1000`).
pub(crate) const Q_MAX: u16 = 1000;

/// Stack buffer capacity for formatting decimal `usize` / `u64` / `i64` values.
pub(crate) const INT_STACK_BUF_LEN: usize = 24;

/// Two-digit ASCII decimal lookup table (`00..=99`).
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

/// Lowercase ASCII hex alphabet used for JSON `\u00XX` control escaping and binary encoding.
pub(crate) const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

/// SWAR broadcast of `0x01` across all 8 byte lanes.
pub(crate) const SWAR_LO_ONES: u64 = 0x0101_0101_0101_0101;

/// SWAR broadcast of `0x80` across all 8 byte lanes.
pub(crate) const SWAR_HI_BITS: u64 = 0x8080_8080_8080_8080;

/// ASCII space byte (`0x20`).
pub(crate) const BYTE_SPACE: u8 = b' ';

/// ASCII horizontal tab byte (`0x09`).
pub(crate) const BYTE_TAB: u8 = b'\t';

/// ASCII DEL byte (`0x7F`).
pub(crate) const BYTE_DEL: u8 = 0x7F;

/// ASCII comma byte (`','`).
pub(crate) const BYTE_COMMA: u8 = b',';

/// ASCII semicolon byte (`';'`).
pub(crate) const BYTE_SEMICOLON: u8 = b';';

/// ASCII double-quote byte (`'"'`).
pub(crate) const BYTE_QUOTE: u8 = b'"';

/// ASCII backslash byte (`'\\'`).
pub(crate) const BYTE_BACKSLASH: u8 = b'\\';

/// ASCII forward slash byte (`'/'`).
pub(crate) const BYTE_SLASH: u8 = b'/';

/// ASCII asterisk wildcard byte (`'*'`).
pub(crate) const BYTE_ASTERISK: u8 = b'*';

/// JSON literal `null`.
pub(crate) const JSON_NULL: &[u8] = b"null";

/// JSON literal `true`.
pub(crate) const JSON_TRUE: &[u8] = b"true";

/// JSON literal `false`.
pub(crate) const JSON_FALSE: &[u8] = b"false";

/// JSON prefix for base64-encoded binary values (`{"$bin":"`).
pub(crate) const JSON_BIN_PREFIX: &[u8] = b"{\"$bin\":\"";

/// JSON suffix closing binary object (`"}`).
pub(crate) const JSON_BIN_SUFFIX: &[u8] = b"\"}";

/// JSON prefix for ext values (`{"$ext":`).
pub(crate) const JSON_EXT_PREFIX: &[u8] = b"{\"$ext\":";

/// JSON mid fragment for ext payload (`,"$data":"`).
pub(crate) const JSON_EXT_DATA_KEY: &[u8] = b",\"$data\":\"";

/// Standard Base64 alphabet used for lossless MessagePack `bin`/`ext` JSON encoding.
pub(crate) const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// HTTP/1.1 frozen status line for `400 Bad Request`.
pub(crate) const WIRE_STATUS_400: &str = "HTTP/1.1 400 Bad Request\r\n";

/// HTTP/1.1 frozen status line for `406 Not Acceptable`.
pub(crate) const WIRE_STATUS_406: &str = "HTTP/1.1 406 Not Acceptable\r\n";

/// HTTP/1.1 frozen status line for `413 Payload Too Large`.
pub(crate) const WIRE_STATUS_413: &str = "HTTP/1.1 413 Payload Too Large\r\n";

/// HTTP/1.1 frozen status line for `415 Unsupported Media Type`.
pub(crate) const WIRE_STATUS_415: &str = "HTTP/1.1 415 Unsupported Media Type\r\n";

/// HTTP/1.1 wire header prefix `content-type: `.
pub(crate) const WIRE_HDR_CONTENT_TYPE: &str = "content-type: ";

/// HTTP/1.1 wire header prefix `content-length: `.
pub(crate) const WIRE_HDR_CONTENT_LENGTH: &str = "content-length: ";

/// HTTP/1.1 wire header line `connection: keep-alive\r\n`.
pub(crate) const WIRE_HDR_KEEP_ALIVE: &str = "connection: keep-alive\r\n";

/// HTTP/1.1 wire header line `vary: Accept\r\n`.
pub(crate) const WIRE_HDR_VARY_ACCEPT: &str = "vary: Accept\r\n";

/// HTTP/1.1 wire header line `x-msgpack-codec: rejected\r\n`.
pub(crate) const WIRE_HDR_CODEC_REJECTED: &str = "x-msgpack-codec: rejected\r\n";

/// HTTP/1.1 CRLF terminator.
pub(crate) const WIRE_CRLF: &str = "\r\n";

/// Preset telemetry route prefix.
pub(crate) const PRESET_HEALTHZ_PREFIX: &str = "/healthz";

/// Error display for zero `max_payload_bytes`.
pub(crate) const ERR_INVALID_MAX_PAYLOAD: &str = "msgpack max_payload_bytes must be at least 1";

/// Error display for invalid `max_nesting_depth`.
pub(crate) const ERR_INVALID_MAX_DEPTH: &str = "msgpack max_nesting_depth must be within 1..=128";

/// Error display for zero `max_container_elements`.
pub(crate) const ERR_INVALID_MAX_ELEMENTS: &str =
    "msgpack max_container_elements must be at least 1";

/// Error display prefix for invalid route rule paths.
pub(crate) const ERR_INVALID_PATH_RULE: &str = "invalid msgpack route rule path: ";

/// Error display prefix for invalid HTTP header values.
pub(crate) const ERR_INVALID_HEADER_VALUE: &str = "invalid HTTP header value: ";

/// Error display when global plugin initialization is attempted twice.
pub(crate) const ERR_ALREADY_INITIALIZED: &str =
    "hyperlane-plugin-msgpack-codec engine is already initialized";

/// Validation error message for empty payload.
pub(crate) const ERR_VAL_EMPTY: &str = "empty MessagePack payload";

/// Validation error message for payload size limit exceeded.
pub(crate) const ERR_VAL_PAYLOAD_TOO_LARGE: &str = "payload exceeds max_payload_bytes";

/// Validation error message for unexpected end of input.
pub(crate) const ERR_VAL_UNEXPECTED_EOF: &str = "unexpected end of MessagePack input";

/// Validation error message for reserved `0xc1` format byte.
pub(crate) const ERR_VAL_RESERVED_BYTE: &str = "reserved MessagePack format byte 0xc1";

/// Validation error message for invalid UTF-8 in MessagePack string.
pub(crate) const ERR_VAL_INVALID_UTF8: &str = "invalid UTF-8 in MessagePack string";

/// Validation error message for nesting depth limit exceeded.
pub(crate) const ERR_VAL_MAX_DEPTH: &str = "nesting depth exceeds max_nesting_depth";

/// Validation error message for container element budget exceeded.
pub(crate) const ERR_VAL_MAX_ELEMENTS: &str =
    "container element count exceeds max_container_elements";

/// Validation error message for disallowed trailing bytes.
pub(crate) const ERR_VAL_TRAILING_BYTES: &str = "unexpected trailing bytes after root value";

/// Validation error prefix for disallowed MessagePack `ext` type code.
pub(crate) const ERR_VAL_EXT_DISALLOWED: &str = "disallowed MessagePack ext type: ";

/// Validation error message for non-string map keys during JSON transcoding.
pub(crate) const ERR_VAL_NON_STRING_MAP_KEY: &str =
    "MessagePack map keys must be strings when transcoding to JSON";

/// Validation error message for non-finite IEEE-754 floats (`NaN` / `Infinity`) during JSON transcoding.
pub(crate) const ERR_VAL_NON_FINITE_FLOAT: &str =
    "non-finite float cannot be represented in strict JSON";

/// Validation error message for invalid JSON input during JSON -> MessagePack transcoding.
pub(crate) const ERR_VAL_INVALID_JSON: &str = "malformed JSON payload during transcoding";
