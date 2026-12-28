/// OpenAPI specification version emitted by [`OpenApiSpec`].
pub const OPENAPI_VERSION: &str = "3.1.0";

/// Default path serving the pre-serialized OpenAPI JSON document.
pub const DEFAULT_SPEC_PATH: &str = "/openapi.json";

/// Default path serving the self-contained interactive HTML API documentation explorer.
pub const DEFAULT_DOCS_PATH: &str = "/docs";

/// Default `Cache-Control` header applied to OpenAPI specification and docs responses.
pub const DEFAULT_OPENAPI_CACHE_CONTROL: &str = "public, max-age=300";

/// JSON media type for `/openapi.json`.
pub(crate) const CONTENT_TYPE_JSON: &str = "application/json; charset=utf-8";

/// HTML media type for `/docs`.
pub(crate) const CONTENT_TYPE_HTML: &str = "text/html; charset=utf-8";

/// Two-character lowercase hexadecimal lookup table for fast byte-to-hex ETag formatting.
pub(crate) const HEX_PAIR_LUT: &[u8; 512] = b"\
000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\
202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f\
404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f\
606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f\
808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f\
a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf\
c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf\
e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff";

/// Default API title when constructed via `Default`.
pub(crate) const DEFAULT_API_TITLE: &str = "Hyperlane API";

/// Default API version when constructed via `Default`.
pub(crate) const DEFAULT_API_VERSION: &str = "1.0.0";

/// Path parameter location name in OpenAPI 3.1.0.
pub(crate) const OPENAPI_PARAM_IN_PATH: &str = "path";

/// Default response description text when no explicit responses are registered.
pub(crate) const OPENAPI_DEFAULT_RESPONSE_DESC: &str = "OK";

/// JSON Schema object type string used for default content schemas.
pub(crate) const OPENAPI_SCHEMA_OBJECT: &str = "object";

/// OpenAPI media-type object `schema` property key.
pub(crate) const OPENAPI_KEY_SCHEMA: &str = "schema";

/// JSON Schema `type` property key.
pub(crate) const OPENAPI_KEY_TYPE: &str = "type";

/// OpenAPI request body `required` property key.
pub(crate) const OPENAPI_KEY_REQUIRED: &str = "required";

/// OpenAPI request body `content` property key.
pub(crate) const OPENAPI_KEY_CONTENT: &str = "content";

/// Preformatted context map key stashing the selected prebuilt wire response across `try_handle_sync -> handle`.
pub(crate) const ATTR_OPENAPI_WIRE_MAP_KEY: &str = "External(\"hyperlane_plugin_openapi_wire\")";

/// Atomic slot sentinel indicating no OpenAPI wire response is queued.
pub(crate) const OPENAPI_WIRE_NONE: u8 = 0;

/// Wire selector indicating `/openapi.json` `200 OK` prebuilt wire bytes.
pub(crate) const OPENAPI_WIRE_SPEC_200: u8 = 1;

/// Wire selector indicating `/openapi.json` `304 Not Modified` prebuilt wire bytes.
pub(crate) const OPENAPI_WIRE_SPEC_304: u8 = 2;

/// Wire selector indicating `/docs` `200 OK` prebuilt wire bytes.
pub(crate) const OPENAPI_WIRE_DOCS_200: u8 = 3;

/// Wildcard token matched in `If-None-Match` conditional checks.
pub(crate) const ETAG_WILDCARD: &str = "*";

/// ASCII space byte trimmed as HTTP optional whitespace.
pub(crate) const BYTE_SPACE: u8 = b' ';

/// ASCII horizontal tab byte trimmed as HTTP optional whitespace.
pub(crate) const BYTE_TAB: u8 = b'\t';

/// ASCII double-quote byte framing strong entity-tags.
pub(crate) const BYTE_QUOTE: u8 = b'"';

/// ASCII comma byte separating entity-tag lists.
pub(crate) const BYTE_COMMA: u8 = b',';

/// Weak entity-tag prefix (`W/`).
pub(crate) const WEAK_PREFIX_BYTES: &[u8; 2] = b"W/";

/// ASCII ampersand byte escaped in HTML.
pub(crate) const BYTE_AMP: u8 = b'&';

/// ASCII less-than byte escaped in HTML.
pub(crate) const BYTE_LT: u8 = b'<';

/// ASCII greater-than byte escaped in HTML.
pub(crate) const BYTE_GT: u8 = b'>';

/// ASCII single-quote byte escaped in HTML.
pub(crate) const BYTE_APOS: u8 = b'\'';

/// Maximum bucket capacity scanned linearly to avoid SipHash on small header/attribute maps.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// SWAR broadcast of `0x01` per byte for 8-byte parallel delimiter detection.
pub(crate) const SWAR_ONES: u64 = 0x0101_0101_0101_0101;

/// SWAR high-bit lane mask (`0x80` per byte) for 8-byte parallel delimiter detection.
pub(crate) const SWAR_HIGH_BITS: u64 = 0x8080_8080_8080_8080;
