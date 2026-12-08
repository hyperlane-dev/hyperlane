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

/// Lowercase hexadecimal digits for ETag formatting.
pub(crate) const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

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

/// Wire selector indicating `/openapi.json` `200 OK` prebuilt wire bytes.
pub(crate) const OPENAPI_WIRE_SPEC_200: u8 = 0;

/// Wire selector indicating `/openapi.json` `304 Not Modified` prebuilt wire bytes.
pub(crate) const OPENAPI_WIRE_SPEC_304: u8 = 1;

/// Wire selector indicating `/docs` `200 OK` prebuilt wire bytes.
pub(crate) const OPENAPI_WIRE_DOCS_200: u8 = 2;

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
