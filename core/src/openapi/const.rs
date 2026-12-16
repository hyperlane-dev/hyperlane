/// OpenAPI specification version emitted by [`OpenApiEndpointMeta::render_openapi_json`].
pub(crate) const OPENAPI_META_VERSION: &str = "3.1.0";

/// Path parameter location name in OpenAPI 3.1.0.
pub(crate) const OPENAPI_LOC_PATH: &str = "path";

/// Default HTTP response status code when an endpoint omits explicit responses.
pub(crate) const OPENAPI_DEFAULT_STATUS: u16 = 200;

/// Default HTTP response description text.
pub(crate) const OPENAPI_DEFAULT_OK_DESC: &str = "OK";

/// JSON boolean true literal.
pub(crate) const JSON_TRUE: &str = "true";

/// JSON boolean false literal.
pub(crate) const JSON_FALSE: &str = "false";

/// JSON opening prefix for OpenAPI root document.
pub(crate) const JSON_OPENAPI_PREFIX: &str = "{\"openapi\":";

/// JSON info title field prefix.
pub(crate) const JSON_INFO_TITLE_PREFIX: &str = ",\"info\":{\"title\":";

/// JSON info version field prefix.
pub(crate) const JSON_INFO_VERSION_PREFIX: &str = ",\"version\":";

/// JSON paths object prefix.
pub(crate) const JSON_PATHS_PREFIX: &str = "},\"paths\":{";

/// JSON operation summary field prefix.
pub(crate) const JSON_SUMMARY_PREFIX: &str = ":{\"summary\":";

/// JSON description field prefix.
pub(crate) const JSON_DESC_PREFIX: &str = ",\"description\":";

/// JSON operationId field prefix.
pub(crate) const JSON_OP_ID_PREFIX: &str = ",\"operationId\":";

/// JSON deprecated true field fragment.
pub(crate) const JSON_DEPRECATED_TRUE: &str = ",\"deprecated\":true";

/// JSON tags array prefix.
pub(crate) const JSON_TAGS_PREFIX: &str = ",\"tags\":[";

/// JSON parameters array prefix.
pub(crate) const JSON_PARAMS_PREFIX: &str = ",\"parameters\":[";

/// JSON parameter name field prefix.
pub(crate) const JSON_PARAM_NAME_PREFIX: &str = "{\"name\":";

/// JSON parameter location field prefix.
pub(crate) const JSON_PARAM_IN_PREFIX: &str = ",\"in\":";

/// JSON parameter required field prefix.
pub(crate) const JSON_PARAM_REQ_PREFIX: &str = ",\"required\":";

/// JSON requestBody object prefix.
pub(crate) const JSON_REQ_BODY_PREFIX: &str = ",\"requestBody\":{\"required\":true,\"content\":{";

/// JSON object schema suffix closing a requestBody content map.
pub(crate) const JSON_REQ_BODY_SUFFIX: &str = ":{\"schema\":{\"type\":\"object\"}}}}";

/// JSON responses object prefix.
pub(crate) const JSON_RESPONSES_PREFIX: &str = ",\"responses\":{";

/// JSON response description field prefix.
pub(crate) const JSON_RESP_DESC_PREFIX: &str = ":{\"description\":";

/// JSON response content map prefix.
pub(crate) const JSON_RESP_CONTENT_PREFIX: &str = ",\"content\":{";

/// JSON object schema suffix closing a response content map.
pub(crate) const JSON_RESP_CONTENT_SUFFIX: &str = ":{\"schema\":{\"type\":\"object\"}}}";

/// JSON schema property prefix for custom compile-time schemas.
pub(crate) const JSON_SCHEMA_PREFIX: &str = ":{\"schema\":";

/// JSON closing braces for a custom requestBody schema content map.
pub(crate) const JSON_REQ_BODY_SCHEMA_CLOSE: &str = "}}}";

/// JSON closing braces for a custom response schema content map.
pub(crate) const JSON_RESP_SCHEMA_CLOSE: &str = "}}";
