/// Attribute key specifying an explicit OpenAPI route path.
pub(crate) const OA_KEY_PATH: &str = "path";

/// Attribute key specifying a single HTTP method.
pub(crate) const OA_KEY_METHOD: &str = "method";

/// Attribute key specifying multiple HTTP methods.
pub(crate) const OA_KEY_METHODS: &str = "methods";

/// Attribute key specifying the short summary text.
pub(crate) const OA_KEY_SUMMARY: &str = "summary";

/// Attribute key specifying the detailed description text.
pub(crate) const OA_KEY_DESCRIPTION: &str = "description";

/// Attribute key specifying the OpenAPI operationId.
pub(crate) const OA_KEY_OPERATION_ID: &str = "operation_id";

/// Attribute key specifying a single grouping tag.
pub(crate) const OA_KEY_TAG: &str = "tag";

/// Attribute key specifying multiple grouping tags.
pub(crate) const OA_KEY_TAGS: &str = "tags";

/// Attribute key marking an operation deprecated.
pub(crate) const OA_KEY_DEPRECATED: &str = "deprecated";

/// Attribute key declaring a parameter descriptor.
pub(crate) const OA_KEY_PARAM: &str = "param";

/// Attribute key declaring a response descriptor.
pub(crate) const OA_KEY_RESPONSE: &str = "response";

/// Attribute key specifying the request body media type.
pub(crate) const OA_KEY_REQUEST_BODY: &str = "request_body";

/// Attribute key specifying the request body schema type (`#[derive(OpenApiSchema)]`).
pub(crate) const OA_KEY_REQUEST_SCHEMA: &str = "request_schema";

/// Attribute key specifying a raw inline JSON schema string for the request body.
pub(crate) const OA_KEY_REQUEST_SCHEMA_JSON: &str = "request_schema_json";

/// Parameter sub-key for parameter name.
pub(crate) const OA_KEY_NAME: &str = "name";

/// Parameter sub-key for parameter location (`path`, `query`, `header`, `cookie`).
pub(crate) const OA_KEY_LOCATION: &str = "location";

/// Parameter sub-key for required flag.
pub(crate) const OA_KEY_REQUIRED: &str = "required";

/// Response sub-key for HTTP status code.
pub(crate) const OA_KEY_STATUS: &str = "status";

/// Response sub-key for media type.
pub(crate) const OA_KEY_CONTENT_TYPE: &str = "content_type";

/// Response sub-key for response schema type (`#[derive(OpenApiSchema)]`).
pub(crate) const OA_KEY_SCHEMA: &str = "schema";

/// Response sub-key for raw inline JSON schema string on a response.
pub(crate) const OA_KEY_SCHEMA_JSON: &str = "schema_json";

/// Parameter location literal for query parameters.
pub(crate) const OA_LOC_QUERY: &str = "query";

/// Parameter location literal for header parameters.
pub(crate) const OA_LOC_HEADER: &str = "header";

/// Parameter location literal for cookie parameters.
pub(crate) const OA_LOC_COOKIE: &str = "cookie";

/// Default JSON media type inferred from JSON body macros and schema options.
pub(crate) const OA_CONTENT_JSON: &str = "application/json";

/// Default binary media type inferred from raw `#[request_body]` macros.
pub(crate) const OA_CONTENT_OCTET_STREAM: &str = "application/octet-stream";

/// Plain text media type constant mapping.
pub(crate) const OA_CONTENT_TEXT_PLAIN: &str = "text/plain";

/// HTML media type constant mapping.
pub(crate) const OA_CONTENT_TEXT_HTML: &str = "text/html";

/// XML media type constant mapping.
pub(crate) const OA_CONTENT_XML: &str = "application/xml";

/// Server-Sent Events media type constant mapping.
pub(crate) const OA_CONTENT_EVENT_STREAM: &str = "text/event-stream";

/// Lowercase Content-Type header name.
pub(crate) const OA_HEADER_CONTENT_TYPE: &str = "content-type";

/// Constant identifier name for `CONTENT_TYPE`.
pub(crate) const OA_CONST_CONTENT_TYPE: &str = "CONTENT_TYPE";

/// Constant identifier name for `APPLICATION_JSON`.
pub(crate) const OA_CONST_APPLICATION_JSON: &str = "APPLICATION_JSON";

/// Constant identifier name for `TEXT_PLAIN`.
pub(crate) const OA_CONST_TEXT_PLAIN: &str = "TEXT_PLAIN";

/// Constant identifier name for `TEXT_HTML`.
pub(crate) const OA_CONST_TEXT_HTML: &str = "TEXT_HTML";

/// Constant identifier name for `APPLICATION_XML`.
pub(crate) const OA_CONST_APPLICATION_XML: &str = "APPLICATION_XML";

/// Constant identifier name for `TEXT_EVENT_STREAM`.
pub(crate) const OA_CONST_TEXT_EVENT_STREAM: &str = "TEXT_EVENT_STREAM";

/// ServerHook handler method name inspected inside `impl ServerHook`.
pub(crate) const OA_HANDLE_FN_NAME: &str = "handle";

/// Doc attribute identifier.
pub(crate) const OA_ATTR_DOC: &str = "doc";

/// Prologue composite macro name.
pub(crate) const OA_MACRO_PROLOGUE: &str = "prologue_macros";

/// Epilogue composite macro name.
pub(crate) const OA_MACRO_EPILOGUE: &str = "epilogue_macros";

/// GET method guard macro name.
pub(crate) const OA_MACRO_IS_GET: &str = "is_get_method";

/// POST method guard macro name.
pub(crate) const OA_MACRO_IS_POST: &str = "is_post_method";

/// PUT method guard macro name.
pub(crate) const OA_MACRO_IS_PUT: &str = "is_put_method";

/// DELETE method guard macro name.
pub(crate) const OA_MACRO_IS_DELETE: &str = "is_delete_method";

/// PATCH method guard macro name.
pub(crate) const OA_MACRO_IS_PATCH: &str = "is_patch_method";

/// HEAD method guard macro name.
pub(crate) const OA_MACRO_IS_HEAD: &str = "is_head_method";

/// OPTIONS method guard macro name.
pub(crate) const OA_MACRO_IS_OPTIONS: &str = "is_options_method";

/// CONNECT method guard macro name.
pub(crate) const OA_MACRO_IS_CONNECT: &str = "is_connect_method";

/// TRACE method guard macro name.
pub(crate) const OA_MACRO_IS_TRACE: &str = "is_trace_method";

/// Route parameter extractor macro name.
pub(crate) const OA_MACRO_ROUTE_PARAM: &str = "route_param";

/// Optional route parameter extractor macro name.
pub(crate) const OA_MACRO_TRY_ROUTE_PARAM: &str = "try_get_route_param";

/// Request query extractor macro name.
pub(crate) const OA_MACRO_REQ_QUERY: &str = "request_query";

/// Optional request query extractor macro name.
pub(crate) const OA_MACRO_TRY_REQ_QUERY: &str = "try_get_request_query";

/// Request header extractor macro name.
pub(crate) const OA_MACRO_REQ_HEADER: &str = "request_header";

/// Optional request header extractor macro name.
pub(crate) const OA_MACRO_TRY_REQ_HEADER: &str = "try_get_request_header";

/// Request cookie extractor macro name.
pub(crate) const OA_MACRO_REQ_COOKIE: &str = "request_cookie";

/// Optional request cookie extractor macro name.
pub(crate) const OA_MACRO_TRY_REQ_COOKIE: &str = "try_get_request_cookie";

/// Raw request body extractor macro name.
pub(crate) const OA_MACRO_REQ_BODY: &str = "request_body";

/// JSON request body extractor macro name.
pub(crate) const OA_MACRO_REQ_BODY_JSON: &str = "request_body_json";

/// Optional JSON request body extractor macro name.
pub(crate) const OA_MACRO_TRY_REQ_BODY_JSON: &str = "try_get_request_body_json";

/// Result JSON request body extractor macro name.
pub(crate) const OA_MACRO_REQ_BODY_JSON_RES: &str = "request_body_json_result";

/// Response status code macro name.
pub(crate) const OA_MACRO_RESP_STATUS: &str = "response_status_code";

/// Response header macro name.
pub(crate) const OA_MACRO_RESP_HEADER: &str = "response_header";

/// Lowercase HTTP method `post`.
pub(crate) const OA_HTTP_POST: &str = "post";

/// Lowercase HTTP method `delete`.
pub(crate) const OA_HTTP_DELETE: &str = "delete";

/// Lowercase HTTP method `patch`.
pub(crate) const OA_HTTP_PATCH: &str = "patch";

/// Lowercase HTTP method `head`.
pub(crate) const OA_HTTP_HEAD: &str = "head";

/// Lowercase HTTP method `options`.
pub(crate) const OA_HTTP_OPTIONS: &str = "options";

/// Lowercase HTTP method `connect`.
pub(crate) const OA_HTTP_CONNECT: &str = "connect";

/// Lowercase HTTP method `trace`.
pub(crate) const OA_HTTP_TRACE: &str = "trace";

/// Default HTTP 201 Created description.
pub(crate) const OA_DESC_CREATED: &str = "Created";

/// Default HTTP 202 Accepted description.
pub(crate) const OA_DESC_ACCEPTED: &str = "Accepted";

/// Default HTTP 204 No Content description.
pub(crate) const OA_DESC_NO_CONTENT: &str = "No Content";

/// Default HTTP 400 Bad Request description.
pub(crate) const OA_DESC_BAD_REQUEST: &str = "Bad Request";

/// Default HTTP 401 Unauthorized description.
pub(crate) const OA_DESC_UNAUTHORIZED: &str = "Unauthorized";

/// Default HTTP 403 Forbidden description.
pub(crate) const OA_DESC_FORBIDDEN: &str = "Forbidden";

/// Default HTTP 404 Not Found description.
pub(crate) const OA_DESC_NOT_FOUND: &str = "Not Found";

/// Default fallback response description.
pub(crate) const OA_DESC_RESPONSE: &str = "Response";
