use super::*;

/// OpenAPI 3.1.0 `info` metadata object.
#[derive(Clone, Data, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct OpenApiInfo {
    /// Human-readable API title.
    pub(crate) title: String,
    /// API semantic version string.
    pub(crate) version: String,
    /// Optional Markdown description of the service.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) description: Option<String>,
}

/// OpenAPI 3.1.0 `server` entry.
#[derive(Clone, Debug, Deserialize, Eq, Getter, PartialEq, Serialize)]
pub struct OpenApiServer {
    /// Base URL for the target host.
    pub(crate) url: String,
    /// Optional human-readable server environment label.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) description: Option<String>,
}

/// OpenAPI 3.1.0 parameter descriptor (`query`, `header`, `path`, `cookie`).
#[derive(Clone, Debug, Deserialize, Eq, Getter, PartialEq, Serialize)]
pub struct OpenApiParameter {
    /// Parameter name.
    pub(crate) name: String,
    /// Parameter location (`"path"`, `"query"`, `"header"`, `"cookie"`).
    #[serde(rename = "in")]
    pub(crate) location: String,
    /// Whether the parameter is required.
    #[get(type(copy))]
    pub(crate) required: bool,
    /// Optional parameter description.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) description: Option<String>,
}

/// OpenAPI 3.1.0 response entry keyed by HTTP status code string.
#[derive(Clone, Debug, Deserialize, Eq, Getter, PartialEq, Serialize)]
pub struct OpenApiResponse {
    /// Human-readable description of the response.
    pub(crate) description: String,
    /// Optional content schema definitions keyed by MIME type.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) content: BTreeMap<String, Value>,
}

/// OpenAPI 3.1.0 operation descriptor under a path and HTTP method.
#[derive(Clone, Data, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct OpenApiOperation {
    /// Short summary line.
    pub(crate) summary: String,
    /// Optional detailed operation description.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) description: Option<String>,
    /// Optional unique operation identifier.
    #[serde(rename = "operationId", skip_serializing_if = "Option::is_none")]
    pub(crate) operation_id: Option<String>,
    /// Optional deprecation marker.
    #[serde(default, skip_serializing_if = "is_false")]
    #[get(type(copy))]
    pub(crate) deprecated: bool,
    /// Grouping tags.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) tags: Vec<String>,
    /// Operation parameters.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) parameters: Vec<OpenApiParameter>,
    /// Optional request body OpenAPI object.
    #[serde(rename = "requestBody", skip_serializing_if = "Option::is_none")]
    pub(crate) request_body: Option<Value>,
    /// Responses keyed by status code string (for example `"200"`).
    pub(crate) responses: BTreeMap<String, OpenApiResponse>,
}

/// Complete OpenAPI 3.1.0 document structure.
#[derive(Clone, Data, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct OpenApiSpec {
    /// OpenAPI specification version (`"3.1.0"`).
    pub(crate) openapi: String,
    /// API metadata.
    pub(crate) info: OpenApiInfo,
    /// Configured server base URLs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) servers: Vec<OpenApiServer>,
    /// Operations grouped by `path -> lowercase_method -> operation`.
    pub(crate) paths: BTreeMap<String, BTreeMap<String, OpenApiOperation>>,
}

/// Configuration for [`OpenApiPlugin`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct OpenApiConfig {
    /// OpenAPI 3.1.0 document to serve.
    pub(crate) spec: OpenApiSpec,
    /// Endpoint path serving JSON spec (default `"/openapi.json"`).
    pub(crate) spec_path: String,
    /// Optional endpoint path serving the self-contained HTML explorer (default `Some("/docs")`).
    pub(crate) docs_path: Option<String>,
    /// `Cache-Control` header emitted on spec and docs responses.
    pub(crate) cache_control: String,
}

/// Pre-serialized zero-allocation OpenAPI server backing [`OpenapiHook`].
#[derive(Clone, Debug)]
pub struct OpenApiPlugin {
    /// Retained configuration.
    pub(crate) config: OpenApiConfig,
    /// 64-bit length prefilter mask covering `spec_path` and optional `docs_path` (`len < 64`).
    pub(crate) route_len_mask: u64,
    /// Whether any configured OpenAPI endpoint path has byte length `>= 64`.
    pub(crate) route_has_long: bool,
    /// 256-bit prefilter mask over byte 1 of configured OpenAPI endpoint paths.
    pub(crate) route_byte1_mask: [u64; 4],
    /// Whether any configured OpenAPI endpoint path has byte length `<= 1`.
    pub(crate) route_has_short: bool,
    /// Strong ETag computed over the pre-serialized JSON document.
    pub(crate) spec_etag: String,
    /// Pre-serialized OpenAPI JSON payload bytes.
    pub(crate) spec_json: Vec<u8>,
    /// Pre-rendered interactive HTML documentation bytes.
    pub(crate) docs_html: Vec<u8>,
    /// Prebuilt `200 OK` HTTP wire response for `/openapi.json`.
    pub(crate) spec_wire: Box<[u8]>,
    /// Prebuilt `200 OK` header-only HTTP wire response for `HEAD /openapi.json`.
    pub(crate) spec_head_wire: Box<[u8]>,
    /// Prebuilt `304 Not Modified` HTTP wire response for `/openapi.json`.
    pub(crate) spec_not_modified_wire: Box<[u8]>,
    /// Prebuilt `200 OK` HTTP wire response for `/docs`.
    pub(crate) docs_wire: Box<[u8]>,
    /// Prebuilt `200 OK` header-only HTTP wire response for `HEAD /docs`.
    pub(crate) docs_head_wire: Box<[u8]>,
}

/// Keep-alive reusable atomic attribute slot staging the selected OpenAPI wire kind across `try_handle_sync -> handle`.
pub(crate) struct PendingOpenApiWireSlot {
    /// Atomic wire selector (`0` = none, `1` = spec_200, `2` = spec_304, `3` = docs_200).
    pub(crate) kind: AtomicU8,
}

/// Opt-in request middleware serving `/openapi.json` and `/docs` with zero per-request allocations.
#[derive(Clone, Copy, Debug, Default)]
#[hyperlane::request_middleware(-52)]
pub struct OpenapiHook;
