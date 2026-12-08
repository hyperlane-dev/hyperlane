use super::*;

/// Compile-time static parameter descriptor registered by `#[openapi]`.
#[derive(Clone, Copy, Debug, Eq, Getter, PartialEq)]
pub struct OpenApiParamMeta {
    /// Parameter name.
    #[get(type(copy))]
    pub(crate) name: &'static str,
    /// Parameter location (`"path"`, `"query"`, `"header"`, or `"cookie"`).
    #[get(type(copy))]
    pub(crate) location: &'static str,
    /// Whether the parameter is required.
    #[get(type(copy))]
    pub(crate) required: bool,
    /// Optional human-readable description.
    #[get(type(copy))]
    pub(crate) description: Option<&'static str>,
}

/// Compile-time static response descriptor registered by `#[openapi]`.
#[derive(Clone, Copy, Debug, Eq, Getter, PartialEq)]
pub struct OpenApiResponseMeta {
    /// HTTP status code (for example `200`).
    #[get(type(copy))]
    pub(crate) status: u16,
    /// Human-readable response description.
    #[get(type(copy))]
    pub(crate) description: &'static str,
    /// Optional media type (for example `"application/json"`).
    #[get(type(copy))]
    pub(crate) content_type: Option<&'static str>,
    /// Optional compile-time JSON Schema document emitted by `#[derive(OpenApiSchema)]`.
    #[get(type(copy))]
    pub(crate) schema: Option<&'static str>,
}

/// Zero-runtime-cost static endpoint descriptor collected via `inventory`.
#[derive(Clone, Copy, Debug, Eq, Getter, PartialEq)]
pub struct OpenApiEndpointMeta {
    /// Route path template (Hyperlane regex parameters are normalized on export).
    #[get(type(copy))]
    pub(crate) path: &'static str,
    /// Lowercase HTTP method names supported by this endpoint.
    #[get(type(copy))]
    pub(crate) methods: &'static [&'static str],
    /// Short operation summary.
    #[get(type(copy))]
    pub(crate) summary: &'static str,
    /// Optional detailed operation description.
    #[get(type(copy))]
    pub(crate) description: Option<&'static str>,
    /// Optional unique operation identifier.
    #[get(type(copy))]
    pub(crate) operation_id: Option<&'static str>,
    /// Grouping tag labels.
    #[get(type(copy))]
    pub(crate) tags: &'static [&'static str],
    /// Declared or macro-inferred operation parameters.
    #[get(type(copy))]
    pub(crate) parameters: &'static [OpenApiParamMeta],
    /// Declared or macro-inferred response descriptors.
    #[get(type(copy))]
    pub(crate) responses: &'static [OpenApiResponseMeta],
    /// Optional request body media type (for example `"application/json"`).
    #[get(type(copy))]
    pub(crate) request_body_content_type: Option<&'static str>,
    /// Optional compile-time request body JSON Schema document emitted by `#[derive(OpenApiSchema)]`.
    #[get(type(copy))]
    pub(crate) request_body_schema: Option<&'static str>,
    /// Whether this operation is marked deprecated.
    #[get(type(copy))]
    pub(crate) deprecated: bool,
}
