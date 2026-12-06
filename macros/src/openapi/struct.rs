use super::*;

/// Parsed parameter descriptor inside `#[openapi(param(...))]`.
#[derive(Clone, Debug)]
pub(crate) struct OpenApiParamSpec {
    /// Parameter name.
    pub(crate) name: String,
    /// Parameter location (`path`, `query`, `header`, `cookie`).
    pub(crate) location: String,
    /// Whether the parameter is required.
    pub(crate) required: bool,
    /// Optional parameter description.
    pub(crate) description: Option<String>,
}

/// Parsed response descriptor inside `#[openapi(response(...))]`.
#[derive(Clone, Debug)]
pub(crate) struct OpenApiResponseSpec {
    /// HTTP status code.
    pub(crate) status: u16,
    /// Human-readable description.
    pub(crate) description: String,
    /// Optional content media type.
    pub(crate) content_type: Option<String>,
}

/// Parsed arguments supplied to the `#[openapi(...)]` attribute macro.
#[derive(Clone, Debug, Default)]
pub(crate) struct OpenApiAttrArgs {
    /// Optional explicit route path expression.
    pub(crate) path: Option<Expr>,
    /// Explicit HTTP methods.
    pub(crate) methods: Vec<String>,
    /// Optional explicit summary override.
    pub(crate) summary: Option<String>,
    /// Optional explicit description override.
    pub(crate) description: Option<String>,
    /// Optional explicit operationId override.
    pub(crate) operation_id: Option<String>,
    /// Explicit grouping tags.
    pub(crate) tags: Vec<String>,
    /// Explicit deprecated flag.
    pub(crate) deprecated: bool,
    /// Explicit parameter overrides or additions.
    pub(crate) params: Vec<OpenApiParamSpec>,
    /// Explicit response descriptors.
    pub(crate) responses: Vec<OpenApiResponseSpec>,
    /// Optional explicit request body media type.
    pub(crate) request_body: Option<String>,
}

/// Resolved endpoint metadata ready for compile-time `inventory::submit!` expansion.
pub(crate) struct ResolvedOpenApiMeta {
    /// Constant `&'static str` path expression.
    pub(crate) path_expr: proc_macro2::TokenStream,
    /// Lowercase HTTP method names.
    pub(crate) methods: Vec<String>,
    /// Short summary string.
    pub(crate) summary: String,
    /// Optional detailed description.
    pub(crate) description: Option<String>,
    /// Optional operation identifier.
    pub(crate) operation_id: Option<String>,
    /// Grouping tags.
    pub(crate) tags: Vec<String>,
    /// Resolved operation parameters.
    pub(crate) params: Vec<OpenApiParamSpec>,
    /// Resolved operation responses.
    pub(crate) responses: Vec<OpenApiResponseSpec>,
    /// Optional request body media type.
    pub(crate) request_body: Option<String>,
    /// Whether this endpoint is deprecated.
    pub(crate) deprecated: bool,
}
