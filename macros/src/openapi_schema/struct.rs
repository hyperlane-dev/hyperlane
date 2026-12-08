/// Parsed container-level metadata from `#[serde(...)]` and `#[openapi_schema(...)]`.
#[derive(Default)]
pub(crate) struct OpenApiContainerMeta {
    /// Optional `rename_all` case conversion rule.
    pub(crate) rename_all: Option<String>,
    /// Optional container description from `#[openapi_schema(description = "...")]` or docs.
    pub(crate) description: Option<String>,
}

/// Parsed field or variant metadata from `#[serde(...)]` and `#[openapi_schema(...)]`.
#[derive(Default)]
pub(crate) struct OpenApiFieldMeta {
    /// Explicit JSON field or variant name override.
    pub(crate) rename: Option<String>,
    /// Whether the field or variant should be omitted from the schema.
    pub(crate) skip: bool,
    /// Optional description override or doc comment.
    pub(crate) description: Option<String>,
    /// Optional OpenAPI format override (for example `"email"`, `"uuid"`).
    pub(crate) format: Option<String>,
    /// Optional example string value.
    pub(crate) example: Option<String>,
    /// Whether the field schema should be wrapped as nullable.
    pub(crate) nullable: bool,
}
