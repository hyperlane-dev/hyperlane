use super::*;

/// Global process-wide [`OpenApiPlugin`] singleton.
pub(crate) static OPENAPI_PLUGIN: OnceLock<OpenApiPlugin> = OnceLock::new();

/// Shared static [`ArcAnySendSync`] selector for [`OPENAPI_WIRE_SPEC_200`].
pub(crate) static OPENAPI_WIRE_KIND_SPEC_200: OnceLock<ArcAnySendSync> = OnceLock::new();

/// Shared static [`ArcAnySendSync`] selector for [`OPENAPI_WIRE_SPEC_304`].
pub(crate) static OPENAPI_WIRE_KIND_SPEC_304: OnceLock<ArcAnySendSync> = OnceLock::new();

/// Shared static [`ArcAnySendSync`] selector for [`OPENAPI_WIRE_DOCS_200`].
pub(crate) static OPENAPI_WIRE_KIND_DOCS_200: OnceLock<ArcAnySendSync> = OnceLock::new();
