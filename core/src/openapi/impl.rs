use super::*;

collect!(OpenApiEndpointMeta);

/// Const constructor for [`OpenApiParamMeta`] supporting static `inventory::submit!` registration.
impl OpenApiParamMeta {
    /// Creates a compile-time parameter descriptor.
    ///
    /// # Arguments
    ///
    /// - `&'static str` - Parameter name.
    /// - `&'static str` - Parameter location (`path`, `query`, `header`, `cookie`).
    /// - `bool` - Whether the parameter is required.
    /// - `Option<&'static str>` - Optional description text.
    ///
    /// # Returns
    ///
    /// - `Self` - Compile-time parameter descriptor.
    #[inline(always)]
    pub const fn new(
        name: &'static str,
        location: &'static str,
        required: bool,
        description: Option<&'static str>,
    ) -> Self {
        Self {
            name,
            location,
            required,
            description,
        }
    }
}

/// Const constructor for [`OpenApiResponseMeta`] supporting static `inventory::submit!` registration.
impl OpenApiResponseMeta {
    /// Creates a compile-time response descriptor.
    ///
    /// # Arguments
    ///
    /// - `u16` - HTTP status code.
    /// - `&'static str` - Human-readable response description.
    /// - `Option<&'static str>` - Optional response media type.
    ///
    /// # Returns
    ///
    /// - `Self` - Compile-time response descriptor.
    #[inline(always)]
    pub const fn new(
        status: u16,
        description: &'static str,
        content_type: Option<&'static str>,
    ) -> Self {
        Self {
            status,
            description,
            content_type,
            schema: None,
        }
    }

    /// Sets an optional compile-time JSON Schema document on this response descriptor.
    ///
    /// # Arguments
    ///
    /// - `Option<&'static str>` - Optional raw JSON Schema document.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated response descriptor.
    #[inline(always)]
    pub const fn with_schema(self, schema: Option<&'static str>) -> Self {
        Self { schema, ..self }
    }
}

/// Const constructors and builders for [`OpenApiEndpointMeta`] supporting static `inventory::submit!` registration.
impl OpenApiEndpointMeta {
    /// Creates a minimal compile-time endpoint descriptor with zero runtime overhead.
    ///
    /// # Arguments
    ///
    /// - `&'static str` - Route path template.
    /// - `&'static [&'static str]` - Lowercase HTTP methods.
    /// - `&'static str` - Short summary string.
    ///
    /// # Returns
    ///
    /// - `Self` - Compile-time endpoint descriptor.
    #[inline(always)]
    pub const fn new(
        path: &'static str,
        methods: &'static [&'static str],
        summary: &'static str,
    ) -> Self {
        Self {
            path,
            methods,
            summary,
            description: None,
            operation_id: None,
            tags: &[],
            parameters: &[],
            responses: &[],
            request_body_content_type: None,
            request_body_schema: None,
            deprecated: false,
        }
    }

    /// Sets an optional detailed description at compile time.
    ///
    /// # Arguments
    ///
    /// - `Option<&'static str>` - Optional description text.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated endpoint descriptor.
    #[inline(always)]
    pub const fn with_description(self, description: Option<&'static str>) -> Self {
        Self {
            description,
            ..self
        }
    }

    /// Sets an optional `operationId` at compile time.
    ///
    /// # Arguments
    ///
    /// - `Option<&'static str>` - Optional operation identifier.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated endpoint descriptor.
    #[inline(always)]
    pub const fn with_operation_id(self, operation_id: Option<&'static str>) -> Self {
        Self {
            operation_id,
            ..self
        }
    }

    /// Sets grouping tags at compile time.
    ///
    /// # Arguments
    ///
    /// - `&'static [&'static str]` - Static slice of tag labels.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated endpoint descriptor.
    #[inline(always)]
    pub const fn with_tags(self, tags: &'static [&'static str]) -> Self {
        Self { tags, ..self }
    }

    /// Sets operation parameters at compile time.
    ///
    /// # Arguments
    ///
    /// - `&'static [OpenApiParamMeta]` - Static slice of parameter descriptors.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated endpoint descriptor.
    #[inline(always)]
    pub const fn with_parameters(self, parameters: &'static [OpenApiParamMeta]) -> Self {
        Self { parameters, ..self }
    }

    /// Sets response descriptors at compile time.
    ///
    /// # Arguments
    ///
    /// - `&'static [OpenApiResponseMeta]` - Static slice of response descriptors.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated endpoint descriptor.
    #[inline(always)]
    pub const fn with_responses(self, responses: &'static [OpenApiResponseMeta]) -> Self {
        Self { responses, ..self }
    }

    /// Sets the optional request body media type at compile time.
    ///
    /// # Arguments
    ///
    /// - `Option<&'static str>` - Optional request body media type.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated endpoint descriptor.
    #[inline(always)]
    pub const fn with_request_body_content_type(
        self,
        request_body_content_type: Option<&'static str>,
    ) -> Self {
        Self {
            request_body_content_type,
            ..self
        }
    }

    /// Sets the optional compile-time request body JSON Schema document.
    ///
    /// # Arguments
    ///
    /// - `Option<&'static str>` - Optional raw JSON Schema document.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated endpoint descriptor.
    #[inline(always)]
    pub const fn with_request_body_schema(self, request_body_schema: Option<&'static str>) -> Self {
        Self {
            request_body_schema,
            ..self
        }
    }

    /// Sets the deprecation flag at compile time.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether this operation is deprecated.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated endpoint descriptor.
    #[inline(always)]
    pub const fn with_deprecated(self, deprecated: bool) -> Self {
        Self { deprecated, ..self }
    }
}
