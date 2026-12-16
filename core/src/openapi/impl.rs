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

    /// Collects all statically registered [`OpenApiEndpointMeta`] entries in deterministic order.
    ///
    /// Reads the static `inventory` linker table once on demand with zero impact on request-handling QPS.
    ///
    /// # Returns
    ///
    /// - `Vec<&'static OpenApiEndpointMeta>` - Sorted static endpoint metadata references.
    pub fn collect_openapi_endpoints() -> Vec<&'static OpenApiEndpointMeta> {
        let mut endpoints: Vec<&'static OpenApiEndpointMeta> =
            inventory::iter::<OpenApiEndpointMeta>().collect();
        endpoints.sort_by(|a: &&OpenApiEndpointMeta, b: &&OpenApiEndpointMeta| {
            a.get_path()
                .cmp(b.get_path())
                .then_with(|| a.get_methods().cmp(b.get_methods()))
                .then_with(|| a.try_get_operation_id().cmp(&b.try_get_operation_id()))
        });
        endpoints
    }

    /// Normalizes a Hyperlane route pattern into an OpenAPI 3.1.0 path template.
    ///
    /// Strips inline parameter regular expressions such as `/users/{id:[0-9]+}` into `/users/{id}`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Raw Hyperlane route pattern.
    ///
    /// # Returns
    ///
    /// - `String` - Normalized OpenAPI path template.
    pub fn normalize_openapi_path(raw_path: &str) -> String {
        let bytes: &[u8] = raw_path.as_bytes();
        let mut out: String = String::with_capacity(raw_path.len());
        let mut idx: usize = 0;
        while idx < bytes.len() {
            if bytes[idx] == b'{' {
                let start: usize = idx + 1;
                let mut depth: usize = 1;
                let mut end: usize = start;
                let mut colon_pos: Option<usize> = None;
                while end < bytes.len() {
                    let b: u8 = bytes[end];
                    if b == b'{' {
                        depth += 1;
                    } else if b == b'}' {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    } else if b == b':' && depth == 1 && colon_pos.is_none() {
                        colon_pos = Some(end);
                    }
                    end += 1;
                }
                if depth == 0 {
                    let name_end: usize = colon_pos.unwrap_or(end);
                    let name: &str = raw_path[start..name_end].trim();
                    out.push('{');
                    out.push_str(name);
                    out.push('}');
                    idx = end + 1;
                    continue;
                }
            }
            let ch_start: usize = idx;
            let ch: char = raw_path[ch_start..].chars().next().unwrap_or_default();
            out.push(ch);
            idx += ch.len_utf8();
        }
        out
    }

    /// Extracts all OpenAPI path parameter names declared in `raw_path`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Raw Hyperlane route pattern.
    ///
    /// # Returns
    ///
    /// - `Vec<String>` - Ordered unique path parameter names.
    pub fn extract_openapi_path_params(raw_path: &str) -> Vec<String> {
        let normalized: String = Self::normalize_openapi_path(raw_path);
        let bytes: &[u8] = normalized.as_bytes();
        let mut params: Vec<String> = Vec::new();
        let mut idx: usize = 0;
        while idx < bytes.len() {
            if bytes[idx] == b'{' {
                let start: usize = idx + 1;
                let mut end: usize = start;
                while end < bytes.len() && bytes[end] != b'}' {
                    end += 1;
                }
                if end < bytes.len() {
                    let name: &str = normalized[start..end].trim();
                    if !name.is_empty() && !params.iter().any(|existing: &String| existing == name)
                    {
                        params.push(name.to_owned());
                    }
                    idx = end + 1;
                    continue;
                }
            }
            idx += 1;
        }
        params
    }

    /// Renders an OpenAPI 3.1.0 JSON specification directly from all statically registered endpoints.
    ///
    /// # Arguments
    ///
    /// - `&str` - Human-readable API title.
    /// - `&str` - Semantic API version string.
    ///
    /// # Returns
    ///
    /// - `String` - Complete OpenAPI 3.1.0 JSON document.
    pub fn render_openapi_json(title: &str, version: &str) -> String {
        let endpoints: Vec<&'static OpenApiEndpointMeta> = Self::collect_openapi_endpoints();
        let mut grouped: Vec<(String, Vec<(String, &'static OpenApiEndpointMeta)>)> = Vec::new();
        for meta in endpoints {
            let norm_path: String = Self::normalize_openapi_path(meta.get_path());
            let idx: usize = match grouped.iter().position(
                |(p, _): &(String, Vec<(String, &'static OpenApiEndpointMeta)>)| *p == norm_path,
            ) {
                Some(pos) => pos,
                None => {
                    let pos: usize = grouped.len();
                    grouped.push((norm_path, Vec::new()));
                    pos
                }
            };
            let slot: &mut Vec<(String, &'static OpenApiEndpointMeta)> = &mut grouped[idx].1;
            for &method in meta.get_methods() {
                let lower: String = method.trim().to_ascii_lowercase();
                if !lower.is_empty() {
                    if let Some(existing) = slot
                        .iter_mut()
                        .find(|(m, _): &&mut (String, &'static OpenApiEndpointMeta)| *m == lower)
                    {
                        existing.1 = meta;
                    } else {
                        slot.push((lower, meta));
                    }
                }
            }
        }
        let mut out: String = String::with_capacity(512);
        out.push_str(JSON_OPENAPI_PREFIX);
        push_json_str(&mut out, OPENAPI_META_VERSION);
        out.push_str(JSON_INFO_TITLE_PREFIX);
        push_json_str(&mut out, title);
        out.push_str(JSON_INFO_VERSION_PREFIX);
        push_json_str(&mut out, version);
        out.push_str(JSON_PATHS_PREFIX);
        for (path_idx, (path, ops)) in grouped.iter().enumerate() {
            if path_idx > 0 {
                out.push(',');
            }
            push_json_str(&mut out, path);
            out.push_str(":{");
            let inferred_path_params: Vec<String> = Self::extract_openapi_path_params(path);
            for (op_idx, (method, meta)) in ops.iter().enumerate() {
                if op_idx > 0 {
                    out.push(',');
                }
                push_json_str(&mut out, method);
                out.push_str(JSON_SUMMARY_PREFIX);
                push_json_str(&mut out, meta.get_summary());
                if let Some(desc) = meta.try_get_description() {
                    out.push_str(JSON_DESC_PREFIX);
                    push_json_str(&mut out, desc);
                }
                if let Some(op_id) = meta.try_get_operation_id() {
                    out.push_str(JSON_OP_ID_PREFIX);
                    push_json_str(&mut out, op_id);
                }
                if meta.get_deprecated() {
                    out.push_str(JSON_DEPRECATED_TRUE);
                }
                if !meta.get_tags().is_empty() {
                    out.push_str(JSON_TAGS_PREFIX);
                    for (t_idx, &tag) in meta.get_tags().iter().enumerate() {
                        if t_idx > 0 {
                            out.push(',');
                        }
                        push_json_str(&mut out, tag);
                    }
                    out.push(']');
                }
                let mut all_params: Vec<(String, String, bool, Option<&'static str>)> = Vec::new();
                for p_name in &inferred_path_params {
                    all_params.push((p_name.clone(), OPENAPI_LOC_PATH.to_owned(), true, None));
                }
                for param in meta.get_parameters() {
                    let loc: String = param.get_location().to_ascii_lowercase();
                    if let Some(existing) = all_params.iter_mut().find(
                        |(n, l, _, _): &&mut (String, String, bool, Option<&'static str>)| {
                            n == param.get_name() && l == &loc
                        },
                    ) {
                        existing.2 = existing.2 || param.get_required();
                        if param.try_get_description().is_some() {
                            existing.3 = param.try_get_description();
                        }
                    } else {
                        all_params.push((
                            param.get_name().to_owned(),
                            loc,
                            param.get_required(),
                            param.try_get_description(),
                        ));
                    }
                }
                if !all_params.is_empty() {
                    out.push_str(JSON_PARAMS_PREFIX);
                    for (p_idx, (p_name, p_loc, p_req, p_desc)) in all_params.iter().enumerate() {
                        if p_idx > 0 {
                            out.push(',');
                        }
                        out.push_str(JSON_PARAM_NAME_PREFIX);
                        push_json_str(&mut out, p_name);
                        out.push_str(JSON_PARAM_IN_PREFIX);
                        push_json_str(&mut out, p_loc);
                        out.push_str(JSON_PARAM_REQ_PREFIX);
                        out.push_str(if *p_req { JSON_TRUE } else { JSON_FALSE });
                        if let Some(desc) = p_desc {
                            out.push_str(JSON_DESC_PREFIX);
                            push_json_str(&mut out, desc);
                        }
                        out.push('}');
                    }
                    out.push(']');
                }
                if let Some(body_ct) = meta.try_get_request_body_content_type() {
                    out.push_str(JSON_REQ_BODY_PREFIX);
                    push_json_str(&mut out, body_ct);
                    if let Some(schema_json) = meta.try_get_request_body_schema() {
                        out.push_str(JSON_SCHEMA_PREFIX);
                        out.push_str(schema_json);
                        out.push_str(JSON_REQ_BODY_SCHEMA_CLOSE);
                    } else {
                        out.push_str(JSON_REQ_BODY_SUFFIX);
                    }
                }
                out.push_str(JSON_RESPONSES_PREFIX);
                if meta.get_responses().is_empty() {
                    let code_str: String = OPENAPI_DEFAULT_STATUS.to_string();
                    push_json_str(&mut out, &code_str);
                    out.push_str(JSON_RESP_DESC_PREFIX);
                    push_json_str(&mut out, OPENAPI_DEFAULT_OK_DESC);
                    out.push('}');
                } else {
                    for (r_idx, resp) in meta.get_responses().iter().enumerate() {
                        if r_idx > 0 {
                            out.push(',');
                        }
                        let code_str: String = resp.get_status().to_string();
                        push_json_str(&mut out, &code_str);
                        out.push_str(JSON_RESP_DESC_PREFIX);
                        push_json_str(&mut out, resp.get_description());
                        if let Some(ct) = resp.try_get_content_type() {
                            out.push_str(JSON_RESP_CONTENT_PREFIX);
                            push_json_str(&mut out, ct);
                            if let Some(schema_json) = resp.try_get_schema() {
                                out.push_str(JSON_SCHEMA_PREFIX);
                                out.push_str(schema_json);
                                out.push_str(JSON_RESP_SCHEMA_CLOSE);
                            } else {
                                out.push_str(JSON_RESP_CONTENT_SUFFIX);
                            }
                        }
                        out.push('}');
                    }
                }
                out.push_str("}}");
            }
            out.push('}');
        }
        out.push_str("}}");
        out
    }
}
