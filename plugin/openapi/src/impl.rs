use super::*;

/// Builders for [`OpenApiOperation`].
impl OpenApiOperation {
    /// Creates an [`OpenApiOperation`] with a summary line.
    ///
    /// # Arguments
    ///
    /// - `S` - Short summary string.
    ///
    /// # Returns
    ///
    /// - `Self` - New operation descriptor.
    pub fn new<S>(summary: S) -> Self
    where
        S: Into<String>,
    {
        Self {
            summary: summary.into(),
            description: None,
            operation_id: None,
            deprecated: false,
            tags: Vec::new(),
            parameters: Vec::new(),
            request_body: None,
            responses: BTreeMap::new(),
        }
    }

    /// Sets a detailed operation description.
    ///
    /// # Arguments
    ///
    /// - `D` - Detailed Markdown description.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated operation.
    pub fn with_description<D>(mut self, description: D) -> Self
    where
        D: Into<String>,
    {
        self.set_description(Some(description.into()));
        self
    }

    /// Sets the OpenAPI `operationId`.
    ///
    /// # Arguments
    ///
    /// - `I` - Unique operation identifier.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated operation.
    pub fn with_operation_id<I>(mut self, operation_id: I) -> Self
    where
        I: Into<String>,
    {
        self.set_operation_id(Some(operation_id.into()));
        self
    }

    /// Marks whether this operation is deprecated.
    ///
    /// # Arguments
    ///
    /// - `bool` - Deprecation flag.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated operation.
    pub fn with_deprecated(mut self, deprecated: bool) -> Self {
        self.set_deprecated(deprecated);
        self
    }

    /// Sets a required request body media type with a default object schema.
    ///
    /// # Arguments
    ///
    /// - `C` - Media type string (for example `"application/json"`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated operation.
    pub fn with_request_body<C>(mut self, content_type: C) -> Self
    where
        C: Into<String>,
    {
        let media_type: String = content_type.into();
        let mut content: Map<String, Value> = Map::new();
        let _: Option<Value> = content.insert(media_type, default_object_schema());
        let mut body: Map<String, Value> = Map::new();
        let _: Option<Value> = body.insert(OPENAPI_KEY_REQUIRED.to_owned(), Value::Bool(true));
        let _: Option<Value> = body.insert(OPENAPI_KEY_CONTENT.to_owned(), Value::Object(content));
        self.set_request_body(Some(Value::Object(body)));
        self
    }

    /// Attaches a tag label to this operation.
    ///
    /// # Arguments
    ///
    /// - `S` - Tag name.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated operation.
    pub fn with_tag<S>(mut self, tag: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_tags().push(tag.into());
        self
    }

    /// Adds a parameter descriptor to this operation.
    ///
    /// # Arguments
    ///
    /// - `N` - Parameter name.
    /// - `L` - Parameter location (`"path"`, `"query"`, `"header"`, `"cookie"`).
    /// - `bool` - Whether the parameter is required.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated operation.
    pub fn with_parameter<N, L>(mut self, name: N, location: L, required: bool) -> Self
    where
        N: Into<String>,
        L: Into<String>,
    {
        self.get_mut_parameters().push(OpenApiParameter {
            name: name.into(),
            location: location.into(),
            required,
            description: None,
        });
        self
    }

    /// Adds a status-code response description to this operation.
    ///
    /// # Arguments
    ///
    /// - `u16` - HTTP status code (for example `200`).
    /// - `D` - Response description text.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated operation.
    pub fn with_response<D>(mut self, status: u16, description: D) -> Self
    where
        D: Into<String>,
    {
        let _: Option<OpenApiResponse> = self.get_mut_responses().insert(
            status.to_string(),
            OpenApiResponse {
                description: description.into(),
                content: BTreeMap::new(),
            },
        );
        self
    }
}

/// Default construction for [`OpenApiSpec`].
impl Default for OpenApiSpec {
    /// Constructs a minimal OpenAPI 3.1.0 specification.
    ///
    /// # Returns
    ///
    /// - `Self` - Empty OpenAPI 3.1.0 document.
    fn default() -> Self {
        Self::new(DEFAULT_API_TITLE, DEFAULT_API_VERSION)
    }
}

/// Fluent specification builder methods for [`OpenApiSpec`].
impl OpenApiSpec {
    /// Creates an OpenAPI 3.1.0 specification with `title` and `version`.
    ///
    /// # Arguments
    ///
    /// - `T` - API title.
    /// - `V` - API version.
    ///
    /// # Returns
    ///
    /// - `Self` - New OpenAPI 3.1.0 document.
    pub fn new<T, V>(title: T, version: V) -> Self
    where
        T: Into<String>,
        V: Into<String>,
    {
        Self {
            openapi: OPENAPI_VERSION.to_owned(),
            info: OpenApiInfo {
                title: title.into(),
                version: version.into(),
                description: None,
            },
            servers: Vec::new(),
            paths: BTreeMap::new(),
        }
    }

    /// Sets the API description text.
    ///
    /// # Arguments
    ///
    /// - `D` - Markdown description.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated specification.
    pub fn with_description<D>(mut self, description: D) -> Self
    where
        D: Into<String>,
    {
        self.get_mut_info()
            .set_description(Some(description.into()));
        self
    }

    /// Adds a server URL entry.
    ///
    /// # Arguments
    ///
    /// - `U` - Server base URL.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated specification.
    pub fn with_server<U>(mut self, url: U) -> Self
    where
        U: Into<String>,
    {
        self.get_mut_servers().push(OpenApiServer {
            url: url.into(),
            description: None,
        });
        self
    }

    /// Registers an HTTP operation under `(path, method)`.
    ///
    /// # Arguments
    ///
    /// - `P` - OpenAPI path template (for example `"/users/{id}"`).
    /// - `M` - HTTP method name (lowercased automatically).
    /// - `OpenApiOperation` - Operation metadata.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated specification.
    pub fn with_operation<P, M>(mut self, path: P, method: M, operation: OpenApiOperation) -> Self
    where
        P: Into<String>,
        M: AsRef<str>,
    {
        let entry: &mut BTreeMap<String, OpenApiOperation> =
            self.get_mut_paths().entry(path.into()).or_default();
        let _: Option<OpenApiOperation> =
            entry.insert(method.as_ref().trim().to_ascii_lowercase(), operation);
        self
    }

    /// Builds an [`OpenApiSpec`] populated automatically from all `#[openapi]` macro registrations.
    ///
    /// Reads static `inventory` metadata once at startup with zero runtime request overhead.
    ///
    /// # Arguments
    ///
    /// - `T` - API title.
    /// - `V` - API version.
    ///
    /// # Returns
    ///
    /// - `Self` - Populated OpenAPI 3.1.0 specification.
    pub fn from_inventory<T, V>(title: T, version: V) -> Self
    where
        T: Into<String>,
        V: Into<String>,
    {
        Self::new(title, version).with_discovered_routes()
    }

    /// Merges all compile-time `#[openapi]` route registrations into this specification.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated OpenAPI 3.1.0 specification.
    pub fn with_discovered_routes(mut self) -> Self {
        let endpoints: Vec<&'static OpenApiEndpointMeta> =
            OpenApiEndpointMeta::collect_openapi_endpoints();
        for meta in endpoints {
            let norm_path: String = OpenApiEndpointMeta::normalize_openapi_path(meta.get_path());
            let inferred_path_params: Vec<String> =
                OpenApiEndpointMeta::extract_openapi_path_params(&norm_path);
            let mut op: OpenApiOperation = OpenApiOperation::new(meta.get_summary());
            if let Some(desc) = meta.try_get_description() {
                op = op.with_description(desc);
            }
            if let Some(op_id) = meta.try_get_operation_id() {
                op = op.with_operation_id(op_id);
            }
            if meta.get_deprecated() {
                op = op.with_deprecated(true);
            }
            for &tag in meta.get_tags() {
                op = op.with_tag(tag);
            }
            for p_name in &inferred_path_params {
                op = op.with_parameter(p_name.clone(), OPENAPI_PARAM_IN_PATH, true);
            }
            for param in meta.get_parameters() {
                let loc: String = param.get_location().to_ascii_lowercase();
                if let Some(existing) =
                    op.get_mut_parameters()
                        .iter_mut()
                        .find(|p: &&mut OpenApiParameter| {
                            p.get_name() == param.get_name() && p.get_location() == &loc
                        })
                {
                    existing.required = existing.required || param.get_required();
                    if let Some(desc) = param.try_get_description() {
                        existing.description = Some(desc.to_owned());
                    }
                } else {
                    op.get_mut_parameters().push(OpenApiParameter {
                        name: param.get_name().to_owned(),
                        location: loc,
                        required: param.get_required(),
                        description: param.try_get_description().map(str::to_owned),
                    });
                }
            }
            if let Some(body_ct) = meta.try_get_request_body_content_type() {
                let mut content: Map<String, Value> = Map::new();
                let _: Option<Value> = content.insert(
                    body_ct.to_owned(),
                    media_type_schema(meta.try_get_request_body_schema()),
                );
                let mut body: Map<String, Value> = Map::new();
                let _: Option<Value> =
                    body.insert(OPENAPI_KEY_REQUIRED.to_owned(), Value::Bool(true));
                let _: Option<Value> =
                    body.insert(OPENAPI_KEY_CONTENT.to_owned(), Value::Object(content));
                op.set_request_body(Some(Value::Object(body)));
            }
            if meta.get_responses().is_empty() {
                op = op.with_response(200, OPENAPI_DEFAULT_RESPONSE_DESC);
            } else {
                for resp in meta.get_responses() {
                    let mut content: BTreeMap<String, Value> = BTreeMap::new();
                    if let Some(ct) = resp.try_get_content_type() {
                        let _: Option<Value> =
                            content.insert(ct.to_owned(), media_type_schema(resp.try_get_schema()));
                    }
                    let _: Option<OpenApiResponse> = op.get_mut_responses().insert(
                        resp.get_status().to_string(),
                        OpenApiResponse {
                            description: resp.get_description().to_owned(),
                            content,
                        },
                    );
                }
            }
            for &method in meta.get_methods() {
                self = self.with_operation(norm_path.clone(), method, op.clone());
            }
        }
        self
    }
}

/// Default construction for [`OpenApiConfig`].
impl Default for OpenApiConfig {
    /// Builds a default [`OpenApiConfig`] serving `/openapi.json` and `/docs`.
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self {
            spec: OpenApiSpec::default(),
            spec_path: DEFAULT_SPEC_PATH.to_owned(),
            docs_path: Some(DEFAULT_DOCS_PATH.to_owned()),
            cache_control: DEFAULT_OPENAPI_CACHE_CONTROL.to_owned(),
        }
    }
}

/// Fluent builder helpers for [`OpenApiConfig`].
impl OpenApiConfig {
    /// Constructs an [`OpenApiConfig`] from an [`OpenApiSpec`].
    ///
    /// # Arguments
    ///
    /// - `OpenApiSpec` - Specification document.
    ///
    /// # Returns
    ///
    /// - `Self` - New configuration with default `/openapi.json` and `/docs` endpoints.
    pub fn from_spec(spec: OpenApiSpec) -> Self {
        Self {
            spec,
            ..Self::default()
        }
    }

    /// Sets the endpoint serving the JSON specification.
    ///
    /// # Arguments
    ///
    /// - `S` - Spec endpoint path.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_spec_path<S>(mut self, path: S) -> Self
    where
        S: Into<String>,
    {
        self.set_spec_path(path.into());
        self
    }

    /// Sets or disables the interactive HTML docs endpoint.
    ///
    /// # Arguments
    ///
    /// - `Option<String>` - Docs endpoint path, or `None` to disable HTML docs.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_docs_path(mut self, path: Option<String>) -> Self {
        self.set_docs_path(path);
        self
    }
}

/// Pre-serialized wire serving methods for [`OpenApiPlugin`].
impl OpenApiPlugin {
    /// Compiles `config`, pre-serializing JSON spec, ETag, `304`, and HTML docs wire responses once.
    ///
    /// # Arguments
    ///
    /// - `OpenApiConfig` - OpenAPI configuration.
    ///
    /// # Returns
    ///
    /// - `Self` - Compiled zero-allocation OpenAPI server.
    pub fn new(config: OpenApiConfig) -> Self {
        let spec_json: Vec<u8> = to_vec(config.get_spec()).unwrap_or_default();
        let spec_etag: String = compute_strong_etag(&spec_json);
        let mut spec_resp: Response = Response::default();
        spec_resp
            .set_status_code(HttpStatus::Ok.code())
            .set_header(CONTENT_TYPE, CONTENT_TYPE_JSON)
            .set_header(ETAG, spec_etag.clone())
            .set_header(CACHE_CONTROL, config.get_cache_control())
            .set_body(spec_json.clone());
        let spec_wire: Vec<u8> = spec_resp.build();
        let mut not_mod_resp: Response = Response::default();
        not_mod_resp
            .set_status_code(HttpStatus::NotModified.code())
            .set_header(ETAG, spec_etag.clone())
            .set_header(CACHE_CONTROL, config.get_cache_control());
        let spec_not_modified_wire: Vec<u8> = not_mod_resp.build();
        let docs_html: Vec<u8> = render_docs_html(
            config.get_spec().get_info().get_title(),
            config.get_spec().get_info().get_version(),
            config.get_spec_path(),
        )
        .into_bytes();
        let mut docs_resp: Response = Response::default();
        docs_resp
            .set_status_code(HttpStatus::Ok.code())
            .set_header(CONTENT_TYPE, CONTENT_TYPE_HTML)
            .set_header(CACHE_CONTROL, config.get_cache_control())
            .set_body(docs_html.clone());
        let docs_wire: Vec<u8> = docs_resp.build();
        let spec_head_wire: Vec<u8> = spec_wire[..spec_wire.len() - spec_json.len()].to_vec();
        let docs_head_wire: Vec<u8> = docs_wire[..docs_wire.len() - docs_html.len()].to_vec();
        let (route_len_mask, route_has_long, route_byte1_mask, route_has_short): (
            u64,
            bool,
            [u64; 4],
            bool,
        ) = build_openapi_route_masks(&config);
        Self {
            config,
            route_len_mask,
            route_has_long,
            route_byte1_mask,
            route_has_short,
            spec_etag,
            spec_json,
            docs_html,
            spec_wire: spec_wire.into_boxed_slice(),
            spec_head_wire: spec_head_wire.into_boxed_slice(),
            spec_not_modified_wire: spec_not_modified_wire.into_boxed_slice(),
            docs_wire: docs_wire.into_boxed_slice(),
            docs_head_wire: docs_head_wire.into_boxed_slice(),
        }
    }

    /// Initializes the global [`OpenApiPlugin`] singleton once.
    ///
    /// # Arguments
    ///
    /// - `OpenApiConfig` - OpenAPI configuration.
    ///
    /// # Returns
    ///
    /// - `&'static Self` - Reference to the global plugin.
    pub fn init(config: OpenApiConfig) -> &'static Self {
        OPENAPI_PLUGIN.get_or_init(|| Self::new(config))
    }

    /// Returns the initialized global [`OpenApiPlugin`], if configured.
    ///
    /// # Returns
    ///
    /// - `Option<&'static Self>` - Reference to the global plugin, or `None`.
    #[inline(always)]
    pub fn get() -> Option<&'static Self> {
        OPENAPI_PLUGIN.get()
    }

    /// Returns the precomputed strong ETag for `/openapi.json`.
    ///
    /// # Returns
    ///
    /// - `&str` - Strong quoted ETag.
    #[inline(always)]
    pub fn get_spec_etag(&self) -> &str {
        let Self { spec_etag, .. } = self;
        spec_etag.as_str()
    }

    /// Returns the prebuilt wire bytes for `/openapi.json`.
    ///
    /// # Returns
    ///
    /// - `&[u8]` - Complete HTTP/1.1 wire bytes.
    #[inline(always)]
    pub fn get_spec_wire(&self) -> &[u8] {
        let Self { spec_wire, .. } = self;
        spec_wire
    }

    /// Returns the prebuilt wire bytes for `/docs`.
    ///
    /// # Returns
    ///
    /// - `&[u8]` - Complete HTTP/1.1 wire bytes.
    #[inline(always)]
    pub fn get_docs_wire(&self) -> &[u8] {
        let Self { docs_wire, .. } = self;
        docs_wire
    }

    /// Sends the selected OpenAPI response using prebuilt wire bytes on HTTP/1.1 or protocol-framed context response for `HEAD` and HTTP/2/HTTP/3.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    /// - `u8` - Selected OpenAPI wire response kind.
    async fn send_wire_kind(&self, stream: &mut Stream, ctx: &mut Context, wire_kind: u8) {
        let Self {
            config,
            spec_etag,
            spec_json,
            docs_html,
            spec_wire,
            spec_head_wire,
            spec_not_modified_wire,
            docs_wire,
            docs_head_wire,
            ..
        } = self;
        let is_head: bool = ctx.get_request().get_method().is_head();
        if ctx.get_request().get_version().is_http1_1() {
            let wire: &[u8] = match (wire_kind, is_head) {
                (OPENAPI_WIRE_SPEC_304, _) => spec_not_modified_wire,
                (OPENAPI_WIRE_DOCS_200, true) => docs_head_wire,
                (OPENAPI_WIRE_DOCS_200, false) => docs_wire,
                (_, true) => spec_head_wire,
                (_, false) => spec_wire,
            };
            let _: Result<(), ResponseError> = stream.try_send(wire).await;
            return;
        }
        let resp: &mut Response = ctx.get_mut_response();
        match wire_kind {
            OPENAPI_WIRE_SPEC_304 => {
                resp.set_status_code(HttpStatus::NotModified.code())
                    .set_header(ETAG, spec_etag.clone())
                    .set_header(CACHE_CONTROL, config.get_cache_control());
            }
            OPENAPI_WIRE_DOCS_200 => {
                resp.set_status_code(HttpStatus::Ok.code())
                    .set_header(CONTENT_TYPE, CONTENT_TYPE_HTML)
                    .set_header(CACHE_CONTROL, config.get_cache_control())
                    .set_body(docs_html.clone());
            }
            _ => {
                resp.set_status_code(HttpStatus::Ok.code())
                    .set_header(CONTENT_TYPE, CONTENT_TYPE_JSON)
                    .set_header(ETAG, spec_etag.clone())
                    .set_header(CACHE_CONTROL, config.get_cache_control())
                    .set_body(spec_json.clone());
            }
        }
        let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
    }

    /// Tests in `O(1)` whether `path` can possibly match `spec_path` or `docs_path` using length and byte-1 bitmasks.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `path` passes both bitmask prefilters.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn may_match_openapi_path(&self, path: &str) -> bool {
        let Self {
            route_len_mask,
            route_has_long,
            route_byte1_mask,
            route_has_short,
            ..
        } = self;
        let bytes: &[u8] = path.as_bytes();
        let len: usize = bytes.len();
        let len_ok: bool = if len < 64 {
            ((*route_len_mask >> len) & 1) != 0
        } else {
            *route_has_long
        };
        if !len_ok {
            return false;
        }
        if len <= 1 {
            return *route_has_short;
        }
        let b: u8 = bytes[1];
        ((route_byte1_mask[(b >> 6) as usize] >> (b & 63)) & 1) != 0
    }

    /// Evaluates whether a request matches an OpenAPI endpoint and stashes its wire selector synchronously.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` for unmatched requests, or `None` when handled asynchronously.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn try_handle_sync_request(&self, ctx: &mut Context) -> Option<Status> {
        let Self {
            config, spec_etag, ..
        } = self;
        let method: &Method = ctx.get_request().get_method();
        if !method.is_get() && !method.is_head() {
            return Some(Status::Continue);
        }
        let path: &str = ctx.get_request().get_path();
        if !self.may_match_openapi_path(path) {
            return Some(Status::Continue);
        }
        if path == config.get_spec_path().as_str() {
            let wire_kind: u8 = if matches_spec_etag(ctx.get_request(), spec_etag) {
                OPENAPI_WIRE_SPEC_304
            } else {
                OPENAPI_WIRE_SPEC_200
            };
            stash_openapi_wire_kind(ctx, wire_kind);
            return None;
        }
        if let Some(docs_path) = config.try_get_docs_path()
            && path == docs_path.as_str()
        {
            stash_openapi_wire_kind(ctx, OPENAPI_WIRE_DOCS_200);
            return None;
        }
        Some(Status::Continue)
    }

    /// Serves the prebuilt OpenAPI specification or HTML documentation wire response for `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Continue` on unmatched routes; `Status::Reject` after sending OpenAPI output.
    #[inline(always)]
    pub(crate) async fn handle_request(&self, stream: &mut Stream, ctx: &mut Context) -> Status {
        if let Some(wire_kind) = take_openapi_wire_kind(ctx) {
            self.send_wire_kind(stream, ctx, wire_kind).await;
            return Status::Reject;
        }
        let Self {
            config, spec_etag, ..
        } = self;
        let method: &Method = ctx.get_request().get_method();
        if !method.is_get() && !method.is_head() {
            return Status::Continue;
        }
        let path: &str = ctx.get_request().get_path();
        if !self.may_match_openapi_path(path) {
            return Status::Continue;
        }
        if path == config.get_spec_path().as_str() {
            let wire_kind: u8 = if matches_spec_etag(ctx.get_request(), spec_etag) {
                OPENAPI_WIRE_SPEC_304
            } else {
                OPENAPI_WIRE_SPEC_200
            };
            self.send_wire_kind(stream, ctx, wire_kind).await;
            return Status::Reject;
        }
        if let Some(docs_path) = config.try_get_docs_path()
            && path == docs_path.as_str()
        {
            self.send_wire_kind(stream, ctx, OPENAPI_WIRE_DOCS_200)
                .await;
            return Status::Reject;
        }
        Status::Continue
    }
}

/// Implements [`ServerHook`] for [`OpenapiHook`].
impl ServerHook for OpenapiHook {
    /// Constructs a per-request [`OpenapiHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    #[inline(always)]
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Synchronously passes through unconfigured, non-GET/HEAD, and non-OpenAPI paths without async futures.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` for unmatched requests, or `None` for OpenAPI endpoints.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(plugin) = OpenApiPlugin::get() else {
            return Some(Status::Continue);
        };
        plugin.try_handle_sync_request(ctx)
    }

    /// Serves pre-serialized `/openapi.json` (with `304` support) and `/docs` with zero allocations.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Continue` on other routes; `Status::Reject` after sending spec or docs.
    #[inline(always)]
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(plugin) = OpenApiPlugin::get() else {
            return Status::Continue;
        };
        plugin.handle_request(stream, ctx).await
    }
}
