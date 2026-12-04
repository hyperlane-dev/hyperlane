use super::*;

/// Accessors for [`FieldSelection`].
impl FieldSelection {
    /// Returns the output key for this field (its alias if specified, otherwise its field name).
    ///
    /// # Returns
    ///
    /// - `&str` - Response JSON key name.
    #[inline]
    pub fn response_key(&self) -> &str {
        let Self { alias, name, .. } = self;
        match alias {
            Some(a) => a.as_str(),
            None => name.as_str(),
        }
    }
}

/// Argument lookup helpers for [`GraphqlFieldArgs`].
impl GraphqlFieldArgs {
    /// Returns the argument value for `name`, if provided.
    ///
    /// # Arguments
    ///
    /// - `&str` - Argument name.
    ///
    /// # Returns
    ///
    /// - `Option<&Value>` - Argument JSON value.
    #[inline]
    pub fn arg(&self, name: &str) -> Option<&Value> {
        self.get_arguments().get(name)
    }

    /// Returns a string argument by `name`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Argument name.
    ///
    /// # Returns
    ///
    /// - `Option<&str>` - String value, if present and typed as string.
    #[inline]
    pub fn arg_str(&self, name: &str) -> Option<&str> {
        self.arg(name).and_then(Value::as_str)
    }

    /// Returns an `i64` argument by `name`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Argument name.
    ///
    /// # Returns
    ///
    /// - `Option<i64>` - Integer value, if present and typed as integer.
    #[inline]
    pub fn arg_i64(&self, name: &str) -> Option<i64> {
        self.arg(name).and_then(Value::as_i64)
    }
}

/// Implements [`GraphqlResolver`] for [`FnGraphqlResolver`].
impl<F> GraphqlResolver for FnGraphqlResolver<F>
where
    F: Fn(&GraphqlFieldArgs) -> Result<Value, String> + Send + Sync + 'static,
{
    /// Delegates resolution to the wrapped closure.
    ///
    /// # Arguments
    ///
    /// - `&GraphqlFieldArgs` - Field arguments and variables.
    ///
    /// # Returns
    ///
    /// - `Result<Value, String>` - Resolved JSON value or error.
    fn resolve(&self, args: &GraphqlFieldArgs) -> Result<Value, String> {
        let Self { func } = self;
        func(args)
    }
}

/// Constructors for [`GraphqlResponse`].
impl GraphqlResponse {
    /// Creates an error-only [`GraphqlResponse`].
    ///
    /// # Arguments
    ///
    /// - `S` - Error message string.
    ///
    /// # Returns
    ///
    /// - `Self` - GraphQL response containing a single error.
    pub fn from_error<S>(message: S) -> Self
    where
        S: Into<String>,
    {
        Self {
            data: None,
            errors: vec![GraphqlError {
                message: message.into(),
            }],
        }
    }
}

/// Default construction for [`GraphqlConfig`].
impl Default for GraphqlConfig {
    /// Builds a default [`GraphqlConfig`] serving `/graphql` with DoS depth and complexity limits.
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self {
            endpoint: DEFAULT_GRAPHQL_ENDPOINT.to_owned(),
            max_depth: DEFAULT_MAX_DEPTH,
            max_fields: DEFAULT_MAX_FIELDS,
            max_query_bytes: DEFAULT_MAX_QUERY_BYTES,
            allow_get: true,
        }
    }
}

/// Fluent builder helpers for [`GraphqlConfig`].
impl GraphqlConfig {
    /// Sets the exact endpoint path handled by [`GraphqlHook`].
    ///
    /// # Arguments
    ///
    /// - `S` - Endpoint path (for example `"/graphql"`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_endpoint<S>(mut self, endpoint: S) -> Self
    where
        S: Into<String>,
    {
        self.set_endpoint(endpoint.into());
        self
    }

    /// Sets the maximum query nesting depth.
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum depth (`>= 1`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_depth(mut self, max_depth: usize) -> Self {
        self.set_max_depth(max_depth.max(1));
        self
    }

    /// Sets the maximum total field selections per operation.
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum selected fields (`>= 1`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_fields(mut self, max_fields: usize) -> Self {
        self.set_max_fields(max_fields.max(1));
        self
    }
}

/// Schema registration and GraphQL execution engine for [`GraphqlPlugin`].
impl GraphqlPlugin {
    /// Creates a new [`GraphqlPlugin`] with empty query and mutation registries.
    ///
    /// # Arguments
    ///
    /// - `GraphqlConfig` - GraphQL configuration.
    ///
    /// # Returns
    ///
    /// - `Self` - New GraphQL engine ready for resolver registration.
    pub fn new(config: GraphqlConfig) -> Self {
        Self {
            config,
            queries: hash_map_xx_hash3_64(),
            mutations: hash_map_xx_hash3_64(),
        }
    }

    /// Registers a closure resolver for a root `Query` field.
    ///
    /// # Arguments
    ///
    /// - `N` - Field name.
    /// - `F` - Resolver closure.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated GraphQL plugin.
    pub fn with_query<N, F>(mut self, field_name: N, resolver: F) -> Self
    where
        N: Into<String>,
        F: Fn(&GraphqlFieldArgs) -> Result<Value, String> + Send + Sync + 'static,
    {
        let Self { queries, .. } = &mut self;
        let _: Option<Arc<dyn GraphqlResolver>> = queries.insert(
            field_name.into(),
            Arc::new(FnGraphqlResolver { func: resolver }),
        );
        self
    }

    /// Registers a closure resolver for a root `Mutation` field.
    ///
    /// # Arguments
    ///
    /// - `N` - Field name.
    /// - `F` - Resolver closure.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated GraphQL plugin.
    pub fn with_mutation<N, F>(mut self, field_name: N, resolver: F) -> Self
    where
        N: Into<String>,
        F: Fn(&GraphqlFieldArgs) -> Result<Value, String> + Send + Sync + 'static,
    {
        let Self { mutations, .. } = &mut self;
        let _: Option<Arc<dyn GraphqlResolver>> = mutations.insert(
            field_name.into(),
            Arc::new(FnGraphqlResolver { func: resolver }),
        );
        self
    }

    /// Installs `plugin` as the global [`GraphqlPlugin`] singleton once.
    ///
    /// # Arguments
    ///
    /// - `Self` - Configured GraphQL engine.
    ///
    /// # Returns
    ///
    /// - `&'static Self` - Reference to the global plugin.
    pub fn init(plugin: Self) -> &'static Self {
        GRAPHQL_PLUGIN.get_or_init(|| plugin)
    }

    /// Returns the initialized global [`GraphqlPlugin`], if configured.
    ///
    /// # Returns
    ///
    /// - `Option<&'static Self>` - Reference to the global plugin, or `None`.
    #[inline(always)]
    pub fn get() -> Option<&'static Self> {
        GRAPHQL_PLUGIN.get()
    }

    /// Returns the configured endpoint path.
    ///
    /// # Returns
    ///
    /// - `&str` - Endpoint path.
    #[inline(always)]
    pub fn endpoint(&self) -> &str {
        let Self { config, .. } = self;
        config.get_endpoint().as_str()
    }

    /// Executes a [`GraphqlRequest`] against registered query or mutation resolvers.
    ///
    /// # Arguments
    ///
    /// - `&GraphqlRequest` - Parsed request envelope.
    /// - `bool` - Whether mutations are permitted (`true` for `POST`, `false` for `GET`).
    ///
    /// # Returns
    ///
    /// - `GraphqlResponse` - Spec-compliant data/errors response.
    pub fn execute(&self, req: &GraphqlRequest, allow_mutation: bool) -> GraphqlResponse {
        let Self {
            config,
            queries,
            mutations,
            ..
        } = self;
        if req.get_query().len() > config.get_max_query_bytes() {
            return GraphqlResponse::from_error(ERR_QUERY_TOO_LARGE);
        }
        let op: ParsedOperation = match parse_graphql_document(
            req.get_query(),
            req.get_variables(),
            config.get_max_depth(),
            config.get_max_fields(),
        ) {
            Ok(parsed) => parsed,
            Err(err) => return GraphqlResponse::from_error(err),
        };
        if op.get_kind() == OperationKind::Mutation && !allow_mutation {
            return GraphqlResponse::from_error(ERR_GET_MUTATION);
        }
        let registry: &HashMapXxHash3_64<String, Arc<dyn GraphqlResolver>> = match op.get_kind() {
            OperationKind::Query => queries,
            OperationKind::Mutation => mutations,
        };
        let mut data_map: Map<String, Value> = Map::with_capacity(op.get_selections().len());
        let mut errors: Vec<GraphqlError> = Vec::new();
        for sel in op.get_selections() {
            let out_key: String = sel.response_key().to_owned();
            if let Some(resolver) = registry.get(sel.get_name()) {
                let args: GraphqlFieldArgs = GraphqlFieldArgs {
                    arguments: sel.get_arguments().clone(),
                    variables: req.get_variables().clone(),
                };
                match resolver.resolve(&args) {
                    Ok(val) => {
                        let projected: Value = project_selection(val, sel.get_sub_fields());
                        let _: Option<Value> = data_map.insert(out_key, projected);
                    }
                    Err(msg) => {
                        let _: Option<Value> = data_map.insert(out_key, Value::Null);
                        errors.push(GraphqlError { message: msg });
                    }
                }
            } else {
                let _: Option<Value> = data_map.insert(out_key, Value::Null);
                errors.push(GraphqlError {
                    message: format!("unknown GraphQL field: {}", sel.get_name()),
                });
            }
        }
        GraphqlResponse {
            data: Some(Value::Object(data_map)),
            errors,
        }
    }

    /// Handles an incoming HTTP [`Request`] targeted at the GraphQL endpoint.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    ///
    /// # Returns
    ///
    /// - `(HttpStatus, Vec<u8>)` - HTTP status code and serialized JSON response bytes.
    pub fn handle_http_request(&self, request: &Request) -> (HttpStatus, Vec<u8>) {
        let Self { config, .. } = self;
        let method: &Method = request.get_method();
        if method.is_post() {
            let gql_req: GraphqlRequest = match from_slice(request.get_body()) {
                Ok(parsed) => parsed,
                Err(_) => {
                    let err: GraphqlResponse = GraphqlResponse::from_error(ERR_INVALID_JSON);
                    return (HttpStatus::BadRequest, to_vec(&err).unwrap_or_default());
                }
            };
            let resp: GraphqlResponse = self.execute(&gql_req, true);
            (HttpStatus::Ok, to_vec(&resp).unwrap_or_default())
        } else if method.is_get() && config.get_allow_get() {
            let Some(query_val) = request
                .try_get_query(QUERY_PARAM_KEY)
                .and_then(|vals: VecDeque<String>| vals.into_iter().next())
            else {
                let err: GraphqlResponse = GraphqlResponse::from_error(ERR_MISSING_QUERY);
                return (HttpStatus::BadRequest, to_vec(&err).unwrap_or_default());
            };
            let gql_req: GraphqlRequest = GraphqlRequest {
                query: query_val,
                operation_name: None,
                variables: Map::new(),
            };
            let resp: GraphqlResponse = self.execute(&gql_req, false);
            (HttpStatus::Ok, to_vec(&resp).unwrap_or_default())
        } else {
            let err: GraphqlResponse = GraphqlResponse::from_error(ERR_METHOD_NOT_ALLOWED);
            (
                HttpStatus::MethodNotAllowed,
                to_vec(&err).unwrap_or_default(),
            )
        }
    }
}

/// Implements [`ServerHook`] for [`GraphqlHook`].
impl ServerHook for GraphqlHook {
    /// Constructs a per-request [`GraphqlHook`].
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

    /// Synchronously passes through unconfigured and non-GraphQL requests without async futures.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` for unmatched routes, or `None` for the GraphQL endpoint.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(plugin) = GraphqlPlugin::get() else {
            return Some(Status::Continue);
        };
        if ctx.get_request().get_path() != plugin.endpoint() {
            return Some(Status::Continue);
        }
        None
    }

    /// Dispatches requests matching the configured GraphQL endpoint and bypasses all other routes.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Continue` for other routes; `Status::Reject` after sending the GraphQL response.
    #[inline(always)]
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(plugin) = GraphqlPlugin::get() else {
            return Status::Continue;
        };
        if ctx.get_request().get_path() != plugin.endpoint() {
            return Status::Continue;
        }
        let (status, body): (HttpStatus, Vec<u8>) = plugin.handle_http_request(ctx.get_request());
        ctx.get_mut_response()
            .set_status_code(status.code())
            .set_header(CONTENT_TYPE, GRAPHQL_JSON_CONTENT_TYPE)
            .set_body(body);
        let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
        Status::Reject
    }
}
