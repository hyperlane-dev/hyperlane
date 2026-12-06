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
    /// Returns the resolved field arguments map.
    ///
    /// # Returns
    ///
    /// - `&BTreeMap<String, Value>` - Borrowed argument map.
    #[inline(always)]
    pub fn get_arguments(&self) -> &BTreeMap<String, Value> {
        &self.arguments
    }

    /// Returns the top-level GraphQL request variables map.
    ///
    /// # Returns
    ///
    /// - `&Map<String, Value>` - Borrowed request variables map.
    #[inline(always)]
    pub fn get_variables(&self) -> &Map<String, Value> {
        &self.variables
    }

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

/// Sharded parsed GraphQL AST cache operations for [`GraphqlAstCache`].
impl GraphqlAstCache {
    /// Creates an empty 16-way sharded bounded AST cache.
    ///
    /// # Returns
    ///
    /// - `Self` - Initialized cache.
    pub(crate) fn new() -> Self {
        let shards: Box<[AstCacheShard; GRAPHQL_AST_CACHE_SHARDS]> =
            Box::new(from_fn(|_: usize| AstCacheShard {
                state: RwLock::new(AstCacheShardState {
                    map: hash_map_xx_hash3_64(),
                    order: VecDeque::with_capacity(GRAPHQL_AST_SHARD_MAX_ENTRIES),
                }),
            }));
        Self { shards }
    }

    /// Looks up a cached parsed operation template or parses and inserts it on miss.
    ///
    /// # Arguments
    ///
    /// - `&str` - Raw GraphQL query document text.
    /// - `usize` - Maximum nesting depth limit.
    /// - `usize` - Maximum total selected fields limit.
    ///
    /// # Returns
    ///
    /// - `Result<Arc<CachedOperation>, String>` - Shared parsed operation AST or syntax/limit error.
    #[inline]
    pub(crate) fn get_or_parse(
        &self,
        query: &str,
        max_depth: usize,
        max_fields: usize,
    ) -> Result<Arc<CachedOperation>, String> {
        let Self { shards } = self;
        let shard_idx: usize = graphql_query_shard_index(query);
        let shard: &AstCacheShard = &shards[shard_idx];
        if let Ok(guard) = shard.state.read() {
            let guard_ref: &RwLockReadGuard<'_, AstCacheShardState> = &guard;
            if let Some(hit) = guard_ref.map.get(query) {
                return Ok(Arc::clone(hit));
            }
        }
        let parsed: Arc<CachedOperation> =
            Arc::new(parse_cached_graphql_document(query, max_depth, max_fields)?);
        if let Ok(mut guard) = shard.state.write() {
            let state: &mut RwLockWriteGuard<'_, AstCacheShardState> = &mut guard;
            let AstCacheShardState { map, order } = &mut **state;
            if let Some(existing) = map.get(query) {
                return Ok(Arc::clone(existing));
            }
            if map.len() >= GRAPHQL_AST_SHARD_MAX_ENTRIES {
                for evict_key in order.drain(..1) {
                    let _: Option<Arc<CachedOperation>> = map.remove(&evict_key);
                }
            }
            let key: String = query.to_owned();
            order.push_back(key.clone());
            let _: Option<Arc<CachedOperation>> = map.insert(key, Arc::clone(&parsed));
        }
        Ok(parsed)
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
            ast_cache: GraphqlAstCache::new(),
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

    /// Executes a GraphQL query string using shared `Arc` variables and the parsed AST cache.
    ///
    /// # Arguments
    ///
    /// - `&str` - Raw GraphQL query text.
    /// - `Arc<Map<String, Value>>` - Shared top-level variables map.
    /// - `bool` - Whether mutations are permitted.
    ///
    /// # Returns
    ///
    /// - `GraphqlResponse` - Spec-compliant data/errors response.
    pub(crate) fn execute_with_shared_vars(
        &self,
        query: &str,
        vars: Arc<Map<String, Value>>,
        allow_mutation: bool,
    ) -> GraphqlResponse {
        let Self {
            config,
            queries,
            mutations,
            ast_cache,
        } = self;
        if query.len() > config.get_max_query_bytes() {
            return GraphqlResponse::from_error(ERR_QUERY_TOO_LARGE);
        }
        let op: Arc<CachedOperation> =
            match ast_cache.get_or_parse(query, config.get_max_depth(), config.get_max_fields()) {
                Ok(parsed) => parsed,
                Err(err) => return GraphqlResponse::from_error(err),
            };
        if op.kind == OperationKind::Mutation && !allow_mutation {
            return GraphqlResponse::from_error(ERR_GET_MUTATION);
        }
        let registry: &HashMapXxHash3_64<String, Arc<dyn GraphqlResolver>> = match op.kind {
            OperationKind::Query => queries,
            OperationKind::Mutation => mutations,
        };
        let mut data_map: Map<String, Value> = Map::with_capacity(op.selections.len());
        let mut errors: Vec<GraphqlError> = Vec::new();
        for sel in &op.selections {
            let out_key: String = sel.response_key.clone();
            if let Some(resolver) = registry.get(sel.name.as_str()) {
                let arguments: Arc<BTreeMap<String, Value>> = if sel.dynamic_arguments.is_empty() {
                    Arc::clone(&sel.static_arguments)
                } else {
                    let mut resolved: BTreeMap<String, Value> = BTreeMap::new();
                    for (arg_k, arg_v) in &sel.dynamic_arguments {
                        let _: Option<Value> =
                            resolved.insert(arg_k.clone(), resolve_cached_arg(arg_v, &vars));
                    }
                    Arc::new(resolved)
                };
                let args: GraphqlFieldArgs = GraphqlFieldArgs {
                    arguments,
                    variables: Arc::clone(&vars),
                };
                match resolver.resolve(&args) {
                    Ok(val) => {
                        let projected: Value = project_cached_selection(
                            val,
                            &sel.sub_fields,
                            sel.has_duplicate_sub_names,
                        );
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
                    message: format!("unknown GraphQL field: {}", sel.name),
                });
            }
        }
        GraphqlResponse {
            data: Some(Value::Object(data_map)),
            errors,
        }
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
        let vars: Arc<Map<String, Value>> = if req.get_variables().is_empty() {
            empty_graphql_vars()
        } else {
            Arc::new(req.get_variables().clone())
        };
        self.execute_with_shared_vars(req.get_query(), vars, allow_mutation)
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
                    return (HttpStatus::BadRequest, JSON_ERR_INVALID_JSON.to_vec());
                }
            };
            let GraphqlRequest {
                query, variables, ..
            } = gql_req;
            let shared_vars: Arc<Map<String, Value>> = if variables.is_empty() {
                empty_graphql_vars()
            } else {
                Arc::new(variables)
            };
            let resp: GraphqlResponse = self.execute_with_shared_vars(&query, shared_vars, true);
            (HttpStatus::Ok, serialize_graphql_response(&resp))
        } else if method.is_get() && config.get_allow_get() {
            let Some(query_val) = request
                .get_querys()
                .get(QUERY_PARAM_KEY)
                .and_then(|vals: &VecDeque<String>| vals.front())
            else {
                return (HttpStatus::BadRequest, JSON_ERR_MISSING_QUERY.to_vec());
            };
            let resp: GraphqlResponse =
                self.execute_with_shared_vars(query_val.as_str(), empty_graphql_vars(), false);
            (HttpStatus::Ok, serialize_graphql_response(&resp))
        } else {
            (
                HttpStatus::MethodNotAllowed,
                JSON_ERR_METHOD_NOT_ALLOWED.to_vec(),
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
